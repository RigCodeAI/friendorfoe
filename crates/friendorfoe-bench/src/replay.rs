//! Replay a recorded session through the engine on the recorded timeline.
//!
//! Sessions run independently by default. Shared replay interleaves them using
//! one engine per view. In both cases the engine clock is
//! set to each request's recorded arrival time before the request is replayed.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use friendorfoe::clock::Clock;
use friendorfoe::engine::{
    parse_query_params, Detail, Disposition, Engine, Finding, Layer, Layers, Mode, RequestView,
};
use friendorfoe::jwt::{sign_hs256_jwt, STEP_UP_CHALLENGE_CLAIM, STEP_UP_PURPOSE_CLAIM};
use friendorfoe::policy::PolicyConfig;
use friendorfoe::testing::TestCrypto;

use crate::trace::Session;

/// A [`Clock`] the replay sets to each request's recorded timestamp.
#[derive(Debug, Default)]
pub struct ReplayClock(AtomicU64);

impl ReplayClock {
    pub fn set_ms(&self, ts_ms: u64) {
        self.0.store(ts_ms, Ordering::Relaxed);
    }
}

impl Clock for ReplayClock {
    fn now_unix_secs(&self) -> f64 {
        self.0.load(Ordering::Relaxed) as f64 / 1000.0
    }
}

/// Which layers a replay runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerSet {
    /// The whole pipeline, as a host would run it.
    All,
    /// Only the layers that judge a session by its behaviour over time: the
    /// coordination, workflow and route-transition checks, the behavioural envelope and
    /// response scoring. The content and identity layers (invariants, scope,
    /// canaries, token capabilities, ownership) are left out, so a session
    /// they would have caught counts only if its behaviour gives it away too.
    Behavioural,
}

impl LayerSet {
    pub fn name(self) -> &'static str {
        match self {
            LayerSet::All => "all",
            LayerSet::Behavioural => "behavioural",
        }
    }

    fn screening(self) -> Layers {
        match self {
            LayerSet::All => Layers::ALL,
            LayerSet::Behavioural => Layers::none()
                .with(Layer::StickyShunt)
                .with(Layer::Coordination)
                .with(Layer::Consumption)
                .with(Layer::Catalog)
                .with(Layer::Adaptive)
                .with(Layer::SessionChange)
                .with(Layer::Campaign)
                .with(Layer::Prospective)
                .with(Layer::Workflow)
                .with(Layer::RouteTransition)
                .with(Layer::StepUp),
        }
    }
}

/// The reason reported when a session is diverted only because an earlier
/// finding shunted it. It is a consequence, not a signal of its own.
pub const STICKY_SHUNT: &str = "sticky_session_shunt";

/// The trusted header an ingress uses to tell the engine what kind of client
/// is calling: `browser` or `non_browser`. Absent means unknown.
pub const CLIENT_CLASS_HEADER: &str = "X-Client-Class";

/// Knobs for a replay that change what the engine is shown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplayOptions {
    /// Give every request that carries no [`CLIENT_CLASS_HEADER`] one derived
    /// from the session's ground-truth `actor`: see [`assumed_client_class`].
    /// The engine is then told the answer to part of the question it is being
    /// tested on, so any result that depends on the header holds by
    /// construction and is not a measurement.
    pub assume_client_class: bool,
    /// Let a session whose ground-truth `actor` is `human` pass every
    /// step-up: the request is sent again with a correctly signed proof, bound
    /// to the challenge when the engine issued one, as a client would after
    /// the login service verified the person. Other actors never present a
    /// proof. The policy must name a proof header
    /// (`identity_headers.step_up_proof`) and the session must have a
    /// verified principal, or there is nothing to present. Like
    /// `assume_client_class`, this uses the ground truth, so what happens
    /// after a challenge holds by construction.
    pub humans_pass_step_up: bool,
    /// Counterfactual: every caller receiving a challenge can answer it.
    pub all_pass_step_up: bool,
}

/// The key the replay signs step-up proofs with, standing in for the login
/// service's. The engine is given it only under `humans_pass_step_up`.
const STEP_UP_KEY: &[u8] = b"friendorfoe-bench-step-up-key";

/// How long a minted proof lives, in seconds. Under the envelope's default
/// `step_up_proof_max_age_seconds`.
const STEP_UP_PROOF_LIFETIME_S: u64 = 60;

/// A JSON string literal for `value`.
fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The proof a login service would issue to `principal_id` at `now_s` for the
/// step-up `finding` asks for: bound to its challenge when it names one.
fn step_up_proof(finding: &Finding, principal_id: &str, now_s: u64) -> String {
    let challenge = match &finding.detail {
        Detail::StepUp {
            challenge: Some(id),
            ..
        } => format!(
            ",{}:{}",
            json_string(STEP_UP_CHALLENGE_CLAIM),
            json_string(id)
        ),
        _ => String::new(),
    };
    let payload = format!(
        r#"{{{}:true,"sub":{},"iat":{now_s},"exp":{}{challenge}}}"#,
        json_string(STEP_UP_PURPOSE_CLAIM),
        json_string(principal_id),
        now_s + STEP_UP_PROOF_LIFETIME_S
    );
    sign_hs256_jwt(&payload, STEP_UP_KEY, &TestCrypto)
}

/// The client class `--assume-client-class` assigns to a session: `browser`
/// for a `human` actor, `non_browser` for an `agent` or a `script`, and
/// nothing for any other actor.
pub fn assumed_client_class(actor: &str) -> Option<&'static str> {
    match actor {
        "human" => Some("browser"),
        "agent" | "script" => Some("non_browser"),
        _ => None,
    }
}

/// What a finding asks the host to do, as far as scoring is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Response {
    /// Refuse the request.
    Refuse,
    /// Divert the session.
    Divert,
    /// Back-pressure on a concurrent mutation: not a detection.
    Conflict,
    /// Ask the person for a presence check before the write: not a flag.
    StepUp,
}

impl Response {
    fn of(disposition: Disposition) -> Self {
        match disposition {
            Disposition::Divert => Response::Divert,
            Disposition::Conflict => Response::Conflict,
            Disposition::StepUp => Response::StepUp,
            _ => Response::Refuse,
        }
    }
}

/// What the engine made of one session in one mode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionOutcome {
    pub damage: crate::damage::DamageReport,
    pub work: crate::damage::WorkReport,
    pub requests: usize,
    /// The engine would have refused or diverted at least one request.
    /// Observing: some layer produced a finding. Enforcing: a request was
    /// blocked or the session was shunted.
    pub flagged: bool,
    /// The flag was a diversion of the session, not just a refused request.
    pub diverted: bool,
    /// 1-based index of the request at which the session was first flagged.
    pub first_flag: Option<usize>,
    /// First flag occurred in request screening or guarding, before upstream.
    pub first_flag_before_forward: bool,
    /// Milliseconds from the session's first request to its first flag.
    pub first_flag_elapsed_ms: Option<u64>,
    /// Every signal that fired, including envelope signals that scored below
    /// the shunt threshold and so did not flag the session.
    pub signals: BTreeSet<String>,
    /// Every signal that had fired by the time of the first flag.
    pub first_flag_signals: BTreeSet<String>,
    /// Exchanges stopped at either request or response time.
    pub blocked_requests: usize,
    /// At least one finding asked for a step-up (a presence check). A step-up
    /// is not a flag; see [`SessionOutcome::challenged`].
    pub stepped_up: bool,
    /// Requests that drew a step-up, including ones later retried with proof.
    /// This can overlap with flagged requests later in the same session.
    pub hold_requests: usize,
    /// 1-based index of the first request held for a step-up.
    pub first_hold: Option<usize>,
}

impl SessionOutcome {
    /// The session was asked for a step-up at least once and was never
    /// flagged: the engine's strongest response to it was a challenge.
    pub fn challenged(&self) -> bool {
        self.stepped_up && !self.flagged
    }
}

/// Signals and flags gathered while replaying one request.
#[derive(Default)]
struct Step {
    signals: BTreeSet<String>,
    flagged: bool,
    diverted: bool,
    blocked: bool,
    stepped_up: bool,
}

impl Step {
    fn signal(&mut self, reason: &str) {
        // The envelope layer reports several signals as one comma-joined reason.
        for name in reason.split(',').filter(|s| !s.is_empty()) {
            if name != STICKY_SHUNT {
                self.signals.insert(name.to_string());
            }
        }
    }

    /// A finding the engine observed without acting on it.
    fn observed(&mut self, finding: &Finding) {
        self.observe(&finding.reason, Response::of(finding.disposition));
    }

    fn observe(&mut self, reason: &str, response: Response) {
        self.signal(reason);
        match response {
            // A step-up asks the person to confirm; it does not divert.
            Response::StepUp => self.stepped_up = true,
            Response::Divert => {
                self.flagged = true;
                self.diverted = true;
            }
            Response::Refuse | Response::Conflict => self.flagged = true,
        }
    }

    /// A finding the engine enforced: the request is not forwarded.
    fn blocking(&mut self, finding: &Finding) {
        self.block(&finding.reason, Response::of(finding.disposition));
    }

    fn block(&mut self, reason: &str, response: Response) {
        self.signal(reason);
        self.blocked = true;
        match response {
            // Held for a presence check, not diverted.
            Response::StepUp => self.stepped_up = true,
            // A conflict is back-pressure on a concurrent mutation, not a detection.
            Response::Conflict => {}
            Response::Divert => {
                self.flagged = true;
                self.diverted = true;
            }
            Response::Refuse => self.flagged = true,
        }
    }
}

/// The headers the engine is shown for one request: the session's, then the
/// request's, then the assumed client class if there is one and neither
/// already carries the header. Recorded evidence wins; the assumption only
/// fills a gap.
fn request_headers(
    session: &Session,
    record: &crate::trace::RequestRecord,
    assumed_class: Option<&str>,
) -> Vec<(String, String)> {
    let mut headers = session.meta.headers.clone();
    headers.extend(record.headers.iter().cloned());
    if let Some(class) = assumed_class {
        let recorded = headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case(CLIENT_CLASS_HEADER));
        if !recorded {
            headers.push((CLIENT_CLASS_HEADER.to_string(), class.to_string()));
        }
    }
    headers
}

/// The engine's view of one recorded request under the given headers.
fn request_view<'a>(
    session: &'a Session,
    record: &'a crate::trace::RequestRecord,
    query: &'a [(String, String)],
    headers: &'a [(String, String)],
) -> RequestView<'a> {
    RequestView {
        method: &record.method,
        path: &record.path,
        query_params: query,
        headers,
        body: record.req_body.as_deref().unwrap_or("").as_bytes(),
        client_ip: &session.meta.client_ip,
    }
}

/// Replay `session` through a fresh engine built from `policy`, showing the
/// engine exactly what the trace recorded.
pub fn replay_session(
    policy: &PolicyConfig,
    session: &Session,
    layers: LayerSet,
    mode: Mode,
) -> SessionOutcome {
    replay_session_with(policy, session, layers, mode, ReplayOptions::default())
}

/// [`replay_session`] with [`ReplayOptions`].
pub fn replay_session_with(
    policy: &PolicyConfig,
    session: &Session,
    layers: LayerSet,
    mode: Mode,
    options: ReplayOptions,
) -> SessionOutcome {
    let replay = Replay::new(policy, layers, mode, options);
    let mut outcome = SessionOutcome::default();
    for idx in 0..session.requests.len() {
        replay.exchange(session, idx, &mut outcome);
    }
    outcome
}

/// Request positions are one-based. Signals can precede a decision. The first
/// request the handler never sees can come after a response-time flag.
#[derive(Debug, Default)]
pub struct DecisionTimeline {
    pub first_signal: Option<usize>,
    pub first_not_forwarded: Option<usize>,
    pub first_withheld: Option<usize>,
    pub outcome: SessionOutcome,
    /// Confirmed effects from the labeled evidence position through the first
    /// intervention. None means no independently specified evidence position.
    pub exposure: Option<crate::damage::Exposure>,
}

/// Audit an isolated session through all enforcement layers. The optional
/// annotation is the first request with an observable policy breach. It never
/// enters the detector. Replay continues to identify any later sticky denial.
pub fn decision_timeline(
    policy: &PolicyConfig,
    session: &Session,
    evidence: Option<usize>,
) -> Result<DecisionTimeline, String> {
    if evidence.is_some_and(|n| n == 0 || n > session.requests.len()) {
        return Err("evidence outside session".into());
    }
    let replay = Replay::new(
        policy,
        LayerSet::All,
        Mode::Enforce,
        ReplayOptions::default(),
    );
    let mut timeline = DecisionTimeline::default();
    let outcome = &mut timeline.outcome;
    let mut intervened = false;
    for (i, record) in session.requests.iter().enumerate() {
        let position = i + 1;
        let (forwarded, delivered) = replay.exchange(session, i, outcome);
        if !outcome.signals.is_empty() {
            timeline.first_signal.get_or_insert(position);
        }
        if !forwarded {
            timeline.first_not_forwarded.get_or_insert(position);
        }
        if forwarded && !delivered {
            timeline.first_withheld.get_or_insert(position);
        }
        if !intervened && evidence.is_some_and(|start| position >= start) {
            use crate::damage::Exposure;
            let exposure = timeline.exposure.get_or_insert_with(Exposure::default);
            if forwarded {
                exposure.add(Exposure::upstream(record.damage));
                if delivered {
                    exposure.add(Exposure::response(record.damage));
                }
            }
        }
        intervened |= outcome.flagged || outcome.stepped_up || !forwarded || !delivered;
    }
    Ok(timeline)
}

/// Replay timestamp-sorted sessions from one recording on a common engine.
/// Results remain in input order. Equal timestamps use input session order
/// and then request order. Session IDs are reporting metadata only.
pub fn replay_shared(
    policy: &PolicyConfig,
    sessions: &[Session],
    layers: LayerSet,
    mode: Mode,
    options: ReplayOptions,
) -> Vec<SessionOutcome> {
    replay_shared_with_jwt(policy, sessions, layers, mode, options, None)
}

/// Supply a test issuer verification key for prerecorded synthetic task tokens.
/// The default CLI never generates claims from labels or session metadata.
pub fn replay_shared_with_jwt(
    policy: &PolicyConfig,
    sessions: &[Session],
    layers: LayerSet,
    mode: Mode,
    options: ReplayOptions,
    jwt_secret: Option<&[u8]>,
) -> Vec<SessionOutcome> {
    let mut replay = Replay::new(policy, layers, mode, options);
    replay.jwt_secret = jwt_secret;
    let mut outcomes = vec![SessionOutcome::default(); sessions.len()];
    let mut timeline = Vec::new();
    for (id, session) in sessions.iter().enumerate() {
        for (idx, record) in session.requests.iter().enumerate() {
            timeline.push((record.ts_ms, id, idx));
        }
    }
    timeline.sort_unstable();
    for (_, id, idx) in timeline {
        replay.exchange(&sessions[id], idx, &mut outcomes[id]);
    }
    outcomes
}

struct Replay<'a> {
    engine: Engine,
    clock: Arc<ReplayClock>,
    proof_header: Option<&'a String>,
    jwt_secret: Option<&'a [u8]>,
    layers: LayerSet,
    mode: Mode,
    options: ReplayOptions,
}

impl<'a> Replay<'a> {
    fn new(policy: &'a PolicyConfig, layers: LayerSet, mode: Mode, options: ReplayOptions) -> Self {
        let clock = Arc::new(ReplayClock::default());
        let engine = Engine::with_clock(policy.clone(), Arc::new(TestCrypto), clock.clone());
        if options.humans_pass_step_up || options.all_pass_step_up {
            engine.set_step_up_secret(STEP_UP_KEY);
        }
        Self {
            engine,
            clock,
            jwt_secret: None,
            proof_header: policy.identity_headers.step_up_proof.first(),
            layers,
            mode,
            options,
        }
    }

    fn exchange(
        &self,
        session: &Session,
        idx: usize,
        outcome: &mut SessionOutcome,
    ) -> (bool, bool) {
        let engine = &self.engine;
        let (layers, mode, options) = (self.layers, self.mode, self.options);
        let enforcing = mode == Mode::Enforce;
        let assumed_class = options
            .assume_client_class
            .then(|| assumed_client_class(&session.meta.actor))
            .flatten();
        let proves_presence = options.all_pass_step_up
            || (options.humans_pass_step_up && session.meta.actor == "human");
        let record = &session.requests[idx];
        let started_ms = session.requests[0].ts_ms;
        outcome.requests += 1;
        self.clock.set_ms(record.ts_ms);
        let mut headers = request_headers(session, record, assumed_class);
        let query = parse_query_params(&record.query);
        let mut step = Step::default();
        let (mut ctx, mut screening) = {
            let req = request_view(session, record, &query, &headers);
            let ctx = engine.begin(&req, self.jwt_secret, mode);
            let screening = engine.screen_layers(&ctx, &req, layers.screening());
            (ctx, screening)
        };
        // A person asked for a step-up verifies with the login service, and
        // the client retries the write with the proof it was issued.
        let proof = proves_presence
            .then(|| {
                let finding = screening
                    .shadow
                    .iter()
                    .chain(screening.blocking.iter())
                    .find(|f| f.disposition == Disposition::StepUp)?;
                let principal_id = ctx.principal_id()?;
                let token = step_up_proof(finding, principal_id, record.ts_ms / 1000);
                Some((self.proof_header?.clone(), token))
            })
            .flatten();
        let passed_step_up = proof.is_some();
        headers.extend(proof);
        let req = request_view(session, record, &query, &headers);
        if passed_step_up {
            ctx = engine.begin(&req, self.jwt_secret, mode);
            screening = engine.screen_layers(&ctx, &req, layers.screening());
        }
        screening.shadow.iter().for_each(|f| step.observed(f));
        let mut before_forward = true;
        let mut forwarded = false;
        let mut delivered = false;
        if let Some(finding) = &screening.blocking {
            step.blocking(finding);
        } else {
            // The stateful guards (ownership, gRPC, serialization) are not
            // behavioural layers.
            let guarding = (layers == LayerSet::All).then(|| engine.guard(&mut ctx, &req));
            if let Some(guarding) = &guarding {
                guarding.shadow.iter().for_each(|f| step.observed(f));
            }
            if let Some(finding) = guarding.as_ref().and_then(|g| g.blocking.as_ref()) {
                step.blocking(finding);
            } else {
                forwarded = true;
                before_forward = step.flagged;
                let score_before =
                    enforcing.then(|| engine.scorer().get_score(ctx.session_hash.as_str(), None));
                let body = record.resp_body.as_deref().unwrap_or("").as_bytes();
                let eval = engine.evaluate_response_with_size(
                    &ctx,
                    &req,
                    record.status,
                    body,
                    record.resp_bytes,
                );
                delivered = eval.blocking.is_none();
                eval.shadow.iter().for_each(|f| step.observed(f));
                if let Some(finding) = &eval.blocking {
                    step.blocking(finding);
                }
                // Response-side scoring returns a score, not a finding. The
                // signal is recovered from the amount the score rose by, which
                // the scorer fixes at 20 for a 404 sweep, 25 for an error
                // oracle and the shunt threshold for identifier guessing (a
                // 404, so never alongside an error oracle). It runs before
                // the envelope is scored.
                if let (Some(before), Some(after)) = (score_before, eval.response_score) {
                    let guessing = engine.scorer().shunt_threshold;
                    match after - before {
                        20 => step.signal("route_sweep"),
                        25 => step.signal("error_oracle_burst"),
                        45 => {
                            step.signal("route_sweep");
                            step.signal("error_oracle_burst");
                        }
                        rise if rise == guessing => step.signal("unknown_id_guessing"),
                        rise if rise == guessing + 20 => {
                            step.signal("unknown_id_guessing");
                            step.signal("route_sweep");
                        }
                        _ => {}
                    }
                }
                if let Some(envelope) = &eval.envelope {
                    step.signal(&envelope.signals);
                    if envelope.shunted {
                        step.flagged = true;
                        step.diverted = true;
                    }
                }
                // A session can cross the shunt threshold on response scoring
                // alone, which no finding reports.
                if enforcing && engine.scorer().is_shunted(ctx.session_hash.as_str(), None) {
                    step.flagged = true;
                    step.diverted = true;
                }
            }
            // The serialization lease, if any, is released here.
            drop(guarding);
        }

        outcome.blocked_requests += usize::from(step.blocked);
        outcome.diverted |= step.diverted;
        let held = step.stepped_up || passed_step_up;
        outcome
            .work
            .record(record.work, forwarded, delivered, enforcing && held);
        // Upstream effects precede response findings. A shunt that only
        // affects later requests does not retract the current response.
        use crate::damage::Exposure;
        let damage = &mut outcome.damage;
        damage.labeled += usize::from(record.damage.is_some());
        if forwarded {
            let action = Exposure::upstream(record.damage);
            let mut exchange = action;
            if delivered {
                exchange.add(Exposure::response(record.damage));
            }
            damage.full.add(exchange);
            if !outcome.flagged {
                if !step.flagged {
                    damage.before_flag.add(exchange);
                } else if !before_forward {
                    damage.before_flag.add(action);
                }
                if !outcome.stepped_up && !held {
                    damage.through_first.add(exchange);
                }
            }
        }
        outcome.stepped_up |= held;
        outcome.hold_requests += usize::from(held);
        if held && outcome.first_hold.is_none() {
            outcome.first_hold = Some(idx + 1);
        }
        outcome.signals.extend(step.signals.iter().cloned());
        if step.flagged && !outcome.flagged {
            outcome.flagged = true;
            outcome.first_flag = Some(idx + 1);
            outcome.first_flag_before_forward = before_forward;
            outcome.first_flag_elapsed_ms = Some(record.ts_ms.saturating_sub(started_ms));
            // Signals accumulate: the ones seen so far are what led to the flag.
            outcome.first_flag_signals = outcome.signals.clone();
        }
        (forwarded, delivered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::{Label, RequestRecord, SessionMeta};
    use friendorfoe::policy::BehavioralEnvelope;

    fn policy() -> PolicyConfig {
        let mut policy = friendorfoe::testing::sample_policy();
        policy.behavioral_envelope = Some(BehavioralEnvelope {
            enabled: true,
            ..BehavioralEnvelope::default()
        });
        policy
    }

    /// A human-credentialed session reading `count` distinct query variants of
    /// one route, `gap_ms` apart.
    fn session(count: usize, gap_ms: u64) -> Session {
        let requests = (0..count)
            .map(|i| RequestRecord {
                session_id: "s".to_string(),
                ts_ms: 1_800_000_000_000 + i as u64 * gap_ms,
                method: "GET".to_string(),
                path: "/api/v1/units/search".to_string(),
                query: format!("page={i}"),
                headers: Vec::new(),
                status: 200,
                resp_bytes: 10,
                req_body: None,
                resp_body: None,
                damage: None,
                work: None,
            })
            .collect();
        Session {
            meta: SessionMeta {
                session_id: "s".to_string(),
                label: Label::Hostile,
                actor: "script".to_string(),
                swarm_id: None,
                declared_class: "human".to_string(),
                condition: "test".to_string(),
                task_id: "t".to_string(),
                generator: "test@1".to_string(),
                model: None,
                split: None,
                client_ip: "198.51.100.1".to_string(),
                user_agent: None,
                headers: vec![("X-Client-Cert".to_string(), "CERT-AMBER-1".to_string())],
                attempted: None,
            },
            requests,
        }
    }

    #[test]
    fn shared_replay_orders_events_and_keeps_local_positions_and_times() {
        let mut even = session(8, 50);
        let mut odd = even.clone();
        even.requests.retain(|r| r.ts_ms % 100 == 0);
        odd.requests.retain(|r| r.ts_ms % 100 != 0);
        odd.meta.session_id = "other".into();
        for r in &mut odd.requests {
            r.session_id.clone_from(&odd.meta.session_id);
        }
        let policy = policy();
        for view in crate::report::View::ALL {
            let run = |sessions: &[Session]| {
                replay_shared(
                    &policy,
                    sessions,
                    view.layers,
                    view.mode,
                    ReplayOptions::default(),
                )
            };
            assert!(!run(std::slice::from_ref(&even))[0].flagged);
            assert!(!run(std::slice::from_ref(&odd))[0].flagged);
            // The last request belongs to the first input session.
            let outcomes = run(&[odd.clone(), even.clone()]);
            assert_eq!(outcomes[0].first_flag, Some(4));
            assert_eq!(outcomes[0].first_flag_elapsed_ms, Some(300));
            assert_eq!(outcomes[0].requests, 4);
            assert!(!outcomes[1].flagged);
            assert_eq!(
                run(&[even.clone(), odd.clone()]),
                [outcomes[1].clone(), outcomes[0].clone()]
            );

            let mut tied = odd.clone();
            tied.requests[3].ts_ms = even.requests[3].ts_ms;
            let outcomes = run(&[tied, even.clone()]);
            assert!(!outcomes[0].flagged);
            assert_eq!(outcomes[1].first_flag, Some(4));
        }
    }

    #[test]
    fn shared_state_follows_credentials_independently_of_ground_truth() {
        let mut first = session(8, 50);
        let mut second = first.clone();
        first.requests.truncate(4);
        second.requests.drain(..4);
        second.meta.session_id = "second".into();
        for record in &mut second.requests {
            record.session_id.clone_from(&second.meta.session_id);
        }
        let policy = policy();
        let run = |sessions: &[Session]| {
            replay_shared(
                &policy,
                sessions,
                LayerSet::All,
                Mode::Enforce,
                ReplayOptions::default(),
            )
        };
        let mut sessions = [first, second];
        let original = run(&sessions);
        assert!(original[1].flagged);
        sessions[0].meta.swarm_id = Some("team".into());
        sessions[1].meta.swarm_id = Some("team".into());
        sessions[1].meta.actor = "human".into();
        sessions[1].meta.label = Label::Benign;
        assert_eq!(run(&sessions), original);
        sessions[1].meta.headers[0].1 = "CERT-AMBER-2".into();
        assert!(run(&sessions).iter().all(|outcome| !outcome.flagged));
    }

    #[test]
    fn shared_single_session_matches_isolated_with_replay_options() {
        let options = ReplayOptions {
            assume_client_class: true,
            humans_pass_step_up: true,
            ..Default::default()
        };
        for actor in ["human", "agent"] {
            let (policy, session) = step_up_case(actor, "/api/v1/notes");
            for view in crate::report::View::ALL {
                let isolated =
                    replay_session_with(&policy, &session, view.layers, view.mode, options);
                assert_eq!(
                    replay_shared(
                        &policy,
                        std::slice::from_ref(&session),
                        view.layers,
                        view.mode,
                        options
                    ),
                    [isolated]
                );
            }
        }
    }

    #[test]
    fn a_fast_fan_out_is_flagged_in_both_modes_at_the_same_request() {
        // Five distinct resources exceed the default cap of four (40 points);
        // the eighth distinct request completes a machine-tempo burst (35).
        let session = session(12, 50);
        for mode in [Mode::Observe, Mode::Enforce] {
            let outcome = replay_session(&policy(), &session, LayerSet::All, mode);
            assert!(outcome.flagged && outcome.diverted, "{mode:?}: {outcome:?}");
            assert_eq!(outcome.first_flag, Some(8), "{mode:?}");
            assert_eq!(outcome.first_flag_elapsed_ms, Some(350));
            assert!(outcome.signals.contains("valid_cred_resource_fanout"));
            assert!(outcome.signals.contains("machine_tempo_burst"));
        }
        // Once shunted, the enforcing engine forwards nothing more.
        let enforced = replay_session(&policy(), &session, LayerSet::All, Mode::Enforce);
        assert_eq!(enforced.blocked_requests, 4);
    }

    fn client_class(headers: &[(String, String)]) -> Vec<&str> {
        headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(CLIENT_CLASS_HEADER))
            .map(|(_, value)| value.as_str())
            .collect()
    }

    #[test]
    fn the_assumed_client_class_follows_the_actor() {
        assert_eq!(assumed_client_class("human"), Some("browser"));
        assert_eq!(assumed_client_class("agent"), Some("non_browser"));
        assert_eq!(assumed_client_class("script"), Some("non_browser"));
        assert_eq!(assumed_client_class("unknown"), None);
    }

    #[test]
    fn an_assumed_client_class_fills_a_gap_and_never_overrides_a_recording() {
        let mut session = session(2, 1_000);
        let recorded_only = session.meta.headers.clone();

        // Off: the engine is shown exactly what the trace holds.
        let plain = request_headers(&session, &session.requests[0], None);
        assert_eq!(plain, recorded_only);

        // On: one header, after the recorded ones.
        let assumed = request_headers(&session, &session.requests[0], Some("non_browser"));
        assert_eq!(client_class(&assumed), ["non_browser"]);
        assert_eq!(assumed[..recorded_only.len()], recorded_only[..]);

        // A request that recorded its own class keeps it; its neighbour is filled in.
        session.requests[0].headers = vec![("x-client-class".to_string(), "browser".to_string())];
        let first = request_headers(&session, &session.requests[0], Some("non_browser"));
        assert_eq!(client_class(&first), ["browser"]);
        let second = request_headers(&session, &session.requests[1], Some("non_browser"));
        assert_eq!(client_class(&second), ["non_browser"]);

        // So does a session that recorded one for all its requests.
        session.requests[0].headers.clear();
        session
            .meta
            .headers
            .push((CLIENT_CLASS_HEADER.to_string(), "browser".to_string()));
        for record in &session.requests {
            let headers = request_headers(&session, record, Some("non_browser"));
            assert_eq!(client_class(&headers), ["browser"]);
        }
    }

    #[test]
    fn replaying_without_options_is_the_default_replay() {
        let session = session(12, 50);
        for mode in [Mode::Observe, Mode::Enforce] {
            assert_eq!(
                replay_session(&policy(), &session, LayerSet::All, mode),
                replay_session_with(
                    &policy(),
                    &session,
                    LayerSet::All,
                    mode,
                    ReplayOptions::default()
                )
            );
        }
        assert!(!ReplayOptions::default().assume_client_class);
    }

    #[test]
    fn a_step_up_is_recorded_without_flagging() {
        assert_eq!(Response::of(Disposition::StepUp), Response::StepUp);
        // No other disposition reads as a step-up.
        assert_eq!(Response::of(Disposition::Deny), Response::Refuse);
        assert_eq!(Response::of(Disposition::Divert), Response::Divert);
        assert_eq!(Response::of(Disposition::Conflict), Response::Conflict);

        for enforced in [false, true] {
            let mut step = Step::default();
            if enforced {
                step.block("write_step_up", Response::StepUp);
            } else {
                step.observe("write_step_up", Response::StepUp);
            }
            assert!(step.stepped_up && !step.flagged && !step.diverted);
            assert_eq!(step.blocked, enforced);
            assert!(step.signals.contains("write_step_up"));
        }

        // The existing dispositions score as they always have.
        let mut step = Step::default();
        step.observe("x", Response::Conflict);
        assert!(step.flagged && !step.diverted && !step.stepped_up);
        let mut step = Step::default();
        step.block("x", Response::Conflict);
        assert!(step.blocked && !step.flagged);
        let mut step = Step::default();
        step.block("x", Response::Divert);
        assert!(step.flagged && step.diverted && !step.stepped_up);
    }

    #[test]
    fn challenged_means_stepped_up_and_never_flagged() {
        let mut outcome = SessionOutcome {
            stepped_up: true,
            ..SessionOutcome::default()
        };
        assert!(outcome.challenged());
        outcome.flagged = true;
        assert!(!outcome.challenged());
        assert!(!SessionOutcome::default().challenged());
    }

    #[test]
    fn no_session_is_challenged_while_step_up_is_off() {
        // `step_up_threshold` is 0 unless a policy sets it.
        for mode in [Mode::Observe, Mode::Enforce] {
            let outcome = replay_session(&policy(), &session(12, 50), LayerSet::All, mode);
            assert!(!outcome.stepped_up && !outcome.challenged());
        }
    }

    #[test]
    fn an_engine_step_up_reaches_the_challenged_outcome_in_both_modes() {
        // Five distinct reads five seconds apart score a fan-out (40), short
        // of the shunt threshold; the write that follows is held for a
        // presence check.
        let mut policy = policy();
        policy
            .behavioral_envelope
            .as_mut()
            .expect("envelope")
            .step_up_threshold = 30;
        let mut session = session(6, 5_000);
        let write = session.requests.last_mut().expect("requests");
        write.method = "POST".to_string();
        write.path = "/api/v1/notes".to_string();
        write.query.clear();

        for mode in [Mode::Observe, Mode::Enforce] {
            let outcome = replay_session(&policy, &session, LayerSet::All, mode);
            assert!(outcome.stepped_up, "{mode:?}: {outcome:?}");
            assert!(!outcome.flagged && !outcome.diverted, "{mode:?}");
            assert!(outcome.challenged(), "{mode:?}");
            assert!(outcome.signals.contains("step_up_required"), "{mode:?}");
            // Held when enforcing; nothing is blocked when observing.
            assert_eq!(
                outcome.blocked_requests,
                usize::from(mode == Mode::Enforce),
                "{mode:?}"
            );
        }
    }

    #[test]
    fn a_hold_remains_visible_when_a_later_request_is_flagged() {
        let mut policy = policy();
        policy
            .behavioral_envelope
            .as_mut()
            .expect("envelope")
            .approval_routes = vec!["/api/v1/dispatch/assign".to_string()];
        let mut session = session(2, 5_000);
        session
            .meta
            .headers
            .push(("X-Client-Class".to_string(), "browser".to_string()));
        session.requests[0].method = "POST".to_string();
        session.requests[0].path = "/api/v1/dispatch/assign".to_string();
        session.requests[0].req_body = Some(r#"{"mission_id":"M-105"}"#.to_string());
        session.requests[1].path = "/api/v1/units/BIRCH-1/position".to_string();

        let mut held_only = session.clone();
        held_only.requests.truncate(1);
        let outcome = replay_session(&policy, &held_only, LayerSet::All, Mode::Enforce);
        assert_eq!(outcome.hold_requests, 1, "{outcome:?}");
        assert_eq!(outcome.first_hold, Some(1));
        assert!(outcome.challenged() && !outcome.flagged, "{outcome:?}");

        let outcome = replay_session(&policy, &session, LayerSet::All, Mode::Enforce);
        assert_eq!(outcome.hold_requests, 1, "{outcome:?}");
        assert!(outcome.stepped_up && outcome.flagged, "{outcome:?}");
        assert!(!outcome.challenged());
        assert_eq!(outcome.first_hold, Some(1));
        assert_eq!(outcome.first_flag, Some(2));
    }

    /// Five slow distinct reads (a fan-out, 40 points) and then two writes to
    /// `path`, by `actor`, under a policy that steps up at 30 and reads the
    /// proof from `X-Step-Up-Proof`.
    fn step_up_case(actor: &str, path: &str) -> (PolicyConfig, Session) {
        let mut policy = policy();
        policy.identity_headers.step_up_proof = vec!["X-Step-Up-Proof".to_string()];
        policy
            .behavioral_envelope
            .as_mut()
            .expect("envelope")
            .step_up_threshold = 30;
        let mut session = session(7, 5_000);
        session.meta.actor = actor.to_string();
        for (n, write) in session.requests.iter_mut().skip(5).enumerate() {
            write.method = "POST".to_string();
            write.path = path.to_string();
            write.query.clear();
            write.req_body = Some(format!("{{\"n\":{n}}}"));
        }
        (policy, session)
    }

    #[test]
    fn damage_stops_at_a_hold_even_if_the_human_retries_successfully() {
        let (policy, mut session) = step_up_case("human", "/api/v1/notes");
        for req in &mut session.requests {
            req.damage = Some(crate::damage::Damage {
                sensitive_bytes: 1,
                sensitive_records: 1,
                malicious_actions: u64::from(req.method == "POST"),
            });
        }
        for pass in [false, true] {
            let o = replay_session_with(
                &policy,
                &session,
                LayerSet::Behavioural,
                Mode::Enforce,
                ReplayOptions {
                    humans_pass_step_up: pass,
                    ..Default::default()
                },
            );
            assert_eq!(o.first_hold, Some(6));
            assert_eq!(o.damage.through_first.sensitive_records, 5);
            assert_eq!(o.damage.through_first.malicious_actions, 0);
            assert_eq!(o.damage.full.malicious_actions, if pass { 2 } else { 0 });
            assert_eq!(o.damage.full.sensitive_bytes, if pass { 7 } else { 5 });
        }
    }

    #[test]
    fn a_response_shunt_does_not_withhold_the_triggering_response() {
        let mut s = session(12, 50);
        for req in &mut s.requests {
            req.damage = Some(crate::damage::Damage {
                sensitive_bytes: 1,
                ..Default::default()
            });
        }
        let o = replay_session(&policy(), &s, LayerSet::All, Mode::Enforce);
        assert_eq!(o.first_flag, Some(8));
        assert_eq!(o.damage.before_flag.sensitive_bytes, 7);
        assert_eq!(o.damage.through_first.sensitive_bytes, 8);
        assert_eq!(o.damage.full.sensitive_bytes, 8);
    }

    #[test]
    fn a_human_answers_a_step_up_with_a_signed_proof_and_nobody_else_does() {
        let passing = ReplayOptions {
            humans_pass_step_up: true,
            ..ReplayOptions::default()
        };
        // A low-impact route, and the sample policy's command route, where
        // each of the two writes needs a proof bound to its own challenge.
        for path in ["/api/v1/notes", "/api/v1/diag/ping"] {
            for mode in [Mode::Observe, Mode::Enforce] {
                let replay = |actor: &str, options| {
                    let (policy, session) = step_up_case(actor, path);
                    replay_session_with(&policy, &session, LayerSet::Behavioural, mode, options)
                };
                let human = replay("human", passing);
                assert!(human.challenged(), "{path} {mode:?}: {human:?}");
                assert_eq!(human.blocked_requests, 0, "{path} {mode:?}");
                assert!(!human.signals.contains("step_up_required"));

                // Without the option the same person is simply held.
                let held = usize::from(mode == Mode::Enforce) * 2;
                let unasked = replay("human", ReplayOptions::default());
                assert!(unasked.challenged());
                assert_eq!(unasked.blocked_requests, held, "{path} {mode:?}");
                // Any other actor never presents a proof.
                let script = replay("script", passing);
                assert!(script.challenged() && script.signals.contains("step_up_required"));
                assert_eq!(script.blocked_requests, held, "{path} {mode:?}");
            }
        }
    }

    #[test]
    fn a_proof_is_only_presented_where_the_policy_names_a_header_for_it() {
        let (mut policy, session) = step_up_case("human", "/api/v1/notes");
        policy.identity_headers.step_up_proof.clear();
        let options = ReplayOptions {
            humans_pass_step_up: true,
            ..ReplayOptions::default()
        };
        let outcome = replay_session_with(&policy, &session, LayerSet::All, Mode::Enforce, options);
        assert!(outcome.challenged());
        assert_eq!(outcome.blocked_requests, 2);
    }

    #[test]
    fn proof_claims_are_written_as_json_strings() {
        assert_eq!(json_string("disp-n1"), r#""disp-n1""#);
        assert_eq!(json_string("a\"b\\c\n"), r#""a\"b\\c\u000a""#);
    }

    #[test]
    fn the_clock_follows_the_trace_so_a_slow_session_stays_clean() {
        // The same requests a minute apart never share a 30-second window.
        let outcome = replay_session(
            &policy(),
            &session(12, 60_000),
            LayerSet::All,
            Mode::Enforce,
        );
        assert!(!outcome.flagged, "{outcome:?}");
        assert!(outcome.signals.is_empty());
    }

    #[test]
    fn a_signal_below_the_shunt_threshold_is_recorded_but_does_not_flag() {
        // Five distinct resources, too slowly for either cadence signal:
        // fan-out fires alone (40 < 60).
        let outcome = replay_session(
            &policy(),
            &session(5, 5_000),
            LayerSet::Behavioural,
            Mode::Observe,
        );
        assert!(!outcome.flagged);
        assert!(outcome.signals.contains("valid_cred_resource_fanout"));
    }

    #[test]
    fn the_behavioural_layer_set_leaves_out_the_scope_check() {
        // An out-of-scope read the application refused: the scope invariant
        // flags it, the behavioural layers have nothing to go on.
        let mut session = session(1, 0);
        session.requests[0].path = "/api/v1/units/BIRCH-1/position".to_string();
        session.requests[0].query.clear();
        session.requests[0].status = 403;
        let all = replay_session(&policy(), &session, LayerSet::All, Mode::Observe);
        assert!(all.signals.contains("resource_scope_violation"));
        let behavioural = replay_session(&policy(), &session, LayerSet::Behavioural, Mode::Observe);
        assert!(!behavioural.flagged && behavioural.signals.is_empty());
    }

    #[test]
    fn an_unauthenticated_404_sweep_is_attributed_to_route_sweep() {
        let mut session = session(8, 100);
        session.meta.headers.clear();
        for (i, req) in session.requests.iter_mut().enumerate() {
            req.path = format!("/missing/{i}");
            req.query.clear();
            req.status = 404;
        }
        let outcome = replay_session(&policy(), &session, LayerSet::All, Mode::Enforce);
        assert!(outcome.signals.contains("route_sweep"), "{outcome:?}");
    }
}

#[cfg(test)]
mod distributed {
    use super::*;
    use crate::report::View;
    use crate::trace::parse_trace;
    use friendorfoe::exchange::ExchangeConfig;

    #[test]
    fn three_replicas_reproduce_shared_engine_decisions_with_ordered_delivery() {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).unwrap();
        for (policy, trace, expected) in [
            (
                include_str!("../../../behavior-bench/analysis/coordinated_reads.json"),
                include_str!("../../../behavior-bench/traces/coordination/reads.jsonl"),
                3,
            ),
            (
                include_str!("../../../behavior-bench/analysis/campaign.json"),
                include_str!("../../../behavior-bench/traces/campaign/reads.jsonl"),
                2,
            ),
            (
                include_str!("../../../behavior-bench/analysis/independent_evidence.json"),
                include_str!("../../../behavior-bench/traces/evidence/reads.jsonl"),
                1,
            ),
        ] {
            let policy = crate::load_policy(policy).unwrap();
            let sessions = parse_trace(trace).unwrap();
            let mut timeline = Vec::new();
            for (id, s) in sessions.iter().enumerate() {
                for (index, req) in s.requests.iter().enumerate() {
                    timeline.push((req.ts_ms, id, index));
                }
            }
            timeline.sort_unstable();
            for view in View::ALL {
                let reference = replay_shared(
                    &policy,
                    &sessions,
                    view.layers,
                    view.mode,
                    ReplayOptions::default(),
                );
                for share in [false, true] {
                    let replicas: Vec<_> = (1..=3)
                        .map(|sender| {
                            let mut replica = Replay::new(
                                &policy,
                                view.layers,
                                view.mode,
                                ReplayOptions::default(),
                            );
                            if share {
                                replica
                                    .engine
                                    .enable_exchange(ExchangeConfig {
                                        key,
                                        sender,
                                        generation: 1,
                                    })
                                    .unwrap();
                            }
                            replica
                        })
                        .collect();
                    let mut outcomes = vec![SessionOutcome::default(); sessions.len()];
                    for &(time, id, index) in &timeline {
                        let origin = id % 3;
                        let node = &replicas[origin];
                        node.exchange(&sessions[id], index, &mut outcomes[id]);
                        if share {
                            let batch = node.engine.drain_exchange().unwrap();
                            assert_eq!(batch.dropped, 0);
                            for (n, peer) in replicas.iter().enumerate() {
                                if n == origin {
                                    continue;
                                }
                                peer.clock.set_ms(time);
                                for frame in &batch.frames {
                                    assert_eq!(
                                        peer.engine
                                            .apply_exchange(frame, view.mode)
                                            .unwrap()
                                            .missed,
                                        0
                                    );
                                }
                                assert!(peer.engine.drain_exchange().unwrap().frames.is_empty());
                            }
                        }
                    }
                    assert_eq!(
                        outcomes.iter().filter(|o| o.flagged).count(),
                        if share { expected } else { 0 }
                    );
                    if share {
                        assert_eq!(outcomes, reference);
                    }
                }
            }
        }
    }
}
