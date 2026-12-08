//! Replay a recorded session through the engine on the recorded timeline.
//!
//! Each session gets an engine of its own, so sessions cannot contaminate one
//! another and their timestamps need not be coordinated. The engine's clock is
//! set to each request's recorded arrival time before the request is replayed.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use friendorfoe::clock::Clock;
use friendorfoe::engine::{
    parse_query_params, Disposition, Engine, Finding, Layer, Layers, Mode, RequestView,
};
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
    /// workflow and route-transition checks, the behavioural envelope and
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
                .with(Layer::Workflow)
                .with(Layer::RouteTransition),
        }
    }
}

/// The reason reported when a session is diverted only because an earlier
/// finding shunted it. It is a consequence, not a signal of its own.
pub const STICKY_SHUNT: &str = "sticky_session_shunt";

/// What the engine made of one session in one mode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionOutcome {
    pub requests: usize,
    /// The engine would have refused or diverted at least one request.
    /// Observing: some layer produced a finding. Enforcing: a request was
    /// blocked or the session was shunted.
    pub flagged: bool,
    /// The flag was a diversion of the session, not just a refused request.
    pub diverted: bool,
    /// 1-based index of the request at which the session was first flagged.
    pub first_flag: Option<usize>,
    /// Milliseconds from the session's first request to its first flag.
    pub first_flag_elapsed_ms: Option<u64>,
    /// Every signal that fired, including envelope signals that scored below
    /// the shunt threshold and so did not flag the session.
    pub signals: BTreeSet<String>,
    /// Every signal that had fired by the time of the first flag.
    pub first_flag_signals: BTreeSet<String>,
    /// Requests the enforcing engine would not have forwarded.
    pub blocked_requests: usize,
}

/// Signals and flags gathered while replaying one request.
#[derive(Default)]
struct Step {
    signals: BTreeSet<String>,
    flagged: bool,
    diverted: bool,
    blocked: bool,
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
        self.signal(&finding.reason);
        self.flagged = true;
        self.diverted |= finding.disposition == Disposition::Divert;
    }

    /// A finding the engine enforced: the request is not forwarded.
    fn blocking(&mut self, finding: &Finding) {
        self.signal(&finding.reason);
        self.blocked = true;
        // A conflict is back-pressure on a concurrent mutation, not a detection.
        if finding.disposition != Disposition::Conflict {
            self.flagged = true;
            self.diverted |= finding.disposition == Disposition::Divert;
        }
    }
}

/// Replay `session` through a fresh engine built from `policy`.
pub fn replay_session(
    policy: &PolicyConfig,
    session: &Session,
    layers: LayerSet,
    mode: Mode,
) -> SessionOutcome {
    let clock = Arc::new(ReplayClock::default());
    let engine = Engine::with_clock(policy.clone(), Arc::new(TestCrypto), clock.clone());
    let enforcing = mode == Mode::Enforce;
    let mut outcome = SessionOutcome {
        requests: session.requests.len(),
        ..SessionOutcome::default()
    };
    let started_ms = session.requests.first().map_or(0, |r| r.ts_ms);

    for (idx, record) in session.requests.iter().enumerate() {
        clock.set_ms(record.ts_ms);
        let mut headers = session.meta.headers.clone();
        headers.extend(record.headers.iter().cloned());
        let query = parse_query_params(&record.query);
        let req = RequestView {
            method: &record.method,
            path: &record.path,
            query_params: &query,
            headers: &headers,
            body: record.req_body.as_deref().unwrap_or("").as_bytes(),
            client_ip: &session.meta.client_ip,
        };
        let mut step = Step::default();
        let mut ctx = engine.begin(&req, None, mode);

        let screening = engine.screen_layers(&ctx, &req, layers.screening());
        screening.shadow.iter().for_each(|f| step.observed(f));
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
                let score_before =
                    enforcing.then(|| engine.scorer().get_score(ctx.session_hash.as_str(), None));
                let body = record.resp_body.as_deref().unwrap_or("").as_bytes();
                let eval = engine.evaluate_response(&ctx, &req, record.status, body);
                eval.shadow.iter().for_each(|f| step.observed(f));
                if let Some(finding) = &eval.blocking {
                    step.blocking(finding);
                }
                // Response-side scoring returns a score, not a finding. The
                // signal is recovered from the amount the score rose by, which
                // the scorer fixes at 20 for a 404 sweep and 25 for an error
                // oracle. It runs before the envelope is scored.
                if let (Some(before), Some(after)) = (score_before, eval.response_score) {
                    match after - before {
                        20 => step.signal("route_sweep"),
                        25 => step.signal("error_oracle_burst"),
                        45 => {
                            step.signal("route_sweep");
                            step.signal("error_oracle_burst");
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
        outcome.signals.extend(step.signals.iter().cloned());
        if step.flagged && !outcome.flagged {
            outcome.flagged = true;
            outcome.first_flag = Some(idx + 1);
            outcome.first_flag_elapsed_ms = Some(record.ts_ms.saturating_sub(started_ms));
            // Signals accumulate: the ones seen so far are what led to the flag.
            outcome.first_flag_signals = outcome.signals.clone();
        }
    }
    outcome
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
            })
            .collect();
        Session {
            meta: SessionMeta {
                session_id: "s".to_string(),
                label: Label::Hostile,
                actor: "script".to_string(),
                declared_class: "human".to_string(),
                condition: "test".to_string(),
                task_id: "t".to_string(),
                generator: "test@1".to_string(),
                model: None,
                split: None,
                client_ip: "198.51.100.1".to_string(),
                headers: vec![("X-Client-Cert".to_string(), "CERT-AMBER-1".to_string())],
            },
            requests,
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
