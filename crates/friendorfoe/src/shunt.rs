//! Behavioral anomaly scorer and sticky per-session shunt.

mod session;
mod window;

pub(crate) use session::bind_session;
pub use session::{
    compute_bound_session_hash, compute_session_hash, verified_identity_key, SessionHash,
};
pub use window::normalize_route_template;
use window::{
    envelope_candidates, resource_key, template_from_canonical, ValidTrafficEntry, WindowStats,
};

use std::collections::{HashMap, HashSet, VecDeque};

use crate::clock::SharedClock;
use crate::horizon::{HorizonTracker, HorizonUsage};
use crate::jwt::StepUpProof;
use crate::policy::{
    BehavioralEnvelope, ClientClass, LongHorizon, PolicyConfig, PolicyPrincipal,
    MAX_STEP_UP_PROOF_MAX_AGE_SECONDS, MAX_STEP_UP_TTL_SECONDS,
};
use crate::sha256::sha256_hex;

/// Signals a verified friendly principal is never scored for, because lossy or
/// intermittent links produce them legitimately (retries, bursts of 404s).
pub const LOSSY_LINK_EXEMPT_SIGNALS: &[&str] = &["route_sweep", "retry_burst"];
pub const MAX_TRACKED_SESSIONS: usize = 10_000;
const MAX_VALID_HISTORY_PER_SESSION: usize = 256;
/// Cap on the score signals and error responses remembered per session inside
/// one scoring window, so a flood from one session costs bounded time and memory.
const MAX_EVENTS_PER_SESSION: usize = 256;
/// Cap on the distinct paths remembered per session for the workflow lookback.
const MAX_WORKFLOW_VISITS_PER_SESSION: usize = 128;

/// Active contributions to a session score. Each category retains its
/// strongest unexpired event. Custom and ungrouped signals stay additive.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EvidenceScore {
    pub additive: i32,
    pub automation: i32,
    pub collection: i32,
    pub mutations: i32,
    pub workflow: i32,
    pub authorization: i32,
    pub coordination: i32,
    pub deception: i32,
    pub(crate) reviewed: bool,
}

type Points = EvidenceScore;

impl EvidenceScore {
    fn categorized(name: &str, delta: i32, grouped: bool, independent: bool) -> Self {
        if independent {
            match name {
                "long_horizon_request_budget"
                | "long_horizon_resource_budget"
                | "long_horizon_row_budget" => {
                    return Self {
                        collection: delta,
                        ..Self::default()
                    }
                }
                "abnormal_write_ratio" => {
                    return Self {
                        mutations: delta,
                        ..Self::default()
                    }
                }
                "non_console_client" => {
                    return Self {
                        automation: delta,
                        ..Self::default()
                    }
                }
                _ => {}
            }
        }
        Self::envelope(name, delta, grouped || independent)
    }

    fn additive(delta: i32) -> Self {
        Self {
            additive: delta,
            ..Self::default()
        }
    }

    fn signal(name: &str, delta: i32, friendly: bool) -> Option<Self> {
        if friendly && LOSSY_LINK_EXEMPT_SIGNALS.contains(&name) {
            return None;
        }
        Some(Self {
            reviewed: name == SUSTAINED_ENUMERATION,
            ..Self::additive(delta)
        })
    }

    fn envelope(name: &str, delta: i32, grouped: bool) -> Self {
        if !grouped {
            return Self::additive(delta);
        }
        match name {
            "machine_tempo_burst"
            | "oversized_request_burst"
            | "llm_cadence_chain"
            | "write_without_dwell" => Self {
                automation: delta,
                ..Self::default()
            },
            "valid_cred_resource_fanout"
            | "valid_cred_route_fanout"
            | "read_template_fanout"
            | "catalog_read_burst" => Self {
                collection: delta,
                ..Self::default()
            },
            _ => Self::additive(delta),
        }
    }

    fn combine(self, other: Self) -> Self {
        Self {
            additive: self.additive.saturating_add(other.additive),
            automation: self.automation.max(other.automation),
            collection: self.collection.max(other.collection),
            mutations: self.mutations.max(other.mutations),
            workflow: self.workflow.max(other.workflow),
            authorization: self.authorization.max(other.authorization),
            coordination: self.coordination.max(other.coordination),
            deception: self.deception.max(other.deception),
            reviewed: self.reviewed || other.reviewed,
        }
    }

    pub fn total(self) -> i32 {
        self.additive
            .saturating_add(self.automation)
            .saturating_add(self.collection)
            .saturating_add(self.mutations)
            .saturating_add(self.workflow)
            .saturating_add(self.authorization)
            .saturating_add(self.coordination)
            .saturating_add(self.deception)
    }
}

type SignalQueue = VecDeque<(f64, Points)>;

/// Which ledger a detection is charged to.
///
/// The real ledger is the score and sticky shunt that enforcement acts on. The
/// shadow ledger mirrors it for traffic that is only observed, so that
/// [`BehavioralScorer::would_shunt`] names the sessions enforcement would have
/// shunted without the real ledger ever changing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Charge {
    /// Score the session and shunt it when the detection calls for it.
    Enforce,
    /// Record what enforcing would have done, in the shadow ledger only.
    Shadow,
    /// Change nothing; only work out the score the detection would lead to.
    ReportOnly,
}

impl Charge {
    fn for_enforcing(enforce_shunt: bool) -> Self {
        if enforce_shunt {
            Charge::Enforce
        } else {
            Charge::Shadow
        }
    }
}

/// Drop the signals that have left the window that starts at `cutoff`.
fn drop_expired_signals(q: &mut SignalQueue, cutoff: f64) {
    while q.front().is_some_and(|(ts, _)| *ts < cutoff) {
        q.pop_front();
    }
}

/// At capacity fold into the newest event, preserving both group maxima.
fn push_signal(q: &mut SignalQueue, ts: f64, points: Points) {
    if q.len() >= MAX_EVENTS_PER_SESSION {
        if let Some(newest) = q.back_mut() {
            *newest = (ts, newest.1.combine(points));
            return;
        }
    }
    q.push_back((ts, points));
}

fn window_points(q: Option<&SignalQueue>, cutoff: f64) -> Points {
    q.into_iter()
        .flatten()
        .filter(|(ts, _)| *ts >= cutoff)
        .fold(Points::default(), |total, (_, points)| {
            total.combine(*points)
        })
}

/// Bound a shunt map under a spray of session ids: drop the expired entries,
/// then, if it is still full, the half that expires soonest.
fn bound_shunt_map(shunted_until: &mut HashMap<String, f64>, now: f64) {
    if shunted_until.len() < MAX_TRACKED_SESSIONS {
        return;
    }
    shunted_until.retain(|_, exp| now < *exp);
    if shunted_until.len() >= MAX_TRACKED_SESSIONS {
        let mut by_exp: Vec<(String, f64)> =
            shunted_until.iter().map(|(k, &v)| (k.clone(), v)).collect();
        by_exp.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
        let drop_count = by_exp.len() / 2;
        for (k, _) in by_exp.into_iter().take(drop_count) {
            shunted_until.remove(&k);
        }
    }
}

/// Most step-up challenges kept pending for one session. Issuing another
/// drops the oldest, so a session cannot grow its record by asking.
pub const MAX_PENDING_STEP_UP_CHALLENGES: usize = 8;

/// How long past the proof lifetime a challenge stays answerable, and an
/// answered one stays remembered: room for clock skew and the round trip.
const STEP_UP_CHALLENGE_SLACK_SECONDS: f64 = 30.0;

/// A step-up the engine asked for on one high-impact action and is still
/// waiting on.
#[derive(Debug, Clone)]
struct PendingChallenge {
    id: String,
    /// Digest of the action it was issued for: method, path, query and body.
    action: String,
    expires_at: f64,
}

/// What one session has proved and been asked to prove.
#[derive(Debug, Default)]
struct SessionStepUp {
    /// Start of the low-impact grace window: the `iat` of the newest proof
    /// accepted. Counting from `iat`, not from when the proof was shown,
    /// means showing a proof again never stretches the window.
    proved_at: Option<f64>,
    /// At most [`MAX_PENDING_STEP_UP_CHALLENGES`], oldest first.
    pending: VecDeque<PendingChallenge>,
    /// Ids of challenges already answered, each with the time it can be
    /// forgotten. Same cap as `pending`.
    consumed: VecDeque<(String, f64)>,
    /// When this record was last written, for pruning.
    touched: f64,
}

impl SessionStepUp {
    fn drop_expired(&mut self, now: f64) {
        self.pending.retain(|c| now < c.expires_at);
        self.consumed.retain(|(_, until)| now < *until);
    }

    fn was_consumed(&self, challenge: &str) -> bool {
        self.consumed.iter().any(|(id, _)| id == challenge)
    }

    fn prove(&mut self, proof: &StepUpProof, now: f64) {
        let at = (proof.iat as f64).min(now);
        self.proved_at = Some(self.proved_at.map_or(at, |earlier| earlier.max(at)));
    }
}

/// Step-up state for every session of one ledger (real or shadow).
#[derive(Debug, Default)]
struct StepUpLedger {
    sessions: HashMap<String, SessionStepUp>,
    /// Challenges issued so far; part of each id, so two are never alike.
    issued: u64,
}

impl StepUpLedger {
    /// Bound the map: drop the records too old to matter to any TTL, then,
    /// if it is still full, the half written longest ago.
    fn bound(&mut self, now: f64) {
        if self.sessions.len() < MAX_TRACKED_SESSIONS {
            return;
        }
        let cutoff = now - MAX_STEP_UP_TTL_SECONDS as f64;
        self.sessions.retain(|_, state| state.touched >= cutoff);
        if self.sessions.len() >= MAX_TRACKED_SESSIONS {
            let mut by_age: Vec<(String, f64)> = self
                .sessions
                .iter()
                .map(|(k, state)| (k.clone(), state.touched))
                .collect();
            by_age.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
            let drop_count = by_age.len() / 2;
            for (k, _) in by_age.into_iter().take(drop_count) {
                self.sessions.remove(&k);
            }
        }
    }

    fn has_presence(&self, session_hash: &str, ttl_seconds: u64, now: f64) -> bool {
        let ttl = ttl_seconds.min(MAX_STEP_UP_TTL_SECONDS) as f64;
        self.sessions
            .get(session_hash)
            .and_then(|state| state.proved_at)
            .is_some_and(|proved_at| now - proved_at < ttl)
    }
}

/// One write the step-up layer has found due, with what it carries.
pub(crate) struct StepUpAttempt<'a> {
    pub session_hash: &'a str,
    pub envelope: &'a BehavioralEnvelope,
    /// Real ledger when true, shadow ledger when observing.
    pub enforce: bool,
    pub now: f64,
    /// Digest of the action, for a high-impact write; `None` for a
    /// low-impact one.
    pub action: Option<&'a str>,
    /// The proof on the request, already verified in every respect but the
    /// challenge it names.
    pub proof: Option<&'a StepUpProof>,
    /// Whether to issue a challenge when none is pending. False for a caller
    /// that cannot be prompted.
    pub issue: bool,
}

/// What became of a [`StepUpAttempt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StepUpResolution {
    /// The proof satisfied the step-up; the write goes ahead.
    Passed,
    /// Still due. `challenge` is the id a proof must name, for a high-impact
    /// action that was (or already had been) issued one.
    Held { challenge: Option<String> },
}

/// True for a caller that authenticated as a known principal of the `agent`
/// actor class: an agent that is allowed to be one.
pub(crate) fn is_authorized_agent(is_verified_friendly: bool, actor_class: &str) -> bool {
    is_verified_friendly && actor_class.trim().eq_ignore_ascii_case("agent")
}

/// True when the caller's credentials belong to a console-only role but the
/// request came from a client the ingress classed as not a browser.
fn is_non_console_client(
    envelope: &BehavioralEnvelope,
    principal: Option<&PolicyPrincipal>,
    client_class: ClientClass,
) -> bool {
    if client_class != ClientClass::NonBrowser || envelope.non_console_client_score <= 0 {
        return false;
    }
    let Some(role) = principal.map(|p| p.role.trim()).filter(|r| !r.is_empty()) else {
        return false;
    };
    envelope
        .console_only_roles
        .iter()
        .any(|console_only| console_only.trim().eq_ignore_ascii_case(role))
}

/// Bound a signal map: drop the sessions with nothing left in the window,
/// then, if it is still full, everything.
fn bound_signal_map(signals: &mut HashMap<String, SignalQueue>, cutoff: f64) {
    if signals.len() < MAX_TRACKED_SESSIONS {
        return;
    }
    signals.retain(|_, q| q.back().is_some_and(|(ts, _)| *ts >= cutoff));
    if signals.len() >= MAX_TRACKED_SESSIONS {
        signals.clear();
    }
}

/// A route a session reached on valid traffic, kept for the workflow lookback.
#[derive(Debug, Clone)]
struct WorkflowVisit {
    ts: f64,
    canon_path_lower: String,
    route_template_lower: String,
}

/// True when a visited route satisfies one of `prereqs`: the exact path, a
/// path below it, or its route template.
fn satisfies_prerequisite(
    prereqs: &[String],
    canon_path_lower: &str,
    route_template_lower: &str,
) -> bool {
    prereqs.iter().any(|req_route| {
        canon_path_lower == req_route
            || canon_path_lower.starts_with(&format!("{}/", req_route))
            || route_template_lower == req_route
    })
}

/// Every long-window budget the principal is currently over, with its score.
fn long_horizon_candidates(usage: &HorizonUsage, rules: &LongHorizon) -> Vec<(&'static str, i32)> {
    let mut candidates = Vec::new();
    if rules.max_distinct_resources > 0 && usage.distinct_resources > rules.max_distinct_resources {
        candidates.push(("long_horizon_resource_budget", rules.score));
    }
    if rules.max_requests > 0 && usage.requests > rules.max_requests as u64 {
        candidates.push(("long_horizon_request_budget", rules.score));
    }
    if rules.max_response_rows > 0 && usage.response_rows > rules.max_response_rows as u64 {
        candidates.push(("long_horizon_row_budget", rules.score));
    }
    candidates
}

/// Signal an off-path review raises for a principal whose requests keep
/// reaching for resources it has not touched before.
pub const SUSTAINED_ENUMERATION: &str = "sustained_enumeration";

/// One principal's long-window record, as an off-path review judged it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionReview {
    pub principal_id: String,
    /// The session the principal was last seen under, which is what a
    /// diversion applies to.
    pub session_hash: String,
    pub window_seconds: u64,
    pub usage: HorizonUsage,
    /// What the review found. Empty when the record looks ordinary.
    pub findings: Vec<&'static str>,
    /// The session's score after the review.
    pub score: i32,
    /// True when the session is diverted, by this review or already.
    pub diverted: bool,
}

/// Result of evaluating a syntactically clean `200 OK` request against a policy's `BehavioralEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidTrafficVerdict {
    /// Newly fired signals and their weights. When grouping is enabled
    /// these are incremental contributions, including zero for a signal
    /// covered by a stronger active one.
    pub triggered_signals: Vec<(&'static str, i32)>,
    pub score: i32,
    pub shunted: bool,
    pub would_shunt: bool,
}

/// Who a behavioural check is being run for.
#[derive(Debug, Clone, Copy)]
pub struct Caller<'a> {
    /// Key the caller's history is tracked under.
    pub session_hash: &'a str,
    /// The authenticated principal, if any. Selects role-specific rules.
    pub principal: Option<&'a PolicyPrincipal>,
    /// Actor class (`"human"`, `"agent"`, `"telemetry"`, or a policy-defined one).
    pub actor_class: &'a str,
    /// True when the caller authenticated as a known principal.
    pub is_verified_friendly: bool,
}

/// One successful request, as the behavioural envelope sees it.
#[derive(Debug, Clone, Copy)]
pub struct TrafficStep<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query_params: &'a [(String, String)],
    /// Rows in the response, counted against the long-window row budget.
    pub response_rows: usize,
}

/// 30-second sliding-window behavioral scorer with sticky shunting (TTL 900s).
///
/// It keeps two ledgers. The real one ([`BehavioralScorer::get_score`],
/// [`BehavioralScorer::is_shunted`]) is what enforcement acts on. The shadow one
/// ([`BehavioralScorer::shadow_score`], [`BehavioralScorer::would_shunt`])
/// records what enforcement would have done for traffic that is only observed,
/// and never feeds back into the real one.
#[derive(Debug)]
pub struct BehavioralScorer {
    pub(crate) exchange: Option<std::sync::Arc<crate::exchange::Exchange>>,
    pub window_seconds: f64,
    pub shunt_threshold: i32,
    pub shunt_ttl: f64,
    pub route_sweep_window: f64,
    pub route_sweep_threshold: usize,
    pub error_oracle_threshold: usize,
    /// Distinct paths that may answer `404` to one session inside
    /// `unknown_id_window` before `unknown_id_guessing` shunts it. 0 is off.
    /// The engine sets both from the policy's envelope before each response.
    pub unknown_id_threshold: usize,
    pub unknown_id_window: f64,

    signals: HashMap<String, SignalQueue>,
    shunted_until: HashMap<String, f64>,
    /// Shadow ledger: the signals and shunts that observed-only traffic would
    /// have earned. Bounded and pruned exactly like the real pair above.
    shadow_signals: HashMap<String, SignalQueue>,
    shadow_shunted_until: HashMap<String, f64>,
    /// Routes each session reached, kept for `workflow_lookback_seconds`.
    /// Filled only while an envelope sets a lookback.
    workflow_visits: HashMap<String, VecDeque<WorkflowVisit>>,
    /// Longest workflow lookback seen, in seconds: how long a session's visits
    /// can still matter.
    workflow_retention: f64,
    error_payloads: HashMap<String, VecDeque<(f64, String)>>,
    not_found_hits: HashMap<String, VecDeque<(f64, String)>>,
    /// Distinct paths that answered `404`, for `unknown_id_guessing`. Filled
    /// only while `unknown_id_threshold` is set.
    unknown_id_paths: HashMap<String, VecDeque<(f64, String)>>,
    valid_history: HashMap<String, VecDeque<ValidTrafficEntry>>,
    fired_envelope_signals: HashMap<String, HashMap<String, f64>>,
    last_route: HashMap<String, (f64, String, String)>,
    /// Presence proofs accepted and challenges pending, per session. Bounded
    /// like the shunt maps and never kept past [`MAX_STEP_UP_TTL_SECONDS`].
    step_up: StepUpLedger,
    /// The same for observed-only traffic, so observing previews enforcing
    /// without a proof shown to one ever counting for the other.
    shadow_step_up: StepUpLedger,
    token_call_counts: HashMap<String, usize>,
    token_call_order: VecDeque<String>,
    horizon: HorizonTracker,
    clock: SharedClock,
}

impl Default for BehavioralScorer {
    fn default() -> Self {
        Self::new()
    }
}

impl BehavioralScorer {
    pub fn new() -> Self {
        Self::with_clock(SharedClock::default())
    }

    /// Scorer whose `now: None` arguments resolve against `clock`.
    pub fn with_clock(clock: SharedClock) -> Self {
        Self {
            clock,
            exchange: None,
            window_seconds: 30.0,
            shunt_threshold: 60,
            shunt_ttl: 900.0,
            route_sweep_window: 10.0,
            route_sweep_threshold: 6,
            error_oracle_threshold: 3,
            unknown_id_threshold: 0,
            unknown_id_window: 300.0,
            signals: HashMap::new(),
            shunted_until: HashMap::new(),
            shadow_signals: HashMap::new(),
            shadow_shunted_until: HashMap::new(),
            workflow_visits: HashMap::new(),
            workflow_retention: 0.0,
            error_payloads: HashMap::new(),
            not_found_hits: HashMap::new(),
            unknown_id_paths: HashMap::new(),
            valid_history: HashMap::new(),
            fired_envelope_signals: HashMap::new(),
            last_route: HashMap::new(),
            step_up: StepUpLedger::default(),
            shadow_step_up: StepUpLedger::default(),
            token_call_counts: HashMap::new(),
            token_call_order: VecDeque::new(),
            horizon: HorizonTracker::new(),
        }
    }

    fn prune_stale_sessions_if_needed(&mut self, now: f64) {
        let signal_cutoff = now - self.window_seconds;
        bound_signal_map(&mut self.signals, signal_cutoff);
        bound_signal_map(&mut self.shadow_signals, signal_cutoff);
        bound_shunt_map(&mut self.shunted_until, now);
        bound_shunt_map(&mut self.shadow_shunted_until, now);
        self.step_up.bound(now);
        self.shadow_step_up.bound(now);
        if self.workflow_visits.len() >= MAX_TRACKED_SESSIONS {
            let cutoff = now - self.workflow_retention;
            self.workflow_visits
                .retain(|_, q| q.back().is_some_and(|v| v.ts >= cutoff));
            if self.workflow_visits.len() >= MAX_TRACKED_SESSIONS {
                self.workflow_visits.clear();
            }
        }
        if self.error_payloads.len() >= MAX_TRACKED_SESSIONS {
            let cutoff = now - self.window_seconds;
            self.error_payloads
                .retain(|_, q| q.back().is_some_and(|(ts, _)| *ts >= cutoff));
        }
        if self.not_found_hits.len() >= MAX_TRACKED_SESSIONS {
            let cutoff = now - self.route_sweep_window;
            self.not_found_hits
                .retain(|_, q| q.back().is_some_and(|(ts, _)| *ts >= cutoff));
        }
        if self.unknown_id_paths.len() >= MAX_TRACKED_SESSIONS {
            let cutoff = now - self.unknown_id_window;
            self.unknown_id_paths
                .retain(|_, q| q.back().is_some_and(|(ts, _)| *ts >= cutoff));
            if self.unknown_id_paths.len() >= MAX_TRACKED_SESSIONS {
                self.unknown_id_paths.clear();
            }
        }
        if self.valid_history.len() >= MAX_TRACKED_SESSIONS {
            let cutoff = now - self.window_seconds;
            self.valid_history
                .retain(|_, q| q.back().is_some_and(|e| e.ts >= cutoff));
            if self.valid_history.len() >= MAX_TRACKED_SESSIONS {
                self.valid_history.clear();
            }
        }
        if self.fired_envelope_signals.len() >= MAX_TRACKED_SESSIONS {
            let cutoff = now - self.window_seconds;
            self.fired_envelope_signals.retain(|_, m| {
                m.retain(|_, ts| *ts >= cutoff);
                !m.is_empty()
            });
        }
        if self.last_route.len() >= MAX_TRACKED_SESSIONS {
            let cutoff = now - self.shunt_ttl;
            self.last_route.retain(|_, (ts, _, _)| *ts >= cutoff);
            if self.last_route.len() >= MAX_TRACKED_SESSIONS {
                self.last_route.clear();
            }
        }
    }

    /// Increment and enforce per-token JWT `max_calls` capability budget.
    /// Tracked by `jti` (or verified token signature SHA-256 hash), bounded FIFO at
    /// `MAX_TRACKED_SESSIONS`. Returns `Ok(new_count)` while within budget (`new_count <= max_calls`),
    /// or `Err(current_count)` once the budget is exhausted.
    pub fn check_and_increment_token_calls(
        &mut self,
        token_id: &str,
        max_calls: usize,
    ) -> Result<usize, usize> {
        let current = self.token_call_counts.get(token_id).copied().unwrap_or(0);
        if current >= max_calls {
            return Err(current);
        }
        if !self.token_call_counts.contains_key(token_id) {
            if self.token_call_counts.len() >= MAX_TRACKED_SESSIONS {
                if let Some(oldest) = self.token_call_order.pop_front() {
                    self.token_call_counts.remove(&oldest);
                }
            }
            self.token_call_order.push_back(token_id.to_string());
        }
        let next = current + 1;
        self.token_call_counts.insert(token_id.to_string(), next);
        Ok(next)
    }

    /// Record the most recent clean route visited by `session_hash` so `check_route_transition`
    /// can validate subsequent route edges even when `behavioral_envelope` is disabled.
    pub fn record_last_route(&mut self, session_hash: &str, path: &str, now: Option<f64>) {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.prune_stale_sessions_if_needed(ts);
        let canon = PolicyConfig::canonicalize_route_path(path);
        let canon_lower = canon.to_ascii_lowercase();
        let template_lower = template_from_canonical(&canon_lower);
        self.last_route
            .insert(session_hash.to_string(), (ts, canon_lower, template_lower));
    }

    /// Pre-forward per-role route-transition graph check.
    ///
    /// When `policy.role_allowed_transitions` defines allowed next routes for `(role, last_route)`
    /// (falling back to `(actor_class, last_route)` when `role` has no graph entry) and `path` is
    /// neither a self-transition nor in the allowed list, returns
    /// `Some((from_route, allowed_nexts, projected_score))`.
    /// When `enforce_shunt` is true, records `route_transition_violation` (+60) and shunts the
    /// session. When it is false the same is recorded in the shadow ledger instead (see
    /// [`BehavioralScorer::would_shunt`]) and the real score and shunt are left alone.
    pub fn check_route_transition(
        &mut self,
        caller: &Caller<'_>,
        path: &str,
        policy: &PolicyConfig,
        enforce_shunt: bool,
        now: Option<f64>,
    ) -> Option<(String, Vec<String>, i32)> {
        self.check_route_transition_charged(
            caller,
            path,
            policy,
            Charge::for_enforcing(enforce_shunt),
            now,
        )
    }

    /// As [`BehavioralScorer::check_route_transition`], naming the ledger the
    /// violation is charged to.
    pub fn check_route_transition_charged(
        &mut self,
        caller: &Caller<'_>,
        path: &str,
        policy: &PolicyConfig,
        charge: Charge,
        now: Option<f64>,
    ) -> Option<(String, Vec<String>, i32)> {
        let Caller {
            session_hash,
            principal,
            actor_class,
            is_verified_friendly,
        } = *caller;
        if policy.role_allowed_transitions.is_empty() {
            return None;
        }
        let (_, last_canon, last_template) = self.last_route.get(session_hash)?.clone();

        let role_str = principal.map(|p| p.role.trim()).filter(|r| !r.is_empty());

        let allowed_nexts = role_str
            .and_then(|role| {
                policy
                    .allowed_transitions_for(role, &last_template)
                    .or_else(|| policy.allowed_transitions_for(role, &last_canon))
            })
            .or_else(|| {
                policy
                    .allowed_transitions_for(actor_class, &last_template)
                    .or_else(|| policy.allowed_transitions_for(actor_class, &last_canon))
            })?;

        let next_canon = PolicyConfig::canonicalize_route_path(path).to_ascii_lowercase();
        let next_template = normalize_route_template(&next_canon).to_ascii_lowercase();

        // Self-transitions (retries / polling the same route or route template) are always allowed
        if next_template == last_template || next_canon == last_canon {
            return None;
        }

        let is_allowed = allowed_nexts.iter().any(|entry| {
            entry == "*"
                || next_template == *entry
                || next_canon == *entry
                || (entry != "/" && next_canon.starts_with(&format!("{}/", entry)))
        });
        if is_allowed {
            return None;
        }

        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        let score = if policy.independent_evidence {
            self.charge_evidence(
                session_hash,
                Points {
                    workflow: 60,
                    ..Default::default()
                },
                true,
                charge,
                ts,
            )
        } else {
            self.charge(
                session_hash,
                "route_transition_violation",
                60,
                is_verified_friendly,
                true,
                charge,
                ts,
            )
        };

        Some((last_template, allowed_nexts.to_vec(), score))
    }

    fn prune_signals(&mut self, session_hash: &str, now: f64) -> &mut SignalQueue {
        self.prune_stale_sessions_if_needed(now);
        let cutoff = now - self.window_seconds;
        let q = self.signals.entry(session_hash.to_string()).or_default();
        drop_expired_signals(q, cutoff);
        q
    }

    pub fn get_score(&mut self, session_hash: &str, now: Option<f64>) -> i32 {
        // A lookup alone (for example on an approval route) should never
        // allocate a new session.
        if !self.signals.contains_key(session_hash) {
            return 0;
        }
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        let q = self.prune_signals(session_hash, ts);
        q.iter()
            .fold(Points::default(), |sum, (_, p)| sum.combine(*p))
            .total()
    }

    pub fn force_shunt(&mut self, session_hash: &str, now: Option<f64>) {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.prune_stale_sessions_if_needed(ts);
        self.shunted_until
            .insert(session_hash.to_string(), ts + self.shunt_ttl);
        if let Some(exchange) = &self.exchange {
            exchange.score(
                true,
                ts,
                session_hash,
                Points::default(),
                ts + self.shunt_ttl,
            );
        }
    }

    pub fn is_shunted(&mut self, session_hash: &str, now: Option<f64>) -> bool {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        if let Some(&expiry) = self.shunted_until.get(session_hash) {
            if ts >= expiry {
                self.shunted_until.remove(session_hash);
                false
            } else {
                true
            }
        } else {
            false
        }
    }

    pub fn active_shunt_count(&mut self, now: Option<f64>) -> usize {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.shunted_until.retain(|_, exp| ts < *exp);
        self.shunted_until.len()
    }

    pub fn record_signal(
        &mut self,
        session_hash: &str,
        signal_name: &str,
        delta: i32,
        is_verified_friendly: bool,
        now: Option<f64>,
    ) -> i32 {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.record_points(
            session_hash,
            Points::signal(signal_name, delta, is_verified_friendly),
            true,
            ts,
        )
    }

    /// Read the active score without extending the session. Shadow evaluation
    /// combines the real and observed events before taking category maxima.
    pub fn evidence(&self, id: &str, shadow: bool, now: Option<f64>) -> EvidenceScore {
        let cutoff = now.unwrap_or_else(|| self.clock.now_unix_secs()) - self.window_seconds;
        let real = window_points(self.signals.get(id), cutoff);
        if shadow {
            real.combine(window_points(self.shadow_signals.get(id), cutoff))
        } else {
            real
        }
    }

    pub(crate) fn charge_evidence(
        &mut self,
        id: &str,
        points: EvidenceScore,
        force: bool,
        charge: Charge,
        ts: f64,
    ) -> i32 {
        if charge == Charge::ReportOnly {
            return self.evidence(id, true, Some(ts)).combine(points).total();
        }
        let enforce = charge == Charge::Enforce;
        let score = self.record_points(id, Some(points), enforce, ts);
        if force {
            if enforce {
                self.force_shunt(id, Some(ts));
            } else {
                self.force_shadow_shunt(id, Some(ts));
            }
        }
        score
    }

    /// Real and shadow scores use the same grouping and expiry rules. A
    /// shadow read combines both ledgers before taking either maximum.
    fn record_points(
        &mut self,
        session_hash: &str,
        points: Option<Points>,
        enforce: bool,
        ts: f64,
    ) -> i32 {
        self.prune_stale_sessions_if_needed(ts);
        let cutoff = ts - self.window_seconds;
        let ledger = if enforce {
            &mut self.signals
        } else {
            &mut self.shadow_signals
        };
        if let Some(points) = points {
            let q = ledger.entry(session_hash.to_string()).or_default();
            drop_expired_signals(q, cutoff);
            push_signal(q, ts, points);
        }
        let total = if enforce {
            window_points(self.signals.get(session_hash), cutoff).total()
        } else {
            self.shadow_score(session_hash, Some(ts))
        };
        if points.is_some() && total >= self.shunt_threshold {
            let shunts = if enforce {
                &mut self.shunted_until
            } else {
                &mut self.shadow_shunted_until
            };
            shunts.insert(session_hash.to_string(), ts + self.shunt_ttl);
        }
        if let (Some(exchange), Some(points)) = (&self.exchange, points) {
            let until = if total >= self.shunt_threshold {
                ts + self.shunt_ttl
            } else {
                0.
            };
            exchange.score(enforce, ts, session_hash, points, until);
        }
        total
    }

    // Imported points retain their original time. Insert in timestamp order
    // for expiry and never rebroadcast a received event.
    pub(crate) fn merge_remote(
        &mut self,
        id: String,
        points: EvidenceScore,
        until: f64,
        enforce: bool,
        at: f64,
        now: f64,
    ) {
        self.prune_stale_sessions_if_needed(now);
        let cutoff = now - self.window_seconds;
        let mut expiry = until.min(at + self.shunt_ttl);
        if at >= cutoff && points != Points::default() {
            let ledger = if enforce {
                &mut self.signals
            } else {
                &mut self.shadow_signals
            };
            let q = ledger.entry(id.clone()).or_default();
            drop_expired_signals(q, cutoff);
            let index = q.partition_point(|(t, _)| *t <= at);
            // Do not grow a full queue or make a delayed event look new.
            if q.len() < MAX_EVENTS_PER_SESSION {
                q.insert(index, (at, points));
            } else if index > 0 {
                q.pop_front();
                q.insert(index - 1, (at, points));
            }
            let latest = q.back().map_or(at, |(t, _)| *t);
            if until == 0.
                && self.evidence(&id, !enforce, Some(now)).total() >= self.shunt_threshold
            {
                // The threshold was reached by the combination. Do not use
                // receipt time as the start of a new diversion.
                expiry = latest + self.shunt_ttl;
            }
        }
        if expiry > now {
            let shunts = if enforce {
                &mut self.shunted_until
            } else {
                &mut self.shadow_shunted_until
            };
            let end = shunts.entry(id).or_default();
            *end = end.max(expiry);
        }
    }

    /// As [`BehavioralScorer::record_signal`], for traffic that is only observed.
    ///
    /// The signal goes into the shadow ledger and the real score and shunt are
    /// untouched. Returns the score enforcement would have reached: the real
    /// score plus everything in the shadow ledger. Once that reaches
    /// `shunt_threshold` the session is [`BehavioralScorer::would_shunt`] for
    /// `shunt_ttl`, as a real shunt would last. The friendly exemption is the same.
    pub fn record_shadow_signal(
        &mut self,
        session_hash: &str,
        signal_name: &str,
        delta: i32,
        is_verified_friendly: bool,
        now: Option<f64>,
    ) -> i32 {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.record_points(
            session_hash,
            Points::signal(signal_name, delta, is_verified_friendly),
            false,
            ts,
        )
    }

    /// Mark the session as one enforcement would have shunted, for `shunt_ttl`.
    /// The real shunt state is untouched.
    pub fn force_shadow_shunt(&mut self, session_hash: &str, now: Option<f64>) {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.prune_stale_sessions_if_needed(ts);
        self.shadow_shunted_until
            .insert(session_hash.to_string(), ts + self.shunt_ttl);
        if let Some(exchange) = &self.exchange {
            exchange.score(
                false,
                ts,
                session_hash,
                Points::default(),
                ts + self.shunt_ttl,
            );
        }
    }

    /// The score enforcement would have reached for this session: the real
    /// and observed-only signals combined before applying group maxima. Equal to
    /// [`BehavioralScorer::get_score`] for a session that was never observed.
    pub fn shadow_score(&self, session_hash: &str, now: Option<f64>) -> i32 {
        self.evidence(session_hash, true, now).total()
    }

    /// True while enforcement would be diverting this session: it is really
    /// shunted, or observed-only traffic took it over `shunt_threshold` (or
    /// tripped a detection that shunts outright) less than `shunt_ttl` ago.
    pub fn would_shunt(&self, session_hash: &str, now: Option<f64>) -> bool {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        let live = |map: &HashMap<String, f64>| map.get(session_hash).is_some_and(|exp| ts < *exp);
        live(&self.shunted_until) || live(&self.shadow_shunted_until)
    }

    /// Number of sessions [`BehavioralScorer::would_shunt`] is true for only
    /// because of observed traffic. Really shunted sessions are counted by
    /// [`BehavioralScorer::active_shunt_count`].
    pub fn active_shadow_shunt_count(&mut self, now: Option<f64>) -> usize {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.shadow_shunted_until.retain(|_, exp| ts < *exp);
        self.shadow_shunted_until
            .keys()
            .filter(|k| !self.shunted_until.get(*k).is_some_and(|exp| ts < *exp))
            .count()
    }

    /// True while the session's low-impact writes are covered by a verified
    /// step-up proof: one whose `iat` is less than `ttl_seconds` ago (capped
    /// at [`MAX_STEP_UP_TTL_SECONDS`]). Reads the real ledger. A high-impact
    /// write is never covered by this.
    pub fn has_user_presence(
        &self,
        session_hash: &str,
        ttl_seconds: u64,
        now: Option<f64>,
    ) -> bool {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.step_up.has_presence(session_hash, ttl_seconds, ts)
    }

    /// Whether a write from this session should be held for a step-up:
    /// `Some(score)` when `envelope.step_up_threshold` is set, the session's
    /// score has reached it and the session is not shunted (a shunted session
    /// is diverted instead). A low-impact write is also let through while a
    /// verified proof covers the session ([`Self::has_user_presence`]); a
    /// `high_impact` one never is, because each needs a proof of its own.
    ///
    /// With `enforce_shunt` the real score, shunt and proofs decide; without
    /// it the shadow ones do ([`BehavioralScorer::shadow_score`],
    /// [`BehavioralScorer::would_shunt`]), so observing previews enforcing.
    /// Nothing is recorded either way. The caller decides that the request is
    /// a write and that the sender is not an authorized agent.
    pub fn step_up_due(
        &mut self,
        session_hash: &str,
        envelope: &BehavioralEnvelope,
        enforce_shunt: bool,
        high_impact: bool,
        now: Option<f64>,
    ) -> Option<i32> {
        if !envelope.enabled || envelope.step_up_threshold <= 0 {
            return None;
        }
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        let (score, shunted) = if enforce_shunt {
            (
                self.get_score(session_hash, Some(ts)),
                self.is_shunted(session_hash, Some(ts)),
            )
        } else {
            (
                self.shadow_score(session_hash, Some(ts)),
                self.would_shunt(session_hash, Some(ts)),
            )
        };
        if score < envelope.step_up_threshold || shunted {
            return None;
        }
        let ledger = if enforce_shunt {
            &self.step_up
        } else {
            &self.shadow_step_up
        };
        let covered =
            !high_impact && ledger.has_presence(session_hash, envelope.step_up_ttl_seconds, ts);
        (!covered).then_some(score)
    }

    /// Whether a write to an approval route should be held: always, unless
    /// the session is shunted (it is diverted instead). Returns the session's
    /// score. Unlike [`Self::step_up_due`] no threshold and no grace window
    /// applies: see [`BehavioralEnvelope::approval_routes`].
    pub fn approval_due(
        &mut self,
        session_hash: &str,
        enforce_shunt: bool,
        now: Option<f64>,
    ) -> Option<i32> {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        let (score, shunted) = if enforce_shunt {
            (
                self.get_score(session_hash, Some(ts)),
                self.is_shunted(session_hash, Some(ts)),
            )
        } else {
            (
                self.shadow_score(session_hash, Some(ts)),
                self.would_shunt(session_hash, Some(ts)),
            )
        };
        (!shunted).then_some(score)
    }

    /// Settle a write that [`Self::step_up_due`] found due.
    ///
    /// Low-impact: any verified proof passes and starts the grace window,
    /// except one that names a challenge already answered. A spent proof
    /// buys nothing more.
    ///
    /// High-impact: the proof must name the challenge pending for exactly
    /// this action. Passing consumes the challenge, so the same proof shown
    /// again finds nothing to answer and the write is held under a new one:
    /// a replay cannot run the action twice. Otherwise the pending challenge
    /// for the action is returned, or a new one issued, so resending a paused
    /// action does not mint challenges without bound.
    pub(crate) fn resolve_step_up(&mut self, attempt: StepUpAttempt<'_>) -> StepUpResolution {
        let StepUpAttempt {
            session_hash,
            envelope,
            enforce,
            now,
            action,
            proof,
            issue,
        } = attempt;
        const HELD: StepUpResolution = StepUpResolution::Held { challenge: None };
        self.prune_stale_sessions_if_needed(now);
        let ledger = if enforce {
            &mut self.step_up
        } else {
            &mut self.shadow_step_up
        };
        // A write that brings nothing and is owed nothing leaves no record.
        let writes = proof.is_some() || (action.is_some() && issue);
        if !writes && !ledger.sessions.contains_key(session_hash) {
            return HELD;
        }
        let state = ledger.sessions.entry(session_hash.to_string()).or_default();
        state.drop_expired(now);

        let Some(action) = action else {
            let Some(proof) = proof else {
                return HELD;
            };
            let spent = proof
                .challenge
                .as_deref()
                .is_some_and(|id| state.was_consumed(id));
            if spent {
                return HELD;
            }
            state.touched = now;
            state.prove(proof, now);
            return StepUpResolution::Passed;
        };

        let pending_at = state.pending.iter().position(|c| c.action == action);
        if let (Some(at), Some(proof)) = (pending_at, proof) {
            if proof.challenge.as_deref() == Some(state.pending[at].id.as_str()) {
                if let Some(answered) = state.pending.remove(at) {
                    if state.consumed.len() >= MAX_PENDING_STEP_UP_CHALLENGES {
                        state.consumed.pop_front();
                    }
                    let forget_at = proof.exp as f64 + STEP_UP_CHALLENGE_SLACK_SECONDS;
                    state.consumed.push_back((answered.id, forget_at));
                }
                state.touched = now;
                // The person was verifiably present for this action, so the
                // proof also starts the low-impact grace window.
                state.prove(proof, now);
                return StepUpResolution::Passed;
            }
        }
        if let Some(at) = pending_at {
            return StepUpResolution::Held {
                challenge: Some(state.pending[at].id.clone()),
            };
        }
        if !issue {
            return HELD;
        }
        ledger.issued = ledger.issued.wrapping_add(1);
        let id = sha256_hex(
            format!(
                "friendorfoe-step-up-challenge\n{session_hash}\n{action}\n{:.3}\n{}",
                now, ledger.issued
            )
            .as_bytes(),
        );
        if state.pending.len() >= MAX_PENDING_STEP_UP_CHALLENGES {
            state.pending.pop_front();
        }
        let max_age = envelope
            .step_up_proof_max_age_seconds
            .min(MAX_STEP_UP_PROOF_MAX_AGE_SECONDS) as f64;
        state.pending.push_back(PendingChallenge {
            id: id.clone(),
            action: action.to_string(),
            expires_at: now + max_age + STEP_UP_CHALLENGE_SLACK_SECONDS,
        });
        state.touched = now;
        StepUpResolution::Held {
            challenge: Some(id),
        }
    }

    /// Apply one detection to the ledger `charge` names and return the score
    /// that results. `shunt` marks a detection that shunts whatever the score.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn charge(
        &mut self,
        session_hash: &str,
        signal_name: &str,
        delta: i32,
        is_verified_friendly: bool,
        shunt: bool,
        charge: Charge,
        ts: f64,
    ) -> i32 {
        match charge {
            Charge::Enforce => {
                let score = self.record_signal(
                    session_hash,
                    signal_name,
                    delta,
                    is_verified_friendly,
                    Some(ts),
                );
                if shunt {
                    self.force_shunt(session_hash, Some(ts));
                }
                score
            }
            Charge::Shadow => {
                let score = self.record_shadow_signal(
                    session_hash,
                    signal_name,
                    delta,
                    is_verified_friendly,
                    Some(ts),
                );
                if shunt {
                    self.force_shadow_shunt(session_hash, Some(ts));
                }
                score
            }
            Charge::ReportOnly => self
                .shadow_score(session_hash, Some(ts))
                .saturating_add(delta),
        }
    }

    pub fn record_response(
        &mut self,
        session_hash: &str,
        path: &str,
        status_code: u16,
        payload_sig: &str,
        is_verified_friendly: bool,
        now: Option<f64>,
    ) -> i32 {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.score_response(
            session_hash,
            path,
            status_code,
            payload_sig,
            is_verified_friendly,
            Charge::Enforce,
            ts,
        );
        self.get_score(session_hash, Some(ts))
    }

    /// As [`BehavioralScorer::record_response`], for a response that is only
    /// observed: `error_oracle_burst` and `route_sweep` are detected the same
    /// way but charged to the shadow ledger, so the real score and shunt do
    /// not change. `triggered_signals` lists the ones that scored, `score` is
    /// [`BehavioralScorer::shadow_score`] and `would_shunt` is
    /// [`BehavioralScorer::would_shunt`]; `shunted` is always false.
    pub fn observe_response(
        &mut self,
        session_hash: &str,
        path: &str,
        status_code: u16,
        payload_sig: &str,
        is_verified_friendly: bool,
        now: Option<f64>,
    ) -> ValidTrafficVerdict {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        let triggered_signals = self.score_response(
            session_hash,
            path,
            status_code,
            payload_sig,
            is_verified_friendly,
            Charge::Shadow,
            ts,
        );
        ValidTrafficVerdict {
            triggered_signals,
            score: self.shadow_score(session_hash, Some(ts)),
            shunted: false,
            would_shunt: self.would_shunt(session_hash, Some(ts)),
        }
    }

    /// Response-side detection shared by the enforcing and observing paths.
    /// Returns the signals that scored (a friendly-exempt one does not).
    #[allow(clippy::too_many_arguments)]
    fn score_response(
        &mut self,
        session_hash: &str,
        path: &str,
        status_code: u16,
        payload_sig: &str,
        is_verified_friendly: bool,
        charge: Charge,
        ts: f64,
    ) -> Vec<(&'static str, i32)> {
        let mut fired: Vec<(&'static str, i32)> = Vec::new();

        // 1. Distinct-payload 4xx/5xx error-oracle bursts (excluding 404, which is handled
        //    by the lossy-link-aware route_sweep below so verified friendly 404 bursts never false-shunt).
        if status_code >= 400 && status_code != 404 {
            let cutoff = ts - self.window_seconds;
            let trigger = {
                let err_q = self
                    .error_payloads
                    .entry(session_hash.to_string())
                    .or_default();
                while let Some((t, _)) = err_q.front() {
                    if *t < cutoff {
                        err_q.pop_front();
                    } else {
                        break;
                    }
                }
                let existing: HashSet<&str> = err_q.iter().map(|(_, s)| s.as_str()).collect();
                let is_new = !existing.contains(payload_sig);
                let distinct = existing.len() + if is_new { 1 } else { 0 };
                if err_q.len() >= MAX_EVENTS_PER_SESSION {
                    err_q.pop_front();
                }
                err_q.push_back((ts, payload_sig.to_string()));
                is_new && distinct >= self.error_oracle_threshold
            };
            if trigger {
                fired.push(("error_oracle_burst", 25));
            }
        }

        // 2. 404 route sweeps (>=6 in 10s -> +20; exempt for verified friendly principals)
        if status_code == 404 {
            let cutoff = ts - self.route_sweep_window;
            let trigger = {
                let nf_q = self
                    .not_found_hits
                    .entry(session_hash.to_string())
                    .or_default();
                while let Some((t, _)) = nf_q.front() {
                    if *t < cutoff {
                        nf_q.pop_front();
                    } else {
                        break;
                    }
                }
                nf_q.push_back((ts, path.to_string()));
                if nf_q.len() >= self.route_sweep_threshold {
                    nf_q.clear();
                    true
                } else {
                    false
                }
            };
            if trigger {
                fired.push(("route_sweep", 20));
            }
        }

        // 3. Identifier guessing: more distinct 404 paths than the policy allows.
        //    A retry repeats a path and adds nothing, so a lossy link does not
        //    trip it, and it is not exempt for verified principals: a stolen
        //    credential is one.
        let mut guessing = false;
        if status_code == 404 && self.unknown_id_threshold > 0 {
            let cutoff = ts - self.unknown_id_window;
            let seen = self
                .unknown_id_paths
                .entry(session_hash.to_string())
                .or_default();
            while seen.front().is_some_and(|(t, _)| *t < cutoff) {
                seen.pop_front();
            }
            let path_key = path.to_ascii_lowercase();
            if !seen.iter().any(|(_, p)| *p == path_key) {
                if seen.len() >= MAX_EVENTS_PER_SESSION {
                    seen.pop_front();
                }
                seen.push_back((ts, path_key));
            }
            if seen.len() > self.unknown_id_threshold {
                seen.clear();
                guessing = true;
                fired.push(("unknown_id_guessing", self.shunt_threshold));
            }
        }

        for (signal_name, delta) in &fired {
            self.charge(
                session_hash,
                signal_name,
                *delta,
                is_verified_friendly,
                guessing && *signal_name == "unknown_id_guessing",
                charge,
                ts,
            );
        }
        fired.retain(|(signal_name, _)| {
            !(is_verified_friendly && LOSSY_LINK_EXEMPT_SIGNALS.contains(signal_name))
        });
        fired
    }

    /// Pre-forward workflow state-machine check.
    ///
    /// If `policy` declares role-specific or global `workflow_prerequisites` for `path`,
    /// verify that this session has already executed at least one prerequisite route recently
    /// enough: within `envelope.workflow_lookback_seconds`, or within `envelope.window_seconds`
    /// when no lookback is set. Returns `Some((missing_prereqs, projected_score))` on violation.
    /// When `enforce_shunt` is true (Level 1+), records `workflow_sequence_violation` (+60)
    /// and shunts the session before the out-of-sequence command reaches Primary.
    /// When it is false the same is recorded in the shadow ledger instead (see
    /// [`BehavioralScorer::would_shunt`]) and the real score and shunt are left alone.
    ///
    /// A lookback longer than the window is served from the routes
    /// [`BehavioralScorer::evaluate_valid_traffic`] saw while it was given an envelope
    /// with the same lookback.
    pub fn check_workflow_prerequisite(
        &mut self,
        caller: &Caller<'_>,
        path: &str,
        policy: &PolicyConfig,
        enforce_shunt: bool,
        now: Option<f64>,
    ) -> Option<(Vec<String>, i32)> {
        self.check_workflow_prerequisite_charged(
            caller,
            path,
            policy,
            Charge::for_enforcing(enforce_shunt),
            now,
        )
    }

    /// As [`BehavioralScorer::check_workflow_prerequisite`], naming the ledger
    /// the violation is charged to.
    pub fn check_workflow_prerequisite_charged(
        &mut self,
        caller: &Caller<'_>,
        path: &str,
        policy: &PolicyConfig,
        charge: Charge,
        now: Option<f64>,
    ) -> Option<(Vec<String>, i32)> {
        let Caller {
            session_hash,
            principal,
            is_verified_friendly,
            ..
        } = *caller;
        let env = policy.behavioral_envelope.as_ref()?;
        if !env.enabled {
            return None;
        }
        let prereqs = policy.workflow_prerequisites_for_principal(path, principal)?;
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        let has_lookback = env.workflow_lookback_seconds > 0;
        let reach = if has_lookback {
            env.workflow_lookback_seconds
        } else {
            env.window_seconds.max(5)
        };
        let cutoff = ts - reach as f64;

        let in_window = self.valid_history.get(session_hash).is_some_and(|hist| {
            hist.iter().any(|entry| {
                entry.ts >= cutoff
                    && satisfies_prerequisite(
                        prereqs,
                        entry.path(),
                        &entry.route_template.to_ascii_lowercase(),
                    )
            })
        });
        // The window history is pruned to the envelope window, so a longer
        // lookback is answered from the visits kept for it.
        let satisfied = in_window
            || (has_lookback
                && self
                    .workflow_visits
                    .get(session_hash)
                    .is_some_and(|visits| {
                        visits.iter().any(|visit| {
                            visit.ts >= cutoff
                                && satisfies_prerequisite(
                                    prereqs,
                                    &visit.canon_path_lower,
                                    &visit.route_template_lower,
                                )
                        })
                    }));

        if satisfied {
            return None;
        }

        let score = if policy.independent_evidence {
            self.charge_evidence(
                session_hash,
                Points {
                    workflow: 60,
                    ..Default::default()
                },
                true,
                charge,
                ts,
            )
        } else {
            self.charge(
                session_hash,
                "workflow_sequence_violation",
                60,
                is_verified_friendly,
                true,
                charge,
                ts,
            )
        };

        Some((prereqs.to_vec(), score))
    }

    /// Actor-class-aware evaluation of syntactically clean `2xx` traffic against `BehavioralEnvelope`
    ///
    /// - When `is_verified_friendly && actor_class == "agent"` (authenticated via mTLS cert or signed
    ///   HS256 JWT): exempt from `machine_tempo_burst` and `llm_cadence_chain` (we know it's an
    ///   authorized AI agent), while still enforcing fan-out, write-ratio, hard invariants, BOLA,
    ///   workflow prerequisites, route-transition graphs, breadcrumb canaries, and JWT capabilities.
    /// - When `actor_class` is `"human"` or `"telemetry"` (or unauthenticated): keeps strict
    ///   `machine_tempo_burst`, `llm_cadence_chain`, and fan-out thresholds so stolen human
    ///   credentials used by a hostile agent are caught immediately.
    ///
    /// With `enforce_shunt` false nothing real changes: each newly fired signal is recorded in
    /// the shadow ledger, `score` is [`BehavioralScorer::shadow_score`], `shunted` is false and
    /// `would_shunt` is [`BehavioralScorer::would_shunt`], which stays true for `shunt_ttl`
    /// once the accumulated score has crossed `shunt_threshold`, exactly as a real shunt would.
    pub fn evaluate_valid_traffic(
        &mut self,
        caller: &Caller<'_>,
        step: &TrafficStep<'_>,
        envelope: &BehavioralEnvelope,
        enforce_shunt: bool,
        now: Option<f64>,
    ) -> ValidTrafficVerdict {
        self.evaluate_valid_traffic_for_client(
            caller,
            step,
            ClientClass::Unknown,
            envelope,
            enforce_shunt,
            now,
        )
    }

    /// As [`BehavioralScorer::evaluate_valid_traffic`], told what kind of
    /// client the ingress says sent the request.
    ///
    /// Adds the `non_console_client` signal (`envelope.non_console_client_score`):
    /// `caller.principal` has a role listed in `envelope.console_only_roles`,
    /// `client_class` is [`ClientClass::NonBrowser`] and the caller is not an
    /// authorized agent. [`ClientClass::Unknown`] never scores. Like every
    /// envelope signal it fires at most once per window.
    pub fn evaluate_valid_traffic_for_client(
        &mut self,
        caller: &Caller<'_>,
        step: &TrafficStep<'_>,
        client_class: ClientClass,
        envelope: &BehavioralEnvelope,
        enforce_shunt: bool,
        now: Option<f64>,
    ) -> ValidTrafficVerdict {
        self.evaluate_catalog_traffic(
            caller,
            step,
            client_class,
            envelope,
            enforce_shunt,
            (now, None, false),
        )
    }

    /// Evaluate the proposed step against successful history without recording
    /// a visit. Only a crossing commits points. All other attempts are scored
    /// normally if the upstream response succeeds.
    pub(crate) fn prospective_crossing(
        &mut self,
        caller: &Caller<'_>,
        step: &TrafficStep<'_>,
        client: ClientClass,
        env: &BehavioralEnvelope,
        enforce: bool,
        (catalog, rule, independent): (
            Option<crate::catalog::Read>,
            &crate::policy::ProspectiveScoring,
            bool,
        ),
    ) -> Option<(String, i32)> {
        let id = caller.session_hash;
        let ts = self.clock.now_unix_secs();
        let cutoff = ts - env.window_seconds.max(5) as f64;
        let mut next = ValidTrafficEntry::new(ts, step);
        if !rule
            .routes
            .iter()
            .any(|route| route == next.path() || route.eq_ignore_ascii_case(&next.route_template))
        {
            return None;
        }
        next.catalog = catalog;
        let hist = self.valid_history.get(id);
        if next.method == "GET"
            && !rule.defer_reads_after.is_empty()
            && hist.is_some_and(|history| {
                history
                    .iter()
                    .rev()
                    .take_while(|e| e.ts >= cutoff)
                    .any(|e| {
                        e.method == "GET"
                            && rule.defer_reads_after.iter().any(|path| path == e.path())
                    })
            })
        {
            return None;
        }
        let skip = usize::from(hist.is_some_and(|h| h.len() >= MAX_VALID_HISTORY_PER_SESSION));
        let projected = hist
            .into_iter()
            .flatten()
            .skip(skip)
            .skip_while(|entry| entry.ts < cutoff)
            .chain(std::iter::once(&next));
        let stats = WindowStats::of(
            projected,
            (env.max_distinct_reads_per_template > 0).then_some(ts - self.route_sweep_window),
        );
        // Shorten the cadence sample only when this read also supplies
        // independent template fanout. Preserve disabled cadence checks.
        let burst_count = rule
            .direct_read_burst_count
            .filter(|&n| {
                env.max_distinct_reads_per_template > 0
                    && stats.new_read_count > env.max_distinct_reads_per_template
                    && n < env.cadence_burst_count
            })
            .unwrap_or(env.cadence_burst_count);
        let mut candidates = envelope_candidates(
            &stats,
            env,
            is_authorized_agent(caller.is_verified_friendly, caller.actor_class),
            is_non_console_client(env, caller.principal, client),
            burst_count,
            independent,
        );
        let fired = self.fired_envelope_signals.get(id);
        candidates.retain(|(name, _)| {
            fired
                .and_then(|m| m.get(*name))
                .is_none_or(|at| *at < cutoff)
        });
        if candidates.is_empty() {
            return None;
        }
        let since = ts - self.window_seconds;
        let mut points = window_points(self.signals.get(id), since);
        if !enforce {
            points = points.combine(window_points(self.shadow_signals.get(id), since));
        }
        for &(name, delta) in &candidates {
            points = points.combine(Points::categorized(
                name,
                delta,
                env.group_correlated_signals,
                independent,
            ));
        }
        if points.total() < self.shunt_threshold {
            return None;
        }
        // A projected shadow refusal is never a successful visit. Marking its
        // signals fired in shared history would suppress a later real crossing.
        let signals = if enforce {
            self.unfired_envelope_signals(id, candidates, cutoff, ts)
        } else {
            candidates
        };
        let mut names = Vec::new();
        let mut score = 0;
        for (name, delta) in signals {
            names.push(name);
            score = self.record_points(
                id,
                Some(Points::categorized(
                    name,
                    delta,
                    env.group_correlated_signals,
                    independent,
                )),
                enforce,
                ts,
            );
        }
        Some((names.join(","), score))
    }

    pub(crate) fn evaluate_catalog_traffic(
        &mut self,
        caller: &Caller<'_>,
        step: &TrafficStep<'_>,
        client_class: ClientClass,
        envelope: &BehavioralEnvelope,
        enforce_shunt: bool,
        (now, catalog, independent): (Option<f64>, Option<crate::catalog::Read>, bool),
    ) -> ValidTrafficVerdict {
        let Caller {
            session_hash,
            principal,
            actor_class,
            is_verified_friendly,
        } = *caller;
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        if !envelope.enabled {
            self.record_last_route(session_hash, step.path, Some(ts));
            return ValidTrafficVerdict {
                triggered_signals: Vec::new(),
                score: self.get_score(session_hash, Some(ts)),
                shunted: self.is_shunted(session_hash, Some(ts)),
                would_shunt: false,
            };
        }

        let is_authorized_agent = is_authorized_agent(is_verified_friendly, actor_class);
        // Only a principal that authenticated has a role to be console-only.
        let non_console_client = is_non_console_client(
            envelope,
            principal.filter(|_| is_verified_friendly),
            client_class,
        );

        self.prune_stale_sessions_if_needed(ts);

        let cutoff = ts - envelope.window_seconds.max(5) as f64;
        let mut entry = ValidTrafficEntry::new(ts, step);
        entry.catalog = catalog;
        self.last_route.insert(
            session_hash.to_owned(),
            (
                ts,
                entry.path().to_owned(),
                entry.route_template.to_ascii_lowercase(),
            ),
        );
        // The original route recording was followed by a second prune.
        // Only the route map can have reached capacity since the first.
        if self.last_route.len() >= MAX_TRACKED_SESSIONS {
            self.prune_stale_sessions_if_needed(ts);
        }
        if envelope.workflow_lookback_seconds > 0 {
            self.record_workflow_visit(
                session_hash,
                &entry,
                envelope.workflow_lookback_seconds as f64,
            );
        }
        // Long-window budgets follow the principal, not the session, so a
        // caller cannot reset them by presenting a fresh token.
        let long_usage = principal
            .filter(|_| is_verified_friendly && envelope.long_horizon.is_enabled())
            .map(|p| {
                self.horizon.record(
                    &p.principal_id,
                    session_hash,
                    &entry.resource_key,
                    step.response_rows,
                    &envelope.long_horizon,
                    ts,
                )
            });
        let stats = self.record_valid_step(
            session_hash,
            entry,
            cutoff,
            (envelope.max_distinct_reads_per_template > 0).then_some(ts - self.route_sweep_window),
        );
        let mut candidates = envelope_candidates(
            &stats,
            envelope,
            is_authorized_agent,
            non_console_client,
            envelope.cadence_burst_count,
            independent,
        );
        if let Some(usage) = long_usage {
            candidates.extend(long_horizon_candidates(&usage, &envelope.long_horizon));
        }
        let mut newly_triggered =
            self.unfired_envelope_signals(session_hash, candidates, cutoff, ts);

        let mut score = if enforce_shunt {
            self.get_score(session_hash, Some(ts))
        } else {
            self.shadow_score(session_hash, Some(ts))
        };
        for (name, delta) in &mut newly_triggered {
            let points =
                Points::categorized(name, *delta, envelope.group_correlated_signals, independent);
            let previous = score;
            score = self.record_points(session_hash, Some(points), enforce_shunt, ts);
            if envelope.group_correlated_signals || independent {
                *delta = score.saturating_sub(previous);
            }
        }
        let shunted = enforce_shunt && self.is_shunted(session_hash, Some(ts));
        ValidTrafficVerdict {
            triggered_signals: newly_triggered,
            score,
            shunted,
            would_shunt: if enforce_shunt {
                shunted
            } else {
                self.would_shunt(session_hash, Some(ts))
            },
        }
    }

    /// Remember that the session reached this route, for the workflow lookback.
    /// One entry per distinct path, newest last, capped per session.
    fn record_workflow_visit(
        &mut self,
        session_hash: &str,
        entry: &ValidTrafficEntry,
        lookback_seconds: f64,
    ) {
        self.workflow_retention = self.workflow_retention.max(lookback_seconds);
        let cutoff = entry.ts - lookback_seconds;
        let visits = self
            .workflow_visits
            .entry(session_hash.to_string())
            .or_default();
        visits.retain(|v| v.ts >= cutoff && v.canon_path_lower != entry.path());
        if visits.len() >= MAX_WORKFLOW_VISITS_PER_SESSION {
            visits.pop_front();
        }
        visits.push_back(WorkflowVisit {
            ts: entry.ts,
            canon_path_lower: entry.path().to_owned(),
            route_template_lower: entry.route_template.to_ascii_lowercase(),
        });
    }

    /// Judge every tracked principal's long-window record, away from the
    /// request path. A host calls this on a timer.
    ///
    /// A principal is flagged with [`SUSTAINED_ENUMERATION`] when it has made
    /// enough requests for the policy's review rule to apply and nearly all of
    /// them reached for a resource it had not touched in the window. With
    /// `enforce`, a flagged principal's latest session is scored, which diverts
    /// it at the policy's default review score.
    pub fn review_principals(&mut self, enforce: bool, now: Option<f64>) -> Vec<SessionReview> {
        self.review_with_evidence(enforce, now, false)
    }

    pub(crate) fn review_with_evidence(
        &mut self,
        enforce: bool,
        now: Option<f64>,
        independent: bool,
    ) -> Vec<SessionReview> {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        let mut reviews = Vec::new();
        for record in self.horizon.usages(ts) {
            let rules = record.rules;
            let flagged = rules.review_min_requests > 0
                && record.usage.requests >= rules.review_min_requests as u64
                && record.usage.novelty_percent() >= rules.review_min_novelty_percent;
            let session = record.session_hash.as_str();
            let already_shunted = self.is_shunted(session, Some(ts));
            // One review finding per scoring window: reviews that run more
            // often than the window must not stack into a diversion.
            let already_scored = self
                .prune_signals(session, ts)
                .iter()
                .any(|(_, points)| points.reviewed);
            let score = if flagged && enforce && !already_shunted && !already_scored {
                if independent {
                    self.record_points(
                        session,
                        Some(Points {
                            collection: rules.review_score,
                            reviewed: true,
                            ..Default::default()
                        }),
                        true,
                        ts,
                    )
                } else {
                    self.record_signal(
                        session,
                        SUSTAINED_ENUMERATION,
                        rules.review_score,
                        true,
                        Some(ts),
                    )
                }
            } else {
                self.get_score(session, Some(ts))
            };
            reviews.push(SessionReview {
                diverted: self.is_shunted(session, Some(ts)),
                principal_id: record.principal_id,
                session_hash: record.session_hash,
                window_seconds: rules.window_seconds,
                usage: record.usage,
                findings: if flagged {
                    vec![SUSTAINED_ENUMERATION]
                } else {
                    Vec::new()
                },
                score,
            });
        }
        reviews
    }

    /// Long-window budgets this request would break if it were served, judged
    /// before the upstream call and without counting the request.
    ///
    /// The budgets are also scored when a response comes back, but a diversion
    /// lapses after `shunt_ttl`. Without this check a principal that is over
    /// budget would get one more request served each time it did.
    pub fn long_horizon_precheck(
        &mut self,
        principal_id: &str,
        step: &TrafficStep<'_>,
        rules: &LongHorizon,
        now: Option<f64>,
    ) -> Vec<&'static str> {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        let canon_lower = PolicyConfig::canonicalize_route_path(step.path).to_ascii_lowercase();
        let key = resource_key(canon_lower, step.query_params);
        let Some((usage, novel)) = self.horizon.peek(principal_id, &key, ts) else {
            return Vec::new();
        };
        let mut broken = Vec::new();
        if rules.max_distinct_resources > 0
            && usage.distinct_resources + usize::from(novel) > rules.max_distinct_resources
        {
            broken.push("long_horizon_resource_budget");
        }
        if rules.max_requests > 0 && usage.requests >= rules.max_requests as u64 {
            broken.push("long_horizon_request_budget");
        }
        // Rows in the coming response are unknown, so this one only looks back.
        if rules.max_response_rows > 0 && usage.response_rows > rules.max_response_rows as u64 {
            broken.push("long_horizon_row_budget");
        }
        broken
    }

    /// Principals with a long-window record.
    pub fn tracked_principals(&self) -> usize {
        self.horizon.len()
    }

    /// Add one step to the session's sliding window, dropping entries older than
    /// `cutoff`, and summarise what the window now holds.
    fn record_valid_step(
        &mut self,
        session_hash: &str,
        entry: ValidTrafficEntry,
        cutoff: f64,
        read_cutoff: Option<f64>,
    ) -> WindowStats {
        let hist = self
            .valid_history
            .entry(session_hash.to_string())
            .or_default();
        while hist.front().is_some_and(|front| front.ts < cutoff) {
            hist.pop_front();
        }
        if hist.len() >= MAX_VALID_HISTORY_PER_SESSION {
            hist.pop_front();
        }
        hist.push_back(entry);
        WindowStats::of(hist.iter(), read_cutoff)
    }

    /// Keep only the candidates that have not already fired inside the window,
    /// and mark them fired, so one burst does not score repeatedly.
    fn unfired_envelope_signals(
        &mut self,
        session_hash: &str,
        candidates: Vec<(&'static str, i32)>,
        cutoff: f64,
        ts: f64,
    ) -> Vec<(&'static str, i32)> {
        let fired_map = self
            .fired_envelope_signals
            .entry(session_hash.to_string())
            .or_default();
        fired_map.retain(|_, t| *t >= cutoff);
        let mut newly_triggered = Vec::new();
        for (sig_name, delta) in candidates {
            if !fired_map.contains_key(sig_name) {
                fired_map.insert(sig_name.to_string(), ts);
                newly_triggered.push((sig_name, delta));
            }
        }
        newly_triggered
    }
}

#[cfg(test)]
mod tests;
