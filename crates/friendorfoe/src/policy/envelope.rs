//! Per-session thresholds and long-horizon principal limits.
use super::*;

/// Budgets for what one authenticated principal may do over a long window, and
/// the rule an off-path review applies to the same record.
///
/// The envelope's other limits look at `window_seconds` (30 by default), which
/// a caller defeats by slowing down. These look at minutes to days. A budget of
/// 0 is off, and the whole block is off until some budget or the review is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LongHorizon {
    /// Length of the window, 60 seconds to 7 days.
    pub window_seconds: u64,
    /// Different resources the principal may request in the window.
    pub max_distinct_resources: usize,
    /// Successful requests the principal may make in the window.
    pub max_requests: usize,
    /// Rows the principal may be sent in the window.
    pub max_response_rows: usize,
    /// Score a broken budget adds. The default diverts on its own.
    pub score: i32,
    /// The review judges a principal only after this many requests. 0 is off.
    pub review_min_requests: usize,
    /// The review flags a principal when at least this share of its requests
    /// reached for a resource it had not touched in the window.
    pub review_min_novelty_percent: u8,
    /// Score a review finding adds.
    pub review_score: i32,
}

impl Default for LongHorizon {
    fn default() -> Self {
        Self {
            window_seconds: 3600,
            max_distinct_resources: 0,
            max_requests: 0,
            max_response_rows: 0,
            score: 60,
            review_min_requests: 0,
            review_min_novelty_percent: 90,
            review_score: 60,
        }
    }
}

impl LongHorizon {
    /// True when any budget or the review is switched on.
    pub fn is_enabled(&self) -> bool {
        self.max_distinct_resources > 0
            || self.max_requests > 0
            || self.max_response_rows > 0
            || self.review_min_requests > 0
    }

    pub(super) fn from_json(val: &JsonValue) -> Self {
        let defaults = Self::default();
        let uint =
            |key: &str, default: u64| val.get(key).and_then(|v| v.as_u64()).unwrap_or(default);
        let score = |key: &str, default: i32| uint(key, default as u64).clamp(1, 100) as i32;
        Self {
            window_seconds: uint("window_seconds", defaults.window_seconds).clamp(60, 604_800),
            max_distinct_resources: (uint("max_distinct_resources", 0) as usize)
                .min(MAX_LONG_HORIZON_RESOURCES),
            max_requests: uint("max_requests", 0) as usize,
            max_response_rows: uint("max_response_rows", 0) as usize,
            score: score("score", defaults.score),
            review_min_requests: uint("review_min_requests", 0) as usize,
            review_min_novelty_percent: uint(
                "review_min_novelty_percent",
                u64::from(defaults.review_min_novelty_percent),
            )
            .clamp(1, 100) as u8,
            review_score: score("review_score", defaults.review_score),
        }
    }

    pub(super) fn to_json(self) -> JsonValue {
        let number = |key: &str, n: u64| (key.to_string(), JsonValue::Number(n as f64));
        JsonValue::Object(vec![
            number("max_distinct_resources", self.max_distinct_resources as u64),
            number("max_requests", self.max_requests as u64),
            number("max_response_rows", self.max_response_rows as u64),
            number(
                "review_min_novelty_percent",
                u64::from(self.review_min_novelty_percent),
            ),
            number("review_min_requests", self.review_min_requests as u64),
            number("review_score", self.review_score as u64),
            number("score", self.score as u64),
            number("window_seconds", self.window_seconds),
        ])
    }
}
/// Valid-credential behavioral envelope for detecting
/// "every step looks legitimate" agent attacks on 200 OK traffic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BehavioralEnvelope {
    pub enabled: bool,
    pub window_seconds: u64,
    pub max_distinct_resources: usize,
    pub max_distinct_routes: usize,
    /// Count only the strongest active timing signal and strongest active
    /// fanout signal. Other evidence stays additive. Off by default.
    pub group_correlated_signals: bool,
    /// Distinct successful GET paths allowed under one dynamic template
    /// within both the envelope and route-sweep windows. Ignores query
    /// variations. Zero disables this signal.
    pub max_distinct_reads_per_template: usize,
    pub min_machine_cadence_ms: u64,
    pub cadence_burst_count: usize,
    pub max_write_ratio_percent: u8,
    pub min_requests_for_write_ratio: usize,
    pub workflow_prerequisites: HashMap<String, Vec<String>>,
    pub role_workflow_prerequisites: HashMap<String, HashMap<String, Vec<String>>>,
    /// How long ago, in seconds, a workflow prerequisite may have been visited
    /// and still count. `0` means `window_seconds`. Set it longer than the
    /// window so a person who reads, thinks, then acts is not flagged.
    ///
    /// Prerequisites are checked against the policy-wide `behavioral_envelope`,
    /// so the engine reads this from there; a value on a role envelope is ignored.
    pub workflow_lookback_seconds: u64,
    pub llm_chain_min_ms: u64,
    pub llm_chain_max_ms: u64,
    pub llm_chain_min_routes: usize,
    /// The most requests the human client sends in one burst, such as a page
    /// load. A longer run scores `oversized_request_burst`. `0` turns it off.
    pub max_burst_requests: usize,
    /// Largest gap between two requests of the same burst.
    pub burst_gap_ms: u64,
    /// A write sent sooner than this after the request before it counts as
    /// fast. `0` turns `write_without_dwell` off.
    pub min_write_dwell_ms: u64,
    /// How many fast writes in the window it takes to score.
    pub fast_write_count: usize,
    /// Principal roles whose credentials are only ever used from the browser
    /// console (trimmed, lowercase). A request from one of them that the
    /// ingress classed as `non_browser` (see [`IdentityHeaders::client_class`])
    /// scores `non_console_client`. Empty turns the signal off.
    ///
    /// When the envelope that scores a request is a role envelope with an
    /// empty list, the engine uses the policy-wide `behavioral_envelope`'s
    /// list, so the roles need naming only once.
    pub console_only_roles: Vec<String>,
    /// Score of the `non_console_client` signal.
    pub non_console_client_score: i32,
    /// Session score at or above which a write is held for a presence check
    /// ([`crate::engine::Disposition::StepUp`]) instead of being forwarded.
    /// `0` turns step-up off. Set it below the shunt threshold: a session that
    /// reaches that is diverted, not challenged.
    pub step_up_threshold: i32,
    /// How long a verified step-up proof lets the session's low-impact writes
    /// through, in seconds, counted from the proof's `iat`. At most
    /// [`MAX_STEP_UP_TTL_SECONDS`].
    ///
    /// It never covers a high-impact write (one to a `command_routes` route):
    /// each of those needs a proof of its own, bound to that one action, so
    /// a person's approval of one action cannot be spent on another by an
    /// agent that shares the session.
    pub step_up_ttl_seconds: u64,
    /// Longest a step-up proof may live, in seconds: its `exp` may be at most
    /// this far past its `iat`, and at most this far past now. Also how long
    /// an issued challenge stays answerable. Default 120, at most
    /// [`MAX_STEP_UP_PROOF_MAX_AGE_SECONDS`]; written to the bundle only when
    /// it differs from the default.
    pub step_up_proof_max_age_seconds: u64,
    /// The `acr` values (authentication context class references) a step-up
    /// proof may carry, compared exactly. Empty accepts any proof, with or
    /// without an `acr`. Name here the value the login service issues only
    /// after user *verification* (a PIN or biometric), to refuse a proof that
    /// follows a bare touch. Written to the bundle only when non-empty.
    pub step_up_acr_values: Vec<String>,
    /// Routes whose writes always need a person's approval, whatever the
    /// session's score. Empty turns this off.
    ///
    /// A caller holding a valid credential who follows the allowed workflow
    /// gives the scorer nothing to object to, so a score threshold cannot
    /// protect an action that must not happen without the person. A write to
    /// one of these routes is held for a step-up bound to that exact action,
    /// as a `command_routes` write is, and each needs its own proof. It works
    /// with `step_up_threshold` at 0. Authorized agents are exempt, as they
    /// are from every step-up, and a caller that cannot be prompted is
    /// refused. Nobody can pass until a proof header and key are configured.
    pub approval_routes: Vec<String>,
    /// How many distinct paths may answer `404` to one session inside
    /// `not_found_window_seconds` before it is shunted for guessing
    /// identifiers (`unknown_id_guessing`). 0, the default, turns this off.
    ///
    /// The older `route_sweep` signal exempts verified principals, so that a
    /// unit on a lossy link is not penalised for its retries. A stolen
    /// credential is a verified principal too, and walks unknown identifiers
    /// unseen. This counts distinct paths, which a retry does not add to, and
    /// applies to every caller, authorized agents included. It is read from
    /// the policy-wide envelope only.
    pub max_distinct_not_found: usize,
    /// The window for `max_distinct_not_found`, 1 to 3600 seconds.
    pub not_found_window_seconds: u64,
    pub breadcrumb_canaries: Vec<String>,
    pub breadcrumb_canaries_upper: Vec<String>,
    pub breadcrumb_inject_routes: Vec<String>,
    /// Long-window budgets and review rule. Off unless the policy sets one.
    pub long_horizon: LongHorizon,
}

impl Default for BehavioralEnvelope {
    fn default() -> Self {
        Self {
            enabled: false,
            window_seconds: 30,
            max_distinct_resources: 4,
            max_distinct_routes: 6,
            group_correlated_signals: false,
            max_distinct_reads_per_template: 0,
            min_machine_cadence_ms: 250,
            cadence_burst_count: 8,
            max_write_ratio_percent: 70,
            min_requests_for_write_ratio: 6,
            workflow_prerequisites: HashMap::new(),
            role_workflow_prerequisites: HashMap::new(),
            workflow_lookback_seconds: 0,
            llm_chain_min_ms: 400,
            llm_chain_max_ms: 3500,
            llm_chain_min_routes: 4,
            max_burst_requests: 0,
            burst_gap_ms: 100,
            min_write_dwell_ms: 0,
            fast_write_count: 1,
            console_only_roles: Vec::new(),
            non_console_client_score: 35,
            step_up_threshold: 0,
            step_up_ttl_seconds: 300,
            step_up_proof_max_age_seconds: 120,
            step_up_acr_values: Vec::new(),
            approval_routes: Vec::new(),
            max_distinct_not_found: 0,
            not_found_window_seconds: 300,
            breadcrumb_canaries: Vec::new(),
            breadcrumb_canaries_upper: Vec::new(),
            breadcrumb_inject_routes: Vec::new(),
            long_horizon: LongHorizon::default(),
        }
    }
}

impl BehavioralEnvelope {
    /// True when a write to `norm_path` always needs a person's approval:
    /// see [`BehavioralEnvelope::approval_routes`].
    pub fn requires_approval(&self, norm_path: &str) -> bool {
        if self.approval_routes.is_empty() {
            return false;
        }
        let canon = PolicyConfig::canonicalize_route_path(norm_path).to_ascii_lowercase();
        self.approval_routes.contains(&canon)
    }
}

pub type BehavioralEnvelopeConfig = BehavioralEnvelope;
