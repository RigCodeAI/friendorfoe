//! Behavioral anomaly scorer and sticky per-session shunt.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::clock::SharedClock;
use crate::horizon::{HorizonTracker, HorizonUsage};
use crate::invariants::get_header_ci;
use crate::policy::{
    BehavioralEnvelope, IdentityHeaders, LongHorizon, PolicyConfig, PolicyPrincipal,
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

/// Normalize a concrete URL path into a route template by collapsing dynamic ID segments
/// (numbers, UUIDs, hex digests, or prefixed identifiers like `ORDER-17`, `PLC-04`, `NODE_12`)
/// into `{id}` so distinct-resource fan-out and route transitions can be tracked accurately.
pub fn normalize_route_template(path: &str) -> String {
    let canon = PolicyConfig::canonicalize_route_path(path);
    if canon == "/" {
        return "/".to_string();
    }
    let raw_segs: Vec<&str> = canon.trim_start_matches('/').split('/').collect();
    let mut out: Vec<&str> = Vec::with_capacity(raw_segs.len());
    for (idx, seg) in raw_segs.iter().enumerate() {
        let prev_lower = idx
            .checked_sub(1)
            .map(|p| raw_segs[p].to_ascii_lowercase())
            .unwrap_or_default();
        let after_collection = matches!(
            prev_lower.as_str(),
            "units"
                | "unit"
                | "nodes"
                | "node"
                | "devices"
                | "device"
                | "plc"
                | "plcs"
                | "registers"
                | "register"
                | "coils"
                | "coil"
                | "sensors"
                | "sensor"
                | "orders"
                | "order"
                | "missions"
                | "mission"
                | "tickets"
                | "ticket"
                | "depots"
                | "depot"
                | "shipments"
                | "shipment"
                | "manifests"
                | "manifest"
                | "accounts"
                | "account"
                | "wallets"
                | "wallet"
                | "sessions"
                | "session"
                | "assets"
                | "asset"
                | "users"
                | "user"
                | "items"
                | "item"
                | "targets"
                | "target"
        );
        let is_id = is_dynamic_segment(seg, after_collection);
        if is_id {
            out.push("{id}");
        } else {
            out.push(*seg);
        }
    }
    format!("/{}", out.join("/"))
}

fn is_dynamic_segment(seg: &str, after_collection: bool) -> bool {
    if seg.is_empty() {
        return false;
    }
    // Pure digits (e.g., 42, 1001)
    if seg.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // UUID-like or long hex token (e.g. 550e8400-e29b-..., 9a99ca5a...)
    if seg.len() >= 8
        && seg.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        && seg.bytes().any(|b| b.is_ascii_digit())
    {
        return true;
    }
    // Prefixed identifier with trailing digits after dash/underscore (e.g., NODE-1, PLC-04, RTU_12)
    if let Some(pos) = seg.rfind(['-', '_']) {
        let suffix = &seg[pos + 1..];
        let prefix = &seg[..pos];
        if !prefix.is_empty()
            && !suffix.is_empty()
            && suffix.bytes().all(|b| b.is_ascii_digit())
            && !prefix.eq_ignore_ascii_case("v")
        {
            return true;
        }
    }
    // Single-segment ID immediately following a known collection segment (exclude static sub-actions)
    if after_collection {
        let lower = seg.to_ascii_lowercase();
        let is_static_action = matches!(
            lower.as_str(),
            "search"
                | "list"
                | "status"
                | "health"
                | "arm"
                | "disarm"
                | "actuate"
                | "command"
                | "telemetry"
                | "export"
                | "all"
                | "create"
                | "update"
                | "delete"
                | "ping"
                | "diag"
                | "login"
                | "auth"
                | "config"
        );
        if !is_static_action && seg.bytes().any(|b| b.is_ascii_digit()) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone)]
struct ValidTrafficEntry {
    ts: f64,
    method: String,
    canon_path_lower: String,
    route_template: String,
    resource_key: String,
    is_write: bool,
}

/// What counts as one resource: the lowercased canonical path, plus the query
/// parameters in sorted order when there are any.
fn resource_key(canon_lower: &str, query_params: &[(String, String)]) -> String {
    if query_params.is_empty() {
        return canon_lower.to_string();
    }
    let mut sorted_q = query_params.to_vec();
    sorted_q.sort();
    let q_str: Vec<String> = sorted_q
        .iter()
        .map(|(k, v)| format!("{}={}", k.to_ascii_lowercase(), v.to_ascii_lowercase()))
        .collect();
    format!("{}?{}", canon_lower, q_str.join("&"))
}

impl ValidTrafficEntry {
    fn new(ts: f64, step: &TrafficStep<'_>) -> Self {
        let canon = PolicyConfig::canonicalize_route_path(step.path);
        let canon_lower = canon.to_ascii_lowercase();
        let route_template = normalize_route_template(&canon);
        let resource_key = resource_key(&canon_lower, step.query_params);
        let method = step.method.to_ascii_uppercase();
        let is_write = matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
        Self {
            ts,
            method,
            canon_path_lower: canon_lower,
            route_template,
            resource_key,
            is_write,
        }
    }
}

/// What one session's sliding window of successful requests looks like.
struct WindowStats {
    distinct_resources: usize,
    distinct_routes: usize,
    /// Timestamps of requests that were not repeats of an earlier read.
    non_dup_timestamps: Vec<f64>,
    /// Timestamps at which the session moved to a different route or resource.
    switch_timestamps: Vec<f64>,
    total_reqs: usize,
    write_reqs: usize,
}

impl WindowStats {
    fn of(hist: &VecDeque<ValidTrafficEntry>) -> Self {
        let mut res_set: HashSet<&str> = HashSet::new();
        let mut route_set: HashSet<&str> = HashSet::new();
        let mut seen_pair: HashSet<(&str, &str)> = HashSet::new();
        let mut non_dup_timestamps: Vec<f64> = Vec::new();
        let mut switch_timestamps: Vec<f64> = Vec::new();
        let mut prev_step: Option<(&str, &str)> = None;
        let mut write_reqs: usize = 0;

        for e in hist {
            res_set.insert(e.resource_key.as_str());
            route_set.insert(e.route_template.as_str());
            if e.is_write {
                write_reqs += 1;
            }
            if seen_pair.insert((e.method.as_str(), e.resource_key.as_str())) || e.is_write {
                non_dup_timestamps.push(e.ts);
            }
            let curr_step = (e.route_template.as_str(), e.resource_key.as_str());
            if prev_step != Some(curr_step) {
                switch_timestamps.push(e.ts);
                prev_step = Some(curr_step);
            }
        }
        Self {
            distinct_resources: res_set.len(),
            distinct_routes: route_set.len(),
            non_dup_timestamps,
            switch_timestamps,
            total_reqs: hist.len(),
            write_reqs,
        }
    }
}

/// Gaps between consecutive timestamps, in milliseconds, never negative.
fn gaps_ms(timestamps: &[f64]) -> Vec<f64> {
    timestamps
        .windows(2)
        .map(|w| ((w[1] - w[0]) * 1000.0).max(0.0))
        .collect()
}

fn sort_f64(values: &mut [f64]) {
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
}

/// Machine-tempo burst: the median gap between distinct requests is at or below
/// the envelope's floor. Retries of the same read are not counted.
fn is_machine_tempo_burst(stats: &WindowStats, envelope: &BehavioralEnvelope) -> bool {
    if envelope.cadence_burst_count <= 1
        || envelope.min_machine_cadence_ms == 0
        || stats.non_dup_timestamps.len() < envelope.cadence_burst_count
    {
        return false;
    }
    let mut gaps = gaps_ms(&stats.non_dup_timestamps);
    sort_f64(&mut gaps);
    gaps.get(gaps.len() / 2)
        .is_some_and(|median_ms| *median_ms <= envelope.min_machine_cadence_ms as f64)
}

/// LLM-cadence chain: a multi-route walk whose step gaps sit in the band an
/// LLM-driven agent produces. Fixed-interval polling of one endpoint and slow
/// human use both fall outside it.
fn is_llm_cadence_chain(stats: &WindowStats, envelope: &BehavioralEnvelope) -> bool {
    let min_routes = envelope.llm_chain_min_routes;
    if min_routes <= 1
        || envelope.llm_chain_min_ms == 0
        || envelope.llm_chain_max_ms <= envelope.llm_chain_min_ms
        || (stats.distinct_routes < min_routes && stats.distinct_resources < min_routes)
        || stats.switch_timestamps.len() < min_routes
    {
        return false;
    }
    let mut step_gaps = gaps_ms(&stats.switch_timestamps);
    if step_gaps.len() < min_routes - 1 {
        return false;
    }
    let min_ms = envelope.llm_chain_min_ms as f64;
    let max_ms = envelope.llm_chain_max_ms as f64;
    let in_band_count = step_gaps
        .iter()
        .filter(|&&g| g >= min_ms && g <= max_ms)
        .count();
    sort_f64(&mut step_gaps);
    let mid = step_gaps.len() / 2;
    let median_ms = if step_gaps.len() % 2 == 1 {
        step_gaps[mid]
    } else {
        (step_gaps[mid - 1] + step_gaps[mid]) * 0.5
    };
    in_band_count * 5 >= step_gaps.len() * 3 && median_ms >= min_ms && median_ms <= max_ms
}

/// Every envelope signal the window currently satisfies, with its score.
/// An authorized agent is exempt from the two cadence signals.
fn envelope_candidates(
    stats: &WindowStats,
    envelope: &BehavioralEnvelope,
    is_authorized_agent: bool,
) -> Vec<(&'static str, i32)> {
    let mut candidates = Vec::new();

    if envelope.max_distinct_resources > 0
        && stats.distinct_resources > envelope.max_distinct_resources
    {
        candidates.push(("valid_cred_resource_fanout", 40));
    }
    if envelope.max_distinct_routes > 0 && stats.distinct_routes > envelope.max_distinct_routes {
        candidates.push(("valid_cred_route_fanout", 35));
    }
    if !is_authorized_agent && is_machine_tempo_burst(stats, envelope) {
        candidates.push(("machine_tempo_burst", 35));
    }
    // Abnormal write-to-read ratio: a command storm with no reads alongside it.
    if envelope.min_requests_for_write_ratio > 0
        && envelope.max_write_ratio_percent > 0
        && stats.total_reqs >= envelope.min_requests_for_write_ratio
    {
        let ratio_pct = (stats.write_reqs * 100) / stats.total_reqs.max(1);
        if ratio_pct >= envelope.max_write_ratio_percent as usize {
            candidates.push(("abnormal_write_ratio", 35));
        }
    }
    if !is_authorized_agent && is_llm_cadence_chain(stats, envelope) {
        candidates.push(("llm_cadence_chain", 40));
    }
    candidates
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
    pub triggered_signals: Vec<(&'static str, i32)>,
    pub score: i32,
    pub shunted: bool,
    pub would_shunt: bool,
}

/// Key the engine tracks a caller's behaviour under: 64 lowercase hex characters.
///
/// The engine only ever produces one from request data or a verified identity,
/// so holding a `SessionHash` means the value has the right shape. A hash that
/// arrives from outside (a replica, a log) goes through [`SessionHash::parse`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionHash(String);

impl SessionHash {
    fn from_digest(hex: String) -> Self {
        Self(hex)
    }

    /// Accept an externally supplied hash if it is exactly 64 lowercase hex characters.
    pub fn parse(raw: &str) -> Option<Self> {
        let ok = raw.len() == 64
            && raw
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        ok.then(|| Self(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::ops::Deref for SessionHash {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for SessionHash {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for SessionHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl PartialEq<str> for SessionHash {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for SessionHash {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

/// Session fingerprint for a caller with no verified identity: the first
/// certificate header, the client address, the policy's session headers and
/// `Authorization`. Including the last keeps authenticated principals behind a
/// shared NAT address from being shunted along with an unauthenticated peer.
pub fn compute_session_hash(
    headers: &[(String, String)],
    client_ip: &str,
    identity: &IdentityHeaders,
) -> SessionHash {
    let cert = identity.cert_value(headers).unwrap_or("");
    let session = identity.session_values(headers).join("|");
    let auth = get_header_ci(headers, "Authorization").unwrap_or("");
    let raw = format!("{cert}|{client_ip}|{session}|{auth}");
    SessionHash::from_digest(sha256_hex(raw.as_bytes()))
}

/// Session key bound to server-verified identity.
///
/// When the caller is an authenticated principal, `verified_identity` (the mTLS certificate
/// identity set by the ingress, or the `sub`/`jti` of a signature-verified JWT) is the ONLY
/// input: session headers and unverified `Authorization` values are
/// client-controlled and must never select a fresh scoring window or escape a sticky shunt.
/// Unauthenticated callers have no verified identity and fall back to `compute_session_hash`.
pub fn compute_bound_session_hash(
    headers: &[(String, String)],
    client_ip: &str,
    verified_identity: Option<&str>,
    identity: &IdentityHeaders,
) -> SessionHash {
    match verified_identity.map(str::trim).filter(|id| !id.is_empty()) {
        Some(id) => SessionHash::from_digest(sha256_hex(
            format!("friendorfoe-verified-principal:v1|{id}").as_bytes(),
        )),
        None => compute_session_hash(headers, client_ip, identity),
    }
}

/// Derive the verified identity string for `compute_bound_session_hash`.
/// A verified JWT is keyed by `sub` + `jti` (each issued token is its own session; the holder
/// cannot mint another). A certificate principal is keyed by the matched certificate identity.
pub fn verified_identity_key(
    principal_authenticated: bool,
    jwt_sub_and_jti: Option<(&str, &str)>,
    cert_identity: Option<&str>,
) -> Option<String> {
    if !principal_authenticated {
        return None;
    }
    if let Some((sub, jti)) = jwt_sub_and_jti {
        return Some(format!("jwt|{}|{}", sub.trim(), jti.trim()));
    }
    cert_identity
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(|c| format!("cert|{c}"))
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
#[derive(Debug)]
pub struct BehavioralScorer {
    pub window_seconds: f64,
    pub shunt_threshold: i32,
    pub shunt_ttl: f64,
    pub route_sweep_window: f64,
    pub route_sweep_threshold: usize,
    pub error_oracle_threshold: usize,

    signals: HashMap<String, VecDeque<(f64, String, i32)>>,
    shunted_until: HashMap<String, f64>,
    error_payloads: HashMap<String, VecDeque<(f64, String)>>,
    not_found_hits: HashMap<String, VecDeque<(f64, String)>>,
    valid_history: HashMap<String, VecDeque<ValidTrafficEntry>>,
    fired_envelope_signals: HashMap<String, HashMap<String, f64>>,
    last_route: HashMap<String, (f64, String, String)>,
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
            window_seconds: 30.0,
            shunt_threshold: 60,
            shunt_ttl: 900.0,
            route_sweep_window: 10.0,
            route_sweep_threshold: 6,
            error_oracle_threshold: 3,
            signals: HashMap::new(),
            shunted_until: HashMap::new(),
            error_payloads: HashMap::new(),
            not_found_hits: HashMap::new(),
            valid_history: HashMap::new(),
            fired_envelope_signals: HashMap::new(),
            last_route: HashMap::new(),
            token_call_counts: HashMap::new(),
            token_call_order: VecDeque::new(),
            horizon: HorizonTracker::new(),
        }
    }

    fn prune_stale_sessions_if_needed(&mut self, now: f64) {
        if self.signals.len() >= MAX_TRACKED_SESSIONS {
            let cutoff = now - self.window_seconds;
            self.signals
                .retain(|_, q| q.back().is_some_and(|(ts, _, _)| *ts >= cutoff));
            if self.signals.len() >= MAX_TRACKED_SESSIONS {
                self.signals.clear();
            }
        }
        if self.shunted_until.len() >= MAX_TRACKED_SESSIONS {
            self.shunted_until.retain(|_, exp| now < *exp);
            if self.shunted_until.len() >= MAX_TRACKED_SESSIONS {
                // Evict oldest expirations to bound memory under session-ID spray DoS
                let mut by_exp: Vec<(String, f64)> = self
                    .shunted_until
                    .iter()
                    .map(|(k, &v)| (k.clone(), v))
                    .collect();
                by_exp.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
                let drop_count = by_exp.len() / 2;
                for (k, _) in by_exp.into_iter().take(drop_count) {
                    self.shunted_until.remove(&k);
                }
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
        let template_lower = normalize_route_template(&canon).to_ascii_lowercase();
        self.last_route
            .insert(session_hash.to_string(), (ts, canon_lower, template_lower));
    }

    /// Pre-forward per-role route-transition graph check.
    ///
    /// When `policy.role_allowed_transitions` defines allowed next routes for `(role, last_route)`
    /// (falling back to `(actor_class, last_route)` when `role` has no graph entry) and `path` is
    /// neither a self-transition nor in the allowed list, returns
    /// `Some((from_route, allowed_nexts, projected_score))`.
    /// When `enforce_shunt` is true, records `route_transition_violation` (+60) and shunts the session.
    pub fn check_route_transition(
        &mut self,
        caller: &Caller<'_>,
        path: &str,
        policy: &PolicyConfig,
        enforce_shunt: bool,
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
        let delta = 60;
        let score = if enforce_shunt {
            let s = self.record_signal(
                session_hash,
                "route_transition_violation",
                delta,
                is_verified_friendly,
                Some(ts),
            );
            self.force_shunt(session_hash, Some(ts));
            s
        } else {
            self.get_score(session_hash, Some(ts)) + delta
        };

        Some((last_template, allowed_nexts.to_vec(), score))
    }

    fn prune_signals(&mut self, session_hash: &str, now: f64) -> &mut VecDeque<(f64, String, i32)> {
        self.prune_stale_sessions_if_needed(now);
        let cutoff = now - self.window_seconds;
        let q = self.signals.entry(session_hash.to_string()).or_default();
        while let Some((ts, _, _)) = q.front() {
            if *ts < cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        q
    }

    pub fn get_score(&mut self, session_hash: &str, now: Option<f64>) -> i32 {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        let q = self.prune_signals(session_hash, ts);
        q.iter()
            .fold(0i32, |total, (_, _, d)| total.saturating_add(*d))
    }

    pub fn force_shunt(&mut self, session_hash: &str, now: Option<f64>) {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.prune_stale_sessions_if_needed(ts);
        self.shunted_until
            .insert(session_hash.to_string(), ts + self.shunt_ttl);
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
        let exempt = is_verified_friendly && LOSSY_LINK_EXEMPT_SIGNALS.contains(&signal_name);

        let total = {
            let q = self.prune_signals(session_hash, ts);
            if !exempt {
                let full = q.len() >= MAX_EVENTS_PER_SESSION;
                match q.back_mut() {
                    // At the cap, fold into the newest entry: the total is
                    // unchanged and the folded score expires no earlier.
                    Some(newest) if full => {
                        newest.0 = ts;
                        newest.2 = newest.2.saturating_add(delta);
                    }
                    _ => q.push_back((ts, signal_name.to_string(), delta)),
                }
            }
            q.iter()
                .fold(0i32, |total, (_, _, d)| total.saturating_add(*d))
        };

        if !exempt && total >= self.shunt_threshold {
            self.shunted_until
                .insert(session_hash.to_string(), ts + self.shunt_ttl);
        }
        total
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
                self.record_signal(
                    session_hash,
                    "error_oracle_burst",
                    25,
                    is_verified_friendly,
                    Some(ts),
                );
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
                self.record_signal(
                    session_hash,
                    "route_sweep",
                    20,
                    is_verified_friendly,
                    Some(ts),
                );
            }
        }

        self.get_score(session_hash, Some(ts))
    }

    /// Pre-forward workflow state-machine check.
    ///
    /// If `policy` declares role-specific or global `workflow_prerequisites` for `path`,
    /// verify that this session has already executed at least one prerequisite route within
    /// `envelope.window_seconds`. Returns `Some((missing_prereqs, projected_score))` on violation.
    /// When `enforce_shunt` is true (Level 1+), records `workflow_sequence_violation` (+60)
    /// and shunts the session before the out-of-sequence command reaches Primary.
    pub fn check_workflow_prerequisite(
        &mut self,
        caller: &Caller<'_>,
        path: &str,
        policy: &PolicyConfig,
        enforce_shunt: bool,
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
        let win = env.window_seconds.max(5) as f64;
        let cutoff = ts - win;

        let satisfied = if let Some(hist) = self.valid_history.get(session_hash) {
            hist.iter().any(|entry| {
                if entry.ts < cutoff {
                    return false;
                }
                prereqs.iter().any(|req_route| {
                    entry.canon_path_lower == *req_route
                        || entry
                            .canon_path_lower
                            .starts_with(&format!("{}/", req_route))
                        || entry.route_template.to_ascii_lowercase() == *req_route
                })
            })
        } else {
            false
        };

        if satisfied {
            return None;
        }

        let delta = 60;
        let score = if enforce_shunt {
            let s = self.record_signal(
                session_hash,
                "workflow_sequence_violation",
                delta,
                is_verified_friendly,
                Some(ts),
            );
            self.force_shunt(session_hash, Some(ts));
            s
        } else {
            self.get_score(session_hash, Some(ts)) + delta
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
    pub fn evaluate_valid_traffic(
        &mut self,
        caller: &Caller<'_>,
        step: &TrafficStep<'_>,
        envelope: &BehavioralEnvelope,
        enforce_shunt: bool,
        now: Option<f64>,
    ) -> ValidTrafficVerdict {
        let Caller {
            session_hash,
            principal,
            actor_class,
            is_verified_friendly,
        } = *caller;
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.record_last_route(session_hash, step.path, Some(ts));

        if !envelope.enabled {
            return ValidTrafficVerdict {
                triggered_signals: Vec::new(),
                score: self.get_score(session_hash, Some(ts)),
                shunted: self.is_shunted(session_hash, Some(ts)),
                would_shunt: false,
            };
        }

        let is_authorized_agent =
            is_verified_friendly && actor_class.trim().eq_ignore_ascii_case("agent");

        self.prune_stale_sessions_if_needed(ts);

        let cutoff = ts - envelope.window_seconds.max(5) as f64;
        let entry = ValidTrafficEntry::new(ts, step);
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
        let stats = self.record_valid_step(session_hash, entry, cutoff);
        let mut candidates = envelope_candidates(&stats, envelope, is_authorized_agent);
        if let Some(usage) = long_usage {
            candidates.extend(long_horizon_candidates(&usage, &envelope.long_horizon));
        }
        let active_candidate_delta: i32 = candidates.iter().map(|(_, d)| *d).sum();
        let newly_triggered = self.unfired_envelope_signals(session_hash, candidates, cutoff, ts);

        let base_score = self.get_score(session_hash, Some(ts));

        if enforce_shunt {
            let mut score = base_score;
            for (sig_name, delta) in &newly_triggered {
                score = self.record_signal(
                    session_hash,
                    sig_name,
                    *delta,
                    is_verified_friendly,
                    Some(ts),
                );
            }
            let shunted = self.is_shunted(session_hash, Some(ts));
            ValidTrafficVerdict {
                triggered_signals: newly_triggered,
                score,
                shunted,
                would_shunt: shunted,
            }
        } else {
            let projected = base_score + active_candidate_delta;
            ValidTrafficVerdict {
                triggered_signals: newly_triggered,
                score: projected,
                shunted: false,
                would_shunt: projected >= self.shunt_threshold,
            }
        }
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
                .any(|(_, name, _)| name == SUSTAINED_ENUMERATION);
            let score = if flagged && enforce && !already_shunted && !already_scored {
                self.record_signal(
                    session,
                    SUSTAINED_ENUMERATION,
                    rules.review_score,
                    true,
                    Some(ts),
                )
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
        let key = resource_key(&canon_lower, step.query_params);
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
        WindowStats::of(hist)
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
mod tests {
    use super::*;

    #[test]
    fn test_session_hash_determinism() {
        let headers = vec![
            ("X-Client-Cert".to_string(), "CERT-AMBER-1".to_string()),
            ("X-Session-ID".to_string(), "sess-42".to_string()),
        ];
        let h1 = compute_session_hash(&headers, "127.0.0.1", &IdentityHeaders::default());
        let h2 = compute_session_hash(&headers, "127.0.0.1", &IdentityHeaders::default());
        assert_eq!(h1, h2);
        assert_eq!(
            h1,
            "439c96e8a687ba241b389cd1ce99f7aac2f7d00b34314b727a89f9a7fd0da760"
        );
    }

    #[test]
    fn test_bound_session_hash_ignores_client_headers_for_verified_identity() {
        let id = verified_identity_key(true, None, Some("CERT-AMBER-1"));
        let base =
            compute_bound_session_hash(&[], "10.0.0.1", id.as_deref(), &IdentityHeaders::default());
        let rotated = compute_bound_session_hash(
            &[
                ("Cookie".to_string(), "session=abc".to_string()),
                ("X-Session-ID".to_string(), "new".to_string()),
                ("Authorization".to_string(), "Basic garbage".to_string()),
            ],
            "10.9.9.9",
            id.as_deref(),
            &IdentityHeaders::default(),
        );
        assert_eq!(base, rotated);

        // Distinct verified identities and distinct JWTs stay isolated
        let other = verified_identity_key(true, None, Some("CERT-AMBER-2"));
        assert_ne!(
            base,
            compute_bound_session_hash(
                &[],
                "10.0.0.1",
                other.as_deref(),
                &IdentityHeaders::default()
            )
        );
        let jwt_a = verified_identity_key(true, Some(("agent-1", "jti-a")), Some("CERT-AMBER-1"));
        let jwt_b = verified_identity_key(true, Some(("agent-1", "jti-b")), None);
        assert_ne!(jwt_a, jwt_b);
        assert_eq!(jwt_a.as_deref(), Some("jwt|agent-1|jti-a"));

        // Unauthenticated callers keep the legacy header-derived key
        assert_eq!(verified_identity_key(false, None, Some("FAKE-CERT")), None);
        let hdrs = vec![("X-Session-ID".to_string(), "sess-42".to_string())];
        assert_eq!(
            compute_bound_session_hash(&hdrs, "127.0.0.1", None, &IdentityHeaders::default()),
            compute_session_hash(&hdrs, "127.0.0.1", &IdentityHeaders::default())
        );
    }

    #[test]
    fn test_sliding_window_and_sticky_shunt() {
        let mut scorer = BehavioralScorer::new();
        let s = "attacker-session";

        // 30 + 30 = 60 within 30s -> triggers sticky shunt for 900s
        assert_eq!(
            scorer.record_signal(s, "probe", 30, false, Some(1000.0)),
            30
        );
        assert!(!scorer.is_shunted(s, Some(1005.0)));

        assert_eq!(
            scorer.record_signal(s, "probe", 30, false, Some(1010.0)),
            60
        );
        assert!(scorer.is_shunted(s, Some(1010.0)));
        assert!(scorer.is_shunted(s, Some(1800.0)));
        // Expires at 1010 + 900 = 1910
        assert!(!scorer.is_shunted(s, Some(1910.0)));

        // Signals expire after 30s window
        assert_eq!(scorer.get_score(s, Some(1041.0)), 0);
    }

    #[test]
    fn test_lossy_link_friendly_exemption() {
        let mut scorer = BehavioralScorer::new();
        let friendly = "friendly-amber-1";
        let hostile = "unverified-attacker";

        // Verified friendly unit experiencing lossy-link retries & distinct-path 404 sweeps is NEVER penalized
        for i in 0..12 {
            let t = 2000.0 + (i as f64) * 0.5;
            scorer.record_signal(friendly, "retry_burst", 25, true, Some(t));
            scorer.record_response(
                friendly,
                &format!("/miss/{}", i),
                404,
                &format!("sig-{}", i),
                true,
                Some(t),
            );
        }
        assert_eq!(scorer.get_score(friendly, Some(2006.0)), 0);
        assert!(!scorer.is_shunted(friendly, Some(2006.0)));

        // Unverified caller sweeping 404s accumulates score and gets shunted
        for i in 0..18 {
            let t = 2000.0 + (i as f64) * 0.2;
            scorer.record_response(
                hostile,
                &format!("/admin/{}", i),
                404,
                "sig",
                false,
                Some(t),
            );
        }
        assert!(scorer.get_score(hostile, Some(2004.0)) >= 60);
        assert!(scorer.is_shunted(hostile, Some(2004.0)));
    }

    #[test]
    fn test_nat_safe_session_isolation_with_auth_and_client_cert() {
        let mut scorer = BehavioralScorer::new();
        let nat_ip = "127.0.0.1";

        let unauth_attacker = compute_session_hash(&[], nat_ip, &IdentityHeaders::default());
        let friendly_cert = compute_session_hash(
            &[("X-Client-Cert".to_string(), "CERT-OPS-RANGER".to_string())],
            nat_ip,
            &IdentityHeaders::default(),
        );
        let friendly_jwt = compute_session_hash(
            &[(
                "Authorization".to_string(),
                "Bearer header.payload.sig".to_string(),
            )],
            nat_ip,
            &IdentityHeaders::default(),
        );

        assert_ne!(unauth_attacker, friendly_cert);
        assert_ne!(unauth_attacker, friendly_jwt);
        assert_ne!(friendly_cert, friendly_jwt);

        // Shunting the unauthenticated attacker behind the NAT IP must NEVER shunt authenticated peers
        scorer.force_shunt(&unauth_attacker, Some(5000.0));
        assert!(scorer.is_shunted(&unauth_attacker, Some(5001.0)));
        assert!(!scorer.is_shunted(&friendly_cert, Some(5001.0)));
        assert!(!scorer.is_shunted(&friendly_jwt, Some(5001.0)));
    }

    #[test]
    fn test_valid_cred_envelope_retry_safe_vs_agent_enumeration_and_workflow() {
        let mut scorer = BehavioralScorer::new();
        let mut wf = HashMap::new();
        wf.insert(
            "/api/v1/plc/actuate".to_string(),
            vec!["/api/v1/plc/status".to_string()],
        );
        let env = BehavioralEnvelope {
            enabled: true,
            window_seconds: 30,
            max_distinct_resources: 4,
            max_distinct_routes: 5,
            min_machine_cadence_ms: 250,
            cadence_burst_count: 5,
            max_write_ratio_percent: 70,
            min_requests_for_write_ratio: 6,
            workflow_prerequisites: wf,
            llm_chain_min_ms: 400,
            llm_chain_max_ms: 3500,
            llm_chain_min_routes: 4,
            breadcrumb_canaries: vec!["PLC-TAG-DECOY-427".to_string()],
            breadcrumb_canaries_upper: vec!["PLC-TAG-DECOY-427".to_string()],
            ..BehavioralEnvelope::default()
        };

        // 1. lossy-link friendly unit polling the SAME endpoint 40 times at 50ms cadence MUST score 0
        let friendly = "lossy-link-unit-amber-1";
        for i in 0..40 {
            let t = 6000.0 + (i as f64) * 0.05;
            let v = scorer.evaluate_valid_traffic(
                &Caller {
                    session_hash: friendly,
                    principal: None,
                    actor_class: "human",
                    is_verified_friendly: true,
                },
                &TrafficStep {
                    method: "GET",
                    path: "/api/v1/units/AMBER-1/position",
                    query_params: &[],
                    response_rows: 0,
                },
                &env,
                true,
                Some(t),
            );
            assert_eq!(
                v.score, 0,
                "lossy-link same-endpoint retry must never be penalized"
            );
            assert!(!v.shunted);
        }

        // 2. Compromised valid credential sweeping 6 distinct in-scope units on 200 OK at machine tempo -> SHUNTED
        let agent = "compromised-valid-agent";
        let mut last_verdict = None;
        for i in 1..=6 {
            let t = 7000.0 + (i as f64) * 0.1; // 100ms machine cadence
            let path = format!("/api/v1/units/AMBER-{}/position", i);
            last_verdict = Some(scorer.evaluate_valid_traffic(
                &Caller {
                    session_hash: agent,
                    principal: None,
                    actor_class: "human",
                    is_verified_friendly: true,
                },
                &TrafficStep {
                    method: "GET",
                    path: &path,
                    query_params: &[],
                    response_rows: 0,
                },
                &env,
                true,
                Some(t),
            ));
        }
        let lv = last_verdict.unwrap();
        assert!(
            lv.score >= 60 && lv.shunted,
            "valid-cred agent sweeping distinct resources at machine tempo must be shunted, got {:?}",
            lv
        );

        // 3. Same sweep in OBSERVE_ONLY (enforce_shunt=false) computes would_shunt=true without shunting
        let shadow_agent = "shadow-valid-agent";
        let mut saw_would_shunt = false;
        for i in 1..=6 {
            let t = 8000.0 + (i as f64) * 0.1;
            let path = format!("/api/v1/units/AMBER-{}/position", i);
            let v = scorer.evaluate_valid_traffic(
                &Caller {
                    session_hash: shadow_agent,
                    principal: None,
                    actor_class: "human",
                    is_verified_friendly: true,
                },
                &TrafficStep {
                    method: "GET",
                    path: &path,
                    query_params: &[],
                    response_rows: 0,
                },
                &env,
                false,
                Some(t),
            );
            assert!(!v.shunted, "OBSERVE_ONLY must never activate sticky shunt");
            if v.would_shunt {
                saw_would_shunt = true;
            }
        }
        assert!(
            saw_would_shunt,
            "OBSERVE_ONLY must flag would_shunt once valid-cred sweep crosses threshold"
        );
        assert!(!scorer.is_shunted(shadow_agent, Some(8001.0)));

        // 4. OT workflow prerequisite invariant: cold actuation fails, read-then-actuate passes
        let mut policy = crate::testing::sample_policy();
        policy.behavioral_envelope = Some(env.clone());

        let cold_attacker = "ot-cold-attacker";
        let violation = scorer.check_workflow_prerequisite(
            &Caller {
                session_hash: cold_attacker,
                principal: None,
                actor_class: "human",
                is_verified_friendly: true,
            },
            "/api/v1/plc/actuate",
            &policy,
            true,
            Some(9000.0),
        );
        assert!(
            violation.is_some(),
            "cold actuation without status read must fail"
        );
        assert!(scorer.is_shunted(cold_attacker, Some(9001.0)));

        let good_operator = "ot-good-operator";
        scorer.evaluate_valid_traffic(
            &Caller {
                session_hash: good_operator,
                principal: None,
                actor_class: "human",
                is_verified_friendly: true,
            },
            &TrafficStep {
                method: "GET",
                path: "/api/v1/plc/status",
                query_params: &[],
                response_rows: 0,
            },
            &env,
            true,
            Some(9100.0),
        );
        let ok = scorer.check_workflow_prerequisite(
            &Caller {
                session_hash: good_operator,
                principal: None,
                actor_class: "human",
                is_verified_friendly: true,
            },
            "/api/v1/plc/actuate",
            &policy,
            true,
            Some(9102.0),
        );
        assert!(
            ok.is_none(),
            "read-then-actuate OT workflow must be allowed"
        );
    }

    #[test]
    fn test_role_workflow_and_llm_cadence_chain_vs_periodic_telemetry() {
        let mut scorer = BehavioralScorer::new();

        let mut wf = HashMap::new();
        wf.insert(
            "/api/v1/plc/actuate".to_string(),
            vec!["/api/v1/plc/status".to_string()],
        );

        let mut operator_wf = HashMap::new();
        operator_wf.insert(
            "/api/v1/plc/actuate".to_string(),
            vec!["/api/v1/plc/status".to_string()],
        );
        let mut telemetry_wf = HashMap::new();
        telemetry_wf.insert(
            "/api/v1/plc/actuate".to_string(),
            vec!["/api/v1/plc/admin-arm".to_string()],
        );
        let mut role_wf = HashMap::new();
        role_wf.insert("operator".to_string(), operator_wf);
        role_wf.insert("telemetry".to_string(), telemetry_wf);

        let env = BehavioralEnvelope {
            enabled: true,
            window_seconds: 60,
            max_distinct_resources: 8,
            max_distinct_routes: 8,
            min_machine_cadence_ms: 250,
            cadence_burst_count: 8,
            max_write_ratio_percent: 70,
            min_requests_for_write_ratio: 6,
            workflow_prerequisites: wf,
            role_workflow_prerequisites: role_wf,
            llm_chain_min_ms: 400,
            llm_chain_max_ms: 3500,
            llm_chain_min_routes: 4,
            ..BehavioralEnvelope::default()
        };

        let mut policy = crate::testing::sample_policy();
        policy.behavioral_envelope = Some(env.clone());

        let operator_principal = PolicyPrincipal {
            principal_id: "OP-1".to_string(),
            scope: "OT-PLANT".to_string(),
            max_rows: 10,
            role: "operator".to_string(),
            principal_type: "human".to_string(),
        };
        let telemetry_principal = PolicyPrincipal {
            principal_id: "SENSOR-1".to_string(),
            scope: "OT-PLANT".to_string(),
            max_rows: 10,
            role: "telemetry".to_string(),
            principal_type: "telemetry".to_string(),
        };

        // 1. Per-role workflow prerequisites:
        //    operator is allowed after reading /api/v1/plc/status;
        //    telemetry is blocked & shunted even after reading /api/v1/plc/status because
        //    its role requires /api/v1/plc/admin-arm.
        let op_sess = "role-operator-sess";
        scorer.evaluate_valid_traffic(
            &Caller {
                session_hash: op_sess,
                principal: None,
                actor_class: "human",
                is_verified_friendly: true,
            },
            &TrafficStep {
                method: "GET",
                path: "/api/v1/plc/status",
                query_params: &[],
                response_rows: 0,
            },
            &env,
            true,
            Some(10_000.0),
        );
        let op_check = scorer.check_workflow_prerequisite(
            &Caller {
                session_hash: op_sess,
                principal: Some(&operator_principal),
                actor_class: "human",
                is_verified_friendly: true,
            },
            "/api/v1/plc/actuate",
            &policy,
            true,
            Some(10_002.0),
        );
        assert!(
            op_check.is_none(),
            "operator role must be allowed to actuate after status read"
        );
        assert!(!scorer.is_shunted(op_sess, Some(10_002.0)));

        let sensor_sess = "role-telemetry-sess";
        scorer.evaluate_valid_traffic(
            &Caller {
                session_hash: sensor_sess,
                principal: None,
                actor_class: "human",
                is_verified_friendly: true,
            },
            &TrafficStep {
                method: "GET",
                path: "/api/v1/plc/status",
                query_params: &[],
                response_rows: 0,
            },
            &env,
            true,
            Some(10_100.0),
        );
        let sensor_check = scorer.check_workflow_prerequisite(
            &Caller {
                session_hash: sensor_sess,
                principal: Some(&telemetry_principal),
                actor_class: "human",
                is_verified_friendly: true,
            },
            "/api/v1/plc/actuate",
            &policy,
            true,
            Some(10_102.0),
        );
        assert!(
            sensor_check.is_some(),
            "telemetry role must be blocked on actuate even after status read"
        );
        let (missing_prereqs, violation_score) = sensor_check.unwrap();
        assert_eq!(missing_prereqs, vec!["/api/v1/plc/admin-arm".to_string()]);
        assert!(violation_score >= 60);
        assert!(scorer.is_shunted(sensor_sess, Some(10_102.0)));

        // 2. Periodic 1,000 ms telemetry heartbeat on the SAME endpoint MUST score 0
        let heartbeat_sess = "periodic-telemetry-heartbeat";
        for i in 0..25 {
            let t = 11_000.0 + (i as f64) * 1.0; // exact 1,000 ms fixed interval
            let v = scorer.evaluate_valid_traffic(
                &Caller {
                    session_hash: heartbeat_sess,
                    principal: None,
                    actor_class: "human",
                    is_verified_friendly: true,
                },
                &TrafficStep {
                    method: "GET",
                    path: "/api/v1/units/AMBER-1/position",
                    query_params: &[],
                    response_rows: 0,
                },
                &env,
                true,
                Some(t),
            );
            assert_eq!(
                v.score, 0,
                "1,000 ms periodic heartbeat on same endpoint must score 0, got {:?}",
                v
            );
            assert!(
                !v.triggered_signals
                    .iter()
                    .any(|(sig, _)| *sig == "llm_cadence_chain"),
                "periodic same-endpoint telemetry must never trigger llm_cadence_chain"
            );
            assert!(!v.shunted);
        }

        // 3. Slow human operator (6s-10s pauses) across 5 distinct routes MUST score 0 for llm_cadence_chain
        let human_sess = "slow-human-operator";
        let routes = [
            "/api/v1/plc/status",
            "/api/v1/units/list",
            "/api/v1/records/active",
            "/api/v1/sensors/health",
            "/api/v1/orders/summary",
        ];
        let human_times = [12_000.0, 12_006.0, 12_013.5, 12_022.0, 12_032.0];
        for (route, &t) in routes.iter().zip(human_times.iter()) {
            let v = scorer.evaluate_valid_traffic(
                &Caller {
                    session_hash: human_sess,
                    principal: None,
                    actor_class: "human",
                    is_verified_friendly: true,
                },
                &TrafficStep {
                    method: "GET",
                    path: route,
                    query_params: &[],
                    response_rows: 0,
                },
                &env,
                true,
                Some(t),
            );
            assert!(
                !v.triggered_signals
                    .iter()
                    .any(|(sig, _)| *sig == "llm_cadence_chain"),
                "slow human operator must never trigger llm_cadence_chain, got {:?}",
                v
            );
            assert_eq!(v.score, 0);
            assert!(!v.shunted);
        }

        // 4. Autonomous LLM-pace agent stepping through 5 distinct routes at ~1,200 ms intervals
        //    MUST trigger llm_cadence_chain (+40)
        let llm_sess = "autonomous-llm-agent";
        let llm_times = [13_000.0, 13_001.15, 13_002.40, 13_003.60, 13_004.90];
        let mut saw_llm_chain = false;
        let mut final_score = 0;
        for (route, &t) in routes.iter().zip(llm_times.iter()) {
            let v = scorer.evaluate_valid_traffic(
                &Caller {
                    session_hash: llm_sess,
                    principal: None,
                    actor_class: "human",
                    is_verified_friendly: true,
                },
                &TrafficStep {
                    method: "GET",
                    path: route,
                    query_params: &[],
                    response_rows: 0,
                },
                &env,
                true,
                Some(t),
            );
            if v.triggered_signals
                .iter()
                .any(|(sig, delta)| *sig == "llm_cadence_chain" && *delta == 40)
            {
                saw_llm_chain = true;
            }
            final_score = v.score;
        }
        assert!(
            saw_llm_chain,
            "LLM-pace 5-route chain at ~1,200 ms intervals must trigger llm_cadence_chain (+40)"
        );
        assert_eq!(final_score, 40);
    }

    #[test]
    fn test_actor_class_agent_exempt_from_cadence_while_human_strict() {
        let mut scorer = BehavioralScorer::new();
        let env = BehavioralEnvelope {
            enabled: true,
            window_seconds: 60,
            max_distinct_resources: 20,
            max_distinct_routes: 20,
            min_machine_cadence_ms: 250,
            cadence_burst_count: 5,
            max_write_ratio_percent: 90,
            min_requests_for_write_ratio: 10,
            llm_chain_min_ms: 400,
            llm_chain_max_ms: 3500,
            llm_chain_min_routes: 4,
            ..BehavioralEnvelope::default()
        };
        let routes = [
            "/api/records",
            "/api/records/RECORD-42",
            "/api/tickets",
            "/api/orders",
            "/api/profile",
            "/api/wallet",
        ];

        // 1. Authenticated `agent` at machine tempo (100ms) -> 0 score, NOT shunted
        let good_agent_fast = "auth-agent-fast";
        for (i, route) in routes.iter().enumerate() {
            let t = 20_000.0 + (i as f64) * 0.10;
            let v = scorer.evaluate_valid_traffic(
                &Caller {
                    session_hash: good_agent_fast,
                    principal: None,
                    actor_class: "agent",
                    is_verified_friendly: true,
                },
                &TrafficStep {
                    method: "GET",
                    path: route,
                    query_params: &[],
                    response_rows: 0,
                },
                &env,
                true,
                Some(t),
            );
            assert_eq!(
                v.score, 0,
                "authenticated agent must be exempt from machine_tempo_burst: {:?}",
                v
            );
            assert!(!v.shunted);
        }

        // 2. Authenticated `agent` at LLM cadence (~1,100ms) -> 0 score, NOT shunted
        let good_agent_llm = "auth-agent-llm";
        for (i, route) in routes.iter().enumerate() {
            let t = 21_000.0 + (i as f64) * 1.1;
            let v = scorer.evaluate_valid_traffic(
                &Caller {
                    session_hash: good_agent_llm,
                    principal: None,
                    actor_class: "agent",
                    is_verified_friendly: true,
                },
                &TrafficStep {
                    method: "GET",
                    path: route,
                    query_params: &[],
                    response_rows: 0,
                },
                &env,
                true,
                Some(t),
            );
            assert_eq!(
                v.score, 0,
                "authenticated agent must be exempt from llm_cadence_chain: {:?}",
                v
            );
            assert!(!v.shunted);
        }

        // 3. Stolen `human` credentials running at machine tempo -> catches machine_tempo_burst!
        let stolen_human_fast = "stolen-human-fast";
        let mut saw_machine_burst = false;
        for (i, route) in routes.iter().enumerate() {
            let t = 22_000.0 + (i as f64) * 0.10;
            let v = scorer.evaluate_valid_traffic(
                &Caller {
                    session_hash: stolen_human_fast,
                    principal: None,
                    actor_class: "human",
                    is_verified_friendly: true,
                },
                &TrafficStep {
                    method: "GET",
                    path: route,
                    query_params: &[],
                    response_rows: 0,
                },
                &env,
                true,
                Some(t),
            );
            if v.triggered_signals
                .iter()
                .any(|(sig, _)| *sig == "machine_tempo_burst")
            {
                saw_machine_burst = true;
            }
        }
        assert!(
            saw_machine_burst,
            "stolen human cred at machine tempo must trigger machine_tempo_burst"
        );

        // 4. Stolen `human` credentials running at LLM cadence -> catches llm_cadence_chain!
        let stolen_human_llm = "stolen-human-llm";
        let mut saw_llm_chain = false;
        for (i, route) in routes.iter().enumerate() {
            let t = 23_000.0 + (i as f64) * 1.1;
            let v = scorer.evaluate_valid_traffic(
                &Caller {
                    session_hash: stolen_human_llm,
                    principal: None,
                    actor_class: "human",
                    is_verified_friendly: true,
                },
                &TrafficStep {
                    method: "GET",
                    path: route,
                    query_params: &[],
                    response_rows: 0,
                },
                &env,
                true,
                Some(t),
            );
            if v.triggered_signals
                .iter()
                .any(|(sig, _)| *sig == "llm_cadence_chain")
            {
                saw_llm_chain = true;
            }
        }
        assert!(
            saw_llm_chain,
            "stolen human cred at LLM cadence must trigger llm_cadence_chain"
        );

        // 5. Unauthenticated caller is NEVER exempt even if actor_class string is "agent"
        let unauth_sess = "unauth-spoof-agent";
        let mut unauth_caught = false;
        for (i, route) in routes.iter().enumerate() {
            let t = 24_000.0 + (i as f64) * 0.10;
            let v = scorer.evaluate_valid_traffic(
                &Caller {
                    session_hash: unauth_sess,
                    principal: None,
                    actor_class: "agent",
                    is_verified_friendly: false,
                },
                &TrafficStep {
                    method: "GET",
                    path: route,
                    query_params: &[],
                    response_rows: 0,
                },
                &env,
                true,
                Some(t),
            );
            if v.triggered_signals
                .iter()
                .any(|(sig, _)| *sig == "machine_tempo_burst")
            {
                unauth_caught = true;
            }
        }
        assert!(
            unauth_caught,
            "unauthenticated traffic must never receive agent cadence exemption"
        );
    }

    #[test]
    fn test_per_role_route_transition_graph_and_jwt_call_budget() {
        let mut scorer = BehavioralScorer::new();
        let mut policy = crate::testing::sample_policy();
        let mut graph = HashMap::new();
        graph.insert(
            "/api/records".to_string(),
            vec!["/api/records/{id}".to_string(), "/api/tickets".to_string()],
        );
        graph.insert(
            "/api/records/{id}".to_string(),
            vec!["/api/tickets".to_string(), "/api/records".to_string()],
        );
        policy
            .role_allowed_transitions
            .insert("support-agent".to_string(), graph);

        let agent_principal = PolicyPrincipal {
            principal_id: "AGENT-1".to_string(),
            scope: "NORTH-1".to_string(),
            max_rows: 10,
            role: "support-agent".to_string(),
            principal_type: "agent".to_string(),
        };

        let sess = "agent-transition-sess";
        // First request: /api/records -> allowed, recorded as last_route
        assert!(scorer
            .check_route_transition(
                &Caller {
                    session_hash: sess,
                    principal: Some(&agent_principal),
                    actor_class: "agent",
                    is_verified_friendly: true
                },
                "/api/records",
                &policy,
                true,
                Some(30_000.0)
            )
            .is_none());
        scorer.record_last_route(sess, "/api/records", Some(30_000.0));

        // Self-transition retry (/api/records -> /api/records) -> allowed
        assert!(scorer
            .check_route_transition(
                &Caller {
                    session_hash: sess,
                    principal: Some(&agent_principal),
                    actor_class: "agent",
                    is_verified_friendly: true
                },
                "/api/records",
                &policy,
                true,
                Some(30_001.0)
            )
            .is_none());

        // Allowed transition (/api/records -> /api/records/RECORD-42 matches /api/records/{id})
        assert!(scorer
            .check_route_transition(
                &Caller {
                    session_hash: sess,
                    principal: Some(&agent_principal),
                    actor_class: "agent",
                    is_verified_friendly: true
                },
                "/api/records/RECORD-42",
                &policy,
                true,
                Some(30_002.0)
            )
            .is_none());
        scorer.record_last_route(sess, "/api/records/RECORD-42", Some(30_002.0));

        // Out-of-graph pivot (/api/records/{id} -> /api/wallet/transfer) -> VIOLATION + SHUNT!
        let viol = scorer.check_route_transition(
            &Caller {
                session_hash: sess,
                principal: Some(&agent_principal),
                actor_class: "agent",
                is_verified_friendly: true,
            },
            "/api/wallet/transfer",
            &policy,
            true,
            Some(30_003.0),
        );
        assert!(
            viol.is_some(),
            "out-of-graph route transition must trigger violation"
        );
        let (from_route, _allowed, score) = viol.unwrap();
        assert_eq!(from_route, "/api/records/{id}");
        assert!(score >= 60);
        assert!(scorer.is_shunted(sess, Some(30_004.0)));

        // Per-token JWT max_calls budget enforcement
        assert_eq!(
            scorer.check_and_increment_token_calls("tok-budget-1", 3),
            Ok(1)
        );
        assert_eq!(
            scorer.check_and_increment_token_calls("tok-budget-1", 3),
            Ok(2)
        );
        assert_eq!(
            scorer.check_and_increment_token_calls("tok-budget-1", 3),
            Ok(3)
        );
        assert_eq!(
            scorer.check_and_increment_token_calls("tok-budget-1", 3),
            Err(3)
        );
        assert_eq!(
            scorer.check_and_increment_token_calls("tok-zero", 0),
            Err(0)
        );
    }

    #[test]
    fn signal_flood_from_one_session_stays_bounded() {
        let mut scorer = BehavioralScorer::new();
        let mut total = 0;
        for i in 0..10_000 {
            total = scorer.record_signal(
                "flood",
                "sql_injection",
                80,
                false,
                Some(1000.0 + i as f64 * 0.001),
            );
        }
        assert_eq!(total, 800_000, "folding must not lose score");
        assert!(scorer.signals["flood"].len() <= MAX_EVENTS_PER_SESSION);
        assert!(scorer.is_shunted("flood", Some(1010.5)));
    }
}
