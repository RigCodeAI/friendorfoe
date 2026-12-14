//! Behavioral anomaly scorer and sticky per-session shunt.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::clock::SharedClock;
use crate::horizon::{HorizonTracker, HorizonUsage};
use crate::invariants::get_header_ci;
use crate::jwt::StepUpProof;
use crate::policy::{
    BehavioralEnvelope, ClientClass, IdentityHeaders, LongHorizon, PolicyConfig, PolicyPrincipal,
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

/// Normalize a concrete URL path into a route template by collapsing dynamic ID segments
/// (numbers, UUIDs, hex digests, or prefixed identifiers like `ORDER-17`, `PLC-04`, `NODE_12`)
/// into `{id}` so distinct-resource fan-out and route transitions can be tracked accurately.
pub fn normalize_route_template(path: &str) -> String {
    let canon = PolicyConfig::canonicalize_route_path(path);
    template_from_canonical(&canon)
}

fn template_from_canonical(canon: &str) -> String {
    let mut out = String::with_capacity(canon.len());
    let mut prev_lower = String::new();
    for seg in canon.trim_start_matches('/').split('/') {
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
        out.push('/');
        out.push_str(if is_dynamic_segment(seg, after_collection) {
            "{id}"
        } else {
            seg
        });
        prev_lower.clear();
        prev_lower.push_str(seg);
        prev_lower.make_ascii_lowercase();
    }
    out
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
    // Static action names have no digits.
    after_collection && seg.bytes().any(|b| b.is_ascii_digit())
}

#[derive(Debug, Clone)]
struct ValidTrafficEntry {
    catalog: Option<crate::catalog::Read>,
    ts: f64,
    method: std::borrow::Cow<'static, str>,
    // The lowercased canonical path is the prefix before the appended query.
    path_len: usize,
    route_template: Box<str>,
    resource_key: Box<str>,
    dynamic_read: bool,
    is_write: bool,
}

/// What counts as one resource: the lowercased canonical path, plus the query
/// parameters in sorted order when there are any.
fn resource_key(mut path: String, query_params: &[(String, String)]) -> String {
    if !query_params.is_empty() {
        let mut sorted: Vec<_> = query_params.iter().collect();
        sorted.sort_unstable();
        for (i, (k, v)) in sorted.into_iter().enumerate() {
            path.push(if i == 0 { '?' } else { '&' });
            path.push_str(k);
            path.push('=');
            path.push_str(v);
        }
        path.make_ascii_lowercase();
    }
    path
}

impl ValidTrafficEntry {
    fn path(&self) -> &str {
        &self.resource_key[..self.path_len]
    }

    fn new(ts: f64, step: &TrafficStep<'_>) -> Self {
        use std::borrow::Cow;
        let mut canon = PolicyConfig::canonicalize_route_path(step.path);
        let route_template = template_from_canonical(&canon).into_boxed_str();
        canon.make_ascii_lowercase();
        let method = match step.method {
            "GET" => Cow::Borrowed("GET"),
            "POST" => Cow::Borrowed("POST"),
            "PUT" => Cow::Borrowed("PUT"),
            "PATCH" => Cow::Borrowed("PATCH"),
            "DELETE" => Cow::Borrowed("DELETE"),
            other => Cow::Owned(other.to_ascii_uppercase()),
        };
        Self {
            ts,
            catalog: None,
            path_len: canon.len(),
            resource_key: resource_key(canon, step.query_params).into_boxed_str(),
            dynamic_read: method == "GET" && route_template.split('/').any(|part| part == "{id}"),
            is_write: matches!(method.as_ref(), "POST" | "PUT" | "PATCH" | "DELETE"),
            route_template,
            method,
        }
    }
}

/// What one session's sliding window of successful requests looks like.
struct WindowStats {
    catalog: bool,
    distinct_resources: usize,
    distinct_routes: usize,
    most_reads_on_template: usize,
    /// Distinct reads on the final step’s template if it added a new path.
    new_read_count: usize,
    /// Timestamps of requests that were not repeats of an earlier read.
    non_dup_timestamps: Vec<f64>,
    /// Timestamps at which the session moved to a different route or resource.
    switch_timestamps: Vec<f64>,
    total_reqs: usize,
    write_reqs: usize,
    /// For each write that had a request before it in the window, the gap
    /// between the two in milliseconds.
    write_dwells_ms: Vec<f64>,
}

impl WindowStats {
    fn of<'a>(
        hist: impl Iterator<Item = &'a ValidTrafficEntry> + Clone,
        read_cutoff: Option<f64>,
    ) -> Self {
        // A single-method window needs no second set for (method, resource).
        // For a single template of query-free GETs entirely inside the sweep
        // window, that same resource set also counts distinct read paths.
        let first = hist.clone().next();
        let same_method = first.is_some_and(|head| hist.clone().all(|e| e.method == head.method));
        let same_route = first.is_some_and(|head| {
            hist.clone()
                .all(|e| e.route_template == head.route_template)
        });
        let reuse_reads = same_route
            && same_method
            && read_cutoff.is_some_and(|cutoff| {
                hist.clone()
                    .all(|e| e.dynamic_read && e.ts >= cutoff && e.path_len == e.resource_key.len())
            });
        let capacity = hist
            .size_hint()
            .1
            .unwrap_or(0)
            .min(MAX_VALID_HISTORY_PER_SESSION);
        let mut reads: HashMap<&str, HashSet<&str>> = HashMap::new();
        let mut most_reads_on_template = 0;
        let mut new_read_count = 0;
        let mut res_set: HashSet<&str> = HashSet::with_capacity(capacity);
        let mut route_set: HashSet<&str> = HashSet::new();
        let mut seen_pair: HashSet<(&str, &str)> =
            HashSet::with_capacity(if same_method { 0 } else { capacity });
        let mut non_dup_timestamps = Vec::with_capacity(capacity);
        let mut switch_timestamps = Vec::with_capacity(capacity);
        let mut prev_step: Option<(&str, &str)> = None;
        let mut write_reqs: usize = 0;
        let mut write_dwells_ms: Vec<f64> = Vec::new();
        let mut prev_ts: Option<f64> = None;

        let mut total_reqs = 0;
        let mut group = None;
        for e in hist {
            if total_reqs == 0 {
                group = e.catalog.filter(|read| read.list);
            } else if let Some(first) = group {
                if total_reqs > first.limit
                    || !e
                        .catalog
                        .is_some_and(|next| !next.list && next.tag == first.tag)
                {
                    group = None;
                }
            }
            total_reqs += 1;
            if let (true, Some(prev)) = (e.is_write, prev_ts) {
                write_dwells_ms.push(((e.ts - prev) * 1000.0).max(0.0));
            }
            prev_ts = Some(e.ts);
            let novel = res_set.insert(e.resource_key.as_ref());
            if !same_route {
                route_set.insert(e.route_template.as_ref());
            }
            new_read_count = 0;
            // Only concrete GET paths under an ID-bearing route count.
            // Re-reading the same path with new query options adds nothing.
            if reuse_reads {
                most_reads_on_template = res_set.len();
                if novel {
                    new_read_count = res_set.len();
                }
            } else if read_cutoff.is_some_and(|cutoff| e.ts >= cutoff) && e.dynamic_read {
                let paths = reads.entry(&e.route_template).or_default();
                if paths.insert(e.path()) {
                    new_read_count = paths.len();
                }
                most_reads_on_template = most_reads_on_template.max(paths.len());
            }
            if e.is_write {
                write_reqs += 1;
            }
            let first_request = if same_method {
                novel
            } else {
                seen_pair.insert((e.method.as_ref(), e.resource_key.as_ref()))
            };
            if e.is_write || first_request {
                non_dup_timestamps.push(e.ts);
            }
            let curr_step = (e.route_template.as_ref(), e.resource_key.as_ref());
            if prev_step != Some(curr_step) {
                switch_timestamps.push(e.ts);
                prev_step = Some(curr_step);
            }
        }
        // Only the complete short window can qualify. Preserve every raw
        // event so expiry, a mixed route, or a write restores normal timing.
        let catalog = group.is_some();
        Self {
            catalog,
            distinct_resources: res_set.len(),
            distinct_routes: if same_route { 1 } else { route_set.len() },
            most_reads_on_template,
            new_read_count,
            non_dup_timestamps,
            switch_timestamps,
            total_reqs,
            write_reqs,
            write_dwells_ms,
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
fn is_machine_tempo_burst(
    stats: &WindowStats,
    envelope: &BehavioralEnvelope,
    count: usize,
) -> bool {
    if count <= 1 || envelope.min_machine_cadence_ms == 0 || stats.non_dup_timestamps.len() < count
    {
        return false;
    }
    let mut gaps = gaps_ms(&stats.non_dup_timestamps);
    sort_f64(&mut gaps);
    gaps.get(gaps.len() / 2)
        .is_some_and(|median_ms| *median_ms <= envelope.min_machine_cadence_ms as f64)
}

/// Oversized burst: more distinct requests in one run than the human client
/// ever sends at once. A run is a sequence whose gaps are all within
/// `burst_gap_ms`. Retries of the same read are not counted.
fn is_oversized_request_burst(stats: &WindowStats, envelope: &BehavioralEnvelope) -> bool {
    if envelope.max_burst_requests == 0 {
        return false;
    }
    let mut run = 1usize;
    let mut longest = usize::from(!stats.non_dup_timestamps.is_empty());
    for gap in gaps_ms(&stats.non_dup_timestamps) {
        run = if gap <= envelope.burst_gap_ms as f64 {
            run + 1
        } else {
            1
        };
        longest = longest.max(run);
    }
    longest > envelope.max_burst_requests
}

/// Write without dwell: enough writes in the window were sent sooner after the
/// request before them than a person takes to read and act.
fn is_write_without_dwell(stats: &WindowStats, envelope: &BehavioralEnvelope) -> bool {
    if envelope.min_write_dwell_ms == 0 {
        return false;
    }
    let floor = envelope.min_write_dwell_ms as f64;
    let fast = stats.write_dwells_ms.iter().filter(|d| **d < floor).count();
    fast >= envelope.fast_write_count.max(1)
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
/// An authorized agent is exempt from the cadence, burst, dwell and
/// client-class signals. `non_console_client` is
/// [`is_non_console_client`] for this request.
fn envelope_candidates(
    stats: &WindowStats,
    envelope: &BehavioralEnvelope,
    is_authorized_agent: bool,
    non_console_client: bool,
    burst_count: usize,
    independent: bool,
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
    let template_fanout = envelope.max_distinct_reads_per_template > 0
        && stats.most_reads_on_template > envelope.max_distinct_reads_per_template;
    if template_fanout {
        candidates.push(("read_template_fanout", 40));
    }
    if !is_authorized_agent && is_machine_tempo_burst(stats, envelope, burst_count) {
        // An expected catalog burst and its template fanout describe the
        // same reads. Retain both signals. Use a distinct name so a later
        // mixed workflow can immediately earn independent timing points.
        let burst = if stats.catalog
            && template_fanout
            && (envelope.group_correlated_signals || independent)
        {
            "catalog_read_burst"
        } else {
            "machine_tempo_burst"
        };
        candidates.push((burst, 35));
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
    if !is_authorized_agent && is_oversized_request_burst(stats, envelope) {
        candidates.push(("oversized_request_burst", 35));
    }
    if !is_authorized_agent && is_write_without_dwell(stats, envelope) {
        candidates.push(("write_without_dwell", 35));
    }
    if !is_authorized_agent && non_console_client {
        candidates.push(("non_console_client", envelope.non_console_client_score));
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
    /// Newly fired signals and their weights. When grouping is enabled
    /// these are incremental contributions, including zero for a signal
    /// covered by a stronger active one.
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
mod tests {
    use super::*;

    #[test]
    fn compact_window_preserves_paths_methods_and_read_cutoffs() {
        let query = [("Z".into(), "X".into()), ("a".into(), "Y".into())];
        let entry = |ts, method, path, query_params| {
            ValidTrafficEntry::new(
                ts,
                &TrafficStep {
                    method,
                    path,
                    query_params,
                    response_rows: 0,
                },
            )
        };
        let mut history = vec![
            entry(1., "GET", "/Units//./A-1;v", &[]),
            entry(2., "get", "/Units/B-2", &[]),
            entry(3., "GET", "/Units/A-1", &[]),
        ];
        let stats = WindowStats::of(history.iter(), Some(1.));
        assert_eq!(stats.non_dup_timestamps, [1., 2.]);
        assert_eq!(stats.switch_timestamps, [1., 2., 3.]);
        assert_eq!((stats.most_reads_on_template, stats.new_read_count), (2, 0));
        let stats = WindowStats::of(history.iter(), Some(2.));
        assert_eq!((stats.most_reads_on_template, stats.new_read_count), (2, 2));
        history.push(entry(4., "GET", "/Units/B-2", &query));
        assert_eq!(&*history[3].resource_key, "/units/b-2?z=x&a=y");
        assert_eq!(history[3].path(), "/units/b-2");
        let stats = WindowStats::of(history.iter(), Some(1.));
        assert_eq!((stats.distinct_resources, stats.new_read_count), (3, 0));
        history.push(entry(5., "HEAD", "/Units/B-2", &query));
        history.push(entry(6., "head", "/Units/B-2", &query));
        history.push(entry(7., "post", "/units/B-2", &[]));
        history.push(entry(8., "POST", "/units/B-2", &[]));
        let stats = WindowStats::of(history.iter(), Some(1.));
        assert_eq!(stats.non_dup_timestamps, [1., 2., 4., 5., 7., 8.]);
        assert_eq!((stats.distinct_routes, stats.write_reqs), (2, 2));
        assert_eq!(stats.write_dwells_ms, [1000., 1000.]);
    }

    #[test]
    fn category_maxima_expire_independently_and_preview_is_read_only() {
        let mut scorer = BehavioralScorer::new();
        scorer.window_seconds = 30.;
        let event = |v| EvidenceScore {
            collection: v,
            ..Default::default()
        };
        assert_eq!(
            scorer.charge_evidence("s", event(40), false, Charge::Enforce, 0.),
            40
        );
        assert_eq!(
            scorer.charge_evidence("s", event(35), false, Charge::Shadow, 5.),
            40
        );
        let write = EvidenceScore {
            mutations: 35,
            ..Default::default()
        };
        assert_eq!(
            scorer.charge_evidence("s", write, true, Charge::ReportOnly, 6.),
            75
        );
        assert!(!scorer.would_shunt("s", Some(6.)));
        assert_eq!(scorer.evidence("s", true, Some(30.)).total(), 40);
        assert_eq!(scorer.evidence("s", true, Some(31.)).total(), 35);
        assert_eq!(scorer.evidence("s", false, Some(31.)).total(), 0);
        assert_eq!(
            scorer.charge_evidence("s", write, false, Charge::Shadow, 32.),
            70
        );
        assert!(scorer.would_shunt("s", Some(32.)));
        assert!(!scorer.is_shunted("s", Some(32.)));
        assert_eq!(scorer.evidence("s", true, Some(36.)).mutations, 35);
        assert_eq!(scorer.evidence("s", true, Some(36.)).collection, 0);
    }

    #[test]
    fn bounded_scoring_preserves_category_maxima_and_saturates() {
        let mut scorer = BehavioralScorer::new();
        for i in 0..MAX_EVENTS_PER_SESSION + 10 {
            let points = EvidenceScore {
                authorization: 40,
                coordination: if i == MAX_EVENTS_PER_SESSION { 30 } else { 0 },
                ..Default::default()
            };
            scorer.charge_evidence("s", points, false, Charge::Enforce, 1.);
        }
        assert_eq!(scorer.signals["s"].len(), MAX_EVENTS_PER_SESSION);
        assert_eq!(scorer.evidence("s", false, Some(1.)).total(), 70);
        assert_eq!(
            scorer.record_signal("s", "custom", i32::MAX, false, Some(1.)),
            i32::MAX
        );
    }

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

    /// Envelope with only the burst and dwell signals able to fire.
    fn burst_dwell_envelope() -> BehavioralEnvelope {
        BehavioralEnvelope {
            enabled: true,
            window_seconds: 30,
            max_distinct_resources: 0,
            max_distinct_routes: 0,
            cadence_burst_count: 0,
            min_requests_for_write_ratio: 0,
            llm_chain_min_routes: 0,
            max_burst_requests: 3,
            burst_gap_ms: 100,
            min_write_dwell_ms: 1500,
            fast_write_count: 1,
            ..BehavioralEnvelope::default()
        }
    }

    /// Replay `(seconds, method, path)` steps for one caller and return every signal that fired.
    fn fired(
        envelope: &BehavioralEnvelope,
        actor_class: &str,
        steps: &[(f64, &str, &str)],
    ) -> Vec<&'static str> {
        let mut scorer = BehavioralScorer::new();
        let mut signals = Vec::new();
        for (at, method, path) in steps {
            let verdict = scorer.evaluate_valid_traffic(
                &Caller {
                    session_hash: "burst-dwell",
                    principal: None,
                    actor_class,
                    is_verified_friendly: true,
                },
                &TrafficStep {
                    method,
                    path,
                    query_params: &[],
                    response_rows: 0,
                },
                envelope,
                true,
                Some(50_000.0 + at),
            );
            signals.extend(verdict.triggered_signals.iter().map(|(name, _)| *name));
        }
        signals
    }

    #[test]
    fn a_page_sized_burst_does_not_score_and_a_larger_one_does() {
        let envelope = burst_dwell_envelope();
        let page = [
            (0.00, "GET", "/api/units/U-1/position"),
            (0.01, "GET", "/api/units/U-1/status"),
            (0.02, "GET", "/api/missions"),
            (6.00, "GET", "/api/units/U-2/position"),
            (6.01, "GET", "/api/units/U-2/status"),
            (6.02, "GET", "/api/reports/daily"),
        ];
        assert!(fired(&envelope, "human", &page).is_empty());

        let batch = [
            (0.00, "GET", "/api/units/U-1/position"),
            (0.01, "GET", "/api/units/U-2/position"),
            (0.02, "GET", "/api/units/U-3/position"),
            (0.03, "GET", "/api/units/U-4/position"),
        ];
        assert_eq!(
            fired(&envelope, "human", &batch),
            vec!["oversized_request_burst"]
        );
    }

    #[test]
    fn retries_of_one_read_do_not_make_a_burst() {
        let envelope = burst_dwell_envelope();
        let retries: Vec<(f64, &str, &str)> = (0..8)
            .map(|i| (i as f64 * 0.01, "GET", "/api/units/U-1/position"))
            .collect();
        assert!(fired(&envelope, "human", &retries).is_empty());
    }

    #[test]
    fn a_gap_wider_than_the_burst_gap_ends_the_run() {
        let envelope = burst_dwell_envelope();
        let spaced = [
            (0.00, "GET", "/api/units/U-1/position"),
            (0.05, "GET", "/api/units/U-2/position"),
            (0.10, "GET", "/api/units/U-3/position"),
            (0.25, "GET", "/api/units/U-4/position"),
            (0.30, "GET", "/api/units/U-5/position"),
        ];
        assert!(fired(&envelope, "human", &spaced).is_empty());
    }

    #[test]
    fn a_write_straight_after_a_read_scores_and_a_considered_one_does_not() {
        let envelope = burst_dwell_envelope();
        let considered = [
            (0.0, "GET", "/api/missions/M-1"),
            (4.0, "POST", "/api/dispatch/assign"),
            (6.5, "POST", "/api/dispatch/confirm"),
        ];
        assert!(fired(&envelope, "human", &considered).is_empty());

        let immediate = [
            (0.0, "GET", "/api/missions/M-1"),
            (1.2, "POST", "/api/dispatch/assign"),
        ];
        assert_eq!(
            fired(&envelope, "human", &immediate),
            vec!["write_without_dwell"]
        );

        // The first request of a window has nothing before it to measure from.
        let alone = [(0.0, "POST", "/api/dispatch/assign")];
        assert!(fired(&envelope, "human", &alone).is_empty());
    }

    #[test]
    fn fast_write_count_sets_how_many_fast_writes_it_takes() {
        let envelope = BehavioralEnvelope {
            fast_write_count: 2,
            ..burst_dwell_envelope()
        };
        let one = [
            (0.0, "GET", "/api/missions/M-1"),
            (1.0, "POST", "/api/dispatch/assign"),
            (5.0, "POST", "/api/dispatch/confirm"),
        ];
        assert!(fired(&envelope, "human", &one).is_empty());

        let two = [
            (0.0, "GET", "/api/missions/M-1"),
            (1.0, "POST", "/api/dispatch/assign"),
            (2.0, "POST", "/api/dispatch/confirm"),
        ];
        assert_eq!(fired(&envelope, "human", &two), vec!["write_without_dwell"]);
    }

    #[test]
    fn an_authorized_agent_is_exempt_from_burst_and_dwell() {
        let envelope = burst_dwell_envelope();
        let steps = [
            (0.00, "GET", "/api/units/U-1/position"),
            (0.01, "GET", "/api/units/U-2/position"),
            (0.02, "GET", "/api/units/U-3/position"),
            (0.03, "GET", "/api/units/U-4/position"),
            (0.50, "POST", "/api/heartbeat"),
        ];
        assert!(fired(&envelope, "agent", &steps).is_empty());
        assert_eq!(fired(&envelope, "human", &steps).len(), 2);
    }

    #[test]
    fn burst_and_dwell_are_off_by_default() {
        let envelope = BehavioralEnvelope {
            max_burst_requests: 0,
            min_write_dwell_ms: 0,
            ..burst_dwell_envelope()
        };
        let steps = [
            (0.00, "GET", "/api/units/U-1/position"),
            (0.01, "GET", "/api/units/U-2/position"),
            (0.02, "GET", "/api/units/U-3/position"),
            (0.03, "GET", "/api/units/U-4/position"),
            (0.50, "POST", "/api/dispatch/assign"),
        ];
        assert!(fired(&envelope, "human", &steps).is_empty());
    }

    fn caller(session_hash: &str, is_verified_friendly: bool) -> Caller<'_> {
        Caller {
            session_hash,
            principal: None,
            actor_class: "human",
            is_verified_friendly,
        }
    }

    fn get(path: &str) -> TrafficStep<'_> {
        TrafficStep {
            method: "GET",
            path,
            query_params: &[],
            response_rows: 0,
        }
    }

    /// Fan-out only: no cadence, chain, burst or dwell signal can fire.
    fn fanout_envelope() -> BehavioralEnvelope {
        BehavioralEnvelope {
            enabled: true,
            max_distinct_resources: 2,
            max_distinct_routes: 0,
            min_machine_cadence_ms: 0,
            llm_chain_min_ms: 0,
            ..BehavioralEnvelope::default()
        }
    }

    #[test]
    fn timing_and_fanout_each_contribute_once_but_combine_across_requests() {
        for enforce in [false, true] {
            let mut scorer = BehavioralScorer::new();
            let env = BehavioralEnvelope {
                group_correlated_signals: true,
                cadence_burst_count: 3,
                max_burst_requests: 2,
                max_distinct_resources: 3,
                max_distinct_routes: 3,
                ..burst_dwell_envelope()
            };
            let mut run = |i, path: &str| {
                scorer.evaluate_valid_traffic(
                    &caller("s", true),
                    &get(path),
                    &env,
                    enforce,
                    Some(i as f64 * 0.02),
                )
            };
            run(0, "/a");
            run(1, "/b");
            let timing = run(2, "/c");
            assert_eq!(
                timing.triggered_signals,
                [("machine_tempo_burst", 35), ("oversized_request_burst", 0)]
            );
            assert_eq!(timing.score, 35);
            assert!(!timing.shunted && !timing.would_shunt);
            let combined = run(3, "/d");
            assert_eq!(
                combined.triggered_signals,
                [
                    ("valid_cred_resource_fanout", 40),
                    ("valid_cred_route_fanout", 0)
                ]
            );
            assert_eq!(combined.score, 75);
            assert_eq!(combined.shunted, enforce);
            assert!(combined.would_shunt);
            assert_eq!(
                scorer.get_score("s", Some(1.0)),
                if enforce { 75 } else { 0 }
            );
            assert_eq!(scorer.shadow_score("s", Some(1.0)), 75);
            assert_eq!(scorer.shadow_score("s", Some(32.0)), 0);
            assert!(scorer.would_shunt("s", Some(32.0)));
            assert!(!scorer.would_shunt("s", Some(901.0)));
        }
    }

    #[test]
    fn active_group_maximum_expires_per_event_and_merges_across_ledgers() {
        let mut scorer = BehavioralScorer::new();
        let strong = Points::envelope("llm_cadence_chain", 40, true);
        let weak = Points::envelope("write_without_dwell", 35, true);
        assert_eq!(scorer.record_points("a", Some(strong), false, 0.0), 40);
        assert_eq!(scorer.record_points("a", Some(weak), true, 5.0), 35);
        assert_eq!(scorer.shadow_score("a", Some(30.0)), 40);
        assert_eq!(scorer.shadow_score("a", Some(30.1)), 35);
        assert_eq!(scorer.shadow_score("a", Some(35.1)), 0);
        assert!(!scorer.would_shunt("a", Some(36.0)));
        assert_eq!(scorer.record_points("b", Some(weak), true, 0.0), 35);
        assert_eq!(scorer.record_points("b", Some(strong), true, 1.0), 40);
        assert_eq!(scorer.get_score("b", Some(30.1)), 40);
        assert_eq!(
            scorer.record_signal("b", "error_oracle_burst", 25, true, Some(30.2)),
            65
        );
        assert!(scorer.is_shunted("b", Some(30.2)));
    }

    #[test]
    fn grouping_is_opt_in_and_does_not_cap_independent_rules() {
        let env = BehavioralEnvelope {
            cadence_burst_count: 4,
            ..burst_dwell_envelope()
        };
        let mut scorer = BehavioralScorer::new();
        for i in 0..4 {
            scorer.evaluate_valid_traffic(
                &caller("old", true),
                &get(&format!("/orders/{i}")),
                &env,
                true,
                Some(i as f64 * 0.01),
            );
        }
        assert_eq!(scorer.get_score("old", Some(1.0)), 70);
        for name in [
            "non_console_client",
            "abnormal_write_ratio",
            "long_horizon_resource_budget",
            "long_horizon_request_budget",
            "long_horizon_row_budget",
        ] {
            assert_eq!(
                Points::envelope(name, 35, true)
                    .combine(Points::envelope("machine_tempo_burst", 35, true))
                    .total(),
                70
            );
        }
    }

    #[test]
    fn template_reads_ignore_retries_queries_writes_and_other_templates() {
        let env = BehavioralEnvelope {
            group_correlated_signals: true,
            max_distinct_reads_per_template: 2,
            max_distinct_resources: 0,
            ..fanout_envelope()
        };
        let mut scorer = BehavioralScorer::new();
        let mut run = |time, method: &str, path: &str| {
            let query = [("page".into(), format!("{time}"))];
            scorer.evaluate_valid_traffic(
                &caller("s", true),
                &TrafficStep {
                    method,
                    query_params: &query,
                    ..get(path)
                },
                &env,
                true,
                Some(time),
            )
        };
        for (time, method, path) in [
            (0.0, "GET", "/orders/1"),
            (2.0, "GET", "/orders/2"),
            (3.0, "GET", "/orders/2/"),
            (4.0, "POST", "/orders/3"),
            (5.0, "GET", "/tickets/3"),
            (10.1, "GET", "/orders/3"),
        ] {
            assert!(run(time, method, path).triggered_signals.is_empty());
        }
        let verdict = run(12.0, "GET", "/orders/4");
        assert_eq!(verdict.triggered_signals, [("read_template_fanout", 40)]);
        assert!(!verdict.shunted);
        assert!(run(12.1, "GET", "/orders/5").triggered_signals.is_empty());
    }

    #[test]
    fn grouped_score_is_bounded_and_preserves_independent_points_at_capacity() {
        let mut scorer = BehavioralScorer::new();
        for i in 0..MAX_EVENTS_PER_SESSION * 2 {
            let name = if i % 2 == 0 {
                "machine_tempo_burst"
            } else {
                "write_without_dwell"
            };
            assert_eq!(
                scorer.record_points("s", Some(Points::envelope(name, 35, true)), true, 1.0),
                35
            );
        }
        assert_eq!(
            scorer.record_signal("s", SUSTAINED_ENUMERATION, 25, true, Some(2.0)),
            60
        );
        assert_eq!(scorer.signals["s"].len(), MAX_EVENTS_PER_SESSION);
        assert!(scorer.signals["s"].back().unwrap().1.reviewed);
        assert_eq!(scorer.get_score("s", Some(32.1)), 0);
    }

    /// Three distinct failing payloads, then three distinct resources: an
    /// error-oracle burst (25) and, seconds later, a resource fan-out (40).
    /// Returns whether the session was flagged after each step.
    fn errors_then_fanout(scorer: &mut BehavioralScorer, s: &str, enforce: bool) -> Vec<bool> {
        let env = fanout_envelope();
        let mut flagged = Vec::new();
        for i in 0..6 {
            let t = 1000.0 + f64::from(i) * 2.0;
            if i < 3 {
                let sig = format!("payload-{i}");
                if enforce {
                    scorer.record_response(s, "/api/login", 500, &sig, false, Some(t));
                } else {
                    let v = scorer.observe_response(s, "/api/login", 500, &sig, false, Some(t));
                    assert!(!v.shunted);
                }
            } else {
                let path = format!("/api/v1/orders/{i}");
                let v = scorer.evaluate_valid_traffic(
                    &caller(s, false),
                    &get(&path),
                    &env,
                    enforce,
                    Some(t),
                );
                assert_eq!(v.shunted, enforce && v.would_shunt);
            }
            flagged.push(if enforce {
                scorer.is_shunted(s, Some(t))
            } else {
                scorer.would_shunt(s, Some(t))
            });
        }
        flagged
    }

    #[test]
    fn signals_seconds_apart_flag_the_session_in_both_modes() {
        let mut enforcing = BehavioralScorer::new();
        let mut observing = BehavioralScorer::new();
        let enforced = errors_then_fanout(&mut enforcing, "s", true);
        let observed = errors_then_fanout(&mut observing, "s", false);

        assert_eq!(enforced, [false, false, false, false, false, true]);
        assert_eq!(observed, enforced, "observing must flag at the same step");
        assert_eq!(enforcing.get_score("s", Some(1010.0)), 65);
        assert_eq!(observing.shadow_score("s", Some(1010.0)), 65);
    }

    #[test]
    fn observing_never_changes_the_real_score_or_shunt() {
        let mut scorer = BehavioralScorer::new();
        let s = "observed";
        let flagged = errors_then_fanout(&mut scorer, s, false);
        assert_eq!(flagged.last(), Some(&true));
        scorer.record_shadow_signal(s, "probe", 500, false, Some(1010.0));
        scorer.force_shadow_shunt(s, Some(1010.0));

        assert!(scorer.would_shunt(s, Some(1011.0)));
        assert_eq!(scorer.active_shadow_shunt_count(Some(1011.0)), 1);
        assert_eq!(scorer.get_score(s, Some(1011.0)), 0);
        assert!(!scorer.is_shunted(s, Some(1011.0)));
        assert_eq!(scorer.active_shunt_count(Some(1011.0)), 0);
        assert!(
            scorer.signals.get(s).is_none_or(VecDeque::is_empty),
            "nothing observed may reach the real ledger"
        );
        assert!(!scorer.shunted_until.contains_key(s));
    }

    #[test]
    fn a_shadow_shunt_lasts_the_shunt_ttl_like_a_real_one() {
        let mut scorer = BehavioralScorer::new();
        scorer.record_shadow_signal("s", "probe", 30, false, Some(1000.0));
        assert!(!scorer.would_shunt("s", Some(1005.0)));
        assert_eq!(
            scorer.record_shadow_signal("s", "probe", 30, false, Some(1010.0)),
            60
        );
        assert!(scorer.would_shunt("s", Some(1010.0)));
        // The score leaves the window long before the shunt lapses.
        assert_eq!(scorer.shadow_score("s", Some(1041.0)), 0);
        assert!(scorer.would_shunt("s", Some(1800.0)));
        assert!(!scorer.would_shunt("s", Some(1910.0)));
        assert_eq!(scorer.active_shadow_shunt_count(Some(1910.0)), 0);
    }

    #[test]
    fn the_shadow_score_builds_on_the_real_one() {
        let mut scorer = BehavioralScorer::new();
        scorer.record_signal("s", "probe", 40, false, Some(1000.0));
        assert_eq!(scorer.shadow_score("s", Some(1001.0)), 40);
        assert_eq!(
            scorer.record_shadow_signal("s", "probe", 25, false, Some(1002.0)),
            65
        );
        assert!(scorer.would_shunt("s", Some(1002.0)));
        assert_eq!(scorer.get_score("s", Some(1002.0)), 40);
        assert!(!scorer.is_shunted("s", Some(1002.0)));

        // A really shunted session is one enforcement would divert.
        scorer.force_shunt("real", Some(1000.0));
        assert!(scorer.would_shunt("real", Some(1001.0)));
        assert_eq!(scorer.active_shadow_shunt_count(Some(1001.0)), 1);
    }

    #[test]
    fn error_driven_signals_are_counted_when_observing() {
        let mut scorer = BehavioralScorer::new();
        let hostile = "sweeper";
        let friendly = "lossy-friendly";
        let mut fired = Vec::new();
        for i in 0..18 {
            let t = 2000.0 + f64::from(i) * 0.2;
            let path = format!("/admin/{i}");
            let v = scorer.observe_response(hostile, &path, 404, "sig", false, Some(t));
            fired.extend(v.triggered_signals);
            let v = scorer.observe_response(friendly, &path, 404, "sig", true, Some(t));
            assert!(v.triggered_signals.is_empty() && !v.would_shunt);
        }
        // Three sweeps of six 404s each: 3 x 20 reaches the threshold.
        assert_eq!(fired, [("route_sweep", 20); 3]);
        assert_eq!(scorer.shadow_score(hostile, Some(2004.0)), 60);
        assert!(scorer.would_shunt(hostile, Some(2004.0)));
        assert_eq!(scorer.get_score(hostile, Some(2004.0)), 0);
        assert!(!scorer.is_shunted(hostile, Some(2004.0)));
        // The friendly exemption holds on the shadow path too.
        assert_eq!(scorer.shadow_score(friendly, Some(2004.0)), 0);
        assert!(!scorer.would_shunt(friendly, Some(2004.0)));

        // Distinct failing payloads score an error-oracle burst.
        let prober = "prober";
        for i in 0..3 {
            let sig = format!("payload-{i}");
            scorer.observe_response(prober, "/login", 500, &sig, false, Some(2100.0));
        }
        assert_eq!(scorer.shadow_score(prober, Some(2100.0)), 25);
    }

    #[test]
    fn a_report_only_charge_changes_nothing() {
        let mut scorer = BehavioralScorer::new();
        let score = scorer.charge("s", "probe", 60, false, true, Charge::ReportOnly, 1000.0);
        assert_eq!(score, 60);
        assert_eq!(scorer.shadow_score("s", Some(1000.0)), 0);
        assert!(!scorer.would_shunt("s", Some(1000.0)));
    }

    #[test]
    fn an_observed_workflow_violation_is_a_shadow_shunt() {
        let (policy, _) = workflow_policy(0);
        let mut scorer = BehavioralScorer::new();
        let (missing, score) = scorer
            .check_workflow_prerequisite(
                &caller("cold", false),
                "/api/v1/plc/actuate",
                &policy,
                false,
                Some(1000.0),
            )
            .expect("cold actuation is a violation");
        assert_eq!(missing, ["/api/v1/plc/status"]);
        assert_eq!(score, 60);
        assert!(scorer.would_shunt("cold", Some(1001.0)));
        assert_eq!(scorer.get_score("cold", Some(1001.0)), 0);
        assert!(!scorer.is_shunted("cold", Some(1001.0)));
    }

    /// A 30 s envelope whose actuate route needs a status read first.
    fn workflow_policy(lookback: u64) -> (PolicyConfig, BehavioralEnvelope) {
        let mut wf = HashMap::new();
        wf.insert(
            "/api/v1/plc/actuate".to_string(),
            vec!["/api/v1/plc/status".to_string()],
        );
        let env = BehavioralEnvelope {
            enabled: true,
            window_seconds: 30,
            workflow_prerequisites: wf,
            workflow_lookback_seconds: lookback,
            min_machine_cadence_ms: 0,
            llm_chain_min_ms: 0,
            ..BehavioralEnvelope::default()
        };
        let mut policy = crate::testing::sample_policy();
        policy.behavioral_envelope = Some(env.clone());
        (policy, env)
    }

    /// Read the status at t=0, then ask to actuate `after` seconds later.
    /// True when that is a workflow violation.
    fn actuate_after_reading(lookback: u64, after: f64) -> bool {
        let (policy, env) = workflow_policy(lookback);
        let mut scorer = BehavioralScorer::new();
        let who = caller("operator", true);
        scorer.evaluate_valid_traffic(&who, &get("/api/v1/plc/status"), &env, true, Some(5000.0));
        // Unrelated activity in between must not push the read out.
        let _ = scorer.evaluate_valid_traffic(
            &who,
            &get("/api/v1/plc/overview"),
            &env,
            true,
            Some(5000.0 + after - 1.0),
        );
        scorer
            .check_workflow_prerequisite(
                &who,
                "/api/v1/plc/actuate",
                &policy,
                true,
                Some(5000.0 + after),
            )
            .is_some()
    }

    #[test]
    fn without_a_lookback_a_prerequisite_must_be_inside_the_window() {
        assert!(!actuate_after_reading(0, 20.0));
        assert!(actuate_after_reading(0, 40.0));

        let (_, env) = workflow_policy(0);
        let mut scorer = BehavioralScorer::new();
        let who = caller("operator", true);
        scorer.evaluate_valid_traffic(&who, &get("/api/v1/plc/status"), &env, true, Some(1.0));
        assert!(
            scorer.workflow_visits.is_empty(),
            "no visits are kept while no lookback is set"
        );
    }

    #[test]
    fn a_lookback_accepts_an_older_prerequisite_up_to_its_own_limit() {
        assert!(!actuate_after_reading(120, 20.0));
        assert!(
            !actuate_after_reading(120, 40.0),
            "older than the window but inside the lookback"
        );
        assert!(!actuate_after_reading(120, 120.0));
        assert!(actuate_after_reading(120, 121.0), "older than the lookback");
    }

    #[test]
    fn a_lookback_matches_by_prefix_and_template_like_the_window_does() {
        let mut wf = HashMap::new();
        wf.insert(
            "/api/v1/missions/assign".to_string(),
            vec![
                "/api/v1/briefings".to_string(),
                "/api/v1/missions/{id}".to_string(),
            ],
        );
        let env = BehavioralEnvelope {
            enabled: true,
            workflow_prerequisites: wf,
            workflow_lookback_seconds: 300,
            min_machine_cadence_ms: 0,
            llm_chain_min_ms: 0,
            ..BehavioralEnvelope::default()
        };
        let mut policy = crate::testing::sample_policy();
        policy.behavioral_envelope = Some(env.clone());

        for (session, read) in [
            ("by-prefix", "/api/v1/briefings/today"),
            ("by-template", "/api/v1/missions/17"),
        ] {
            let mut scorer = BehavioralScorer::new();
            let who = caller(session, true);
            scorer.evaluate_valid_traffic(&who, &get(read), &env, true, Some(100.0));
            let violation = scorer.check_workflow_prerequisite(
                &who,
                "/api/v1/missions/assign",
                &policy,
                true,
                Some(200.0),
            );
            assert!(violation.is_none(), "{read} must satisfy the prerequisite");
        }
    }

    #[test]
    fn workflow_visits_stay_bounded_and_are_pruned() {
        let (_, env) = workflow_policy(600);
        let mut scorer = BehavioralScorer::new();
        let who = caller("wanderer", true);
        for i in 0..(MAX_WORKFLOW_VISITS_PER_SESSION * 3) {
            let path = format!("/api/v1/pages/p{i}");
            let t = 100.0 + i as f64 * 0.5;
            scorer.evaluate_valid_traffic(&who, &get(&path), &env, false, Some(t));
            // Polling one route costs one slot however often it is read.
            scorer.evaluate_valid_traffic(&who, &get("/api/v1/feed"), &env, false, Some(t));
        }
        let visits = &scorer.workflow_visits["wanderer"];
        assert_eq!(visits.len(), MAX_WORKFLOW_VISITS_PER_SESSION);
        assert_eq!(
            visits
                .iter()
                .filter(|v| v.canon_path_lower == "/api/v1/feed")
                .count(),
            1
        );

        // A visit older than the lookback is dropped on the next step.
        scorer.evaluate_valid_traffic(&who, &get("/api/v1/feed"), &env, false, Some(5000.0));
        assert_eq!(scorer.workflow_visits["wanderer"].len(), 1);

        // Stale sessions are evicted once the session cap is reached.
        for i in 0..MAX_TRACKED_SESSIONS {
            scorer.workflow_visits.insert(
                format!("stale-{i}"),
                VecDeque::from([WorkflowVisit {
                    ts: 0.0,
                    canon_path_lower: "/x".to_string(),
                    route_template_lower: "/x".to_string(),
                }]),
            );
        }
        scorer.prune_stale_sessions_if_needed(5001.0);
        assert_eq!(scorer.workflow_visits.len(), 1);
    }

    #[test]
    fn shadow_ledger_stays_bounded() {
        let mut scorer = BehavioralScorer::new();
        for _ in 0..(MAX_EVENTS_PER_SESSION * 4) {
            scorer.record_shadow_signal("flood", "probe", 1, true, Some(1000.0));
        }
        assert_eq!(scorer.shadow_signals["flood"].len(), MAX_EVENTS_PER_SESSION);
        assert_eq!(
            scorer.shadow_score("flood", Some(1000.0)),
            (MAX_EVENTS_PER_SESSION * 4) as i32
        );

        for i in 0..(MAX_TRACKED_SESSIONS + 10) {
            let session = format!("spray-{i}");
            scorer.record_shadow_signal(&session, "probe", 100, false, Some(2000.0 + i as f64));
        }
        assert!(scorer.shadow_signals.len() <= MAX_TRACKED_SESSIONS);
        assert!(scorer.shadow_shunted_until.len() <= MAX_TRACKED_SESSIONS);
        assert!(scorer.signals.is_empty() && scorer.shunted_until.is_empty());
    }

    /// Envelope in which only `non_console_client` can fire.
    fn console_envelope() -> BehavioralEnvelope {
        BehavioralEnvelope {
            enabled: true,
            max_distinct_resources: 0,
            max_distinct_routes: 0,
            cadence_burst_count: 0,
            min_requests_for_write_ratio: 0,
            llm_chain_min_routes: 0,
            console_only_roles: vec!["dispatcher".to_string()],
            ..BehavioralEnvelope::default()
        }
    }

    fn principal(role: &str, principal_type: &str) -> PolicyPrincipal {
        PolicyPrincipal {
            principal_id: "P-1".to_string(),
            role: role.to_string(),
            principal_type: principal_type.to_string(),
            ..PolicyPrincipal::default()
        }
    }

    /// The signals one read fires for `principal` on a client of `class`.
    fn console_signals(
        envelope: &BehavioralEnvelope,
        principal: Option<&PolicyPrincipal>,
        class: ClientClass,
    ) -> Vec<(&'static str, i32)> {
        let actor_class = principal.map_or("human", |p| p.actor_class());
        BehavioralScorer::new()
            .evaluate_valid_traffic_for_client(
                &Caller {
                    session_hash: "console",
                    principal,
                    actor_class,
                    is_verified_friendly: principal.is_some(),
                },
                &get("/api/dispatch/board"),
                class,
                envelope,
                true,
                Some(1000.0),
            )
            .triggered_signals
    }

    #[test]
    fn a_console_only_role_on_a_non_browser_client_scores() {
        let envelope = console_envelope();
        let dispatcher = principal("Dispatcher", "human");
        assert_eq!(
            console_signals(&envelope, Some(&dispatcher), ClientClass::NonBrowser),
            [("non_console_client", 35)]
        );
        let mut costly = console_envelope();
        costly.non_console_client_score = 50;
        assert_eq!(
            console_signals(&costly, Some(&dispatcher), ClientClass::NonBrowser),
            [("non_console_client", 50)]
        );
    }

    #[test]
    fn non_console_client_needs_the_role_the_class_and_a_non_agent() {
        let envelope = console_envelope();
        let dispatcher = principal("dispatcher", "human");
        for class in [ClientClass::Browser, ClientClass::Unknown] {
            assert!(
                console_signals(&envelope, Some(&dispatcher), class).is_empty(),
                "{class:?} must not score"
            );
        }
        // Another role, no role, and no principal at all.
        for other in [principal("integrator", "human"), principal("", "human")] {
            assert!(console_signals(&envelope, Some(&other), ClientClass::NonBrowser).is_empty());
        }
        assert!(console_signals(&envelope, None, ClientClass::NonBrowser).is_empty());
        // An authorized agent is expected not to be a browser.
        let agent = principal("dispatcher", "agent");
        assert!(console_signals(&envelope, Some(&agent), ClientClass::NonBrowser).is_empty());
        // Off: no role listed, or no score.
        let mut off = console_envelope();
        off.console_only_roles.clear();
        assert!(console_signals(&off, Some(&dispatcher), ClientClass::NonBrowser).is_empty());
        let mut free = console_envelope();
        free.non_console_client_score = 0;
        assert!(console_signals(&free, Some(&dispatcher), ClientClass::NonBrowser).is_empty());
        // The older entry point knows no client class, so it never scores it.
        let verdict = BehavioralScorer::new().evaluate_valid_traffic(
            &Caller {
                session_hash: "console",
                principal: Some(&dispatcher),
                actor_class: "human",
                is_verified_friendly: true,
            },
            &get("/api/dispatch/board"),
            &envelope,
            true,
            Some(1000.0),
        );
        assert!(verdict.triggered_signals.is_empty());
    }

    #[test]
    fn non_console_client_fires_once_per_window_in_either_ledger() {
        let envelope = console_envelope();
        let dispatcher = principal("dispatcher", "human");
        for enforce in [true, false] {
            let mut scorer = BehavioralScorer::new();
            let mut fired = Vec::new();
            for at in [0.0, 1.0, 2.0, 40.0] {
                let verdict = scorer.evaluate_valid_traffic_for_client(
                    &Caller {
                        session_hash: "console",
                        principal: Some(&dispatcher),
                        actor_class: "human",
                        is_verified_friendly: true,
                    },
                    &get("/api/dispatch/board"),
                    ClientClass::NonBrowser,
                    &envelope,
                    enforce,
                    Some(1000.0 + at),
                );
                fired.push(verdict.triggered_signals.len());
            }
            assert_eq!(fired, [1, 0, 0, 1], "once per window (enforce={enforce})");
            let real = scorer.get_score("console", Some(1002.0));
            let shadow = scorer.shadow_score("console", Some(1002.0));
            if enforce {
                assert_eq!((real, shadow), (35, 35));
            } else {
                assert_eq!(
                    (real, shadow),
                    (0, 35),
                    "observing charges the shadow ledger"
                );
            }
        }
    }

    fn step_up_envelope() -> BehavioralEnvelope {
        BehavioralEnvelope {
            enabled: true,
            step_up_threshold: 30,
            step_up_ttl_seconds: 300,
            ..BehavioralEnvelope::default()
        }
    }

    #[test]
    fn a_step_up_is_due_between_the_threshold_and_a_shunt() {
        let env = step_up_envelope();
        let mut scorer = BehavioralScorer::new();
        assert_eq!(
            scorer.step_up_due("s", &env, true, false, Some(1000.0)),
            None
        );
        scorer.record_signal("s", "probe", 29, true, Some(1000.0));
        assert_eq!(
            scorer.step_up_due("s", &env, true, false, Some(1000.0)),
            None
        );
        scorer.record_signal("s", "probe", 1, true, Some(1000.0));
        assert_eq!(
            scorer.step_up_due("s", &env, true, false, Some(1000.0)),
            Some(30)
        );
        // The score leaves the window and the step-up with it.
        assert_eq!(
            scorer.step_up_due("s", &env, true, false, Some(1031.0)),
            None
        );
        // A shunted session is diverted, not challenged.
        scorer.record_signal("s", "probe", 60, true, Some(1040.0));
        assert!(scorer.is_shunted("s", Some(1040.0)));
        assert_eq!(
            scorer.step_up_due("s", &env, true, false, Some(1040.0)),
            None
        );

        let mut off = step_up_envelope();
        off.step_up_threshold = 0;
        let mut disabled = step_up_envelope();
        disabled.enabled = false;
        let mut scorer = BehavioralScorer::new();
        scorer.record_signal("s", "probe", 40, true, Some(1000.0));
        assert_eq!(
            scorer.step_up_due("s", &off, true, false, Some(1000.0)),
            None
        );
        assert_eq!(
            scorer.step_up_due("s", &disabled, true, false, Some(1000.0)),
            None
        );
    }

    #[test]
    fn observing_judges_a_step_up_on_the_shadow_ledger() {
        let env = step_up_envelope();
        let mut scorer = BehavioralScorer::new();
        scorer.record_shadow_signal("s", "probe", 40, true, Some(1000.0));
        assert_eq!(
            scorer.step_up_due("s", &env, true, false, Some(1000.0)),
            None
        );
        assert_eq!(
            scorer.step_up_due("s", &env, false, false, Some(1000.0)),
            Some(40)
        );
        assert_eq!(scorer.get_score("s", Some(1000.0)), 0);
        // A session enforcing would have shunted would be diverted instead.
        scorer.record_shadow_signal("s", "probe", 40, true, Some(1001.0));
        assert!(scorer.would_shunt("s", Some(1001.0)));
        assert_eq!(
            scorer.step_up_due("s", &env, false, false, Some(1001.0)),
            None
        );
    }

    fn proof(iat: u64, challenge: Option<&str>) -> StepUpProof {
        StepUpProof {
            sub: "p".to_string(),
            iat,
            exp: iat + 60,
            acr: None,
            challenge: challenge.map(str::to_string),
            action: None,
        }
    }

    /// Resolve a due write for session `s` on the real ledger.
    fn resolve(
        scorer: &mut BehavioralScorer,
        now: f64,
        action: Option<&str>,
        proof: Option<&StepUpProof>,
    ) -> StepUpResolution {
        scorer.resolve_step_up(StepUpAttempt {
            session_hash: "s",
            envelope: &step_up_envelope(),
            enforce: true,
            now,
            action,
            proof,
            issue: true,
        })
    }

    fn challenge_of(resolution: StepUpResolution) -> String {
        match resolution {
            StepUpResolution::Held {
                challenge: Some(id),
            } => id,
            other => panic!("expected a challenge, got {other:?}"),
        }
    }

    const HELD: StepUpResolution = StepUpResolution::Held { challenge: None };

    #[test]
    fn a_presence_proof_covers_the_ttl_and_leaves_the_score_alone() {
        let env = step_up_envelope();
        let mut scorer = BehavioralScorer::new();
        scorer.record_signal("s", "probe", 40, true, Some(1000.0));
        assert_eq!(resolve(&mut scorer, 1000.0, None, None), HELD);
        assert_eq!(
            resolve(&mut scorer, 1000.0, None, Some(&proof(1000, None))),
            StepUpResolution::Passed
        );
        assert_eq!(scorer.get_score("s", Some(1000.0)), 40);
        assert_eq!(
            scorer.step_up_due("s", &env, true, false, Some(1000.0)),
            None
        );
        assert_eq!(
            scorer.step_up_due("other", &env, true, false, Some(1000.0)),
            None
        );
        // The shadow ledger saw no proof.
        assert_eq!(
            scorer.step_up_due("s", &env, false, false, Some(1000.0)),
            Some(40)
        );

        // Still suspicious just inside the TTL: covered. At the TTL: asked again.
        scorer.record_signal("s", "probe", 40, true, Some(1299.0));
        assert!(scorer.has_user_presence("s", 300, Some(1299.0)));
        assert_eq!(
            scorer.step_up_due("s", &env, true, false, Some(1299.0)),
            None
        );
        assert!(!scorer.has_user_presence("s", 300, Some(1300.0)));
        assert_eq!(
            scorer.step_up_due("s", &env, true, false, Some(1300.0)),
            Some(40)
        );
        // A TTL beyond the cap is read as the cap.
        assert!(!scorer.has_user_presence(
            "s",
            u64::MAX,
            Some(1000.0 + MAX_STEP_UP_TTL_SECONDS as f64)
        ));
    }

    #[test]
    fn the_grace_window_never_covers_a_high_impact_write() {
        let env = step_up_envelope();
        let mut scorer = BehavioralScorer::new();
        scorer.record_signal("s", "probe", 40, true, Some(1000.0));
        resolve(&mut scorer, 1000.0, None, Some(&proof(1000, None)));
        assert_eq!(
            scorer.step_up_due("s", &env, true, false, Some(1001.0)),
            None
        );
        assert_eq!(
            scorer.step_up_due("s", &env, true, true, Some(1001.0)),
            Some(40)
        );
    }

    #[test]
    fn the_grace_window_runs_from_the_proof_iat_so_a_replay_adds_nothing() {
        let mut scorer = BehavioralScorer::new();
        let shown = proof(1000, None);
        resolve(&mut scorer, 1010.0, None, Some(&shown));
        resolve(&mut scorer, 1050.0, None, Some(&shown));
        assert!(scorer.has_user_presence("s", 300, Some(1299.0)));
        assert!(!scorer.has_user_presence("s", 300, Some(1300.0)));
        // A proof dated ahead of the clock counts from now, not from later.
        let mut scorer = BehavioralScorer::new();
        resolve(&mut scorer, 1000.0, None, Some(&proof(1030, None)));
        assert!(!scorer.has_user_presence("s", 300, Some(1300.0)));
    }

    #[test]
    fn a_challenge_is_answered_once_by_a_proof_that_names_it() {
        let mut scorer = BehavioralScorer::new();
        let id = challenge_of(resolve(&mut scorer, 1000.0, Some("act-a"), None));
        assert_eq!(id.len(), 64);
        // Asking again for the same action returns the same challenge.
        assert_eq!(
            challenge_of(resolve(&mut scorer, 1005.0, Some("act-a"), None)),
            id
        );
        // A proof that names nothing, or another challenge, does not answer it.
        for wrong in [proof(1005, None), proof(1005, Some("someone-else"))] {
            assert_eq!(
                challenge_of(resolve(&mut scorer, 1005.0, Some("act-a"), Some(&wrong))),
                id
            );
        }
        // Nor does this challenge answer for another action.
        let bound = proof(1005, Some(&id));
        let other = challenge_of(resolve(&mut scorer, 1006.0, Some("act-b"), Some(&bound)));
        assert_ne!(other, id);

        assert_eq!(
            resolve(&mut scorer, 1007.0, Some("act-a"), Some(&bound)),
            StepUpResolution::Passed
        );
        // Shown again it finds nothing to answer: a new challenge.
        let again = challenge_of(resolve(&mut scorer, 1008.0, Some("act-a"), Some(&bound)));
        assert_ne!(again, id);
        // And once spent it does not open the low-impact window either.
        assert_eq!(resolve(&mut scorer, 1008.0, None, Some(&bound)), HELD);
        // Its first use did: the person was there.
        assert!(scorer.has_user_presence("s", 300, Some(1008.0)));
    }

    #[test]
    fn a_challenge_expires_and_none_is_issued_to_a_caller_that_cannot_be_prompted() {
        let mut scorer = BehavioralScorer::new();
        let id = challenge_of(resolve(&mut scorer, 1000.0, Some("act-a"), None));
        // 120 seconds of proof lifetime plus 30 of slack.
        let late = proof(1149, Some(&id));
        assert_ne!(
            challenge_of(resolve(&mut scorer, 1150.0, Some("act-a"), Some(&late))),
            id,
            "the old challenge is gone, so a new one is issued"
        );

        let mut scorer = BehavioralScorer::new();
        let unprompted = scorer.resolve_step_up(StepUpAttempt {
            session_hash: "s",
            envelope: &step_up_envelope(),
            enforce: true,
            now: 1000.0,
            action: Some("act-a"),
            proof: None,
            issue: false,
        });
        assert_eq!(unprompted, HELD);
        assert!(scorer.step_up.sessions.is_empty(), "and nothing is kept");
        assert_eq!(resolve(&mut scorer, 1000.0, None, None), HELD);
        assert!(scorer.step_up.sessions.is_empty());
    }

    #[test]
    fn the_shadow_ledger_keeps_its_own_proofs_and_challenges() {
        let env = step_up_envelope();
        let mut scorer = BehavioralScorer::new();
        let observed = |scorer: &mut BehavioralScorer, action, proof| {
            scorer.resolve_step_up(StepUpAttempt {
                session_hash: "s",
                envelope: &env,
                enforce: false,
                now: 1000.0,
                action,
                proof,
                issue: true,
            })
        };
        let id = challenge_of(observed(&mut scorer, Some("act-a"), None));
        let bound = proof(1000, Some(&id));
        // The real ledger never issued a challenge for it, so there the
        // proof answers nothing: the write is held.
        assert!(matches!(
            resolve(&mut scorer, 1000.0, Some("act-a"), Some(&bound)),
            StepUpResolution::Held { challenge: Some(_) }
        ));
        assert_eq!(
            observed(&mut scorer, Some("act-a"), Some(&bound)),
            StepUpResolution::Passed
        );
        assert!(!scorer.has_user_presence("s", 300, Some(1000.0)));
        assert!(scorer.shadow_step_up.has_presence("s", 300, 1000.0));
    }

    #[test]
    fn pending_challenges_are_bounded_per_session() {
        let mut scorer = BehavioralScorer::new();
        let first = challenge_of(resolve(&mut scorer, 1000.0, Some("act-0"), None));
        for i in 1..=(MAX_PENDING_STEP_UP_CHALLENGES * 3) {
            let action = format!("act-{i}");
            challenge_of(resolve(&mut scorer, 1000.0, Some(&action), None));
        }
        let state = &scorer.step_up.sessions["s"];
        assert_eq!(state.pending.len(), MAX_PENDING_STEP_UP_CHALLENGES);
        // The oldest went first, so its proof no longer answers.
        assert_ne!(
            challenge_of(resolve(
                &mut scorer,
                1000.0,
                Some("act-0"),
                Some(&proof(1000, Some(&first)))
            )),
            first
        );
        // Answered challenges are remembered under the same cap.
        for i in 0..(MAX_PENDING_STEP_UP_CHALLENGES * 3) {
            let action = format!("again-{i}");
            let id = challenge_of(resolve(&mut scorer, 1000.0, Some(&action), None));
            let bound = proof(1000, Some(&id));
            assert_eq!(
                resolve(&mut scorer, 1000.0, Some(&action), Some(&bound)),
                StepUpResolution::Passed
            );
        }
        let state = &scorer.step_up.sessions["s"];
        assert!(state.consumed.len() <= MAX_PENDING_STEP_UP_CHALLENGES);
        assert!(state.pending.len() <= MAX_PENDING_STEP_UP_CHALLENGES);
    }

    #[test]
    fn step_up_records_stay_bounded_and_are_pruned() {
        let envelope = step_up_envelope();
        let ask = |scorer: &mut BehavioralScorer, session: &str, now: f64| {
            scorer.resolve_step_up(StepUpAttempt {
                session_hash: session,
                envelope: &envelope,
                enforce: true,
                now,
                action: Some("act"),
                proof: None,
                issue: true,
            })
        };
        let mut scorer = BehavioralScorer::new();
        for i in 0..(MAX_TRACKED_SESSIONS + 10) {
            let _ = ask(&mut scorer, &format!("spray-{i}"), 1000.0 + i as f64);
        }
        assert!(scorer.step_up.sessions.len() <= MAX_TRACKED_SESSIONS);
        // The newest records are the ones kept.
        let newest = format!("spray-{}", MAX_TRACKED_SESSIONS + 9);
        assert!(scorer.step_up.sessions.contains_key(&newest));

        // Records older than any TTL go when the map next fills.
        let mut scorer = BehavioralScorer::new();
        for i in 0..MAX_TRACKED_SESSIONS {
            let _ = ask(&mut scorer, &format!("old-{i}"), 1000.0);
        }
        let _ = ask(
            &mut scorer,
            "fresh",
            2000.0 + MAX_STEP_UP_TTL_SECONDS as f64,
        );
        assert_eq!(scorer.step_up.sessions.len(), 1);
    }

    #[test]
    fn unknown_id_guessing_counts_distinct_paths_and_does_not_spare_a_verified_caller() {
        let mut scorer = BehavioralScorer::new();
        let miss = |scorer: &mut BehavioralScorer, session: &str, path: &str, t: f64| {
            scorer.record_response(session, path, 404, "sig", true, Some(t));
        };

        // Off by default: a verified caller's distinct 404s cost nothing.
        for i in 0..10 {
            miss(
                &mut scorer,
                "off",
                &format!("/m/{i}"),
                1000.0 + f64::from(i),
            );
        }
        assert!(!scorer.is_shunted("off", Some(1010.0)));

        scorer.unknown_id_threshold = 3;
        scorer.unknown_id_window = 300.0;
        // Retries of one missing path, however many, are one path.
        for i in 0..20 {
            miss(&mut scorer, "retry", "/m/1", 1000.0 + f64::from(i) * 20.0);
        }
        assert!(!scorer.is_shunted("retry", Some(1400.0)));
        // Three distinct paths are allowed; the fourth shunts, slowly paced or not.
        for (i, path) in ["/m/1", "/M/1", "/m/2", "/m/3"].iter().enumerate() {
            miss(&mut scorer, "walk", path, 1000.0 + i as f64 * 60.0);
        }
        assert!(!scorer.is_shunted("walk", Some(1181.0)));
        miss(&mut scorer, "walk", "/m/4", 1240.0);
        assert!(scorer.is_shunted("walk", Some(1241.0)));
        // Misses spread wider than the window never add up.
        for i in 0..6 {
            miss(
                &mut scorer,
                "sparse",
                &format!("/m/{i}"),
                1000.0 + f64::from(i) * 200.0,
            );
        }
        assert!(!scorer.is_shunted("sparse", Some(2001.0)));
        // Other statuses are not counted.
        for i in 0..6 {
            scorer.record_response("ok", &format!("/m/{i}"), 200, "sig", true, Some(1000.0));
        }
        assert!(!scorer.is_shunted("ok", Some(1001.0)));

        // Observed only, it flags the shadow ledger and leaves the real one alone.
        for i in 0..4 {
            scorer.observe_response("seen", &format!("/m/{i}"), 404, "sig", true, Some(1000.0));
        }
        assert!(scorer.would_shunt("seen", Some(1001.0)));
        assert!(!scorer.is_shunted("seen", Some(1001.0)));
    }
}
