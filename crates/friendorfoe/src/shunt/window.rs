//! Canonical routes and short-window features shared by projected and
//! completed traffic. Scoring these features does not touch the ledger.
use super::{TrafficStep, MAX_VALID_HISTORY_PER_SESSION};
use crate::policy::{BehavioralEnvelope, PolicyConfig};
use std::collections::{HashMap, HashSet};

/// Normalize a concrete URL path into a route template by collapsing dynamic ID segments
/// (numbers, UUIDs, hex digests, or prefixed identifiers like `ORDER-17`, `PLC-04`, `NODE_12`)
/// into `{id}` so distinct-resource fan-out and route transitions can be tracked accurately.
pub fn normalize_route_template(path: &str) -> String {
    let canon = PolicyConfig::canonicalize_route_path(path);
    template_from_canonical(&canon)
}

pub(super) fn template_from_canonical(canon: &str) -> String {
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
pub(super) struct ValidTrafficEntry {
    pub(super) catalog: Option<crate::catalog::Read>,
    pub(super) ts: f64,
    pub(super) method: std::borrow::Cow<'static, str>,
    // The lowercased canonical path is the prefix before the appended query.
    path_len: usize,
    pub(super) route_template: Box<str>,
    pub(super) resource_key: Box<str>,
    dynamic_read: bool,
    is_write: bool,
}

/// What counts as one resource: the lowercased canonical path, plus the query
/// parameters in sorted order when there are any.
pub(super) fn resource_key(mut path: String, query_params: &[(String, String)]) -> String {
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
    pub(super) fn path(&self) -> &str {
        &self.resource_key[..self.path_len]
    }

    pub(super) fn new(ts: f64, step: &TrafficStep<'_>) -> Self {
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
pub(super) struct WindowStats {
    catalog: bool,
    assigned: bool,
    distinct_resources: usize,
    distinct_routes: usize,
    most_reads_on_template: usize,
    /// Distinct reads on the final step’s template if it added a new path.
    pub(super) new_read_count: usize,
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
    pub(super) fn of<'a>(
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
                    || !e.catalog.is_some_and(|next| {
                        !next.list
                            && next.tag == first.tag
                            && next.position.is_none_or(|i| i == total_reqs)
                    })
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
            assigned: group.is_some_and(|r| r.position.is_some()),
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
pub(super) fn envelope_candidates(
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
        let burst = if stats.assigned && (envelope.group_correlated_signals || independent) {
            "assigned_review_burst"
        } else if stats.catalog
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
        let cadence = if stats.assigned && (envelope.group_correlated_signals || independent) {
            "assigned_review_cadence"
        } else {
            "llm_cadence_chain"
        };
        candidates.push((cadence, 40));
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
}
