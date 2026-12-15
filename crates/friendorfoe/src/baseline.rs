//! Passive baseline learner and candidate-policy exporter, with bounded memory.
//!
//! Observes live traffic to:
//!   1. Record shadow verdicts (`would_block`, `would_shunt`, `would_egress_block`, `would_block_rule`)
//!      and the fraction of verified callers' requests that would be flagged.
//!      Establishing false positives requires independent labels.
//!   2. Learn routes, principal scopes, polling cadences, peak 30s fan-out
//!      envelopes, JSON body field allowlists and workflow transition
//!      prerequisites without requiring an OpenAPI spec.
//!   3. Export a ready-to-sign candidate policy bundle.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

mod export;
use crate::clock::SharedClock;
use crate::json::{json_escape, JsonValue};
use crate::policy::PolicyConfig;
use crate::shunt::normalize_route_template;

const MAX_LEARNED_ROUTES: usize = 256;
const MAX_LEARNED_PRINCIPALS: usize = 256;
const MAX_LEARNED_TRANSITIONS: usize = 512;
const MAX_LEARNED_ROLES: usize = 64;
const MAX_ROUTES_PER_ROLE: usize = 256;
const MAX_TRANSITIONS_PER_ROLE: usize = 512;
const MAX_ROLE_SESSION_STATES: usize = 4096;
const MAX_RESOURCES_PER_PRINCIPAL: usize = 256;
const BASELINE_WINDOW_SECS: f64 = 30.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ShadowVerdictKind {
    Block,
    Shunt,
    EgressBlock,
    CustomRule,
    /// A write enforcing would have held for a presence check. Not an alert.
    StepUp,
}

#[derive(Debug, Clone, Default)]
pub struct RouteBaseline {
    pub method: String,
    pub route_template: String,
    pub sample_path: String,
    pub hits: u64,
    pub ok_2xx: u64,
    pub err_4xx: u64,
    pub err_5xx: u64,
    pub max_response_rows: usize,
    pub body_fields: BTreeSet<String>,
    pub query_params: BTreeSet<String>,
}

#[derive(Debug, Clone, Default)]
pub struct PrincipalBaseline {
    pub principal_id: String,
    pub cert_header: Option<String>,
    pub scope: String,
    pub requests: u64,
    pub write_requests: u64,
    pub routes: BTreeSet<String>,
    pub resources: BTreeSet<String>,
    pub max_distinct_resources_window: usize,
    pub max_distinct_routes_window: usize,
    pub min_gap_ms: Option<u64>,
    pub max_response_rows: usize,
    last_ts: Option<f64>,
    last_route: Option<String>,
    recent_window: VecDeque<(f64, String, String)>,
}

/// One request and its outcome, as the baseline learner sees it.
#[derive(Debug, Clone, Copy)]
pub struct Exchange<'a> {
    pub session_hash: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub query_params: &'a [(String, String)],
    pub body_json: Option<&'a JsonValue>,
    pub status_code: u16,
    /// Rows in the response body, when it is a collection.
    pub response_rows: usize,
    /// The verified principal, if the caller authenticated.
    pub principal_id: Option<&'a str>,
    pub cert_header: Option<&'a str>,
    pub scope: Option<&'a str>,
    /// Role or actor class, for per-role allowlists and transition graphs.
    pub role: Option<&'a str>,
}

#[derive(Debug, Default)]
pub struct BaselineLearner {
    pub observed_requests: u64,
    pub observed_friendly_requests: u64,
    pub shadow_would_block: u64,
    pub shadow_would_shunt: u64,
    pub shadow_would_egress_block: u64,
    pub shadow_would_block_rule: u64,
    pub shadow_friendly_alerts: u64,
    /// Writes enforcing would have held for a presence check. A step-up is a
    /// question, not an accusation, so it is not a friendly alert and is not
    /// part of the snapshot's `shadow_verdicts`.
    pub shadow_would_step_up: u64,
    pub routes: BTreeMap<String, RouteBaseline>,
    pub principals: BTreeMap<String, PrincipalBaseline>,
    pub transitions: BTreeMap<(String, String), u64>,
    pub role_routes: BTreeMap<String, BTreeSet<(String, String)>>,
    pub role_transitions: BTreeMap<String, BTreeMap<(String, String), u64>>,
    session_last_route: HashMap<String, (f64, String)>,
    role_session_last_route: HashMap<(String, String), (f64, String)>,
    clock: SharedClock,
}

impl BaselineLearner {
    pub fn new() -> Self {
        Self::default()
    }

    /// Learner whose `now: None` arguments resolve against `clock`.
    pub fn with_clock(clock: SharedClock) -> Self {
        Self {
            clock,
            ..Self::default()
        }
    }

    pub fn reset(&mut self) {
        *self = Self::with_clock(self.clock.clone());
    }

    pub fn record_shadow_verdict(&mut self, kind: ShadowVerdictKind, is_verified_friendly: bool) {
        match kind {
            ShadowVerdictKind::Block => self.shadow_would_block += 1,
            ShadowVerdictKind::Shunt => self.shadow_would_shunt += 1,
            ShadowVerdictKind::EgressBlock => self.shadow_would_egress_block += 1,
            ShadowVerdictKind::CustomRule => self.shadow_would_block_rule += 1,
            ShadowVerdictKind::StepUp => {
                self.shadow_would_step_up += 1;
                return;
            }
        }
        if is_verified_friendly {
            self.shadow_friendly_alerts += 1;
        }
    }

    /// Observe one HTTP exchange: learn its route, the session's route
    /// transition, the principal's envelope and the role's allowlist.
    pub fn observe(&mut self, exchange: &Exchange<'_>, now: Option<f64>) {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.observed_requests += 1;
        if exchange.principal_id.is_some() {
            self.observed_friendly_requests += 1;
        }

        let norm_method = exchange.method.to_ascii_uppercase();
        let canon = PolicyConfig::canonicalize_route_path(exchange.path);
        let route_template = normalize_route_template(&canon);

        self.learn_route(exchange, &norm_method, &canon, &route_template);
        if !exchange.session_hash.is_empty() && (200..300).contains(&exchange.status_code) {
            self.learn_transition(exchange.session_hash, &route_template, ts);
        }
        if let Some(pid) = exchange.principal_id {
            self.learn_principal(exchange, pid, &norm_method, &canon, &route_template, ts);
        }
        if let Some(role) = exchange.role {
            self.record_role_observation(
                role,
                exchange.session_hash,
                &norm_method,
                &route_template,
                exchange.status_code,
                ts,
            );
        }
    }

    /// Per-route counters, the query parameters seen and the body fields of successful writes.
    fn learn_route(
        &mut self,
        exchange: &Exchange<'_>,
        norm_method: &str,
        canon: &str,
        route_template: &str,
    ) {
        let Exchange {
            query_params,
            body_json,
            status_code,
            response_rows,
            ..
        } = *exchange;
        let route_key = format!("{} {}", norm_method, route_template);
        if self.routes.contains_key(&route_key) || self.routes.len() < MAX_LEARNED_ROUTES {
            let entry = self
                .routes
                .entry(route_key)
                .or_insert_with(|| RouteBaseline {
                    method: norm_method.to_string(),
                    route_template: route_template.to_string(),
                    sample_path: canon.to_string(),
                    ..Default::default()
                });
            entry.hits += 1;
            if (200..300).contains(&status_code) {
                entry.ok_2xx += 1;
            } else if (400..500).contains(&status_code) {
                entry.err_4xx += 1;
            } else if status_code >= 500 {
                entry.err_5xx += 1;
            }
            if response_rows > entry.max_response_rows {
                entry.max_response_rows = response_rows;
            }
            for (qk, _) in query_params {
                if !qk.is_empty() && entry.query_params.len() < 32 {
                    entry.query_params.insert(qk.to_ascii_lowercase());
                }
            }
            if (200..300).contains(&status_code) {
                if let Some(JsonValue::Object(fields)) = body_json {
                    for (fk, _) in fields {
                        if !fk.is_empty() && entry.body_fields.len() < 64 {
                            entry.body_fields.insert(fk.to_ascii_lowercase());
                        }
                    }
                }
            }
        }
    }

    /// The session's step from its previous route to this one, on successful traffic.
    fn learn_transition(&mut self, session_hash: &str, route_template: &str, ts: f64) {
        if self.session_last_route.len() >= 4096 {
            let cutoff = ts - BASELINE_WINDOW_SECS;
            self.session_last_route.retain(|_, (t, _)| *t >= cutoff);
        }
        if let Some((prev_ts, prev_route)) = self.session_last_route.get(session_hash).cloned() {
            if ts - prev_ts <= BASELINE_WINDOW_SECS && prev_route != route_template {
                let tkey = (prev_route, route_template.to_string());
                if self.transitions.contains_key(&tkey)
                    || self.transitions.len() < MAX_LEARNED_TRANSITIONS
                {
                    *self.transitions.entry(tkey).or_insert(0) += 1;
                }
            }
        }
        self.session_last_route
            .insert(session_hash.to_string(), (ts, route_template.to_string()));
    }

    /// A verified principal's request volume, cadence and sliding-window fan-out.
    fn learn_principal(
        &mut self,
        exchange: &Exchange<'_>,
        pid: &str,
        norm_method: &str,
        canon: &str,
        route_template: &str,
        ts: f64,
    ) {
        let Exchange {
            response_rows,
            cert_header,
            scope,
            ..
        } = *exchange;
        let is_write = matches!(norm_method, "POST" | "PUT" | "PATCH" | "DELETE");
        if !self.principals.contains_key(pid) && self.principals.len() >= MAX_LEARNED_PRINCIPALS {
            return;
        }
        let pb = self
            .principals
            .entry(pid.to_string())
            .or_insert_with(|| PrincipalBaseline {
                principal_id: pid.to_string(),
                cert_header: cert_header.map(|s| s.to_string()),
                scope: scope.unwrap_or("OBSERVED").to_string(),
                ..Default::default()
            });
        if pb.cert_header.is_none() {
            pb.cert_header = cert_header.map(|s| s.to_string());
        }
        if let Some(sec) = scope {
            if !sec.is_empty() {
                pb.scope = sec.to_string();
            }
        }
        pb.requests += 1;
        if is_write {
            pb.write_requests += 1;
        }
        if response_rows > pb.max_response_rows {
            pb.max_response_rows = response_rows;
        }
        pb.routes.insert(route_template.to_string());
        let res_key = canon.to_ascii_lowercase();
        if pb.resources.len() < MAX_RESOURCES_PER_PRINCIPAL {
            pb.resources.insert(res_key.clone());
        }
        if let Some(prev_t) = pb.last_ts {
            let gap_ms = ((ts - prev_t) * 1000.0).max(0.0) as u64;
            if gap_ms > 0 {
                pb.min_gap_ms = Some(match pb.min_gap_ms {
                    Some(cur) => cur.min(gap_ms),
                    None => gap_ms,
                });
            }
        }
        pb.last_ts = Some(ts);
        pb.last_route = Some(route_template.to_string());

        let cutoff = ts - BASELINE_WINDOW_SECS;
        while let Some((front_ts, _, _)) = pb.recent_window.front() {
            if *front_ts < cutoff {
                pb.recent_window.pop_front();
            } else {
                break;
            }
        }
        if pb.recent_window.len() >= 256 {
            pb.recent_window.pop_front();
        }
        pb.recent_window
            .push_back((ts, res_key, route_template.to_string()));

        let mut win_res: HashSet<&str> = HashSet::new();
        let mut win_routes: HashSet<&str> = HashSet::new();
        for (_, r, rt) in &pb.recent_window {
            win_res.insert(r.as_str());
            win_routes.insert(rt.as_str());
        }
        if win_res.len() > pb.max_distinct_resources_window {
            pb.max_distinct_resources_window = win_res.len();
        }
        if win_routes.len() > pb.max_distinct_routes_window {
            pb.max_distinct_routes_window = win_routes.len();
        }
    }

    /// Record a per-role route and transition observation directly (useful when role
    /// metadata is resolved outside `observe_exchange`).
    pub fn record_role_transition(
        &mut self,
        role: &str,
        session_hash: &str,
        method: &str,
        path: &str,
        status_code: u16,
        now: Option<f64>,
    ) {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        let norm_method = method.to_ascii_uppercase();
        let canon = PolicyConfig::canonicalize_route_path(path);
        let route_template = normalize_route_template(&canon);
        self.record_role_observation(
            role,
            session_hash,
            &norm_method,
            &route_template,
            status_code,
            ts,
        );
    }

    fn record_role_observation(
        &mut self,
        role: &str,
        session_hash: &str,
        norm_method: &str,
        route_template: &str,
        status_code: u16,
        ts: f64,
    ) {
        if !(200..300).contains(&status_code) {
            return;
        }
        let role_key = role.trim().to_ascii_lowercase();
        if role_key.is_empty() || session_hash.trim().is_empty() {
            return;
        }
        let route_lower = route_template.to_ascii_lowercase();

        // Record per-role (method, route_template) allowlist
        if self.role_routes.contains_key(&role_key) || self.role_routes.len() < MAX_LEARNED_ROLES {
            let routes_set = self.role_routes.entry(role_key.clone()).or_default();
            if routes_set.len() < MAX_ROUTES_PER_ROLE {
                routes_set.insert((norm_method.to_string(), route_lower.clone()));
            }
        }

        // Record per-(role, session) route transition graph (prev_route -> next_route)
        if self.role_session_last_route.len() >= MAX_ROLE_SESSION_STATES {
            let cutoff = ts - BASELINE_WINDOW_SECS;
            self.role_session_last_route
                .retain(|_, (t, _)| *t >= cutoff);
            if self.role_session_last_route.len() >= MAX_ROLE_SESSION_STATES {
                self.role_session_last_route.clear();
            }
        }

        let rs_key = (role_key.clone(), session_hash.to_string());
        if let Some((prev_ts, prev_route)) = self.role_session_last_route.get(&rs_key).cloned() {
            if ts - prev_ts <= BASELINE_WINDOW_SECS
                && prev_route != route_lower
                && (self.role_transitions.contains_key(&role_key)
                    || self.role_transitions.len() < MAX_LEARNED_ROLES)
            {
                let role_map = self.role_transitions.entry(role_key).or_default();
                let tkey = (prev_route, route_lower.clone());
                if role_map.contains_key(&tkey) || role_map.len() < MAX_TRANSITIONS_PER_ROLE {
                    *role_map.entry(tkey).or_insert(0) += 1;
                }
            }
        }
        self.role_session_last_route
            .insert(rs_key, (ts, route_lower));
    }

    /// Return learned per-role `(METHOD, route_template)` allowlists observed on 2xx traffic.
    pub fn learned_role_routes(&self) -> HashMap<String, Vec<(String, String)>> {
        self.role_routes
            .iter()
            .map(|(role, routes)| (role.clone(), routes.iter().cloned().collect()))
            .collect()
    }

    /// Return learned per-role route-transition graphs:
    /// `role -> (from_route -> sorted Vec<allowed_next_route>)`.
    pub fn learned_role_transitions(&self) -> HashMap<String, HashMap<String, Vec<String>>> {
        let mut out: HashMap<String, HashMap<String, Vec<String>>> = HashMap::new();
        for (role, edges) in &self.role_transitions {
            let mut from_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for ((src, dst), count) in edges {
                if *count >= 1 {
                    from_map.entry(src.clone()).or_default().insert(dst.clone());
                }
            }
            if !from_map.is_empty() {
                let role_graph: HashMap<String, Vec<String>> = from_map
                    .into_iter()
                    .map(|(src, dsts)| (src, dsts.into_iter().collect()))
                    .collect();
                out.insert(role.clone(), role_graph);
            }
        }
        out
    }

    pub fn routes_count(&self) -> usize {
        self.routes.len()
    }

    pub fn principals_count(&self) -> usize {
        self.principals.len()
    }

    /// Infer conservative workflow prerequisites from observed 2xx transitions:
    /// if a mutating route (`POST/PUT/PATCH/DELETE`) was consistently preceded by one or more
    /// GET/read routes during the soak (and never called cold), nominate those read routes.
    pub fn inferred_workflow_prerequisites(&self) -> BTreeMap<String, Vec<String>> {
        let mut write_routes: BTreeSet<String> = BTreeSet::new();
        let mut read_routes: BTreeSet<String> = BTreeSet::new();
        for rb in self.routes.values() {
            if rb.ok_2xx == 0 {
                continue;
            }
            let lower = rb.route_template.to_ascii_lowercase();
            if matches!(rb.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
                write_routes.insert(lower);
            } else if rb.method == "GET" {
                read_routes.insert(lower);
            }
        }

        let mut prereqs: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for wr in &write_routes {
            let mut preds: Vec<String> = Vec::new();
            for ((src, dst), count) in &self.transitions {
                let src_l = src.to_ascii_lowercase();
                let dst_l = dst.to_ascii_lowercase();
                if dst_l == *wr
                    && *count >= 1
                    && read_routes.contains(&src_l)
                    && !preds.contains(&src_l)
                {
                    preds.push(src_l);
                }
            }
            if !preds.is_empty() {
                preds.sort();
                prereqs.insert(wr.clone(), preds);
            }
        }
        prereqs
    }
}

/// Extract row/item count from a JSON response body (for passive `max_rows` baselining).
pub fn estimate_response_rows(body_bytes: &[u8]) -> usize {
    if body_bytes.is_empty() {
        return 0;
    }
    let Ok(text) = std::str::from_utf8(body_bytes) else {
        return 0;
    };
    let Ok(parsed) = crate::json::parse_json(text) else {
        return 0;
    };
    parsed_rows(&parsed)
}

pub(crate) fn parsed_rows(parsed: &JsonValue) -> usize {
    match parsed {
        JsonValue::Array(items) => items.len(),
        JsonValue::Object(entries) => {
            for (k, v) in entries {
                if matches!(
                    k.as_str(),
                    "units"
                        | "items"
                        | "records"
                        | "data"
                        | "registers"
                        | "orders"
                        | "tickets"
                        | "missions"
                        | "results"
                ) {
                    if let JsonValue::Array(arr) = v {
                        return arr.len();
                    }
                }
            }
            1
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests;
