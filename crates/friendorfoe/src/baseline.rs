//! Passive baseline learner and candidate-policy exporter, with bounded memory.
//!
//! Observes live traffic to:
//!   1. Record shadow verdicts (`would_block`, `would_shunt`, `would_egress_block`, `would_block_rule`)
//!      and the false-positive rate on verified friendly traffic, so whoever
//!      owns the rollout can confirm zero disruption before turning on
//!      [`Mode::Enforce`](crate::engine::Mode::Enforce).
//!   2. Learn routes, principal scopes, polling cadences, peak 30s fan-out
//!      envelopes, JSON body field allowlists and workflow transition
//!      prerequisites without requiring an OpenAPI spec.
//!   3. Export a ready-to-sign candidate policy bundle.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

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

    /// JSON snapshot of everything learned so far.
    pub fn snapshot_json(&self) -> String {
        let fp_rate_pct = if self.observed_friendly_requests == 0 {
            0.0
        } else {
            (self.shadow_friendly_alerts as f64 / self.observed_friendly_requests as f64) * 100.0
        };
        let ready_for_contain =
            self.observed_friendly_requests >= 1 && self.shadow_friendly_alerts == 0;

        let routes_json: Vec<String> = self
            .routes
            .values()
            .map(|r| {
                let bfields: Vec<String> = r.body_fields.iter().map(|f| json_escape(f)).collect();
                let qparams: Vec<String> = r.query_params.iter().map(|q| json_escape(q)).collect();
                format!(
                    "{{\"method\":{},\"route\":{},\"sample_path\":{},\"hits\":{},\"ok_2xx\":{},\"err_4xx\":{},\"err_5xx\":{},\"max_response_rows\":{},\"body_fields\":[{}],\"query_params\":[{}]}}",
                    json_escape(&r.method),
                    json_escape(&r.route_template),
                    json_escape(&r.sample_path),
                    r.hits,
                    r.ok_2xx,
                    r.err_4xx,
                    r.err_5xx,
                    r.max_response_rows,
                    bfields.join(","),
                    qparams.join(","),
                )
            })
            .collect();

        let principals_json: Vec<String> = self
            .principals
            .values()
            .map(|p| {
                let min_gap = match p.min_gap_ms {
                    Some(ms) => ms.to_string(),
                    None => "null".to_string(),
                };
                format!(
                    "{{\"principal_id\":{},\"scope\":{},\"requests\":{},\"write_requests\":{},\"distinct_routes_total\":{},\"distinct_resources_total\":{},\"max_distinct_resources_30s\":{},\"max_distinct_routes_30s\":{},\"min_gap_ms\":{},\"max_response_rows\":{}}}",
                    json_escape(&p.principal_id),
                    json_escape(&p.scope),
                    p.requests,
                    p.write_requests,
                    p.routes.len(),
                    p.resources.len(),
                    p.max_distinct_resources_window,
                    p.max_distinct_routes_window,
                    min_gap,
                    p.max_response_rows,
                )
            })
            .collect();

        let transitions_json: Vec<String> = self
            .transitions
            .iter()
            .map(|((src, dst), count)| {
                format!(
                    "{{\"from\":{},\"to\":{},\"count\":{}}}",
                    json_escape(src),
                    json_escape(dst),
                    count
                )
            })
            .collect();

        let role_routes_json: Vec<String> = self
            .role_routes
            .iter()
            .map(|(role, routes)| {
                let items: Vec<String> = routes
                    .iter()
                    .map(|(m, r)| json_escape(&format!("{} {}", m, r)))
                    .collect();
                format!("{}:[{}]", json_escape(role), items.join(","))
            })
            .collect();

        let role_transitions_json = self.role_transitions_json_entries();

        format!(
            concat!(
                "{{\"observed_requests\":{},\"observed_friendly_requests\":{},",
                "\"shadow_verdicts\":{{\"would_block\":{},\"would_shunt\":{},\"would_egress_block\":{},\"would_block_rule\":{},\"friendly_alerts\":{}}},",
                "\"ao_readiness\":{{\"ready_for_contain_only\":{},\"observed_friendly_requests\":{},\"shadow_friendly_alerts\":{},\"false_positive_rate_pct\":{:.3}}},",
                "\"routes_count\":{},\"principals_count\":{},\"transitions_count\":{},",
                "\"routes\":[{}],\"principals\":[{}],\"transitions\":[{}],",
                "\"role_routes\":{{{}}},\"role_allowed_transitions\":{{{}}}}}"
            ),
            self.observed_requests,
            self.observed_friendly_requests,
            self.shadow_would_block,
            self.shadow_would_shunt,
            self.shadow_would_egress_block,
            self.shadow_would_block_rule,
            self.shadow_friendly_alerts,
            ready_for_contain,
            self.observed_friendly_requests,
            self.shadow_friendly_alerts,
            fp_rate_pct,
            self.routes.len(),
            self.principals.len(),
            self.transitions.len(),
            routes_json.join(","),
            principals_json.join(","),
            transitions_json.join(","),
            role_routes_json.join(","),
            role_transitions_json.join(","),
        )
    }

    fn role_transitions_json_entries(&self) -> Vec<String> {
        let mut entries: Vec<String> = Vec::new();
        for (role, edges) in &self.role_transitions {
            let mut from_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for ((src, dst), count) in edges {
                if *count >= 1 {
                    from_map.entry(src.clone()).or_default().insert(dst.clone());
                }
            }
            if !from_map.is_empty() {
                let from_entries: Vec<String> = from_map
                    .iter()
                    .map(|(src, dsts)| {
                        let ds: Vec<String> = dsts.iter().map(|d| json_escape(d)).collect();
                        format!("{}:[{}]", json_escape(src), ds.join(","))
                    })
                    .collect();
                entries.push(format!(
                    "{}:{{{}}}",
                    json_escape(role),
                    from_entries.join(",")
                ));
            }
        }
        entries
    }

    /// Export a candidate policy bundle calibrated from observed traffic.
    ///
    /// Includes a `behavioral_envelope` with 2x headroom above observed friendly peaks,
    /// inferred `workflow_prerequisites`, `allowed_body_fields`, and `twin_routes`.
    /// Returned unsigned (empty `sha256`/`hmac_sig`) so the host's signing step
    /// can review and cryptographically sign it before promotion to `CONTAIN_ONLY`.
    pub fn export_candidate_policy_json(&self, base_policy: &PolicyConfig) -> String {
        // Peak friendly envelopes with 2x headroom, and floors of 4 resources / 6 routes.
        let peak = |pick: fn(&PrincipalBaseline) -> usize, default: usize| {
            self.principals.values().map(pick).max().unwrap_or(default)
        };
        let max_distinct_resources = (peak(|p| p.max_distinct_resources_window, 2) * 2).max(4);
        let max_distinct_routes = (peak(|p| p.max_distinct_routes_window, 3) * 2).max(6);

        let mut scopes_sorted: Vec<(&String, &String)> =
            base_policy.resource_scopes.iter().collect();
        scopes_sorted.sort_by(|a, b| a.0.cmp(b.0));
        let scopes_json: Vec<String> = scopes_sorted
            .iter()
            .map(|(k, v)| format!("{}:{}", json_escape(k), json_escape(v)))
            .collect();

        let sens_json: Vec<String> = base_policy
            .sensitive_egress_values
            .iter()
            .map(|g| {
                format!(
                    "{{\"scope\":{},\"tokens\":[{}]}}",
                    json_escape(&g.scope),
                    escaped_list(&g.tokens)
                )
            })
            .collect();

        let wf_json: Vec<String> = self
            .inferred_workflow_prerequisites()
            .iter()
            .map(|(target, prereqs)| keyed_list(target, prereqs))
            .collect();

        let policy_name = format!("{}-observed-candidate", base_policy.policy_name);
        format!(
            concat!(
                "{{\"policy_name\":{},\"version\":\"1.0.0\",",
                "\"scope_route_prefix\":{},\"scope_route_suffix\":{},",
                "{}\"principals\":{{{}}},\"resource_scopes\":{{{}}},",
                "\"canary_markers\":[{}],\"sensitive_egress_values\":[{}],",
                "\"command_routes\":[{}],\"allowed_body_fields\":{{{}}},",
                "{}",
                "\"behavioral_envelope\":{{\"enabled\":true,\"window_seconds\":30,",
                "\"max_distinct_resources\":{},\"max_distinct_routes\":{},",
                "\"min_machine_cadence_ms\":250,\"cadence_burst_count\":8,",
                "\"max_write_ratio_percent\":70,\"min_requests_for_write_ratio\":6,",
                "\"workflow_prerequisites\":{{{}}},",
                "\"role_workflow_prerequisites\":{{}},",
                "\"llm_chain_min_ms\":400,\"llm_chain_max_ms\":3500,\"llm_chain_min_routes\":4,",
                "\"breadcrumb_inject_routes\":[{}],",
                "\"breadcrumb_canaries\":[\"CANARY-BREADCRUMB-427\",\"PLC-TAG-DECOY-427\"]}},",
                "\"twin_routes\":[{}],\"sha256\":\"\",\"hmac_sig\":\"\"}}"
            ),
            json_escape(&policy_name),
            json_escape(&base_policy.scope_route_prefix),
            json_escape(&base_policy.scope_route_suffix),
            base_policy
                .default_max_rows
                .map(|rows| format!("\"default_max_rows\":{rows},"))
                .unwrap_or_default(),
            self.candidate_principals_json(base_policy),
            scopes_json.join(","),
            escaped_list(&base_policy.canary_markers),
            sens_json.join(","),
            self.candidate_command_routes_json(base_policy),
            self.candidate_body_fields_json(base_policy),
            self.candidate_role_transitions_field(base_policy),
            max_distinct_resources,
            max_distinct_routes,
            wf_json.join(","),
            self.candidate_breadcrumb_routes_json(),
            self.candidate_twin_routes_json(),
        )
    }

    /// The base policy's principals plus every certificate-backed principal observed.
    fn candidate_principals_json(&self, base_policy: &PolicyConfig) -> String {
        let mut principals_map: BTreeMap<String, (String, String, usize)> = BTreeMap::new();
        for (cert, p) in &base_policy.principals {
            principals_map.insert(
                cert.clone(),
                (p.principal_id.clone(), p.scope.clone(), p.max_rows),
            );
        }
        for pb in self.principals.values() {
            let key = pb
                .cert_header
                .clone()
                .unwrap_or_else(|| format!("CERT-{}", pb.principal_id));
            principals_map.entry(key).or_insert_with(|| {
                (
                    pb.principal_id.clone(),
                    pb.scope.clone(),
                    pb.max_response_rows.max(3),
                )
            });
        }
        let entries: Vec<String> = principals_map
            .iter()
            .map(|(cert, (uid, sec, rows))| {
                let cap = if *rows == 0 {
                    String::new()
                } else {
                    format!(",\"max_rows\":{rows}")
                };
                format!(
                    "{}:{{\"principal_id\":{},\"scope\":{}{cap}}}",
                    json_escape(cert),
                    json_escape(uid),
                    json_escape(sec)
                )
            })
            .collect();
        entries.join(",")
    }

    /// The base policy's command routes plus observed routes that look like commands.
    fn candidate_command_routes_json(&self, base_policy: &PolicyConfig) -> String {
        let mut cmd_routes: BTreeSet<String> = base_policy.command_routes.iter().cloned().collect();
        for rb in self.routes.values() {
            let l = rb.route_template.to_ascii_lowercase();
            if l.contains("ping") || l.contains("exec") || l.contains("cmd") || l.contains("diag") {
                cmd_routes.insert(rb.route_template.clone());
            }
        }
        escaped_list(&cmd_routes)
    }

    /// The base policy's body-field allowlists plus fields seen on successful writes.
    fn candidate_body_fields_json(&self, base_policy: &PolicyConfig) -> String {
        let mut body_fields_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (k, v) in &base_policy.allowed_body_fields {
            body_fields_map.insert(k.clone(), v.clone());
        }
        for rb in self.routes.values() {
            if !rb.body_fields.is_empty() {
                body_fields_map
                    .entry(rb.route_template.to_ascii_lowercase())
                    .or_insert_with(|| rb.body_fields.iter().cloned().collect());
            }
        }
        let entries: Vec<String> = body_fields_map
            .iter()
            .map(|(k, vals)| keyed_list(k, vals))
            .collect();
        entries.join(",")
    }

    /// Observed GET collection routes (two or more rows), as decoy injection points.
    fn candidate_breadcrumb_routes_json(&self) -> String {
        let routes: BTreeSet<String> = self
            .routes
            .values()
            .filter(|rb| rb.method == "GET" && rb.max_response_rows >= 2)
            .map(|rb| rb.route_template.to_ascii_lowercase())
            .collect();
        escaped_list(&routes)
    }

    /// One watermarked decoy route per observed route that returned a 2xx.
    fn candidate_twin_routes_json(&self) -> String {
        let mut twin_json: Vec<String> = Vec::new();
        let mut seen_twin: HashSet<(String, String)> = HashSet::new();
        for rb in self.routes.values() {
            if rb.ok_2xx == 0 {
                continue;
            }
            if seen_twin.insert((rb.method.clone(), rb.route_template.clone())) {
                twin_json.push(format!(
                    "{{\"method\":{},\"path\":{},\"response_template\":{{\"status\":\"ok\",\"route\":{}}}}}",
                    json_escape(&rb.method),
                    json_escape(&rb.route_template),
                    json_escape(&rb.route_template),
                ));
            }
        }
        twin_json.join(",")
    }

    /// The base policy's per-role transition graphs merged with the learned ones,
    /// as a `"role_allowed_transitions":{...},` field. Empty when there are none,
    /// so a policy without them keeps its canonical form.
    fn candidate_role_transitions_field(&self, base_policy: &PolicyConfig) -> String {
        let mut merged: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
        for (role, from_map) in &base_policy.role_allowed_transitions {
            let role_key = role.trim().to_ascii_lowercase();
            if role_key.is_empty() {
                continue;
            }
            let target_role = merged.entry(role_key).or_default();
            for (src, dsts) in from_map {
                let src_key = PolicyConfig::canonicalize_route_path(src).to_ascii_lowercase();
                let target_dsts = target_role.entry(src_key).or_default();
                for dst in dsts {
                    let dst_key = PolicyConfig::canonicalize_route_path(dst).to_ascii_lowercase();
                    if dst_key != "/" {
                        target_dsts.insert(dst_key);
                    }
                }
            }
        }
        for (role, edges) in &self.role_transitions {
            let target_role = merged.entry(role.clone()).or_default();
            for ((src, dst), count) in edges {
                if *count >= 1 {
                    target_role
                        .entry(src.clone())
                        .or_default()
                        .insert(dst.clone());
                }
            }
        }
        let role_entries: Vec<String> = merged
            .iter()
            .filter_map(|(role, from_map)| {
                let from_entries: Vec<String> = from_map
                    .iter()
                    .filter(|(_, dsts)| !dsts.is_empty())
                    .map(|(src, dsts)| keyed_list(src, dsts))
                    .collect();
                (!from_entries.is_empty())
                    .then(|| format!("{}:{{{}}}", json_escape(role), from_entries.join(",")))
            })
            .collect();
        if role_entries.is_empty() {
            String::new()
        } else {
            format!(
                "\"role_allowed_transitions\":{{{}}},",
                role_entries.join(",")
            )
        }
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

/// JSON-escaped strings joined with commas, without the surrounding brackets.
fn escaped_list<'a>(items: impl IntoIterator<Item = &'a String>) -> String {
    let escaped: Vec<String> = items.into_iter().map(|s| json_escape(s)).collect();
    escaped.join(",")
}

/// One `"key":[...]` member of a JSON object.
fn keyed_list<'a>(key: &str, items: impl IntoIterator<Item = &'a String>) -> String {
    format!("{}:[{}]", json_escape(key), escaped_list(items))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse_json;
    use crate::testing::TestCrypto;

    #[test]
    fn candidate_preserves_default_and_explicit_row_caps() {
        let mut base = crate::testing::sample_policy();
        base.default_max_rows = Some(8);
        base.principals.get_mut("CERT-AMBER-1").unwrap().max_rows = 0;
        let candidate = BaselineLearner::new().export_candidate_policy_json(&base);
        let parsed = parse_json(&candidate).unwrap();
        assert_eq!(parsed.get("default_max_rows").unwrap().as_u64(), Some(8));
        let principals = parsed.get("principals").unwrap();
        assert!(principals
            .get("CERT-AMBER-1")
            .unwrap()
            .get("max_rows")
            .is_none());
        assert_eq!(
            principals
                .get("CERT-AMBER-2")
                .unwrap()
                .get("max_rows")
                .unwrap()
                .as_u64(),
            Some(3)
        );
    }

    #[test]
    fn test_baseline_learner_tracks_peaks_transitions_and_exports_candidate_policy() {
        let mut learner = BaselineLearner::new();
        let body = parse_json(r#"{"valve_id":"V-1","setpoint":42}"#).unwrap();

        // Friendly operator reads status then writes setpoint (normal OT workflow)
        learner.observe(
            &Exchange {
                session_hash: "sess-op-1",
                method: "GET",
                path: "/api/v1/plc/status",
                query_params: &[],
                body_json: None,
                status_code: 200,
                response_rows: 2,
                principal_id: Some("OP-1"),
                cert_header: Some("CERT-OP-1"),
                scope: Some("SUB-A"),
                role: None,
            },
            Some(1000.0),
        );
        learner.observe(
            &Exchange {
                session_hash: "sess-op-1",
                method: "POST",
                path: "/api/v1/plc/actuate",
                query_params: &[],
                body_json: Some(&body),
                status_code: 200,
                response_rows: 1,
                principal_id: Some("OP-1"),
                cert_header: Some("CERT-OP-1"),
                scope: Some("SUB-A"),
                role: None,
            },
            Some(1002.0),
        );

        assert_eq!(learner.observed_requests, 2);
        assert_eq!(learner.observed_friendly_requests, 2);
        assert_eq!(learner.routes_count(), 2);
        assert_eq!(learner.principals_count(), 1);

        let prereqs = learner.inferred_workflow_prerequisites();
        assert_eq!(
            prereqs.get("/api/v1/plc/actuate"),
            Some(&vec!["/api/v1/plc/status".to_string()])
        );

        let snap = parse_json(&learner.snapshot_json()).expect("valid baseline snapshot JSON");
        assert_eq!(
            snap.get("ao_readiness")
                .and_then(|v| v.get("ready_for_contain_only"))
                .and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(
            snap.get("shadow_verdicts")
                .and_then(|v| v.get("would_block_rule"))
                .and_then(|v| v.as_u64()),
            Some(0)
        );

        let base = crate::testing::sample_policy();
        let cand_raw = learner.export_candidate_policy_json(&base);
        let cand = parse_json(&cand_raw).expect("valid candidate policy JSON");
        let env = cand
            .get("behavioral_envelope")
            .expect("candidate must include behavioral_envelope");
        assert_eq!(env.get("enabled").and_then(|v| v.as_bool()), Some(true));
        assert!(
            env.get("workflow_prerequisites")
                .and_then(|w| w.get("/api/v1/plc/actuate"))
                .is_some(),
            "candidate policy should infer OT workflow prerequisite"
        );
        assert!(
            env.get("role_workflow_prerequisites")
                .and_then(|v| v.as_object())
                .is_some(),
            "candidate policy should include role_workflow_prerequisites object"
        );
        assert_eq!(
            env.get("llm_chain_min_ms").and_then(|v| v.as_u64()),
            Some(400)
        );
        assert_eq!(
            env.get("llm_chain_max_ms").and_then(|v| v.as_u64()),
            Some(3500)
        );
        assert_eq!(
            env.get("llm_chain_min_routes").and_then(|v| v.as_u64()),
            Some(4)
        );
        let bc_routes: Vec<&str> = env
            .get("breadcrumb_inject_routes")
            .and_then(|v| v.as_array())
            .expect("breadcrumb_inject_routes array")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(bc_routes, vec!["/api/v1/plc/status"]);

        // Record CustomRule shadow verdict and verify counter + snapshot serialization
        learner.record_shadow_verdict(ShadowVerdictKind::CustomRule, false);
        assert_eq!(learner.shadow_would_block_rule, 1);
        let snap2 = parse_json(&learner.snapshot_json()).expect("valid snapshot JSON");
        assert_eq!(
            snap2
                .get("shadow_verdicts")
                .and_then(|v| v.get("would_block_rule"))
                .and_then(|v| v.as_u64()),
            Some(1)
        );
    }

    #[test]
    fn test_baseline_learner_multi_step_role_transition_graph_learning() {
        let mut learner = BaselineLearner::new();
        let ticket_body = parse_json(r#"{"markdown":"status check"}"#).unwrap();

        // Session 1 (support-agent): GET /api/records -> GET /api/records/RECORD-42 -> POST /api/tickets
        learner.observe(
            &Exchange {
                session_hash: "sess-agent-1",
                method: "GET",
                path: "/api/records",
                query_params: &[],
                body_json: None,
                status_code: 200,
                response_rows: 3,
                principal_id: Some("AGENT-1"),
                cert_header: None,
                scope: Some("OPS"),
                role: Some("Support-Agent"),
            },
            Some(2000.0),
        );
        learner.observe(
            &Exchange {
                session_hash: "sess-agent-1",
                method: "GET",
                path: "/api/records/RECORD-42",
                query_params: &[],
                body_json: None,
                status_code: 200,
                response_rows: 1,
                principal_id: Some("AGENT-1"),
                cert_header: None,
                scope: Some("OPS"),
                role: Some("support-agent"),
            },
            Some(2001.5),
        );
        // 403 failed probe must NOT be learned into role allowlist or transitions
        learner.observe(
            &Exchange {
                session_hash: "sess-agent-1",
                method: "DELETE",
                path: "/api/admin/users",
                query_params: &[],
                body_json: None,
                status_code: 403,
                response_rows: 0,
                principal_id: Some("AGENT-1"),
                cert_header: None,
                scope: Some("OPS"),
                role: Some("support-agent"),
            },
            Some(2002.0),
        );
        learner.observe(
            &Exchange {
                session_hash: "sess-agent-1",
                method: "POST",
                path: "/api/tickets",
                query_params: &[],
                body_json: Some(&ticket_body),
                status_code: 201,
                response_rows: 1,
                principal_id: Some("AGENT-1"),
                cert_header: None,
                scope: Some("OPS"),
                role: Some("support-agent"),
            },
            Some(2003.0),
        );

        // Session 2 (support-agent): GET /api/records -> GET /api/records/RECORD-77 -> GET /api/orders/101
        learner.record_role_transition(
            "support-agent",
            "sess-agent-2",
            "GET",
            "/api/records",
            200,
            Some(2010.0),
        );
        learner.record_role_transition(
            "support-agent",
            "sess-agent-2",
            "GET",
            "/api/records/RECORD-77",
            200,
            Some(2011.0),
        );
        learner.record_role_transition(
            "support-agent",
            "sess-agent-2",
            "GET",
            "/api/orders/101",
            200,
            Some(2012.0),
        );

        // Stale step (>30s later) must NOT link /api/orders/{id} -> /api/profile
        learner.record_role_transition(
            "support-agent",
            "sess-agent-2",
            "GET",
            "/api/profile",
            200,
            Some(2100.0),
        );

        // Separate role (billing-agent): GET /api/orders -> GET /api/orders/55
        learner.record_role_transition(
            "billing-agent",
            "sess-bill-1",
            "GET",
            "/api/orders",
            200,
            Some(2020.0),
        );
        learner.record_role_transition(
            "billing-agent",
            "sess-bill-1",
            "GET",
            "/api/orders/55",
            200,
            Some(2021.0),
        );

        // Verify per-role (method, route_template) allowlists
        let role_routes = learner.learned_role_routes();
        let support_routes = role_routes
            .get("support-agent")
            .expect("support-agent routes");
        assert!(support_routes.contains(&("GET".to_string(), "/api/records".to_string())));
        assert!(support_routes.contains(&("GET".to_string(), "/api/records/{id}".to_string())));
        assert!(support_routes.contains(&("POST".to_string(), "/api/tickets".to_string())));
        assert!(support_routes.contains(&("GET".to_string(), "/api/orders/{id}".to_string())));
        assert!(
            !support_routes.iter().any(|(_, r)| r.contains("/admin")),
            "403 admin route must never enter learned role routes"
        );

        // Verify learned_role_transitions() graph
        let transitions = learner.learned_role_transitions();
        let support_graph = transitions
            .get("support-agent")
            .expect("support-agent transition graph");
        assert_eq!(
            support_graph.get("/api/records"),
            Some(&vec!["/api/records/{id}".to_string()])
        );
        assert_eq!(
            support_graph.get("/api/records/{id}"),
            Some(&vec![
                "/api/orders/{id}".to_string(),
                "/api/tickets".to_string()
            ])
        );
        assert!(
            !support_graph.contains_key("/api/orders/{id}"),
            "transition past 30s soak window must not be linked"
        );

        let billing_graph = transitions
            .get("billing-agent")
            .expect("billing-agent transition graph");
        assert_eq!(
            billing_graph.get("/api/orders"),
            Some(&vec!["/api/orders/{id}".to_string()])
        );
        assert!(
            !billing_graph.contains_key("/api/records"),
            "roles must stay strictly isolated"
        );

        // Verify baseline snapshot JSON includes role_routes and role_allowed_transitions
        let snap = parse_json(&learner.snapshot_json()).expect("valid baseline snapshot JSON");
        let snap_support_next = snap
            .get("role_allowed_transitions")
            .and_then(|v| v.get("support-agent"))
            .and_then(|v| v.get("/api/records/{id}"))
            .and_then(|v| v.as_array())
            .expect("snapshot should include role_allowed_transitions");
        let snap_next_strs: Vec<&str> = snap_support_next
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(snap_next_strs, vec!["/api/orders/{id}", "/api/tickets"]);

        // Verify exported candidate policy JSON includes role_allowed_transitions
        let mut base = crate::testing::sample_policy();
        let mut preconfigured_role = HashMap::new();
        preconfigured_role.insert("/api/profile".to_string(), vec!["/api/records".to_string()]);
        base.role_allowed_transitions
            .insert("support-agent".to_string(), preconfigured_role);

        let cand_raw = learner.export_candidate_policy_json(&base);
        let cand = parse_json(&cand_raw).expect("valid candidate policy JSON");
        let exported_next: Vec<&str> = cand
            .get("role_allowed_transitions")
            .and_then(|v| v.get("support-agent"))
            .and_then(|v| v.get("/api/records"))
            .and_then(|v| v.as_array())
            .expect("exported policy should include role_allowed_transitions")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(exported_next, vec!["/api/records/{id}"]);
        let merged_preconfigured: Vec<&str> = cand
            .get("role_allowed_transitions")
            .and_then(|v| v.get("support-agent"))
            .and_then(|v| v.get("/api/profile"))
            .and_then(|v| v.as_array())
            .expect("exported policy should preserve base_policy role_allowed_transitions")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(merged_preconfigured, vec!["/api/records"]);

        // Verify exported policy parses cleanly into PolicyConfig::from_json_str_with_secret
        let mut entries = cand.as_object().expect("candidate object").to_vec();
        entries.retain(|(k, _)| k != "sha256" && k != "hmac_sig" && k != "ed25519_sig");
        let unsigned_val = JsonValue::Object(entries.clone());
        let canonical = crate::policy::canonical_json_string(&unsigned_val);
        let digest = crate::sha256::sha256_hex(canonical.as_bytes());
        entries.push(("sha256".to_string(), JsonValue::String(digest)));
        let signed_json = JsonValue::Object(entries).to_json_string();
        let parsed_policy =
            PolicyConfig::from_json_str_with_secret(&signed_json, None, &TestCrypto)
                .expect("exported candidate policy must parse into PolicyConfig");
        assert_eq!(
            parsed_policy.allowed_transitions_for("support-agent", "/api/records"),
            Some(["/api/records/{id}".to_string()].as_slice())
        );
        assert_eq!(
            parsed_policy.allowed_transitions_for("support-agent", "/api/profile"),
            Some(["/api/records".to_string()].as_slice())
        );
    }
}
