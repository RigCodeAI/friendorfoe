//! Serialize learned observations and candidate policies.
use super::*;

impl BaselineLearner {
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
/// JSON-escaped strings joined with commas, without the surrounding brackets.
fn escaped_list<'a>(items: impl IntoIterator<Item = &'a String>) -> String {
    let escaped: Vec<String> = items.into_iter().map(|s| json_escape(s)).collect();
    escaped.join(",")
}

/// One `"key":[...]` member of a JSON object.
fn keyed_list<'a>(key: &str, items: impl IntoIterator<Item = &'a String>) -> String {
    format!("{}:[{}]", json_escape(key), escaped_list(items))
}
