//! Canonical encoding shared by policy authoring, loading and digest refresh.
use super::*;
use std::fmt::Write as _;

impl PolicyConfig {
    fn behavioral_envelope_to_json(env: &BehavioralEnvelope) -> JsonValue {
        let mut wf_entries: Vec<(String, JsonValue)> = env
            .workflow_prerequisites
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    JsonValue::Array(v.iter().map(|s| JsonValue::String(s.clone())).collect()),
                )
            })
            .collect();
        wf_entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut rwf_entries: Vec<(String, JsonValue)> = env
            .role_workflow_prerequisites
            .iter()
            .map(|(role_k, routes)| {
                let mut r_entries: Vec<(String, JsonValue)> = routes
                    .iter()
                    .map(|(rk, rv)| {
                        (
                            rk.clone(),
                            JsonValue::Array(
                                rv.iter().map(|s| JsonValue::String(s.clone())).collect(),
                            ),
                        )
                    })
                    .collect();
                r_entries.sort_by(|a, b| a.0.cmp(&b.0));
                (role_k.clone(), JsonValue::Object(r_entries))
            })
            .collect();
        rwf_entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut fields = vec![
            (
                "breadcrumb_canaries".to_string(),
                JsonValue::Array(
                    env.breadcrumb_canaries
                        .iter()
                        .map(|s| JsonValue::String(s.clone()))
                        .collect(),
                ),
            ),
            (
                "breadcrumb_inject_routes".to_string(),
                JsonValue::Array(
                    env.breadcrumb_inject_routes
                        .iter()
                        .map(|s| JsonValue::String(s.clone()))
                        .collect(),
                ),
            ),
            (
                "cadence_burst_count".to_string(),
                JsonValue::Number(env.cadence_burst_count as f64),
            ),
            ("enabled".to_string(), JsonValue::Bool(env.enabled)),
            (
                "llm_chain_max_ms".to_string(),
                JsonValue::Number(env.llm_chain_max_ms as f64),
            ),
            (
                "llm_chain_min_ms".to_string(),
                JsonValue::Number(env.llm_chain_min_ms as f64),
            ),
            (
                "llm_chain_min_routes".to_string(),
                JsonValue::Number(env.llm_chain_min_routes as f64),
            ),
            (
                "max_distinct_resources".to_string(),
                JsonValue::Number(env.max_distinct_resources as f64),
            ),
            (
                "max_distinct_routes".to_string(),
                JsonValue::Number(env.max_distinct_routes as f64),
            ),
            (
                "max_write_ratio_percent".to_string(),
                JsonValue::Number(env.max_write_ratio_percent as f64),
            ),
            (
                "min_machine_cadence_ms".to_string(),
                JsonValue::Number(env.min_machine_cadence_ms as f64),
            ),
            (
                "min_requests_for_write_ratio".to_string(),
                JsonValue::Number(env.min_requests_for_write_ratio as f64),
            ),
            (
                "role_workflow_prerequisites".to_string(),
                JsonValue::Object(rwf_entries),
            ),
            (
                "window_seconds".to_string(),
                JsonValue::Number(env.window_seconds as f64),
            ),
            (
                "workflow_prerequisites".to_string(),
                JsonValue::Object(wf_entries),
            ),
        ];
        // The burst, dwell, workflow-lookback, client-class and step-up settings
        // are written only when they differ from their defaults, so policies
        // signed before they existed keep their digest.
        let defaults = BehavioralEnvelope::default();
        let optional = [
            ("burst_gap_ms", env.burst_gap_ms, defaults.burst_gap_ms),
            (
                "max_distinct_reads_per_template",
                env.max_distinct_reads_per_template as u64,
                0,
            ),
            (
                "fast_write_count",
                env.fast_write_count as u64,
                defaults.fast_write_count as u64,
            ),
            (
                "max_burst_requests",
                env.max_burst_requests as u64,
                defaults.max_burst_requests as u64,
            ),
            (
                "min_write_dwell_ms",
                env.min_write_dwell_ms,
                defaults.min_write_dwell_ms,
            ),
            (
                "workflow_lookback_seconds",
                env.workflow_lookback_seconds,
                defaults.workflow_lookback_seconds,
            ),
            (
                "non_console_client_score",
                env.non_console_client_score.max(0) as u64,
                defaults.non_console_client_score as u64,
            ),
            (
                "step_up_threshold",
                env.step_up_threshold.max(0) as u64,
                defaults.step_up_threshold as u64,
            ),
            (
                "step_up_ttl_seconds",
                env.step_up_ttl_seconds,
                defaults.step_up_ttl_seconds,
            ),
            (
                "step_up_proof_max_age_seconds",
                env.step_up_proof_max_age_seconds,
                defaults.step_up_proof_max_age_seconds,
            ),
            (
                "max_distinct_not_found",
                env.max_distinct_not_found as u64,
                defaults.max_distinct_not_found as u64,
            ),
            (
                "not_found_window_seconds",
                env.not_found_window_seconds,
                defaults.not_found_window_seconds,
            ),
        ];
        for (key, value, default) in optional {
            if value != default {
                fields.push((key.to_string(), JsonValue::Number(value as f64)));
            }
        }
        if env.group_correlated_signals {
            fields.push((
                "group_correlated_signals".to_string(),
                JsonValue::Bool(true),
            ));
        }
        if !env.console_only_roles.is_empty() {
            fields.push((
                "console_only_roles".to_string(),
                json_strings(&env.console_only_roles),
            ));
        }
        if !env.step_up_acr_values.is_empty() {
            fields.push((
                "step_up_acr_values".to_string(),
                json_strings(&env.step_up_acr_values),
            ));
        }
        if !env.approval_routes.is_empty() {
            fields.push((
                "approval_routes".to_string(),
                json_strings(&env.approval_routes),
            ));
        }
        fields.sort_by(|a, b| a.0.cmp(&b.0));
        // Written only when set, and in key order, so envelopes without it
        // keep their digest.
        if env.long_horizon.is_enabled() {
            let at = fields
                .iter()
                .position(|(key, _)| key.as_str() > "long_horizon")
                .unwrap_or(fields.len());
            fields.insert(at, ("long_horizon".to_string(), env.long_horizon.to_json()));
        }
        JsonValue::Object(fields)
    }

    /// Reconstruct canonical unsigned JSON string (sorted keys, compact separators), the form the digest and signatures cover.
    /// Optional empty/default fields are omitted so existing signed policies keep identical SHA-256 digests.
    pub fn canonical_unsigned_json(&self) -> String {
        let field = |k: &str, v: JsonValue| (k.to_string(), v);
        let string = |s: &str| JsonValue::String(s.to_string());

        let mut root_fields = vec![
            field("canary_markers", json_strings(&self.canary_markers)),
            field("command_routes", json_strings(&self.command_routes)),
            field("policy_name", string(&self.policy_name)),
            field(
                "principals",
                sorted_object(
                    self.principals
                        .iter()
                        .map(|(cert, p)| (cert.clone(), principal_to_json(p))),
                ),
            ),
            field(
                "resource_scopes",
                sorted_object(
                    self.resource_scopes
                        .iter()
                        .map(|(k, v)| (k.clone(), string(v))),
                ),
            ),
            field("scope_route_prefix", string(&self.scope_route_prefix)),
            field("scope_route_suffix", string(&self.scope_route_suffix)),
            field(
                "sensitive_egress_values",
                JsonValue::Array(
                    self.sensitive_egress_values
                        .iter()
                        .map(|g| {
                            JsonValue::Object(vec![
                                field("scope", string(&g.scope)),
                                field("tokens", json_strings(&g.tokens)),
                            ])
                        })
                        .collect(),
                ),
            ),
            field(
                "twin_routes",
                JsonValue::Array(
                    self.twin_routes
                        .iter()
                        .map(|r| {
                            JsonValue::Object(vec![
                                field("method", string(&r.method)),
                                field("path", string(&r.path)),
                                field("response_template", r.response_template.clone()),
                            ])
                        })
                        .collect(),
                ),
            ),
            field("version", string(&self.version)),
        ];

        // Optional sections are omitted when empty, so a policy that does not use
        // them keeps the digest it had before they existed.
        if let Some(rows) = self.default_max_rows {
            root_fields.push(field("default_max_rows", JsonValue::Number(rows as f64)));
        }
        let string_lists = [
            ("restricted_prefixes", &self.restricted_prefixes),
            ("immutable_fields", &self.immutable_fields),
            ("scope_route_suffixes", &self.scope_route_suffixes),
        ];
        for (key, list) in string_lists {
            if !list.is_empty() {
                root_fields.push(field(key, json_strings(list)));
            }
        }
        if !self.allowed_body_fields.is_empty() {
            root_fields.push(field(
                "allowed_body_fields",
                string_list_map(&self.allowed_body_fields),
            ));
        }
        for (key, list) in [
            ("ownership_routes", &self.ownership_routes),
            ("serialized_routes", &self.serialized_routes),
        ] {
            if !list.is_empty() {
                root_fields.push(field(key, json_strings(list)));
            }
        }
        if let Some(ref env) = self.behavioral_envelope {
            root_fields.push(field(
                "behavioral_envelope",
                Self::behavioral_envelope_to_json(env),
            ));
        }
        if !self.role_envelopes.is_empty() {
            root_fields.push(field(
                "role_envelopes",
                sorted_object(
                    self.role_envelopes
                        .iter()
                        .map(|(k, env)| (k.clone(), Self::behavioral_envelope_to_json(env))),
                ),
            ));
        }
        if !self.role_allowed_transitions.is_empty() {
            root_fields.push(field(
                "role_allowed_transitions",
                sorted_object(
                    self.role_allowed_transitions
                        .iter()
                        .map(|(role, graph)| (role.clone(), string_list_map(graph))),
                ),
            ));
        }
        for (key, map) in [
            ("raw_text_fields", &self.raw_text_fields),
            ("scope_resource_fields", &self.scope_resource_fields),
            ("scope_value_fields", &self.scope_value_fields),
            ("required_scope_query", &self.required_scope_query),
            ("scope_resource_paths", &self.scope_resource_paths),
            ("scope_value_paths", &self.scope_value_paths),
        ] {
            if !map.is_empty() {
                root_fields.push(field(key, string_list_map(map)));
            }
        }
        if !self.payload_fields.is_empty() {
            let routes = sorted_object(self.payload_fields.iter().map(|(route, fields)| {
                (
                    route.clone(),
                    sorted_object(fields.iter().map(|(name, kind)| {
                        (name.clone(), JsonValue::String(kind.label().into()))
                    })),
                )
            }));
            root_fields.push(field("payload_fields", routes));
        }
        if !self.agent_approval_routes.is_empty() {
            root_fields.push(field(
                "agent_approval_routes",
                json_strings(&self.agent_approval_routes),
            ));
        }
        if self.per_session_canaries {
            root_fields.push(field("per_session_canaries", JsonValue::Bool(true)));
        }
        if self.identity_headers != IdentityHeaders::default() {
            let mut headers = vec![
                field("cert", json_strings(&self.identity_headers.cert)),
                field("session", json_strings(&self.identity_headers.session)),
            ];
            // Omitted when empty, so a policy signed before it existed keeps
            // its digest.
            if !self.identity_headers.client_class.is_empty() {
                headers.insert(
                    1,
                    field(
                        "client_class",
                        json_strings(&self.identity_headers.client_class),
                    ),
                );
            }
            if !self.identity_headers.step_up_proof.is_empty() {
                headers.push(field(
                    "step_up_proof",
                    json_strings(&self.identity_headers.step_up_proof),
                ));
            }
            root_fields.push(field("identity_headers", JsonValue::Object(headers)));
        }
        if self.independent_evidence {
            root_fields.push(field("independent_evidence", JsonValue::Bool(true)));
        }
        if let Some(rule) = &self.prospective_scoring {
            root_fields.push(field("prospective_scoring", rule.raw.clone()));
        }
        if let Some(rule) = &self.campaign {
            root_fields.push(field("campaign", rule.to_json()));
        }
        if let Some(rule) = &self.session_changes {
            root_fields.push(field("session_changes", rule.to_json()));
        }
        if let Some(adaptive) = &self.adaptive_baselines {
            root_fields.push(field("adaptive_baselines", adaptive.to_json()));
        }
        if let Some(catalogs) = &self.catalog_workflows {
            root_fields.push(field("catalog_workflows", catalogs.to_json()));
        }
        if let Some(actions) = &self.action_authorization {
            root_fields.push(field("action_authorization", actions.to_json()));
        }
        if let Some(tasks) = &self.task_authorization {
            root_fields.push(field("task_authorization", tasks.to_json()));
        }
        if !self.response_budgets.is_empty() {
            root_fields.push(field(
                "response_budgets",
                JsonValue::Array(
                    self.response_budgets
                        .iter()
                        .map(ResponseBudget::to_json)
                        .collect(),
                ),
            ));
        }
        if let Some(rule) = &self.coordinated_reads {
            root_fields.push(field("coordinated_reads", rule.to_json()));
        }
        if self.token_rules != TokenRules::default() {
            root_fields.push(field("token_rules", self.token_rules.to_json()));
        }

        canonical_json_string(&JsonValue::Object(root_fields))
    }
}

/// Deterministic canonical JSON serializer matching Python's
/// `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
pub fn canonical_json_string(val: &JsonValue) -> String {
    let mut out = String::new();
    write_canonical_json(&mut out, val);
    out
}

fn write_canonical_json(out: &mut String, val: &JsonValue) {
    match val {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Number(n) => {
            if !n.is_finite() {
                out.push_str("null");
            } else if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 {
                let _ = write!(out, "{}", *n as i64);
            } else {
                let _ = write!(out, "{}", n);
            }
        }
        JsonValue::String(s) => write_ascii_json_string(out, s),
        JsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(out, item);
            }
            out.push(']');
        }
        JsonValue::Object(entries) => {
            let mut sorted: Vec<&(String, JsonValue)> = entries.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            out.push('{');
            for (idx, (k, v)) in sorted.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_ascii_json_string(out, k);
                out.push(':');
                write_canonical_json(out, v);
            }
            out.push('}');
        }
    }
}

fn write_ascii_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if (c as u32) <= 0x7f => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    let _ = write!(out, "\\u{:04x}", unit);
                }
            }
        }
    }
    out.push('"');
}

pub(super) fn json_strings(items: &[String]) -> JsonValue {
    JsonValue::Array(items.iter().map(|s| JsonValue::String(s.clone())).collect())
}

/// A JSON object with its keys in sorted order.
fn sorted_object(entries: impl Iterator<Item = (String, JsonValue)>) -> JsonValue {
    let mut entries: Vec<(String, JsonValue)> = entries.collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    JsonValue::Object(entries)
}

fn string_list_map(map: &HashMap<String, Vec<String>>) -> JsonValue {
    sorted_object(map.iter().map(|(k, v)| (k.clone(), json_strings(v))))
}

/// A principal's canonical form. `role` and a non-human `principal_type` are
/// written only when set, so older policies keep their digest.
fn principal_to_json(p: &PolicyPrincipal) -> JsonValue {
    let mut fields = vec![
        ("scope".to_string(), JsonValue::String(p.scope.clone())),
        (
            "principal_id".to_string(),
            JsonValue::String(p.principal_id.clone()),
        ),
    ];
    if p.max_rows > 0 {
        fields.push(("max_rows".to_string(), JsonValue::Number(p.max_rows as f64)));
    }
    if !p.role.is_empty() {
        fields.push(("role".to_string(), JsonValue::String(p.role.clone())));
    }
    let pt = p.principal_type.trim();
    if !pt.is_empty() && !pt.eq_ignore_ascii_case("human") {
        fields.push((
            "principal_type".to_string(),
            JsonValue::String(pt.to_ascii_lowercase()),
        ));
    }
    JsonValue::Object(fields)
}
