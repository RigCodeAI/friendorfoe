//! Structural checks shared by every policy loader. Validate before the
//! parsers that apply defaults so typos cannot silently disable a rule.
//! Domain-specific parsers retain ownership of bounds and cross-field rules.
use crate::json::JsonValue;
use std::collections::HashSet;
use Shape::*;

type Fields = &'static [(&'static str, Shape)];

#[derive(Clone, Copy)]
enum Shape {
    Text,
    Boolean,
    Unsigned,
    Count,
    RowLimit,
    Array(&'static Shape),
    Object(Fields),
    Map(KeyKind, &'static Shape),
    // Opaque application data and sections with their own strict parsers.
    Delegated,
}

#[derive(Clone, Copy)]
enum KeyKind {
    Exact,
    Role,
    Route,
}

const STRINGS: Shape = Array(&Text);
const ROUTES: Shape = Map(KeyKind::Route, &STRINGS);
const ENVELOPE: Shape = Object(&[
    ("enabled", Boolean),
    ("window_seconds", Unsigned),
    ("max_distinct_resources", Count),
    ("max_distinct_routes", Count),
    ("max_distinct_reads_per_template", Count),
    ("group_correlated_signals", Boolean),
    ("min_machine_cadence_ms", Unsigned),
    ("cadence_burst_count", Count),
    ("max_write_ratio_percent", Unsigned),
    ("min_requests_for_write_ratio", Count),
    ("workflow_prerequisites", ROUTES),
    ("role_workflow_prerequisites", Map(KeyKind::Role, &ROUTES)),
    ("workflow_lookback_seconds", Unsigned),
    ("llm_chain_min_ms", Unsigned),
    ("llm_chain_max_ms", Unsigned),
    ("llm_chain_min_routes", Count),
    ("max_burst_requests", Count),
    ("burst_gap_ms", Unsigned),
    ("min_write_dwell_ms", Unsigned),
    ("fast_write_count", Count),
    ("console_only_roles", STRINGS),
    ("non_console_client_score", Unsigned),
    ("step_up_threshold", Unsigned),
    ("step_up_ttl_seconds", Unsigned),
    ("step_up_proof_max_age_seconds", Unsigned),
    ("step_up_acr_values", STRINGS),
    ("approval_routes", STRINGS),
    ("max_distinct_not_found", Unsigned),
    ("not_found_window_seconds", Unsigned),
    ("breadcrumb_canaries", STRINGS),
    ("breadcrumb_inject_routes", STRINGS),
    (
        "long_horizon",
        Object(&[
            ("window_seconds", Unsigned),
            ("max_distinct_resources", Count),
            ("max_requests", Count),
            ("max_response_rows", Count),
            ("score", Unsigned),
            ("review_min_requests", Count),
            ("review_min_novelty_percent", Unsigned),
            ("review_score", Unsigned),
        ]),
    ),
]);

const PRINCIPAL: Shape = Object(&[
    ("principal_id", Text),
    ("unit_id", Text), // pre-0.1
    ("scope", Text),
    ("sector", Text), // pre-0.1
    ("max_rows", RowLimit),
    ("role", Text),
    ("principal_type", Text),
]);

const BUDGET: Shape = Object(&[
    ("name", Text),
    ("routes", STRINGS),
    ("roles", STRINGS),
    ("window_seconds", Unsigned),
    ("history_seconds", Unsigned),
    ("record_id_paths", STRINGS),
    ("sensitive_paths", STRINGS),
    ("max_bytes", Unsigned),
    ("reserve_bytes", Unsigned),
    ("reserve_records", Unsigned),
    ("reserve_sensitive_values", Unsigned),
    ("min_remaining_bytes_for_write", Unsigned),
    ("max_distinct_records", Unsigned),
    ("max_new_records", Unsigned),
    ("max_sensitive_values", Unsigned),
    ("collection_size", Unsigned),
    ("max_coverage_percent", Unsigned),
]);

const CAMPAIGN: Shape = Object(&[
    ("steps", STRINGS),
    ("exempt_roles", STRINGS),
    (
        "windows",
        Array(&Object(&[
            ("seconds", Unsigned),
            ("min_principals", Count),
            ("min_shared_resources", Count),
        ])),
    ),
]);

const WORKLOAD: Shape = Object(&[
    ("name", Text),
    ("roles", STRINGS),
    ("routes", STRINGS),
    ("window_seconds", Unsigned),
    ("history_seconds", Unsigned),
    ("min_windows", Count),
    (
        "peer_profile",
        Object(&[("min_peers", Count), ("mode", Text)]),
    ),
    ("request_floor", Unsigned),
    ("write_floor", Unsigned),
    ("path_floor", Unsigned),
    ("byte_floor", Unsigned),
]);

const SESSION_CHANGES: Shape = Object(&[
    ("roles", STRINGS),
    ("resources", STRINGS),
    ("sensitive_actions", STRINGS),
    ("min_reads", Count),
    ("max_known_resources", Count),
    ("window_seconds", Unsigned),
    ("burst_seconds", Unsigned),
    ("new_resources", Count),
]);

const ROOT: Shape = Object(&[
    ("policy_name", Text),
    ("version", Text),
    ("scope_route_prefix", Text),
    ("scope_route_suffix", Text),
    ("scope_route_suffixes", STRINGS),
    ("scope_resource_fields", ROUTES),
    ("scope_value_fields", ROUTES),
    ("required_scope_query", ROUTES),
    ("scope_resource_paths", ROUTES),
    ("scope_value_paths", ROUTES),
    ("principals", Map(KeyKind::Exact, &PRINCIPAL)),
    ("default_max_rows", RowLimit),
    ("resource_scopes", Map(KeyKind::Exact, &Text)),
    (
        "coordinated_reads",
        Object(&[
            ("window_seconds", Unsigned),
            ("min_principals", Count),
            ("min_resources_per_principal", Count),
            ("max_distinct_resources", Count),
            ("exempt_roles", STRINGS),
        ]),
    ),
    ("independent_evidence", Boolean),
    ("response_budgets", Array(&BUDGET)),
    ("task_authorization", Delegated),
    ("action_authorization", Delegated),
    ("catalog_workflows", Delegated),
    ("campaign", CAMPAIGN),
    (
        "prospective_scoring",
        Object(&[
            ("routes", STRINGS),
            ("defer_reads_after", STRINGS),
            ("direct_read_burst_count", Count),
        ]),
    ),
    ("adaptive_baselines", Array(&WORKLOAD)),
    ("session_changes", SESSION_CHANGES),
    ("canary_markers", STRINGS),
    (
        "sensitive_egress_values",
        Array(&Object(&[
            ("scope", Text),
            ("sector", Text),
            ("tokens", STRINGS),
        ])),
    ),
    ("command_routes", STRINGS),
    ("agent_approval_routes", STRINGS),
    ("restricted_prefixes", STRINGS),
    ("immutable_fields", STRINGS),
    ("allowed_body_fields", ROUTES),
    ("ownership_routes", STRINGS),
    ("serialized_routes", STRINGS),
    ("behavioral_envelope", ENVELOPE),
    ("role_envelopes", Map(KeyKind::Role, &ENVELOPE)),
    ("role_allowed_transitions", Map(KeyKind::Role, &ROUTES)),
    (
        "payload_fields",
        Map(KeyKind::Route, &Map(KeyKind::Exact, &Text)),
    ),
    ("raw_text_fields", ROUTES),
    ("per_session_canaries", Boolean),
    (
        "token_rules",
        Object(&[
            ("require_expiry", Boolean),
            ("max_lifetime_seconds", Unsigned),
            ("required_for_actor_classes", STRINGS),
        ]),
    ),
    (
        "twin_routes",
        Array(&Object(&[
            ("method", Text),
            ("path", Text),
            ("response_template", Delegated),
        ])),
    ),
    (
        "identity_headers",
        Object(&[
            ("cert", STRINGS),
            ("session", STRINGS),
            ("client_class", STRINGS),
            ("step_up_proof", STRINGS),
        ]),
    ),
    ("sha256", Text),
    ("hmac_sig", Text),
    ("ed25519_sig", Text),
]);

/// Required domain bounds, including limits that depend on a sibling field.
pub(crate) fn required_integer(
    object: &JsonValue,
    section: &str,
    key: &str,
    min: u64,
    max: u64,
) -> Result<u64, String> {
    object
        .get(key)
        .and_then(JsonValue::as_f64)
        .filter(|n| n.fract() == 0.0 && (min as f64..=max as f64).contains(n))
        .map(|n| n as u64)
        .ok_or_else(|| format!("{section}.{key} must be an integer in {min}..={max}"))
}

pub(super) fn validate(root: &JsonValue) -> Result<(), String> {
    ROOT.check(root, "policy")
}

// Only compare keys of plausible length. The working row is bounded by
// the length of a known ASCII field, never by untrusted input.
fn suggestion(key: &str, fields: Fields) -> Option<&'static str> {
    fields
        .iter()
        .filter(|(name, _)| name.len().abs_diff(key.len()) <= 2)
        .map(|(name, _)| {
            let mut row: Vec<_> = (0..=name.len()).collect();
            for (i, a) in key.bytes().enumerate() {
                let mut diagonal = row[0];
                row[0] = i + 1;
                for (j, b) in name.bytes().enumerate() {
                    let distance = (diagonal + usize::from(!a.eq_ignore_ascii_case(&b)))
                        .min(row[j] + 1)
                        .min(row[j + 1] + 1);
                    diagonal = row[j + 1];
                    row[j + 1] = distance;
                }
            }
            (row[name.len()], *name)
        })
        .min()
        .filter(|(distance, _)| *distance <= 2)
        .map(|(_, name)| name)
}

impl Shape {
    fn check(self, value: &JsonValue, path: &str) -> Result<(), String> {
        match self {
            Object(fields) => {
                let mut seen = HashSet::new();
                let entries = value
                    .as_object()
                    .ok_or_else(|| format!("{path} must be an object"))?;
                for (index, (name, v)) in entries.iter().enumerate() {
                    let Some((field, shape)) = fields.iter().find(|(f, _)| f == name) else {
                        let hint = suggestion(name, fields)
                            .map(|key| format!(", did you mean '{key}'?"))
                            .unwrap_or_default();
                        return Err(format!(
                            "{path}: unknown field at position {}{hint}",
                            index + 1
                        ));
                    };
                    if !seen.insert(name) {
                        return Err(format!("{path}.{field}: duplicate field"));
                    }
                    shape.check(v, &format!("{path}.{field}"))?;
                }
            }
            Map(kind, shape) => {
                let mut seen = HashSet::new();
                let entries = value
                    .as_object()
                    .ok_or_else(|| format!("{path} must be a map"))?;
                for (i, (key, v)) in entries.iter().enumerate() {
                    // Index entries rather than echoing caller, resource or route identifiers.
                    let here = format!("{path}[{i}]");
                    if key.trim().is_empty() {
                        return Err(format!("{here}: empty map key"));
                    }
                    let normalized = match kind {
                        KeyKind::Exact => key.to_owned(),
                        KeyKind::Role => key.trim().to_ascii_lowercase(),
                        KeyKind::Route => {
                            if !key.starts_with('/') {
                                return Err(format!("{here}: route must start with /"));
                            }
                            super::PolicyConfig::canonicalize_route_path(key).to_ascii_lowercase()
                        }
                    };
                    if !seen.insert(normalized) {
                        return Err(format!("{here}: duplicate map key after normalization"));
                    }
                    shape.check(v, &here)?;
                }
            }
            Array(shape) => {
                for (i, item) in value
                    .as_array()
                    .ok_or_else(|| format!("{path} must be an array"))?
                    .iter()
                    .enumerate()
                {
                    shape.check(item, &format!("{path}[{i}]"))?;
                }
            }
            Text if value.as_str().is_none() => return Err(format!("{path} must be a string")),
            Boolean if value.as_bool().is_none() => return Err(format!("{path} must be boolean")),
            Unsigned | Count | RowLimit => {
                let row = matches!(self, RowLimit);
                let min = if row { 1.0 } else { 0.0 };
                let max = match self {
                    Unsigned => 9_007_199_254_740_991.0,
                    _ => 9_007_199_254_740_991.0_f64.min(usize::MAX as f64),
                };
                if !value
                    .as_f64()
                    .is_some_and(|n| n.fract() == 0.0 && (min..=max).contains(&n))
                {
                    return Err(format!("{path} must be an integer in {min}..={max}"));
                }
            }
            _ => {}
        }
        Ok(())
    }
}
