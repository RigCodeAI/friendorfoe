//! Verify the original signed fields before applying defaults or normalizing keys.
use super::*;
use crate::crypto::{ct_eq, decode_hex_fixed, hex_lower};
use crate::error::PolicyError;
use crate::json::parse_json;

impl PolicyConfig {
    /// Parse and cryptographically verify a policy bundle JSON string.
    ///
    /// Always verifies the canonical SHA-256 digest over all unsigned fields; if
    /// `secret` is `Some`, also verifies `hmac_sig` using constant-time HMAC-SHA256.
    pub fn from_json_str_with_secret(
        raw: &str,
        secret: Option<&str>,
        crypto: &dyn CryptoProvider,
    ) -> Result<Self, PolicyError> {
        Self::from_json_str_with_keys(raw, secret, None, crypto)
    }

    /// Parse and cryptographically verify a policy bundle JSON string with optional
    /// HMAC-SHA256 secret and/or RFC 8032 Ed25519 32-byte hex public key.
    pub fn from_json_str_with_keys(
        raw: &str,
        secret: Option<&str>,
        ed25519_pubkey_hex: Option<&str>,
        crypto: &dyn CryptoProvider,
    ) -> Result<Self, PolicyError> {
        let root = parse_json(raw).map_err(PolicyError::InvalidJson)?;
        let attestation = verify_bundle(&root, secret, ed25519_pubkey_hex, crypto)?;
        Self::from_verified_root(&root, attestation).map_err(PolicyError::Invalid)
    }

    /// Build the policy from a bundle whose integrity has already been checked.
    /// Shape errors are plain messages; the caller wraps them in `PolicyError::Invalid`.
    fn from_verified_root(root: &JsonValue, attestation: Attestation) -> Result<Self, String> {
        schema::validate(root)?;
        let policy_name = root
            .get("policy_name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "policy missing non-empty 'policy_name'".to_string())?
            .to_string();
        let canary_markers = string_list(root, "canary_markers", |s| {
            (!s.is_empty()).then(|| s.to_string())
        });
        let canary_markers_upper = canary_markers
            .iter()
            .map(|m| m.to_ascii_uppercase())
            .collect();
        let canonical_route = |s: &str| {
            let canon = Self::canonicalize_route_path(s).to_ascii_lowercase();
            (canon != "/").then_some(canon)
        };

        let coordinated_reads = root
            .get("coordinated_reads")
            .map(CoordinatedReads::parse)
            .transpose()?;
        if coordinated_reads.is_some()
            && (str_field(root, "scope_route_prefix", "").trim().is_empty()
                || root
                    .get("resource_scopes")
                    .and_then(JsonValue::as_object)
                    .is_none_or(|m| m.is_empty()))
        {
            return Err("coordinated_reads requires scope_route_prefix and resource_scopes".into());
        }
        Ok(Self {
            independent_evidence: root
                .get("independent_evidence")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            coordinated_reads,
            response_budgets: ResponseBudget::parse_all(root)?,
            action_authorization: root
                .get("action_authorization")
                .map(crate::action::ActionPolicy::parse)
                .transpose()?,
            task_authorization: crate::task::TaskPolicy::parse(root)?,
            catalog_workflows: crate::catalog::CatalogWorkflows::parse(root)?,
            campaign: crate::campaign::Campaign::parse(root)?,
            prospective_scoring: ProspectiveScoring::parse(root)?,
            session_changes: crate::session_change::SessionChanges::parse(root)?,
            adaptive_baselines: crate::adaptive::AdaptiveBaselines::parse(root)?,
            policy_name,
            version: str_field(root, "version", "1.0.0"),
            scope_route_prefix: str_field(root, "scope_route_prefix", ""),
            scope_route_suffix: str_field(root, "scope_route_suffix", ""),
            scope_route_suffixes: string_list(root, "scope_route_suffixes", |s| {
                let suffix = s.trim();
                (!suffix.is_empty()).then(|| suffix.to_string())
            }),
            default_max_rows: root
                .get("default_max_rows")
                .and_then(JsonValue::as_u64)
                .map(|n| n as usize),
            principals: parse_principals(root)?,
            scope_resource_fields: route_field_map(root, "scope_resource_fields", false),
            scope_value_fields: route_field_map(root, "scope_value_fields", false),
            required_scope_query: required_scope_query(root)?,
            scope_resource_paths: scope_paths(root, "scope_resource_paths")?,
            scope_value_paths: scope_paths(root, "scope_value_paths")?,
            resource_scopes: parse_resource_scopes(root)?,
            canary_markers,
            canary_markers_upper,
            sensitive_egress_values: parse_sensitive_egress(root)?,
            agent_approval_routes: agent_approval_routes(root)?,
            command_routes: string_list(root, "command_routes", |s| {
                let trimmed = s.trim_end_matches('/');
                (!trimmed.is_empty()).then(|| trimmed.to_string())
            }),
            restricted_prefixes: string_list(root, "restricted_prefixes", |s| {
                let trimmed = s.trim_end_matches('/');
                (!trimmed.is_empty()).then(|| trimmed.to_ascii_lowercase())
            }),
            immutable_fields: string_list(root, "immutable_fields", |s| {
                let trimmed = s.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_ascii_lowercase())
            }),
            allowed_body_fields: route_field_map(root, "allowed_body_fields", true),
            ownership_routes: string_list(root, "ownership_routes", canonical_route),
            serialized_routes: string_list(root, "serialized_routes", canonical_route),
            behavioral_envelope: root
                .get("behavioral_envelope")
                .and_then(Self::parse_behavioral_envelope),
            role_envelopes: parse_role_envelopes(root),
            role_allowed_transitions: parse_role_transitions(root),
            payload_fields: payload::parse(root)?,
            raw_text_fields: route_field_map(root, "raw_text_fields", false),
            per_session_canaries: root
                .get("per_session_canaries")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            token_rules: TokenRules::from_json(root),
            twin_routes: parse_twin_routes(root),
            identity_headers: parse_identity_headers(root),
            sha256: attestation.sha256,
            hmac_sig: attestation.hmac_sig,
            ed25519_sig: attestation.ed25519_sig,
            ed25519_verified: attestation.ed25519_verified,
        })
    }

    fn parse_behavioral_envelope(be_val: &JsonValue) -> Option<BehavioralEnvelope> {
        be_val.as_object()?;
        let uint =
            |key: &str, default: u64| be_val.get(key).and_then(|v| v.as_u64()).unwrap_or(default);
        let score = |key: &str, default: u64| uint(key, default).min(MAX_SCORE_SETTING) as i32;
        let canonical_route = |s: &str| {
            let canon = Self::canonicalize_route_path(s).to_ascii_lowercase();
            (canon != "/").then_some(canon)
        };

        let workflow_prerequisites = be_val
            .get("workflow_prerequisites")
            .and_then(|v| v.as_object())
            .map(parse_prerequisite_map)
            .unwrap_or_default();

        let mut role_workflow_prerequisites = HashMap::new();
        if let Some(rwf_obj) = be_val
            .get("role_workflow_prerequisites")
            .and_then(|v| v.as_object())
        {
            for (role_k, routes_v) in rwf_obj {
                let role_key = role_k.trim().to_ascii_lowercase();
                if role_key.is_empty() {
                    continue;
                }
                if let Some(routes_obj) = routes_v.as_object() {
                    let route_map = parse_prerequisite_map(routes_obj);
                    if !route_map.is_empty() {
                        role_workflow_prerequisites.insert(role_key, route_map);
                    }
                }
            }
        }

        let breadcrumb_canaries = string_list(be_val, "breadcrumb_canaries", |s| {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        });
        let breadcrumb_canaries_upper = breadcrumb_canaries
            .iter()
            .map(|c| c.to_ascii_uppercase())
            .collect();

        Some(BehavioralEnvelope {
            enabled: be_val
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
            window_seconds: uint("window_seconds", 30).clamp(5, 3600),
            max_distinct_resources: uint("max_distinct_resources", 4) as usize,
            max_distinct_routes: uint("max_distinct_routes", 6) as usize,
            group_correlated_signals: be_val
                .get("group_correlated_signals")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            max_distinct_reads_per_template: uint("max_distinct_reads_per_template", 0) as usize,
            min_machine_cadence_ms: uint("min_machine_cadence_ms", 250),
            cadence_burst_count: uint("cadence_burst_count", 8) as usize,
            max_write_ratio_percent: uint("max_write_ratio_percent", 70).min(100) as u8,
            min_requests_for_write_ratio: uint("min_requests_for_write_ratio", 6) as usize,
            workflow_prerequisites,
            role_workflow_prerequisites,
            workflow_lookback_seconds: uint("workflow_lookback_seconds", 0)
                .min(MAX_WORKFLOW_LOOKBACK_SECONDS),
            llm_chain_min_ms: uint("llm_chain_min_ms", 400),
            llm_chain_max_ms: uint("llm_chain_max_ms", 3500),
            llm_chain_min_routes: uint("llm_chain_min_routes", 4) as usize,
            max_burst_requests: uint("max_burst_requests", 0) as usize,
            burst_gap_ms: uint("burst_gap_ms", 100),
            min_write_dwell_ms: uint("min_write_dwell_ms", 0),
            fast_write_count: uint("fast_write_count", 1).max(1) as usize,
            console_only_roles: string_list(be_val, "console_only_roles", |s| {
                let role = s.trim().to_ascii_lowercase();
                (!role.is_empty()).then_some(role)
            }),
            non_console_client_score: score("non_console_client_score", 35),
            step_up_threshold: score("step_up_threshold", 0),
            step_up_ttl_seconds: uint("step_up_ttl_seconds", 300).min(MAX_STEP_UP_TTL_SECONDS),
            step_up_proof_max_age_seconds: uint("step_up_proof_max_age_seconds", 120)
                .clamp(1, MAX_STEP_UP_PROOF_MAX_AGE_SECONDS),
            step_up_acr_values: string_list(be_val, "step_up_acr_values", |s| {
                let acr = s.trim();
                (!acr.is_empty()).then(|| acr.to_string())
            }),
            approval_routes: string_list(be_val, "approval_routes", |s| {
                let route = PolicyConfig::canonicalize_route_path(s.trim()).to_ascii_lowercase();
                (!route.is_empty() && route != "/").then_some(route)
            }),
            max_distinct_not_found: uint("max_distinct_not_found", 0).min(MAX_DISTINCT_NOT_FOUND)
                as usize,
            not_found_window_seconds: uint("not_found_window_seconds", 300)
                .clamp(1, MAX_NOT_FOUND_WINDOW_SECONDS),
            breadcrumb_canaries,
            breadcrumb_canaries_upper,
            breadcrumb_inject_routes: string_list(
                be_val,
                "breadcrumb_inject_routes",
                canonical_route,
            ),
            long_horizon: be_val
                .get("long_horizon")
                .filter(|v| v.as_object().is_some())
                .map(LongHorizon::from_json)
                .unwrap_or_default(),
        })
    }
}

/// Verify an RFC 8032 Ed25519 signature given a hex 32-byte public key and 64-byte signature.
fn verify_ed25519_hex(
    crypto: &dyn CryptoProvider,
    pubkey_hex: &str,
    msg: &[u8],
    sig_hex: &str,
) -> Result<(), PolicyError> {
    let pubkey =
        decode_hex_fixed::<32>(pubkey_hex).map_err(PolicyError::InvalidEd25519PublicKey)?;
    let sig = decode_hex_fixed::<64>(sig_hex).map_err(PolicyError::InvalidEd25519Signature)?;
    if crypto.verify_ed25519(&pubkey, msg, &sig) {
        Ok(())
    } else {
        Err(PolicyError::Ed25519Mismatch)
    }
}

/// What integrity checking established about a bundle.
struct Attestation {
    sha256: String,
    hmac_sig: String,
    ed25519_sig: String,
    ed25519_verified: bool,
}

/// A signature or digest field as declared in the bundle: trimmed, lowercase, empty if absent.
fn declared_hex(root: &JsonValue, key: &str) -> String {
    root.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default()
}

/// Check the bundle's digest, then its HMAC and Ed25519 signature when keys are supplied.
fn verify_bundle(
    root: &JsonValue,
    secret: Option<&str>,
    ed25519_pubkey_hex: Option<&str>,
    crypto: &dyn CryptoProvider,
) -> Result<Attestation, PolicyError> {
    let entries = root
        .as_object()
        .ok_or_else(|| PolicyError::Invalid("policy root must be a JSON object".to_string()))?;

    // The canonical form covers every key except the digest and the signatures.
    let unsigned_entries: Vec<(String, JsonValue)> = entries
        .iter()
        .filter(|(k, _)| k != "sha256" && k != "hmac_sig" && k != "ed25519_sig")
        .cloned()
        .collect();
    let canonical = canonical_json_string(&JsonValue::Object(unsigned_entries));
    let computed_sha256 = sha256_hex(canonical.as_bytes());

    let declared_sha256 = declared_hex(root, "sha256");
    if declared_sha256.len() != 64 || !ct_eq(declared_sha256.as_bytes(), computed_sha256.as_bytes())
    {
        return Err(PolicyError::DigestMismatch {
            computed: computed_sha256,
            declared: declared_sha256,
        });
    }

    let hmac_sig = declared_hex(root, "hmac_sig");
    if let Some(sec) = secret {
        let expected = hex_lower(&crypto.hmac_sha256(sec.as_bytes(), canonical.as_bytes()));
        if hmac_sig.len() != 64 || !ct_eq(hmac_sig.as_bytes(), expected.as_bytes()) {
            return Err(PolicyError::HmacMismatch);
        }
    }

    let ed25519_sig = declared_hex(root, "ed25519_sig");
    let ed25519_verified = match ed25519_pubkey_hex {
        Some(pubkey_hex) => {
            if ed25519_sig.is_empty() {
                return Err(PolicyError::MissingEd25519Signature);
            }
            verify_ed25519_hex(crypto, pubkey_hex, canonical.as_bytes(), &ed25519_sig)?;
            true
        }
        None => false,
    };

    Ok(Attestation {
        sha256: computed_sha256,
        hmac_sig,
        ed25519_sig,
        ed25519_verified,
    })
}

fn str_field(root: &JsonValue, key: &str, default: &str) -> String {
    root.get(key)
        .and_then(|v| v.as_str())
        .unwrap_or(default)
        .to_string()
}

/// The string items of the array at `key`, each passed through `keep`; non-strings are skipped.
pub(super) fn string_list(
    root: &JsonValue,
    key: &str,
    keep: impl Fn(&str) -> Option<String>,
) -> Vec<String> {
    root.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .filter_map(&keep)
                .collect()
        })
        .unwrap_or_default()
}

/// Trimmed, lowercased, non-empty field names from a JSON array.
fn field_names(arr: &[JsonValue]) -> Vec<String> {
    arr.iter()
        .filter_map(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

/// A `route -> [field]` object. Routes are canonicalised; an entry with no
/// usable fields is kept only when `keep_empty` is set.
pub(super) fn route_field_map(
    root: &JsonValue,
    key: &str,
    keep_empty: bool,
) -> HashMap<String, Vec<String>> {
    let mut out = HashMap::new();
    if let Some(obj) = root.get(key).and_then(|v| v.as_object()) {
        for (route_k, fields_v) in obj {
            let canon_route = PolicyConfig::canonicalize_route_path(route_k).to_ascii_lowercase();
            if let Some(arr) = fields_v.as_array() {
                let fields = field_names(arr);
                if keep_empty || !fields.is_empty() {
                    out.insert(canon_route, fields);
                }
            }
        }
    }
    out
}

/// Reject malformed selectors at load time instead of silently dropping a rule.
pub(super) fn scope_paths(
    root: &JsonValue,
    key: &str,
) -> Result<HashMap<String, Vec<String>>, String> {
    let mut out = HashMap::new();
    let Some(value) = root.get(key) else {
        return Ok(out);
    };
    let routes = value
        .as_object()
        .ok_or_else(|| format!("{key} must be a route map"))?;
    for (route, values) in routes {
        if !route.starts_with('/') {
            return Err(format!("{key} route must start with /"));
        }
        let canonical = PolicyConfig::canonicalize_route_path(route).to_ascii_lowercase();
        let paths = values
            .as_array()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{key} for {route} must be a nonempty array"))?;
        let mut selectors = Vec::with_capacity(paths.len());
        for path in paths {
            let path = path
                .as_str()
                .filter(|p| {
                    p.split('.').all(|part| {
                        !part.is_empty() && part.trim() == part && !part.contains(['[', ']', '*'])
                    })
                })
                .ok_or_else(|| format!("invalid {key} path for {route}"))?;
            selectors.push(path.to_ascii_lowercase());
        }
        if out.insert(canonical, selectors).is_some() {
            return Err(format!("duplicate {key} route {route}"));
        }
    }
    Ok(out)
}

fn agent_approval_routes(root: &JsonValue) -> Result<Vec<String>, String> {
    let mut paths = Vec::new();
    if let Some(value) = root.get("agent_approval_routes") {
        for item in value
            .as_array()
            .filter(|v| !v.is_empty() && v.len() <= 256)
            .ok_or("expected 1..256 agent approval routes")?
        {
            let path = item
                .as_str()
                .filter(|p| {
                    p.len() <= 512
                        && p.strip_prefix('/').is_some_and(|s| {
                            s.split('/').all(|part| {
                                !matches!(part, "" | "." | "..")
                                    && part.bytes().all(|b| {
                                        b.is_ascii_alphanumeric()
                                            || matches!(b, b'-' | b'.' | b'_' | b'~')
                                    })
                            })
                        })
                })
                .ok_or("expected literal agent approval route")?
                .to_ascii_lowercase();
            if paths.contains(&path) {
                return Err("duplicate agent approval route".into());
            }
            paths.push(path);
        }
    }
    Ok(paths)
}

fn required_scope_query(root: &JsonValue) -> Result<HashMap<String, Vec<String>>, String> {
    let mut out = HashMap::new();
    if let Some(entries) = root
        .get("required_scope_query")
        .and_then(JsonValue::as_object)
    {
        for (path, list) in entries {
            let names = list
                .as_array()
                .filter(|v| !v.is_empty() && v.len() <= 16)
                .ok_or("expected 1..16 required scope query keys")?;
            let mut fields = Vec::new();
            for name in names {
                let key = name
                    .as_str()
                    .filter(|s| {
                        !s.is_empty()
                            && s.len() <= 128
                            && s.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                    })
                    .ok_or("invalid scope query key")?;
                if fields.iter().any(|s: &String| s.eq_ignore_ascii_case(key)) {
                    return Err("ambiguous scope query key".into());
                }
                fields.push(key.to_owned());
            }
            let route = PolicyConfig::canonicalize_route_path(path).to_ascii_lowercase();
            if !path.starts_with('/')
                || path.contains(['?', '#'])
                || out.insert(route, fields).is_some()
            {
                return Err("invalid or repeated scope query route".into());
            }
        }
    }
    Ok(out)
}

fn parse_principals(root: &JsonValue) -> Result<HashMap<String, PolicyPrincipal>, String> {
    let mut principals = HashMap::new();
    if let Some(p_obj) = root.get("principals").and_then(|v| v.as_object()) {
        for (cert_id, spec) in p_obj {
            // `unit_id` and `sector` are the pre-0.1 names, still accepted.
            let principal_id = spec
                .get("principal_id")
                .or_else(|| spec.get("unit_id"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("principal '{}' missing 'principal_id'", cert_id))?
                .to_string();
            let scope = spec
                .get("scope")
                .or_else(|| spec.get("sector"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("principal '{}' missing 'scope'", cert_id))?
                .to_string();
            let max_rows = spec.get("max_rows").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let role = spec
                .get("role")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let principal_type = spec
                .get("principal_type")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "human".to_string());
            principals.insert(
                cert_id.clone(),
                PolicyPrincipal {
                    principal_id,
                    scope,
                    max_rows,
                    role,
                    principal_type,
                },
            );
        }
    }
    Ok(principals)
}

fn parse_resource_scopes(root: &JsonValue) -> Result<HashMap<String, String>, String> {
    let mut resource_scopes = HashMap::new();
    if let Some(rs_obj) = root.get("resource_scopes").and_then(|v| v.as_object()) {
        for (res_id, sec_val) in rs_obj {
            let sec = sec_val
                .as_str()
                .ok_or_else(|| format!("resource_scopes['{}'] must be a string", res_id))?;
            resource_scopes.insert(res_id.clone(), sec.to_string());
        }
    }
    Ok(resource_scopes)
}

fn parse_identity_headers(root: &JsonValue) -> IdentityHeaders {
    let Some(spec) = root.get("identity_headers") else {
        return IdentityHeaders::default();
    };
    let names = |key: &str| {
        string_list(spec, key, |s| {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        })
    };
    IdentityHeaders {
        cert: names("cert"),
        session: names("session"),
        client_class: names("client_class"),
        step_up_proof: names("step_up_proof"),
    }
}

fn parse_sensitive_egress(root: &JsonValue) -> Result<Vec<SensitiveEgressGroup>, String> {
    let mut groups = Vec::new();
    if let Some(arr) = root
        .get("sensitive_egress_values")
        .and_then(|v| v.as_array())
    {
        for item in arr {
            let scope = item
                .get("scope")
                .or_else(|| item.get("sector"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "sensitive_egress_values entry missing 'scope'".to_string())?;
            let tokens = string_list(item, "tokens", |s| (!s.is_empty()).then(|| s.to_string()));
            groups.push(SensitiveEgressGroup::new(scope, tokens));
        }
    }
    Ok(groups)
}

fn parse_role_envelopes(root: &JsonValue) -> HashMap<String, BehavioralEnvelope> {
    let mut role_envelopes = HashMap::new();
    if let Some(re_obj) = root.get("role_envelopes").and_then(|v| v.as_object()) {
        for (role_k, env_v) in re_obj {
            let role_key = role_k.trim().to_ascii_lowercase();
            if role_key.is_empty() {
                continue;
            }
            if let Some(env) = PolicyConfig::parse_behavioral_envelope(env_v) {
                role_envelopes.insert(role_key, env);
            }
        }
    }
    role_envelopes
}

/// One role's `from route -> [allowed next routes]` graph, with every route canonicalised.
fn parse_transition_graph(graph_obj: &[(String, JsonValue)]) -> HashMap<String, Vec<String>> {
    let canon = |s: &str| PolicyConfig::canonicalize_route_path(s).to_ascii_lowercase();
    let mut transitions = HashMap::new();
    for (from_k, nexts_v) in graph_obj {
        let from_trimmed = from_k.trim();
        if from_trimmed.is_empty() {
            continue;
        }
        if let Some(arr) = nexts_v.as_array() {
            let nexts: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(canon)
                .collect();
            transitions.insert(canon(from_trimmed), nexts);
        }
    }
    transitions
}

fn parse_role_transitions(root: &JsonValue) -> HashMap<String, HashMap<String, Vec<String>>> {
    let mut out = HashMap::new();
    if let Some(rat_obj) = root
        .get("role_allowed_transitions")
        .and_then(|v| v.as_object())
    {
        for (role_k, graph_v) in rat_obj {
            let role_key = role_k.trim().to_ascii_lowercase();
            if role_key.is_empty() {
                continue;
            }
            if let Some(graph_obj) = graph_v.as_object() {
                let transitions = parse_transition_graph(graph_obj);
                if !transitions.is_empty() {
                    out.insert(role_key, transitions);
                }
            }
        }
    }
    out
}

fn parse_twin_routes(root: &JsonValue) -> Vec<TwinRouteSpec> {
    let mut twin_routes = Vec::new();
    if let Some(arr) = root.get("twin_routes").and_then(|v| v.as_array()) {
        for item in arr {
            twin_routes.push(TwinRouteSpec {
                method: item
                    .get("method")
                    .and_then(|v| v.as_str())
                    .unwrap_or("GET")
                    .to_ascii_uppercase(),
                path: str_field(item, "path", "/"),
                response_template: item
                    .get("response_template")
                    .cloned()
                    .unwrap_or_else(|| JsonValue::Object(Vec::new())),
            });
        }
    }
    twin_routes
}

/// A `target route -> [prerequisite routes]` object, with every route
/// canonicalised. Targets left with no usable prerequisite are dropped.
fn parse_prerequisite_map(obj: &[(String, JsonValue)]) -> HashMap<String, Vec<String>> {
    let canon = |s: &str| PolicyConfig::canonicalize_route_path(s).to_ascii_lowercase();
    let mut out = HashMap::new();
    for (route_k, prereqs_v) in obj {
        if let Some(arr) = prereqs_v.as_array() {
            let prereqs: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str())
                .map(canon)
                .filter(|s| s != "/")
                .collect();
            if !prereqs.is_empty() {
                out.insert(canon(route_k), prereqs);
            }
        }
    }
    out
}
