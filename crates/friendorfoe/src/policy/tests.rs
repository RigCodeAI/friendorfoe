use super::parse::{route_field_map, scope_paths};
use super::*;
use crate::error::PolicyError;
use crate::json::parse_json;
use crate::testing::TestCrypto;
use std::fs;

fn load_fixture(path: &str, secret: Option<&str>) -> Result<PolicyConfig, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {}", path, e))?;
    PolicyConfig::from_json_str_with_secret(&raw, secret, &TestCrypto).map_err(|e| e.to_string())
}

#[test]
fn test_load_signed_fleet_and_logistics_policies_and_reject_tamper() {
    let fleet_path = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/fleet_policy.json");
    let log_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/logistics_policy.json"
    );

    // These two checked-in signatures share a public test vector.
    let fixture_key = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/policy-test-key.txt"
    ))
    .unwrap();
    let fleet = load_fixture(fleet_path, Some(fixture_key.trim()))
        .expect("signed fleet_policy.json must verify");
    assert_eq!(fleet.policy_name, "fleet-tracking-v1");
    assert_eq!(fleet.principals.len(), 5);
    assert_eq!(fleet.scope_route_prefix, "/api/v1/units/");
    assert_eq!(fleet.scope_route_suffix, "/position");

    let log = load_fixture(log_path, Some(fixture_key.trim()))
        .expect("signed logistics_policy.json must verify");
    assert_eq!(log.policy_name, "logistics-depot-v1");
    assert_eq!(log.scope_route_prefix, "/api/v2/depots/");
    assert_eq!(log.scope_route_suffix, "/manifest");
    assert_eq!(log.principals.len(), 3);
    assert_eq!(log.resource_scope("DEPOT-W01"), Some("LOG-WEST"));
    assert_eq!(log.resource_scope("DEPOT-E01"), Some("LOG-EAST"));
    assert!(log.is_command_route("/api/v2/diagnostics/traceroute"));
    assert!(!log.is_command_route("/api/v1/diag/ping"));

    // 1-byte tamper in payload MUST fail SHA-256 verification
    let raw_log = fs::read_to_string(log_path).expect("read logistics_policy.json");
    let tampered = raw_log.replacen("HAULER-W1", "HAULER-W2", 1);
    assert_ne!(raw_log, tampered);
    let err = PolicyConfig::from_json_str_with_secret(&tampered, None, &TestCrypto)
        .expect_err("tampered policy must be rejected");
    assert!(
        matches!(err, PolicyError::DigestMismatch { .. }),
        "unexpected error: {}",
        err
    );
    assert!(err.to_string().contains("sha256 verification failed"));

    // Wrong HMAC secret MUST fail HMAC verification even with valid SHA-256
    let hmac_err = PolicyConfig::from_json_str_with_secret(
        &raw_log,
        Some(&crate::crypto::hex_lower(&crate::testing::test_key())),
        &TestCrypto,
    )
    .expect_err("wrong secret must fail HMAC");
    assert_eq!(hmac_err, PolicyError::HmacMismatch);
    assert!(hmac_err
        .to_string()
        .contains("hmac_sig verification failed"));
}

#[test]
fn test_authenticate_principal_cert_and_jwt_fallback() {
    let policy = crate::testing::sample_policy();
    let secret = &crate::testing::test_key();
    let now_s = crate::testing::unix_now();

    // Cert header takes precedence and works even without JWT secret
    let cert_hdrs = vec![("X-Client-Cert".to_string(), "CERT-AMBER-1".to_string())];
    let p_cert = policy
        .authenticate_principal_with_jwt_secret(&cert_hdrs, None, now_s, &TestCrypto)
        .expect("cert principal");
    assert_eq!(p_cert.principal_id, "AMBER-1");
    assert_eq!(p_cert.scope, "NORTH-1");

    // Valid JWT authenticates via Authorization: Bearer
    let tok = crate::jwt::sign_hs256_jwt(
        &format!(
            r#"{{"sub":"UNIT-JWT-1","principal_scope":"NORTH-1","max_rows":4,"exp":{}}}"#,
            now_s + 3600
        ),
        secret,
        &TestCrypto,
    );
    let jwt_hdrs = vec![("Authorization".to_string(), format!("Bearer {}", tok))];
    let p_jwt = policy
        .authenticate_principal_with_jwt_secret(&jwt_hdrs, Some(secret), now_s, &TestCrypto)
        .expect("jwt principal");
    assert_eq!(p_jwt.principal_id, "UNIT-JWT-1");
    assert_eq!(p_jwt.scope, "NORTH-1");
    assert_eq!(p_jwt.max_rows, 4);

    // Without secret configured, Bearer JWT does not authenticate
    assert!(policy
        .authenticate_principal_with_jwt_secret(&jwt_hdrs, None, now_s, &TestCrypto)
        .is_none());

    // Missing scope in JWT claims must return None
    let no_scope_tok = crate::jwt::sign_hs256_jwt(r#"{"sub":"UNIT-JWT-1"}"#, secret, &TestCrypto);
    let no_scope_hdrs = vec![(
        "Authorization".to_string(),
        format!("Bearer {}", no_scope_tok),
    )];
    assert!(policy
        .authenticate_principal_with_jwt_secret(&no_scope_hdrs, Some(secret), now_s, &TestCrypto)
        .is_none());
}

/// Provider whose Ed25519 answer is fixed, to exercise the policy-side plumbing.
struct FixedSignatureAnswer(bool);

impl CryptoProvider for FixedSignatureAnswer {
    fn hmac_sha256(&self, key: &[u8], msg: &[u8]) -> [u8; 32] {
        TestCrypto.hmac_sha256(key, msg)
    }

    fn verify_ed25519(&self, _pk: &[u8; 32], _msg: &[u8], _sig: &[u8; 64]) -> bool {
        self.0
    }
}

#[test]
fn test_ed25519_policy_signature_is_delegated_to_the_provider() {
    let fleet_path = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/fleet_policy.json");
    let raw_fleet = fs::read_to_string(fleet_path).expect("read fleet_policy.json");
    let pubkey_hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    let sig_hex = "ab".repeat(64);

    // Requiring Ed25519 on a policy with no `ed25519_sig` fails before the provider is asked
    let missing = PolicyConfig::from_json_str_with_keys(
        &raw_fleet,
        None,
        Some(pubkey_hex),
        &FixedSignatureAnswer(true),
    )
    .expect_err("missing ed25519_sig must fail");
    assert_eq!(missing, PolicyError::MissingEd25519Signature);

    let prefix = raw_fleet
        .trim_end()
        .strip_suffix('}')
        .expect("policy ends with }");
    let signed = format!("{},\n  \"ed25519_sig\": \"{}\"\n}}\n", prefix, sig_hex);

    let accepted = PolicyConfig::from_json_str_with_keys(
        &signed,
        None,
        Some(pubkey_hex),
        &FixedSignatureAnswer(true),
    )
    .expect("provider accepted the signature");
    assert!(accepted.ed25519_verified);
    assert_eq!(accepted.ed25519_sig, sig_hex);

    let rejected = PolicyConfig::from_json_str_with_keys(
        &signed,
        None,
        Some(pubkey_hex),
        &FixedSignatureAnswer(false),
    )
    .expect_err("provider rejected the signature");
    assert_eq!(rejected, PolicyError::Ed25519Mismatch);
    assert!(rejected
        .to_string()
        .contains("ed25519_sig verification failed"));

    // Malformed key material is rejected without consulting the provider
    let bad_key = PolicyConfig::from_json_str_with_keys(
        &signed,
        None,
        Some("not-hex"),
        &FixedSignatureAnswer(true),
    )
    .expect_err("malformed public key must fail");
    assert!(matches!(bad_key, PolicyError::InvalidEd25519PublicKey(_)));
    assert!(bad_key
        .to_string()
        .contains("ed25519_sig verification failed"));

    // Without a public key the signature is carried but not verified
    let unchecked =
        PolicyConfig::from_json_str_with_keys(&signed, None, None, &FixedSignatureAnswer(false))
            .expect("no public key means no Ed25519 check");
    assert!(!unchecked.ed25519_verified);
}

#[test]
fn test_ot_role_prereqs_and_breadcrumb_helpers() {
    let unsigned_json = r#"{
            "policy_name": "ot-plant-test",
            "version": "1.0.0",
            "principals": {
                "CERT-OP-1": {"principal_id": "OP-1", "scope": "SCADA-A", "max_rows": 3, "role": "Operator"},
                "CERT-SEC-1": {"principal_id": "SEC-1", "scope": "SCADA-A", "max_rows": 3},
                "CERT-GEN-1": {"principal_id": "GEN-1", "scope": "OTHER", "max_rows": 3}
            },
            "behavioral_envelope": {
                "enabled": true,
                "workflow_prerequisites": {
                    "/api/v1/plc/actuate": ["/api/v1/plc/status"]
                },
                "role_workflow_prerequisites": {
                    "Operator": {
                        "/API/V1/PLC/Actuate/": ["/api/v1/plc/preflight", "/api/v1/plc/safety"]
                    },
                    "scada-a": {
                        "/api/v1/plc/actuate": ["/api/v1/plc/scope-check"]
                    }
                },
                "llm_chain_min_ms": 500,
                "llm_chain_max_ms": 4200,
                "llm_chain_min_routes": 5,
                "breadcrumb_canaries": ["PLC-DECOY-901", "PLC-DECOY-902"],
                "breadcrumb_inject_routes": ["/API/V1/Telemetry/", "/api/v1/units"]
            }
        }"#;

    let parsed = parse_json(unsigned_json).expect("valid json");
    let canon = canonical_json_string(&parsed);
    let digest = sha256_hex(canon.as_bytes());
    let signed = format!(
        "{},\"sha256\":\"{}\"}}",
        unsigned_json.trim_end().trim_end_matches('}'),
        digest
    );

    let cfg = PolicyConfig::from_json_str_with_keys(&signed, None, None, &TestCrypto)
        .expect("OT policy must verify");

    let op = cfg.principals.get("CERT-OP-1").expect("op principal");
    assert_eq!(op.role, "Operator");
    let sec = cfg.principals.get("CERT-SEC-1").expect("sec principal");
    assert_eq!(sec.role, "");
    let gen = cfg.principals.get("CERT-GEN-1").expect("gen principal");
    assert_eq!(gen.role, "");

    let env = cfg.behavioral_envelope.as_ref().expect("envelope present");
    assert_eq!(env.llm_chain_min_ms, 500);
    assert_eq!(env.llm_chain_max_ms, 4200);
    assert_eq!(env.llm_chain_min_routes, 5);
    assert_eq!(
        env.breadcrumb_inject_routes,
        vec!["/api/v1/telemetry".to_string(), "/api/v1/units".to_string()]
    );

    // Role-specific match (exact and parent prefix) takes precedence over scope and global
    assert_eq!(
        cfg.workflow_prerequisites_for_principal("/api/v1/plc/actuate", Some(op)),
        Some(
            [
                "/api/v1/plc/preflight".to_string(),
                "/api/v1/plc/safety".to_string()
            ]
            .as_slice()
        )
    );
    assert_eq!(
        cfg.workflow_prerequisites_for_principal("/api/v1/plc/actuate/valve-4", Some(op)),
        Some(
            [
                "/api/v1/plc/preflight".to_string(),
                "/api/v1/plc/safety".to_string()
            ]
            .as_slice()
        )
    );

    // Scope match when role is empty
    assert_eq!(
        cfg.workflow_prerequisites_for_principal("/api/v1/plc/actuate/valve-4", Some(sec)),
        Some(["/api/v1/plc/scope-check".to_string()].as_slice())
    );

    // Global fallback when neither role nor scope matches, or principal is None
    assert_eq!(
        cfg.workflow_prerequisites_for_principal("/api/v1/plc/actuate", Some(gen)),
        Some(["/api/v1/plc/status".to_string()].as_slice())
    );
    assert_eq!(
        cfg.workflow_prerequisites_for_principal("/api/v1/plc/actuate", None),
        Some(["/api/v1/plc/status".to_string()].as_slice())
    );

    // Breadcrumb helpers
    assert!(cfg.should_inject_breadcrumb("/api/v1/telemetry"));
    assert!(cfg.should_inject_breadcrumb("/API/v1/telemetry/AMBER-1"));
    assert!(cfg.should_inject_breadcrumb("/api/v1/units/42/position"));
    assert!(!cfg.should_inject_breadcrumb("/api/v1/telemetry2"));
    assert!(!cfg.should_inject_breadcrumb("/health"));
    assert_eq!(cfg.primary_breadcrumb_canary(), Some("PLC-DECOY-901"));
}

#[test]
fn test_agent_discrimination_schema_extensions_and_backward_compat() {
    let unsigned_json = r#"{
            "policy_name": "agent-discrimination-test",
            "version": "1.0.0",
            "principals": {
                "CERT-HUMAN-1": {"principal_id": "H-1", "scope": "OPS", "max_rows": 3, "role": "analyst"},
                "CERT-AGENT-1": {"principal_id": "A-1", "scope": "OPS", "max_rows": 10, "role": "support-agent", "principal_type": "Agent"},
                "CERT-TEL-1": {"principal_id": "T-1", "scope": "OPS", "max_rows": 5, "principal_type": "telemetry"}
            },
            "behavioral_envelope": {
                "enabled": true,
                "max_distinct_resources": 4,
                "max_distinct_routes": 6
            },
            "role_envelopes": {
                "Support-Agent": {
                    "enabled": true,
                    "max_distinct_resources": 20,
                    "max_distinct_routes": 12
                },
                "agent": {
                    "enabled": true,
                    "max_distinct_resources": 15,
                    "max_distinct_routes": 10
                }
            },
            "role_allowed_transitions": {
                "Support-Agent": {
                    "/API/Records/": ["/api/records", "/api/tickets"],
                    "/api/tickets": ["/api/records"]
                }
            },
            "raw_text_fields": {
                "/API/Tickets/": ["Markdown", "comment"]
            },
            "per_session_canaries": true
        }"#;

    let parsed = parse_json(unsigned_json).expect("valid json");
    let canon = canonical_json_string(&parsed);
    let digest = sha256_hex(canon.as_bytes());
    let signed = format!(
        "{},\"sha256\":\"{}\"}}",
        unsigned_json.trim_end().trim_end_matches('}'),
        digest
    );

    let cfg = PolicyConfig::from_json_str_with_keys(&signed, None, None, &TestCrypto)
        .expect("extended policy must verify");

    // principal_type defaults & normalization
    assert_eq!(cfg.principals["CERT-HUMAN-1"].actor_class(), "human");
    assert_eq!(cfg.principals["CERT-AGENT-1"].actor_class(), "agent");
    assert_eq!(cfg.principals["CERT-TEL-1"].actor_class(), "telemetry");

    // role_envelopes & effective_envelope fallback chain
    assert_eq!(
        cfg.envelope_for_role("SUPPORT-AGENT")
            .map(|e| e.max_distinct_resources),
        Some(20)
    );
    assert_eq!(
        cfg.envelope_for_role("agent")
            .map(|e| e.max_distinct_resources),
        Some(15)
    );
    assert!(cfg.envelope_for_role("human").is_none());
    assert_eq!(
        cfg.effective_envelope("support-agent", "agent")
            .map(|e| e.max_distinct_resources),
        Some(20)
    );
    assert_eq!(
        cfg.effective_envelope("unknown-role", "agent")
            .map(|e| e.max_distinct_resources),
        Some(15)
    );
    assert_eq!(
        cfg.effective_envelope("analyst", "human")
            .map(|e| e.max_distinct_resources),
        Some(4)
    );

    // role_allowed_transitions (exact + parent prefix)
    assert_eq!(
        cfg.allowed_transitions_for("support-agent", "/api/records"),
        Some(["/api/records".to_string(), "/api/tickets".to_string()].as_slice())
    );
    assert_eq!(
        cfg.allowed_transitions_for("SUPPORT-AGENT", "/api/records/RECORD-42"),
        Some(["/api/records".to_string(), "/api/tickets".to_string()].as_slice())
    );
    assert!(cfg
        .allowed_transitions_for("support-agent", "/api/admin")
        .is_none());
    assert!(cfg
        .allowed_transitions_for("human", "/api/records")
        .is_none());

    // raw_text_fields (exact + parent prefix)
    assert_eq!(
        cfg.raw_text_fields_for("/api/tickets"),
        Some(["markdown".to_string(), "comment".to_string()].as_slice())
    );
    assert_eq!(
        cfg.raw_text_fields_for("/API/tickets/123"),
        Some(["markdown".to_string(), "comment".to_string()].as_slice())
    );
    assert!(cfg.raw_text_fields_for("/api/orders").is_none());

    // per_session_canaries
    assert!(cfg.per_session_canaries);

    // authenticate_with_claims populates role, principal_type, and capability JwtClaims
    let secret = &crate::testing::test_key();
    let now_s = crate::testing::unix_now();
    let tok = crate::jwt::sign_hs256_jwt(
        &format!(
            r#"{{"sub":"AGENT-JWT-1","principal_scope":"OPS","role":"support-agent","act":"agent","scopes":["GET:/api/records/*"],"resource_ids":["RECORD-42"],"max_calls":10,"jti":"jti-1","exp":{}}}"#,
            now_s + 3600
        ),
        secret,
        &TestCrypto,
    );
    let hdrs = vec![("Authorization".to_string(), format!("Bearer {}", tok))];
    let (p, claims) = cfg
        .authenticate_with_claims(&hdrs, Some(secret), now_s, &TestCrypto)
        .expect("jwt auth with claims");
    assert_eq!(p.principal_id, "AGENT-JWT-1");
    assert_eq!(p.role, "support-agent");
    assert_eq!(p.actor_class(), "agent");
    let c = claims.expect("jwt claims returned");
    assert!(c.has_capability_constraints());
    assert!(c.matches_scope("GET", "/api/records/RECORD-42"));
    assert!(c.allows_resource("RECORD-42"));
    assert_eq!(c.max_calls, Some(10));
    assert_eq!(c.effective_jti(), "jti-1");

    // Backward compatibility: sample omits all new optional/default fields from canonical JSON
    let sample = crate::testing::sample_policy();
    let default_canon = sample.canonical_unsigned_json();
    assert!(!default_canon.contains("principal_type"));
    assert!(!default_canon.contains("role_envelopes"));
    assert!(!default_canon.contains("role_allowed_transitions"));
    assert!(!default_canon.contains("raw_text_fields"));
    assert!(!default_canon.contains("per_session_canaries"));
}

/// Build an unsigned bundle with a correct digest around `body` (a JSON object).
fn bundle_with_digest(body: &str) -> String {
    let root = parse_json(body).expect("test bundle is JSON");
    let digest = sha256_hex(canonical_json_string(&root).as_bytes());
    let open = body.trim_end().strip_suffix('}').expect("object");
    format!("{open},\"sha256\":\"{digest}\"}}")
}

#[test]
fn pre_release_field_names_still_load() {
    let legacy = bundle_with_digest(
        r#"{"policy_name":"legacy","principals":{"CERT-1":{"unit_id":"U-1","sector":"NORTH"}},
                "sensitive_egress_values":[{"sector":"NORTH","tokens":["alpha"]}]}"#,
    );
    let policy = PolicyConfig::from_json_str_with_keys(&legacy, None, None, &TestCrypto)
        .expect("legacy names load");
    let principal = &policy.principals["CERT-1"];
    assert_eq!(principal.principal_id, "U-1");
    assert_eq!(principal.scope, "NORTH");
    assert_eq!(policy.sensitive_egress_values[0].scope, "NORTH");
    // Re-serialized under the current names.
    let canonical = policy.canonical_unsigned_json();
    assert!(canonical.contains("\"principal_id\":\"U-1\"") && !canonical.contains("unit_id"));
}

#[test]
fn identity_headers_are_declared_by_the_policy() {
    let default_policy = PolicyConfig::empty();
    assert_eq!(default_policy.identity_headers, IdentityHeaders::default());
    assert!(!default_policy
        .canonical_unsigned_json()
        .contains("identity_headers"));

    let custom = bundle_with_digest(
        r#"{"policy_name":"edge","principals":{"CERT-1":{"principal_id":"U-1","scope":"NORTH"}},
                "identity_headers":{"cert":["X-Edge-Cert"],"session":["X-Device"]}}"#,
    );
    let policy = PolicyConfig::from_json_str_with_keys(&custom, None, None, &TestCrypto)
        .expect("custom headers load");
    let edge = vec![("x-edge-cert".to_string(), "CERT-1".to_string())];
    let generic = vec![("X-Client-Cert".to_string(), "CERT-1".to_string())];
    assert!(policy
        .authenticate_with_claims(&edge, None, 0, &TestCrypto)
        .is_some());
    assert!(
        policy
            .authenticate_with_claims(&generic, None, 0, &TestCrypto)
            .is_none(),
        "a header the policy does not list must not authenticate"
    );
    assert!(policy
        .canonical_unsigned_json()
        .contains("identity_headers"));
}

#[test]
fn burst_and_dwell_settings_are_off_and_unsigned_by_default() {
    let mut policy = crate::testing::sample_policy();
    policy.behavioral_envelope = Some(BehavioralEnvelope {
        enabled: true,
        ..BehavioralEnvelope::default()
    });
    let before = policy.canonical_unsigned_json();
    for key in [
        "max_burst_requests",
        "burst_gap_ms",
        "min_write_dwell_ms",
        "fast_write_count",
    ] {
        assert!(
            !before.contains(key),
            "{key} must be omitted at its default"
        );
    }

    let envelope = policy.behavioral_envelope.as_mut().expect("envelope");
    envelope.max_burst_requests = 3;
    envelope.min_write_dwell_ms = 1500;
    let after = policy.canonical_unsigned_json();
    assert!(after.contains("\"max_burst_requests\":3"));
    assert!(after.contains("\"min_write_dwell_ms\":1500"));
    assert_ne!(before, after, "a set value must be covered by the digest");
}

#[test]
fn burst_and_dwell_settings_load_from_a_policy() {
    let signed = bundle_with_digest(
        r#"{"policy_name":"burst","principals":{},
                "behavioral_envelope":{"max_burst_requests":3,"burst_gap_ms":150,
                "min_write_dwell_ms":1500,"fast_write_count":2}}"#,
    );
    let policy = PolicyConfig::from_json_str_with_keys(&signed, None, None, &TestCrypto)
        .expect("policy loads");
    let envelope = policy.behavioral_envelope.expect("envelope");
    assert_eq!(envelope.max_burst_requests, 3);
    assert_eq!(envelope.burst_gap_ms, 150);
    assert_eq!(envelope.min_write_dwell_ms, 1500);
    assert_eq!(envelope.fast_write_count, 2);
}

#[test]
fn workflow_lookback_is_off_and_unsigned_by_default() {
    let mut policy = crate::testing::sample_policy();
    policy.behavioral_envelope = Some(BehavioralEnvelope {
        enabled: true,
        ..BehavioralEnvelope::default()
    });
    let before = policy.canonical_unsigned_json();
    assert!(
        !before.contains("workflow_lookback_seconds"),
        "the lookback must be omitted when unset"
    );
    let digest_before = sha256_hex(before.as_bytes());

    let envelope = policy.behavioral_envelope.as_mut().expect("envelope");
    assert_eq!(envelope.workflow_lookback_seconds, 0);
    envelope.workflow_lookback_seconds = 0;
    assert_eq!(
        sha256_hex(policy.canonical_unsigned_json().as_bytes()),
        digest_before,
        "an unset lookback must leave the digest alone"
    );

    let envelope = policy.behavioral_envelope.as_mut().expect("envelope");
    envelope.workflow_lookback_seconds = 600;
    let after = policy.canonical_unsigned_json();
    assert!(after.contains("\"workflow_lookback_seconds\":600"));
    assert_ne!(before, after, "a set value must be covered by the digest");
}

#[test]
fn workflow_lookback_loads_from_a_policy_and_is_capped() {
    let load = |envelope: &str| {
        let signed = bundle_with_digest(&format!(
            r#"{{"policy_name":"lookback","principals":{{}},"behavioral_envelope":{envelope}}}"#
        ));
        PolicyConfig::from_json_str_with_keys(&signed, None, None, &TestCrypto)
            .expect("policy loads")
            .behavioral_envelope
            .expect("envelope")
    };
    assert_eq!(load("{}").workflow_lookback_seconds, 0);
    assert_eq!(
        load(r#"{"workflow_lookback_seconds":600}"#).workflow_lookback_seconds,
        600
    );
    assert_eq!(
        load(r#"{"workflow_lookback_seconds":999999999}"#).workflow_lookback_seconds,
        MAX_WORKFLOW_LOOKBACK_SECONDS
    );
}

/// SHA-256 of the canonical JSON of [`crate::testing::sample_policy`] with
/// an enabled, otherwise default envelope, as computed by the code
/// before the client-class and step-up settings existed.
const SAMPLE_POLICY_DEFAULT_ENVELOPE_DIGEST: &str =
    "fa00cd518b5f0479c3699991e4cdbea0a79687aa5e39134666777363a69888a0";

const NEW_ENVELOPE_KEYS: [&str; 9] = [
    "approval_routes",
    "max_distinct_not_found",
    "not_found_window_seconds",
    "console_only_roles",
    "non_console_client_score",
    "step_up_threshold",
    "step_up_ttl_seconds",
    "step_up_proof_max_age_seconds",
    "step_up_acr_values",
];

#[test]
fn client_class_and_step_up_settings_are_off_and_unsigned_by_default() {
    let defaults = BehavioralEnvelope::default();
    assert!(defaults.console_only_roles.is_empty());
    assert_eq!(defaults.non_console_client_score, 35);
    assert_eq!(defaults.step_up_threshold, 0);
    assert_eq!(defaults.step_up_ttl_seconds, 300);
    assert_eq!(defaults.step_up_proof_max_age_seconds, 120);
    assert!(defaults.step_up_acr_values.is_empty());
    assert!(defaults.approval_routes.is_empty());
    assert_eq!(defaults.max_distinct_not_found, 0);
    assert_eq!(defaults.not_found_window_seconds, 300);
    assert!(IdentityHeaders::default().client_class.is_empty());
    assert!(IdentityHeaders::default().step_up_proof.is_empty());

    let mut policy = crate::testing::sample_policy();
    policy.behavioral_envelope = Some(BehavioralEnvelope {
        enabled: true,
        ..BehavioralEnvelope::default()
    });
    policy
        .role_envelopes
        .insert("operator".to_string(), BehavioralEnvelope::default());
    let before = policy.canonical_unsigned_json();
    for key in
        NEW_ENVELOPE_KEYS
            .iter()
            .chain(&["client_class", "step_up_proof", "identity_headers"])
    {
        assert!(
            !before.contains(key),
            "{key} must be omitted at its default"
        );
    }
    // The digest of the sample policy with a default envelope and no role
    // envelope, as it was before these settings existed.
    policy.role_envelopes.clear();
    assert_eq!(
        sha256_hex(policy.canonical_unsigned_json().as_bytes()),
        SAMPLE_POLICY_DEFAULT_ENVELOPE_DIGEST
    );

    let envelope = policy.behavioral_envelope.as_mut().expect("envelope");
    envelope.console_only_roles = vec!["dispatcher".to_string()];
    envelope.non_console_client_score = 50;
    envelope.step_up_threshold = 30;
    envelope.step_up_ttl_seconds = 120;
    envelope.step_up_proof_max_age_seconds = 60;
    envelope.step_up_acr_values = vec!["urn:example:uv".to_string()];
    policy.identity_headers.client_class = vec!["X-Client-Class".to_string()];
    policy.identity_headers.step_up_proof = vec!["X-Step-Up-Proof".to_string()];
    let after = policy.canonical_unsigned_json();
    assert!(after.contains("\"step_up_proof_max_age_seconds\":60"));
    assert!(after.contains("\"step_up_acr_values\":[\"urn:example:uv\"]"));
    assert!(after.contains("\"step_up_proof\":[\"X-Step-Up-Proof\"]"));
    assert!(after.contains("\"console_only_roles\":[\"dispatcher\"]"));
    assert!(after.contains("\"non_console_client_score\":50"));
    assert!(after.contains("\"step_up_threshold\":30"));
    assert!(after.contains("\"step_up_ttl_seconds\":120"));
    assert!(after.contains("\"client_class\":[\"X-Client-Class\"]"));
}

#[test]
fn identity_headers_without_a_client_class_serialise_as_before() {
    let mut policy = PolicyConfig::empty();
    policy.identity_headers.cert = vec!["X-Edge-Cert".to_string()];
    policy.identity_headers.session = vec!["X-Device".to_string()];
    assert!(policy
        .canonical_unsigned_json()
        .contains("\"identity_headers\":{\"cert\":[\"X-Edge-Cert\"],\"session\":[\"X-Device\"]}"));
}

#[test]
fn client_class_and_step_up_settings_load_from_a_policy() {
    let signed = bundle_with_digest(
        r#"{"policy_name":"console","principals":{},
                "identity_headers":{"cert":["X-Client-Cert"],"session":[],
                "client_class":[" X-Client-Class "],
                "step_up_proof":[" X-Step-Up-Proof ",""]},
                "behavioral_envelope":{"console_only_roles":[" Dispatcher ",""],
                "non_console_client_score":50,"step_up_threshold":30,
                "step_up_ttl_seconds":999999999,
                "step_up_proof_max_age_seconds":999999999,
                "step_up_acr_values":[" urn:example:UV ",""]}}"#,
    );
    let policy = PolicyConfig::from_json_str_with_keys(&signed, None, None, &TestCrypto)
        .expect("policy loads");
    assert_eq!(policy.identity_headers.client_class, ["X-Client-Class"]);
    assert_eq!(policy.identity_headers.step_up_proof, ["X-Step-Up-Proof"]);
    let headers = vec![("x-step-up-proof".to_string(), " tok ".to_string())];
    assert_eq!(
        policy.identity_headers.step_up_proof_of(&headers),
        Some("tok")
    );
    assert_eq!(policy.identity_headers.step_up_proof_of(&[]), None);
    let envelope = policy.behavioral_envelope.as_ref().expect("envelope");
    assert_eq!(
        envelope.step_up_proof_max_age_seconds,
        MAX_STEP_UP_PROOF_MAX_AGE_SECONDS
    );
    // Compared exactly, so only trimmed: the case is kept.
    assert_eq!(envelope.step_up_acr_values, ["urn:example:UV"]);
    assert_eq!(envelope.console_only_roles, ["dispatcher"]);
    assert_eq!(envelope.non_console_client_score, 50);
    assert_eq!(envelope.step_up_threshold, 30);
    assert_eq!(envelope.step_up_ttl_seconds, MAX_STEP_UP_TTL_SECONDS);

    // What was loaded is what gets signed again.
    let reloaded = PolicyConfig::from_json_str_with_keys(
        &bundle_with_digest(&policy.canonical_unsigned_json()),
        None,
        None,
        &TestCrypto,
    )
    .expect("canonical form loads");
    assert_eq!(reloaded.identity_headers, policy.identity_headers);
    assert_eq!(reloaded.behavioral_envelope, policy.behavioral_envelope);

    let plain =
        bundle_with_digest(r#"{"policy_name":"plain","principals":{},"behavioral_envelope":{}}"#);
    let policy = PolicyConfig::from_json_str_with_keys(&plain, None, None, &TestCrypto)
        .expect("policy loads");
    let envelope = policy.behavioral_envelope.expect("envelope");
    assert!(envelope.console_only_roles.is_empty());
    assert_eq!(envelope.non_console_client_score, 35);
    assert_eq!(envelope.step_up_threshold, 0);
    assert_eq!(envelope.step_up_ttl_seconds, 300);
    assert_eq!(envelope.step_up_proof_max_age_seconds, 120);
    assert!(envelope.step_up_acr_values.is_empty());
    assert!(policy.identity_headers.client_class.is_empty());
    assert!(policy.identity_headers.step_up_proof.is_empty());
}

#[test]
fn the_client_class_is_read_from_the_declared_header_only() {
    let identity = IdentityHeaders {
        client_class: vec!["X-Client-Class".to_string(), "X-Edge-Class".to_string()],
        ..IdentityHeaders::default()
    };
    let class_of = |headers: &[(&str, &str)]| {
        let headers: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        identity.client_class_of(&headers)
    };
    assert_eq!(
        class_of(&[("x-client-class", "browser")]),
        ClientClass::Browser
    );
    assert_eq!(
        class_of(&[("X-Client-Class", " Browser ")]),
        ClientClass::Browser
    );
    assert_eq!(
        class_of(&[("X-Client-Class", "NON_BROWSER")]),
        ClientClass::NonBrowser
    );
    assert_eq!(
        class_of(&[("X-Client-Class", "curl/8")]),
        ClientClass::Unknown
    );
    assert_eq!(
        class_of(&[("X-Client-Class", "non-browser")]),
        ClientClass::Unknown
    );
    assert_eq!(class_of(&[]), ClientClass::Unknown);
    assert_eq!(class_of(&[("X-Other", "browser")]), ClientClass::Unknown);
    // The first header present and non-blank decides.
    assert_eq!(
        class_of(&[("X-Client-Class", " "), ("X-Edge-Class", "non_browser")]),
        ClientClass::NonBrowser
    );
    assert_eq!(
        class_of(&[("X-Edge-Class", "non_browser"), ("X-Client-Class", "junk")]),
        ClientClass::Unknown
    );
    // With no header declared, a client-sent one means nothing.
    let headers = vec![("X-Client-Class".to_string(), "browser".to_string())];
    assert_eq!(
        IdentityHeaders::default().client_class_of(&headers),
        ClientClass::Unknown
    );
}

#[test]
fn scope_paths_validate_and_normalize_exact_routes() {
    let key = "scope_value_paths";
    let root = parse_json(r#"{"scope_value_paths":{"/API//Batch/":["Filters.Sector"]}}"#).unwrap();
    assert_eq!(
        scope_paths(&root, key).unwrap()["/api/batch"],
        ["filters.sector"]
    );
    for invalid in [
        r#"[]"#,
        r#"{"/api":[]}"#,
        r#"{"/api":[false]}"#,
        r#"{"api":["id"]}"#,
        r#"{"/api":["a..id"]}"#,
        r#"{"/api":["a[].id"]}"#,
        r#"{"/api":["a.*"]}"#,
        r#"{"/api":["id"],"/API/":["other"]}"#,
    ] {
        let root = parse_json(&format!(r#"{{"{key}":{invalid}}}"#)).unwrap();
        assert!(scope_paths(&root, key).is_err(), "{invalid}");
    }
    let old = crate::testing::sample_policy().canonical_unsigned_json();
    assert!(!old.contains("scope_resource_paths"));
    assert!(!old.contains("scope_value_paths"));
}

#[test]
fn scoped_field_maps_parse_canonicalise_and_are_unsigned_when_unset() {
    let mut policy = crate::testing::sample_policy();
    let before = policy.canonical_unsigned_json();
    assert!(!before.contains("scope_resource_fields"));
    assert!(!before.contains("scope_value_fields"));
    assert_eq!(policy.scoped_fields_for("/api/assign"), (&[][..], &[][..]));

    policy
        .scope_resource_fields
        .insert("/api/assign".to_string(), vec!["unit_id".to_string()]);
    policy
        .scope_value_fields
        .insert("/api/search".to_string(), vec!["sector".to_string()]);
    let after = policy.canonical_unsigned_json();
    assert!(after.contains(r#""scope_resource_fields":{"/api/assign":["unit_id"]}"#));
    assert!(after.contains(r#""scope_value_fields":{"/api/search":["sector"]}"#));

    let root = parse_json(r#"{"scope_resource_fields":{"/API//Assign/":["Unit_Id"]}}"#).unwrap();
    policy.scope_resource_fields = route_field_map(&root, "scope_resource_fields", false);
    let (resources, scopes) = policy.scoped_fields_for("/api/./assign");
    assert_eq!(resources, ["unit_id".to_string()]);
    assert!(scopes.is_empty());
    assert_eq!(
        policy.scoped_fields_for("/api/assign/1"),
        (&[][..], &[][..])
    );
}

#[test]
fn extra_scope_suffixes_cover_more_routes_and_are_unsigned_when_unset() {
    let mut policy = crate::testing::sample_policy();
    let before = policy.canonical_unsigned_json();
    assert!(!before.contains("scope_route_suffixes"));
    assert_eq!(
        policy.extract_scoped_resource("/api/v1/units/BIRCH-1/position"),
        Some("BIRCH-1".to_string())
    );
    assert_eq!(
        policy.extract_scoped_resource("/api/v1/units/BIRCH-1/status"),
        None
    );

    policy.scope_route_suffixes = vec!["/status".to_string()];
    for path in [
        "/api/v1/units/BIRCH-1/position",
        "/api/v1/units/BIRCH-1/status",
        "/API/v1/Units//BIRCH-1/STATUS",
    ] {
        assert_eq!(
            policy.extract_scoped_resource(path),
            Some("BIRCH-1".to_string()),
            "{path}"
        );
    }
    // Another route under the prefix, or a longer path, is still not covered.
    assert_eq!(
        policy.extract_scoped_resource("/api/v1/units/BIRCH-1/history"),
        None
    );
    assert_eq!(
        policy.extract_scoped_resource("/api/v1/units/BIRCH-1/x/status"),
        None
    );
    let after = policy.canonical_unsigned_json();
    assert!(after.contains("\"scope_route_suffixes\":[\"/status\"]"));
    assert_ne!(before, after);
}

#[test]
fn signed_payload_rules_reject_ambiguous_selectors_and_survive_round_trip() {
    let load = |rules: &str| {
        PolicyConfig::from_json_str_with_secret(
            &bundle_with_digest(&format!(
                r#"{{"policy_name":"sample","payload_fields":{rules}}}"#
            )),
            None,
            &TestCrypto,
        )
    };
    for invalid in [
        r#"{"/a":{"query.id":"free"}}"#,
        r#"{"/a":{"query.id":"url","query.id":"code"}}"#,
        r#"{"/a":{"query.id":"url"},"/a/":{"body.a":"code"}}"#,
        r#"{"/a":{"body.*":"code"}}"#,
        r#"{"/a":{"note":"prose"}}"#,
        r#"{"/a":{"body.item.code":"code"}}"#,
        r#"{"/../a":{"body.a":"code"}}"#,
        r#"{"/a":{}}"#,
    ] {
        assert!(load(invalid).is_err(), "{invalid}");
    }
    let p = load(r#"{"/a":{"query.id":"identifier","body.item":"structured","body.code":"code"}}"#)
        .unwrap();
    let raw = bundle_with_digest(&p.canonical_unsigned_json());
    let parse = |s: &str| PolicyConfig::from_json_str_with_secret(s, None, &TestCrypto);
    assert_eq!(parse(&raw).unwrap().payload_fields, p.payload_fields);
    assert!(parse(&raw.replace("identifier", "prose")).is_err());
    assert!(!PolicyConfig::empty()
        .canonical_unsigned_json()
        .contains("payload_fields"));
}
