use friendorfoe::json::parse_json;
use friendorfoe::policy::{canonical_json_string, PolicyConfig};
use friendorfoe::sha256::sha256_hex;
use friendorfoe_facade::{seal_policy, Detector, Options, StandardCrypto};
use std::io::Write;
use std::process::{Command, Stdio};

fn inspect(input: &str) -> (bool, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_check_policy"))
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8([out.stdout, out.stderr].concat()).unwrap(),
    )
}

#[test]
fn typos_wrong_types_and_duplicates_fail_at_authoring_and_loading() {
    for (field, hint) in [
        (r#""session_changes":{"min_read":4}"#, "min_reads"),
        (
            r#""campaign":{"windows":[{"seconds":30,"seconds":40}]}"#,
            "campaign.windows[0].seconds",
        ),
        (
            r#""adaptive_baselines":[{"peer_profile":{"min_peers":1.5}}]"#,
            "peer_profile.min_peers",
        ),
        (
            r#""prospective_scoring":{"routes":[false]}"#,
            "prospective_scoring.routes[0]",
        ),
        (
            r#""prospective_scoring":{"routes":["/jobs"],"direct_read_burst_count":2}"#,
            "direct_read_burst_count",
        ),
        (r#""response_budget":[] "#, "response_budgets"),
        (r#""response_budgets":[{"max_byte":10}]"#, "max_bytes"),
        (
            r#""identity_headers":{"cert":"X-Client-Cert"}"#,
            "identity_headers.cert",
        ),
        (r#""role_envelopes":{"worker":{"enabld":false}}"#, "enabled"),
        (
            r#""behavioral_envelope":{"long_horizon":{"max_requests":1.5}}"#,
            "max_requests",
        ),
        (r#""role_envelopes":{"Foo":{},"foo":{}}"#, "duplicate"),
        (
            r#""scope_resource_fields":{"/Files":["id"],"/files/":["other"]}"#,
            "duplicate",
        ),
        (r#""coordinated_reads":{"exempt_role":[]}"#, "exempt_roles"),
        (
            r#""token_rules":{"require_expiry":true,"require_expiry":false}"#,
            "duplicate",
        ),
        (
            r#""independent_evidence":true,"independent_evidence":false"#,
            "duplicate",
        ),
        (r#""default_max_rows":9007199254740992"#, "default_max_rows"),
        (r#""principals":{"secret":{"max_rows":0}}"#, "max_rows"),
        (r#""principals":{"secret":{"max_rows":-1}}"#, "max_rows"),
        (r#""per_session_canaries":"yes""#, "per_session_canaries"),
    ] {
        let raw = format!(r#"{{"policy_name":"demo",{field}}}"#);
        let err = seal_policy(&raw, None).unwrap_err().to_string();
        assert!(err.contains(hint), "{field}: {err}");
        // Assemble a digest-correct bundle without going through the sealer.
        let digest = sha256_hex(canonical_json_string(&parse_json(&raw).unwrap()).as_bytes());
        let sealed = format!(r#"{{"policy_name":"demo",{field},"sha256":"{digest}"}}"#);
        let err = Detector::from_policy_json(&sealed, Options::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains(hint), "{field}: {err}");
    }
}

#[test]
fn signed_policies_preserve_dynamic_keys_aliases_and_application_data() {
    let raw = r#"{"policy_name":"example","principals":{"device":{"sector":"north","unit_id":"row"}},
        "role_envelopes":{"my-role":{"enabled":true}},"scope_resource_fields":{"/search":["x"]},
        "twin_routes":[{"path":"/search","response_template":{"custom":[{"field":5}]}}]}"#;
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).unwrap();
    let secret = sha256_hex(&key);
    let signed = seal_policy(raw, Some(&secret)).unwrap();
    let loaded =
        PolicyConfig::from_json_str_with_secret(&signed, Some(&secret), &StandardCrypto).unwrap();
    assert_eq!(loaded.principals["device"].scope, "north");
    assert_eq!(loaded.role_envelopes.len(), 1);
    assert_eq!(loaded.twin_routes.len(), 1);
    assert!(PolicyConfig::from_json_str_with_secret(
        &signed.replace("north", "south"),
        Some(&secret),
        &StandardCrypto
    )
    .is_err());
}

#[test]
fn reports_controls_but_never_echoes_sensitive_values_or_claims_authentication() {
    let draft = r#"{"policy_name":"private-name","canary_markers":["private-canary"],
        "principals":{"private-cert":{"principal_id":"private-id","scope":"private-scope"}},
        "behavioral_envelope":{"step_up_threshold":20},"default_max_rows":4,
        "response_budgets":[{"name":"private-budget","routes":["/private"],"window_seconds":60,"max_bytes":50}]}"#;
    let (valid, report) = inspect(draft);
    assert!(valid, "{report}");
    for hint in [
        "Unsealed draft",
        "step_up=on",
        "response_budgets=1",
        "default_max_rows=4",
        "coordinated_reads=off",
        "WARNING",
    ] {
        assert!(report.contains(hint), "{report}");
    }
    assert!(!report.contains("private"));
    let signed = include_str!("../../friendorfoe/fixtures/fleet_policy.json");
    let (valid, report) = inspect(signed);
    assert!(
        valid && report.contains("Digest matched") && report.contains("Signatures not verified"),
        "{report}"
    );
    assert!(!report.contains("CERT-"));
    for bad in [
        signed.replace("fleet-tracking-v1", "private-tamper"),
        draft.replace("max_bytes", "max_byte"),
        draft.replace("50", "0"),
        draft.replace("private-name", "private-name\n"),
        draft.replace("principal_id", "private-typo"),
        r#"{"policy_name":"private","sha256":"private-digest"}"#.into(),
    ] {
        let (valid, report) = inspect(&bad);
        assert!(!valid && !report.contains("private"), "{report}");
    }
}

#[test]
fn file_path_uses_the_same_checks_as_stdin() {
    let result = Command::new(env!("CARGO_BIN_EXE_check_policy"))
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../behavior-bench/analysis/coordinated_reads.json"
        ))
        .output()
        .unwrap();
    assert!(result.status.success());
    assert!(String::from_utf8(result.stdout)
        .unwrap()
        .contains("coordinated_reads=on"));
}

#[test]
fn action_grants_validate_without_printing_approved_changes() {
    let bundle = include_str!("../../../behavior-bench/analysis/action_grants.json");
    let (valid, summary) = inspect(bundle);
    assert!(valid && summary.contains("action_authorization=on"));
    for private in ["supervisor", "dispatcher", "rev7", "order-1", "assigned"] {
        assert!(!summary.contains(private));
    }
    let policy = PolicyConfig::from_json_str_with_secret(bundle, None, &StandardCrypto).unwrap();
    let canonical = policy.canonical_unsigned_json();
    let signed = seal_policy(&canonical, None).unwrap();
    assert_eq!(
        PolicyConfig::from_json_str_with_secret(&signed, None, &StandardCrypto)
            .unwrap()
            .canonical_unsigned_json(),
        canonical
    );
    assert!(!inspect(&bundle.replace("assigned", "cancelled")).0);
}
