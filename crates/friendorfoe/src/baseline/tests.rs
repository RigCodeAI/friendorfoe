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
    let parsed_policy = PolicyConfig::from_json_str_with_secret(&signed_json, None, &TestCrypto)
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
