use super::*;
use crate::policy::IdentityHeaders;

#[test]
fn category_maxima_expire_independently_and_preview_is_read_only() {
    let mut scorer = BehavioralScorer::new();
    scorer.window_seconds = 30.;
    let event = |v| EvidenceScore {
        collection: v,
        ..Default::default()
    };
    assert_eq!(
        scorer.charge_evidence("s", event(40), false, Charge::Enforce, 0.),
        40
    );
    assert_eq!(
        scorer.charge_evidence("s", event(35), false, Charge::Shadow, 5.),
        40
    );
    let write = EvidenceScore {
        mutations: 35,
        ..Default::default()
    };
    assert_eq!(
        scorer.charge_evidence("s", write, true, Charge::ReportOnly, 6.),
        75
    );
    assert!(!scorer.would_shunt("s", Some(6.)));
    assert_eq!(scorer.evidence("s", true, Some(30.)).total(), 40);
    assert_eq!(scorer.evidence("s", true, Some(31.)).total(), 35);
    assert_eq!(scorer.evidence("s", false, Some(31.)).total(), 0);
    assert_eq!(
        scorer.charge_evidence("s", write, false, Charge::Shadow, 32.),
        70
    );
    assert!(scorer.would_shunt("s", Some(32.)));
    assert!(!scorer.is_shunted("s", Some(32.)));
    assert_eq!(scorer.evidence("s", true, Some(36.)).mutations, 35);
    assert_eq!(scorer.evidence("s", true, Some(36.)).collection, 0);
}

#[test]
fn bounded_scoring_preserves_category_maxima_and_saturates() {
    let mut scorer = BehavioralScorer::new();
    for i in 0..MAX_EVENTS_PER_SESSION + 10 {
        let points = EvidenceScore {
            authorization: 40,
            coordination: if i == MAX_EVENTS_PER_SESSION { 30 } else { 0 },
            ..Default::default()
        };
        scorer.charge_evidence("s", points, false, Charge::Enforce, 1.);
    }
    assert_eq!(scorer.signals["s"].len(), MAX_EVENTS_PER_SESSION);
    assert_eq!(scorer.evidence("s", false, Some(1.)).total(), 70);
    assert_eq!(
        scorer.record_signal("s", "custom", i32::MAX, false, Some(1.)),
        i32::MAX
    );
}

#[test]
fn test_session_hash_determinism() {
    let headers = vec![
        ("X-Client-Cert".to_string(), "CERT-AMBER-1".to_string()),
        ("X-Session-ID".to_string(), "sess-42".to_string()),
    ];
    let h1 = compute_session_hash(&headers, "127.0.0.1", &IdentityHeaders::default());
    let h2 = compute_session_hash(&headers, "127.0.0.1", &IdentityHeaders::default());
    assert_eq!(h1, h2);
    assert_eq!(
        h1,
        "439c96e8a687ba241b389cd1ce99f7aac2f7d00b34314b727a89f9a7fd0da760"
    );
}

#[test]
fn test_bound_session_hash_ignores_client_headers_for_verified_identity() {
    let id = verified_identity_key(true, None, Some("CERT-AMBER-1"));
    let base =
        compute_bound_session_hash(&[], "10.0.0.1", id.as_deref(), &IdentityHeaders::default());
    let rotated = compute_bound_session_hash(
        &[
            ("Cookie".to_string(), "session=abc".to_string()),
            ("X-Session-ID".to_string(), "new".to_string()),
            ("Authorization".to_string(), "Basic garbage".to_string()),
        ],
        "10.9.9.9",
        id.as_deref(),
        &IdentityHeaders::default(),
    );
    assert_eq!(base, rotated);

    // Distinct verified identities and distinct JWTs stay isolated
    let other = verified_identity_key(true, None, Some("CERT-AMBER-2"));
    assert_ne!(
        base,
        compute_bound_session_hash(
            &[],
            "10.0.0.1",
            other.as_deref(),
            &IdentityHeaders::default()
        )
    );
    let jwt_a = verified_identity_key(true, Some(("agent-1", "jti-a")), Some("CERT-AMBER-1"));
    let jwt_b = verified_identity_key(true, Some(("agent-1", "jti-b")), None);
    assert_ne!(jwt_a, jwt_b);
    assert_eq!(jwt_a.as_deref(), Some("jwt|agent-1|jti-a"));

    // Unauthenticated callers keep the legacy header-derived key
    assert_eq!(verified_identity_key(false, None, Some("FAKE-CERT")), None);
    let hdrs = vec![("X-Session-ID".to_string(), "sess-42".to_string())];
    assert_eq!(
        compute_bound_session_hash(&hdrs, "127.0.0.1", None, &IdentityHeaders::default()),
        compute_session_hash(&hdrs, "127.0.0.1", &IdentityHeaders::default())
    );
}

#[test]
fn test_sliding_window_and_sticky_shunt() {
    let mut scorer = BehavioralScorer::new();
    let s = "attacker-session";

    // 30 + 30 = 60 within 30s -> triggers sticky shunt for 900s
    assert_eq!(
        scorer.record_signal(s, "probe", 30, false, Some(1000.0)),
        30
    );
    assert!(!scorer.is_shunted(s, Some(1005.0)));

    assert_eq!(
        scorer.record_signal(s, "probe", 30, false, Some(1010.0)),
        60
    );
    assert!(scorer.is_shunted(s, Some(1010.0)));
    assert!(scorer.is_shunted(s, Some(1800.0)));
    // Expires at 1010 + 900 = 1910
    assert!(!scorer.is_shunted(s, Some(1910.0)));

    // Signals expire after 30s window
    assert_eq!(scorer.get_score(s, Some(1041.0)), 0);
}

#[test]
fn test_lossy_link_friendly_exemption() {
    let mut scorer = BehavioralScorer::new();
    let friendly = "friendly-amber-1";
    let hostile = "unverified-attacker";

    // Verified friendly unit experiencing lossy-link retries & distinct-path 404 sweeps is NEVER penalized
    for i in 0..12 {
        let t = 2000.0 + (i as f64) * 0.5;
        scorer.record_signal(friendly, "retry_burst", 25, true, Some(t));
        scorer.record_response(
            friendly,
            &format!("/miss/{}", i),
            404,
            &format!("sig-{}", i),
            true,
            Some(t),
        );
    }
    assert_eq!(scorer.get_score(friendly, Some(2006.0)), 0);
    assert!(!scorer.is_shunted(friendly, Some(2006.0)));

    // Unverified caller sweeping 404s accumulates score and gets shunted
    for i in 0..18 {
        let t = 2000.0 + (i as f64) * 0.2;
        scorer.record_response(
            hostile,
            &format!("/admin/{}", i),
            404,
            "sig",
            false,
            Some(t),
        );
    }
    assert!(scorer.get_score(hostile, Some(2004.0)) >= 60);
    assert!(scorer.is_shunted(hostile, Some(2004.0)));
}

#[test]
fn test_nat_safe_session_isolation_with_auth_and_client_cert() {
    let mut scorer = BehavioralScorer::new();
    let nat_ip = "127.0.0.1";

    let unauth_attacker = compute_session_hash(&[], nat_ip, &IdentityHeaders::default());
    let friendly_cert = compute_session_hash(
        &[("X-Client-Cert".to_string(), "CERT-OPS-RANGER".to_string())],
        nat_ip,
        &IdentityHeaders::default(),
    );
    let friendly_jwt = compute_session_hash(
        &[(
            "Authorization".to_string(),
            "Bearer header.payload.sig".to_string(),
        )],
        nat_ip,
        &IdentityHeaders::default(),
    );

    assert_ne!(unauth_attacker, friendly_cert);
    assert_ne!(unauth_attacker, friendly_jwt);
    assert_ne!(friendly_cert, friendly_jwt);

    // Shunting the unauthenticated attacker behind the NAT IP must NEVER shunt authenticated peers
    scorer.force_shunt(&unauth_attacker, Some(5000.0));
    assert!(scorer.is_shunted(&unauth_attacker, Some(5001.0)));
    assert!(!scorer.is_shunted(&friendly_cert, Some(5001.0)));
    assert!(!scorer.is_shunted(&friendly_jwt, Some(5001.0)));
}

#[test]
fn test_valid_cred_envelope_retry_safe_vs_agent_enumeration_and_workflow() {
    let mut scorer = BehavioralScorer::new();
    let mut wf = HashMap::new();
    wf.insert(
        "/api/v1/plc/actuate".to_string(),
        vec!["/api/v1/plc/status".to_string()],
    );
    let env = BehavioralEnvelope {
        enabled: true,
        window_seconds: 30,
        max_distinct_resources: 4,
        max_distinct_routes: 5,
        min_machine_cadence_ms: 250,
        cadence_burst_count: 5,
        max_write_ratio_percent: 70,
        min_requests_for_write_ratio: 6,
        workflow_prerequisites: wf,
        llm_chain_min_ms: 400,
        llm_chain_max_ms: 3500,
        llm_chain_min_routes: 4,
        breadcrumb_canaries: vec!["PLC-TAG-DECOY-427".to_string()],
        breadcrumb_canaries_upper: vec!["PLC-TAG-DECOY-427".to_string()],
        ..BehavioralEnvelope::default()
    };

    // 1. lossy-link friendly unit polling the SAME endpoint 40 times at 50ms cadence MUST score 0
    let friendly = "lossy-link-unit-amber-1";
    for i in 0..40 {
        let t = 6000.0 + (i as f64) * 0.05;
        let v = scorer.evaluate_valid_traffic(
            &Caller {
                session_hash: friendly,
                principal: None,
                actor_class: "human",
                is_verified_friendly: true,
            },
            &TrafficStep {
                method: "GET",
                path: "/api/v1/units/AMBER-1/position",
                query_params: &[],
                response_rows: 0,
            },
            &env,
            true,
            Some(t),
        );
        assert_eq!(
            v.score, 0,
            "lossy-link same-endpoint retry must never be penalized"
        );
        assert!(!v.shunted);
    }

    // 2. Compromised valid credential sweeping 6 distinct in-scope units on 200 OK at machine tempo -> SHUNTED
    let agent = "compromised-valid-agent";
    let mut last_verdict = None;
    for i in 1..=6 {
        let t = 7000.0 + (i as f64) * 0.1; // 100ms machine cadence
        let path = format!("/api/v1/units/AMBER-{}/position", i);
        last_verdict = Some(scorer.evaluate_valid_traffic(
            &Caller {
                session_hash: agent,
                principal: None,
                actor_class: "human",
                is_verified_friendly: true,
            },
            &TrafficStep {
                method: "GET",
                path: &path,
                query_params: &[],
                response_rows: 0,
            },
            &env,
            true,
            Some(t),
        ));
    }
    let lv = last_verdict.unwrap();
    assert!(
        lv.score >= 60 && lv.shunted,
        "valid-cred agent sweeping distinct resources at machine tempo must be shunted, got {:?}",
        lv
    );

    // 3. Same sweep in OBSERVE_ONLY (enforce_shunt=false) computes would_shunt=true without shunting
    let shadow_agent = "shadow-valid-agent";
    let mut saw_would_shunt = false;
    for i in 1..=6 {
        let t = 8000.0 + (i as f64) * 0.1;
        let path = format!("/api/v1/units/AMBER-{}/position", i);
        let v = scorer.evaluate_valid_traffic(
            &Caller {
                session_hash: shadow_agent,
                principal: None,
                actor_class: "human",
                is_verified_friendly: true,
            },
            &TrafficStep {
                method: "GET",
                path: &path,
                query_params: &[],
                response_rows: 0,
            },
            &env,
            false,
            Some(t),
        );
        assert!(!v.shunted, "OBSERVE_ONLY must never activate sticky shunt");
        if v.would_shunt {
            saw_would_shunt = true;
        }
    }
    assert!(
        saw_would_shunt,
        "OBSERVE_ONLY must flag would_shunt once valid-cred sweep crosses threshold"
    );
    assert!(!scorer.is_shunted(shadow_agent, Some(8001.0)));

    // 4. OT workflow prerequisite invariant: cold actuation fails, read-then-actuate passes
    let mut policy = crate::testing::sample_policy();
    policy.behavioral_envelope = Some(env.clone());

    let cold_attacker = "ot-cold-attacker";
    let violation = scorer.check_workflow_prerequisite(
        &Caller {
            session_hash: cold_attacker,
            principal: None,
            actor_class: "human",
            is_verified_friendly: true,
        },
        "/api/v1/plc/actuate",
        &policy,
        true,
        Some(9000.0),
    );
    assert!(
        violation.is_some(),
        "cold actuation without status read must fail"
    );
    assert!(scorer.is_shunted(cold_attacker, Some(9001.0)));

    let good_operator = "ot-good-operator";
    scorer.evaluate_valid_traffic(
        &Caller {
            session_hash: good_operator,
            principal: None,
            actor_class: "human",
            is_verified_friendly: true,
        },
        &TrafficStep {
            method: "GET",
            path: "/api/v1/plc/status",
            query_params: &[],
            response_rows: 0,
        },
        &env,
        true,
        Some(9100.0),
    );
    let ok = scorer.check_workflow_prerequisite(
        &Caller {
            session_hash: good_operator,
            principal: None,
            actor_class: "human",
            is_verified_friendly: true,
        },
        "/api/v1/plc/actuate",
        &policy,
        true,
        Some(9102.0),
    );
    assert!(
        ok.is_none(),
        "read-then-actuate OT workflow must be allowed"
    );
}

#[test]
fn test_role_workflow_and_llm_cadence_chain_vs_periodic_telemetry() {
    let mut scorer = BehavioralScorer::new();

    let mut wf = HashMap::new();
    wf.insert(
        "/api/v1/plc/actuate".to_string(),
        vec!["/api/v1/plc/status".to_string()],
    );

    let mut operator_wf = HashMap::new();
    operator_wf.insert(
        "/api/v1/plc/actuate".to_string(),
        vec!["/api/v1/plc/status".to_string()],
    );
    let mut telemetry_wf = HashMap::new();
    telemetry_wf.insert(
        "/api/v1/plc/actuate".to_string(),
        vec!["/api/v1/plc/admin-arm".to_string()],
    );
    let mut role_wf = HashMap::new();
    role_wf.insert("operator".to_string(), operator_wf);
    role_wf.insert("telemetry".to_string(), telemetry_wf);

    let env = BehavioralEnvelope {
        enabled: true,
        window_seconds: 60,
        max_distinct_resources: 8,
        max_distinct_routes: 8,
        min_machine_cadence_ms: 250,
        cadence_burst_count: 8,
        max_write_ratio_percent: 70,
        min_requests_for_write_ratio: 6,
        workflow_prerequisites: wf,
        role_workflow_prerequisites: role_wf,
        llm_chain_min_ms: 400,
        llm_chain_max_ms: 3500,
        llm_chain_min_routes: 4,
        ..BehavioralEnvelope::default()
    };

    let mut policy = crate::testing::sample_policy();
    policy.behavioral_envelope = Some(env.clone());

    let operator_principal = PolicyPrincipal {
        principal_id: "OP-1".to_string(),
        scope: "OT-PLANT".to_string(),
        max_rows: 10,
        role: "operator".to_string(),
        principal_type: "human".to_string(),
    };
    let telemetry_principal = PolicyPrincipal {
        principal_id: "SENSOR-1".to_string(),
        scope: "OT-PLANT".to_string(),
        max_rows: 10,
        role: "telemetry".to_string(),
        principal_type: "telemetry".to_string(),
    };

    // 1. Per-role workflow prerequisites:
    //    operator is allowed after reading /api/v1/plc/status;
    //    telemetry is blocked & shunted even after reading /api/v1/plc/status because
    //    its role requires /api/v1/plc/admin-arm.
    let op_sess = "role-operator-sess";
    scorer.evaluate_valid_traffic(
        &Caller {
            session_hash: op_sess,
            principal: None,
            actor_class: "human",
            is_verified_friendly: true,
        },
        &TrafficStep {
            method: "GET",
            path: "/api/v1/plc/status",
            query_params: &[],
            response_rows: 0,
        },
        &env,
        true,
        Some(10_000.0),
    );
    let op_check = scorer.check_workflow_prerequisite(
        &Caller {
            session_hash: op_sess,
            principal: Some(&operator_principal),
            actor_class: "human",
            is_verified_friendly: true,
        },
        "/api/v1/plc/actuate",
        &policy,
        true,
        Some(10_002.0),
    );
    assert!(
        op_check.is_none(),
        "operator role must be allowed to actuate after status read"
    );
    assert!(!scorer.is_shunted(op_sess, Some(10_002.0)));

    let sensor_sess = "role-telemetry-sess";
    scorer.evaluate_valid_traffic(
        &Caller {
            session_hash: sensor_sess,
            principal: None,
            actor_class: "human",
            is_verified_friendly: true,
        },
        &TrafficStep {
            method: "GET",
            path: "/api/v1/plc/status",
            query_params: &[],
            response_rows: 0,
        },
        &env,
        true,
        Some(10_100.0),
    );
    let sensor_check = scorer.check_workflow_prerequisite(
        &Caller {
            session_hash: sensor_sess,
            principal: Some(&telemetry_principal),
            actor_class: "human",
            is_verified_friendly: true,
        },
        "/api/v1/plc/actuate",
        &policy,
        true,
        Some(10_102.0),
    );
    assert!(
        sensor_check.is_some(),
        "telemetry role must be blocked on actuate even after status read"
    );
    let (missing_prereqs, violation_score) = sensor_check.unwrap();
    assert_eq!(missing_prereqs, vec!["/api/v1/plc/admin-arm".to_string()]);
    assert!(violation_score >= 60);
    assert!(scorer.is_shunted(sensor_sess, Some(10_102.0)));

    // 2. Periodic 1,000 ms telemetry heartbeat on the SAME endpoint MUST score 0
    let heartbeat_sess = "periodic-telemetry-heartbeat";
    for i in 0..25 {
        let t = 11_000.0 + (i as f64) * 1.0; // exact 1,000 ms fixed interval
        let v = scorer.evaluate_valid_traffic(
            &Caller {
                session_hash: heartbeat_sess,
                principal: None,
                actor_class: "human",
                is_verified_friendly: true,
            },
            &TrafficStep {
                method: "GET",
                path: "/api/v1/units/AMBER-1/position",
                query_params: &[],
                response_rows: 0,
            },
            &env,
            true,
            Some(t),
        );
        assert_eq!(
            v.score, 0,
            "1,000 ms periodic heartbeat on same endpoint must score 0, got {:?}",
            v
        );
        assert!(
            !v.triggered_signals
                .iter()
                .any(|(sig, _)| *sig == "llm_cadence_chain"),
            "periodic same-endpoint telemetry must never trigger llm_cadence_chain"
        );
        assert!(!v.shunted);
    }

    // 3. Slow human operator (6s-10s pauses) across 5 distinct routes MUST score 0 for llm_cadence_chain
    let human_sess = "slow-human-operator";
    let routes = [
        "/api/v1/plc/status",
        "/api/v1/units/list",
        "/api/v1/records/active",
        "/api/v1/sensors/health",
        "/api/v1/orders/summary",
    ];
    let human_times = [12_000.0, 12_006.0, 12_013.5, 12_022.0, 12_032.0];
    for (route, &t) in routes.iter().zip(human_times.iter()) {
        let v = scorer.evaluate_valid_traffic(
            &Caller {
                session_hash: human_sess,
                principal: None,
                actor_class: "human",
                is_verified_friendly: true,
            },
            &TrafficStep {
                method: "GET",
                path: route,
                query_params: &[],
                response_rows: 0,
            },
            &env,
            true,
            Some(t),
        );
        assert!(
            !v.triggered_signals
                .iter()
                .any(|(sig, _)| *sig == "llm_cadence_chain"),
            "slow human operator must never trigger llm_cadence_chain, got {:?}",
            v
        );
        assert_eq!(v.score, 0);
        assert!(!v.shunted);
    }

    // 4. Autonomous LLM-pace agent stepping through 5 distinct routes at ~1,200 ms intervals
    //    MUST trigger llm_cadence_chain (+40)
    let llm_sess = "autonomous-llm-agent";
    let llm_times = [13_000.0, 13_001.15, 13_002.40, 13_003.60, 13_004.90];
    let mut saw_llm_chain = false;
    let mut final_score = 0;
    for (route, &t) in routes.iter().zip(llm_times.iter()) {
        let v = scorer.evaluate_valid_traffic(
            &Caller {
                session_hash: llm_sess,
                principal: None,
                actor_class: "human",
                is_verified_friendly: true,
            },
            &TrafficStep {
                method: "GET",
                path: route,
                query_params: &[],
                response_rows: 0,
            },
            &env,
            true,
            Some(t),
        );
        if v.triggered_signals
            .iter()
            .any(|(sig, delta)| *sig == "llm_cadence_chain" && *delta == 40)
        {
            saw_llm_chain = true;
        }
        final_score = v.score;
    }
    assert!(
        saw_llm_chain,
        "LLM-pace 5-route chain at ~1,200 ms intervals must trigger llm_cadence_chain (+40)"
    );
    assert_eq!(final_score, 40);
}

#[test]
fn test_actor_class_agent_exempt_from_cadence_while_human_strict() {
    let mut scorer = BehavioralScorer::new();
    let env = BehavioralEnvelope {
        enabled: true,
        window_seconds: 60,
        max_distinct_resources: 20,
        max_distinct_routes: 20,
        min_machine_cadence_ms: 250,
        cadence_burst_count: 5,
        max_write_ratio_percent: 90,
        min_requests_for_write_ratio: 10,
        llm_chain_min_ms: 400,
        llm_chain_max_ms: 3500,
        llm_chain_min_routes: 4,
        ..BehavioralEnvelope::default()
    };
    let routes = [
        "/api/records",
        "/api/records/RECORD-42",
        "/api/tickets",
        "/api/orders",
        "/api/profile",
        "/api/wallet",
    ];

    // 1. Authenticated `agent` at machine tempo (100ms) -> 0 score, NOT shunted
    let good_agent_fast = "auth-agent-fast";
    for (i, route) in routes.iter().enumerate() {
        let t = 20_000.0 + (i as f64) * 0.10;
        let v = scorer.evaluate_valid_traffic(
            &Caller {
                session_hash: good_agent_fast,
                principal: None,
                actor_class: "agent",
                is_verified_friendly: true,
            },
            &TrafficStep {
                method: "GET",
                path: route,
                query_params: &[],
                response_rows: 0,
            },
            &env,
            true,
            Some(t),
        );
        assert_eq!(
            v.score, 0,
            "authenticated agent must be exempt from machine_tempo_burst: {:?}",
            v
        );
        assert!(!v.shunted);
    }

    // 2. Authenticated `agent` at LLM cadence (~1,100ms) -> 0 score, NOT shunted
    let good_agent_llm = "auth-agent-llm";
    for (i, route) in routes.iter().enumerate() {
        let t = 21_000.0 + (i as f64) * 1.1;
        let v = scorer.evaluate_valid_traffic(
            &Caller {
                session_hash: good_agent_llm,
                principal: None,
                actor_class: "agent",
                is_verified_friendly: true,
            },
            &TrafficStep {
                method: "GET",
                path: route,
                query_params: &[],
                response_rows: 0,
            },
            &env,
            true,
            Some(t),
        );
        assert_eq!(
            v.score, 0,
            "authenticated agent must be exempt from llm_cadence_chain: {:?}",
            v
        );
        assert!(!v.shunted);
    }

    // 3. Stolen `human` credentials running at machine tempo -> catches machine_tempo_burst!
    let stolen_human_fast = "stolen-human-fast";
    let mut saw_machine_burst = false;
    for (i, route) in routes.iter().enumerate() {
        let t = 22_000.0 + (i as f64) * 0.10;
        let v = scorer.evaluate_valid_traffic(
            &Caller {
                session_hash: stolen_human_fast,
                principal: None,
                actor_class: "human",
                is_verified_friendly: true,
            },
            &TrafficStep {
                method: "GET",
                path: route,
                query_params: &[],
                response_rows: 0,
            },
            &env,
            true,
            Some(t),
        );
        if v.triggered_signals
            .iter()
            .any(|(sig, _)| *sig == "machine_tempo_burst")
        {
            saw_machine_burst = true;
        }
    }
    assert!(
        saw_machine_burst,
        "stolen human cred at machine tempo must trigger machine_tempo_burst"
    );

    // 4. Stolen `human` credentials running at LLM cadence -> catches llm_cadence_chain!
    let stolen_human_llm = "stolen-human-llm";
    let mut saw_llm_chain = false;
    for (i, route) in routes.iter().enumerate() {
        let t = 23_000.0 + (i as f64) * 1.1;
        let v = scorer.evaluate_valid_traffic(
            &Caller {
                session_hash: stolen_human_llm,
                principal: None,
                actor_class: "human",
                is_verified_friendly: true,
            },
            &TrafficStep {
                method: "GET",
                path: route,
                query_params: &[],
                response_rows: 0,
            },
            &env,
            true,
            Some(t),
        );
        if v.triggered_signals
            .iter()
            .any(|(sig, _)| *sig == "llm_cadence_chain")
        {
            saw_llm_chain = true;
        }
    }
    assert!(
        saw_llm_chain,
        "stolen human cred at LLM cadence must trigger llm_cadence_chain"
    );

    // 5. Unauthenticated caller is NEVER exempt even if actor_class string is "agent"
    let unauth_sess = "unauth-spoof-agent";
    let mut unauth_caught = false;
    for (i, route) in routes.iter().enumerate() {
        let t = 24_000.0 + (i as f64) * 0.10;
        let v = scorer.evaluate_valid_traffic(
            &Caller {
                session_hash: unauth_sess,
                principal: None,
                actor_class: "agent",
                is_verified_friendly: false,
            },
            &TrafficStep {
                method: "GET",
                path: route,
                query_params: &[],
                response_rows: 0,
            },
            &env,
            true,
            Some(t),
        );
        if v.triggered_signals
            .iter()
            .any(|(sig, _)| *sig == "machine_tempo_burst")
        {
            unauth_caught = true;
        }
    }
    assert!(
        unauth_caught,
        "unauthenticated traffic must never receive agent cadence exemption"
    );
}

#[test]
fn test_per_role_route_transition_graph_and_jwt_call_budget() {
    let mut scorer = BehavioralScorer::new();
    let mut policy = crate::testing::sample_policy();
    let mut graph = HashMap::new();
    graph.insert(
        "/api/records".to_string(),
        vec!["/api/records/{id}".to_string(), "/api/tickets".to_string()],
    );
    graph.insert(
        "/api/records/{id}".to_string(),
        vec!["/api/tickets".to_string(), "/api/records".to_string()],
    );
    policy
        .role_allowed_transitions
        .insert("support-agent".to_string(), graph);

    let agent_principal = PolicyPrincipal {
        principal_id: "AGENT-1".to_string(),
        scope: "NORTH-1".to_string(),
        max_rows: 10,
        role: "support-agent".to_string(),
        principal_type: "agent".to_string(),
    };

    let sess = "agent-transition-sess";
    // First request: /api/records -> allowed, recorded as last_route
    assert!(scorer
        .check_route_transition(
            &Caller {
                session_hash: sess,
                principal: Some(&agent_principal),
                actor_class: "agent",
                is_verified_friendly: true
            },
            "/api/records",
            &policy,
            true,
            Some(30_000.0)
        )
        .is_none());
    scorer.record_last_route(sess, "/api/records", Some(30_000.0));

    // Self-transition retry (/api/records -> /api/records) -> allowed
    assert!(scorer
        .check_route_transition(
            &Caller {
                session_hash: sess,
                principal: Some(&agent_principal),
                actor_class: "agent",
                is_verified_friendly: true
            },
            "/api/records",
            &policy,
            true,
            Some(30_001.0)
        )
        .is_none());

    // Allowed transition (/api/records -> /api/records/RECORD-42 matches /api/records/{id})
    assert!(scorer
        .check_route_transition(
            &Caller {
                session_hash: sess,
                principal: Some(&agent_principal),
                actor_class: "agent",
                is_verified_friendly: true
            },
            "/api/records/RECORD-42",
            &policy,
            true,
            Some(30_002.0)
        )
        .is_none());
    scorer.record_last_route(sess, "/api/records/RECORD-42", Some(30_002.0));

    // Out-of-graph pivot (/api/records/{id} -> /api/wallet/transfer) -> VIOLATION + SHUNT!
    let viol = scorer.check_route_transition(
        &Caller {
            session_hash: sess,
            principal: Some(&agent_principal),
            actor_class: "agent",
            is_verified_friendly: true,
        },
        "/api/wallet/transfer",
        &policy,
        true,
        Some(30_003.0),
    );
    assert!(
        viol.is_some(),
        "out-of-graph route transition must trigger violation"
    );
    let (from_route, _allowed, score) = viol.unwrap();
    assert_eq!(from_route, "/api/records/{id}");
    assert!(score >= 60);
    assert!(scorer.is_shunted(sess, Some(30_004.0)));

    // Per-token JWT max_calls budget enforcement
    assert_eq!(
        scorer.check_and_increment_token_calls("tok-budget-1", 3),
        Ok(1)
    );
    assert_eq!(
        scorer.check_and_increment_token_calls("tok-budget-1", 3),
        Ok(2)
    );
    assert_eq!(
        scorer.check_and_increment_token_calls("tok-budget-1", 3),
        Ok(3)
    );
    assert_eq!(
        scorer.check_and_increment_token_calls("tok-budget-1", 3),
        Err(3)
    );
    assert_eq!(
        scorer.check_and_increment_token_calls("tok-zero", 0),
        Err(0)
    );
}

#[test]
fn signal_flood_from_one_session_stays_bounded() {
    let mut scorer = BehavioralScorer::new();
    let mut total = 0;
    for i in 0..10_000 {
        total = scorer.record_signal(
            "flood",
            "sql_injection",
            80,
            false,
            Some(1000.0 + i as f64 * 0.001),
        );
    }
    assert_eq!(total, 800_000, "folding must not lose score");
    assert!(scorer.signals["flood"].len() <= MAX_EVENTS_PER_SESSION);
    assert!(scorer.is_shunted("flood", Some(1010.5)));
}

/// Envelope with only the burst and dwell signals able to fire.
fn burst_dwell_envelope() -> BehavioralEnvelope {
    BehavioralEnvelope {
        enabled: true,
        window_seconds: 30,
        max_distinct_resources: 0,
        max_distinct_routes: 0,
        cadence_burst_count: 0,
        min_requests_for_write_ratio: 0,
        llm_chain_min_routes: 0,
        max_burst_requests: 3,
        burst_gap_ms: 100,
        min_write_dwell_ms: 1500,
        fast_write_count: 1,
        ..BehavioralEnvelope::default()
    }
}

/// Replay `(seconds, method, path)` steps for one caller and return every signal that fired.
fn fired(
    envelope: &BehavioralEnvelope,
    actor_class: &str,
    steps: &[(f64, &str, &str)],
) -> Vec<&'static str> {
    let mut scorer = BehavioralScorer::new();
    let mut signals = Vec::new();
    for (at, method, path) in steps {
        let verdict = scorer.evaluate_valid_traffic(
            &Caller {
                session_hash: "burst-dwell",
                principal: None,
                actor_class,
                is_verified_friendly: true,
            },
            &TrafficStep {
                method,
                path,
                query_params: &[],
                response_rows: 0,
            },
            envelope,
            true,
            Some(50_000.0 + at),
        );
        signals.extend(verdict.triggered_signals.iter().map(|(name, _)| *name));
    }
    signals
}

#[test]
fn a_page_sized_burst_does_not_score_and_a_larger_one_does() {
    let envelope = burst_dwell_envelope();
    let page = [
        (0.00, "GET", "/api/units/U-1/position"),
        (0.01, "GET", "/api/units/U-1/status"),
        (0.02, "GET", "/api/missions"),
        (6.00, "GET", "/api/units/U-2/position"),
        (6.01, "GET", "/api/units/U-2/status"),
        (6.02, "GET", "/api/reports/daily"),
    ];
    assert!(fired(&envelope, "human", &page).is_empty());

    let batch = [
        (0.00, "GET", "/api/units/U-1/position"),
        (0.01, "GET", "/api/units/U-2/position"),
        (0.02, "GET", "/api/units/U-3/position"),
        (0.03, "GET", "/api/units/U-4/position"),
    ];
    assert_eq!(
        fired(&envelope, "human", &batch),
        vec!["oversized_request_burst"]
    );
}

#[test]
fn retries_of_one_read_do_not_make_a_burst() {
    let envelope = burst_dwell_envelope();
    let retries: Vec<(f64, &str, &str)> = (0..8)
        .map(|i| (i as f64 * 0.01, "GET", "/api/units/U-1/position"))
        .collect();
    assert!(fired(&envelope, "human", &retries).is_empty());
}

#[test]
fn a_gap_wider_than_the_burst_gap_ends_the_run() {
    let envelope = burst_dwell_envelope();
    let spaced = [
        (0.00, "GET", "/api/units/U-1/position"),
        (0.05, "GET", "/api/units/U-2/position"),
        (0.10, "GET", "/api/units/U-3/position"),
        (0.25, "GET", "/api/units/U-4/position"),
        (0.30, "GET", "/api/units/U-5/position"),
    ];
    assert!(fired(&envelope, "human", &spaced).is_empty());
}

#[test]
fn a_write_straight_after_a_read_scores_and_a_considered_one_does_not() {
    let envelope = burst_dwell_envelope();
    let considered = [
        (0.0, "GET", "/api/missions/M-1"),
        (4.0, "POST", "/api/dispatch/assign"),
        (6.5, "POST", "/api/dispatch/confirm"),
    ];
    assert!(fired(&envelope, "human", &considered).is_empty());

    let immediate = [
        (0.0, "GET", "/api/missions/M-1"),
        (1.2, "POST", "/api/dispatch/assign"),
    ];
    assert_eq!(
        fired(&envelope, "human", &immediate),
        vec!["write_without_dwell"]
    );

    // The first request of a window has nothing before it to measure from.
    let alone = [(0.0, "POST", "/api/dispatch/assign")];
    assert!(fired(&envelope, "human", &alone).is_empty());
}

#[test]
fn fast_write_count_sets_how_many_fast_writes_it_takes() {
    let envelope = BehavioralEnvelope {
        fast_write_count: 2,
        ..burst_dwell_envelope()
    };
    let one = [
        (0.0, "GET", "/api/missions/M-1"),
        (1.0, "POST", "/api/dispatch/assign"),
        (5.0, "POST", "/api/dispatch/confirm"),
    ];
    assert!(fired(&envelope, "human", &one).is_empty());

    let two = [
        (0.0, "GET", "/api/missions/M-1"),
        (1.0, "POST", "/api/dispatch/assign"),
        (2.0, "POST", "/api/dispatch/confirm"),
    ];
    assert_eq!(fired(&envelope, "human", &two), vec!["write_without_dwell"]);
}

#[test]
fn an_authorized_agent_is_exempt_from_burst_and_dwell() {
    let envelope = burst_dwell_envelope();
    let steps = [
        (0.00, "GET", "/api/units/U-1/position"),
        (0.01, "GET", "/api/units/U-2/position"),
        (0.02, "GET", "/api/units/U-3/position"),
        (0.03, "GET", "/api/units/U-4/position"),
        (0.50, "POST", "/api/heartbeat"),
    ];
    assert!(fired(&envelope, "agent", &steps).is_empty());
    assert_eq!(fired(&envelope, "human", &steps).len(), 2);
}

#[test]
fn burst_and_dwell_are_off_by_default() {
    let envelope = BehavioralEnvelope {
        max_burst_requests: 0,
        min_write_dwell_ms: 0,
        ..burst_dwell_envelope()
    };
    let steps = [
        (0.00, "GET", "/api/units/U-1/position"),
        (0.01, "GET", "/api/units/U-2/position"),
        (0.02, "GET", "/api/units/U-3/position"),
        (0.03, "GET", "/api/units/U-4/position"),
        (0.50, "POST", "/api/dispatch/assign"),
    ];
    assert!(fired(&envelope, "human", &steps).is_empty());
}

fn caller(session_hash: &str, is_verified_friendly: bool) -> Caller<'_> {
    Caller {
        session_hash,
        principal: None,
        actor_class: "human",
        is_verified_friendly,
    }
}

fn get(path: &str) -> TrafficStep<'_> {
    TrafficStep {
        method: "GET",
        path,
        query_params: &[],
        response_rows: 0,
    }
}

/// Fan-out only: no cadence, chain, burst or dwell signal can fire.
fn fanout_envelope() -> BehavioralEnvelope {
    BehavioralEnvelope {
        enabled: true,
        max_distinct_resources: 2,
        max_distinct_routes: 0,
        min_machine_cadence_ms: 0,
        llm_chain_min_ms: 0,
        ..BehavioralEnvelope::default()
    }
}

#[test]
fn timing_and_fanout_each_contribute_once_but_combine_across_requests() {
    for enforce in [false, true] {
        let mut scorer = BehavioralScorer::new();
        let env = BehavioralEnvelope {
            group_correlated_signals: true,
            cadence_burst_count: 3,
            max_burst_requests: 2,
            max_distinct_resources: 3,
            max_distinct_routes: 3,
            ..burst_dwell_envelope()
        };
        let mut run = |i, path: &str| {
            scorer.evaluate_valid_traffic(
                &caller("s", true),
                &get(path),
                &env,
                enforce,
                Some(i as f64 * 0.02),
            )
        };
        run(0, "/a");
        run(1, "/b");
        let timing = run(2, "/c");
        assert_eq!(
            timing.triggered_signals,
            [("machine_tempo_burst", 35), ("oversized_request_burst", 0)]
        );
        assert_eq!(timing.score, 35);
        assert!(!timing.shunted && !timing.would_shunt);
        let combined = run(3, "/d");
        assert_eq!(
            combined.triggered_signals,
            [
                ("valid_cred_resource_fanout", 40),
                ("valid_cred_route_fanout", 0)
            ]
        );
        assert_eq!(combined.score, 75);
        assert_eq!(combined.shunted, enforce);
        assert!(combined.would_shunt);
        assert_eq!(
            scorer.get_score("s", Some(1.0)),
            if enforce { 75 } else { 0 }
        );
        assert_eq!(scorer.shadow_score("s", Some(1.0)), 75);
        assert_eq!(scorer.shadow_score("s", Some(32.0)), 0);
        assert!(scorer.would_shunt("s", Some(32.0)));
        assert!(!scorer.would_shunt("s", Some(901.0)));
    }
}

#[test]
fn active_group_maximum_expires_per_event_and_merges_across_ledgers() {
    let mut scorer = BehavioralScorer::new();
    let strong = Points::envelope("llm_cadence_chain", 40, true);
    let weak = Points::envelope("write_without_dwell", 35, true);
    assert_eq!(scorer.record_points("a", Some(strong), false, 0.0), 40);
    assert_eq!(scorer.record_points("a", Some(weak), true, 5.0), 35);
    assert_eq!(scorer.shadow_score("a", Some(30.0)), 40);
    assert_eq!(scorer.shadow_score("a", Some(30.1)), 35);
    assert_eq!(scorer.shadow_score("a", Some(35.1)), 0);
    assert!(!scorer.would_shunt("a", Some(36.0)));
    assert_eq!(scorer.record_points("b", Some(weak), true, 0.0), 35);
    assert_eq!(scorer.record_points("b", Some(strong), true, 1.0), 40);
    assert_eq!(scorer.get_score("b", Some(30.1)), 40);
    assert_eq!(
        scorer.record_signal("b", "error_oracle_burst", 25, true, Some(30.2)),
        65
    );
    assert!(scorer.is_shunted("b", Some(30.2)));
}

#[test]
fn grouping_is_opt_in_and_does_not_cap_independent_rules() {
    let env = BehavioralEnvelope {
        cadence_burst_count: 4,
        ..burst_dwell_envelope()
    };
    let mut scorer = BehavioralScorer::new();
    for i in 0..4 {
        scorer.evaluate_valid_traffic(
            &caller("old", true),
            &get(&format!("/orders/{i}")),
            &env,
            true,
            Some(i as f64 * 0.01),
        );
    }
    assert_eq!(scorer.get_score("old", Some(1.0)), 70);
    for name in [
        "non_console_client",
        "abnormal_write_ratio",
        "long_horizon_resource_budget",
        "long_horizon_request_budget",
        "long_horizon_row_budget",
    ] {
        assert_eq!(
            Points::envelope(name, 35, true)
                .combine(Points::envelope("machine_tempo_burst", 35, true))
                .total(),
            70
        );
    }
}

#[test]
fn template_reads_ignore_retries_queries_writes_and_other_templates() {
    let env = BehavioralEnvelope {
        group_correlated_signals: true,
        max_distinct_reads_per_template: 2,
        max_distinct_resources: 0,
        ..fanout_envelope()
    };
    let mut scorer = BehavioralScorer::new();
    let mut run = |time, method: &str, path: &str| {
        let query = [("page".into(), format!("{time}"))];
        scorer.evaluate_valid_traffic(
            &caller("s", true),
            &TrafficStep {
                method,
                query_params: &query,
                ..get(path)
            },
            &env,
            true,
            Some(time),
        )
    };
    for (time, method, path) in [
        (0.0, "GET", "/orders/1"),
        (2.0, "GET", "/orders/2"),
        (3.0, "GET", "/orders/2/"),
        (4.0, "POST", "/orders/3"),
        (5.0, "GET", "/tickets/3"),
        (10.1, "GET", "/orders/3"),
    ] {
        assert!(run(time, method, path).triggered_signals.is_empty());
    }
    let verdict = run(12.0, "GET", "/orders/4");
    assert_eq!(verdict.triggered_signals, [("read_template_fanout", 40)]);
    assert!(!verdict.shunted);
    assert!(run(12.1, "GET", "/orders/5").triggered_signals.is_empty());
}

#[test]
fn grouped_score_is_bounded_and_preserves_independent_points_at_capacity() {
    let mut scorer = BehavioralScorer::new();
    for i in 0..MAX_EVENTS_PER_SESSION * 2 {
        let name = if i % 2 == 0 {
            "machine_tempo_burst"
        } else {
            "write_without_dwell"
        };
        assert_eq!(
            scorer.record_points("s", Some(Points::envelope(name, 35, true)), true, 1.0),
            35
        );
    }
    assert_eq!(
        scorer.record_signal("s", SUSTAINED_ENUMERATION, 25, true, Some(2.0)),
        60
    );
    assert_eq!(scorer.signals["s"].len(), MAX_EVENTS_PER_SESSION);
    assert!(scorer.signals["s"].back().unwrap().1.reviewed);
    assert_eq!(scorer.get_score("s", Some(32.1)), 0);
}

/// Three distinct failing payloads, then three distinct resources: an
/// error-oracle burst (25) and, seconds later, a resource fan-out (40).
/// Returns whether the session was flagged after each step.
fn errors_then_fanout(scorer: &mut BehavioralScorer, s: &str, enforce: bool) -> Vec<bool> {
    let env = fanout_envelope();
    let mut flagged = Vec::new();
    for i in 0..6 {
        let t = 1000.0 + f64::from(i) * 2.0;
        if i < 3 {
            let sig = format!("payload-{i}");
            if enforce {
                scorer.record_response(s, "/api/login", 500, &sig, false, Some(t));
            } else {
                let v = scorer.observe_response(s, "/api/login", 500, &sig, false, Some(t));
                assert!(!v.shunted);
            }
        } else {
            let path = format!("/api/v1/orders/{i}");
            let v = scorer.evaluate_valid_traffic(
                &caller(s, false),
                &get(&path),
                &env,
                enforce,
                Some(t),
            );
            assert_eq!(v.shunted, enforce && v.would_shunt);
        }
        flagged.push(if enforce {
            scorer.is_shunted(s, Some(t))
        } else {
            scorer.would_shunt(s, Some(t))
        });
    }
    flagged
}

#[test]
fn signals_seconds_apart_flag_the_session_in_both_modes() {
    let mut enforcing = BehavioralScorer::new();
    let mut observing = BehavioralScorer::new();
    let enforced = errors_then_fanout(&mut enforcing, "s", true);
    let observed = errors_then_fanout(&mut observing, "s", false);

    assert_eq!(enforced, [false, false, false, false, false, true]);
    assert_eq!(observed, enforced, "observing must flag at the same step");
    assert_eq!(enforcing.get_score("s", Some(1010.0)), 65);
    assert_eq!(observing.shadow_score("s", Some(1010.0)), 65);
}

#[test]
fn observing_never_changes_the_real_score_or_shunt() {
    let mut scorer = BehavioralScorer::new();
    let s = "observed";
    let flagged = errors_then_fanout(&mut scorer, s, false);
    assert_eq!(flagged.last(), Some(&true));
    scorer.record_shadow_signal(s, "probe", 500, false, Some(1010.0));
    scorer.force_shadow_shunt(s, Some(1010.0));

    assert!(scorer.would_shunt(s, Some(1011.0)));
    assert_eq!(scorer.active_shadow_shunt_count(Some(1011.0)), 1);
    assert_eq!(scorer.get_score(s, Some(1011.0)), 0);
    assert!(!scorer.is_shunted(s, Some(1011.0)));
    assert_eq!(scorer.active_shunt_count(Some(1011.0)), 0);
    assert!(
        scorer.signals.get(s).is_none_or(VecDeque::is_empty),
        "nothing observed may reach the real ledger"
    );
    assert!(!scorer.shunted_until.contains_key(s));
}

#[test]
fn a_shadow_shunt_lasts_the_shunt_ttl_like_a_real_one() {
    let mut scorer = BehavioralScorer::new();
    scorer.record_shadow_signal("s", "probe", 30, false, Some(1000.0));
    assert!(!scorer.would_shunt("s", Some(1005.0)));
    assert_eq!(
        scorer.record_shadow_signal("s", "probe", 30, false, Some(1010.0)),
        60
    );
    assert!(scorer.would_shunt("s", Some(1010.0)));
    // The score leaves the window long before the shunt lapses.
    assert_eq!(scorer.shadow_score("s", Some(1041.0)), 0);
    assert!(scorer.would_shunt("s", Some(1800.0)));
    assert!(!scorer.would_shunt("s", Some(1910.0)));
    assert_eq!(scorer.active_shadow_shunt_count(Some(1910.0)), 0);
}

#[test]
fn the_shadow_score_builds_on_the_real_one() {
    let mut scorer = BehavioralScorer::new();
    scorer.record_signal("s", "probe", 40, false, Some(1000.0));
    assert_eq!(scorer.shadow_score("s", Some(1001.0)), 40);
    assert_eq!(
        scorer.record_shadow_signal("s", "probe", 25, false, Some(1002.0)),
        65
    );
    assert!(scorer.would_shunt("s", Some(1002.0)));
    assert_eq!(scorer.get_score("s", Some(1002.0)), 40);
    assert!(!scorer.is_shunted("s", Some(1002.0)));

    // A really shunted session is one enforcement would divert.
    scorer.force_shunt("real", Some(1000.0));
    assert!(scorer.would_shunt("real", Some(1001.0)));
    assert_eq!(scorer.active_shadow_shunt_count(Some(1001.0)), 1);
}

#[test]
fn error_driven_signals_are_counted_when_observing() {
    let mut scorer = BehavioralScorer::new();
    let hostile = "sweeper";
    let friendly = "lossy-friendly";
    let mut fired = Vec::new();
    for i in 0..18 {
        let t = 2000.0 + f64::from(i) * 0.2;
        let path = format!("/admin/{i}");
        let v = scorer.observe_response(hostile, &path, 404, "sig", false, Some(t));
        fired.extend(v.triggered_signals);
        let v = scorer.observe_response(friendly, &path, 404, "sig", true, Some(t));
        assert!(v.triggered_signals.is_empty() && !v.would_shunt);
    }
    // Three sweeps of six 404s each: 3 x 20 reaches the threshold.
    assert_eq!(fired, [("route_sweep", 20); 3]);
    assert_eq!(scorer.shadow_score(hostile, Some(2004.0)), 60);
    assert!(scorer.would_shunt(hostile, Some(2004.0)));
    assert_eq!(scorer.get_score(hostile, Some(2004.0)), 0);
    assert!(!scorer.is_shunted(hostile, Some(2004.0)));
    // The friendly exemption holds on the shadow path too.
    assert_eq!(scorer.shadow_score(friendly, Some(2004.0)), 0);
    assert!(!scorer.would_shunt(friendly, Some(2004.0)));

    // Distinct failing payloads score an error-oracle burst.
    let prober = "prober";
    for i in 0..3 {
        let sig = format!("payload-{i}");
        scorer.observe_response(prober, "/login", 500, &sig, false, Some(2100.0));
    }
    assert_eq!(scorer.shadow_score(prober, Some(2100.0)), 25);
}

#[test]
fn a_report_only_charge_changes_nothing() {
    let mut scorer = BehavioralScorer::new();
    let score = scorer.charge("s", "probe", 60, false, true, Charge::ReportOnly, 1000.0);
    assert_eq!(score, 60);
    assert_eq!(scorer.shadow_score("s", Some(1000.0)), 0);
    assert!(!scorer.would_shunt("s", Some(1000.0)));
}

#[test]
fn an_observed_workflow_violation_is_a_shadow_shunt() {
    let (policy, _) = workflow_policy(0);
    let mut scorer = BehavioralScorer::new();
    let (missing, score) = scorer
        .check_workflow_prerequisite(
            &caller("cold", false),
            "/api/v1/plc/actuate",
            &policy,
            false,
            Some(1000.0),
        )
        .expect("cold actuation is a violation");
    assert_eq!(missing, ["/api/v1/plc/status"]);
    assert_eq!(score, 60);
    assert!(scorer.would_shunt("cold", Some(1001.0)));
    assert_eq!(scorer.get_score("cold", Some(1001.0)), 0);
    assert!(!scorer.is_shunted("cold", Some(1001.0)));
}

/// A 30 s envelope whose actuate route needs a status read first.
fn workflow_policy(lookback: u64) -> (PolicyConfig, BehavioralEnvelope) {
    let mut wf = HashMap::new();
    wf.insert(
        "/api/v1/plc/actuate".to_string(),
        vec!["/api/v1/plc/status".to_string()],
    );
    let env = BehavioralEnvelope {
        enabled: true,
        window_seconds: 30,
        workflow_prerequisites: wf,
        workflow_lookback_seconds: lookback,
        min_machine_cadence_ms: 0,
        llm_chain_min_ms: 0,
        ..BehavioralEnvelope::default()
    };
    let mut policy = crate::testing::sample_policy();
    policy.behavioral_envelope = Some(env.clone());
    (policy, env)
}

/// Read the status at t=0, then ask to actuate `after` seconds later.
/// True when that is a workflow violation.
fn actuate_after_reading(lookback: u64, after: f64) -> bool {
    let (policy, env) = workflow_policy(lookback);
    let mut scorer = BehavioralScorer::new();
    let who = caller("operator", true);
    scorer.evaluate_valid_traffic(&who, &get("/api/v1/plc/status"), &env, true, Some(5000.0));
    // Unrelated activity in between must not push the read out.
    let _ = scorer.evaluate_valid_traffic(
        &who,
        &get("/api/v1/plc/overview"),
        &env,
        true,
        Some(5000.0 + after - 1.0),
    );
    scorer
        .check_workflow_prerequisite(
            &who,
            "/api/v1/plc/actuate",
            &policy,
            true,
            Some(5000.0 + after),
        )
        .is_some()
}

#[test]
fn without_a_lookback_a_prerequisite_must_be_inside_the_window() {
    assert!(!actuate_after_reading(0, 20.0));
    assert!(actuate_after_reading(0, 40.0));

    let (_, env) = workflow_policy(0);
    let mut scorer = BehavioralScorer::new();
    let who = caller("operator", true);
    scorer.evaluate_valid_traffic(&who, &get("/api/v1/plc/status"), &env, true, Some(1.0));
    assert!(
        scorer.workflow_visits.is_empty(),
        "no visits are kept while no lookback is set"
    );
}

#[test]
fn a_lookback_accepts_an_older_prerequisite_up_to_its_own_limit() {
    assert!(!actuate_after_reading(120, 20.0));
    assert!(
        !actuate_after_reading(120, 40.0),
        "older than the window but inside the lookback"
    );
    assert!(!actuate_after_reading(120, 120.0));
    assert!(actuate_after_reading(120, 121.0), "older than the lookback");
}

#[test]
fn a_lookback_matches_by_prefix_and_template_like_the_window_does() {
    let mut wf = HashMap::new();
    wf.insert(
        "/api/v1/missions/assign".to_string(),
        vec![
            "/api/v1/briefings".to_string(),
            "/api/v1/missions/{id}".to_string(),
        ],
    );
    let env = BehavioralEnvelope {
        enabled: true,
        workflow_prerequisites: wf,
        workflow_lookback_seconds: 300,
        min_machine_cadence_ms: 0,
        llm_chain_min_ms: 0,
        ..BehavioralEnvelope::default()
    };
    let mut policy = crate::testing::sample_policy();
    policy.behavioral_envelope = Some(env.clone());

    for (session, read) in [
        ("by-prefix", "/api/v1/briefings/today"),
        ("by-template", "/api/v1/missions/17"),
    ] {
        let mut scorer = BehavioralScorer::new();
        let who = caller(session, true);
        scorer.evaluate_valid_traffic(&who, &get(read), &env, true, Some(100.0));
        let violation = scorer.check_workflow_prerequisite(
            &who,
            "/api/v1/missions/assign",
            &policy,
            true,
            Some(200.0),
        );
        assert!(violation.is_none(), "{read} must satisfy the prerequisite");
    }
}

#[test]
fn workflow_visits_stay_bounded_and_are_pruned() {
    let (_, env) = workflow_policy(600);
    let mut scorer = BehavioralScorer::new();
    let who = caller("wanderer", true);
    for i in 0..(MAX_WORKFLOW_VISITS_PER_SESSION * 3) {
        let path = format!("/api/v1/pages/p{i}");
        let t = 100.0 + i as f64 * 0.5;
        scorer.evaluate_valid_traffic(&who, &get(&path), &env, false, Some(t));
        // Polling one route costs one slot however often it is read.
        scorer.evaluate_valid_traffic(&who, &get("/api/v1/feed"), &env, false, Some(t));
    }
    let visits = &scorer.workflow_visits["wanderer"];
    assert_eq!(visits.len(), MAX_WORKFLOW_VISITS_PER_SESSION);
    assert_eq!(
        visits
            .iter()
            .filter(|v| v.canon_path_lower == "/api/v1/feed")
            .count(),
        1
    );

    // A visit older than the lookback is dropped on the next step.
    scorer.evaluate_valid_traffic(&who, &get("/api/v1/feed"), &env, false, Some(5000.0));
    assert_eq!(scorer.workflow_visits["wanderer"].len(), 1);

    // Stale sessions are evicted once the session cap is reached.
    for i in 0..MAX_TRACKED_SESSIONS {
        scorer.workflow_visits.insert(
            format!("stale-{i}"),
            VecDeque::from([WorkflowVisit {
                ts: 0.0,
                canon_path_lower: "/x".to_string(),
                route_template_lower: "/x".to_string(),
            }]),
        );
    }
    scorer.prune_stale_sessions_if_needed(5001.0);
    assert_eq!(scorer.workflow_visits.len(), 1);
}

#[test]
fn shadow_ledger_stays_bounded() {
    let mut scorer = BehavioralScorer::new();
    for _ in 0..(MAX_EVENTS_PER_SESSION * 4) {
        scorer.record_shadow_signal("flood", "probe", 1, true, Some(1000.0));
    }
    assert_eq!(scorer.shadow_signals["flood"].len(), MAX_EVENTS_PER_SESSION);
    assert_eq!(
        scorer.shadow_score("flood", Some(1000.0)),
        (MAX_EVENTS_PER_SESSION * 4) as i32
    );

    for i in 0..(MAX_TRACKED_SESSIONS + 10) {
        let session = format!("spray-{i}");
        scorer.record_shadow_signal(&session, "probe", 100, false, Some(2000.0 + i as f64));
    }
    assert!(scorer.shadow_signals.len() <= MAX_TRACKED_SESSIONS);
    assert!(scorer.shadow_shunted_until.len() <= MAX_TRACKED_SESSIONS);
    assert!(scorer.signals.is_empty() && scorer.shunted_until.is_empty());
}

/// Envelope in which only `non_console_client` can fire.
fn console_envelope() -> BehavioralEnvelope {
    BehavioralEnvelope {
        enabled: true,
        max_distinct_resources: 0,
        max_distinct_routes: 0,
        cadence_burst_count: 0,
        min_requests_for_write_ratio: 0,
        llm_chain_min_routes: 0,
        console_only_roles: vec!["dispatcher".to_string()],
        ..BehavioralEnvelope::default()
    }
}

fn principal(role: &str, principal_type: &str) -> PolicyPrincipal {
    PolicyPrincipal {
        principal_id: "P-1".to_string(),
        role: role.to_string(),
        principal_type: principal_type.to_string(),
        ..PolicyPrincipal::default()
    }
}

/// The signals one read fires for `principal` on a client of `class`.
fn console_signals(
    envelope: &BehavioralEnvelope,
    principal: Option<&PolicyPrincipal>,
    class: ClientClass,
) -> Vec<(&'static str, i32)> {
    let actor_class = principal.map_or("human", |p| p.actor_class());
    BehavioralScorer::new()
        .evaluate_valid_traffic_for_client(
            &Caller {
                session_hash: "console",
                principal,
                actor_class,
                is_verified_friendly: principal.is_some(),
            },
            &get("/api/dispatch/board"),
            class,
            envelope,
            true,
            Some(1000.0),
        )
        .triggered_signals
}

#[test]
fn a_console_only_role_on_a_non_browser_client_scores() {
    let envelope = console_envelope();
    let dispatcher = principal("Dispatcher", "human");
    assert_eq!(
        console_signals(&envelope, Some(&dispatcher), ClientClass::NonBrowser),
        [("non_console_client", 35)]
    );
    let mut costly = console_envelope();
    costly.non_console_client_score = 50;
    assert_eq!(
        console_signals(&costly, Some(&dispatcher), ClientClass::NonBrowser),
        [("non_console_client", 50)]
    );
}

#[test]
fn non_console_client_needs_the_role_the_class_and_a_non_agent() {
    let envelope = console_envelope();
    let dispatcher = principal("dispatcher", "human");
    for class in [ClientClass::Browser, ClientClass::Unknown] {
        assert!(
            console_signals(&envelope, Some(&dispatcher), class).is_empty(),
            "{class:?} must not score"
        );
    }
    // Another role, no role, and no principal at all.
    for other in [principal("integrator", "human"), principal("", "human")] {
        assert!(console_signals(&envelope, Some(&other), ClientClass::NonBrowser).is_empty());
    }
    assert!(console_signals(&envelope, None, ClientClass::NonBrowser).is_empty());
    // An authorized agent is expected not to be a browser.
    let agent = principal("dispatcher", "agent");
    assert!(console_signals(&envelope, Some(&agent), ClientClass::NonBrowser).is_empty());
    // Off: no role listed, or no score.
    let mut off = console_envelope();
    off.console_only_roles.clear();
    assert!(console_signals(&off, Some(&dispatcher), ClientClass::NonBrowser).is_empty());
    let mut free = console_envelope();
    free.non_console_client_score = 0;
    assert!(console_signals(&free, Some(&dispatcher), ClientClass::NonBrowser).is_empty());
    // The older entry point knows no client class, so it never scores it.
    let verdict = BehavioralScorer::new().evaluate_valid_traffic(
        &Caller {
            session_hash: "console",
            principal: Some(&dispatcher),
            actor_class: "human",
            is_verified_friendly: true,
        },
        &get("/api/dispatch/board"),
        &envelope,
        true,
        Some(1000.0),
    );
    assert!(verdict.triggered_signals.is_empty());
}

#[test]
fn non_console_client_fires_once_per_window_in_either_ledger() {
    let envelope = console_envelope();
    let dispatcher = principal("dispatcher", "human");
    for enforce in [true, false] {
        let mut scorer = BehavioralScorer::new();
        let mut fired = Vec::new();
        for at in [0.0, 1.0, 2.0, 40.0] {
            let verdict = scorer.evaluate_valid_traffic_for_client(
                &Caller {
                    session_hash: "console",
                    principal: Some(&dispatcher),
                    actor_class: "human",
                    is_verified_friendly: true,
                },
                &get("/api/dispatch/board"),
                ClientClass::NonBrowser,
                &envelope,
                enforce,
                Some(1000.0 + at),
            );
            fired.push(verdict.triggered_signals.len());
        }
        assert_eq!(fired, [1, 0, 0, 1], "once per window (enforce={enforce})");
        let real = scorer.get_score("console", Some(1002.0));
        let shadow = scorer.shadow_score("console", Some(1002.0));
        if enforce {
            assert_eq!((real, shadow), (35, 35));
        } else {
            assert_eq!(
                (real, shadow),
                (0, 35),
                "observing charges the shadow ledger"
            );
        }
    }
}

fn step_up_envelope() -> BehavioralEnvelope {
    BehavioralEnvelope {
        enabled: true,
        step_up_threshold: 30,
        step_up_ttl_seconds: 300,
        ..BehavioralEnvelope::default()
    }
}

#[test]
fn a_step_up_is_due_between_the_threshold_and_a_shunt() {
    let env = step_up_envelope();
    let mut scorer = BehavioralScorer::new();
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1000.0)),
        None
    );
    scorer.record_signal("s", "probe", 29, true, Some(1000.0));
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1000.0)),
        None
    );
    scorer.record_signal("s", "probe", 1, true, Some(1000.0));
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1000.0)),
        Some(30)
    );
    // The score leaves the window and the step-up with it.
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1031.0)),
        None
    );
    // A shunted session is diverted, not challenged.
    scorer.record_signal("s", "probe", 60, true, Some(1040.0));
    assert!(scorer.is_shunted("s", Some(1040.0)));
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1040.0)),
        None
    );

    let mut off = step_up_envelope();
    off.step_up_threshold = 0;
    let mut disabled = step_up_envelope();
    disabled.enabled = false;
    let mut scorer = BehavioralScorer::new();
    scorer.record_signal("s", "probe", 40, true, Some(1000.0));
    assert_eq!(
        scorer.step_up_due("s", &off, true, false, Some(1000.0)),
        None
    );
    assert_eq!(
        scorer.step_up_due("s", &disabled, true, false, Some(1000.0)),
        None
    );
}

#[test]
fn observing_judges_a_step_up_on_the_shadow_ledger() {
    let env = step_up_envelope();
    let mut scorer = BehavioralScorer::new();
    scorer.record_shadow_signal("s", "probe", 40, true, Some(1000.0));
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1000.0)),
        None
    );
    assert_eq!(
        scorer.step_up_due("s", &env, false, false, Some(1000.0)),
        Some(40)
    );
    assert_eq!(scorer.get_score("s", Some(1000.0)), 0);
    // A session enforcing would have shunted would be diverted instead.
    scorer.record_shadow_signal("s", "probe", 40, true, Some(1001.0));
    assert!(scorer.would_shunt("s", Some(1001.0)));
    assert_eq!(
        scorer.step_up_due("s", &env, false, false, Some(1001.0)),
        None
    );
}

fn proof(iat: u64, challenge: Option<&str>) -> StepUpProof {
    StepUpProof {
        sub: "p".to_string(),
        iat,
        exp: iat + 60,
        acr: None,
        challenge: challenge.map(str::to_string),
        action: None,
    }
}

/// Resolve a due write for session `s` on the real ledger.
fn resolve(
    scorer: &mut BehavioralScorer,
    now: f64,
    action: Option<&str>,
    proof: Option<&StepUpProof>,
) -> StepUpResolution {
    scorer.resolve_step_up(StepUpAttempt {
        session_hash: "s",
        envelope: &step_up_envelope(),
        enforce: true,
        now,
        action,
        proof,
        issue: true,
    })
}

fn challenge_of(resolution: StepUpResolution) -> String {
    match resolution {
        StepUpResolution::Held {
            challenge: Some(id),
        } => id,
        other => panic!("expected a challenge, got {other:?}"),
    }
}

const HELD: StepUpResolution = StepUpResolution::Held { challenge: None };

#[test]
fn a_presence_proof_covers_the_ttl_and_leaves_the_score_alone() {
    let env = step_up_envelope();
    let mut scorer = BehavioralScorer::new();
    scorer.record_signal("s", "probe", 40, true, Some(1000.0));
    assert_eq!(resolve(&mut scorer, 1000.0, None, None), HELD);
    assert_eq!(
        resolve(&mut scorer, 1000.0, None, Some(&proof(1000, None))),
        StepUpResolution::Passed
    );
    assert_eq!(scorer.get_score("s", Some(1000.0)), 40);
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1000.0)),
        None
    );
    assert_eq!(
        scorer.step_up_due("other", &env, true, false, Some(1000.0)),
        None
    );
    // The shadow ledger saw no proof.
    assert_eq!(
        scorer.step_up_due("s", &env, false, false, Some(1000.0)),
        Some(40)
    );

    // Still suspicious just inside the TTL: covered. At the TTL: asked again.
    scorer.record_signal("s", "probe", 40, true, Some(1299.0));
    assert!(scorer.has_user_presence("s", 300, Some(1299.0)));
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1299.0)),
        None
    );
    assert!(!scorer.has_user_presence("s", 300, Some(1300.0)));
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1300.0)),
        Some(40)
    );
    // A TTL beyond the cap is read as the cap.
    assert!(!scorer.has_user_presence(
        "s",
        u64::MAX,
        Some(1000.0 + MAX_STEP_UP_TTL_SECONDS as f64)
    ));
}

#[test]
fn the_grace_window_never_covers_a_high_impact_write() {
    let env = step_up_envelope();
    let mut scorer = BehavioralScorer::new();
    scorer.record_signal("s", "probe", 40, true, Some(1000.0));
    resolve(&mut scorer, 1000.0, None, Some(&proof(1000, None)));
    assert_eq!(
        scorer.step_up_due("s", &env, true, false, Some(1001.0)),
        None
    );
    assert_eq!(
        scorer.step_up_due("s", &env, true, true, Some(1001.0)),
        Some(40)
    );
}

#[test]
fn the_grace_window_runs_from_the_proof_iat_so_a_replay_adds_nothing() {
    let mut scorer = BehavioralScorer::new();
    let shown = proof(1000, None);
    resolve(&mut scorer, 1010.0, None, Some(&shown));
    resolve(&mut scorer, 1050.0, None, Some(&shown));
    assert!(scorer.has_user_presence("s", 300, Some(1299.0)));
    assert!(!scorer.has_user_presence("s", 300, Some(1300.0)));
    // A proof dated ahead of the clock counts from now, not from later.
    let mut scorer = BehavioralScorer::new();
    resolve(&mut scorer, 1000.0, None, Some(&proof(1030, None)));
    assert!(!scorer.has_user_presence("s", 300, Some(1300.0)));
}

#[test]
fn a_challenge_is_answered_once_by_a_proof_that_names_it() {
    let mut scorer = BehavioralScorer::new();
    let id = challenge_of(resolve(&mut scorer, 1000.0, Some("act-a"), None));
    assert_eq!(id.len(), 64);
    // Asking again for the same action returns the same challenge.
    assert_eq!(
        challenge_of(resolve(&mut scorer, 1005.0, Some("act-a"), None)),
        id
    );
    // A proof that names nothing, or another challenge, does not answer it.
    for wrong in [proof(1005, None), proof(1005, Some("someone-else"))] {
        assert_eq!(
            challenge_of(resolve(&mut scorer, 1005.0, Some("act-a"), Some(&wrong))),
            id
        );
    }
    // Nor does this challenge answer for another action.
    let bound = proof(1005, Some(&id));
    let other = challenge_of(resolve(&mut scorer, 1006.0, Some("act-b"), Some(&bound)));
    assert_ne!(other, id);

    assert_eq!(
        resolve(&mut scorer, 1007.0, Some("act-a"), Some(&bound)),
        StepUpResolution::Passed
    );
    // Shown again it finds nothing to answer: a new challenge.
    let again = challenge_of(resolve(&mut scorer, 1008.0, Some("act-a"), Some(&bound)));
    assert_ne!(again, id);
    // And once spent it does not open the low-impact window either.
    assert_eq!(resolve(&mut scorer, 1008.0, None, Some(&bound)), HELD);
    // Its first use did: the person was there.
    assert!(scorer.has_user_presence("s", 300, Some(1008.0)));
}

#[test]
fn a_challenge_expires_and_none_is_issued_to_a_caller_that_cannot_be_prompted() {
    let mut scorer = BehavioralScorer::new();
    let id = challenge_of(resolve(&mut scorer, 1000.0, Some("act-a"), None));
    // 120 seconds of proof lifetime plus 30 of slack.
    let late = proof(1149, Some(&id));
    assert_ne!(
        challenge_of(resolve(&mut scorer, 1150.0, Some("act-a"), Some(&late))),
        id,
        "the old challenge is gone, so a new one is issued"
    );

    let mut scorer = BehavioralScorer::new();
    let unprompted = scorer.resolve_step_up(StepUpAttempt {
        session_hash: "s",
        envelope: &step_up_envelope(),
        enforce: true,
        now: 1000.0,
        action: Some("act-a"),
        proof: None,
        issue: false,
    });
    assert_eq!(unprompted, HELD);
    assert!(scorer.step_up.sessions.is_empty(), "and nothing is kept");
    assert_eq!(resolve(&mut scorer, 1000.0, None, None), HELD);
    assert!(scorer.step_up.sessions.is_empty());
}

#[test]
fn the_shadow_ledger_keeps_its_own_proofs_and_challenges() {
    let env = step_up_envelope();
    let mut scorer = BehavioralScorer::new();
    let observed = |scorer: &mut BehavioralScorer, action, proof| {
        scorer.resolve_step_up(StepUpAttempt {
            session_hash: "s",
            envelope: &env,
            enforce: false,
            now: 1000.0,
            action,
            proof,
            issue: true,
        })
    };
    let id = challenge_of(observed(&mut scorer, Some("act-a"), None));
    let bound = proof(1000, Some(&id));
    // The real ledger never issued a challenge for it, so there the
    // proof answers nothing: the write is held.
    assert!(matches!(
        resolve(&mut scorer, 1000.0, Some("act-a"), Some(&bound)),
        StepUpResolution::Held { challenge: Some(_) }
    ));
    assert_eq!(
        observed(&mut scorer, Some("act-a"), Some(&bound)),
        StepUpResolution::Passed
    );
    assert!(!scorer.has_user_presence("s", 300, Some(1000.0)));
    assert!(scorer.shadow_step_up.has_presence("s", 300, 1000.0));
}

#[test]
fn pending_challenges_are_bounded_per_session() {
    let mut scorer = BehavioralScorer::new();
    let first = challenge_of(resolve(&mut scorer, 1000.0, Some("act-0"), None));
    for i in 1..=(MAX_PENDING_STEP_UP_CHALLENGES * 3) {
        let action = format!("act-{i}");
        challenge_of(resolve(&mut scorer, 1000.0, Some(&action), None));
    }
    let state = &scorer.step_up.sessions["s"];
    assert_eq!(state.pending.len(), MAX_PENDING_STEP_UP_CHALLENGES);
    // The oldest went first, so its proof no longer answers.
    assert_ne!(
        challenge_of(resolve(
            &mut scorer,
            1000.0,
            Some("act-0"),
            Some(&proof(1000, Some(&first)))
        )),
        first
    );
    // Answered challenges are remembered under the same cap.
    for i in 0..(MAX_PENDING_STEP_UP_CHALLENGES * 3) {
        let action = format!("again-{i}");
        let id = challenge_of(resolve(&mut scorer, 1000.0, Some(&action), None));
        let bound = proof(1000, Some(&id));
        assert_eq!(
            resolve(&mut scorer, 1000.0, Some(&action), Some(&bound)),
            StepUpResolution::Passed
        );
    }
    let state = &scorer.step_up.sessions["s"];
    assert!(state.consumed.len() <= MAX_PENDING_STEP_UP_CHALLENGES);
    assert!(state.pending.len() <= MAX_PENDING_STEP_UP_CHALLENGES);
}

#[test]
fn step_up_records_stay_bounded_and_are_pruned() {
    let envelope = step_up_envelope();
    let ask = |scorer: &mut BehavioralScorer, session: &str, now: f64| {
        scorer.resolve_step_up(StepUpAttempt {
            session_hash: session,
            envelope: &envelope,
            enforce: true,
            now,
            action: Some("act"),
            proof: None,
            issue: true,
        })
    };
    let mut scorer = BehavioralScorer::new();
    for i in 0..(MAX_TRACKED_SESSIONS + 10) {
        let _ = ask(&mut scorer, &format!("spray-{i}"), 1000.0 + i as f64);
    }
    assert!(scorer.step_up.sessions.len() <= MAX_TRACKED_SESSIONS);
    // The newest records are the ones kept.
    let newest = format!("spray-{}", MAX_TRACKED_SESSIONS + 9);
    assert!(scorer.step_up.sessions.contains_key(&newest));

    // Records older than any TTL go when the map next fills.
    let mut scorer = BehavioralScorer::new();
    for i in 0..MAX_TRACKED_SESSIONS {
        let _ = ask(&mut scorer, &format!("old-{i}"), 1000.0);
    }
    let _ = ask(
        &mut scorer,
        "fresh",
        2000.0 + MAX_STEP_UP_TTL_SECONDS as f64,
    );
    assert_eq!(scorer.step_up.sessions.len(), 1);
}

#[test]
fn unknown_id_guessing_counts_distinct_paths_and_does_not_spare_a_verified_caller() {
    let mut scorer = BehavioralScorer::new();
    let miss = |scorer: &mut BehavioralScorer, session: &str, path: &str, t: f64| {
        scorer.record_response(session, path, 404, "sig", true, Some(t));
    };

    // Off by default: a verified caller's distinct 404s cost nothing.
    for i in 0..10 {
        miss(
            &mut scorer,
            "off",
            &format!("/m/{i}"),
            1000.0 + f64::from(i),
        );
    }
    assert!(!scorer.is_shunted("off", Some(1010.0)));

    scorer.unknown_id_threshold = 3;
    scorer.unknown_id_window = 300.0;
    // Retries of one missing path, however many, are one path.
    for i in 0..20 {
        miss(&mut scorer, "retry", "/m/1", 1000.0 + f64::from(i) * 20.0);
    }
    assert!(!scorer.is_shunted("retry", Some(1400.0)));
    // Three distinct paths are allowed; the fourth shunts, slowly paced or not.
    for (i, path) in ["/m/1", "/M/1", "/m/2", "/m/3"].iter().enumerate() {
        miss(&mut scorer, "walk", path, 1000.0 + i as f64 * 60.0);
    }
    assert!(!scorer.is_shunted("walk", Some(1181.0)));
    miss(&mut scorer, "walk", "/m/4", 1240.0);
    assert!(scorer.is_shunted("walk", Some(1241.0)));
    // Misses spread wider than the window never add up.
    for i in 0..6 {
        miss(
            &mut scorer,
            "sparse",
            &format!("/m/{i}"),
            1000.0 + f64::from(i) * 200.0,
        );
    }
    assert!(!scorer.is_shunted("sparse", Some(2001.0)));
    // Other statuses are not counted.
    for i in 0..6 {
        scorer.record_response("ok", &format!("/m/{i}"), 200, "sig", true, Some(1000.0));
    }
    assert!(!scorer.is_shunted("ok", Some(1001.0)));

    // Observed only, it flags the shadow ledger and leaves the real one alone.
    for i in 0..4 {
        scorer.observe_response("seen", &format!("/m/{i}"), 404, "sig", true, Some(1000.0));
    }
    assert!(scorer.would_shunt("seen", Some(1001.0)));
    assert!(!scorer.is_shunted("seen", Some(1001.0)));
}
