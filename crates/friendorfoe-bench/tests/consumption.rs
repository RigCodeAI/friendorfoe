use friendorfoe::engine::{Detail, Engine, Layer, Mode, RequestView, ResponseEvaluation};
use friendorfoe::testing::TestCrypto;
use friendorfoe_bench::replay::{replay_session, replay_shared, ReplayClock, ReplayOptions};
use friendorfoe_bench::report::{diff_expectations, expectation_lines, Scored, View};
use friendorfoe_bench::trace::parse_trace;
use friendorfoe_bench::{load_policy, policy_digest};
use std::sync::Arc;

const POLICY: &str = include_str!("../../../behavior-bench/analysis/response_consumption.json");
const TRACE: &str = include_str!("../../../behavior-bench/traces/consumption/responses.jsonl");

#[test]
fn shared_replay_pins_every_metric_and_follows_the_same_principal_across_credentials() {
    let policy = load_policy(POLICY).unwrap();
    let mut off = policy.clone();
    off.response_budgets.clear();
    let sessions = parse_trace(TRACE).unwrap();
    let mut pins = vec![];
    for view in View::ALL {
        let run = |p| {
            replay_shared(
                p,
                &sessions,
                view.layers,
                view.mode,
                ReplayOptions::default(),
            )
        };
        assert!(run(&off).iter().all(|o| !o.flagged));
        let outcomes = run(&policy);
        let mut scored = vec![];
        for (session, outcome) in sessions.iter().zip(outcomes) {
            assert_eq!(outcome.flagged, session.meta.label.is_positive());
            assert!(!outcome.diverted && !outcome.stepped_up);
            if session.meta.condition == "second-shift" {
                assert!(!replay_session(&policy, session, view.layers, view.mode).flagged);
                assert_eq!(outcome.first_flag, Some(1));
            }
            scored.push(Scored {
                meta: session.meta.clone(),
                outcome,
            });
        }
        pins.extend(
            expectation_lines(view, &scored)
                .into_iter()
                .map(|l| format!("shared/{l}")),
        );
    }
    assert!(diff_expectations(
        include_str!("../../../behavior-bench/expected/consumption.tsv"),
        &pins
    )
    .is_empty());
}

fn bundle(raw: &str) -> String {
    format!(
        r#"{{"sha256":"{}",{}"#,
        policy_digest(raw).unwrap(),
        &raw[1..]
    )
}

#[test]
fn response_budgets_round_trip_and_reject_invalid_rules_and_tampering() {
    let raw = load_policy(POLICY).unwrap().canonical_unsigned_json();
    let signed = bundle(&raw);
    assert_eq!(load_policy(&signed).unwrap().canonical_unsigned_json(), raw);
    assert!(load_policy(&signed.replace("max_bytes\":100", "max_bytes\":101")).is_err());
    for fields in [
        r#""max_bytes":-1"#,
        r#""min_remaining_bytes_for_write":1,"max_distinct_records":1,"record_id_paths":["id"]"#,
        r#""max_bytes":10,"min_remaining_bytes_for_write":11"#,
        r#""max_bytes":10,"min_remaining_bytes_for_write":1.5"#,
        r#""max_bytes":1.5"#,
        r#""max_bytes":0"#,
        r#""max_sensitive_values":1"#,
        r#""max_distinct_records":3"#,
        r#""max_bytes":1,"history_seconds":30"#,
        r#""max_coverage_percent":30,"record_id_paths":["id"]"#,
        r#""max_new_records":1,"record_id_paths":["items..id"]"#,
    ] {
        let raw = format!(
            r#"{{"policy_name":"test","response_budgets":[{{"name":"b","window_seconds":60,"routes":["/r"],{fields}}}]}}"#
        );
        assert!(load_policy(&bundle(&raw)).is_err());
    }
}

fn fixture() -> (Engine, Arc<ReplayClock>) {
    let clock = Arc::new(ReplayClock::default());
    let engine = Engine::with_clock(
        load_policy(POLICY).unwrap(),
        Arc::new(TestCrypto),
        clock.clone(),
    );
    (engine, clock)
}

fn exchange(
    engine: &Engine,
    mode: Mode,
    path: &str,
    status: u16,
    body: &[u8],
    size: u64,
) -> ResponseEvaluation {
    let headers = vec![("X-Client-Cert".into(), "CERT-FIRST-SHIFT".into())];
    let req = RequestView {
        method: "GET",
        path,
        query_params: &[],
        headers: &headers,
        body: &[],
        client_ip: "192.0.2.1",
    };
    let ctx = engine.begin(&req, None, mode);
    assert!(engine.screen(&ctx, &req).blocking.is_none());
    engine.evaluate_response_with_size(&ctx, &req, status, body, size)
}

#[test]
fn overlapping_windows_charge_atomically_and_recover_at_expiry() {
    let (engine, clock) = fixture();
    let send = |seconds: u64, size| {
        clock.set_ms(seconds * 1000);
        exchange(&engine, Mode::Enforce, "/files/123", 200, &[], size)
    };
    assert!(send(0, 90).blocking.is_none());
    assert!(send(60, 61).blocking.is_some());
    let usage = engine.response_usage("same-operator", "north", Mode::Enforce);
    assert_eq!(usage.len(), 1);
    assert_eq!(usage[0].budget, "long-downloads");
    assert_eq!(usage[0].usage.bytes, 90);
    assert!(send(60, 60).blocking.is_none());
    let result = send(61, 1);
    let finding = result.blocking.unwrap();
    assert_eq!(finding.layer, Layer::Consumption);
    assert_eq!(
        finding.detail,
        Detail::Consumption {
            budget: "long-downloads".into(),
            window_seconds: 3600,
            projected: 151,
            limit: 150
        }
    );
    assert!(result.rewritten_body.is_none() && result.injections.is_empty());
    assert!(send(3600, 90).blocking.is_none());
}

#[test]
fn observe_failures_and_egress_rejections_do_not_charge_enforcement() {
    let (engine, _) = fixture();
    let send =
        |mode, status, body: &[u8], size| exchange(&engine, mode, "/files/1", status, body, size);
    assert!(send(Mode::Observe, 200, &[], 100).shadow.is_empty());
    let observed = send(Mode::Observe, 200, &[], 1);
    assert!(observed.blocking.is_none());
    assert_eq!(observed.shadow[0].reason, "response_byte_budget");
    assert!(send(Mode::Enforce, 500, &[], 100).blocking.is_none());
    assert!(send(Mode::Enforce, 200, b"123456789", 1).blocking.is_none());
    assert_eq!(
        send(Mode::Enforce, 200, &[], 92).blocking.unwrap().reason,
        "response_byte_budget"
    );
    assert_eq!(
        engine.response_usage("same-operator", "north", Mode::Enforce)[0]
            .usage
            .bytes,
        9
    );
    assert_eq!(
        engine.response_usage("same-operator", "north", Mode::Observe)[0]
            .usage
            .bytes,
        100
    );
    let oversized = vec!["{}"; 21].join(",");
    let result = send(Mode::Enforce, 200, format!("[{oversized}]").as_bytes(), 100);
    assert_eq!(result.blocking.unwrap().layer, Layer::Egress);
    assert_eq!(
        engine.response_usage("same-operator", "north", Mode::Enforce)[0]
            .usage
            .bytes,
        9
    );
    engine.replace_policy(load_policy(POLICY).unwrap());
    assert!(engine
        .response_usage("same-operator", "north", Mode::Observe)
        .is_empty());
}

#[test]
fn write_floor_is_inclusive_scoped_and_never_charges_an_attempt() {
    use friendorfoe::engine::Layers;
    let mut policy = load_policy(POLICY).unwrap();
    let rule = &mut policy.response_budgets[0];
    rule.min_remaining_bytes_for_write = 50;
    rule.roles = vec!["operator".into()];
    let mut other = policy.principals["CERT-SECOND-SHIFT"].clone();
    other.role = "reporter".into();
    policy
        .principals
        .insert("different-role".into(), other.clone());
    other.role = "operator".into();
    other.scope = "south".into();
    policy.principals.insert("different-scope".into(), other);
    let clock = Arc::new(ReplayClock::default());
    let engine = Engine::with_clock(policy, Arc::new(TestCrypto), clock.clone());
    let screen = |method, path, cert: &str, mode, layers| {
        let headers = vec![("X-Client-Cert".into(), cert.into())];
        let req = RequestView {
            method,
            path,
            query_params: &[],
            headers: &headers,
            body: &[],
            client_ip: "192.0.2.2",
        };
        let ctx = engine.begin(&req, None, mode);
        engine.screen_layers(&ctx, &req, layers)
    };
    let write = || {
        screen(
            "POST",
            "/files/5",
            "CERT-SECOND-SHIFT",
            Mode::Enforce,
            Layers::ALL,
        )
    };
    assert!(exchange(&engine, Mode::Enforce, "/files/1", 200, &[], 50)
        .blocking
        .is_none());
    assert!(write().blocking.is_none());
    assert!(exchange(&engine, Mode::Enforce, "/files/2", 200, &[], 1)
        .blocking
        .is_none());
    for method in ["POST", "PUT", "patch", "DELETE"] {
        let hit = screen(
            method,
            "/files/5",
            "CERT-SECOND-SHIFT",
            Mode::Enforce,
            Layers::ALL,
        )
        .blocking
        .unwrap();
        assert_eq!(hit.reason, "write_insufficient_response_budget");
        assert_eq!(hit.layer, Layer::Consumption);
        assert_eq!(
            hit.detail,
            Detail::Consumption {
                budget: "downloads".into(),
                window_seconds: 60,
                projected: 101,
                limit: 100
            }
        );
    }
    for (method, path, cert) in [
        ("GET", "/files/5", "CERT-SECOND-SHIFT"),
        ("POST", "/updates", "CERT-SECOND-SHIFT"),
        ("POST", "/files/5", "CERT-FAMILIAR"),
        ("POST", "/files/5", "unknown"),
        ("POST", "/files/5", "different-role"),
        ("POST", "/files/5", "different-scope"),
    ] {
        assert!(screen(method, path, cert, Mode::Enforce, Layers::ALL)
            .blocking
            .is_none());
    }
    assert!(screen(
        "POST",
        "/files/5",
        "CERT-SECOND-SHIFT",
        Mode::Enforce,
        Layers::none()
    )
    .blocking
    .is_none());
    assert!(screen(
        "POST",
        "/files/5",
        "CERT-SECOND-SHIFT",
        Mode::Observe,
        Layers::ALL
    )
    .shadow
    .is_empty());
    assert_eq!(
        engine.response_usage("same-operator", "north", Mode::Enforce)[0]
            .usage
            .bytes,
        51
    );
    clock.set_ms(60_000);
    assert!(write().blocking.is_none());
}

#[test]
fn active_reservations_survive_the_window_and_only_one_clone_can_settle() {
    let mut policy = load_policy(POLICY).unwrap();
    policy.response_budgets[0].reserve_bytes = 100;
    let clock = Arc::new(ReplayClock::default());
    let engine = Engine::with_clock(policy, Arc::new(TestCrypto), clock.clone());
    let headers = vec![("X-Client-Cert".into(), "CERT-FIRST-SHIFT".into())];
    let req = RequestView {
        method: "GET",
        path: "/files/5",
        headers: &headers,
        body: b"",
        query_params: &[],
        client_ip: "",
    };
    let begin = || engine.begin(&req, None, Mode::Enforce);
    let ctx = begin();
    assert!(engine.screen(&ctx, &req).blocking.is_none());
    let copy = ctx.clone();
    clock.set_ms(120_000);
    assert_eq!(
        engine.screen(&begin(), &req).blocking.unwrap().reason,
        "response_budget_busy"
    );
    assert!(engine
        .evaluate_response(&ctx, &req, 200, b"abc")
        .blocking
        .is_none());
    assert_eq!(
        engine
            .evaluate_response(&copy, &req, 200, b"abc")
            .blocking
            .unwrap()
            .reason,
        "reservation_already_finished"
    );
    assert_eq!(
        engine.response_usage("same-operator", "north", Mode::Enforce)[0]
            .usage
            .bytes,
        3
    );
    assert_eq!(
        engine.screen(&begin(), &req).blocking.unwrap().reason,
        "response_byte_budget"
    );
    clock.set_ms(180_000);
    assert!(engine.screen(&begin(), &req).blocking.is_none());
}
