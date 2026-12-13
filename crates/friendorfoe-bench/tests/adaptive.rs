//! Controlled before/after replay and live baseline lifecycle checks.
use friendorfoe::adaptive::AdaptiveUsage;
use friendorfoe::engine::{Detail, Engine, Finding, Layer, Layers, Mode, RequestView};
use friendorfoe::testing::TestCrypto;
use friendorfoe_bench::replay::{replay_shared, ReplayClock, ReplayOptions};
use friendorfoe_bench::report::{diff_expectations, expectation_lines, Scored, View};
use friendorfoe_bench::trace::parse_trace;
use friendorfoe_bench::{load_policy, policy_digest};
use std::sync::Arc;

const POLICY: &str = include_str!("../../../behavior-bench/analysis/adaptive_baselines.json");
const TRACE: &str = include_str!("../../../behavior-bench/traces/adaptive/workloads.jsonl");
const OWNER: &str = "requests-changed";
const CERT: &str = "CERT-REQUESTS-CHANGED-TRAINING";
const ROTATED: &str = "CERT-REQUESTS-CHANGED-PROBE";
const GET: &str = "/requests/1";

#[test]
fn identical_probes_differ_only_by_history() {
    let sessions = parse_trace(TRACE).unwrap();
    let enabled = load_policy(POLICY).unwrap();
    let mut disabled = enabled.clone();
    disabled.adaptive_baselines = None;
    for pair in sessions.as_chunks::<4>().0 {
        let mut left = pair[1].requests.clone();
        let mut right = pair[3].requests.clone();
        for r in left.iter_mut().chain(&mut right) {
            r.session_id.clear();
        }
        assert_eq!(left, right);
    }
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
        assert!(run(&disabled).iter().all(|r| !r.flagged));
        let mut scored = vec![];
        for (session, outcome) in sessions.iter().zip(run(&enabled)) {
            assert_eq!(outcome.flagged, session.meta.label.is_positive());
            if outcome.flagged {
                assert!(outcome.first_flag.is_some_and(|n| n <= 3));
                assert!(outcome.signals.contains("adaptive_deviation"));
            }
            scored.push(Scored {
                meta: session.meta.clone(),
                outcome,
            });
        }
        pins.extend(
            expectation_lines(view, &scored)
                .into_iter()
                .map(|s| format!("shared/{s}")),
        );
    }
    assert!(diff_expectations(
        include_str!("../../../behavior-bench/expected/adaptive.tsv"),
        &pins
    )
    .is_empty());
}

fn seal(raw: &str) -> String {
    format!(
        r#"{{"sha256":"{}",{}"#,
        policy_digest(raw).unwrap(),
        &raw[1..]
    )
}

#[test]
fn sealed_rules_are_strict_and_legacy_digests_survive() {
    let raw = load_policy(POLICY).unwrap().canonical_unsigned_json();
    assert_eq!(
        load_policy(&seal(&raw)).unwrap().canonical_unsigned_json(),
        raw
    );
    assert!(load_policy(&seal(&raw).replace("operator", "reader")).is_err());
    let rule = r#"{"name":"api","routes":["/items/{id}"],"min_windows":3,"window_seconds":10,"history_seconds":60,"request_floor":2}"#;
    let valid = format!(r#"{{"policy_name":"test","adaptive_baselines":[{rule}]}}"#);
    assert!(load_policy(&seal(&valid)).is_ok());
    for (key, value) in [
        ("api", "bad name"),
        ("items/{id}", "items/*"),
        ("items/{id}", "../test"),
        ("min_windows", "typo"),
        ("min_windows\":3", "min_windows\":2"),
        ("min_windows\":3", "min_windows\":32"),
        ("history_seconds\":60", "history_seconds\":29"),
        ("request_floor\":2", "request_floor\":1.5"),
        ("request_floor\":2", "request_floor\":0"),
        ("request_floor\":2", "path_floor\":513"),
        ("request_floor\":2", "request_floor\":1,\"request_floor\":2"),
    ] {
        let invalid = valid.replace(key, value);
        assert_ne!(invalid, valid);
        assert!(load_policy(&seal(&invalid)).is_err());
    }
    let second = rule.replace("api", "other").replace("{id}", "specific");
    let overlap = format!(r#"{{"policy_name":"test","adaptive_baselines":[{rule},{second}]}}"#);
    assert!(load_policy(&seal(&overlap)).is_err());
    let old = load_policy(include_str!(
        "../../../behavior-bench/reference_policy.json"
    ))
    .unwrap();
    assert!(!old.canonical_unsigned_json().contains("adaptive_baselines"));
}

fn setup() -> (Arc<Engine>, Arc<ReplayClock>) {
    let clock = Arc::new(ReplayClock::default());
    (
        Arc::new(Engine::with_clock(
            load_policy(POLICY).unwrap(),
            Arc::new(TestCrypto),
            clock.clone(),
        )),
        clock,
    )
}

fn exchange(
    e: &Engine,
    cert: &str,
    path: &str,
    mode: Mode,
    status: u16,
    bytes: u64,
) -> Option<Finding> {
    let headers = vec![("X-Client-Cert".into(), cert.into())];
    let req = get(&headers, path);
    let ctx = e.begin(&req, None, mode);
    let result = e.screen(&ctx, &req);
    if mode == Mode::Observe {
        assert!(result.blocking.is_none())
    }
    if let Some(hit) = result.blocking.or_else(|| result.shadow.into_iter().next()) {
        return Some(hit);
    }
    let response = e.evaluate_response_with_size(&ctx, &req, status, b"", bytes);
    if mode == Mode::Observe {
        assert!(response.blocking.is_none())
    }
    response
        .blocking
        .or_else(|| response.shadow.into_iter().next())
}

fn get<'a>(headers: &'a [(String, String)], path: &'a str) -> RequestView<'a> {
    RequestView {
        method: "GET",
        path,
        client_ip: "192.0.2.1",
        query_params: &[],
        headers,
        body: b"",
    }
}

fn usage(e: &Engine) -> AdaptiveUsage {
    e.adaptive_usage(OWNER, "north", Mode::Enforce)
        .pop()
        .unwrap()
}

fn warm(e: &Engine, clock: &ReplayClock, mode: Mode) {
    for period in 0..3 {
        clock.set_ms(period * 60_000);
        assert!(exchange(e, CERT, GET, mode, 200, 0).is_none());
    }
    clock.set_ms(180_000);
}

#[test]
fn no_learning_from_errors_missing_responses_or_deviations() {
    let (e, c) = setup();
    assert!(exchange(&e, CERT, GET, Mode::Enforce, 500, 0).is_none());
    c.set_ms(60_000);
    let h = vec![("X-Client-Cert".into(), CERT.into())];
    let req = get(&h, GET);
    let pending = e.begin(&req, None, Mode::Enforce);
    assert!(e.screen(&pending, &req).blocking.is_none());
    c.set_ms(120_000);
    assert_eq!(usage(&e).windows, 0);
    assert!(e
        .evaluate_response(&pending, &req, 200, b"")
        .blocking
        .is_none());
    for n in 3..=5 {
        c.set_ms(n * 60_000);
        assert!(exchange(&e, CERT, GET, Mode::Enforce, 200, 1).is_none());
    }
    c.set_ms(360_000);
    assert_eq!(usage(&e).limit, Some(2));
    for _ in 0..2 {
        assert!(exchange(&e, ROTATED, GET, Mode::Enforce, 200, 1).is_none());
    }
    let f = exchange(&e, CERT, GET, Mode::Enforce, 200, 1).unwrap();
    assert_eq!(f.layer, Layer::Adaptive);
    let Detail::Adaptive {
        usage: stats,
        projected,
    } = f.detail
    else {
        panic!("missing evidence")
    };
    assert_eq!(
        (stats.median, stats.mad, stats.current, projected),
        (1, 0, 2, 3)
    );
    c.set_ms(420_000);
    assert_eq!(usage(&e).windows, 3);
    assert_eq!(usage(&e).current, 0);
    c.set_ms(4_200_000);
    assert!(e.adaptive_usage(OWNER, "north", Mode::Enforce).is_empty());
    assert!(exchange(&e, CERT, GET, Mode::Enforce, 200, 1).is_none());
    assert_eq!(usage(&e).limit, None);
}

#[test]
fn independent_modes_scopes_workloads_and_layer_selection() {
    let (e, c) = setup();
    let mut p = load_policy(POLICY).unwrap();
    let mut south = p.principals[CERT].clone();
    south.scope = "south".into();
    p.principals.insert("SOUTH".into(), south);
    e.replace_policy(p);
    warm(&e, &c, Mode::Observe);
    for _ in 0..2 {
        assert!(exchange(&e, CERT, GET, Mode::Observe, 200, 0).is_none());
    }
    assert_eq!(
        exchange(&e, ROTATED, GET, Mode::Observe, 200, 0)
            .unwrap()
            .layer,
        Layer::Adaptive
    );
    assert!(e.adaptive_usage(OWNER, "north", Mode::Enforce).is_empty());
    for _ in 0..3 {
        assert!(exchange(&e, "SOUTH", GET, Mode::Observe, 200, 0).is_none());
        assert!(exchange(&e, CERT, "/other", Mode::Observe, 200, 0).is_none());
        assert!(exchange(&e, CERT, "/writes/4", Mode::Observe, 200, 0).is_none());
    }
    let h = vec![("X-Client-Cert".into(), CERT.into())];
    let req = get(&h, GET);
    let ctx = e.begin(&req, None, Mode::Observe);
    assert!(e
        .screen_layers(&ctx, &req, Layers::ALL.without(Layer::Adaptive))
        .shadow
        .is_empty());
    assert!(e.evaluate_response(&ctx, &req, 200, b"").shadow.is_empty());
    assert_eq!(e.adaptive_usage(OWNER, "north", Mode::Observe).len(), 2);
    assert!(e.adaptive_usage("other", "north", Mode::Observe).is_empty());
}

#[test]
fn concurrent_calls_across_certificates_reserve_only_the_learned_allowance() {
    let (e, c) = setup();
    warm(&e, &c, Mode::Enforce);
    let barrier = Arc::new(std::sync::Barrier::new(12));
    let jobs: Vec<_> = (0..12)
        .map(|i| {
            let e = e.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let headers = vec![(
                    "X-Client-Cert".into(),
                    if i % 2 == 0 { CERT } else { ROTATED }.into(),
                )];
                let req = get(&headers, GET);
                let ctx = e.begin(&req, None, Mode::Enforce);
                let decision = e.screen(&ctx, &req);
                barrier.wait();
                if let Some(hit) = decision.blocking {
                    assert_eq!(hit.layer, Layer::Adaptive);
                    return 0;
                }
                assert!(e.evaluate_response(&ctx, &req, 200, b"").blocking.is_none());
                1
            })
        })
        .collect();
    assert_eq!(
        jobs.into_iter().map(|j| j.join().unwrap()).sum::<usize>(),
        2
    );
}

#[test]
fn adaptive_and_static_bytes_are_committed_together() {
    let (e, c) = setup();
    let mut p = load_policy(POLICY).unwrap();
    p.response_budgets
        .push(friendorfoe::consumption::ResponseBudget {
            name: "static".into(),
            routes: vec!["/bytes/1".into()],
            window_seconds: 10,
            history_seconds: 10,
            max_bytes: 15,
            ..Default::default()
        });
    e.replace_policy(p);
    let id = "bytes-changed";
    let read = |bytes| {
        exchange(
            &e,
            "CERT-BYTES-CHANGED-TRAINING",
            "/bytes/1",
            Mode::Enforce,
            200,
            bytes,
        )
    };
    for n in 0..3 {
        c.set_ms(n * 60_000);
        assert!(read(10).is_none());
    }
    c.set_ms(180_000);
    assert_eq!(read(16).unwrap().layer, Layer::Consumption);
    assert_eq!(read(21).unwrap().layer, Layer::Adaptive);
    assert!(read(15).is_none());
    c.set_ms(195_000);
    assert!(read(5).is_none());
    let f = read(1).unwrap();
    assert_eq!(f.layer, Layer::Adaptive);
    let stats = e.adaptive_usage(id, "north", Mode::Enforce);
    assert_eq!(stats[0].current, 20);
    assert_eq!(stats[0].limit, Some(20));
    e.replace_policy(load_policy(POLICY).unwrap());
    assert!(e.adaptive_usage(id, "north", Mode::Enforce).is_empty());
}

#[test]
fn stale_or_repeated_responses_never_retrain() {
    let (e, _) = setup();
    let h = vec![("X-Client-Cert".into(), CERT.into())];
    let req = get(&h, GET);
    let ctx = e.begin(&req, None, Mode::Enforce);
    assert!(e.screen(&ctx, &req).blocking.is_none());
    let copy = ctx.clone();
    assert!(e.evaluate_response(&ctx, &req, 200, b"").blocking.is_none());
    assert_eq!(
        e.evaluate_response(&copy, &req, 200, b"")
            .blocking
            .unwrap()
            .reason,
        "adaptive_stale_request"
    );
    let ctx = e.begin(&req, None, Mode::Enforce);
    assert!(e.screen(&ctx, &req).blocking.is_none());
    e.replace_policy(load_policy(POLICY).unwrap());
    assert_eq!(
        e.evaluate_response(&ctx, &req, 200, b"")
            .blocking
            .unwrap()
            .reason,
        "adaptive_stale_request"
    );
}

#[test]
fn shunted_sessions_and_wrong_roles_cannot_train_the_profile() {
    let (e, clock) = setup();
    let mut policy = load_policy(POLICY).unwrap();
    let mut other = policy.principals[CERT].clone();
    other.role = "guest".into();
    policy.principals.insert("GUEST".into(), other);
    e.replace_policy(policy);
    assert!(exchange(&e, "GUEST", GET, Mode::Enforce, 200, 10).is_none());
    assert!(e.adaptive_usage(OWNER, "north", Mode::Enforce).is_empty());
    let headers = vec![("X-Client-Cert".into(), CERT.into())];
    let req = get(&headers, GET);
    let ctx = e.begin(&req, None, Mode::Enforce);
    assert!(e.screen(&ctx, &req).blocking.is_none());
    e.scorer().force_shunt(&ctx.session_hash, None);
    let _ = e.evaluate_response(&ctx, &req, 200, b"");
    clock.set_ms(60_000);
    assert_eq!(usage(&e).windows, 0);
}

#[test]
fn concurrent_response_bytes_cannot_spend_the_same_allowance_twice() {
    let (e, c) = setup();
    let cert = "CERT-BYTES-CHANGED-TRAINING";
    for n in 0..3 {
        c.set_ms(n * 60_000);
        assert!(exchange(&e, cert, "/bytes/1", Mode::Enforce, 200, 10).is_none());
    }
    c.set_ms(180_000);
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let jobs: Vec<_> = (0..8)
        .map(|_| {
            let e = e.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let headers = vec![("X-Client-Cert".into(), cert.into())];
                let req = get(&headers, "/bytes/1");
                let ctx = e.begin(&req, None, Mode::Enforce);
                let check = e.screen(&ctx, &req);
                barrier.wait();
                assert!(check.blocking.is_none());
                let response = e.evaluate_response_with_size(&ctx, &req, 200, b"", 5);
                if let Some(f) = response.blocking {
                    assert_eq!(f.layer, Layer::Adaptive);
                    return 0;
                }
                1
            })
        })
        .collect();
    assert_eq!(
        jobs.into_iter().map(|j| j.join().unwrap()).sum::<usize>(),
        4
    );
    let usage = e.adaptive_usage("bytes-changed", "north", Mode::Enforce);
    assert_eq!(usage[0].current, 20);
}
