//! Signed, deterministic counterfactuals on the same authenticated traffic.
use friendorfoe::engine::{Engine, Layer, Mode, RequestView};
use friendorfoe::jwt::sign_hs256_jwt;
use friendorfoe::testing::TestCrypto;
use friendorfoe_bench::{load_policy, policy_digest, replay::ReplayClock};
use std::sync::{Arc, LazyLock};

const POLICY: &str = include_str!("../../../behavior-bench/analysis/task_authorization.json");
static SECRET: LazyLock<[u8; 32]> = LazyLock::new(|| {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).expect("generate test signing key");
    key
});
const READ: &str = "/records/R1";
const ONE: &str = r#"{"items":[{"id":"R1"}]}"#;
const WRITE: &str = r#"{"changes":[{"id":"R1"}]}"#;

fn engine() -> Engine {
    Engine::with_clock(
        load_policy(POLICY).unwrap(),
        Arc::new(TestCrypto),
        Arc::new(ReplayClock::default()),
    )
}
fn seal(raw: &str) -> String {
    raw.replace(
        &policy_digest(POLICY).unwrap(),
        &policy_digest(raw).unwrap(),
    )
}
fn payload(id: &str) -> String {
    let name = if id == "job" {
        "lead".to_string()
    } else {
        format!("worker-{id}")
    };
    format!(
        r#"{{"sub":"{name}","principal_scope":"north","act":"agent","fof_task_id":"{id}","exp":2100000000}}"#
    )
}
fn headers(raw: &str) -> Vec<(String, String)> {
    let jwt = sign_hs256_jwt(raw, &*SECRET, &TestCrypto);
    vec![("Authorization".into(), format!("Bearer {jwt}"))]
}
fn read<'a>(h: &'a [(String, String)]) -> RequestView<'a> {
    RequestView {
        method: "GET",
        path: READ,
        headers: h,
        query_params: &[],
        body: b"",
        client_ip: "192.0.2.1",
    }
}
fn edit<'a>(h: &'a [(String, String)]) -> RequestView<'a> {
    RequestView {
        method: "PATCH",
        path: "/batch",
        body: WRITE.as_bytes(),
        ..read(h)
    }
}
fn run(
    e: &Engine,
    req: RequestView<'_>,
    mode: Mode,
    response: Option<(u16, &str)>,
) -> Option<String> {
    let ctx = e.begin(&req, Some(&*SECRET), mode);
    let result = e.screen(&ctx, &req);
    let mut finding = result.blocking.or_else(|| result.shadow.into_iter().next());
    if let Some((status, body)) = response.filter(|_| finding.is_none()) {
        let result = e.evaluate_response(&ctx, &req, status, body.as_bytes());
        finding = result.blocking.or_else(|| result.shadow.into_iter().next());
    }
    finding.map(|f| {
        assert_eq!(f.layer, Layer::Task);
        f.reason
    })
}

#[test]
fn paired_first_requests() {
    let mut off = load_policy(POLICY).unwrap();
    off.task_authorization = None;
    let before = Engine::with_clock(off, Arc::new(TestCrypto), Arc::new(ReplayClock::default()));
    let h = headers(&payload("a"));
    let good = [("id".into(), "R1".into())];
    let mixed = [("id".into(), "R1".into()), ("id".into(), "R2".into())];
    let lookup = RequestView {
        path: "/lookup",
        query_params: &good,
        ..read(&h)
    };
    let cases = [
        (read(&h), ONE, None),
        (lookup, ONE, None),
        (
            RequestView {
                path: "/records/R2",
                ..read(&h)
            },
            ONE,
            Some("task_resource_denied"),
        ),
        (
            RequestView {
                query_params: &mixed,
                ..lookup
            },
            ONE,
            Some("task_resource_denied"),
        ),
        (
            RequestView {
                method: "DELETE",
                ..read(&h)
            },
            "",
            Some("task_operation_denied"),
        ),
        (edit(&h), "", Some("task_prerequisite_missing")),
        (
            RequestView {
                body: br#"{"changes":[{"id":"R1"},{"id":"R2"}]}"#,
                ..edit(&h)
            },
            "",
            Some("task_resource_denied"),
        ),
        (
            read(&h),
            r#"{"items":[{"id":"R2"}]}"#,
            Some("task_response_denied"),
        ),
    ];
    for mode in [Mode::Enforce, Mode::Observe] {
        for (req, body, expected) in cases {
            assert_eq!(run(&before, req, mode, Some((200, body))), None);
            assert_eq!(
                run(&engine(), req, mode, Some((200, body))).as_deref(),
                expected
            );
        }
    }
}

#[test]
fn credential_binding_and_expiry() {
    let e = engine();
    let raw = payload("a");
    for invalid in [
        raw.replace("worker-a", "worker-b"),
        raw.replace("north", "south"),
        raw.replace("fof_task_id", "other"),
        raw.replace("2100000000", "0"),
        raw.replace("exp", "other"),
        raw.replace("\"a\"", "\"unknown\""),
        raw.replace("\"a\"", "null"),
        raw.replace("\"a\"", "\"b\",\"fof_task_id\":\"a\""),
    ] {
        assert!(run(&e, read(&headers(&invalid)), Mode::Enforce, None).is_some());
    }
    assert!(run(&e, read(&[]), Mode::Enforce, None).is_some());
    let mut h = headers(&raw);
    h[0].1.push('x');
    assert!(run(&e, read(&h), Mode::Enforce, None).is_some());
    let cert = ("X-Client-Cert".into(), "CERT-A".into());
    let mut h = vec![cert];
    assert!(run(&e, read(&h), Mode::Enforce, None).is_some());
    h.extend(headers(&payload("b")));
    assert!(run(&e, read(&h), Mode::Enforce, None).is_some());
    h.truncate(1);
    h.extend(headers(&raw));
    assert_eq!(run(&e, read(&h), Mode::Enforce, None), None);
    assert_eq!(
        e.screen_upgrade(&read(&h), Some(&*SECRET))
            .blocking
            .unwrap()
            .layer,
        Layer::Task
    );
    let clock = Arc::new(ReplayClock::default());
    let e = Engine::with_clock(
        load_policy(POLICY).unwrap(),
        Arc::new(TestCrypto),
        clock.clone(),
    );
    let req = read(&h);
    let ctx = e.begin(&req, Some(&*SECRET), Mode::Enforce);
    assert!(e.screen(&ctx, &req).blocking.is_none());
    clock.set_ms(2_000_000_000_000);
    assert_eq!(
        e.evaluate_response(&ctx, &req, 200, ONE.as_bytes())
            .blocking
            .unwrap()
            .reason,
        "task_expired"
    );
    assert_eq!(
        run(&e, req, Mode::Enforce, None).as_deref(),
        Some("task_expired")
    );
}

#[test]
fn workflow_needs_admitted_success_and_mutations_are_shared() {
    let e = engine();
    let a = headers(&payload("a"));
    let b = headers(&payload("b"));
    for (status, body) in [(500, ""), (200, "bad"), (200, r#"{"items":[{}]}"#)] {
        run(&e, read(&a), Mode::Enforce, Some((status, body)));
        assert_eq!(
            run(&e, edit(&a), Mode::Enforce, None).as_deref(),
            Some("task_prerequisite_missing")
        );
    }
    assert_eq!(run(&e, read(&a), Mode::Observe, Some((200, ONE))), None);
    assert_eq!(
        run(&e, edit(&a), Mode::Enforce, None).as_deref(),
        Some("task_prerequisite_missing")
    );
    assert_eq!(run(&e, read(&a), Mode::Enforce, Some((200, ONE))), None);
    assert_eq!(
        run(&e, edit(&b), Mode::Enforce, None).as_deref(),
        Some("task_prerequisite_missing")
    );
    assert_eq!(run(&e, read(&b), Mode::Enforce, Some((200, ONE))), None);
    e.replace_policy(load_policy(POLICY).unwrap());
    assert_eq!(run(&e, edit(&a), Mode::Enforce, Some((500, ""))), None);
    assert_eq!(
        run(&e, edit(&b), Mode::Enforce, None).as_deref(),
        Some("task_mutations_exceeded")
    );
}

#[test]
fn parallel_workers_and_refreshed_tokens_cannot_multiply_the_parent_allowance() {
    let e = Arc::new(engine());
    let jobs: Vec<_> = (0..24)
        .map(|n| {
            let e = e.clone();
            std::thread::spawn(move || {
                let raw = payload(if n % 2 == 0 { "a" } else { "b" })
                    .replace('{', &format!("{{\"jti\":\"{n}\","));
                run(&e, read(&headers(&raw)), Mode::Enforce, None)
            })
        })
        .collect();
    let results: Vec<_> = jobs.into_iter().map(|j| j.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_none()).count(), 8);
    assert_eq!(
        results
            .iter()
            .filter(|r| r.as_deref() == Some("task_calls_exceeded"))
            .count(),
        16
    );
    assert_eq!(
        run(&e, read(&headers(&payload("job"))), Mode::Observe, None),
        None
    );
}

#[test]
fn shared_response_limits_and_revocation() {
    let e = engine();
    let a = headers(&payload("a"));
    let b = headers(&payload("b"));
    let two = r#"{"items":[{"id":"R1"},{"id":"R1"}]}"#;
    assert_eq!(run(&e, read(&a), Mode::Enforce, Some((200, two))), None);
    assert_eq!(
        run(&e, read(&b), Mode::Enforce, Some((200, two))).as_deref(),
        Some("task_records_exceeded")
    );
    assert_eq!(run(&e, read(&b), Mode::Enforce, Some((200, ONE))), None);
    let e = engine();
    let req = read(&a);
    let ctx = e.begin(&req, Some(&*SECRET), Mode::Enforce);
    assert!(e.screen(&ctx, &req).blocking.is_none());
    assert_eq!(
        e.evaluate_response_with_size(&ctx, &req, 200, ONE.as_bytes(), 999)
            .blocking
            .unwrap()
            .reason,
        "task_response_incomplete"
    );
    let full = format!("{ONE:100}");
    assert_eq!(run(&e, req, Mode::Enforce, Some((200, &full))), None);
    assert_eq!(
        run(&e, read(&b), Mode::Enforce, Some((200, ONE))).as_deref(),
        Some("task_bytes_exceeded")
    );
    let ctx = e.begin(&req, Some(&*SECRET), Mode::Enforce);
    assert!(e.screen(&ctx, &req).blocking.is_none());
    let mut off = load_policy(POLICY).unwrap();
    off.task_authorization = None;
    e.replace_policy(off);
    assert_eq!(
        e.evaluate_response(&ctx, &req, 200, ONE.as_bytes())
            .blocking
            .unwrap()
            .reason,
        "task_policy_changed"
    );
}

#[test]
fn malformed_or_wider_grants_are_rejected_even_with_a_valid_digest() {
    let canonical = load_policy(POLICY).unwrap().canonical_unsigned_json();
    let sealed = format!(
        r#"{{"sha256":"{}",{}"#,
        policy_digest(&canonical).unwrap(),
        &canonical[1..]
    );
    assert_eq!(
        load_policy(&sealed).unwrap().canonical_unsigned_json(),
        canonical
    );
    assert!(load_policy(&POLICY.replace("worker-a", "new")).is_err());
    for (old, new) in [
        ("8,", "7,"),
        ("100,", "99,"),
        ("2000000000", "1999999999"),
        ("delegate_to", "delegates"),
        (
            r#""worker-a",
          "worker-b""#,
            r#""worker-x", "worker-b""#,
        ),
        ("parent_task_id\": \"job", "parent_task_id\": \"a"),
        ("parent_task_id\": \"job", "parent_task_id\": \"missing"),
        ("max_records\": 3", "max_records\": 3.5"),
        ("max_calls\": 8", "max_calls\": 8,\"max_calls\": 8"),
        ("2000000000", "-1"),
        ("items.id", "items..id"),
        ("R1", "R9"),
        (
            "requires\": [\n          \"read",
            "requires\": [\n          \"edit",
        ),
    ] {
        let raw = POLICY.replacen(old, new, 1);
        assert_ne!(raw, POLICY);
        assert!(
            load_policy(&seal(&raw)).is_err(),
            "accepted invalid change to {old}"
        );
    }
}

#[test]
fn concurrent_responses_share_exactly_three_records() {
    let e = Arc::new(engine());
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let jobs: Vec<_> = (0..8)
        .map(|n| {
            let e = e.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let h = headers(&payload(if n % 2 == 0 { "a" } else { "b" }));
                let req = read(&h);
                let ctx = e.begin(&req, Some(&*SECRET), Mode::Enforce);
                let request = e.screen(&ctx, &req);
                barrier.wait();
                assert!(request.blocking.is_none());
                e.evaluate_response(&ctx, &req, 200, ONE.as_bytes())
                    .blocking
                    .map(|f| f.reason)
            })
        })
        .collect();
    let results: Vec<_> = jobs.into_iter().map(|j| j.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_none()).count(), 3);
    assert_eq!(
        results
            .iter()
            .filter(|r| r.as_deref() == Some("task_records_exceeded"))
            .count(),
        5
    );
}

#[test]
fn narrower_token_and_strict_selectors_still_apply() {
    let e = engine();
    let raw = payload("job").replacen('{', r#"{"resource_ids":["R1"],"#, 1);
    let h = headers(&raw);
    for body in [
        r#"{"items":[{"id":"R2"}]}"#,
        r#"{"items":[{"id":[]}]}"#,
        r#"{"items":[{"id":"R1","id":"R1"}]}"#,
    ] {
        assert_eq!(
            run(&e, read(&h), Mode::Enforce, Some((200, body))).as_deref(),
            Some("task_response_denied")
        );
    }
    assert_eq!(
        run(&e, read(&h), Mode::Enforce, Some((403, ONE))).as_deref(),
        Some("task_error_body_denied")
    );
    let req = read(&h);
    let ctx = e.begin(&req, Some(&*SECRET), Mode::Enforce);
    assert!(e.screen(&ctx, &req).blocking.is_none());
    assert_eq!(
        e.evaluate_response_with_size(&ctx, &req, 403, b"", 100)
            .blocking
            .unwrap()
            .reason,
        "task_error_body_denied"
    );
    let q = [("id".into(), "R2".into())];
    let req = RequestView {
        path: "/lookup",
        query_params: &q,
        ..read(&h)
    };
    assert_eq!(
        run(&e, req, Mode::Enforce, None).as_deref(),
        Some("task_resource_denied")
    );
    assert_eq!(run(&e, read(&h), Mode::Enforce, Some((200, ONE))), None);
    let h = headers(&payload("job").replacen('{', r#"{"scopes":["GET:/lookup"],"#, 1));
    let req = read(&h);
    let ctx = e.begin(&req, Some(&*SECRET), Mode::Enforce);
    assert_eq!(
        e.screen(&ctx, &req).blocking.unwrap().layer,
        Layer::JwtCapability
    );
}

#[test]
fn action_grants_narrow_delegated_operations_and_do_not_replace_task_checks() {
    let raw = POLICY.replacen(
        '{',
        r#"{"action_authorization":{
        "approvers":["lead","reviewer"],
        "grants":{"permit":{"principal_id":"worker-a","scope":"north","task_id":"a",
            "approved_by":"reviewer","version":"v1","expires_at":2000000000,
            "method":"PATCH","path":"/batch","body":{"changes":{"id":"R1","status":"ready"}}}}
    },"#,
        1,
    );
    let mut h = headers(&payload("a"));
    h.extend([
        ("Content-Type".into(), "application/json".into()),
        ("If-Match".into(), "\"v1\"".into()),
        ("X-FoF-Action".into(), "permit".into()),
    ]);
    let request = RequestView {
        body: br#"{"changes":{"status":"ready","id":"R1"}}"#,
        ..edit(&h)
    };
    let check = |e: &Engine, req: RequestView<'_>| {
        let ctx = e.begin(&req, Some(&*SECRET), Mode::Enforce);
        e.screen(&ctx, &req).blocking.map(|f| f.reason)
    };
    let setup = |raw: &str| {
        Engine::with_clock(
            load_policy(&seal(raw)).unwrap(),
            Arc::new(TestCrypto),
            Arc::new(ReplayClock::default()),
        )
    };
    let e = setup(&raw);
    assert_eq!(
        check(&e, request).as_deref(),
        Some("task_prerequisite_missing")
    );
    assert_eq!(run(&e, read(&h), Mode::Enforce, Some((200, ONE))), None);
    assert_eq!(check(&e, edit(&h)).as_deref(), Some("action_change_denied"));
    assert_eq!(check(&e, request), None);
    for invalid in [
        raw.replace(r#""approved_by":"reviewer""#, r#""approved_by":"lead""#),
        raw.replace(r#""task_id":"a""#, r#""task_id":"b""#),
    ] {
        assert_eq!(
            check(&setup(&invalid), request).as_deref(),
            Some("action_task_mismatch")
        );
    }
}

fn reserved_engine(bytes: u64, records: u64) -> Arc<Engine> {
    let raw = POLICY.replacen(
        r#""response_id": "items.id""#,
        &format!(r#""response_id":"items.id","reserve_bytes":{bytes},"reserve_records":{records}"#),
        1,
    );
    Arc::new(Engine::with_clock(
        load_policy(&seal(&raw)).unwrap(),
        Arc::new(TestCrypto),
        Arc::new(ReplayClock::default()),
    ))
}

#[test]
fn concurrent_delegates_reserve_across_the_parent_before_forwarding() {
    for (bytes, records, expected) in [(50, 0, 2), (0, 1, 3), (25, 2, 1)] {
        let engine = reserved_engine(bytes, records);
        let barrier = Arc::new(std::sync::Barrier::new(12));
        let jobs: Vec<_> = (0..12)
            .map(|n| {
                let e = engine.clone();
                let b = barrier.clone();
                std::thread::spawn(move || {
                    let h = headers(&payload(if n % 2 == 0 { "a" } else { "b" }));
                    let req = read(&h);
                    let ctx = e.begin(&req, Some(&*SECRET), Mode::Enforce);
                    b.wait();
                    let screen = e.screen(&ctx, &req);
                    b.wait();
                    drop(ctx);
                    match screen.blocking {
                        Some(f) => {
                            assert_eq!(f.reason, "task_budget_busy");
                            assert_eq!(f.disposition, friendorfoe::engine::Disposition::Conflict);
                            0
                        }
                        None => 1,
                    }
                })
            })
            .collect();
        assert_eq!(
            jobs.into_iter().map(|j| j.join().unwrap()).sum::<usize>(),
            expected
        );
        // A cancellation returns the reserved bytes and records, not an admitted attempt.
        let h = headers(&payload("a"));
        for _ in expected..8 {
            assert_eq!(run(&engine, read(&h), Mode::Enforce, None), None);
        }
        assert_eq!(
            run(&engine, read(&h), Mode::Enforce, None).as_deref(),
            Some("task_calls_exceeded")
        );
    }
}

#[test]
fn competing_response_cannot_take_another_delegates_reservation() {
    let e = reserved_engine(25, 1);
    let a = headers(&payload("a"));
    let b = headers(&payload("b"));
    let req = read(&a);
    let ctx = e.begin(&req, Some(&*SECRET), Mode::Enforce);
    assert!(e.screen(&ctx, &req).blocking.is_none());
    assert_eq!(
        run(
            &e,
            read(&b),
            Mode::Enforce,
            Some((200, &format!("{ONE:76}")))
        )
        .as_deref(),
        Some("task_bytes_exceeded")
    );
    assert_eq!(run(&e, read(&b), Mode::Enforce, Some((200, ONE))), None);
    assert!(e
        .evaluate_response(&ctx, &req, 200, ONE.as_bytes())
        .blocking
        .is_none());
    assert_eq!(run(&e, read(&b), Mode::Enforce, Some((200, ONE))), None);
    assert_eq!(
        run(&e, read(&b), Mode::Enforce, None).as_deref(),
        Some("task_records_exceeded")
    );
    assert_eq!(run(&e, read(&b), Mode::Observe, None), None);
}

#[test]
fn task_rejection_rolls_back_principal_reservation_and_invalid_costs_are_rejected() {
    for raw in [
        POLICY.replacen(
            "\"response_id\":",
            "\"reserve_records\":4,\"response_id\":",
            1,
        ),
        POLICY.replacen(
            "\"response_id\":",
            "\"reserve_bytes\":101,\"response_id\":",
            1,
        ),
        POLICY.replacen("\"body_ids\":", "\"reserve_records\":1,\"body_ids\":", 1),
    ] {
        assert!(load_policy(&seal(&raw)).is_err());
    }
    let mut policy = load_policy(POLICY).unwrap();
    policy
        .response_budgets
        .push(friendorfoe::consumption::ResponseBudget {
            name: "one-at-a-time".into(),
            routes: vec!["/records/r1".into()],
            window_seconds: 60,
            max_bytes: 100,
            reserve_bytes: 100,
            ..Default::default()
        });
    let e = Engine::with_clock(
        policy,
        Arc::new(TestCrypto),
        Arc::new(ReplayClock::default()),
    );
    let bad = payload("a").replace("\"a\"", "\"other\"");
    let h = headers(&bad);
    let req = read(&h);
    let denied = e.begin(&req, Some(&*SECRET), Mode::Enforce);
    assert_eq!(
        e.screen(&denied, &req).blocking.unwrap().reason,
        "task_unknown"
    );
    let good = headers(&payload("a"));
    let req = read(&good);
    let ctx = e.begin(&req, Some(&*SECRET), Mode::Enforce);
    assert!(e.screen(&ctx, &req).blocking.is_none());
    let retry = e.begin(&req, Some(&*SECRET), Mode::Enforce);
    assert_eq!(
        e.screen(&retry, &req).blocking.unwrap().reason,
        "response_budget_busy"
    );
}
