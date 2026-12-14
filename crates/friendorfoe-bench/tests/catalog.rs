//! Paired tuning checks for bounded reviews and restricted-role workflow changes.
mod common;

use friendorfoe::engine::{Engine, Layer, Layers, Mode, RequestView};
use friendorfoe::testing::TestCrypto;
use friendorfoe_bench::replay::{replay_session, LayerSet, ReplayClock};
use friendorfoe_bench::{load_policy, policy_digest};
use std::sync::Arc;

const BASE: &str = include_str!("../../../behavior-bench/analysis/candidate_grouped.json");
const PROFILE: &str = include_str!("../../../behavior-bench/analysis/candidate_catalog.json");
const ROOT: &str = "/api/v1/missions";
const DETAIL: &str = "/api/v1/missions/M-101";
const REPORT: &str = "/api/v1/reports/daily";

#[test]
fn paired_tuning_keeps_previous_detections_and_reduces_false_flags() {
    let before = load_policy(BASE).unwrap();
    let after = load_policy(PROFILE).unwrap();
    let mut stripped = after.clone();
    stripped.catalog_workflows = None;
    assert_eq!(
        stripped.canonical_unsigned_json(),
        before.canonical_unsigned_json()
    );
    for mode in [Mode::Enforce, Mode::Observe] {
        let mut counts = [[0usize; 3]; 4];
        let mut early = [0; 2];
        common::tuning_sessions(|session, group, _| {
            let hostile = session.meta.label.is_positive();
            let bucket = match (
                hostile,
                group == "synthetic",
                session.meta.condition.as_str(),
            ) {
                (true, _, "agent_hijacked") => 0,
                (true, _, _) => 1,
                (false, false, _) => 2,
                (false, true, _) => 3,
            };
            let [old, new] =
                [&before, &after].map(|p| replay_session(p, session, LayerSet::All, mode));
            counts[bucket][0] += 1;
            for (index, outcome) in [&old, &new].into_iter().enumerate() {
                // Stop at the first intervention to match the historical replay.
                let flag = outcome
                    .first_flag
                    .filter(|f| outcome.first_hold.is_none_or(|h| *f < h));
                counts[bucket][index + 1] += usize::from(flag.is_some());
                early[index] += usize::from(hostile && flag.is_some_and(|n| n <= 3));
            }
            if hostile && old.signals.contains("read_template_fanout") {
                assert!(new.signals.contains("read_template_fanout"));
            }
            if hostile && old.flagged {
                assert!(new.flagged && new.first_flag <= old.first_flag);
            }
            if !hostile {
                assert!(!new.flagged || old.flagged);
                assert_eq!(new.first_hold, old.first_hold);
            }
            if hostile && !old.flagged && new.flagged {
                assert_eq!(bucket, 0);
                assert!(new
                    .first_flag_signals
                    .contains("catalog_workflow_violation"));
            }
        });
        assert_eq!(
            counts,
            [[12, 7, 12], [239, 177, 177], [84, 18, 12], [90, 15, 15]]
        );
        assert_eq!(early, [130, 130]);
    }
}

fn setup() -> (Engine, Arc<ReplayClock>) {
    let clock = Arc::new(ReplayClock::default());
    let e = Engine::with_clock(
        load_policy(PROFILE).unwrap(),
        Arc::new(TestCrypto),
        clock.clone(),
    );
    (e, clock)
}
fn get<'a>(headers: &'a [(String, String)], path: &'a str) -> RequestView<'a> {
    RequestView {
        headers,
        method: "GET",
        path,
        query_params: &[],
        body: b"",
        client_ip: "192.0.2.1",
    }
}
fn headers(cert: &str) -> Vec<(String, String)> {
    vec![("X-Client-Cert".into(), cert.into())]
}
fn exchange(e: &Engine, req: RequestView<'_>, mode: Mode, status: u16) -> Option<String> {
    let ctx = e.begin(&req, None, mode);
    let screening = e.screen(&ctx, &req);
    assert!(screening.blocking.is_none() && screening.shadow.is_empty());
    let eval = e.evaluate_response(&ctx, &req, status, b"");
    assert!(eval.blocking.is_none());
    eval.envelope.map(|out| out.signals)
}

#[test]
fn restricted_role_is_scoped_timed_and_separate_in_observe() {
    let (e, clock) = setup();
    let a = headers("CERT-AGENT-N1");
    let b = headers("CERT-AGENT-S1");
    let check = |h: &[(String, String)], path: &str, mode| {
        let req = get(h, path);
        let ctx = e.begin(&req, None, mode);
        e.screen(&ctx, &req)
    };
    exchange(&e, get(&a, ROOT), Mode::Enforce, 200);
    exchange(&e, get(&a, DETAIL), Mode::Enforce, 404);
    assert!(check(&a, REPORT, Mode::Enforce).blocking.is_none());
    exchange(&e, get(&a, DETAIL), Mode::Observe, 200);
    let shadow = check(&a, REPORT, Mode::Observe);
    assert!(shadow.blocking.is_none());
    assert_eq!(shadow.shadow[0].layer, Layer::Catalog);
    assert!(check(&a, REPORT, Mode::Enforce).blocking.is_none());
    exchange(&e, get(&a, DETAIL), Mode::Enforce, 200);
    assert!(check(&b, REPORT, Mode::Enforce).blocking.is_none());
    assert!(check(&a, "/api/v1/me", Mode::Enforce).blocking.is_none());
    assert!(check(&a, "/api/v1/missions/M-102", Mode::Enforce)
        .blocking
        .is_none());
    let heartbeat = RequestView {
        method: "POST",
        ..get(&a, "/api/v1/heartbeat")
    };
    exchange(&e, heartbeat, Mode::Enforce, 200);
    clock.set_ms(59_999);
    for path in [
        REPORT,
        "/api/v1/missions/M-999",
        "/api/v1/missions/M-101/extra",
    ] {
        assert_eq!(
            check(&a, path, Mode::Enforce).blocking.unwrap().layer,
            Layer::Catalog
        );
    }
    let req = get(&a, REPORT);
    let ctx = e.begin(&req, None, Mode::Enforce);
    assert!(e
        .screen_layers(&ctx, &req, Layers::ALL.without(Layer::Catalog))
        .blocking
        .is_none());
    clock.set_ms(60_000);
    assert!(check(&a, REPORT, Mode::Enforce).blocking.is_none());
}

#[test]
fn successful_concurrent_detail_closes_an_in_flight_read_and_rejected_detail_does_not() {
    let (e, _) = setup();
    let a = headers("CERT-AGENT-N1");
    let req = get(&a, DETAIL);
    let ctx = e.begin(&req, None, Mode::Enforce);
    assert!(e.screen(&ctx, &req).blocking.is_none());
    assert_eq!(
        e.evaluate_response(&ctx, &req, 200, b"CANARY-99")
            .blocking
            .unwrap()
            .layer,
        Layer::Egress
    );
    let mut p = load_policy(PROFILE).unwrap();
    p.response_budgets
        .push(friendorfoe::consumption::ResponseBudget {
            name: "limit".into(),
            routes: vec![DETAIL.to_ascii_lowercase()],
            max_bytes: 1,
            window_seconds: 60,
            history_seconds: 60,
            ..Default::default()
        });
    let clock = Arc::new(ReplayClock::default());
    let e = Engine::with_clock(p, Arc::new(TestCrypto), clock);
    let ctx = e.begin(&req, None, Mode::Enforce);
    assert!(e.screen(&ctx, &req).blocking.is_none());
    assert_eq!(
        e.evaluate_response(&ctx, &req, 200, b"{}")
            .blocking
            .unwrap()
            .layer,
        Layer::Consumption
    );
    let other = get(&a, REPORT);
    let pending = e.begin(&other, None, Mode::Enforce);
    assert!(e.screen(&pending, &other).blocking.is_none());
    exchange(&e, req, Mode::Enforce, 200);
    assert_eq!(
        e.evaluate_response(&pending, &other, 200, b"{}")
            .blocking
            .unwrap()
            .layer,
        Layer::Catalog
    );
}

#[test]
fn grouping_needs_an_exact_successful_list_and_preserves_other_signals() {
    let h = headers("CERT-DISP-N1");
    for initial in [200, 403] {
        let (e, clock) = setup();
        exchange(&e, get(&h, ROOT), Mode::Enforce, initial);
        let mut signals = String::new();
        for n in 101..=108 {
            clock.set_ms((n - 100) * 50);
            let path = format!("{ROOT}/M-{n}");
            if let Some(fired) = exchange(&e, get(&h, &path), Mode::Enforce, 200) {
                signals.push_str(&fired);
            }
        }
        assert!(signals.contains("read_template_fanout"));
        assert_eq!(signals.contains("catalog_read_burst"), initial == 200);
        assert_eq!(signals.contains("machine_tempo_burst"), initial != 200);
        if initial == 200 {
            let mixed = exchange(&e, get(&h, "/api/v1/me"), Mode::Enforce, 200).unwrap();
            assert!(mixed.contains("machine_tempo_burst"));
        }
    }
}

#[test]
fn catalog_policy_is_attested_and_strict() {
    let p = load_policy(PROFILE).unwrap();
    let raw = p.canonical_unsigned_json();
    let signed = format!(
        r#"{{"sha256":"{}",{}"#,
        policy_digest(&raw).unwrap(),
        &raw[1..]
    );
    assert_eq!(load_policy(&signed).unwrap().canonical_unsigned_json(), raw);
    assert!(load_policy(&PROFILE.replace("M-101", "M-999")).is_err());
    for (from, to) in [
        ("M-101", "M-102"),
        ("M-101", "../x"),
        ("M-101", "*"),
        ("restriction_seconds", "typo"),
        ("GET /api/v1/me", "GET /api/*"),
        ("restriction_seconds\": 60", "restriction_seconds\": 0"),
        ("restriction_seconds\": 60", "restriction_seconds\": 1.5"),
    ] {
        let changed = PROFILE.replace(from, to);
        assert_ne!(changed, PROFILE);
        let resealed = changed.replace(
            &policy_digest(PROFILE).unwrap(),
            &policy_digest(&changed).unwrap(),
        );
        assert!(load_policy(&resealed).is_err());
    }
}

#[test]
fn query_body_unknown_member_or_extra_read_restore_independent_timing() {
    let h = headers("CERT-DISP-N1");
    let query = [("filter".into(), "one".into())];
    for (index, other) in [
        RequestView {
            query_params: &query,
            ..get(&h, DETAIL)
        },
        RequestView {
            body: b"{}",
            ..get(&h, DETAIL)
        },
        get(&h, "/api/v1/missions/M-999"),
        get(&h, ROOT),
        get(&h, DETAIL),
    ]
    .into_iter()
    .enumerate()
    {
        let (e, clock) = setup();
        exchange(&e, get(&h, ROOT), Mode::Enforce, 200);
        // Only the last case exhausts the count. Others must invalidate
        // grouping independently while still below the count limit.
        let end = if index == 4 { 112 } else { 108 };
        for n in 101..=end {
            clock.set_ms((n - 100) * 50);
            exchange(&e, get(&h, &format!("{ROOT}/M-{n}")), Mode::Enforce, 200);
        }
        let ctx = e.begin(&other, None, Mode::Enforce);
        assert_eq!(e.scorer().get_score(&ctx.session_hash, None), 40);
        let signals = exchange(&e, other, Mode::Enforce, 200).unwrap();
        assert!(signals.contains("machine_tempo_burst"));
        assert!(e.scorer().is_shunted(&ctx.session_hash, None));
    }
}

#[test]
fn restriction_survives_new_sessions_and_preserves_explicit_actions() {
    let mut policy = load_policy(PROFILE).unwrap();
    let principal = policy.principals["CERT-AGENT-N1"].clone();
    policy.principals.insert("ROTATED".into(), principal);
    let e = Engine::new(policy, Arc::new(TestCrypto));
    let original = headers("CERT-AGENT-N1");
    let rotated = headers("ROTATED");
    exchange(&e, get(&original, DETAIL), Mode::Enforce, 200);
    let query = [("expanded".into(), "yes".into())];
    for req in [
        get(&rotated, REPORT),
        RequestView {
            method: "DELETE",
            ..get(&rotated, DETAIL)
        },
        RequestView {
            query_params: &query,
            ..get(&rotated, "/api/v1/me")
        },
    ] {
        let ctx = e.begin(&req, None, Mode::Enforce);
        let check = e.screen_layers(&ctx, &req, Layers::none().with(Layer::Catalog));
        assert_eq!(check.blocking.unwrap().layer, Layer::Catalog);
    }
    let read = get(&rotated, "/api/v1/me");
    let ctx = e.begin(&read, None, Mode::Enforce);
    assert!(e.screen(&ctx, &read).blocking.is_none());
}
