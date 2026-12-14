mod common;

use friendorfoe::engine::{Engine, Layer, Layers, Mode, RequestView};
use friendorfoe::testing::TestCrypto;
use friendorfoe_bench::replay::{replay_session, LayerSet, ReplayClock};
use friendorfoe_bench::{load_policy, policy_digest};
use std::sync::Arc;

const BASE: &str = include_str!("../../../behavior-bench/analysis/candidate_catalog.json");
const PROFILE: &str = include_str!("../../../behavior-bench/analysis/candidate_prospective.json");
const HUMAN: &str = "CERT-DISP-N1";

#[test]
fn earlier_direct_reads_without_moving_legitimate_flags_or_holds() {
    let before = load_policy(BASE).unwrap();
    let after = load_policy(PROFILE).unwrap();
    let original_sample = after
        .canonical_unsigned_json()
        .replace(r#""direct_read_burst_count":5,"#, "");
    let preview = load_policy(&format!(
        r#"{{"sha256":"{}",{}"#,
        policy_digest(&original_sample).unwrap(),
        &original_sample[1..]
    ))
    .unwrap();
    assert!(!preview
        .canonical_unsigned_json()
        .contains("direct_read_burst_count"));
    let mut disabled = after.clone();
    disabled.prospective_scoring = None;
    assert_eq!(
        disabled.canonical_unsigned_json(),
        before.canonical_unsigned_json()
    );
    for mode in [Mode::Enforce, Mode::Observe] {
        let mut earlier = 0;
        let mut counts = [[[0usize; 5]; 2]; 3];
        common::tuning_sessions(|s, g, _| {
            let bucket = if s.meta.label.is_positive() {
                0
            } else if g == "synthetic" {
                2
            } else {
                1
            };
            let pair = [&before, &after].map(|p| replay_session(p, s, LayerSet::All, mode));
            for (i, o) in pair.iter().enumerate() {
                let c = &mut counts[bucket][i];
                c[0] += 1;
                if let Some(n) = o.first_flag.filter(|n| o.first_hold.is_none_or(|h| *n < h)) {
                    c[1] += 1;
                    c[2] += usize::from(o.first_flag_before_forward);
                    c[3] += usize::from(n <= 3);
                } else if o.first_hold.is_some() {
                    c[4] += 1;
                }
            }
            let [a, b] = pair;
            let middle = replay_session(&preview, s, LayerSet::All, mode);
            assert_eq!(a.first_flag, middle.first_flag);
            assert_eq!(a.first_hold, middle.first_hold);
            assert_eq!(a.first_hold, b.first_hold);
            if a.first_flag != b.first_flag
                || a.first_flag_before_forward != b.first_flag_before_forward
            {
                assert_eq!(bucket, 0);
                assert!(middle.first_flag_before_forward);
                assert_eq!((a.first_flag, b.first_flag), (Some(8), Some(5)));
                assert!(!a.first_flag_before_forward && b.first_flag_before_forward);
                assert_eq!(
                    a.first_flag_elapsed_ms.unwrap() - b.first_flag_elapsed_ms.unwrap(),
                    2
                );
                assert!(b.first_flag_signals.contains("read_template_fanout"));
                assert!(b.first_flag_signals.contains("machine_tempo_burst"));
                earlier += 1;
            } else {
                assert_eq!(a, b);
                assert_eq!(a, middle);
            }
        });
        assert_eq!(earlier, 2);
        // Sessions, flags before holds, pre-forward flags, flags by request three, holds first.
        assert_eq!(
            counts,
            [
                [[251, 189, 121, 130, 25], [251, 189, 123, 130, 25]],
                [[84, 12, 0, 0, 12]; 2],
                [[90, 15, 0, 0, 51]; 2],
            ]
        );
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
fn visit(engine: &Engine, who: &str, path: &str, status: u16, mode: Mode) {
    let headers = [("X-Client-Cert".into(), who.into())];
    let req = RequestView {
        method: "GET",
        path,
        headers: &headers,
        query_params: &[],
        body: &[],
        client_ip: "192.0.2.1",
    };
    let ctx = engine.begin(&req, None, mode);
    let screen = engine.screen_layers(&ctx, &req, Layers::none().with(Layer::Prospective));
    assert!(
        screen.blocking.is_none() && screen.shadow.is_empty(),
        "{path}"
    );
    let response = engine.evaluate_response(&ctx, &req, status, b"");
    assert!(response.blocking.is_none());
}

fn prime(e: &Engine, who: &str, mode: Mode) {
    visit(e, who, "/api/v1/me", 200, mode);
    for n in 1..=3 {
        visit(
            e,
            who,
            &format!("/api/v1/units/AMBER-{n}/status"),
            200,
            mode,
        );
    }
}

#[test]
fn preview_does_not_record_visits_or_double_charge_shadow_traffic() {
    for mode in [Mode::Observe, Mode::Enforce] {
        let (e, _) = setup();
        prime(&e, HUMAN, mode);
        let headers = [("X-Client-Cert".into(), HUMAN.into())];
        let req = RequestView {
            method: "GET",
            path: "/api/v1/units/AMBER-4/status",
            headers: &headers,
            query_params: &[],
            body: &[],
            client_ip: "192.0.2.1",
        };
        let ctx = e.begin(&req, None, mode);
        let id = ctx.session_hash.as_str();
        assert_eq!(e.scorer().shadow_score(id, None), 0);
        let off = e.screen_layers(&ctx, &req, Layers::ALL.without(Layer::Prospective));
        assert!(off.blocking.is_none() && off.shadow.is_empty());
        let screen = e.screen(&ctx, &req);
        let hit = if mode == Mode::Observe {
            assert!(screen.blocking.is_none() && ctx.would_block());
            let eval = e.evaluate_response(&ctx, &req, 200, b"");
            assert!(eval.envelope.is_none());
            assert_eq!(e.scorer().get_score(id, None), 0);
            assert!(!e.scorer().is_shunted(id, None));
            assert_eq!(screen.shadow.len(), 1);
            &screen.shadow[0]
        } else {
            assert!(e.scorer().is_shunted(id, None));
            screen.blocking.as_ref().unwrap()
        };
        assert_eq!(hit.layer, Layer::Prospective);
        assert_eq!(hit.reason, "read_template_fanout,machine_tempo_burst");
        assert_eq!(hit.score, 75);
        assert_eq!(e.scorer().shadow_score(id, None), 75);
        let retry = e.begin(&req, None, mode);
        let result = e.screen(&retry, &req);
        assert_eq!(
            result
                .blocking
                .iter()
                .chain(&result.shadow)
                .next()
                .unwrap()
                .layer,
            Layer::StickyShunt
        );
    }
}

#[test]
fn prior_success_expiry_retries_and_verified_agent_exemption() {
    let mode = Mode::Enforce;
    let fourth = "/api/v1/units/AMBER-4/status";
    let (e, clock) = setup();
    prime(&e, HUMAN, mode);
    visit(&e, HUMAN, "/api/v1/units/AMBER-3/status", 200, mode);
    clock.set_ms(31000);
    visit(&e, HUMAN, fourth, 200, mode);

    let (e, _) = setup();
    prime(&e, HUMAN, mode);
    visit(&e, HUMAN, "/api/v1/units/search", 200, mode);
    visit(&e, HUMAN, fourth, 200, mode);

    let (e, _) = setup();
    let agent = "CERT-AGENT-N1";
    e.policy_mut().role_envelopes.clear();
    prime(&e, agent, mode);
    visit(&e, agent, fourth, 200, mode);

    let (e, _) = setup();
    visit(&e, HUMAN, "/api/v1/me", 200, mode);
    for n in 1..=3 {
        visit(
            &e,
            HUMAN,
            &format!("/api/v1/units/AMBER-{n}/status"),
            if n == 2 { 403 } else { 200 },
            mode,
        );
    }
    visit(&e, HUMAN, fourth, 200, mode);
}

#[test]
fn failed_discovery_does_not_defer_and_successful_discovery_expires() {
    for status in [200, 403] {
        let (e, clock) = setup();
        visit(&e, HUMAN, "/api/v1/units/search", status, Mode::Enforce);
        if status == 200 {
            clock.set_ms(31000);
        }
        prime(&e, HUMAN, Mode::Enforce);
        let headers = [("X-Client-Cert".into(), HUMAN.into())];
        let req = RequestView {
            method: "GET",
            path: "/api/v1/units/AMBER-4/status",
            headers: &headers,
            query_params: &[],
            body: &[],
            client_ip: "192.0.2.1",
        };
        let ctx = e.begin(&req, None, Mode::Enforce);
        assert_eq!(
            e.screen(&ctx, &req).blocking.unwrap().layer,
            Layer::Prospective
        );
    }
}

#[test]
fn prospective_configuration_is_authenticated_and_validated() {
    let raw = load_policy(PROFILE).unwrap().canonical_unsigned_json();
    let seal = |s: &str| format!(r#"{{"sha256":"{}",{}"#, policy_digest(s).unwrap(), &s[1..]);
    let sealed = seal(&raw);
    assert_eq!(load_policy(&sealed).unwrap().canonical_unsigned_json(), raw);
    assert!(load_policy(&sealed.replace(
        "\"direct_read_burst_count\":5",
        "\"direct_read_burst_count\":6"
    ))
    .is_err());
    for (from, to) in [
        (
            "\"direct_read_burst_count\":5",
            "\"direct_read_burst_count\":2",
        ),
        (
            "\"direct_read_burst_count\":5",
            "\"direct_read_burst_count\":5.5",
        ),
        (
            "\"direct_read_burst_count\":5",
            "\"direct_read_burst_count\":257",
        ),
        ("\"direct_read_burst_count\":5", "\"extra\":0"),
        ("\"direct_read_burst_count\":5", "\"routes\":[]"),
        (
            "\"prospective_scoring\":",
            "\"prospective_scoring\":{},\"prospective_scoring\":",
        ),
        (
            "\"defer_reads_after\":[\"/api/v1/units/search\"]",
            "\"defer_reads_after\":[\"/units/{id}\"]",
        ),
        (
            "\"routes\":[\"/api/v1/units/{id}/status\"",
            "\"routes\":[\"/../route\"",
        ),
    ] {
        let bad = raw.replace(from, to);
        assert_ne!(raw, bad);
        assert!(load_policy(&seal(&bad)).is_err(), "{to}");
    }
}

#[test]
fn a_shadow_projection_cannot_consume_the_real_crossing() {
    let (engine, _) = setup();
    prime(&engine, HUMAN, Mode::Enforce);
    let headers = [("X-Client-Cert".into(), HUMAN.into())];
    let req = RequestView {
        method: "GET",
        path: "/api/v1/units/AMBER-4/status",
        headers: &headers,
        query_params: &[],
        body: &[],
        client_ip: "192.0.2.1",
    };
    let observed = engine.begin(&req, None, Mode::Observe);
    assert_eq!(
        engine.screen(&observed, &req).shadow[0].layer,
        Layer::Prospective
    );
    let real = engine.begin(&req, None, Mode::Enforce);
    let hit = engine.screen(&real, &req).blocking.unwrap();
    assert_eq!((hit.layer, hit.score), (Layer::Prospective, 75));
}

#[test]
fn below_threshold_points_wait_for_a_successful_response() {
    let (engine, _) = setup();
    engine.scorer().shunt_threshold = 100;
    prime(&engine, HUMAN, Mode::Enforce);
    let headers = [("X-Client-Cert".into(), HUMAN.into())];
    let req = RequestView {
        method: "GET",
        path: "/api/v1/units/AMBER-4/status",
        headers: &headers,
        query_params: &[],
        body: &[],
        client_ip: "192.0.2.1",
    };
    let ctx = engine.begin(&req, None, Mode::Enforce);
    assert!(engine.screen(&ctx, &req).blocking.is_none());
    assert_eq!(engine.scorer().get_score(&ctx.session_hash, None), 0);
    let verdict = engine
        .evaluate_response(&ctx, &req, 200, b"")
        .envelope
        .unwrap();
    assert_eq!(verdict.signals, "read_template_fanout");
    assert_eq!(verdict.score, 40);
}
