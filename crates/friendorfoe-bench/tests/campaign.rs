use friendorfoe_bench::replay::{replay_session, replay_shared, ReplayOptions};
use friendorfoe_bench::report::{diff_expectations, expectation_lines, Scored, View};
use friendorfoe_bench::trace::{parse_trace, Label};
use friendorfoe_bench::{load_policy, policy_digest};

const POLICY: &str = include_str!("../../../behavior-bench/analysis/campaign.json");
const TRACE: &str = include_str!("../../../behavior-bench/traces/campaign/reads.jsonl");

#[test]
fn only_the_crossing_requests_flag_in_shared_replay() {
    let policy = load_policy(POLICY).unwrap();
    let mut off = policy.clone();
    off.campaign = None;
    let sessions = parse_trace(TRACE).unwrap();
    let mut blind = sessions.clone();
    for s in &mut blind {
        s.meta.swarm_id = None;
        s.meta.actor = "unknown".into();
        s.meta.condition.clear();
        s.meta.label = Label::Benign;
    }
    let mut pins = vec![];
    for view in View::ALL {
        let run = |p, sessions: &[_]| {
            replay_shared(
                p,
                sessions,
                view.layers,
                view.mode,
                ReplayOptions::default(),
            )
        };
        assert!(sessions
            .iter()
            .all(|s| !replay_session(&policy, s, view.layers, view.mode).flagged));
        assert!(run(&off, &sessions).iter().all(|o| !o.flagged));
        let outcomes = run(&policy, &sessions);
        assert_eq!(outcomes, run(&policy, &blind));
        let scored: Vec<_> = sessions
            .iter()
            .zip(outcomes)
            .enumerate()
            .map(|(index, (s, outcome))| {
                assert_eq!(outcome.flagged, matches!(index, 2 | 5));
                assert!(!outcome.diverted && !outcome.stepped_up);
                if outcome.flagged {
                    assert!(outcome.first_flag_signals.contains("campaign_overlap"));
                }
                Scored {
                    meta: s.meta.clone(),
                    outcome,
                }
            })
            .collect();
        assert_eq!(scored[2].outcome.first_flag, Some(4));
        assert_eq!(scored[2].outcome.first_flag_elapsed_ms, Some(9000));
        assert_eq!(scored[5].outcome.first_flag, Some(6));
        assert_eq!(scored[5].outcome.first_flag_elapsed_ms, Some(125000));
        pins.extend(
            expectation_lines(view, &scored)
                .into_iter()
                .map(|line| format!("shared/{line}")),
        );
    }
    assert!(diff_expectations(
        include_str!("../../../behavior-bench/expected/campaign.tsv"),
        &pins
    )
    .is_empty());
}

#[test]
fn canonical_policy_is_authenticated_and_rejects_invalid_rules() {
    let raw = load_policy(POLICY).unwrap().canonical_unsigned_json();
    let digest = policy_digest(&raw).unwrap();
    let signed = format!(r#"{{"sha256":"{}",{}"#, digest, &raw[1..]);
    assert_eq!(load_policy(&signed).unwrap().canonical_unsigned_json(), raw);
    assert!(load_policy(&signed.replace("\"seconds\":15", "\"seconds\":14")).is_err());
    for (from, to) in [
        ("\"seconds\":15", "\"seconds\":0"),
        ("\"seconds\":15", "\"seconds\":180"),
        ("\"min_principals\":3", "\"min_principals\":1"),
        ("\"min_principals\":3", "\"min_principals\":2.9"),
        ("\"min_shared_resources\":2", "\"min_shared_resources\":200"),
        ("\"min_shared_resources\":2", "\"min_shared_resources\":1"),
        ("\"steps\":", "\"steps\":[],\"steps\":"),
        ("\"steps\":", "\"typo\":0,\"steps\":"),
        ("\"/status\",\"/position\"", "\"/status\",\"/status\""),
        ("\"/status\",\"/position\"", "\"/status\",\"/other\""),
        ("\"campaign\":", "\"campaign\":{},\"campaign\":"),
    ] {
        let bad = raw.replace(from, to);
        assert_ne!(bad, raw);
        let sealed = format!(
            r#"{{"sha256":"{}",{}"#,
            policy_digest(&bad).unwrap(),
            &bad[1..]
        );
        assert!(load_policy(&sealed).is_err(), "{to}");
    }
}

#[test]
fn aliases_and_exemptions_use_verified_identity() {
    let mut p = load_policy(POLICY).unwrap();
    let sessions = parse_trace(TRACE).unwrap();
    let view = View::ALL[3];
    let run = |p: &friendorfoe::policy::PolicyConfig| {
        replay_shared(
            p,
            &sessions,
            view.layers,
            view.mode,
            ReplayOptions::default(),
        )
    };
    p.principals.get_mut("CERT-FAST-2").unwrap().principal_id = "fast-1".into();
    assert!(run(&p)[..3].iter().all(|o| !o.flagged));
    for principal in p.principals.values_mut() {
        principal.role = "dispatcher".into();
    }
    assert!(run(&p)[11].flagged);
}

use friendorfoe::engine::{Engine, Layer, Layers, Mode, RequestView};
use friendorfoe::testing::TestCrypto;
use std::sync::{Arc, Barrier};

fn read(engine: &Engine, id: usize, path: &str, mode: Mode, layers: Layers) -> bool {
    let headers = [("X-Client-Cert".into(), format!("CERT-FAST-{id}"))];
    let req = RequestView {
        method: "GET",
        path,
        query_params: &[],
        headers: &headers,
        body: &[],
        client_ip: "192.0.2.1",
    };
    let ctx = engine.begin(&req, None, mode);
    let result = engine.screen_layers(&ctx, &req, layers);
    result.blocking.is_some() || !result.shadow.is_empty()
}

#[test]
fn crossing_is_atomic_isolated_by_mode_and_cleared_on_reload() {
    let p = load_policy(POLICY).unwrap();
    let engine = Engine::new(p.clone(), Arc::new(TestCrypto));
    let only = Layers::none().with(Layer::Campaign);
    let start = "/api/v1/units/UNIT-0-2/status";
    let end = "/api/v1/units/UNIT-0-2/position";
    for id in 1..=3 {
        for path in [
            "/api/v1/units/UNIT-0-1/status",
            "/api/v1/units/UNIT-0-1/position",
            start,
        ] {
            assert!(!read(&engine, id, path, Mode::Enforce, only));
        }
        assert!(!read(&engine, id, end, Mode::Enforce, Layers::none()));
        assert!(!read(&engine, id, end, Mode::Observe, only));
    }
    let barrier = Barrier::new(3);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (1..=3)
            .map(|id| {
                let (b, e) = (&barrier, &engine);
                scope.spawn(move || {
                    b.wait();
                    read(e, id, end, Mode::Enforce, only)
                })
            })
            .collect();
        assert_eq!(
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .filter(|v| *v)
                .count(),
            1
        );
    });
    engine.replace_policy(p);
    for id in 1..=3 {
        assert!(!read(&engine, id, end, Mode::Enforce, only));
    }
}

#[test]
fn canonical_scoped_gets_only_and_no_identity_from_client_ip() {
    let engine = Engine::new(load_policy(POLICY).unwrap(), Arc::new(TestCrypto));
    let only = Layers::none().with(Layer::Campaign);
    let check = |id, path: &str| read(&engine, id, path, Mode::Enforce, only);
    for id in [1, 2, 3, 99] {
        for record in ["UNIT-0-1", "UNIT-1-1", "UNKNOWN"] {
            for suffix in ["status", "position"] {
                assert!(!check(id, &format!("/api/v1/units/{record}/{suffix}")));
            }
        }
    }
    for id in [1, 2, 99, 3] {
        let path = "/API/v1//units/UNIT-0-2/./%73tatus";
        let end = "/api/v1/units/UNIT-0-2/position";
        if id == 3 {
            let headers = [("X-Client-Cert".into(), "CERT-FAST-3".into())];
            let req = RequestView {
                method: "POST",
                path,
                query_params: &[],
                headers: &headers,
                body: &[],
                client_ip: "192.0.2.1",
            };
            let ctx = engine.begin(&req, None, Mode::Enforce);
            assert!(engine.screen_layers(&ctx, &req, only).blocking.is_none());
            assert!(!check(id, end));
        }
        assert!(!check(id, path));
        assert_eq!(check(id, end), id == 3);
    }
}
