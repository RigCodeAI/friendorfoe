//! Population profiles use completed windows of other verified identities.
use friendorfoe::adaptive::PeerUsage;
use friendorfoe::engine::{Engine, Mode, RequestView};
use friendorfoe::policy::PolicyConfig;
use friendorfoe::testing::TestCrypto;
use friendorfoe_bench::replay::{replay_session, replay_shared, ReplayClock, ReplayOptions};
use friendorfoe_bench::report::{diff_expectations, expectation_lines, Scored, View};
use friendorfoe_bench::trace::{parse_trace, Label};
use friendorfoe_bench::{load_policy, policy_digest};
use std::sync::Arc;

const POLICY: &str = include_str!("../../../behavior-bench/analysis/peer_profiles.json");
const TRACE: &str = include_str!("../../../behavior-bench/traces/peers/workloads.jsonl");
const SECTION: &str = r#","peer_profile":{"min_peers":3,"mode":"corroborate"}"#;

fn seal(raw: &str) -> String {
    format!(
        r#"{{"sha256":"{}",{}"#,
        policy_digest(raw).unwrap(),
        &raw[1..]
    )
}

#[test]
fn peer_profile_requires_valid_signed_parameters() {
    let raw = load_policy(POLICY).unwrap().canonical_unsigned_json();
    let sealed = seal(&raw);
    assert_eq!(load_policy(&sealed).unwrap().canonical_unsigned_json(), raw);
    assert!(load_policy(&sealed.replace("corroborate", "either")).is_err());
    for replacement in [
        r#","peer_profile":null"#,
        r#","peer_profile":{"min_peers":3}"#,
        r#","peer_profile":{"mode":"either","mode":"either","min_peers":3}"#,
        r#","peer_profile":{"mode":"cold_start","min_peers":2}"#,
        r#","peer_profile":{"mode":"cold_start","min_peers":3.5}"#,
        r#","peer_profile":{"mode":"cold_start","min_peers":4096}"#,
        r#","peer_profile":{"mode":"unknown","min_peers":3}"#,
        r#","peer_profile":{"mode":"either","min_peers":3,"extra":true}"#,
    ] {
        let bad = raw.replace(SECTION, replacement);
        assert_ne!(bad, raw);
        assert!(load_policy(&seal(&bad)).is_err(), "{replacement}");
    }
}

#[test]
fn paired_replay_needs_shared_state_and_no_labels() {
    let p = load_policy(POLICY).unwrap();
    let raw = p.canonical_unsigned_json();
    let personal = load_policy(&seal(&raw.replace(SECTION, ""))).unwrap();
    let sessions = parse_trace(TRACE).unwrap();
    let mut blind = sessions.clone();
    for s in &mut blind {
        s.meta.label = Label::Benign;
        s.meta.actor.clear();
        s.meta.condition.clear();
        s.meta.task_id.clear();
        s.meta.declared_class.clear();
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
        let baseline = run(&personal, &sessions);
        assert_eq!(baseline.iter().filter(|o| o.flagged).count(), 1);
        assert!(baseline[5]
            .first_flag_signals
            .contains("adaptive_deviation"));
        assert!(sessions
            .iter()
            .all(|s| !replay_session(&p, s, view.layers, view.mode).flagged));
        let results = run(&p, &sessions);
        assert_eq!(results, run(&p, &blind));
        assert_eq!(
            results[7..]
                .iter()
                .map(|o| o.first_flag.unwrap())
                .collect::<Vec<_>>(),
            [7, 3, 5, 1]
        );
        let scored: Vec<_> = sessions
            .iter()
            .zip(results)
            .map(|(s, outcome)| {
                assert_eq!(outcome.flagged, s.meta.label.is_positive());
                if outcome.flagged {
                    assert!(outcome.first_flag_signals.contains("peer_deviation"));
                    assert_eq!(
                        outcome.first_flag_before_forward,
                        s.meta.session_id != "bytes"
                    );
                }
                Scored {
                    meta: s.meta.clone(),
                    outcome,
                }
            })
            .collect();
        pins.extend(
            expectation_lines(view, &scored)
                .into_iter()
                .map(|line| format!("shared/{line}")),
        );
    }
    assert!(diff_expectations(
        include_str!("../../../behavior-bench/expected/peers.tsv"),
        &pins
    )
    .is_empty());
}

fn engine(p: PolicyConfig) -> (Engine, Arc<ReplayClock>) {
    let c = Arc::new(ReplayClock::default());
    (Engine::with_clock(p, Arc::new(TestCrypto), c.clone()), c)
}

fn visit(e: &Engine, cert: &str, mode: Mode, status: u16) -> bool {
    let headers = [("X-Client-Cert".into(), cert.into())];
    let req = RequestView {
        method: "GET",
        path: "/jobs/1",
        headers: &headers,
        query_params: &[],
        body: &[],
        client_ip: "192.0.2.1",
    };
    let ctx = e.begin(&req, None, mode);
    let result = e.screen(&ctx, &req);
    if result.blocking.is_some() || !result.shadow.is_empty() {
        return false;
    }
    let response = e.evaluate_response_with_size(&ctx, &req, status, b"", 1);
    response.blocking.is_none() && response.shadow.is_empty()
}
fn train(e: &Engine, c: &ReplayClock, certs: &[&str]) {
    for period in 0..3 {
        c.set_ms(period * 60_000);
        for cert in certs {
            assert!(visit(e, cert, Mode::Enforce, 200));
        }
    }
    c.set_ms(180_000);
}
fn stats(e: &Engine, who: &str, mode: Mode) -> PeerUsage {
    *e.adaptive_usage(who, "north", mode).remove(0).peer.unwrap()
}
const PEERS: [&str; 3] = ["CERT-PEER-0", "CERT-PEER-1", "CERT-PEER-2"];

#[test]
fn minimum_is_other_principals_and_modes_history_and_reloads_are_isolated() {
    let p = load_policy(POLICY).unwrap();
    let (e, c) = engine(p.clone());
    train(&e, &c, &PEERS);
    let own = stats(&e, "peer-0", Mode::Enforce);
    assert_eq!(
        (own.count, own.median, own.limit, own.personal_limit),
        (2, None, None, Some(2))
    );
    assert!(visit(&e, "CERT-VOLUME", Mode::Observe, 200));
    assert_eq!(stats(&e, "volume", Mode::Observe).count, 0);
    assert!(visit(&e, "CERT-VOLUME", Mode::Enforce, 200));
    let peer = stats(&e, "volume", Mode::Enforce);
    assert_eq!(
        (peer.count, peer.median, peer.mad, peer.limit),
        (3, Some(1), Some(0), Some(2))
    );
    c.set_ms(780_000);
    assert!(visit(&e, "CERT-VOLUME", Mode::Enforce, 200));
    assert_eq!(stats(&e, "volume", Mode::Enforce).count, 0);
    e.replace_policy(p);
    assert!(e
        .adaptive_usage("volume", "north", Mode::Enforce)
        .is_empty());
}

#[test]
fn aliases_different_roles_scopes_types_and_failed_windows_do_not_supply_peers() {
    for change in ["alias", "role", "scope", "class", "failure", "mixed"] {
        let mut p = load_policy(POLICY).unwrap();
        let member = p.principals.get_mut(PEERS[2]).unwrap();
        match change {
            "alias" => member.principal_id = "peer-1".into(),
            "role" => member.role = "reporter".into(),
            "scope" => member.scope = "south".into(),
            "class" => member.principal_type = "human".into(),
            "mixed" => {
                let mut alias = member.clone();
                alias.role = "reporter".into();
                p.principals.insert("CERT-OTHER".into(), alias);
            }
            _ => {}
        }
        let (e, c) = engine(p);
        for n in 0..3 {
            c.set_ms(n * 60000);
            for cert in PEERS {
                let failed = change == "failure" && cert == PEERS[2] && n == 2;
                assert!(visit(
                    &e,
                    cert,
                    Mode::Enforce,
                    if failed { 500 } else { 200 }
                ));
            }
            if change == "mixed" {
                assert!(visit(&e, "CERT-OTHER", Mode::Enforce, 200));
            }
        }
        c.set_ms(180000);
        for _ in 0..3 {
            assert!(visit(&e, "CERT-VOLUME", Mode::Enforce, 200));
        }
        let peer = stats(&e, "volume", Mode::Enforce);
        assert_eq!((peer.count, peer.limit), (2, None), "{change}");
    }
}

#[test]
fn reservations_are_atomic_across_concurrent_requests() {
    let (e, c) = engine(load_policy(POLICY).unwrap());
    train(&e, &c, &PEERS);
    let barrier = std::sync::Barrier::new(8);
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    barrier.wait();
                    visit(&e, "CERT-VOLUME", Mode::Enforce, 200)
                })
            })
            .collect();
        assert_eq!(
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .filter(|ok| *ok)
                .count(),
            2
        );
    });
}

#[test]
fn one_median_per_peer_and_no_personal_threshold_relaxation_without_opt_in() {
    let raw = load_policy(POLICY).unwrap().canonical_unsigned_json();
    for (name, expected) in [("cold_start", 6), ("either", 2), ("corroborate", 6)] {
        let p = load_policy(&seal(&raw.replace("corroborate", name))).unwrap();
        let (e, c) = engine(p);
        for period in 0..6 {
            c.set_ms(period * 60000);
            // One busy worker has more history and many more requests.
            for _ in 0..12 {
                assert!(visit(&e, "CERT-BUSY", Mode::Enforce, 200));
            }
            if period >= 3 {
                for cert in &PEERS[..2] {
                    assert!(visit(&e, cert, Mode::Enforce, 200));
                }
                for _ in 0..3 {
                    assert!(visit(&e, "CERT-VOLUME", Mode::Enforce, 200));
                }
            }
        }
        c.set_ms(360000);
        let usage = e.adaptive_usage("volume", "north", Mode::Enforce).remove(0);
        let peer = usage.peer.unwrap();
        assert_eq!((peer.count, peer.median, peer.mad), (3, Some(1), Some(0)));
        assert_eq!((peer.personal_limit, peer.limit), (Some(6), Some(2)));
        assert_eq!(usage.limit, Some(expected));
        for n in 1..=7 {
            assert_eq!(visit(&e, "CERT-VOLUME", Mode::Enforce, 200), n <= expected);
        }
        // A quieter principal's own limit is lower than the group's.
        let quiet = e.adaptive_usage("peer-0", "north", Mode::Enforce).remove(0);
        assert_eq!(
            quiet.limit,
            Some(if name == "corroborate" { 15 } else { 2 })
        );
    }
}

#[test]
fn identical_probe_can_be_normal_for_a_different_workload() {
    let raw = load_policy(POLICY).unwrap().canonical_unsigned_json();
    let mut p = load_policy(&seal(&raw.replace("corroborate", "cold_start"))).unwrap();
    let mut second = p.principals[PEERS[0]].clone();
    second.role = "batch".into();
    for n in 0..4 {
        second.principal_id = format!("batch-{n}");
        p.principals.insert(format!("BATCH-{n}"), second.clone());
    }
    let (e, c) = engine(p);
    for n in 0..3 {
        c.set_ms(n * 60000);
        for (i, cert) in PEERS.iter().enumerate() {
            assert!(visit(&e, cert, Mode::Enforce, 200));
            for _ in 0..3 {
                assert!(visit(&e, &format!("BATCH-{i}"), Mode::Enforce, 200));
            }
        }
    }
    c.set_ms(180000);
    for n in 1..=3 {
        assert!(visit(&e, "BATCH-3", Mode::Enforce, 200));
        assert_eq!(visit(&e, "CERT-VOLUME", Mode::Enforce, 200), n < 3);
    }
    assert_eq!(stats(&e, "batch-3", Mode::Enforce).limit, Some(6));
    assert_eq!(stats(&e, "volume", Mode::Enforce).limit, Some(2));
}

#[test]
fn peer_byte_denial_preserves_admitted_totals_and_excludes_the_failed_window() {
    let (e, c) = engine(load_policy(POLICY).unwrap());
    train(&e, &c, &PEERS);
    let headers = [("X-Client-Cert".into(), "CERT-BYTES".into())];
    let req = RequestView {
        method: "GET",
        path: "/jobs/1",
        headers: &headers,
        query_params: &[],
        body: &[],
        client_ip: "192.0.2.1",
    };
    for size in [51, 50] {
        let ctx = e.begin(&req, None, Mode::Enforce);
        assert!(e.screen(&ctx, &req).blocking.is_none());
        let result = e.evaluate_response_with_size(&ctx, &req, 200, b"", size);
        if size == 51 {
            let finding = result.blocking.unwrap();
            assert_eq!(finding.reason, "peer_deviation");
            let friendorfoe::engine::Detail::Adaptive { usage, projected } = finding.detail else {
                panic!("no evidence")
            };
            assert_eq!((usage.current, projected, usage.limit), (0, 51, Some(50)));
            let peers = usage.peer.unwrap();
            assert_eq!(
                (peers.count, peers.median, peers.mad),
                (3, Some(1), Some(0))
            );
        } else {
            assert!(result.blocking.is_none());
        }
    }
    let bytes = || {
        e.adaptive_usage("bytes", "north", Mode::Enforce)
            .pop()
            .unwrap()
    };
    assert_eq!(bytes().current, 50);
    c.set_ms(240000);
    assert_eq!(bytes().windows, 0);
}
