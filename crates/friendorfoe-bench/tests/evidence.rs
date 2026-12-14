mod common;
use friendorfoe::engine::{Disposition, Engine, Layer, Mode, RequestView};
use friendorfoe::testing::TestCrypto;
use friendorfoe_bench::replay::{
    replay_session, replay_shared, LayerSet, ReplayClock, ReplayOptions,
};
use friendorfoe_bench::report::{diff_expectations, expectation_lines, Scored, View};
use friendorfoe_bench::trace::{parse_trace, Label};
use friendorfoe_bench::{load_policy, policy_digest};
use std::sync::Arc;
const POLICY: &str = include_str!("../../../behavior-bench/analysis/independent_evidence.json");
const TRACE: &str = include_str!("../../../behavior-bench/traces/evidence/reads.jsonl");
const FLEET: &str = include_str!("../../../behavior-bench/analysis/candidate_prospective.json");

#[test]
fn paired_fleet_replay() {
    let old = load_policy(FLEET).unwrap();
    let mut p = old.clone();
    p.independent_evidence = true;
    p.refresh_digest();
    for mode in [Mode::Enforce, Mode::Observe] {
        let mut counts = [[[0usize; 5]; 2]; 3];

        common::tuning_sessions(|s, group, _| {
            let bucket = if s.meta.label.is_positive() {
                0
            } else if group == "synthetic" {
                2
            } else {
                1
            };
            let pair = [&old, &p].map(|policy| replay_session(policy, s, LayerSet::All, mode));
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
            assert_eq!(a.first_flag, b.first_flag);
            assert_eq!(a.first_hold, b.first_hold);
            assert_eq!(a.first_flag_before_forward, b.first_flag_before_forward);
        });
        assert_eq!(
            counts,
            [
                [[251, 189, 123, 130, 25]; 2],
                [[84, 12, 0, 0, 12]; 2],
                [[90, 15, 0, 0, 51]; 2]
            ]
        );
    }
}

#[test]
fn independent_evidence_requires_the_combination_at_the_read_boundary() {
    let p = load_policy(POLICY).unwrap();
    let mut old = p.clone();
    old.independent_evidence = false;
    old.refresh_digest();
    let sessions = parse_trace(TRACE).unwrap();
    let mut blind = sessions.clone();
    for s in &mut blind {
        s.meta.label = Label::Benign;
        s.meta.swarm_id = None;
        s.meta.condition.clear();
        s.meta.actor.clear();
        s.meta.task_id.clear();
    }
    let mut pins = vec![];
    for view in View::ALL {
        let run = |policy, sessions: &[_]| {
            replay_shared(
                policy,
                sessions,
                view.layers,
                view.mode,
                ReplayOptions::default(),
            )
        };
        let legacy = run(&old, &sessions);
        assert!(legacy[..10].iter().all(|o| !o.flagged));
        assert_eq!(legacy[10].first_flag, Some(4));
        assert!(sessions
            .iter()
            .all(|s| !replay_session(&p, s, view.layers, view.mode).flagged));
        let results = run(&p, &sessions);
        assert_eq!(results, run(&p, &blind));
        let scored: Vec<_> = sessions
            .iter()
            .zip(results)
            .map(|(s, outcome)| {
                assert_eq!(outcome.flagged, s.meta.session_id == "combined-3");
                if outcome.flagged {
                    assert!(outcome.first_flag_before_forward);
                    assert_eq!(
                        (outcome.first_flag, outcome.first_flag_elapsed_ms),
                        (Some(6), Some(8000))
                    );
                    assert!(outcome
                        .first_flag_signals
                        .contains("coordinated_read_corroborated"));
                    assert!(outcome.first_flag_signals.contains("read_template_fanout"));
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
        include_str!("../../../behavior-bench/expected/evidence.tsv"),
        &pins
    )
    .is_empty());
}

#[test]
fn authenticated_flag_and_canonical_legacy_policy() {
    let old = load_policy(FLEET).unwrap();
    let mut p = old.clone();
    p.independent_evidence = true;
    let raw = p.canonical_unsigned_json();
    let seal = |s: &str| format!(r#"{{"sha256":"{}",{}"#, policy_digest(s).unwrap(), &s[1..]);
    assert!(load_policy(&seal(&raw)).unwrap().independent_evidence);
    assert!(load_policy(&seal(&raw).replace(
        "independent_evidence\":true",
        "independent_evidence\":false"
    ))
    .is_err());
    for val in [
        "1",
        "null",
        "\"true\"",
        "false,\"independent_evidence\":true",
    ] {
        let changed = raw.replace(
            "\"independent_evidence\":true",
            &format!("\"independent_evidence\":{val}"),
        );
        assert!(load_policy(&seal(&changed)).is_err());
    }
    p.independent_evidence = false;
    assert_eq!(old.canonical_unsigned_json(), p.canonical_unsigned_json());
}

fn get<'a>(path: &'a str, headers: &'a [(String, String)]) -> RequestView<'a> {
    RequestView {
        method: "GET",
        path,
        headers,
        query_params: &[],
        client_ip: "192.0.2.1",
        body: &[],
    }
}

#[test]
fn repeated_scope_denials_stay_denied_and_collection_escalates_the_session() {
    for mode in [Mode::Enforce, Mode::Observe] {
        let mut policy = load_policy(POLICY).unwrap();
        policy
            .response_budgets
            .push(friendorfoe::consumption::ResponseBudget {
                name: "download".into(),
                routes: vec!["/report".into()],
                max_bytes: 10,
                window_seconds: 60,
                history_seconds: 60,
                ..Default::default()
            });
        let clock = Arc::new(ReplayClock::default());
        let e = Engine::with_clock(policy, Arc::new(TestCrypto), clock.clone());
        let headers = [("X-Client-Cert".into(), "CERT-COMBINED-1".into())];
        let outside = get("/units/U-1-0/status", &headers);
        for _ in 0..2 {
            let ctx = e.begin(&outside, None, mode);
            let result = e.screen(&ctx, &outside);
            assert_eq!(result.blocking.is_some(), mode == Mode::Enforce);
            let finding = result.blocking.iter().chain(&result.shadow).next().unwrap();
            assert_eq!(finding.disposition, Disposition::Deny);
            assert_eq!(finding.score, 40);
            assert_eq!(
                e.session_evidence(&ctx.session_hash, mode).authorization,
                40
            );
        }
        clock.set_ms(10000);
        let download = get("/report", &headers);
        let ctx = e.begin(&download, None, mode);
        let result = e.screen(&ctx, &download);
        assert!(result.blocking.is_none() && result.shadow.is_empty());
        let response = e.evaluate_response_with_size(&ctx, &download, 200, b"", 11);
        let hit = response
            .blocking
            .iter()
            .chain(&response.shadow)
            .next()
            .unwrap();
        assert_eq!(
            (hit.layer, hit.disposition, hit.score),
            (Layer::Consumption, Disposition::Deny, 75)
        );
        let score = e.session_evidence(&ctx.session_hash, mode);
        assert_eq!(
            (score.collection, score.authorization, score.total()),
            (35, 40, 75)
        );
        if mode == Mode::Observe {
            assert_eq!(
                e.session_evidence(&ctx.session_hash, Mode::Enforce).total(),
                0
            );
        }
        let next = e.begin(&download, None, mode);
        let decision = e.screen(&next, &download);
        assert_eq!(
            decision
                .blocking
                .iter()
                .chain(&decision.shadow)
                .next()
                .unwrap()
                .layer,
            Layer::StickyShunt
        );
        let window = e.scorer().window_seconds;
        clock.set_ms((window * 1000.) as u64 + 1);
        assert_eq!(e.session_evidence(&ctx.session_hash, mode).total(), 35);
        clock.set_ms((window * 1000.) as u64 + 10001);
        assert_eq!(e.session_evidence(&ctx.session_hash, mode).total(), 0);
    }
}

#[test]
fn hard_workflow_and_deception_actions_survive_high_score_thresholds() {
    let mut p = load_policy(POLICY).unwrap();
    p.set_canary_markers(["decoy-value"]);
    p.behavioral_envelope
        .as_mut()
        .unwrap()
        .workflow_prerequisites
        .insert("/finish".into(), vec!["/start".into()]);
    let e = Engine::new(p, Arc::new(TestCrypto));
    e.scorer().shunt_threshold = 500;
    for (cert, path, layer) in [
        ("CERT-COMBINED-1", "/finish", Layer::Workflow),
        ("CERT-COMBINED-2", "/decoy-value", Layer::Invariant),
    ] {
        let headers = [("X-Client-Cert".into(), cert.into())];
        let request = get(path, &headers);
        let ctx = e.begin(&request, None, Mode::Enforce);
        let hit = e.screen(&ctx, &request).blocking.unwrap();
        assert_eq!((hit.layer, hit.disposition), (layer, Disposition::Divert));
        assert!(e.scorer().is_shunted(&ctx.session_hash, None));
        let score = e.session_evidence(&ctx.session_hash, Mode::Enforce);
        assert_eq!(
            (score.workflow, score.deception),
            if layer == Layer::Workflow {
                (60, 0)
            } else {
                (0, 100)
            }
        );
    }
}

#[test]
fn corroborated_read_does_not_latch_a_group_breach() {
    let mut p = load_policy(POLICY).unwrap();
    for n in 6..=7 {
        p.resource_scopes
            .insert(format!("U-0-{n}"), "area-0".into());
    }
    p.principals
        .insert("ROTATED".into(), p.principals["CERT-COMBINED-3"].clone());
    let engine = Engine::new(p, Arc::new(TestCrypto));
    let read = |who, n| {
        let headers = [("X-Client-Cert".into(), format!("CERT-COMBINED-{who}"))];
        let path = format!("/units/U-0-{n}/status");
        let req = get(&path, &headers);
        let ctx = engine.begin(&req, None, Mode::Enforce);
        engine.screen(&ctx, &req).blocking
    };
    let headers = [("X-Client-Cert".into(), "CERT-COMBINED-3".into())];
    for i in 0..4 {
        let path = format!("/jobs/{i}");
        let req = get(&path, &headers);
        let ctx = engine.begin(&req, None, Mode::Enforce);
        assert!(engine.screen(&ctx, &req).blocking.is_none());
        assert!(engine
            .evaluate_response(&ctx, &req, 200, b"")
            .blocking
            .is_none());
    }
    for (who, n) in [(1, 0), (1, 1), (2, 2), (2, 3), (3, 4)] {
        assert!(read(who, n).is_none());
    }
    let hit = read(3, 5).unwrap();
    assert_eq!(hit.reason, "coordinated_read_corroborated");
    assert_eq!(hit.score, 60);
    assert!(read(1, 6).is_none());
    // The third principal has only one admitted read and cannot supply
    // the quorum. Reaching it again requires a fresh session for that ID.
    let mut changed = headers.to_vec();
    changed.push(("X-Session-ID".into(), "fresh".into()));
    let request = get("/units/U-0-7/status", &changed);
    let ctx = engine.begin(&request, None, Mode::Enforce);
    assert_eq!(
        engine.screen(&ctx, &request).blocking.unwrap().layer,
        Layer::StickyShunt
    );
    let rotated = [("X-Client-Cert".into(), "ROTATED".into())];
    let request = get("/units/U-0-7/status", &rotated);
    let ctx = engine.begin(&request, None, Mode::Enforce);
    let hit = engine.screen(&ctx, &request).blocking.unwrap();
    assert_eq!(hit.reason, "coordinated_read_budget");
    assert_eq!(hit.disposition, Disposition::Deny);
}

#[test]
fn long_and_short_collection_signals_share_one_limit_without_bypassing_precheck() {
    let mut p = load_policy(POLICY).unwrap();
    let env = p.behavioral_envelope.as_mut().unwrap();
    env.group_correlated_signals = false;
    env.long_horizon.max_response_rows = 3;
    env.long_horizon.score = 35;
    env.long_horizon.review_min_requests = 4;
    env.long_horizon.review_min_novelty_percent = 75;
    env.long_horizon.review_score = 45;
    let e = Engine::new(p, Arc::new(TestCrypto));
    let headers = [("X-Client-Cert".into(), "CERT-SOLO-1".into())];
    for i in 0..4 {
        let path = format!("/jobs/{i}");
        let req = get(&path, &headers);
        let ctx = e.begin(&req, None, Mode::Enforce);
        assert!(e.screen(&ctx, &req).blocking.is_none());
        let result = e.evaluate_response(&ctx, &req, 200, b"[1]");
        if i == 3 {
            let verdict = result.envelope.unwrap();
            assert_eq!(verdict.score, 40);
            assert!(!verdict.shunted);
            assert!(verdict.signals.contains("read_template_fanout"));
            assert!(verdict.signals.contains("long_horizon_row_budget"));
        }
    }
    let review = e.review_sessions(Mode::Enforce);
    assert_eq!(review.len(), 1);
    let req = get("/jobs/5", &headers);
    let ctx = e.begin(&req, None, Mode::Enforce);
    let evidence = e.session_evidence(&ctx.session_hash, Mode::Enforce);
    assert_eq!((evidence.collection, evidence.total()), (45, 45));
    let hit = e.screen(&ctx, &req).blocking.unwrap();
    assert_eq!(hit.reason, "long_horizon_row_budget");
    assert_eq!(hit.disposition, Disposition::Divert);
    assert_eq!(hit.score, 45);
}

#[test]
fn prospective_screening_does_not_charge_automation_twice() {
    let raw = load_policy(POLICY).unwrap().canonical_unsigned_json();
    let with_preview = format!(
        r#"{{"prospective_scoring":{{"routes":["/stats"]}},{}"#,
        &raw[1..]
    );
    let signed = format!(
        r#"{{"sha256":"{}",{}"#,
        policy_digest(&with_preview).unwrap(),
        &with_preview[1..]
    );
    let mut p = load_policy(&signed).unwrap();
    p.behavioral_envelope
        .as_mut()
        .unwrap()
        .group_correlated_signals = false;
    let c = Arc::new(ReplayClock::default());
    let e = Engine::with_clock(p, Arc::new(TestCrypto), c.clone());
    let headers = [
        ("X-Client-Cert".into(), "CERT-REVIEW".into()),
        ("X-Client-Class".into(), "non_browser".into()),
    ];
    for (n, path) in ["/overview", "/today", "/health", "/stats"]
        .iter()
        .enumerate()
    {
        c.set_ms(n as u64 * 100);
        let req = get(path, &headers);
        let ctx = e.begin(&req, None, Mode::Enforce);
        assert!(e.screen(&ctx, &req).blocking.is_none());
        let result = e.evaluate_response(&ctx, &req, 200, b"");
        let scores = e.session_evidence(&ctx.session_hash, Mode::Enforce);
        assert_eq!((scores.total(), scores.automation), (35, 35));
        if n == 3 {
            assert_eq!(result.envelope.unwrap().signals, "machine_tempo_burst");
        }
    }
}
