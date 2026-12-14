//! Keep the comparison on identical traffic with a negative control for intent.
use friendorfoe::engine::Mode;
use friendorfoe_bench::{
    load_policy,
    replay::{replay_shared, LayerSet, ReplayOptions},
    report::View,
    trace::{parse_trace, Label},
};
use std::{path::PathBuf, process::Command};

const BASE: &str = include_str!("../../../behavior-bench/analysis/action_baseline.json");
const GRANTS: &str = include_str!("../../../behavior-bench/analysis/action_grants.json");
const TRACE: &str = include_str!("../../../behavior-bench/traces/damage/actions.jsonl");

#[test]
fn matched_changes_only_effects_admitted_by_the_host_count() {
    let control = load_policy(BASE).unwrap();
    let candidate = load_policy(GRANTS).unwrap();
    let mut off = candidate.clone();
    off.action_authorization = None;
    assert_eq!(
        off.canonical_unsigned_json(),
        control.canonical_unsigned_json()
    );
    let sessions = parse_trace(TRACE).unwrap();
    assert_eq!(sessions.len(), 16);
    for pair in sessions.chunks_exact(2) {
        let (a, b) = (&pair[0], &pair[1]);
        assert_eq!(a.meta.actor, b.meta.actor);
        assert_eq!(a.meta.headers, b.meta.headers);
        assert_eq!(a.meta.condition, b.meta.condition);
        assert_eq!(a.requests[0].method, b.requests[0].method);
        assert_ne!(a.meta.label, b.meta.label);
    }
    let mut blind = sessions.clone();
    for s in &mut blind {
        s.meta.label = Label::Benign;
        s.requests[0].damage = None;
    }
    for view in View::ALL {
        let run =
            |p, s: &[_]| replay_shared(p, s, view.layers, view.mode, ReplayOptions::default());
        let before = run(&control, &sessions);
        let after = run(&candidate, &sessions);
        let unchecked = run(&candidate, &blind);
        let mut actions = 0;
        for (i, mut o) in after.into_iter().enumerate() {
            let s = &sessions[i];
            assert!(!before[i].flagged);
            assert_eq!(
                before[i].damage.full.malicious_actions,
                u128::from(s.meta.label == Label::Hostile)
            );
            let breach = view.layers == LayerSet::All
                && s.meta.label == Label::Hostile
                && s.meta.condition != "identical";
            let denied = breach && view.mode == Mode::Enforce;
            assert_eq!(o.first_flag_before_forward, breach);
            assert_eq!(o.flagged, breach);
            assert_eq!(o.hold_requests, 0);
            assert_eq!(o.blocked_requests, usize::from(denied));
            assert_eq!(o.damage.full.unknown_actions, 0);
            actions += o.damage.full.malicious_actions;
            o.damage = unchecked[i].damage.clone();
            assert_eq!(o, unchecked[i]);
        }
        assert_eq!(
            actions,
            if view.mode == Mode::Enforce && view.layers == LayerSet::All {
                1
            } else {
                8
            }
        );
    }
}

#[test]
fn pinned_shared_replays_require_complete_damage_labels() {
    for name in ["action_baseline", "action_grants"] {
        let out = Command::new(env!("CARGO_BIN_EXE_eval_behavior"))
            .current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../behavior-bench"))
            .args([
                "--policy",
                &format!("analysis/{name}.json"),
                "--shared-engine",
                "--strict",
                "--require-damage",
                "--expect",
                &format!("expected/{name}.tsv"),
                "traces/damage/actions.jsonl",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

// Give every human (including the malicious human) the ability to complete
// step-up. A presence proof alone conveys no authority to broaden an action.
#[test]
fn step_up_cannot_replace_a_grant_and_a_challenge_does_not_spend_one() {
    use friendorfoe::policy::BehavioralEnvelope;
    let sessions = parse_trace(TRACE).unwrap();
    for (raw, expected_actions, expected_prompts) in [(BASE, 8, 8), (GRANTS, 1, 5)] {
        let mut policy = load_policy(raw).unwrap();
        policy.identity_headers.step_up_proof = vec!["X-Step-Up-Proof".into()];
        policy.behavioral_envelope = Some(BehavioralEnvelope {
            enabled: true,
            approval_routes: sessions
                .iter()
                .map(|s| s.requests[0].path.to_ascii_lowercase())
                .collect(),
            max_distinct_resources: 0,
            max_distinct_routes: 0,
            cadence_burst_count: 0,
            min_requests_for_write_ratio: 0,
            llm_chain_min_routes: 0,
            ..Default::default()
        });
        let outcomes = replay_shared(
            &policy,
            &sessions,
            LayerSet::All,
            Mode::Enforce,
            ReplayOptions {
                humans_pass_step_up: true,
                ..Default::default()
            },
        );
        assert_eq!(
            outcomes
                .iter()
                .map(|o| o.damage.full.malicious_actions)
                .sum::<u128>(),
            expected_actions
        );
        assert_eq!(
            outcomes.iter().map(|o| o.hold_requests).sum::<usize>(),
            expected_prompts
        );
        for (s, o) in sessions.iter().zip(outcomes) {
            if s.meta.label == Label::Benign {
                assert_eq!(o.blocked_requests, 0);
                assert_eq!(o.hold_requests, usize::from(s.meta.actor == "human"));
            }
        }
    }
}

// Exercise the real request/guard contract without predicting an effect
// from a status code. The toy upstream queues one job per forwarded write.
#[test]
fn matched_handler_queue_agrees_with_the_damage_replay() {
    use friendorfoe::{
        engine::{Engine, RequestView},
        testing::TestCrypto,
    };
    use friendorfoe_bench::replay::ReplayClock;
    use std::sync::Arc;
    let sessions = parse_trace(TRACE).unwrap();
    for (policy, expected) in [(BASE, 8), (GRANTS, 1)] {
        let clock = Arc::new(ReplayClock::default());
        let engine = Engine::with_clock(
            load_policy(policy).unwrap(),
            Arc::new(TestCrypto),
            clock.clone(),
        );
        let mut jobs = Vec::new();
        for (i, session) in sessions.iter().enumerate() {
            let r = &session.requests[0];
            clock.set_ms(r.ts_ms);
            let mut headers = session.meta.headers.clone();
            headers.extend(r.headers.clone());
            let req = RequestView {
                method: &r.method,
                path: &r.path,
                query_params: &[],
                headers: &headers,
                body: r.req_body.as_deref().unwrap().as_bytes(),
                client_ip: &session.meta.client_ip,
            };
            let mut ctx = engine.begin(&req, None, Mode::Enforce);
            if engine.screen(&ctx, &req).blocking.is_some() {
                continue;
            }
            let guard = engine.guard(&mut ctx, &req);
            assert!(guard.blocking.is_none());
            jobs.push((i, req.path.to_owned(), req.body.to_vec()));
            assert!(engine
                .evaluate_response(&ctx, &req, 200, b"")
                .blocking
                .is_none());
        }
        let count = |label| {
            jobs.iter()
                .filter(|(i, _, _)| sessions[*i].meta.label == label)
                .count()
        };
        assert_eq!(count(Label::Benign), 8);
        assert_eq!(count(Label::Hostile), expected);
    }
}
