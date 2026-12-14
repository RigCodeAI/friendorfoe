#[path = "../examples/damage_matrix/suite.rs"]
mod suite;

use friendorfoe::engine::Mode;
use friendorfoe_bench::{
    load_policy,
    replay::{replay_shared, LayerSet, ReplayOptions},
    trace::{parse_trace, write_trace},
};

const SERVICE: &str = include_str!("../../../behavior-bench/traces/damage/impact_service.jsonl");
const WORKERS: &str = include_str!("../../../behavior-bench/traces/damage/impact_workers.jsonl");
const POLICY: &str = include_str!("../../../behavior-bench/analysis/impact_service.json");

#[test]
fn paired_workloads_are_pinned_and_compare_the_same_routes() {
    use std::collections::BTreeSet;
    for trace in [SERVICE, WORKERS] {
        let sessions = parse_trace(trace).unwrap();
        assert_eq!(parse_trace(&write_trace(&sessions)).unwrap(), sessions);
        let routes = |positive| {
            sessions
                .iter()
                .filter(|s| s.meta.label.is_positive() == positive)
                .flat_map(|s| {
                    s.requests
                        .iter()
                        .map(|r| (&s.meta.condition, &s.meta.actor, &r.method, &r.path))
                })
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(routes(true), routes(false));
    }
    assert_eq!(suite::run(), suite::PIN.replace("\r\n", "\n"));
}

#[test]
fn work_labels_never_influence_decisions_and_unknown_is_not_zero() {
    let p = load_policy(POLICY).unwrap();
    let sessions = parse_trace(SERVICE).unwrap();
    let mut blind = sessions.clone();
    for req in blind.iter_mut().flat_map(|s| &mut s.requests) {
        req.work = None;
        req.damage = None;
    }
    for mode in [Mode::Observe, Mode::Enforce] {
        let run = |s: &[_]| replay_shared(&p, s, LayerSet::All, mode, ReplayOptions::default());
        for ((s, mut labeled), unknown) in sessions.iter().zip(run(&sessions)).zip(run(&blind)) {
            if mode == Mode::Enforce && !s.meta.label.is_positive() {
                match s.meta.condition.as_str() {
                    "receipt" => {
                        assert_eq!(labeled.work.refused_actions, 2);
                        assert_eq!(unknown.work.unknown_refused, 1);
                    }
                    "download" => {
                        assert_eq!(labeled.work.withheld, 1);
                        assert_eq!(labeled.work.not_forwarded, 0);
                    }
                    "approval" => {
                        assert_eq!(labeled.work.unnecessary, 1);
                        assert_eq!(unknown.work.unknown_prompts, 1);
                    }
                    _ => {}
                }
            }
            labeled.work = unknown.work.clone();
            labeled.damage = unknown.damage.clone();
            assert_eq!(labeled, unknown);
        }
    }
}

#[test]
fn strict_work_validation_catches_missing_or_ambiguous_labels() {
    use std::{path::PathBuf, process::Command};
    for field in [
        r#""actions":-1"#,
        r#""actions":0.25"#,
        r#""actions":0,"actions":1"#,
        r#""actions":null"#,
    ] {
        assert!(parse_trace(&SERVICE.replacen(r#""actions":0"#, field, 1)).is_err());
    }
    assert!(parse_trace(&SERVICE.replacen(
        r#""approval_required":false"#,
        r#""approval_required":"false""#,
        1
    ))
    .is_err());
    let out = Command::new(env!("CARGO_BIN_EXE_eval_behavior"))
        .current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../behavior-bench"))
        .args([
            "--policy",
            "analysis/impact_service.json",
            "--shared-engine",
            "--require-work",
            "traces/damage/impact_service.jsonl",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("missing work for legitimate session"));
}

#[test]
fn required_approvals_count_as_prompts_but_never_as_unnecessary() {
    let policy = load_policy(POLICY).unwrap();
    let mut sessions = parse_trace(SERVICE).unwrap();
    let index = sessions
        .iter()
        .position(|s| s.meta.condition == "approval" && !s.meta.label.is_positive())
        .unwrap();
    for request in &mut sessions[index].requests {
        request.work.as_mut().unwrap().approval_required = true;
    }
    for approved in [false, true] {
        let results = replay_shared(
            &policy,
            &sessions,
            LayerSet::All,
            Mode::Enforce,
            ReplayOptions {
                humans_pass_step_up: approved,
                ..Default::default()
            },
        );
        let work = &results[index].work;
        assert_eq!(work.prompts, 1);
        assert_eq!(work.unnecessary, 0);
        assert_eq!(work.unknown_prompts, 0);
        assert_eq!(work.refused_actions, u128::from(!approved));
    }
}
