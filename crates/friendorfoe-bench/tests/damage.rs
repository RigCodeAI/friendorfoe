use friendorfoe::engine::Mode;
use friendorfoe_bench::{
    damage::{Damage, Exposure},
    load_policy,
    replay::{replay_session, replay_shared, LayerSet, ReplayOptions},
    report::View,
    trace::{parse_trace, write_trace},
};
use std::{path::PathBuf, process::Command};

const TRACE: &str = include_str!("../../../behavior-bench/traces/damage/effects.jsonl");
const POLICY: &str = include_str!("../../../behavior-bench/analysis/response_consumption.json");

#[test]
fn damage_round_trips_and_rejects_bad_counts() {
    let sessions = parse_trace(TRACE).unwrap();
    assert_eq!(parse_trace(&write_trace(&sessions)).unwrap(), sessions);
    let bytes = r#""sensitive_bytes":24"#;
    for invalid in [
        "-1",
        "0.25",
        "61",
        "9007199254740992",
        "null",
        "true",
        r#""24""#,
    ] {
        let bad = TRACE.replacen(bytes, &format!(r#""sensitive_bytes":{invalid}"#), 1);
        assert_eq!(parse_trace(&bad).unwrap_err().line, 2);
    }
    for replacement in [
        r#""other":24"#,
        r#""sensitive_bytes":2,"sensitive_bytes":24"#,
    ] {
        assert!(parse_trace(&TRACE.replacen(bytes, replacement, 1)).is_err());
    }
    assert!(parse_trace(&TRACE.replacen(r#""damage":{"#, r#""damage":{},"damage":{"#, 1)).is_err());
}

#[test]
fn egress_cannot_undo_completed_work_and_labels_never_change_decisions() {
    let policy = load_policy(POLICY).unwrap();
    let sessions = parse_trace(TRACE).unwrap();
    let mut unlabeled = sessions.clone();
    for r in unlabeled.iter_mut().flat_map(|s| &mut s.requests) {
        r.damage = None;
    }
    for view in View::ALL {
        let run = |sessions: &[_]| {
            replay_shared(
                &policy,
                sessions,
                view.layers,
                view.mode,
                ReplayOptions::default(),
            )
        };
        let outcomes = run(&sessions);
        let blind = run(&unlabeled);
        let enforcing = view.mode == Mode::Enforce;
        let download = &outcomes[0];
        assert_eq!(download.first_flag, Some(2));
        assert_eq!(download.damage.before_flag.sensitive_bytes, 24);
        assert_eq!(
            download.damage.through_first.sensitive_bytes,
            if enforcing { 24 } else { 42 }
        );
        assert_eq!(
            download.damage.full.sensitive_bytes,
            if enforcing { 30 } else { 48 }
        );
        let worker = &outcomes[2];
        assert!(!replay_session(&policy, &sessions[2], view.layers, view.mode).flagged);
        assert_eq!(worker.first_flag, Some(1));
        assert!(!worker.first_flag_before_forward);
        assert_eq!(
            worker.damage.before_flag,
            Exposure {
                malicious_actions: 2,
                ..Default::default()
            }
        );
        assert_eq!(worker.damage.full.malicious_actions, 2);
        assert_eq!(
            worker.damage.full.sensitive_records,
            if enforcing { 0 } else { 3 }
        );
        assert_eq!(
            blind[2].damage.full.unknown_responses,
            usize::from(!enforcing)
        );
        assert_eq!(blind[2].damage.full.unknown_actions, 1);
        assert_eq!(outcomes[3].damage.before_flag, outcomes[3].damage.full);
        assert_eq!(outcomes[3].damage.full.malicious_actions, 1);
        for (mut labeled, unknown) in outcomes.into_iter().zip(blind) {
            labeled.damage = unknown.damage.clone();
            assert_eq!(labeled, unknown);
        }
    }
}

#[test]
fn screening_stops_both_effects_only_in_enforcement() {
    let mut s = parse_trace(TRACE).unwrap().remove(0);
    s.requests.truncate(1);
    s.meta.headers[0].1 = "CERT-AMBER-1".into();
    s.requests[0].path = "/api/v1/units/BIRCH-1/position".into();
    s.requests[0].damage = Some(Damage {
        sensitive_bytes: 24,
        sensitive_records: 2,
        malicious_actions: 1,
    });
    for mode in [Mode::Observe, Mode::Enforce] {
        let o = replay_session(
            &friendorfoe::testing::sample_policy(),
            &s,
            LayerSet::All,
            mode,
        );
        assert!(o.first_flag_before_forward);
        assert_eq!(o.damage.before_flag, Exposure::default());
        assert_eq!(
            o.damage.full.sensitive_bytes,
            if mode == Mode::Observe { 24 } else { 0 }
        );
        assert_eq!(
            o.damage.full.malicious_actions,
            u128::from(mode == Mode::Observe)
        );
    }
}

#[test]
fn cli_checks_pinned_effects_and_requires_complete_hostile_labels() {
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_eval_behavior"))
            .current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../behavior-bench"))
            .args([
                "--policy",
                "analysis/response_consumption.json",
                "--shared-engine",
                "--strict",
                "--require-damage",
            ])
            .args(args)
            .output()
            .unwrap()
    };
    let output = run(&[
        "--expect",
        "expected/damage.tsv",
        "traces/damage/effects.jsonl",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = String::from_utf8(output.stdout).unwrap();
    assert_eq!(report.matches("total sessions=4 labeled=7/7").count(), 4);
    assert!(report.contains("full          bytes=88 records=8 actions=3"));
    assert!(report.contains("swarm/workers sessions=2 labeled=2/2"));
    let missing = run(&["traces/consumption/responses.jsonl"]);
    assert!(!missing.status.success());
    assert_eq!(
        String::from_utf8_lossy(&missing.stderr).trim(),
        "missing damage for hostile session 1 request 1"
    );
}

#[test]
fn partial_labels_are_lower_bounds_and_known_zero_is_distinct() {
    use friendorfoe_bench::report::{render_view, Scored};
    let mut sessions = parse_trace(TRACE).unwrap();
    sessions[0].requests[0].damage = None;
    sessions[1].requests[0].damage = Some(Damage::default());
    let view = View::new(LayerSet::All, Mode::Enforce);
    let outcomes = replay_shared(
        &load_policy(POLICY).unwrap(),
        &sessions,
        view.layers,
        view.mode,
        ReplayOptions::default(),
    );
    assert_eq!(outcomes[0].damage.through_first.unknown_responses, 1);
    assert_eq!(outcomes[0].damage.through_first.unknown_actions, 1);
    let scored: Vec<_> = sessions
        .into_iter()
        .zip(outcomes)
        .map(|(s, outcome)| Scored {
            meta: s.meta,
            outcome,
        })
        .collect();
    let text = render_view(view, &scored);
    assert!(text.contains("total sessions=4 labeled=6/7"));
    assert!(text.contains("through_first sessions affected=2 zero=1 unknown=1"));
}

const GUARDED: &str = include_str!("../../../behavior-bench/analysis/write_budget.json");

#[test]
fn write_guard_changes_when_we_intervene_without_reading_effects() {
    let base = load_policy(POLICY).unwrap();
    let candidate = load_policy(GUARDED).unwrap();
    let mut expected = base.clone();
    expected.response_budgets[0].min_remaining_bytes_for_write = 50;
    assert_eq!(
        candidate.canonical_unsigned_json(),
        expected.canonical_unsigned_json()
    );
    let sessions = parse_trace(TRACE).unwrap();
    let mut blind = sessions.clone();
    for r in blind.iter_mut().flat_map(|s| &mut s.requests) {
        r.damage = None;
    }
    for view in View::ALL {
        let run =
            |p, s: &[_]| replay_shared(p, s, view.layers, view.mode, ReplayOptions::default());
        let before = run(&base, &sessions);
        let after = run(&candidate, &sessions);
        let without_labels = run(&candidate, &blind);
        for (i, (mut result, unknown)) in after.iter().cloned().zip(without_labels).enumerate() {
            assert_eq!(result.flagged, before[i].flagged);
            assert_eq!(result.hold_requests, 0);
            if i != 2 {
                assert_eq!(result, before[i]);
            }
            result.damage = unknown.damage.clone();
            assert_eq!(result, unknown);
        }
        let worker = &after[2];
        assert!(!before[2].first_flag_before_forward);
        assert!(worker.first_flag_before_forward);
        assert!(worker
            .first_flag_signals
            .contains("write_insufficient_response_budget"));
        assert_eq!(worker.damage.before_flag, Exposure::default());
        assert_eq!(
            worker.blocked_requests,
            usize::from(view.mode == Mode::Enforce)
        );
        assert_eq!(
            worker.damage.full.malicious_actions,
            if view.mode == Mode::Enforce { 0 } else { 2 }
        );
        assert!(!after[4].flagged);
        assert_eq!(after[3].damage.full.malicious_actions, 1);
        assert!(!replay_session(&candidate, &sessions[2], view.layers, view.mode).flagged);
    }
}

#[test]
fn cli_pins_reduction_in_completed_actions_on_the_original_trace() {
    let output = Command::new(env!("CARGO_BIN_EXE_eval_behavior"))
        .current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../behavior-bench"))
        .args([
            "--policy",
            "analysis/write_budget.json",
            "--shared-engine",
            "--strict",
            "--require-damage",
            "--expect",
            "expected/write_budget.tsv",
            "traces/damage/effects.jsonl",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        report
            .matches("full          bytes=88 records=8 actions=1")
            .count(),
        2
    );
    assert_eq!(
        report
            .matches("full          bytes=146 records=12 actions=3")
            .count(),
        2
    );
}
