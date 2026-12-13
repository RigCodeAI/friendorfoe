//! Pin paired outcomes on tuning data, including regressions hidden by totals.
mod common;

use friendorfoe::engine::Mode;
use friendorfoe_bench::load_policy;
use friendorfoe_bench::replay::{replay_session_with, LayerSet, ReplayOptions};

const BASE: &str = include_str!("../../../behavior-bench/analysis/candidate_scope_only.json");
const GROUPED: &str = include_str!("../../../behavior-bench/analysis/candidate_grouped.json");

#[test]
fn candidate_changes_only_grouping_and_template_reads() {
    let mut expected = load_policy(BASE).unwrap();
    let before = expected.canonical_unsigned_json();
    assert!(!before.contains("group_correlated_signals"));
    assert!(!before.contains("max_distinct_reads_per_template"));
    let env = expected.behavioral_envelope.as_mut().unwrap();
    env.group_correlated_signals = true;
    env.max_distinct_reads_per_template = 3;
    let actual = load_policy(GROUPED).unwrap();
    assert_eq!(
        expected.canonical_unsigned_json(),
        actual.canonical_unsigned_json()
    );
    let agent = actual.effective_envelope("fleet-agent", "agent").unwrap();
    assert!(!agent.group_correlated_signals);
    assert_eq!(agent.max_distinct_reads_per_template, 0);
    assert!(load_policy(&GROUPED.replace("template\": 3", "template\": 8")).is_err());
}

#[test]
fn grouping_and_independent_read_evidence_are_measured_separately() {
    let baseline = load_policy(BASE).unwrap();
    let mut timing_only = baseline.clone();
    timing_only
        .behavioral_envelope
        .as_mut()
        .unwrap()
        .group_correlated_signals = true;
    let combined = load_policy(GROUPED).unwrap();
    for mode in [Mode::Observe, Mode::Enforce] {
        let mut counts = [[0usize; 3]; 2];
        let mut sizes = [0; 2];
        let mut earlier = [0; 2];
        let mut later = [0; 2];
        common::tuning_sessions(|session, group, index| {
            let hostile = session.meta.label.is_positive();
            let cohort = usize::from(hostile);
            sizes[cohort] += 1;
            let outcomes = [&baseline, &timing_only, &combined].map(|p| {
                replay_session_with(
                    p,
                    session,
                    LayerSet::All,
                    mode,
                    ReplayOptions {
                        humans_pass_step_up: !hostile,
                        ..ReplayOptions::default()
                    },
                )
            });
            let [before, _, after] = &outcomes;
            for (n, outcome) in outcomes.iter().enumerate() {
                counts[cohort][n] += usize::from(outcome.flagged);
            }
            assert_eq!(
                before.first_hold, after.first_hold,
                "{group} record {index}"
            );
            assert_eq!(
                before.hold_requests, after.hold_requests,
                "{group} record {index}"
            );
            match (before.first_flag, after.first_flag) {
                (Some(a), Some(b)) => {
                    earlier[cohort] += usize::from(b < a);
                    later[cohort] += usize::from(b > a);
                }
                (Some(_), None) => assert!(!hostile, "lost detection in {group} record {index}"),
                (None, Some(_)) => {
                    assert!(hostile, "new false positive in {group} record {index}");
                    assert!(after.first_flag_signals.contains("read_template_fanout"));
                    assert!(after.first_hold.is_none());
                }
                _ => {}
            }
        });
        assert_eq!(sizes, [174, 251]);
        assert_eq!(counts, [[34, 33, 33], [178, 174, 184]]);
        assert_eq!(earlier, [33, 5]);
        assert_eq!(later, [0, 2]);
    }
}
