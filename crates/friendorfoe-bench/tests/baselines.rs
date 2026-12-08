//! The committed scripted baselines stay in step with their generator, and
//! the engine's verdict on each session stays what `expected/synthetic.tsv`
//! records. A deliberate change to either is made by regenerating the files;
//! see `behavior-bench/README.md`.

use std::path::PathBuf;

use friendorfoe_bench::replay::replay_session;
use friendorfoe_bench::report::{diff_expectations, expectation_lines, Scored, View};
use friendorfoe_bench::synth::baselines;
use friendorfoe_bench::trace::{parse_trace, Session};
use friendorfoe_bench::{load_policy, policy_digest};

const SEED: u64 = 20_270_115;

fn bench_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../behavior-bench")
}

fn read(relative: &str) -> String {
    let path = bench_dir().join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn reference_policy_declares_its_own_digest() {
    let raw = read("reference_policy.json");
    let policy = load_policy(&raw).expect("reference policy loads");
    assert_eq!(policy.sha256(), policy_digest(&raw).unwrap());
    assert!(policy.behavioral_envelope.is_some_and(|e| e.enabled));
    assert!(!policy.role_allowed_transitions.is_empty());
}

#[test]
fn committed_traces_match_the_generator_and_the_pinned_results() {
    let policy = load_policy(&read("reference_policy.json")).unwrap();
    let mut sessions: Vec<Session> = Vec::new();
    for baseline in baselines(&policy, SEED) {
        let file = format!("traces/synthetic/{}.jsonl", baseline.name);
        let committed = parse_trace(&read(&file)).unwrap_or_else(|e| panic!("{file}: {e}"));
        assert_eq!(
            committed, baseline.sessions,
            "{file} is stale: rerun gen_baselines"
        );
        sessions.extend(committed);
    }

    let mut actual = Vec::new();
    for view in View::ALL {
        let scored: Vec<Scored> = sessions
            .iter()
            .map(|session| Scored {
                meta: session.meta.clone(),
                outcome: replay_session(&policy, session, view.layers, view.mode),
            })
            .collect();
        actual.extend(expectation_lines(view, &scored));
    }
    let diffs = diff_expectations(&read("expected/synthetic.tsv"), &actual);
    assert!(
        diffs.is_empty(),
        "results differ from expected/synthetic.tsv (- expected, + actual):\n{}",
        diffs.join("\n")
    );
}
