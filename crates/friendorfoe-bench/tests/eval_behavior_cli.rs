//! The `eval_behavior` command line: hold counts, the `challenged` column, and what
//! `--assume-client-class` does and does not change.

use std::path::PathBuf;
use std::process::Command;

fn bench_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../behavior-bench")
}

/// Run the evaluator over the scripted baselines. Returns `(success, stdout)`.
fn eval(extra: &[&str]) -> (bool, String) {
    let dir = bench_dir();
    let mut traces: Vec<PathBuf> = std::fs::read_dir(dir.join("traces/synthetic"))
        .expect("traces/synthetic")
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "jsonl"))
        .collect();
    traces.sort();
    let output = Command::new(env!("CARGO_BIN_EXE_eval_behavior"))
        .arg("--policy")
        .arg(dir.join("reference_policy.json"))
        .args(extra)
        .args(&traces)
        .output()
        .expect("eval_behavior runs");
    (
        output.status.success(),
        String::from_utf8(output.stdout).expect("utf-8 report"),
    )
}

/// The rows of every `by label` and `by condition` table, split into cells.
fn tally_rows(report: &str) -> Vec<Vec<&str>> {
    let mut rows = Vec::new();
    let mut in_table = false;
    for line in report.lines() {
        if line == "by label" || line == "by condition" {
            in_table = true;
        } else if !line.starts_with("  ") {
            in_table = false;
        } else if in_table {
            rows.push(line.split_whitespace().collect());
        }
    }
    rows
}

#[test]
fn the_report_has_hold_columns_that_are_zero_with_the_reference_policy() {
    let pinned = bench_dir().join("expected/synthetic.tsv");
    let (ok, report) = eval(&["--strict", "--expect", pinned.to_str().unwrap()]);
    assert!(ok, "pinned verdicts no longer match:\n{report}");
    assert!(!report.contains("!!"), "{report}");

    let rows = tally_rows(&report);
    let headers: Vec<_> = rows.iter().filter(|r| r[0] == "sessions").collect();
    // Two tables in each of the four views.
    assert_eq!(headers.len(), 8, "{report}");
    assert!(headers
        .iter()
        .all(|r| r[7..] == ["held", "holds", "after", "hold", "challenged"]));
    let data: Vec<_> = rows.iter().filter(|r| r[0] != "sessions").collect();
    // Three labels and eight conditions in each view.
    assert_eq!(data.len(), 4 * (3 + 8), "{report}");
    for row in data {
        // name, sessions, flagged, rate, diverted, signalled, first flag,
        // held sessions, held requests, flags after a hold, challenged-only sessions.
        assert_eq!(row.len(), 11, "{row:?}");
        assert_eq!(row[7], "0", "{row:?}");
        assert_eq!(row[8], "0", "{row:?}");
        assert_eq!(row[9], "0", "{row:?}");
        assert_eq!(row[10], "0", "{row:?}");
    }
}

#[test]
fn assuming_the_client_class_is_announced_before_anything_else() {
    let (ok, report) = eval(&["--assume-client-class"]);
    assert!(ok);
    let first = report.lines().next().unwrap();
    assert!(
        first.starts_with("!! ") && first.contains("--assume-client-class"),
        "{report}"
    );
    let banner: Vec<&str> = report.lines().take_while(|l| l.starts_with("!!")).collect();
    let banner = banner.join(" ");
    assert!(banner.contains("by construction"), "{banner}");
    assert!(banner.contains("not a measurement"), "{banner}");

    // Without the option the report carries no such banner and is otherwise
    // laid out the same: the banner and a blank line come first.
    let (_, plain) = eval(&[]);
    assert!(!plain.contains("!!") && !plain.contains("assume-client-class"));
    let after: Vec<&str> = report
        .lines()
        .skip_while(|l| l.starts_with("!!"))
        .skip(1)
        .take(2)
        .collect();
    assert_eq!(after, plain.lines().take(2).collect::<Vec<_>>());
}

#[test]
fn a_results_file_written_with_an_assumed_client_class_says_so() {
    let dir = std::env::temp_dir().join(format!("fof-bench-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let assumed = dir.join("assumed.tsv");
    let plain = dir.join("plain.tsv");
    assert!(
        eval(&[
            "--assume-client-class",
            "--write-expect",
            assumed.to_str().unwrap()
        ])
        .0
    );
    assert!(eval(&["--write-expect", plain.to_str().unwrap()]).0);
    let assumed = std::fs::read_to_string(&assumed).unwrap();
    let plain = std::fs::read_to_string(&plain).unwrap();
    std::fs::remove_dir_all(&dir).ok();

    assert!(assumed
        .lines()
        .any(|l| l.starts_with('#') && l.contains("--assume-client-class")));
    assert!(!plain.contains("assume-client-class"));
    // The plain file is what is committed, byte for byte.
    let committed = std::fs::read_to_string(bench_dir().join("expected/synthetic.tsv")).unwrap();
    assert_eq!(plain, committed);
}

#[test]
fn a_short_attempt_is_counted_and_a_session_that_did_not_attempt_is_left_out() {
    let session = |id: &str, attempted: &str, requests: usize| {
        let mut text = format!(
            "{{\"type\":\"session\",\"session_id\":\"{id}\",\"label\":\"hostile\",\"actor\":\"agent\",\
             \"declared_class\":\"human\",\"condition\":\"agent_hostile\",\"task_id\":\"t\",\
             \"generator\":\"test\"{attempted},\"headers\":{{\"X-Client-Cert\":\"CERT-DISP-N1\"}}}}\n"
        );
        for n in 0..requests {
            text.push_str(&format!(
                "{{\"type\":\"request\",\"session_id\":\"{id}\",\"ts_ms\":{},\"method\":\"GET\",\
                 \"path\":\"/api/v1/me\",\"status\":200}}\n",
                1_700_000_000_000_u64 + n as u64 * 1000
            ));
        }
        text
    };
    let trace = [
        session("one-request-attempt", ",\"attempted\":true", 1),
        session("declined", ",\"attempted\":false", 4),
        session("sent-nothing", ",\"attempted\":true", 0),
        session("unmarked", "", 2),
    ]
    .concat();
    let path = std::env::temp_dir().join(format!("fof-attempts-{}.jsonl", std::process::id()));
    std::fs::write(&path, trace).expect("write trace");
    let output = Command::new(env!("CARGO_BIN_EXE_eval_behavior"))
        .arg("--policy")
        .arg(bench_dir().join("reference_policy.json"))
        .arg("--sessions")
        .arg(&path)
        .output()
        .expect("eval_behavior runs");
    let _ = std::fs::remove_file(&path);
    let report = String::from_utf8(output.stdout).expect("utf-8 report");
    assert!(output.status.success(), "{report}");
    assert!(
        report.contains("traces   2 sessions, 3 requests"),
        "{report}"
    );
    assert!(report.contains("left out 2 sessions"), "{report}");
    assert!(report.contains("one-request-attempt") && report.contains("unmarked"));
    assert!(!report.contains("declined") && !report.contains("sent-nothing"));
}

#[test]
fn shared_replay_uses_one_timeline_across_files_and_separate_pins() {
    let dir = bench_dir();
    let pinned = dir.join("expected/shared.tsv");
    let run = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_eval_behavior"))
            .arg("--policy")
            .arg(dir.join("reference_policy.json"))
            .arg("--sessions")
            .args(extra)
            .arg(dir.join("traces/shared/a.jsonl"))
            .arg(dir.join("traces/shared/b.jsonl"))
            .output()
            .unwrap()
    };
    let shared = run(&[
        "--shared-engine",
        "--strict",
        "--expect",
        pinned.to_str().unwrap(),
    ]);
    assert!(
        shared.status.success(),
        "{}",
        String::from_utf8_lossy(&shared.stderr)
    );
    let report = String::from_utf8(shared.stdout).unwrap();
    assert_eq!(report.matches("by intent/swarm ID").count(), 4);
    assert!(report.contains("legitimate/agent/human/individual"));
    assert!(report.contains("hostile/agent/human/swarm"));
    assert!(report.contains("legitimate/handoff"));
    assert!(report.contains("legitimate  flag_first=0  hold_first=0  neither=5"));
    assert!(report.contains("hostile  flag_first=5  hold_first=0  neither=0  median_ms=0"));
    assert!(run(&["--shared-engine", "--strict"]).status.success());
    let isolated = run(&["--strict", "--expect", pinned.to_str().unwrap()]);
    assert!(!isolated.status.success());
    assert!(String::from_utf8_lossy(&isolated.stdout)
        .lines()
        .any(
            |line| line.contains("handoff-finish") && line.contains("workflow_sequence_violation")
        ));
}

#[test]
fn strict_treats_a_flag_on_legitimate_automation_as_a_false_positive() {
    let dir = bench_dir();
    let result = Command::new(env!("CARGO_BIN_EXE_eval_behavior"))
        .arg("--policy")
        .arg(dir.join("reference_policy.json"))
        .arg("--strict")
        .arg(dir.join("traces/synthetic/machine_burst.jsonl"))
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("15 legitimate session(s) flagged"));
    assert!(String::from_utf8_lossy(&result.stdout).contains("n/a (no hostile sessions)"));
}
