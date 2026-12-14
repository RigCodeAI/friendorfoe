//! Score the behavioural layers against recorded session traces.
//!
//! ```text
//! cargo run --release -p friendorfoe-bench --bin eval_behavior -- \
//!     --policy behavior-bench/reference_policy.json behavior-bench/traces/synthetic/*.jsonl
//! ```
//!
//! By default each session gets a fresh engine, with the engine's
//! clock driven by the recorded timestamps, in four views: the behavioural
//! layers alone and the whole pipeline, each in `Mode::Observe` and
//! `Mode::Enforce`. A session counts as flagged when the engine would have
//! refused or diverted at least one of its requests. The trace format and the
//! meaning of each column are described in `behavior-bench/REPLAY.md`.
//!
//! Options:
//!
//! - `--require-work` requires complete legitimate work and approval labels.
//! - `--shared-engine` interleaves all selected sessions in one engine per view.
//! - `--expect <file>` compares every session's result with a results file and
//!   lists the differences; `--write-expect <file>` writes that file.
//! - `--strict` makes the run fail (for CI). With `--expect` it fails when
//!   any result differs from the file, so known false positives stay pinned
//!   and visible there. Without it, any flag on a legitimate session
//!   (`benign` or `undeclared`) fails the run.
//! - `--split <name>` keeps only the sessions of one split (`tuning`, `heldout`).
//! - `--require-damage` requires at least one hostile session and complete
//!   request damage labels for all hostile sessions selected for scoring.
//! - `--sessions` prints one line per session.
//! - `--digest <policy.json>` prints the `sha256` the policy file must declare
//!   and exits; use it after editing a policy.
//! - `--assume-client-class` adds an `X-Client-Class` header to every request
//!   that has none, derived from the session's ground-truth `actor` (`human`
//!   is `browser`, `agent` and `script` are `non_browser`). Results that depend
//!   on it hold by construction and are not measurements; the report says so
//!   at the top.
//! - `--humans-pass-step-up` lets every session whose ground-truth `actor` is
//!   `human` answer a step-up: the request is retried with a signed proof in
//!   the header the policy names in `identity_headers.step_up_proof`. No
//!   other actor presents a proof. It also uses the ground truth, and the
//!   report says so.

use std::process::ExitCode;

use friendorfoe_bench::replay::{replay_session_with, replay_shared, ReplayOptions};
use friendorfoe_bench::report::{
    assumed_client_class_notice, diff_expectations, expectation_lines, render_sessions,
    render_view, Confusion, Scored, View,
};
use friendorfoe_bench::trace::{parse_trace, Session};
use friendorfoe_bench::{load_policy, policy_digest};

const USAGE: &str = "usage: eval_behavior --policy <policy.json> [--strict] [--sessions] [--shared-engine] [--require-damage] [--require-work] \
[--split <name>] [--assume-client-class] [--humans-pass-step-up | --all-pass-step-up] [--expect <file> | --write-expect <file>] \
<trace.jsonl>...\n       \
eval_behavior --digest <policy.json>";

#[derive(Default)]
struct Args {
    policy: Option<String>,
    digest: Option<String>,
    expect: Option<String>,
    write_expect: Option<String>,
    split: Option<String>,
    strict: bool,
    shared_engine: bool,
    require_damage: bool,
    require_work: bool,
    sessions: bool,
    assume_client_class: bool,
    humans_pass_step_up: bool,
    all_pass_step_up: bool,
    traces: Vec<String>,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args::default();
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut value = |name: &str| it.next().ok_or_else(|| format!("{name} needs a value"));
        match arg.as_str() {
            "--policy" => args.policy = Some(value("--policy")?),
            "--digest" => args.digest = Some(value("--digest")?),
            "--expect" => args.expect = Some(value("--expect")?),
            "--write-expect" => args.write_expect = Some(value("--write-expect")?),
            "--split" => args.split = Some(value("--split")?),
            "--require-work" => args.require_work = true,
            "--require-damage" => args.require_damage = true,
            "--shared-engine" => args.shared_engine = true,
            "--strict" => args.strict = true,
            "--sessions" => args.sessions = true,
            "--assume-client-class" => args.assume_client_class = true,
            "--all-pass-step-up" => args.all_pass_step_up = true,
            "--humans-pass-step-up" => args.humans_pass_step_up = true,
            other if other.starts_with("--") => return Err(format!("unknown option {other}")),
            _ => args.traces.push(arg),
        }
    }
    Ok(args)
}

fn read(path: &str) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))
}

fn run() -> Result<bool, String> {
    let args = parse_args()?;
    if let Some(path) = &args.digest {
        println!("{}", policy_digest(&read(path)?)?);
        return Ok(true);
    }
    let policy_path = args.policy.as_deref().ok_or(USAGE)?;
    if args.traces.is_empty() {
        return Err(USAGE.to_string());
    }
    let policy = load_policy(&read(policy_path)?).map_err(|e| {
        format!("{policy_path}: {e}\n(after editing a policy, update its sha256 with --digest)")
    })?;

    let mut sessions: Vec<Session> = Vec::new();
    for path in &args.traces {
        let parsed = parse_trace(&read(path)?).map_err(|e| format!("{path}: {e}"))?;
        sessions.extend(parsed);
    }
    if let Some(split) = &args.split {
        sessions.retain(|s| s.meta.split.as_deref() == Some(split.as_str()));
    }
    let mut ids: Vec<&str> = sessions
        .iter()
        .map(|s| s.meta.session_id.as_str())
        .collect();
    ids.sort_unstable();
    if let Some(pair) = ids.windows(2).find(|w| w[0] == w[1]) {
        return Err(format!("session id '{}' appears in two files", pair[0]));
    }
    // A session the collector marked as not attempted, or one that sent
    // nothing, is no evidence about the detector either way. A short attempt
    // is: one or two requests can be the whole attack.
    let loaded = sessions.len();
    sessions.retain(|s| s.meta.attempted != Some(false) && !s.requests.is_empty());
    let left_out = loaded - sessions.len();
    if sessions.is_empty() {
        return Err("no sessions to evaluate".to_string());
    }

    if args.require_work {
        let mut legitimate = sessions
            .iter()
            .filter(|s| !s.meta.label.is_positive())
            .peekable();
        if legitimate.peek().is_none() {
            return Err("--require-work needs at least one legitimate session".into());
        }
        for (index, s) in legitimate.enumerate() {
            if let Some(idx) = s.requests.iter().position(|r| r.work.is_none()) {
                return Err(format!(
                    "missing work for legitimate session {} request {}",
                    index + 1,
                    idx + 1
                ));
            }
        }
    }
    if args.require_damage {
        let mut hostile = sessions
            .iter()
            .filter(|s| s.meta.label.is_positive())
            .peekable();
        if hostile.peek().is_none() {
            return Err("--require-damage needs at least one hostile session".into());
        }
        for (index, session) in hostile.enumerate() {
            if let Some(idx) = session.requests.iter().position(|r| r.damage.is_none()) {
                return Err(format!(
                    "missing damage for hostile session {} request {}",
                    index + 1,
                    idx + 1
                ));
            }
        }
    }

    let options = ReplayOptions {
        assume_client_class: args.assume_client_class,
        humans_pass_step_up: args.humans_pass_step_up,
        all_pass_step_up: args.all_pass_step_up,
    };
    if options.all_pass_step_up {
        if options.humans_pass_step_up {
            return Err("select one step-up assumption".into());
        }
        println!("Counterfactual: every prompted caller retries with a valid proof. No detection credit for a prompt.");
    }
    if options.assume_client_class {
        println!("{}", assumed_client_class_notice());
    }
    if options.humans_pass_step_up {
        println!(
            "!! STEP-UP OUTCOME ASSIGNED FROM GROUND TRUTH (--humans-pass-step-up)\n\
             !! Sessions whose `actor` is `human` retry every step-up with a valid proof;\n\
             !! no other session presents one. What follows a challenge holds by construction.\n"
        );
    }
    let requests: usize = sessions.iter().map(|s| s.requests.len()).sum();
    println!(
        "policy   {} {} (sha256 {})",
        policy.policy_name,
        policy.version,
        policy.sha256()
    );
    println!(
        "traces   {} sessions, {} requests, from {} file(s){}",
        sessions.len(),
        requests,
        args.traces.len(),
        args.split
            .as_ref()
            .map(|s| format!(", split '{s}'"))
            .unwrap_or_default()
    );
    if args.shared_engine {
        println!(
            "replay   shared engine per view (--shared-engine), ordered by recorded arrival time"
        );
    } else {
        println!("replay   isolated engine per session");
    }
    if left_out > 0 {
        println!("left out {left_out} sessions marked not attempted, or with no request");
    }
    println!();

    let mut ok = true;
    let mut actual: Vec<String> = Vec::new();
    for view in View::ALL {
        let outcomes = if args.shared_engine {
            replay_shared(&policy, &sessions, view.layers, view.mode, options)
        } else {
            sessions
                .iter()
                .map(|session| {
                    replay_session_with(&policy, session, view.layers, view.mode, options)
                })
                .collect()
        };
        let scored: Vec<Scored> = sessions
            .iter()
            .zip(outcomes)
            .map(|(session, outcome)| Scored {
                meta: session.meta.clone(),
                outcome,
            })
            .collect();
        println!("{}", render_view(view, &scored));
        if args.sessions {
            println!("{}", render_sessions(view, &scored));
        }
        // Keep existing isolated pins byte-for-byte and make shared pins distinct
        // even when the outcomes happen to be identical.
        actual.extend(expectation_lines(view, &scored).into_iter().map(|line| {
            if args.shared_engine {
                format!("shared/{line}")
            } else {
                line
            }
        }));
        let false_positives = Confusion::of(&scored).false_positives;
        if args.strict && args.expect.is_none() && false_positives > 0 {
            eprintln!(
                "strict: {false_positives} legitimate session(s) flagged in {}",
                view.name()
            );
            ok = false;
        }
    }

    if let Some(path) = &args.write_expect {
        // Comment lines are skipped on load, so the marker changes nothing
        // about how the file compares.
        let assumed = if options.assume_client_class {
            "# client class assigned from ground-truth actor (--assume-client-class): \
             results that depend on it hold by construction\n"
        } else {
            ""
        };
        let effects = if sessions
            .iter()
            .flat_map(|s| &s.requests)
            .any(|r| r.damage.is_some())
        {
            "\t[labeled\tbefore_flag\tthrough_first\tfull]"
        } else {
            ""
        };
        let work = if sessions
            .iter()
            .flat_map(|s| &s.requests)
            .any(|r| r.work.is_some())
        {
            "\t[work]"
        } else {
            ""
        };
        let body = format!(
            "# view\tsession\tresult\tfirst flag\tsignals{effects}{work}\n# policy sha256 {}\n{assumed}{}\n",
            policy.sha256(),
            actual.join("\n")
        );
        std::fs::write(path, body).map_err(|e| format!("cannot write {path}: {e}"))?;
        println!("wrote {path}");
    }
    if let Some(path) = &args.expect {
        let diffs = diff_expectations(&read(path)?, &actual);
        if diffs.is_empty() {
            println!("results match {path}");
        } else {
            eprintln!(
                "results differ from {path} (- expected, + actual):\n{}",
                diffs.join("\n")
            );
            ok &= !args.strict;
        }
    }
    Ok(ok)
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
