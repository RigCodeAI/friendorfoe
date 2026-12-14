//! Offline threshold recommendations for labeled tuning traces.
use friendorfoe::calibration::{calibrate, Case, Counts, Outcome, Study};
use friendorfoe::engine::Mode;
use friendorfoe::json::json_escape;
use friendorfoe::policy::PolicyConfig;
use friendorfoe_bench::load_policy;
use friendorfoe_bench::replay::{
    replay_session, replay_shared, LayerSet, ReplayOptions, SessionOutcome,
};
use friendorfoe_bench::trace::{parse_trace, Session};
use std::collections::HashSet;
use std::fs::{read_to_string, OpenOptions};
use std::io::Write;
use std::process::ExitCode;

const USAGE: &str = "calibrate_policy --policy FILE [--role KEY] [--shared-engine] \
    [--candidate NEW_FILE] TUNING.jsonl ...";

fn outcome(o: SessionOutcome) -> Outcome {
    Outcome {
        first_flag: o.first_flag,
        before_forward: o.first_flag_before_forward,
        first_hold: o.first_hold,
        holds: o.hold_requests,
        signals_at_flag: o.first_flag_signals,
    }
}

fn study(policy: &PolicyConfig, sessions: &[Session], shared: bool) -> Study {
    let run = |mode| {
        if shared {
            replay_shared(
                policy,
                sessions,
                LayerSet::All,
                mode,
                ReplayOptions::default(),
            )
        } else {
            sessions
                .iter()
                .map(|s| replay_session(policy, s, LayerSet::All, mode))
                .collect()
        }
    };
    sessions
        .iter()
        .zip(run(Mode::Enforce))
        .zip(run(Mode::Observe))
        .map(|((s, a), b)| {
            (
                s.meta.session_id.clone(),
                Case {
                    hostile: s.meta.label.is_positive(),
                    enforce: outcome(a),
                    observe: outcome(b),
                },
            )
        })
        .collect()
}

fn counts(c: &Counts) -> String {
    format!(
        r#"{{"hostile":{},"detected":{},"legitimate":{},"false_flags":{},"held_first":{}}}"#,
        c.hostile, c.detected, c.legitimate, c.false_flags, c.held_first
    )
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let mut policy = None;
    let mut role = None;
    let mut output = None;
    let mut shared = false;
    let mut files = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--policy" if policy.is_none() => policy = Some(args.next().ok_or(USAGE)?),
            "--role" if role.is_none() => role = Some(args.next().ok_or(USAGE)?),
            "--candidate" if output.is_none() => output = Some(args.next().ok_or(USAGE)?),
            "--shared-engine" if !shared => shared = true,
            "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ if arg.starts_with('-') => return Err(USAGE.into()),
            _ => files.push(arg),
        }
    }
    if files.is_empty() {
        return Err(USAGE.into());
    }
    let read = |path: &str| read_to_string(path).map_err(|e| format!("{path}: {e}"));
    let base = load_policy(&read(&policy.ok_or(USAGE)?)?)?;
    let mut sessions = Vec::new();
    let mut ids = HashSet::new();
    let mut excluded = 0usize;
    for file in files {
        for s in parse_trace(&read(&file)?).map_err(|e| e.to_string())? {
            if s.meta.split.as_deref() != Some("tuning")
                || s.meta.attempted == Some(false)
                || s.requests.is_empty()
            {
                excluded += 1;
                continue;
            }
            if !ids.insert(s.meta.session_id.clone()) {
                return Err("duplicate tuning session ID".into());
            }
            sessions.push(s);
        }
    }
    if sessions.is_empty() {
        return Err("no attempted sessions explicitly labeled tuning".into());
    }
    let report = calibrate(&base, role.as_deref(), |policy| {
        Ok(study(policy, &sessions, shared))
    })?;
    let trials: Vec<_> = report
        .trials
        .iter()
        .map(|trial| {
            let r = &trial.regressions;
            format!(
                concat!(
                    r#"{{"field":"{}","from":{},"to":{},"enforce":{},"observe":{},"#,
                    r#""lost":{},"delayed":{},"new_or_earlier_false_flags":{},"changed_holds":{}}}"#
                ),
                trial.field,
                trial.from,
                trial.to,
                counts(&trial.enforce),
                counts(&trial.observe),
                r.lost,
                r.delayed,
                r.new_or_earlier_false_flags,
                r.changed_holds
            )
        })
        .collect();
    let recommendation = if let Some((index, candidate)) = report.recommendation {
        if let Some(path) = output {
            let canonical = candidate.canonical_unsigned_json();
            let bundle = format!(r#"{{"sha256":"{}",{}"#, candidate.sha256(), &canonical[1..]);
            if load_policy(&bundle)?.canonical_unsigned_json() != canonical {
                return Err("candidate failed round trip".into());
            }
            let mut options = OpenOptions::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .write(true)
                .create_new(true)
                .open(&path)
                .map_err(|e| format!("{path}: {e}"))?;
            writeln!(file, "{bundle}").map_err(|e| e.to_string())?;
        }
        format!(
            r#"{{"trial_index":{},"sha256":"{}"}}"#,
            index,
            candidate.sha256()
        )
    } else {
        "null".into()
    };
    println!(
        concat!(
            r#"{{"split":"tuning","policy_sha256":"{}","role":{},"shared_engine":{},"excluded":{},"#,
            r#""baseline":{{"enforce":{},"observe":{}}},"trials":[{}],"recommendation":{}}}"#
        ),
        base.sha256(),
        role.as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".into()),
        shared,
        excluded,
        counts(&report.enforce),
        counts(&report.observe),
        trials.join(","),
        recommendation
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
