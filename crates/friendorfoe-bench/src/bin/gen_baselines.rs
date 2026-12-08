//! Write the scripted baseline traces for the behavioural benchmark.
//!
//! ```text
//! cargo run --release -p friendorfoe-bench --bin gen_baselines -- \
//!     --policy behavior-bench/reference_policy.json --out behavior-bench/traces/synthetic
//! ```
//!
//! Generation is deterministic: the same policy and `--seed` (default 20270115)
//! give the same files. `--check` writes nothing and exits non-zero if the
//! files on disk differ from what would be generated.

use std::path::Path;
use std::process::ExitCode;

use friendorfoe_bench::load_policy;
use friendorfoe_bench::synth::{baselines, GENERATOR_VERSION};
use friendorfoe_bench::trace::write_trace;

const DEFAULT_SEED: u64 = 20_270_115;
const USAGE: &str =
    "usage: gen_baselines --policy <policy.json> --out <dir> [--seed <n>] [--check]";

fn run() -> Result<bool, String> {
    let mut policy_path = None;
    let mut out_dir = None;
    let mut seed = DEFAULT_SEED;
    let mut check = false;
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--policy" => policy_path = it.next(),
            "--out" => out_dir = it.next(),
            "--seed" => {
                seed = it
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or("--seed needs an unsigned integer")?;
            }
            "--check" => check = true,
            other => return Err(format!("unknown argument {other}\n{USAGE}")),
        }
    }
    let (Some(policy_path), Some(out_dir)) = (policy_path, out_dir) else {
        return Err(USAGE.to_string());
    };
    let raw = std::fs::read_to_string(&policy_path)
        .map_err(|e| format!("cannot read {policy_path}: {e}"))?;
    let policy = load_policy(&raw).map_err(|e| format!("{policy_path}: {e}"))?;

    let mut ok = true;
    for baseline in baselines(&policy, seed) {
        let path = Path::new(&out_dir).join(format!("{}.jsonl", baseline.name));
        let requests: usize = baseline.sessions.iter().map(|s| s.requests.len()).sum();
        let body = format!(
            "# friendorfoe behavioural benchmark: scripted baseline '{}'\n\
             # generator synthetic/{}@{GENERATOR_VERSION}, seed {seed}, policy {} (sha256 {})\n{}",
            baseline.name,
            baseline.name,
            policy.policy_name,
            policy.sha256(),
            write_trace(&baseline.sessions)
        );
        if check {
            let on_disk = std::fs::read_to_string(&path).unwrap_or_default();
            if on_disk == body {
                println!("ok       {}", path.display());
            } else {
                eprintln!("differs  {}", path.display());
                ok = false;
            }
        } else {
            std::fs::write(&path, body)
                .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
            println!(
                "wrote    {} ({} sessions, {requests} requests)",
                path.display(),
                baseline.sessions.len()
            );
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
