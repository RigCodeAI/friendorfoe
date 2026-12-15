//! Score the payload matchers against the public HttpParamsDataset
//! (<https://github.com/Morzeux/HttpParamsDataset>, MIT): 31,067 labelled HTTP
//! parameter values, benign ones taken from CSIC 2010 and attacks generated
//! with sqlmap, Vega and FuzzDB.
//!
//! ```text
//! cargo run --release -p friendorfoe-bench --bin eval_params -- path/to/payload_full.csv
//! ```
//!
//! Add `--strict` to exit non-zero if any benign value is flagged (for CI), or
//! `--misses` to write every attack value that was not flagged to stdout,
//! one `class<TAB>value` per line, instead of the summary.
//!
//! Each value is sent through the whole engine as the query parameter `q` of an
//! anonymous GET, so the numbers are for the default request path, not for a
//! matcher called in isolation. First findings can come from another class.
//! See the reason counts for dedicated coverage.

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::sync::Arc;

use friendorfoe::engine::{Engine, Mode, RequestView};
use friendorfoe::policy::PolicyConfig;
use friendorfoe::testing::TestCrypto;

/// Split one CSV record with every field double-quoted and `""` as an escaped quote.
fn parse_record(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' if in_quotes && chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => fields.push(std::mem::take(&mut field)),
            _ => field.push(ch),
        }
    }
    fields.push(field);
    fields
}

#[derive(Default)]
struct Tally {
    total: usize,
    flagged: usize,
    reasons: BTreeMap<String, usize>,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let list_misses = args.iter().any(|a| a == "--misses");
    let strict = args.iter().any(|a| a == "--strict");
    let Some(path) = args.iter().find(|a| !a.starts_with("--")).cloned() else {
        eprintln!("usage: eval_params <payload_full.csv>");
        return ExitCode::FAILURE;
    };
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let text = String::from_utf8_lossy(&bytes);

    let headers: Vec<(String, String)> = Vec::new();
    let mut by_class: BTreeMap<String, Tally> = BTreeMap::new();

    // One record per line; the first line is the header.
    for record in text.lines().skip(1).map(parse_record) {
        let [payload, _length, attack_type, _label] = record.as_slice() else {
            continue;
        };
        let query = vec![("q".to_string(), payload.clone())];
        let req = RequestView {
            method: "GET",
            path: "/search",
            query_params: &query,
            headers: &headers,
            body: b"",
            client_ip: "192.0.2.1",
        };
        // An empty policy: only the built-in payload invariants can fire. Each
        // value gets an engine of its own, because observing keeps a shadow
        // score per session and one flagged value would otherwise mark every
        // value after it as coming from a session already being diverted.
        let engine = Engine::new(PolicyConfig::empty(), Arc::new(TestCrypto));
        let ctx = engine.begin(&req, None, Mode::Observe);
        let screening = engine.screen(&ctx, &req);
        let tally = by_class.entry(attack_type.clone()).or_default();
        tally.total += 1;
        if let Some(finding) = screening.shadow.first() {
            tally.flagged += 1;
            *tally.reasons.entry(finding.reason.to_string()).or_default() += 1;
        } else if list_misses && attack_type != "norm" {
            println!("{attack_type}\t{payload:?}");
        }
    }

    if list_misses {
        return ExitCode::SUCCESS;
    }
    println!(
        "{:<16} {:>7} {:>8} {:>8}  reasons",
        "class", "total", "flagged", "rate"
    );
    for (class, tally) in &by_class {
        let rate = 100.0 * tally.flagged as f64 / tally.total.max(1) as f64;
        let reasons: Vec<String> = tally
            .reasons
            .iter()
            .map(|(reason, n)| format!("{reason}={n}"))
            .collect();
        print!(
            "{class:<16} {:>7} {:>8} {rate:>7.2}%",
            tally.total, tally.flagged
        );
        if !reasons.is_empty() {
            print!("  {}", reasons.join(" "));
        }
        println!();
    }
    let Some(norm) = by_class.get("norm") else {
        eprintln!("no benign (`norm`) records found: is this the right file?");
        return ExitCode::FAILURE;
    };
    println!(
        "\nfalse positives on benign values: {} of {} ({:.3}%)",
        norm.flagged,
        norm.total,
        100.0 * norm.flagged as f64 / norm.total.max(1) as f64
    );
    if strict && norm.flagged > 0 {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
