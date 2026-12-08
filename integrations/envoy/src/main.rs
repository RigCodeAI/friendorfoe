use std::process::ExitCode;
use std::sync::Arc;

use friendorfoe_envoy::config::Config;
use friendorfoe_envoy::report::Reporter;
use friendorfoe_envoy::service::{serve, Shared};
use friendorfoe_facade::{seal_policy, Detector, Mode};
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};

const USAGE: &str = "\
friendorfoe-envoy: Envoy external-processing sidecar for friendorfoe

Usage:
  friendorfoe-envoy                 serve, configured by FRIENDORFOE_* variables
  friendorfoe-envoy seal <policy>   print the policy with its digest filled in,
                                    signed if FRIENDORFOE_POLICY_HMAC_SECRET is set
";

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let outcome = match args.as_slice() {
        [] => run().await,
        ["seal", path] => seal(path),
        ["--version"] => {
            println!("friendorfoe-envoy {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ["--help" | "-h"] => {
            print!("{USAGE}");
            Ok(())
        }
        _ => Err(format!("unrecognised arguments\n\n{USAGE}")),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("friendorfoe-envoy: {message}");
            ExitCode::FAILURE
        }
    }
}

/// A policy is rejected unless its digest matches, so it has to be sealed
/// after every edit.
fn seal(path: &str) -> Result<(), String> {
    let policy = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let secret = std::env::var("FRIENDORFOE_POLICY_HMAC_SECRET")
        .ok()
        .filter(|secret| !secret.is_empty());
    let sealed =
        seal_policy(&policy, secret.as_deref()).map_err(|e| format!("cannot seal {path}: {e}"))?;
    println!("{sealed}");
    Ok(())
}

async fn run() -> Result<(), String> {
    let config = Config::from_env()?;
    let policy = std::fs::read_to_string(&config.policy_path)
        .map_err(|e| format!("cannot read {}: {e}", config.policy_path))?;
    let detector = Detector::from_policy_json(&policy, config.options)
        .map_err(|e| format!("cannot load {}: {e}", config.policy_path))?;

    let shared = Arc::new(Shared {
        detector,
        behaviour: config.behaviour,
        reporter: Reporter::stdout(),
    });
    let listener = TcpListener::bind(config.listen)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", config.listen))?;

    shared.reporter.event(
        "started",
        &[
            ("listen", &config.listen.to_string()),
            ("mode", mode_name(shared.detector.mode())),
            ("policy", &shared.detector.policy_name()),
            ("policy_sha256", &shared.detector.policy_sha256()),
        ],
    );

    let mut hangup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|e| e.to_string())?;

    // SIGHUP re-reads the policy file. A policy that fails to load is
    // reported and the one in force stays.
    let reloading = Arc::clone(&shared);
    let policy_path = config.policy_path;
    tokio::spawn(async move {
        while hangup.recv().await.is_some() {
            reload(&reloading, &policy_path);
        }
    });

    let shutdown = async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    };
    serve(listener, Arc::clone(&shared), shutdown)
        .await
        .map_err(|e| format!("server failed: {e}"))?;
    shared.reporter.event("stopped", &[]);
    Ok(())
}

fn reload(shared: &Shared, policy_path: &str) {
    let outcome = std::fs::read_to_string(policy_path)
        .map_err(|e| e.to_string())
        .and_then(|policy| {
            shared
                .detector
                .replace_policy(&policy)
                .map_err(|e| e.to_string())
        });
    match outcome {
        Ok(()) => shared.reporter.event(
            "policy_reloaded",
            &[
                ("policy", &shared.detector.policy_name()),
                ("policy_sha256", &shared.detector.policy_sha256()),
            ],
        ),
        Err(error) => shared
            .reporter
            .event("policy_reload_failed", &[("error", &error)]),
    }
}

fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Observe => "observe",
        Mode::Enforce => "enforce",
    }
}
