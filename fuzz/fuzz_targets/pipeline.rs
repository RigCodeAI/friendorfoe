//! The whole engine driven by a fuzzer-chosen sequence of requests.
//!
//! Properties checked on every step:
//! - nothing panics, whatever the session state;
//! - observe mode never blocks;
//! - the engine is deterministic: two engines fed the same sequence under the
//!   same clock reach the same decisions.
#![no_main]

use std::sync::Arc;

use friendorfoe::engine::{Engine, Mode, RequestView};
use friendorfoe::jwt::sign_hs256_jwt;
use friendorfoe::testing::{sample_policy, TestCrypto};
use friendorfoe_fuzz::{Cursor, ManualClock};
use libfuzzer_sys::fuzz_target;

const SECRET: &[u8] = b"fuzz-secret";
const START: u64 = 1_800_000_000;
const MAX_STEPS: usize = 48;

const METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "get", "OPTIONS"];
const PATHS: &[&str] = &[
    "/api/v1/units",
    "/api/v1/units/AMBER-1",
    "/api/v1/units/AMBER-2",
    "/api/v1/units/BIRCH-1",
    "/api/v1/units/CEDAR-1/telemetry",
    "/api/v1/diag/ping",
    "/api/v1/orders/42",
    "/api/v1/orders/43",
    "/health",
    "/",
];
const CERTS: &[&str] = &[
    "CERT-AMBER-1",
    "CERT-AMBER-2",
    "CERT-BIRCH-1",
    "CERT-CEDAR-1",
    "CERT-NOPE",
];
const IPS: &[&str] = &["10.0.0.1", "10.0.0.2", "192.0.2.7", ""];
const STATUSES: &[u16] = &[200, 201, 204, 400, 401, 403, 404, 500];
const GAPS_MS: &[u64] = &[0, 1, 20, 150, 900, 2_500, 30_000, 4_000_000];

struct Step {
    method: &'static str,
    path: String,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    ip: &'static str,
    mode: Mode,
    status: u16,
    response: Vec<u8>,
    gap_ms: u64,
}

fn read_step(c: &mut Cursor<'_>, now: u64) -> Step {
    let method = c.pick(METHODS);
    let path = match c.byte() % 4 {
        0 => format!("/{}", c.string()),
        _ => c.pick(PATHS).to_string(),
    };
    let query = match c.byte() % 3 {
        0 => Vec::new(),
        1 => vec![("target".to_string(), c.string())],
        _ => vec![(c.string(), c.string())],
    };
    let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    match c.byte() % 5 {
        0 => {}
        1 => headers.push(("X-Client-Cert".to_string(), c.pick(CERTS).to_string())),
        2 => headers.push(("Authorization".to_string(), format!("Bearer {}", c.string()))),
        kind => {
            let actor = if kind == 3 { "agent" } else { "human" };
            let payload = format!(
                r#"{{"sub":"AMBER-1","principal_scope":"NORTH-1","exp":{},"act":"{actor}","max_calls":{},"scopes":["GET /api/v1/units/*"],"resource_ids":["AMBER-1"],"jti":"j{}"}}"#,
                now + 3600,
                c.byte() % 6,
                c.byte() % 3,
            );
            let token = sign_hs256_jwt(&payload, SECRET, &TestCrypto);
            headers.push(("Authorization".to_string(), format!("Bearer {token}")));
        }
    }
    Step {
        method,
        path,
        query,
        headers,
        body: c.bytes().to_vec(),
        ip: c.pick(IPS),
        mode: if c.byte() % 4 == 0 {
            Mode::Observe
        } else {
            Mode::Enforce
        },
        status: STATUSES[c.byte() as usize % STATUSES.len()],
        response: c.bytes().to_vec(),
        gap_ms: GAPS_MS[c.byte() as usize % GAPS_MS.len()],
    }
}

/// Run one step and return a transcript of every decision the engine made.
fn run_step(engine: &Engine, step: &Step) -> String {
    let req = RequestView {
        method: step.method,
        path: &step.path,
        query_params: &step.query,
        headers: &step.headers,
        body: &step.body,
        client_ip: step.ip,
    };
    let observing = step.mode == Mode::Observe;
    let mut ctx = engine.begin(&req, Some(SECRET), step.mode);

    let screening = engine.screen(&ctx, &req);
    assert!(
        !(observing && screening.blocking.is_some()),
        "observe mode blocked in screen: {:?}",
        screening.blocking
    );
    let mut transcript = format!("{:?}|{:?}", screening.blocking, screening.shadow);
    if screening.blocking.is_some() {
        return transcript;
    }

    let guarding = engine.guard(&mut ctx, &req);
    assert!(
        !(observing && guarding.blocking.is_some()),
        "observe mode blocked in guard: {:?}",
        guarding.blocking
    );
    transcript.push_str(&format!("|{:?}|{:?}", guarding.blocking, guarding.shadow));
    if guarding.blocking.is_some() {
        return transcript;
    }

    let eval = engine.evaluate_response(&ctx, &req, step.status, &step.response);
    assert!(
        !(observing && eval.blocking.is_some()),
        "observe mode blocked a response: {:?}",
        eval.blocking
    );
    drop(guarding);
    transcript.push_str(&format!(
        "|{:?}|{:?}|{:?}|{:?}",
        eval.blocking, eval.shadow, eval.response_score, eval.rewritten_body
    ));
    transcript
}

fn new_engine(grouped: bool) -> (Engine, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::starting_at(START));
    let mut policy = sample_policy();
    if grouped {
        policy.scope_route_suffix.clear();
        policy.coordinated_reads = Some(friendorfoe::policy::CoordinatedReads {
            min_principals: 2,
            min_resources_per_principal: 1,
            max_distinct_resources: 1,
            window_seconds: 30,
            exempt_roles: Vec::new(),
        });
        policy.behavioral_envelope = Some(friendorfoe::policy::BehavioralEnvelope {
            enabled: true,
            group_correlated_signals: true,
            max_distinct_reads_per_template: 1,
            cadence_burst_count: 2,
            max_burst_requests: 1,
            ..Default::default()
        });
    }
    let engine = Engine::with_clock(policy, Arc::new(TestCrypto), clock.clone());
    (engine, clock)
}

fuzz_target!(|data: &[u8]| {
    let mut cursor = Cursor::new(data);
    let grouped = data.last().is_some_and(|b| b & 1 != 0);
    let (first, first_clock) = new_engine(grouped);
    let (second, second_clock) = new_engine(grouped);

    for _ in 0..MAX_STEPS {
        if cursor.is_empty() {
            break;
        }
        let step = read_step(&mut cursor, first_clock.unix_secs());
        first_clock.advance_ms(step.gap_ms);
        second_clock.advance_ms(step.gap_ms);
        let a = run_step(&first, &step);
        let b = run_step(&second, &step);
        assert_eq!(a, b, "engine is not deterministic for the same input");
    }
});
