//! Release-only diagnostic. Run one workload per process to isolate peak RSS.
use friendorfoe::{
    engine::{Engine, Mode, RequestView},
    policy::BehavioralEnvelope,
    shunt::{Caller, TrafficStep},
    testing::{sample_policy, TestCrypto},
};
use std::{
    sync::{Arc, Barrier},
    time::Instant,
};

fn main() {
    let engine = Engine::new(sample_policy(), Arc::new(TestCrypto));
    let mode = std::env::args()
        .nth(1)
        .expect("pipeline | window | shared | sessions");
    let (threads, sessions, rounds) = match mode.as_str() {
        "pipeline" => (1, 1, 10000),
        "window" => (1, 1, 10000),
        "shared" => (4, 4, 2500),
        "sessions" => (1, 8000, 32),
        _ => panic!("unknown workload"),
    };
    let env = BehavioralEnvelope {
        enabled: true,
        max_distinct_reads_per_template: 32,
        ..Default::default()
    };
    let paths: Vec<_> = (0..256)
        .map(|i| format!("/api/v1/units/AMBER-{i}/status"))
        .collect();
    let ids: Vec<_> = (0..sessions).map(|i| format!("{i:064x}")).collect();
    let headers = [("X-Client-Cert".into(), "CERT-AMBER-1".into())];
    let get = RequestView {
        method: "GET",
        path: "/api/v1/units/AMBER-1",
        query_params: &[],
        headers: &headers,
        body: b"",
        client_ip: "10.0.0.1",
    };
    let body = format!(
        r#"{{"units":[{{"id":"AMBER-1","details":[{}]}}]}}"#,
        vec![r#"{"status":"ok","value":42}"#; 128].join(",")
    );
    let start = Barrier::new(threads + 1);
    let (mut latencies, elapsed) = std::thread::scope(|scope| {
        let worker = |index: usize| {
            let mut samples = Vec::with_capacity(rounds * sessions / threads);
            let mut waits = Vec::new();
            let mut checksum = 0u64;
            start.wait();
            for session in ids.iter().skip(index).step_by(threads) {
                let caller = Caller {
                    session_hash: session,
                    principal: None,
                    actor_class: "human",
                    is_verified_friendly: true,
                };
                for i in 0..rounds {
                    let before = Instant::now();
                    if mode == "pipeline" {
                        let mut ctx = engine.begin(&get, None, Mode::Enforce);
                        assert!(ctx.is_verified_friendly());
                        assert!(engine.screen(&ctx, &get).blocking.is_none());
                        assert!(engine.guard(&mut ctx, &get).blocking.is_none());
                        assert!(engine
                            .evaluate_response(&ctx, &get, 200, body.as_bytes())
                            .blocking
                            .is_none());
                    } else {
                        let step = TrafficStep {
                            method: "GET",
                            path: &paths[i % paths.len()],
                            query_params: &[],
                            response_rows: 1,
                        };
                        let lock_start = Instant::now();
                        let mut scorer = engine.scorer();
                        let wait = lock_start.elapsed().as_nanos();
                        let v =
                            scorer.evaluate_valid_traffic(&caller, &step, &env, true, Some(1.0));
                        drop(scorer);
                        waits.push(wait);
                        checksum += v.score as u64;
                    }
                    samples.push(before.elapsed().as_nanos() as u64);
                }
            }
            (samples, checksum, waits)
        };
        let handles: Vec<_> = (0..threads)
            .map(|i| scope.spawn(move || worker(i)))
            .collect();
        let now = Instant::now();
        start.wait();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let elapsed = now.elapsed();
        let mut waits: Vec<_> = results.iter().flat_map(|r| r.2.iter().copied()).collect();
        if !waits.is_empty() {
            waits.sort_unstable();
            let percentile = |p: usize| waits[(waits.len() * p).div_ceil(100) - 1] as f64 / 1000.;
            println!(
                "lock_wait_us p50={:.2} p95={:.2} p99={:.2}",
                percentile(50),
                percentile(95),
                percentile(99)
            );
        }
        println!("score_sum={}", results.iter().map(|r| r.1).sum::<u64>());
        (
            results.into_iter().flat_map(|r| r.0).collect::<Vec<_>>(),
            elapsed,
        )
    });
    latencies.sort_unstable();
    let n = latencies.len();
    let us = |p: usize| latencies[(n * p).div_ceil(100) - 1] as f64 / 1000.;
    println!("{mode} threads={threads} sessions={sessions} n={n} p50_us={:.2} p95_us={:.2} p99_us={:.2} ops_s={:.0}",us(50),us(95),us(99),n as f64/elapsed.as_secs_f64());
}
