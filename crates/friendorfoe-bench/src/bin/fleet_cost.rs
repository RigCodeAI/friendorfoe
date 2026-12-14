//! Synchronized client waves on one engine. Logical time advances only
//! between waves, never mid-exchange. Report measurements without time gates.
use friendorfoe::{
    engine::{Engine, Mode, RequestView},
    policy::{PolicyConfig, PolicyPrincipal, ResponseBudget},
    testing::TestCrypto,
};
use friendorfoe_bench::replay::ReplayClock;
use std::{
    sync::{Arc, Barrier},
    time::Instant,
};

fn run(workers: usize, hourly: u64) {
    let mut policy = PolicyConfig::empty();
    let clients: Vec<_> = (0..workers)
        .map(|i| {
            let id = format!("worker-{i}");
            policy.principals.insert(
                id.clone(),
                PolicyPrincipal {
                    principal_id: id.clone(),
                    scope: "north".into(),
                    principal_type: "agent".into(),
                    ..Default::default()
                },
            );
            [("X-Client-Cert".to_owned(), id)]
        })
        .collect();
    for (window, cap) in [(60, 100), (3600, hourly)] {
        policy.response_budgets.push(ResponseBudget {
            name: format!("archive-{window}"),
            routes: vec!["/archive".into()],
            window_seconds: window,
            history_seconds: window,
            max_bytes: cap,
            ..Default::default()
        });
    }
    policy.refresh_digest();
    let clock = Arc::new(ReplayClock::default());
    let engine = Engine::with_clock(policy, Arc::new(TestCrypto), clock.clone());
    let barrier = Barrier::new(workers);
    let rounds = 60;
    let results = std::thread::scope(|scope| {
        let worker = |index: usize| {
            let mut samples = Vec::new();
            let mut first = None;
            let req = RequestView {
                method: "GET",
                path: "/archive",
                headers: &clients[index],
                body: &[],
                client_ip: "192.0.2.1",
                query_params: &[],
            };
            // The first worker continues collecting 100 bytes every minute.
            // The rest perform ordinary 50-byte reads on the same route.
            let body = vec![b'x'; if index == 0 { 100 } else { 50 }];
            for n in 0..rounds {
                if index == 0 {
                    clock.set_ms(1_800_000_000_000 + n * 60_000);
                }
                barrier.wait();
                if first.is_none() {
                    let start = Instant::now();
                    let mut ctx = engine.begin(&req, None, Mode::Enforce);
                    let outcome = engine
                        .screen(&ctx, &req)
                        .blocking
                        .or_else(|| engine.guard(&mut ctx, &req).blocking)
                        .or_else(|| engine.evaluate_response(&ctx, &req, 200, &body).blocking);
                    samples.push(start.elapsed().as_nanos());
                    if let Some(f) = outcome {
                        first = Some((n, f.reason));
                    }
                }
                barrier.wait();
            }
            (samples, first)
        };
        let threads: Vec<_> = (0..workers)
            .map(|i| scope.spawn(move || worker(i)))
            .collect();
        threads
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect::<Vec<_>>()
    });
    let false_flags = results
        .iter()
        .skip(1)
        .filter(|(_, hit)| hit.is_some())
        .count();
    let first = results[0].1.as_ref().map(|(n, reason)| {
        assert_eq!(reason, "response_byte_budget");
        *n
    });
    let mut latency: Vec<_> = results.into_iter().flat_map(|(v, _)| v).collect();
    latency.sort_unstable();
    let us = |pct: usize| latency[(latency.len() * pct).div_ceil(100) - 1] as f64 / 1000.;
    println!("workers={workers} hourly_bytes={hourly} n={} p50_us={:.2} p95_us={:.2} p99_us={:.2} false_flags={false_flags}/{} first_request={:?} elapsed_seconds={:?} bytes_released={}",latency.len(),us(50),us(95),us(99),workers-1,first.map(|n|n+1),first.map(|n|n*60),first.unwrap_or(rounds)*100);
    assert_eq!(first, (hourly < 6000).then_some(hourly / 100));
    assert_eq!(false_flags, if hourly < 3000 { workers - 1 } else { 0 });
}

fn main() {
    for cap in [2500, 3000, 4500, 6000] {
        run(16, cap)
    }
}

#[test]
fn overlapping_windows_separate_slow_collection_at_a_cost() {
    for cap in [2500, 3000, 4500, 6000] {
        run(4, cap)
    }
}
