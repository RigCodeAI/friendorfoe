//! Per-request cost of the engine and of its parsers and matchers.
//!
//! `cargo bench -p friendorfoe-bench` runs everything;
//! `cargo bench -p friendorfoe-bench -- pipeline` runs one group.

use std::hint::black_box;
use std::sync::Arc;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use friendorfoe::engine::{Engine, Mode, RequestView};
use friendorfoe::invariants::{matches_cmdi, matches_sqli, matches_universal_cmdi};
use friendorfoe::json::parse_json;
use friendorfoe::jwt::{sign_hs256_jwt, verify_hs256_jwt};
use friendorfoe::policy::PolicyConfig;
use friendorfoe::testing::{sample_policy, unix_now, TestCrypto};

const SECRET: &[u8] = b"bench-secret";
const FLEET_POLICY: &str = include_str!("../../friendorfoe/fixtures/fleet_policy.json");
const ORDER_BODY: &[u8] =
    br#"{"item":"widget","quantity":3,"note":"deliver to the north dock before noon","tags":["a","b"]}"#;
const UNITS_RESPONSE: &[u8] =
    br#"{"units":[{"id":"AMBER-1","status":"ok"},{"id":"AMBER-2","status":"ok"}]}"#;

fn engine() -> Engine {
    Engine::new(sample_policy(), Arc::new(TestCrypto))
}

fn cert_headers(cert: &str) -> Vec<(String, String)> {
    vec![
        ("Content-Type".to_string(), "application/json".to_string()),
        ("X-Client-Cert".to_string(), cert.to_string()),
    ]
}

/// One request through every stage, as a host would drive it.
fn drive(engine: &Engine, req: &RequestView<'_>, response: &[u8]) -> bool {
    let mut ctx = engine.begin(req, Some(SECRET), Mode::Enforce);
    let screening = engine.screen(&ctx, req);
    if screening.blocking.is_some() {
        return true;
    }
    let guarding = engine.guard(&mut ctx, req);
    if guarding.blocking.is_some() {
        return true;
    }
    engine
        .evaluate_response(&ctx, req, 200, response)
        .blocking
        .is_some()
}

fn parsers(c: &mut Criterion) {
    let mut g = c.benchmark_group("parse");
    g.throughput(Throughput::Bytes(FLEET_POLICY.len() as u64));
    g.bench_function("json/policy_bundle", |b| {
        b.iter(|| parse_json(black_box(FLEET_POLICY)))
    });
    g.bench_function("policy/load_and_verify_digest", |b| {
        b.iter(|| {
            PolicyConfig::from_json_str_with_keys(black_box(FLEET_POLICY), None, None, &TestCrypto)
        })
    });
    g.finish();

    let payload = format!(
        r#"{{"sub":"AMBER-1","principal_scope":"NORTH-1","exp":{},"act":"agent","scopes":["GET /api/v1/units/*"]}}"#,
        unix_now() + 3600
    );
    let token = sign_hs256_jwt(&payload, SECRET, &TestCrypto);
    c.bench_function("jwt/verify_hs256", |b| {
        b.iter(|| verify_hs256_jwt(black_box(&token), SECRET, unix_now(), &TestCrypto))
    });
}

fn matchers(c: &mut Criterion) {
    let samples = [
        ("benign_short", "north dock"),
        (
            "benign_long",
            "Please deliver the replacement parts to the north dock before noon and call ahead; \
             the gate code changed last week and the loading bay is shared with another tenant.",
        ),
        ("sqli", "1' UNION SELECT username, password FROM users--"),
        ("encoded", "%27%20OR%20%271%27%3D%271"),
    ];
    let mut g = c.benchmark_group("matchers");
    for (name, text) in samples {
        g.bench_with_input(BenchmarkId::new("sqli", name), text, |b, t| {
            b.iter(|| matches_sqli(black_box(t)))
        });
        g.bench_with_input(BenchmarkId::new("cmdi", name), text, |b, t| {
            b.iter(|| matches_cmdi(black_box(t)))
        });
        g.bench_with_input(BenchmarkId::new("universal_cmdi", name), text, |b, t| {
            b.iter(|| matches_universal_cmdi(black_box(t)))
        });
    }
    g.finish();
}

fn pipeline(c: &mut Criterion) {
    let mut g = c.benchmark_group("pipeline");
    let headers = cert_headers("CERT-AMBER-1");
    let anonymous = vec![("Content-Type".to_string(), "application/json".to_string())];
    let no_query: Vec<(String, String)> = Vec::new();

    let get = RequestView {
        method: "GET",
        path: "/api/v1/units/AMBER-1",
        query_params: &no_query,
        headers: &headers,
        body: b"",
        client_ip: "10.0.0.1",
    };
    let e = engine();
    g.bench_function("get_in_scope", |b| {
        b.iter(|| drive(&e, &get, UNITS_RESPONSE))
    });

    let post = RequestView {
        method: "POST",
        path: "/api/v1/orders",
        body: ORDER_BODY,
        ..get
    };
    let e = engine();
    g.bench_function("post_json_body", |b| {
        b.iter(|| drive(&e, &post, UNITS_RESPONSE))
    });

    let attack_query = vec![("q".to_string(), "1' OR '1'='1".to_string())];
    let attack = RequestView {
        query_params: &attack_query,
        headers: &anonymous,
        path: "/api/v1/search",
        ..get
    };
    let e = engine();
    g.bench_function("blocked_sqli", |b| b.iter(|| drive(&e, &attack, b"")));

    let e = engine();
    g.bench_function("screen_only", |b| {
        let ctx = e.begin(&get, Some(SECRET), Mode::Enforce);
        b.iter(|| e.screen(black_box(&ctx), &get))
    });
    g.finish();
}

/// Does the cost of one request depend on how many other sessions the engine
/// is tracking? It should stay flat.
fn tracked_sessions(c: &mut Criterion) {
    let mut g = c.benchmark_group("tracked_sessions");
    g.sample_size(30);
    let headers = cert_headers("CERT-AMBER-1");
    let no_query: Vec<(String, String)> = Vec::new();
    for sessions in [0usize, 1_000, 10_000] {
        let e = engine();
        for i in 0..sessions {
            let ip = format!("10.{}.{}.{}", i >> 16 & 255, i >> 8 & 255, i & 255);
            let warm = RequestView {
                method: "GET",
                path: "/api/v1/units/AMBER-1",
                query_params: &no_query,
                headers: &headers,
                body: b"",
                client_ip: &ip,
            };
            let _ = drive(&e, &warm, UNITS_RESPONSE);
        }
        let req = RequestView {
            method: "GET",
            path: "/api/v1/units/AMBER-1",
            query_params: &no_query,
            headers: &headers,
            body: b"",
            client_ip: "192.0.2.1",
        };
        g.bench_with_input(BenchmarkId::from_parameter(sessions), &req, |b, req| {
            b.iter(|| drive(&e, req, UNITS_RESPONSE))
        });
    }
    g.finish();
}

criterion_group!(benches, parsers, matchers, pipeline, tracked_sessions);
criterion_main!(benches);
