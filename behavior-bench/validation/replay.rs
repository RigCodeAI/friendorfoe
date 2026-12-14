//! Identical adapter compiled against each historical core, with no labels.
//! Input is normalized and validated by benchmark.py before starting the timer.
use friendorfoe::clock::Clock;
use friendorfoe::engine::{parse_query_params, Disposition, Engine, Finding, Mode, RequestView};
use friendorfoe::json::{parse_json, JsonValue};
use friendorfoe::jwt::sign_hs256_jwt;
use friendorfoe::policy::PolicyConfig;
use friendorfoe::testing::TestCrypto;
use std::collections::HashSet;
use std::io::{self, BufRead};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::time::Instant;

#[derive(Default)]
struct Timeline(AtomicU64);
impl Clock for Timeline {
    fn now_unix_secs(&self) -> f64 {
        self.0.load(Ordering::Relaxed) as f64 / 1000.
    }
}

fn verdict(f: &Finding) -> (&'static str, String) {
    let action = match f.disposition {
        Disposition::StepUp => "hold",
        Disposition::Conflict => "conflict",
        _ => "flag",
    };
    (action, format!("{:?}", f.layer))
}

fn main() -> Result<(), &'static str> {
    let input = io::stdin();
    let mut lines = input.lock().lines();
    let secret = lines.next().ok_or("missing key")?.map_err(|_| "key")?;
    let raw = lines
        .next()
        .ok_or("missing policy")?
        .map_err(|_| "policy")?;
    let policy = PolicyConfig::from_json_str_with_secret(&raw, None, &TestCrypto)
        .map_err(|_| "policy failed verification")?;
    let clock = Arc::new(Timeline::default());
    let fresh = || Engine::with_clock(policy.clone(), Arc::new(TestCrypto), clock.clone());
    let mut engine = fresh();
    let mut stopped = HashSet::new();
    for line in lines {
        let line = line.map_err(|_| "read error")?;
        let data = parse_json(&line).map_err(|_| "invalid exchange")?;
        let number = |key| {
            data.get(key)
                .and_then(JsonValue::as_u64)
                .ok_or("missing integer")
        };
        let string = |key| {
            data.get(key)
                .and_then(JsonValue::as_str)
                .ok_or("missing string")
        };
        let id = number("id")?;
        if number("reset")? == 1 {
            engine = fresh();
        }
        if stopped.contains(&id) {
            continue;
        }
        clock.0.store(number("ts_ms")?, Ordering::Relaxed);
        let mut headers = Vec::new();
        for (name, value) in data
            .get("headers")
            .and_then(JsonValue::as_object)
            .ok_or("headers")?
        {
            headers.push((name.clone(), value.as_str().ok_or("header")?.to_owned()));
        }
        if let Some(claims) = data.get("claims").and_then(JsonValue::as_str) {
            let jwt = sign_hs256_jwt(claims, secret.as_bytes(), &TestCrypto);
            headers.push(("Authorization".into(), format!("Bearer {jwt}")));
        }
        let query = parse_query_params(string("query")?);
        let view = RequestView {
            method: string("method")?,
            path: string("path")?,
            headers: &headers,
            body: string("req_body")?.as_bytes(),
            client_ip: string("client_ip")?,
            query_params: &query,
        };
        let body = string("resp_body")?.as_bytes();
        let status = number("status")? as u16;
        #[cfg(with_size)]
        let bytes = number("resp_bytes")?;
        let start = Instant::now();
        let mut ctx = engine.begin(&view, Some(secret.as_bytes()), Mode::Enforce);
        #[cfg(study)]
        let mut phase = "request";
        let (action, layer) = if let Some(f) = engine.screen(&ctx, &view).blocking {
            verdict(&f)
        } else {
            let guard = engine.guard(&mut ctx, &view);
            if let Some(f) = guard.blocking.as_ref() {
                verdict(f)
            } else {
                #[cfg(with_size)]
                let response = engine.evaluate_response_with_size(&ctx, &view, status, body, bytes);
                #[cfg(not(with_size))]
                let response = engine.evaluate_response(&ctx, &view, status, body);
                #[cfg(study)]
                {
                    phase = if response.blocking.is_some() {
                        "withheld"
                    } else if response.rewritten_body.is_some() {
                        "rewritten"
                    } else {
                        "delivered"
                    };
                }
                if let Some(f) = response.blocking.as_ref() {
                    verdict(f)
                } else if response.envelope.as_ref().is_some_and(|e| e.shunted)
                    || engine.scorer().is_shunted(ctx.session_hash.as_str(), None)
                {
                    ("flag", "Shunt".into())
                } else {
                    ("allow", String::new())
                }
            }
        };
        let ns = start.elapsed().as_nanos();
        if action != "allow" {
            stopped.insert(id);
        }
        #[cfg(study)]
        let layer = format!("{phase}:{layer}");
        println!("{id}\t{action}\t{layer}\t{ns}");
    }
    Ok(())
}
