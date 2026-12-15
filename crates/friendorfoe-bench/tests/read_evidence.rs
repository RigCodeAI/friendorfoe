//! Paired evidence controls on a second, synthetic service.
use friendorfoe::{
    engine::{Engine, Layer, Layers, Mode, RequestView},
    policy::PolicyConfig,
    testing::TestCrypto,
};
use friendorfoe_bench::{load_policy, policy_digest, replay::ReplayClock};
use std::sync::Arc;

const LIST: &str = "/jobs";
const A: &str = "/jobs/A";
const X: &str = "/jobs/X";
const Y: &str = "/jobs/Y";
const FULL: &[u8] = br#"{"jobs":[{"id":"B"},{"id":"A"}]}"#;
const MISS: &str = r#"{"window_seconds":10}"#;
const SNAPSHOT: &str = r#"{"window_seconds":10,"items":"jobs","id_field":"id"}"#;

fn policy(rule: &str) -> Result<PolicyConfig, String> {
    let extra = if rule.is_empty() {
        String::new()
    } else {
        format!(r#","read_evidence":{rule}"#)
    };
    let raw=r#"{"policy_name":"jobs","principals":{
        "one":{"principal_id":"alice","role":"operator","scope":"west"},
        "two":{"principal_id":"bob","role":"operator","scope":"west"},
        "three":{"principal_id":"worker","role":"sync","scope":"west","principal_type":"agent"}
    },"catalog_workflows":[{"collection":"/jobs","member_ids":["A","B"],"group_roles":["operator"]EXTRA}]}"#.replace("EXTRA",&extra);
    load_policy(&format!(
        r#"{{"sha256":"{}",{}"#,
        policy_digest(&raw)?,
        &raw[1..]
    ))
}

struct Run {
    engine: Engine,
    clock: Arc<ReplayClock>,
    mode: Mode,
}

fn get<'a>(path: &'a str, headers: &'a [(String, String)]) -> RequestView<'a> {
    RequestView {
        method: "GET",
        path,
        query_params: &[],
        headers,
        body: b"",
        client_ip: "192.0.2.1",
    }
}

impl Run {
    fn new(rule: &str, mode: Mode) -> Self {
        let clock = Arc::new(ReplayClock::default());
        let engine = Engine::with_clock(policy(rule).unwrap(), Arc::new(TestCrypto), clock.clone());
        Self {
            engine,
            clock,
            mode,
        }
    }
    fn call(&self, who: &str, path: &str, status: u16, body: &[u8]) -> Option<String> {
        let headers = [("X-Client-Cert".into(), who.into())];
        let req = get(path, &headers);
        let ctx = self.engine.begin(&req, None, self.mode);
        let screen = self.engine.screen(&ctx, &req);
        let flag = if self.mode == Mode::Observe {
            assert!(screen.blocking.is_none());
            screen.shadow.first()
        } else {
            screen.blocking.as_ref()
        };
        if let Some(f) = flag {
            assert_eq!(f.layer, Layer::Catalog);
            return Some(f.reason.clone());
        }
        let response = self.engine.evaluate_response(&ctx, &req, status, body);
        assert!(response.blocking.is_none() && response.shadow.is_empty());
        None
    }
    fn list(&self) {
        assert!(self.call("one", LIST, 200, FULL).is_none());
    }
}

#[test]
fn matched_calls_and_stale_bookmarks() {
    for mode in [Mode::Enforce, Mode::Observe] {
        for (setting, expected) in [("", [0, 0, 0]), (MISS, [1, 0, 0]), (SNAPSHOT, [2, 0, 1])] {
            let mut counts = [0; 3];
            // Same principal, timings and first two requests within each pair.
            // The third response cannot affect the pre-forward decision.
            for (first, status, body, hostile, legitimate) in
                [(LIST, 200, FULL, X, A), (X, 404, &b""[..], Y, X)]
            {
                for (i, last) in [hostile, legitimate].into_iter().enumerate() {
                    let r = Run::new(setting, mode);
                    assert!(r.call("one", "/me", 200, b"").is_none());
                    r.clock.set_ms(1000);
                    assert!(r.call("one", first, status, body).is_none());
                    r.clock.set_ms(2000);
                    counts[i] += usize::from(
                        r.call("one", last, if last == A { 200 } else { 404 }, b"")
                            .is_some(),
                    );
                }
            }
            // The same unlisted detail could be an innocent old bookmark.
            let stale = Run::new(setting, mode);
            assert!(stale.call("one", "/me", 200, b"").is_none());
            stale.clock.set_ms(1000);
            stale.list();
            stale.clock.set_ms(2000);
            counts[2] += usize::from(stale.call("one", X, 404, b"").is_some());
            assert_eq!(counts, expected);
        }
    }
}

#[test]
fn confidence_requires_a_complete_unambiguous_response() {
    for (status, body) in [
        (206, FULL),
        (500, FULL),
        (200, b"invalid"),
        (200, br#"{"jobs":[{"id":"A"}]}"#),
        (200, br#"{"jobs":[{"id":"A"},{"id":"C"}]}"#),
        (200, br#"{"jobs":[{"id":"A"},{"id":"A"}]}"#),
        (200, br#"{"jobs":[{"id":"A","id":"A"},{"id":"B"}]}"#),
        (200, br#"{"jobs":[],"jobs":[{"id":"A"},{"id":"B"}]}"#),
    ] {
        let r = Run::new(SNAPSHOT, Mode::Enforce);
        r.list();
        assert!(r.call("one", LIST, status, body).is_none());
        assert!(r.call("one", X, 404, b"").is_none());
    }
    let r = Run::new(SNAPSHOT, Mode::Enforce);
    r.list();
    assert!(r.call("one", A, 404, b"").is_none());
    assert!(r.call("one", X, 404, b"").is_none());
}

#[test]
fn isolate_modes_principals_and_roles_and_expire_at_boundary() {
    let mut r = Run::new(SNAPSHOT, Mode::Observe);
    r.list();
    r.mode = Mode::Enforce;
    assert!(r.call("one", X, 404, b"").is_none());
    r.mode = Mode::Observe;
    assert!(r.call("two", X, 404, b"").is_none());
    assert!(r.call("three", LIST, 200, FULL).is_none());
    assert!(r.call("three", X, 404, b"").is_none());
    r.clock.set_ms(9999);
    assert_eq!(
        r.call("one", X, 404, b"").as_deref(),
        Some("catalog_unlisted_after_snapshot")
    );
    assert!(r.call("two", X, 404, b"").is_none());
    assert_eq!(
        r.call("two", Y, 404, b"").as_deref(),
        Some("catalog_distinct_miss")
    );
    r.clock.set_ms(10000);
    assert!(r.call("one", X, 404, b"").is_none());
    assert!(r.call("two", Y, 404, b"").is_none());
}

#[test]
fn ignore_partial_skipped_and_prior_generation_responses() {
    for case in [
        "partial", "disabled", "reload", "mirror", "inflight", "query",
    ] {
        let r = Run::new(SNAPSHOT, Mode::Enforce);
        let headers = [("X-Client-Cert".into(), "one".into())];
        let mut req = get(LIST, &headers);
        let query = [("page".into(), "1".into())];
        if case == "query" {
            req.query_params = &query;
        }
        let ctx = r.engine.begin(&req, None, r.mode);
        let layers = if case == "disabled" {
            Layers::none()
        } else {
            Layers::ALL
        };
        assert!(r
            .engine
            .screen_layers(&ctx, &req, layers)
            .blocking
            .is_none());
        if case == "inflight" {
            r.engine.replace_policy(policy(SNAPSHOT).unwrap());
        }
        if case == "mirror" {
            let _ = r.engine.evaluate_mirror(&ctx, &req);
        } else {
            let total = FULL.len() as u64 + u64::from(case == "partial");
            let _ = r
                .engine
                .evaluate_response_with_size(&ctx, &req, 200, FULL, total);
        }
        if case == "reload" {
            r.engine.replace_policy(policy(SNAPSHOT).unwrap());
        }
        assert!(r.call("one", X, 404, b"").is_none(), "{case}");
    }
}

#[test]
fn reject_invalid_or_ambiguous_rules() {
    for raw in [
        "null",
        "{}",
        r#"{"window_seconds":0}"#,
        r#"{"window_seconds":301}"#,
        r#"{"window_seconds":1.5}"#,
        r#"{"window_seconds":2,"items":"jobs"}"#,
        r#"{"window_seconds":2,"unknown":false}"#,
        r#"{"window_seconds":1,"window_seconds":2,"items":"jobs"}"#,
        r#"{"window_seconds":2,"items":"*","id_field":"id"}"#,
    ] {
        assert!(policy(raw).is_err(), "{raw}");
    }
    for raw in [MISS, SNAPSHOT] {
        let text = policy(raw).unwrap().canonical_unsigned_json();
        let seal = policy_digest(&text).unwrap();
        let signed = format!(r#"{{"sha256":"{seal}",{}"#, &text[1..]);
        assert_eq!(
            load_policy(&signed).unwrap().canonical_unsigned_json(),
            text
        );
        assert!(
            load_policy(&signed.replace("window_seconds\":10", "window_seconds\":11")).is_err()
        );
    }
}

#[test]
fn delayed_and_repeated_delivery_cannot_extend_a_snapshot() {
    for delay in [5000, 10000] {
        let r = Run::new(SNAPSHOT, Mode::Enforce);
        let headers = [("X-Client-Cert".into(), "one".into())];
        let req = get(LIST, &headers);
        let ctx = r.engine.begin(&req, None, r.mode);
        assert!(r.engine.screen(&ctx, &req).blocking.is_none());
        r.clock.set_ms(delay);
        let _ = r.engine.evaluate_response(&ctx, &req, 200, FULL);
        if delay < 10000 {
            assert!(r.call("one", A, 404, b"").is_none());
            let _ = r.engine.evaluate_response(&ctx.clone(), &req, 200, FULL);
            assert!(r.call("one", X, 200, b"").is_none());
        }
        r.clock.set_ms(10000);
        assert!(r.call("one", Y, 200, b"").is_none());
    }
}
