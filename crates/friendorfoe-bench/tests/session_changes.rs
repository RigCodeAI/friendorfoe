//! Synthetic jobs service. Each paired session has a labeled change point.
use friendorfoe::{
    engine::{Engine, Layer, Layers, Mode, RequestView},
    policy::PolicyConfig,
    testing::TestCrypto,
};
use friendorfoe_bench::{load_policy, policy_digest, replay::ReplayClock};
use std::sync::Arc;

const RULE: &str = r#"{
  "roles":["operator","worker"],
  "resources":["/jobs/{id}","/jobs/{id}/status"],
  "sensitive_actions":["POST /exports"],
  "min_reads":4,"max_known_resources":1,
  "window_seconds":120,"burst_seconds":5,"new_resources":3
}"#;

fn policy(rule: &str) -> Result<PolicyConfig, String> {
    let mut raw = r#"{"policy_name":"jobs","principals":{
        "one":{"principal_id":"alice","role":"operator","scope":"west"},
        "two":{"principal_id":"bob","role":"operator","scope":"west"},
        "bot":{"principal_id":"robot","role":"worker","scope":"west","principal_type":"agent"},
        "admin":{"principal_id":"mgr","role":"admin","scope":"west"}
    }"#
    .to_owned();
    if !rule.is_empty() {
        raw.push_str(r#","session_changes":"#);
        raw.push_str(rule);
    }
    raw.push('}');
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
fn request<'a>(method: &'a str, path: &'a str, headers: &'a [(String, String)]) -> RequestView<'a> {
    RequestView {
        method,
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
    fn call(&self, who: &str, method: &str, path: &str, status: u16) -> Option<String> {
        let headers = [("X-Client-Cert".into(), who.into())];
        let req = request(method, path, &headers);
        let ctx = self.engine.begin(&req, None, self.mode);
        let screen = self.engine.screen(&ctx, &req);
        let finding = if self.mode == Mode::Observe {
            assert!(screen.blocking.is_none());
            screen.shadow.first()
        } else {
            screen.blocking.as_ref()
        };
        if let Some(f) = finding {
            assert_eq!(f.layer, Layer::SessionChange);
        }
        if screen.blocking.is_none() {
            let response = self
                .engine
                .evaluate_response(&ctx, &req, status, br#"{"records":[1]}"#);
            assert!(response.blocking.is_none() && response.shadow.is_empty());
        }
        finding.map(|f| f.reason.clone())
    }
    fn establish(&self, who: &str) {
        for (i, path) in ["/jobs/A", "/jobs/A/status", "/jobs/%41", "/jobs/A"]
            .into_iter()
            .enumerate()
        {
            self.clock.set_ms(i as u64 * 10000);
            assert_eq!(self.call(who, "GET", path, 200), None);
        }
    }
}

#[test]
fn paired_changes() {
    for mode in [Mode::Enforce, Mode::Observe] {
        for enabled in [false, true] {
            let mut flags = [0; 3];
            let mut false_flags = 0;
            let mut mutations = 0;
            let mut records = 0;
            let mut controls = 0;
            for who in ["one", "bot"] {
                for (method, reason, misuse, ordinary) in [
                    (
                        "PATCH",
                        "session_write_shift",
                        &["/jobs/B"][..],
                        &["/jobs/A"][..],
                    ),
                    (
                        "POST",
                        "session_workflow_shift",
                        &["/exports"],
                        &["/heartbeat"],
                    ),
                    (
                        "GET",
                        "session_resource_shift",
                        &["/jobs/B", "/jobs/C", "/jobs/D"],
                        &["/jobs/B", "/jobs/C", "/jobs/B"],
                    ),
                ] {
                    for (hostile, paths) in [(true, misuse), (false, ordinary)] {
                        let r = Run::new(if enabled { RULE } else { "" }, mode);
                        r.establish(who);
                        for (i, path) in paths.iter().enumerate() {
                            r.clock.set_ms(31000 + i as u64 * 1000);
                            let flag = r.call(who, method, path, 200);
                            if let Some(hit) = flag {
                                assert_eq!(hit, reason);
                                if hostile {
                                    flags[i] += 1;
                                } else {
                                    false_flags += 1;
                                }
                                if mode == Mode::Enforce {
                                    break;
                                }
                            }
                            // The fixture completes one mutation or returns one record per forwarded call.
                            if !hostile {
                                controls += 1;
                            } else if method == "GET" {
                                records += 1;
                            } else {
                                mutations += 1;
                            }
                        }
                    }
                }
            }
            assert_eq!(flags, if enabled { [4, 0, 2] } else { [0; 3] });
            assert_eq!((false_flags, controls), (0, 10));
            assert_eq!(
                (mutations, records),
                if enabled && mode == Mode::Enforce {
                    (0, 4)
                } else {
                    (4, 6)
                }
            );
            eprintln!("{mode:?} enabled={enabled} flags={flags:?} false_flags={false_flags} mutations={mutations} records={records}");
        }
    }
}

#[test]
fn legitimate_reassignment_is_indistinguishable_until_expiry() {
    for rule in ["", RULE] {
        let r = Run::new(rule, Mode::Enforce);
        r.establish("one");
        r.clock.set_ms(31000);
        assert_eq!(
            r.call("one", "PATCH", "/jobs/B", 200).is_some(),
            !rule.is_empty()
        );
        r.clock.set_ms(120000);
        assert_eq!(r.call("one", "PATCH", "/jobs/B", 200), None);
    }
}

#[test]
fn requires_clean_history_in_the_same_session_and_mode() {
    let mut r = Run::new(RULE, Mode::Observe);
    r.establish("one");
    r.mode = Mode::Enforce;
    for who in ["admin", "unknown", "one"] {
        for status in [200, 404, 200, 200] {
            assert_eq!(r.call(who, "GET", "/jobs/A", status), None);
        }
        assert_eq!(r.call(who, "POST", "/exports", 200), None);
        assert_eq!(r.call(who, "GET", "/jobs/A", 200), None);
        assert_eq!(r.call(who, "POST", "/exports", 200).is_some(), who == "one");
    }
    assert_eq!(r.call("two", "PATCH", "/jobs/B", 200), None);
    assert_eq!(
        r.call("one", "PATCH", "/jobs/a", 200).as_deref(),
        Some("session_write_shift")
    );
}

#[test]
fn overlapping_reads_count_once_and_release_on_cancel_failure_or_timeout() {
    let r = Run::new(RULE, Mode::Enforce);
    r.establish("one");
    let headers = [("X-Client-Cert".into(), "one".into())];
    let reserve = |path: &str| {
        let req = request("GET", path, &headers);
        let ctx = r.engine.begin(&req, None, r.mode);
        assert!(r.engine.screen(&ctx, &req).blocking.is_none());
        ctx
    };
    let first = reserve("/jobs/B");
    let retry = reserve("/jobs/B");
    let second = reserve("/jobs/C");
    drop(first);
    assert_eq!(
        r.call("one", "GET", "/jobs/D", 200).as_deref(),
        Some("session_resource_shift")
    );
    drop(retry);
    assert_eq!(r.call("one", "GET", "/jobs/D", 200), None);
    let _ = r
        .engine
        .evaluate_response(&second, &request("GET", "/jobs/C", &headers), 500, b"");
    assert_eq!(r.call("one", "GET", "/jobs/E", 200), None);
    r.clock.set_ms(35000);
    assert_eq!(r.call("one", "GET", "/jobs/F", 200), None);
}

#[test]
fn excluded_layer_repeated_response_and_reload_do_not_train() {
    let r = Run::new(RULE, Mode::Enforce);
    let headers = [("X-Client-Cert".into(), "one".into())];
    let req = request("GET", "/jobs/A", &headers);
    for excluded in [true, false] {
        let ctx = r.engine.begin(&req, None, r.mode);
        let layers = if excluded {
            Layers::none()
        } else {
            Layers::ALL
        };
        assert!(r
            .engine
            .screen_layers(&ctx, &req, layers)
            .blocking
            .is_none());
        if !excluded {
            r.engine.replace_policy(policy(RULE).unwrap());
        }
        let _ = r.engine.evaluate_response(&ctx, &req, 200, b"");
    }
    let ctx = r.engine.begin(&req, None, r.mode);
    assert!(r.engine.screen(&ctx, &req).blocking.is_none());
    for _ in 0..4 {
        let _ = r.engine.evaluate_response(&ctx, &req, 200, b"");
    }
    for _ in 0..2 {
        assert_eq!(r.call("one", "GET", "/jobs/A", 200), None);
    }
    assert_eq!(r.call("one", "POST", "/exports", 200), None);
    assert_eq!(r.call("one", "GET", "/jobs/A", 200), None);
    assert!(r.call("one", "POST", "/exports", 200).is_some());
    r.engine.replace_policy(policy(RULE).unwrap());
    assert_eq!(r.call("one", "POST", "/exports", 200), None);
}

#[test]
fn signed_and_bounded() {
    assert!(!Layers::none()
        .with(Layer::Action)
        .contains(Layer::SessionChange));
    let raw = policy(RULE).unwrap().canonical_unsigned_json();
    let sealed = format!(
        r#"{{"sha256":"{}",{}"#,
        policy_digest(&raw).unwrap(),
        &raw[1..]
    );
    assert_eq!(load_policy(&sealed).unwrap().canonical_unsigned_json(), raw);
    assert!(load_policy(&sealed.replace("/exports", "/reports")).is_err());
    let p = policy(RULE).unwrap();
    assert_ne!(
        p.canonical_unsigned_json(),
        policy("").unwrap().canonical_unsigned_json()
    );
    for (from, to) in [
        ("min_reads", "min_read"),
        (":4,", ":1,"),
        (":120,", ":5,"),
        (":3", ":2.5"),
        ("/exports", "/jobs/export"),
        ("POST", "TRACE"),
        ("/jobs/{id}/status", "/{id}/status"),
        ("operator", "worker"),
        ("{id}", "{name}"),
    ] {
        assert!(policy(&RULE.replace(from, to)).is_err(), "{from} -> {to}");
    }
}

#[test]
fn capacity_is_a_temporary_conflict_and_retries_are_not_new_ids() {
    let r = Run::new(RULE, Mode::Enforce);
    r.establish("one");
    let headers = [("X-Client-Cert".into(), "one".into())];
    let req = request("GET", "/jobs/B", &headers);
    let mut pending = Vec::new();
    for _ in 0..64 {
        let ctx = r.engine.begin(&req, None, r.mode);
        assert!(r.engine.screen(&ctx, &req).blocking.is_none());
        pending.push(ctx);
    }
    let ctx = r.engine.begin(&req, None, r.mode);
    let hit = r.engine.screen(&ctx, &req).blocking.unwrap();
    assert_eq!(hit.reason, "session_change_capacity");
    assert_eq!(hit.disposition, friendorfoe::engine::Disposition::Conflict);
    drop(pending);
    assert_eq!(r.call("one", "GET", "/jobs/B", 200), None);
}

#[test]
fn broad_working_set_and_mirrored_reads_do_not_establish_a_narrow_baseline() {
    let r = Run::new(RULE, Mode::Observe);
    let headers = [("X-Client-Cert".into(), "one".into())];
    let req = request("GET", "/jobs/A", &headers);
    for _ in 0..4 {
        let ctx = r.engine.begin(&req, None, r.mode);
        assert!(r.engine.screen(&ctx, &req).shadow.is_empty());
        let _ = r.engine.evaluate_mirror(&ctx, &req);
    }
    assert_eq!(r.call("one", "POST", "/exports", 200), None);
    for path in ["/jobs/A", "/jobs/B", "/jobs/A", "/jobs/B"] {
        assert_eq!(r.call("one", "GET", path, 200), None);
    }
    assert_eq!(r.call("one", "POST", "/exports", 200), None);
}

#[test]
fn late_retries_cannot_shorten_the_burst_window() {
    let r = Run::new(RULE, Mode::Enforce);
    r.establish("one");
    let headers = [("X-Client-Cert".into(), "one".into())];
    let req = request("GET", "/jobs/B", &headers);
    let ctx = r.engine.begin(&req, None, r.mode);
    assert!(r.engine.screen(&ctx, &req).blocking.is_none());
    r.clock.set_ms(32000);
    assert_eq!(r.call("one", "GET", "/jobs/B", 200), None);
    assert!(r
        .engine
        .evaluate_response(&ctx, &req, 200, b"")
        .blocking
        .is_none());
    r.clock.set_ms(35000);
    assert_eq!(r.call("one", "GET", "/jobs/C", 200), None);
    assert_eq!(
        r.call("one", "GET", "/jobs/D", 200).as_deref(),
        Some("session_resource_shift")
    );
}
