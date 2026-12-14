use friendorfoe_facade::{seal_policy, Detector, Mode, Options, Request};
use std::sync::{Arc, Barrier};

const RAW: &str = r#"{"policy_name":"work","principals":{"A":{"principal_id":"one","scope":"north"},"B":{"principal_id":"two","scope":"north"}},
 "response_budgets":[
 {"name":"wide","routes":["/jobs","/other"],"window_seconds":600,"max_bytes":120,"reserve_bytes":40},
 {"name":"short","routes":["/jobs"],"window_seconds":60,"max_bytes":100,"reserve_bytes":50}
 ]}"#;

fn detector(mode: Mode) -> Detector {
    Detector::from_policy_json(
        &seal_policy(RAW, None).unwrap(),
        Options {
            mode,
            ..Default::default()
        },
    )
    .unwrap()
}
fn req() -> Request {
    let mut r = Request::new("POST", "/jobs");
    r.headers.push(("X-Client-Cert".into(), "A".into()));
    r
}

#[test]
fn exactly_two_handlers_fit_and_contention_is_retryable() {
    let d = Arc::new(detector(Mode::Enforce));
    let b = Arc::new(Barrier::new(16));
    let jobs: Vec<_> = (0..16)
        .map(|i| {
            let d = d.clone();
            let b = b.clone();
            std::thread::spawn(move || {
                let mut r = req();
                r.client_ip = format!("192.0.2.{}", i + 1);
                b.wait();
                let check = d.check_request(r);
                b.wait();
                if let Some(f) = check.blocking.as_ref() {
                    assert_eq!(f.reason, "response_budget_busy");
                    assert_eq!(f.disposition, "conflict");
                    return 0;
                }
                assert!(check.check_response(200, &[b'x'; 25]).allowed());
                1
            })
        })
        .collect();
    assert_eq!(
        jobs.into_iter().map(|j| j.join().unwrap()).sum::<usize>(),
        2
    );
    // Actual use was 50, so one more fits. No partial hold from any failed request.
    let mut retry = d.check_request(req());
    assert!(retry.allowed());
    assert!(!d.check_request(req()).allowed());
    retry.release();
    assert!(d.check_request(req()).allowed());
}

#[test]
fn cancellation_failure_and_overlapping_windows_release_exactly_once() {
    let d = detector(Mode::Enforce);
    let a = d.check_request(req());
    let b = d.check_request(req());
    assert!(a.allowed() && b.allowed());
    let mut other = req();
    other.headers[0].1 = "B".into();
    assert!(d.check_request(other).allowed());
    let mut wide = req();
    wide.path = "/other".into();
    assert!(!d.check_request(req()).allowed());
    assert!(d.check_request(wide).allowed());
    assert_eq!(
        a.check_response(200, &[b'x'; 51]).blocking.unwrap().reason,
        "response_byte_budget"
    );
    assert!(b.check_response(500, b"").allowed());
    let a = d.check_request(req());
    let b = d.check_request(req());
    assert!(a.allowed() && b.allowed());
    assert!(a.check_response(200, &[b'x'; 50]).allowed());
    assert!(b.check_response(200, &[b'x'; 50]).allowed());
    assert_eq!(
        d.check_request(req()).blocking.unwrap().reason,
        "response_byte_budget"
    );
}

#[test]
fn observe_reports_contention_and_reload_rejects_stale_responses() {
    let d = detector(Mode::Observe);
    let a = d.check_request(req());
    let b = d.check_request(req());
    let c = d.check_request(req());
    assert!(c.allowed());
    assert_eq!(c.observed[0].reason, "response_budget_busy");
    drop((a, b, c));
    assert!(d.check_request(req()).observed.is_empty());
    let d = detector(Mode::Enforce);
    let a = d.check_request(req());
    d.replace_policy(&seal_policy(RAW, None).unwrap()).unwrap();
    let b = d.check_request(req());
    assert_eq!(
        a.check_response(200, b"").blocking.unwrap().reason,
        "reservation_policy_changed"
    );
    assert!(b.allowed() && d.check_request(req()).allowed());
    assert!(seal_policy(
        &RAW.replace("\"reserve_bytes\":50", "\"reserve_bytes\":101"),
        None
    )
    .is_err());
}

#[test]
fn simultaneous_record_and_sensitive_holds_settle_against_actual_values() {
    for limits in [
        r#""max_distinct_records":2,"reserve_records":1"#,
        r#""max_new_records":2,"reserve_records":1"#,
        r#""collection_size":4,"max_coverage_percent":50,"reserve_records":1"#,
        r#""max_sensitive_values":2,"reserve_sensitive_values":1"#,
    ] {
        let raw = format!(
            r#"{{"policy_name":"roster","principals":{{"A":{{"principal_id":"one","scope":"north"}}}},
            "response_budgets":[{{"name":"people","routes":["/jobs"],"window_seconds":60,
            "record_id_paths":["id"],"sensitive_paths":["email"],{limits}}}]}}"#
        );
        let d = Detector::from_policy_json(&seal_policy(&raw, None).unwrap(), Options::default())
            .unwrap();
        let a = d.check_request(req());
        let b = d.check_request(req());
        assert!(a.allowed() && b.allowed());
        assert_eq!(
            d.check_request(req()).blocking.unwrap().reason,
            "response_budget_busy"
        );
        assert!(!a
            .check_response(200, br#"[{"id":"a","email":"x"},{"id":"b","email":"y"}]"#)
            .allowed());
        assert!(b
            .check_response(200, br#"{"id":"b","email":"y"}"#)
            .allowed());
        let c = d.check_request(req());
        assert!(c.allowed());
        assert_eq!(
            d.check_request(req()).blocking.unwrap().reason,
            "response_budget_busy"
        );
        assert!(c
            .check_response(200, br#"{"id":"a","email":"x"}"#)
            .allowed());
        assert_eq!(d.check_request(req()).blocking.unwrap().disposition, "deny");
    }
}
