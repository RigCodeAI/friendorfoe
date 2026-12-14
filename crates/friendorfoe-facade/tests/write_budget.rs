//! Verify that enforcing the request verdict actually keeps work out of a handler.
use friendorfoe_facade::{seal_policy, Detector, Mode, Options, Request};

fn run(mode: Mode, floor: u64, prior: usize, reply: usize) -> (usize, bool) {
    let raw = format!(
        r#"{{
      "policy_name":"files",
      "principals":{{"reader":{{"principal_id":"user","scope":"east"}}}},
      "response_budgets":[{{"name":"files","routes":["/files/{{id}}"],
        "window_seconds":60,"max_bytes":100,"min_remaining_bytes_for_write":{floor}}}]
    }}"#
    );
    let detector = Detector::from_policy_json(
        &seal_policy(&raw, None).unwrap(),
        Options {
            mode,
            ..Default::default()
        },
    )
    .unwrap();
    let request = |method, path| {
        let mut req = Request::new(method, path);
        req.headers.push(("X-Client-Cert".into(), "reader".into()));
        detector.check_request(req)
    };
    let read = request("GET", "/files/1");
    assert!(read.allowed() && read.check_response(200, &vec![b'x'; prior]).allowed());
    let mut writes = 0;
    let check = request("POST", "/files/2");
    if let Some(hit) = &check.blocking {
        assert_eq!(hit.reason, "write_insufficient_response_budget");
        return (writes, false);
    }
    if mode == Mode::Observe && prior + floor as usize > 100 {
        assert_eq!(
            check.observed[0].reason,
            "write_insufficient_response_budget"
        );
    }
    let mut handler = || {
        writes += 1;
        vec![b'x'; reply]
    };
    let delivered = check.check_response(200, &handler()).allowed();
    (writes, delivered)
}

#[test]
fn only_a_request_denial_prevents_the_handler_side_effect() {
    assert_eq!(run(Mode::Enforce, 0, 70, 60), (1, false));
    assert_eq!(run(Mode::Observe, 50, 70, 60), (1, true));
    assert_eq!(run(Mode::Enforce, 50, 70, 60), (0, false));
    // Exact fit. The floor is not an extra charge against the real response.
    assert_eq!(run(Mode::Enforce, 50, 50, 50), (1, true));
    // Unknowable at screening: a larger reply still needs the response gate.
    assert_eq!(run(Mode::Enforce, 50, 50, 51), (1, false));
    // An unnecessarily large floor can refuse a legitimate small acknowledgement.
    assert_eq!(run(Mode::Enforce, 0, 70, 1), (1, true));
    assert_eq!(run(Mode::Enforce, 50, 70, 1), (0, false));
}
