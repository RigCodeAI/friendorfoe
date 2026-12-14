use friendorfoe_facade::{seal_policy, Detector, Mode, Options, Request};
use std::sync::{Arc, Barrier};

const RAW: &str = r#"{
  "policy_name":"dispatch",
  "principals":{
    "A":{"principal_id":"alice","scope":"north"},
    "B":{"principal_id":"bob","scope":"north"},
    "C":{"principal_id":"alice","scope":"south"}
  },
  "action_authorization":{
    "approvers":["reviewer"],
    "grants":{"g1":{
        "principal_id":"alice","scope":"north","approved_by":"reviewer",
        "method":"PATCH","path":"/orders/42","version":"r1","expires_at":4102444800,
        "body":{"change":{"from":"open","to":"closed"},"notify":true}
    }}
  }
}"#;

fn detector(raw: &str, mode: Mode) -> Detector {
    Detector::from_policy_json(
        &seal_policy(raw, None).unwrap(),
        Options {
            mode,
            ..Default::default()
        },
    )
    .unwrap()
}

fn request() -> Request {
    let mut r = Request::new("PATCH", "/orders/42");
    r.headers = vec![
        ("X-Client-Cert".into(), "A".into()),
        ("X-FoF-Action".into(), "g1".into()),
        ("If-Match".into(), "\"r1\"".into()),
        ("Content-Type".into(), "application/json".into()),
    ];
    r.body = br#"{"notify":true,"change":{"to":"closed","from":"open"}}"#.to_vec();
    r
}

fn denied(d: &Detector, r: Request) -> String {
    let hit = d.check_request(r).blocking.unwrap();
    assert_eq!(hit.layer, "action");
    hit.reason
}

#[test]
fn mismatch_does_not_spend_a_grant_and_a_reload_cannot_revive_it() {
    let d = detector(RAW, Mode::Enforce);
    for name in ["B", "C", "anonymous"] {
        let mut r = request();
        r.headers[0].1 = name.into();
        assert_eq!(denied(&d, r), "action_identity_mismatch");
    }
    for body in [
        br#"{"notify":true,"change":{"from":"open","to":"other"}}"#.as_slice(),
        br#"{"notify":true,"change":{"from":"open","to":"closed","other":true}}"#,
        br#"{"notify":true,"notify":true,"change":{"from":"open","to":"closed"}}"#,
        br#"{"notify":"true","change":{"from":"open","to":"closed"}}"#,
        br#"{"notify":true,"change":{"to":"closed"}}"#,
        br#"{"notify":true,"change":{"from":"open","to":"closed"}"#,
        b"\xff",
    ] {
        let mut r = request();
        r.body = body.to_vec();
        assert!(denied(&d, r).starts_with("action_"));
    }
    for path in ["/orders/43", "/orders/%34%32", "/orders/42/", "/Orders/42"] {
        let mut r = request();
        r.path = path.into();
        assert_eq!(denied(&d, r), "action_operation_denied");
    }
    let mut r = request();
    r.set_query_string("notify=false");
    assert_eq!(denied(&d, r), "action_operation_denied");
    for (i, value, reason) in [
        (1, "absent", "action_unknown"),
        (2, "*", "action_version_mismatch"),
        (2, "\"r2\"", "action_version_mismatch"),
        (3, "text/plain", "action_input_denied"),
    ] {
        let mut r = request();
        r.headers[i].1 = value.into();
        assert_eq!(denied(&d, r), reason);
    }
    for i in 1..=3 {
        let mut r = request();
        r.headers.remove(i);
        assert_eq!(denied(&d, r), "action_header_required");
        let mut r = request();
        r.headers.push(r.headers[i].clone());
        assert_eq!(denied(&d, r), "action_input_denied");
    }
    let check = d.check_request(request());
    assert!(check.allowed());
    assert!(check.check_response(500, b"").allowed());
    d.replace_policy(&seal_policy(RAW, None).unwrap()).unwrap();
    assert_eq!(denied(&d, request()), "action_already_used");
    assert!(d.check_request(Request::new("GET", "/orders/42")).allowed());
}

#[test]
fn one_concurrent_write_reaches_the_handler() {
    let d = Arc::new(detector(RAW, Mode::Enforce));
    let barrier = Arc::new(Barrier::new(12));
    let threads: Vec<_> = (0..12)
        .map(|i| {
            let d = d.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let mut r = request();
                r.client_ip = format!("192.0.2.{}", i + 1);
                barrier.wait();
                let check = d.check_request(r);
                if let Some(hit) = check.blocking.as_ref() {
                    assert_eq!(hit.reason, "action_already_used");
                    return 0;
                }
                assert!(check.check_response(204, b"").allowed());
                1
            })
        })
        .collect();
    assert_eq!(
        threads
            .into_iter()
            .map(|t| t.join().unwrap())
            .sum::<usize>(),
        1
    );
}

#[test]
fn approval_and_expiry_are_controlled_by_the_trusted_bundle() {
    let pending = RAW.replace(r#""approved_by":"reviewer","#, "");
    let d = detector(&pending, Mode::Enforce);
    let mut r = request();
    r.headers.push(("Approved-By".into(), "reviewer".into()));
    assert_eq!(denied(&d, r), "action_approval_required");
    d.replace_policy(&seal_policy(RAW, None).unwrap()).unwrap();
    assert!(d.check_request(request()).allowed());
    let expired = detector(&RAW.replace("4102444800", "1"), Mode::Enforce);
    assert_eq!(denied(&expired, request()), "action_expired");
    let optional = detector(&pending.replace(r#"["reviewer"]"#, "[]"), Mode::Enforce);
    assert!(optional.check_request(request()).allowed());
}

#[test]
fn reject_ambiguous_or_invalid_grants_at_load_time() {
    for (a, b) in [
        ("reviewer", "alice"),
        (r#""approved_by":"reviewer""#, r#""approved_by":"other""#),
        ("4102444800", "1.25"),
        ("PATCH", "GET"),
        ("/orders/42", "/orders/../42"),
        (r#""version":"r1""#, r#""version":"*""#),
        (r#""version":"r1""#, r#""version":"r1","version":"r1""#),
        (r#""notify":true"#, r#""notify":1"#),
        (r#""notify":true"#, r#""notify":true,"Notify":false"#),
        (r#""change""#, r#""change":null,"other""#),
        ("approved_by", "approve_by"),
    ] {
        assert!(seal_policy(&RAW.replace(a, b), None).is_err(), "{b}");
    }
}

#[test]
fn verified_policy_and_atomic_version_check_protect_different_boundaries() {
    let mut key = [0; 32];
    getrandom::fill(&mut key).unwrap();
    let secret = friendorfoe::crypto::hex_lower(&key);
    let signed = seal_policy(RAW, Some(&secret)).unwrap();
    let d = Detector::from_policy_json(
        &signed,
        Options {
            policy_hmac_secret: Some(secret.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(d
        .replace_policy(&seal_policy(&RAW.replace("closed", "deleted"), None).unwrap())
        .is_err());
    let mut order = ("open", "r1");
    let mut handler_calls = 0;
    let mut apply = |r: Request| {
        let c = d.check_request(r.clone());
        if !c.allowed() {
            return false;
        }
        handler_calls += 1;
        // The database must perform this comparison and mutation atomically.
        let matched = order.0 == "open" && r.headers[2].1 == format!("\"{}\"", order.1);
        if matched {
            order = ("closed", "r2");
        }
        assert!(c
            .check_response(if matched { 204 } else { 412 }, b"")
            .allowed());
        matched
    };
    let mut invalid = request();
    invalid.body = br#"{"notify":true,"change":{"from":"open","to":"deleted"}}"#.to_vec();
    assert!(!apply(invalid));
    assert!(apply(request()));
    assert!(!apply(request()));
    // A different grant was issued before the first update committed.
    d.replace_policy(&seal_policy(&RAW.replace("g1", "g2"), Some(&secret)).unwrap())
        .unwrap();
    let mut stale = request();
    stale.headers[1].1 = "g2".into();
    assert!(!apply(stale));
    assert_eq!(handler_calls, 2);
    assert_eq!(order, ("closed", "r2"));
}
