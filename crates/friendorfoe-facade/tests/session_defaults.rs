//! Safe starter policies and explicit migration of the former three-row fallback.
use friendorfoe::{jwt::sign_hs256_jwt, policy::PolicyConfig};
use friendorfoe_facade::{
    seal_policy, Detector, ExchangeConfig, Mode, Options, Request, StandardCrypto,
};

fn detector(raw: &str, mode: Mode) -> Detector {
    let policy = seal_policy(raw, None).unwrap();
    Detector::from_policy_json(
        &policy,
        Options {
            mode,
            ..Default::default()
        },
    )
    .unwrap()
}

#[test]
fn starter_policy_accepts_ordinary_lists_but_retains_egress_inspection() {
    let d = detector(r#"{"policy_name":"starter"}"#, Mode::Enforce);
    for body in [b"[1,2,3,4]".as_slice(), br#"{"items":[1,2,3,4]}"#] {
        let c = d.check_request(Request::new("GET", "/items"));
        assert!(c.ephemeral_session);
        assert!(c.check_response(200, body).allowed());
    }
    let c = d.check_request(Request::new("GET", "/items"));
    let response = c.check_response(200, b"SQLITE_ERROR");
    assert_eq!(
        response.blocking.unwrap().reason,
        "sensitive_egress_disclosure"
    );
    assert!(d.check_request(Request::new("GET", "/items")).allowed());
}

#[test]
fn verified_principal_caps_override_the_explicit_default_and_survive_resealing() {
    let raw = r#"{"policy_name":"capped","default_max_rows":3,"principals":{
        "A":{"principal_id":"a","scope":"north"},
        "B":{"principal_id":"b","scope":"north","max_rows":4},
        "C":{"principal_id":"c","scope":"north","max_rows":2}}}"#;
    let mut key = [0; 32];
    getrandom::fill(&mut key).unwrap();
    let secret = friendorfoe::crypto::hex_lower(&key);
    let signed = seal_policy(raw, Some(&secret)).unwrap();
    let policy =
        PolicyConfig::from_json_str_with_secret(&signed, Some(&secret), &StandardCrypto).unwrap();
    let canonical = policy.canonical_unsigned_json();
    let d = detector(&canonical, Mode::Enforce);
    let reply = |cert: &str, body: &[u8]| {
        let mut request = Request::new("GET", "/items");
        request.headers.push(("X-Client-Cert".into(), cert.into()));
        let check = d.check_request(request);
        assert!(!check.ephemeral_session);
        check.check_response(200, body).blocking.map(|f| f.reason)
    };
    assert_eq!(reply("A", b"[1,2,3]"), None);
    assert_eq!(
        reply("A", b"[1,2,3,4]").as_deref(),
        Some("row_cap_exceeded")
    );
    assert_eq!(reply("B", b"[1,2,3,4]"), None);
    assert_eq!(reply("C", b"[1,2,3]").as_deref(), Some("row_cap_exceeded"));
    let no_default = detector(
        r#"{"policy_name":"open","principals":{"A":{"principal_id":"a","scope":"north"}}}"#,
        Mode::Enforce,
    );
    let mut request = Request::new("GET", "/items");
    request.headers.push(("X-Client-Cert".into(), "A".into()));
    assert!(no_default
        .check_request(request)
        .check_response(200, b"[1,2,3,4]")
        .allowed());
}

#[test]
fn jwt_row_cap_is_opt_in_and_overrides_fallback() {
    let mut key = [0; 32];
    getrandom::fill(&mut key).unwrap();
    let run = |policy: &str, rows: &str| {
        let d = Detector::from_policy_json(
            &seal_policy(policy, None).unwrap(),
            Options {
                jwt_secret: Some(key.to_vec()),
                ..Options::default()
            },
        )
        .unwrap();
        let claims =
            format!(r#"{{"sub":"reader","principal_scope":"north","exp":4102444800{rows}}}"#);
        let token = sign_hs256_jwt(&claims, &key, &StandardCrypto);
        let mut req = Request::new("GET", "/items");
        req.headers
            .push(("Authorization".into(), format!("Bearer {token}")));
        let c = d.check_request(req);
        assert_eq!(c.principal_id.as_deref(), Some("reader"));
        c.check_response(200, b"[1,2,3,4]").allowed()
    };
    let fallback = r#"{"policy_name":"legacy","default_max_rows":3}"#;
    assert!(!run(fallback, ""));
    assert!(run(fallback, r#","max_rows":4"#));
    let starter = r#"{"policy_name":"starter"}"#;
    assert!(run(starter, ""));
    assert!(!run(starter, r#","max_rows":3"#));
}

#[test]
fn no_identity_never_creates_a_shared_score_or_a_replica_event() {
    let mut key = [0; 32];
    getrandom::fill(&mut key).unwrap();
    for mode in [Mode::Observe, Mode::Enforce] {
        let mut d = detector(r#"{"policy_name":"legacy","default_max_rows":3}"#, mode);
        d.enable_exchange(ExchangeConfig {
            key,
            sender: 1,
            generation: 1,
        })
        .unwrap();
        let mut req = Request::new("GET", "/items");
        req.client_ip = "   ".into();
        for name in ["cookie", "X-Session-ID", "authorization", "X-Client-Cert"] {
            req.headers.push((name.into(), "  ".into()));
        }
        let first = d.check_request(req.clone());
        assert!(first.ephemeral_session);
        let id = first.session.clone();
        let res = first.check_response(200, b"[1,2,3,4]");
        assert_eq!(res.allowed(), mode == Mode::Observe);
        assert_eq!(res.observed.len(), usize::from(mode == Mode::Observe));
        assert_eq!(d.session_evidence(&id).total(), 0);
        let second = d.check_request(req.clone());
        assert!(second.allowed() && second.observed.is_empty());
        assert_ne!(second.session, id);
        assert!(d.drain_exchange().unwrap().frames.is_empty());
        req.client_ip = "192.0.2.9".into();
        let tracked = d.check_request(req.clone());
        assert!(!tracked.ephemeral_session);
        let tracked_id = tracked.session.clone();
        let _ = tracked.check_response(200, b"[1,2,3,4]");
        let next = d.check_request(req.clone());
        assert_eq!(next.session, tracked_id);
        assert_eq!(next.allowed(), mode == Mode::Observe);
        assert_eq!(next.observed.len(), usize::from(mode == Mode::Observe));
        assert!(!d.drain_exchange().unwrap().frames.is_empty());
        req.client_ip = "192.0.2.10".into();
        let other = d.check_request(req);
        assert!(other.allowed() && other.observed.is_empty());
    }
}
