//! Shared with both language bindings. The reference output was captured
//! using the published Python 0.6.0 wheel.
use friendorfoe::{json::parse_json, policy::canonical_json_string};
use friendorfoe_facade::{seal_policy, Detector, Mode, Options, Request};

#[test]
fn published_policy_and_decisions() {
    let fixture = parse_json(include_str!(
        "../../friendorfoe/fixtures/contract-v060.json"
    ))
    .unwrap();
    let policy = fixture.get("policy").unwrap();
    let sealed = canonical_json_string(policy);
    for case in fixture.get("cases").unwrap().as_array().unwrap() {
        let value = |key| case.get(key).unwrap().as_str().unwrap();
        let d = Detector::from_policy_json(&sealed, Options::default()).unwrap();
        assert_eq!(d.mode(), Mode::Enforce);
        assert_eq!(
            d.policy_sha256(),
            policy.get("sha256").unwrap().as_str().unwrap()
        );
        let mut req = Request::new("GET", "/orders");
        req.headers.push(("X-Client-Cert".into(), "A".into()));
        req.set_query_string(value("query"));
        let check = d.check_request(req);
        assert_eq!(check.principal_id.as_deref(), Some("alice"));
        let result = if let Some(hit) = check.blocking {
            format!("request {} {} {}", hit.layer, hit.disposition, hit.reason)
        } else if let Some(hit) = check
            .check_response(200, value("response").as_bytes())
            .blocking
        {
            format!("response {} {} {}", hit.layer, hit.disposition, hit.reason)
        } else {
            "allow".to_string()
        };
        assert_eq!(result, value("decision"));
        let invalid = r#"{"policy_name":"orders","required_scope_query":{"/orders":[]}}"#;
        assert!(seal_policy(invalid, None).is_err());
        assert!(d.replace_policy(invalid).is_err());
        assert_eq!(
            d.policy_sha256(),
            policy.get("sha256").unwrap().as_str().unwrap()
        );
    }
}
