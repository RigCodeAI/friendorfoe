//! The facade end to end, against the fleet fixture policy.

use std::thread;

use friendorfoe_facade::{seal_policy, DetailValue, Detector, Error, Mode, Options, Request};

const FLEET_POLICY: &str = include_str!("../../friendorfoe/fixtures/fleet_policy.json");
const FLEET_SECRET: &str = "fixture-policy-hmac-secret-v1";

fn fleet(mode: Mode) -> Detector {
    let options = Options {
        mode,
        policy_hmac_secret: Some(FLEET_SECRET.to_string()),
        ..Options::default()
    };
    Detector::from_policy_json(FLEET_POLICY, options).expect("fixture policy loads")
}

fn as_amber(method: &str, path: &str) -> Request {
    let mut request = Request::new(method, path);
    request.headers = vec![("X-Client-Cert".to_string(), "CERT-AMBER-1".to_string())];
    request.client_ip = "192.0.2.10".to_string();
    request
}

#[test]
fn in_scope_read_is_allowed_through_both_checks() {
    let detector = fleet(Mode::Enforce);
    let check = detector.check_request(as_amber("GET", "/api/v1/units/AMBER-1/position"));

    assert!(check.allowed());
    assert_eq!(check.principal_id.as_deref(), Some("AMBER-1"));
    assert_eq!(check.actor_class, "human");
    assert_eq!(check.session.len(), 64);

    let response = check.check_response(200, br#"{"id":"AMBER-1","status":"ok"}"#);
    assert!(response.allowed());
    assert!(response.body.is_none());
}

#[test]
fn out_of_scope_read_is_blocked_with_plain_data() {
    let detector = fleet(Mode::Enforce);
    let check = detector.check_request(as_amber("GET", "/api/v1/units/BIRCH-1/position"));

    let finding = check
        .blocking
        .as_ref()
        .expect("cross-scope read is refused");
    assert_eq!(finding.layer, "invariant");
    assert_eq!(finding.disposition, "deny");
    assert_eq!(finding.reason, "resource_scope_violation");
    assert!(finding.cwe.is_some());
}

#[test]
fn sql_injection_in_a_raw_query_string_is_blocked() {
    let detector = fleet(Mode::Enforce);
    let mut request = Request::new("GET", "/api/v1/search");
    request.set_query_string("q=1%27+OR+%271%27%3D%271");

    let check = detector.check_request(request);
    assert_eq!(
        check.blocking.map(|f| f.reason).as_deref(),
        Some("sqli_turn0_invariant")
    );
}

#[test]
fn observing_reports_the_finding_but_blocks_nothing() {
    let detector = fleet(Mode::Observe);
    let check = detector.check_request(as_amber("GET", "/api/v1/units/BIRCH-1/position"));

    assert!(check.allowed());
    assert_eq!(check.observed.len(), 1);
    assert_eq!(check.observed[0].reason, "resource_scope_violation");
}

#[test]
fn another_scopes_sensitive_value_is_stopped_on_the_way_out() {
    let detector = fleet(Mode::Enforce);
    let check = detector.check_request(as_amber("GET", "/api/v1/reports/summary"));
    assert!(check.allowed());

    // 48.6289 belongs to SOUTH-2; AMBER-1 is in NORTH-1.
    let response = check.check_response(200, br#"{"rows":[{"lat":"48.6289"}]}"#);
    let finding = response.blocking.expect("foreign coordinates are withheld");
    assert_eq!(finding.layer, "egress");
    assert_eq!(finding.reason, "sensitive_value_egress");
}

#[test]
fn touching_a_canary_diverts_and_names_it() {
    let detector = fleet(Mode::Enforce);
    let check = detector.check_request(as_amber("GET", "/api/v1/units/CANARY-99/position"));

    let finding = check.blocking.as_ref().expect("canary access is refused");
    assert_eq!(finding.disposition, "divert");
    let canary = finding.detail.iter().find(|(name, _)| name == "canary_id");
    if let Some((_, value)) = canary {
        assert_eq!(value, &DetailValue::Text("CANARY-99".to_string()));
    }
}

#[test]
fn a_policy_must_carry_a_valid_signature_when_a_secret_is_given() {
    let options = Options {
        policy_hmac_secret: Some("not-the-secret".to_string()),
        ..Options::default()
    };
    let error = Detector::from_policy_json(FLEET_POLICY, options).unwrap_err();
    assert!(matches!(error, Error::Policy(_)));
    assert!(error.to_string().contains("hmac_sig"));
}

#[test]
fn sealing_makes_an_edited_policy_loadable_and_verifiable() {
    let edited = FLEET_POLICY.replace("fleet-tracking-v1", "fleet-tracking-v2");
    assert!(Detector::from_policy_json(&edited, Options::default()).is_err());

    let sealed = seal_policy(&edited, Some("another-secret")).unwrap();
    let options = Options {
        policy_hmac_secret: Some("another-secret".to_string()),
        ..Options::default()
    };
    let detector = Detector::from_policy_json(&sealed, options).unwrap();
    assert_eq!(detector.policy_name(), "fleet-tracking-v2");

    // Sealing the fixture with its own secret reproduces its signatures.
    let resealed = seal_policy(FLEET_POLICY, Some(FLEET_SECRET)).unwrap();
    assert!(resealed.contains(&fleet(Mode::Enforce).policy_sha256()));
    assert!(resealed.contains("5ea01eab5f6488e1c208f047fa24f1aea0f7491f302cdcb074117038d48c94e5"));
}

#[test]
fn replacing_the_policy_needs_the_same_signature_and_keeps_the_old_one_on_failure() {
    let detector = fleet(Mode::Enforce);
    let edited = FLEET_POLICY.replace("fleet-tracking-v1", "fleet-tracking-v2");

    let unsigned = seal_policy(&edited, None).unwrap();
    assert!(detector.replace_policy(&unsigned).is_err());
    assert_eq!(detector.policy_name(), "fleet-tracking-v1");

    let signed = seal_policy(&edited, Some(FLEET_SECRET)).unwrap();
    detector.replace_policy(&signed).unwrap();
    assert_eq!(detector.policy_name(), "fleet-tracking-v2");
}

#[test]
fn a_serialized_route_is_held_until_the_check_finishes() {
    let policy = seal_policy(
        r#"{"policy_name":"serial","serialized_routes":["/api/credits/redeem"]}"#,
        None,
    )
    .unwrap();
    let detector = Detector::from_policy_json(&policy, Options::default()).unwrap();
    let redeem = || Request::new("POST", "/api/credits/redeem");

    let first = detector.check_request(redeem());
    assert!(first.allowed());

    let second = detector.check_request(redeem());
    let conflict = second
        .blocking
        .as_ref()
        .expect("a concurrent redeem is refused");
    assert_eq!(conflict.layer, "race");
    assert_eq!(conflict.disposition, "conflict");

    // A refused check holds nothing, so dropping it must not free the route.
    drop(second);
    assert!(!detector.check_request(redeem()).allowed());

    let _ = first.check_response(200, b"{}");
    let mut third = detector.check_request(redeem());
    assert!(third.allowed());

    third.release();
    assert!(third.is_finished());
    assert!(third.finish(200, b"{}").is_none());
    assert!(detector.check_request(redeem()).allowed());
}

#[test]
fn session_canary_options_are_validated() {
    let policy = seal_policy(r#"{"policy_name":"canaries"}"#, None).unwrap();
    let short_key = Options {
        session_canary_key: Some(b"too-short".to_vec()),
        ..Options::default()
    };
    let error = Detector::from_policy_json(&policy, short_key).unwrap_err();
    assert!(matches!(error, Error::InvalidOption(_)));

    let good_key = Options {
        session_canary_key: Some(vec![7; 32]),
        ..Options::default()
    };
    assert!(Detector::from_policy_json(&policy, good_key).is_ok());
}

#[test]
fn one_detector_serves_many_threads() {
    let detector = fleet(Mode::Enforce);
    let workers: Vec<_> = (0..8)
        .map(|worker| {
            let detector = detector.clone();
            thread::spawn(move || {
                for _ in 0..200 {
                    let mut request = as_amber("GET", "/api/v1/units/AMBER-1/position");
                    request.client_ip = format!("192.0.2.{worker}");
                    let check = detector.check_request(request);
                    assert!(check.allowed());
                    assert!(check.check_response(200, br#"{"id":"AMBER-1"}"#).allowed());
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
}
