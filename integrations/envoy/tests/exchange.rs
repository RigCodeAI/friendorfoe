//! The protocol, message by message, without a network.

mod common;

use common::*;
use friendorfoe_envoy::processor::{Behaviour, Exchange};
use friendorfoe_envoy::report::Reporter;
use friendorfoe_facade::{Mode, Options};

const IN_SCOPE: &str = "/api/v1/units/AMBER-1/position";
const OUT_OF_SCOPE: &str = "/api/v1/units/BIRCH-1/position";
const SQLI_TARGET: &str = "/api/v1/search?q=1%27+OR+%271%27%3D%271";
const ORDERS: &[u8] = br#"{"orders":[{"order_id":"ORD-1","total":25}]}"#;

#[test]
fn a_clean_exchange_passes_untouched() {
    let (detector, behaviour) = (fleet(Mode::Enforce), Behaviour::default());
    let (reporter, captured) = Reporter::memory();
    let mut exchange = Exchange::new(&detector, &behaviour, &reporter);

    let replies = [
        exchange.handle(request_headers("GET", IN_SCOPE, &[AMBER], true)),
        exchange.handle(response_headers(200, false)),
        exchange.handle(response_body(br#"{"id":"AMBER-1","status":"ok"}"#, true)),
    ];
    for reply in replies {
        assert!(continues(&reply.expect("every part is answered")));
    }
    assert_eq!(captured.text(), "");
}

#[test]
fn a_cross_scope_read_is_refused_without_saying_why() {
    let (detector, behaviour) = (fleet(Mode::Enforce), Behaviour::default());
    let (reporter, captured) = Reporter::memory();
    let mut exchange = Exchange::new(&detector, &behaviour, &reporter);

    let reply = exchange
        .handle(request_headers("GET", OUT_OF_SCOPE, &[AMBER], true))
        .unwrap();
    assert_eq!(refusal_status(&reply), Some(403));
    assert_eq!(refusal(&reply).unwrap().body, br#"{"error":"forbidden"}"#);
    assert_eq!(refusal_header(&reply, "x-friendorfoe-reason"), None);

    let report = captured.text();
    assert!(report.contains(r#""phase":"request","enforced":true"#));
    assert!(report.contains(r#""reason":"resource_scope_violation""#));
    assert!(report.contains(r#""principal":"AMBER-1""#));

    // Whatever Envoy still sends for this exchange is waved through.
    assert!(continues(
        &exchange.handle(response_headers(200, true)).unwrap()
    ));
}

#[test]
fn the_reason_can_be_exposed_for_testing() {
    let detector = fleet(Mode::Enforce);
    let behaviour = Behaviour {
        expose_reason: true,
        ..Behaviour::default()
    };
    let (reporter, _) = Reporter::memory();
    let mut exchange = Exchange::new(&detector, &behaviour, &reporter);

    let reply = exchange
        .handle(request_headers("GET", SQLI_TARGET, &[], true))
        .unwrap();
    assert_eq!(refusal_status(&reply), Some(403));
    assert_eq!(
        refusal_header(&reply, "x-friendorfoe-reason").as_deref(),
        Some("sql_injection")
    );
}

#[test]
fn a_request_with_a_body_is_judged_when_the_body_arrives() {
    let (detector, behaviour) = (fleet(Mode::Enforce), Behaviour::default());
    let (reporter, captured) = Reporter::memory();
    let mut exchange = Exchange::new(&detector, &behaviour, &reporter);

    let headers = exchange
        .handle(request_headers("POST", "/api/v1/search", &[AMBER], false))
        .unwrap();
    assert!(continues(&headers));
    // The injection is in the body, so only the body can give it away.
    let body = exchange
        .handle(request_body(br#"{"q":"1' OR '1'='1"}"#, true))
        .unwrap();
    assert_eq!(refusal_status(&body), Some(403));
    assert!(captured.text().contains(r#""reason":"sql_injection""#));
}

#[test]
fn a_body_envoy_never_sends_does_not_skip_the_check() {
    let (detector, behaviour) = (fleet(Mode::Enforce), Behaviour::default());
    let (reporter, _) = Reporter::memory();
    let mut exchange = Exchange::new(&detector, &behaviour, &reporter);

    assert!(continues(
        &exchange
            .handle(request_headers("POST", SQLI_TARGET, &[], false))
            .unwrap()
    ));
    let reply = exchange.handle(response_headers(200, false)).unwrap();
    assert_eq!(refusal_status(&reply), Some(403));
}

#[test]
fn another_scopes_value_is_stopped_on_the_way_out() {
    let (detector, behaviour) = (fleet(Mode::Enforce), Behaviour::default());
    let (reporter, captured) = Reporter::memory();
    let mut exchange = Exchange::new(&detector, &behaviour, &reporter);

    assert!(continues(
        &exchange
            .handle(request_headers(
                "GET",
                "/api/v1/reports/summary",
                &[AMBER],
                true
            ))
            .unwrap()
    ));
    assert!(continues(
        &exchange.handle(response_headers(200, false)).unwrap()
    ));
    // 48.6289 belongs to SOUTH-2; AMBER-1 is in NORTH-1.
    let reply = exchange
        .handle(response_body(br#"{"rows":[{"lat":"48.6289"}]}"#, true))
        .unwrap();
    assert_eq!(refusal_status(&reply), Some(403));
    assert!(captured
        .text()
        .contains(r#""phase":"response","enforced":true,"layer":"egress""#));
}

#[test]
fn a_body_is_inspected_only_up_to_the_limit() {
    let detector = fleet(Mode::Enforce);
    let behaviour = Behaviour {
        max_body_bytes: 16,
        ..Behaviour::default()
    };
    let (reporter, _) = Reporter::memory();
    let mut exchange = Exchange::new(&detector, &behaviour, &reporter);

    let _ = exchange.handle(request_headers(
        "GET",
        "/api/v1/reports/summary",
        &[AMBER],
        true,
    ));
    let _ = exchange.handle(response_headers(200, false));
    let reply = exchange
        .handle(response_body(
            br#"{"padding":"................","lat":"48.6289"}"#,
            true,
        ))
        .unwrap();
    assert!(continues(&reply));
}

#[test]
fn observing_reports_and_blocks_nothing() {
    let (detector, behaviour) = (fleet(Mode::Observe), Behaviour::default());
    let (reporter, captured) = Reporter::memory();
    let mut exchange = Exchange::new(&detector, &behaviour, &reporter);

    let reply = exchange
        .handle(request_headers("GET", OUT_OF_SCOPE, &[AMBER], true))
        .unwrap();
    assert!(continues(&reply));
    let report = captured.text();
    assert!(report.contains(r#""enforced":false"#));
    assert!(report.contains(r#""reason":"resource_scope_violation""#));
}

fn canary_detector() -> friendorfoe_facade::Detector {
    detector_for(
        r#"{"policy_name":"canaries","per_session_canaries":true}"#,
        Options {
            session_canary_key: Some(vec![7; 32]),
            session_canary_prefix: "ORD-".to_string(),
            ..Options::default()
        },
    )
}

#[test]
fn a_decoy_is_added_to_a_body_seen_whole() {
    let (detector, behaviour) = (canary_detector(), Behaviour::default());
    let (reporter, _) = Reporter::memory();
    let mut exchange = Exchange::new(&detector, &behaviour, &reporter);

    let _ = exchange.handle(request_headers("GET", "/api/v1/orders", &[], true));
    let _ = exchange.handle(response_headers(200, false));
    let reply = exchange.handle(response_body(ORDERS, true)).unwrap();

    let body = String::from_utf8(replacement(&reply).expect("body replaced").to_vec()).unwrap();
    assert!(body.contains("ORD-1"));
    assert_eq!(body.matches("order_id").count(), 2);
    // Envoy rejects a replaced body unless content-length is corrected with it.
    assert_eq!(
        response_header_set(&reply, "content-length"),
        Some(body.len().to_string())
    );
}

#[test]
fn a_partial_body_is_never_replaced() {
    let (detector, behaviour) = (canary_detector(), Behaviour::default());
    let (reporter, _) = Reporter::memory();
    let mut exchange = Exchange::new(&detector, &behaviour, &reporter);

    let _ = exchange.handle(request_headers("GET", "/api/v1/orders", &[], true));
    let _ = exchange.handle(response_headers(200, false));
    assert!(continues(
        &exchange.handle(response_body(ORDERS, false)).unwrap()
    ));
    assert!(continues(
        &exchange.handle(response_body(b"", true)).unwrap()
    ));
}

#[test]
fn a_serialized_route_is_held_for_the_length_of_the_exchange() {
    let detector = detector_for(
        r#"{"policy_name":"serial","serialized_routes":["/api/credits/redeem"]}"#,
        Options::default(),
    );
    let behaviour = Behaviour::default();
    let (reporter, _) = Reporter::memory();
    let redeem = || request_headers("POST", "/api/credits/redeem", &[], true);

    let mut first = Exchange::new(&detector, &behaviour, &reporter);
    assert!(continues(&first.handle(redeem()).unwrap()));

    let mut second = Exchange::new(&detector, &behaviour, &reporter);
    let conflict = second.handle(redeem()).unwrap();
    assert_eq!(refusal_status(&conflict), Some(409));
    assert_eq!(refusal(&conflict).unwrap().body, br#"{"error":"conflict"}"#);

    // The upstream answers the first; the route is free again.
    let _ = first.handle(response_headers(200, false));
    let _ = first.handle(response_body(b"{}", true));
    let mut third = Exchange::new(&detector, &behaviour, &reporter);
    assert!(continues(&third.handle(redeem()).unwrap()));

    // A caller that goes away mid-exchange frees it too.
    drop(third);
    let mut fourth = Exchange::new(&detector, &behaviour, &reporter);
    assert!(continues(&fourth.handle(redeem()).unwrap()));
}

#[test]
fn the_client_address_comes_from_envoy() {
    let (detector, behaviour) = (fleet(Mode::Observe), Behaviour::default());
    let seen_for = |extra: &[(&str, &str)]| {
        let (reporter, captured) = Reporter::memory();
        let mut exchange = Exchange::new(&detector, &behaviour, &reporter);
        let mut headers = vec![AMBER];
        headers.extend_from_slice(extra);
        let _ = exchange.handle(request_headers("GET", OUT_OF_SCOPE, &headers, true));
        captured.text()
    };

    let both = seen_for(&[
        ("x-forwarded-for", "203.0.113.9, 198.51.100.7"),
        ("x-envoy-external-address", "198.51.100.7"),
    ]);
    assert!(both.contains(r#""client_ip":"198.51.100.7""#));

    // Without Envoy's header, the hop Envoy appended is the one to trust:
    // everything before it is the client's own claim.
    let forwarded = seen_for(&[("x-forwarded-for", "10.0.0.1, 203.0.113.9")]);
    assert!(forwarded.contains(r#""client_ip":"203.0.113.9""#));
}

#[test]
fn a_response_whose_body_never_arrives_is_still_shown_to_the_detector() {
    let detector = detector_for(
        r#"{"policy_name":"serial","serialized_routes":["/api/credits/redeem"]}"#,
        Options::default(),
    );
    let behaviour = Behaviour::default();
    let (reporter, _) = Reporter::memory();

    let mut exchange = Exchange::new(&detector, &behaviour, &reporter);
    let _ = exchange.handle(request_headers("POST", "/api/credits/redeem", &[], true));
    let _ = exchange.handle(response_headers(200, false));
    exchange.close();

    let mut next = Exchange::new(&detector, &behaviour, &reporter);
    assert!(continues(
        &next
            .handle(request_headers("POST", "/api/credits/redeem", &[], true))
            .unwrap()
    ));
}

#[test]
fn response_budget_uses_all_bytes_received_before_inspection_truncation() {
    let detector = detector_for(
        r#"{"policy_name":"bytes","principals":{"CERT-AMBER-1":{"principal_id":"a","scope":"north"}},
        "response_budgets":[{"name":"files","routes":["/files"],"window_seconds":60,"max_bytes":8}]}"#,
        Options::default(),
    );
    let behaviour = Behaviour {
        max_body_bytes: 4,
        ..Behaviour::default()
    };
    let (reporter, captured) = Reporter::memory();
    let mut exchange = Exchange::new(&detector, &behaviour, &reporter);
    let _ = exchange.handle(request_headers("GET", "/files", &[AMBER], true));
    let _ = exchange.handle(response_headers(200, false));
    let reply = exchange.handle(response_body(b"123456789", true)).unwrap();
    assert_eq!(refusal_status(&reply), Some(403));
    assert!(captured.text().contains("response_byte_budget"));
}
