//! Response-side transforms on arbitrary upstream bodies: the egress gate and
//! canary/decoy injection.
#![no_main]

use friendorfoe::breadcrumb::{inject_breadcrumb_decoy, inject_session_canary_into_json_body};
use friendorfoe::engine::extract_resource_ids;
use friendorfoe::engine::{Engine, Mode, RequestView};
use friendorfoe::invariants::check_egress_gate_with_policy;
use friendorfoe::json::parse_json;
use friendorfoe::policy::ResponseBudget;
use friendorfoe::testing::{sample_policy, TestCrypto};
use libfuzzer_sys::fuzz_target;
use std::sync::Arc;

fuzz_target!(|data: &[u8]| {
    let policy = sample_policy();
    let principal = policy.principals.get("CERT-AMBER-1");
    let _ = check_egress_gate_with_policy(&policy, data, None);
    let _ = check_egress_gate_with_policy(&policy, data, principal);

    let mut budgeted = policy.clone();
    budgeted.response_budgets.push(ResponseBudget {
        name: "records".into(),
        routes: vec!["/records".into()],
        window_seconds: 60,
        history_seconds: 120,
        record_id_paths: vec!["id".into(), "items.id".into()],
        sensitive_paths: vec!["items.private".into()],
        max_sensitive_values: 1,
        max_distinct_records: 2,
        ..Default::default()
    });
    let engine = Engine::new(budgeted, Arc::new(TestCrypto));
    let headers = [("X-Client-Cert".into(), "CERT-AMBER-1".into())];
    let req = RequestView {
        method: "GET",
        path: "/records",
        query_params: &[],
        headers: &headers,
        body: &[],
        client_ip: "",
    };
    let ctx = engine.begin(&req, None, Mode::Observe);
    assert!(engine
        .evaluate_response(&ctx, &req, 200, data)
        .blocking
        .is_none());

    const CANARY: &str = "cnry-0123456789abcdef";
    let was_json = std::str::from_utf8(data).is_ok_and(|t| parse_json(t).is_ok());
    for rewritten in [
        inject_session_canary_into_json_body(data, CANARY, "/api/v1/units"),
        inject_breadcrumb_decoy(data, CANARY),
    ]
    .into_iter()
    .flatten()
    {
        // A rewritten body must still be the JSON the client expects.
        if was_json {
            let text = std::str::from_utf8(&rewritten).expect("rewritten body is UTF-8");
            let value = parse_json(text).expect("rewritten body is JSON");
            let _ = extract_resource_ids(&value);
        }
    }
});
