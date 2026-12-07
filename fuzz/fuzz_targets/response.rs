//! Response-side transforms on arbitrary upstream bodies: the egress gate and
//! canary/decoy injection.
#![no_main]

use friendorfoe::breadcrumb::{inject_breadcrumb_decoy, inject_session_canary_into_json_body};
use friendorfoe::engine::extract_resource_ids;
use friendorfoe::invariants::check_egress_gate_with_policy;
use friendorfoe::json::parse_json;
use friendorfoe::testing::sample_policy;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let policy = sample_policy();
    let principal = policy.principals.get("CERT-AMBER-1");
    let _ = check_egress_gate_with_policy(&policy, data, None);
    let _ = check_egress_gate_with_policy(&policy, data, principal);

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
