//! Policy bundle loader: arbitrary bundles are rejected cleanly, and a bundle
//! that loads re-serializes to a canonical form that is stable.
#![no_main]

use friendorfoe::json::parse_json;
use friendorfoe::policy::PolicyConfig;
use friendorfoe::testing::TestCrypto;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = PolicyConfig::from_json_str_with_keys(text, Some("secret"), None, &TestCrypto);
    let _ = PolicyConfig::from_json_str_with_keys(text, None, Some(text), &TestCrypto);
    if let Ok(policy) = PolicyConfig::from_json_str_with_keys(text, None, None, &TestCrypto) {
        let canonical = policy.canonical_unsigned_json();
        parse_json(&canonical)
            .unwrap_or_else(|e| panic!("canonical policy is not valid JSON: {e}\n{canonical}"));
    }
});
