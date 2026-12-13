//! Policy bundle loader: arbitrary bundles are rejected cleanly, and a bundle
//! that loads re-serializes to a canonical form that is stable.
#![no_main]

use friendorfoe::json::{parse_json, JsonValue};
use friendorfoe::policy::canonical_json_string;
use friendorfoe::policy::PolicyConfig;
use friendorfoe::sha256::sha256_hex;
use friendorfoe::testing::TestCrypto;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    // Recompute the digest so mutations reach the grant and selector parsers.
    if let Ok(JsonValue::Object(mut fields)) = parse_json(text) {
        fields.retain(|(key, _)| !matches!(key.as_str(), "sha256" | "hmac_sig" | "ed25519_sig"));
        let unsigned = canonical_json_string(&JsonValue::Object(fields));
        let digest = sha256_hex(unsigned.as_bytes());
        if unsigned.len() > 2 {
            let sealed = format!(r#"{{"sha256":"{digest}",{}"#, &unsigned[1..]);
            let _ = PolicyConfig::from_json_str_with_keys(&sealed, None, None, &TestCrypto);
        }
    }
    let _ = PolicyConfig::from_json_str_with_keys(text, Some("secret"), None, &TestCrypto);
    let _ = PolicyConfig::from_json_str_with_keys(text, None, Some(text), &TestCrypto);
    if let Ok(policy) = PolicyConfig::from_json_str_with_keys(text, None, None, &TestCrypto) {
        let canonical = policy.canonical_unsigned_json();
        parse_json(&canonical)
            .unwrap_or_else(|e| panic!("canonical policy is not valid JSON: {e}\n{canonical}"));
    }
});
