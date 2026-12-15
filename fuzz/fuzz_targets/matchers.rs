//! Payload matchers and decoders on arbitrary text: no panics, and the
//! percent-decoding wrappers never miss what the raw text already shows.
#![no_main]

use friendorfoe::engine::parse_query_params;
use friendorfoe::invariants::{
    matches_cmdi, matches_sensitive_file, matches_sqli, matches_traversal_or_null_byte,
    matches_universal_cmdi, matches_xss, percent_decode,
};
use friendorfoe::policy::PolicyConfig;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let decoded = percent_decode(&text);
    let _ = percent_decode(&decoded);
    let _ = PolicyConfig::canonicalize_route_path(&text);
    let _ = parse_query_params(&text);

    // Encoding a payload must not hide it: anything flagged in the clear is
    // still flagged after one layer of percent-encoding. Inputs that already
    // contain `%` are left out, because how many layers each matcher peels is
    // a policy choice, not an invariant.
    let encoded: String = text.bytes().map(|b| format!("%{b:02X}")).collect();
    for (name, matcher) in [
        ("sqli", matches_sqli as fn(&str) -> bool),
        ("cmdi", matches_cmdi),
        ("xss", matches_xss),
        ("sensitive_file", matches_sensitive_file),
        ("universal_cmdi", matches_universal_cmdi),
        ("traversal", matches_traversal_or_null_byte),
    ] {
        if matcher(&text) && !data.contains(&b'%') && std::str::from_utf8(data).is_ok() {
            assert!(
                matcher(&encoded),
                "{name}: flagged in the clear but not percent-encoded: {text:?}"
            );
        }
    }
});
