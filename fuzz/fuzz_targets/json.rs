//! JSON parser: never panics, and whatever it accepts survives a round trip.
#![no_main]

use friendorfoe::json::parse_json;
use friendorfoe::policy::canonical_json_string;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(value) = parse_json(text) else {
        return;
    };
    let printed = value.to_json_string();
    let reparsed = parse_json(&printed)
        .unwrap_or_else(|e| panic!("printer emitted JSON the parser rejects: {e}\n{printed}"));
    assert_eq!(
        printed,
        reparsed.to_json_string(),
        "print → parse → print is not stable"
    );

    let mut strings = Vec::new();
    value.collect_strings(&mut strings);
    let canonical = canonical_json_string(&value);
    let recanonical = parse_json(&canonical)
        .unwrap_or_else(|e| panic!("canonical form is not valid JSON: {e}\n{canonical}"));
    assert_eq!(canonical, canonical_json_string(&recanonical));
});
