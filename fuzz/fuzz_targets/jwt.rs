//! JWT and base64url: arbitrary tokens never panic and never verify; signed
//! tokens with arbitrary payloads verify or fail cleanly.
#![no_main]

use friendorfoe::jwt::{base64url_decode, base64url_encode, sign_hs256_jwt, verify_hs256_jwt};
use friendorfoe::testing::TestCrypto;
use libfuzzer_sys::fuzz_target;

const SECRET: &[u8] = b"fuzz-secret";
const NOW: u64 = 1_800_000_000;

fuzz_target!(|data: &[u8]| {
    assert_eq!(
        base64url_decode(&base64url_encode(data)).as_deref(),
        Ok(data),
        "base64url round trip"
    );

    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(decoded) = base64url_decode(text) {
        // Decoding is canonical up to padding: re-encoding gives the unpadded input.
        assert_eq!(base64url_encode(&decoded), text.trim_end_matches('='));
    }

    // An attacker-supplied token must not verify without the secret.
    if let Ok(claims) = verify_hs256_jwt(text, SECRET, NOW, &TestCrypto) {
        panic!("unsigned input verified as {claims:?}");
    }

    // The same bytes as a correctly signed payload: parse errors only.
    let token = sign_hs256_jwt(text, SECRET, &TestCrypto);
    if let Ok(claims) = verify_hs256_jwt(&token, SECRET, NOW, &TestCrypto) {
        let _ = claims.has_capability_constraints();
        let _ = claims.matches_scope("GET", text);
        let _ = claims.allows_resource(text);
        // A different secret must reject it.
        assert!(verify_hs256_jwt(&token, b"other-secret", NOW, &TestCrypto).is_err());
    }
});
