//! The [`CryptoProvider`] the facade supplies, built on RustCrypto's `hmac`
//! and `sha2` and on `ed25519-dalek`.

use ed25519_dalek::{Signature, VerifyingKey};
use friendorfoe::crypto::CryptoProvider;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// HMAC-SHA256 and strict Ed25519 verification from audited crates.
#[derive(Debug, Clone, Copy, Default)]
pub struct StandardCrypto;

impl CryptoProvider for StandardCrypto {
    fn hmac_sha256(&self, key: &[u8], msg: &[u8]) -> [u8; 32] {
        // HMAC accepts a key of any length, so this cannot fail.
        let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
        mac.update(msg);
        mac.finalize().into_bytes().into()
    }

    fn verify_ed25519(&self, public_key: &[u8; 32], msg: &[u8], signature: &[u8; 64]) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(public_key) else {
            return false;
        };
        key.verify_strict(msg, &Signature::from_bytes(signature))
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use friendorfoe::crypto::{decode_hex_fixed, hex_lower};

    #[test]
    fn hmac_matches_rfc_4231_case_2() {
        let mac = StandardCrypto.hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_lower(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn hmac_takes_keys_longer_than_a_block() {
        // RFC 4231 test case 6: a 131-byte key.
        let mac = StandardCrypto.hmac_sha256(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        );
        assert_eq!(
            hex_lower(&mac),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn ed25519_accepts_rfc_8032_test_2_and_rejects_a_changed_message() {
        let key: [u8; 32] =
            decode_hex_fixed("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
                .unwrap();
        let sig: [u8; 64] = decode_hex_fixed(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        )
        .unwrap();
        assert!(StandardCrypto.verify_ed25519(&key, &[0x72], &sig));
        assert!(!StandardCrypto.verify_ed25519(&key, &[0x73], &sig));
    }
}
