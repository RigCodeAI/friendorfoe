//! Cryptographic operations the detection library delegates to its host.
//!
//! The library never implements a MAC or a signature scheme itself. Policy
//! signatures and HS256 JWTs are checked through a [`CryptoProvider`] the
//! caller supplies, so the primitives can come from an audited crate, a
//! hardware module, or a host's own vetted implementation.

use crate::error::HexError;

/// Message authentication and signature verification supplied by the host.
pub trait CryptoProvider: Send + Sync {
    /// RFC 2104 HMAC-SHA256 of `msg` under `key`.
    fn hmac_sha256(&self, key: &[u8], msg: &[u8]) -> [u8; 32];

    /// Strict RFC 8032 Ed25519 verification of `signature` over `msg`.
    fn verify_ed25519(&self, public_key: &[u8; 32], msg: &[u8], signature: &[u8; 64]) -> bool;
}

/// Constant-time equality comparison for fixed-length digests and MACs.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Lowercase hex encoding.
pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decode exactly `N` bytes of hex, ignoring surrounding whitespace.
pub fn decode_hex_fixed<const N: usize>(hex_str: &str) -> Result<[u8; N], HexError> {
    let s = hex_str.trim();
    if s.len() != N * 2 {
        return Err(HexError::InvalidLength {
            expected: N * 2,
            found: s.len(),
        });
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = hex_nibble(bytes[i * 2]).ok_or(HexError::InvalidCharacter { offset: i * 2 })?;
        let lo =
            hex_nibble(bytes[i * 2 + 1]).ok_or(HexError::InvalidCharacter { offset: i * 2 + 1 })?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips_and_rejects_bad_input() {
        let bytes: [u8; 4] = decode_hex_fixed(" DEADbeef ").unwrap();
        assert_eq!(bytes, [0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(hex_lower(&bytes), "deadbeef");
        assert!(decode_hex_fixed::<4>("deadbe").is_err());
        assert!(decode_hex_fixed::<4>("deadbeeg").is_err());
    }

    #[test]
    fn ct_eq_compares_length_and_content() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}
