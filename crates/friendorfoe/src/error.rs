//! Error types returned by the library's parsers and verifiers.
//!
//! Every type implements [`std::error::Error`]. The enums are
//! `#[non_exhaustive]`: match with a wildcard arm so new failure modes are
//! not a breaking change.

use std::fmt;

/// A JSON document could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    message: String,
}

impl JsonError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// Human-readable description, including the byte offset where known.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for JsonError {}

/// A fixed-length hex string could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HexError {
    /// The input was not exactly `expected` hex characters long.
    InvalidLength { expected: usize, found: usize },
    /// The character at `offset` is not a hex digit.
    InvalidCharacter { offset: usize },
}

impl fmt::Display for HexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, found } => {
                write!(f, "expected {} hex characters, got {}", expected, found)
            }
            Self::InvalidCharacter { offset } => {
                write!(f, "invalid hex character at offset {}", offset)
            }
        }
    }
}

impl std::error::Error for HexError {}

/// A base64url string could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Base64Error {
    /// The length cannot be produced by unpadded base64url.
    InvalidLength,
    /// A character outside the base64url alphabet.
    InvalidCharacter,
    /// Trailing bits are set that a canonical encoder would leave clear.
    NonCanonical,
}

impl Base64Error {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidLength => "invalid_base64url_length",
            Self::InvalidCharacter => "invalid_base64url_char",
            Self::NonCanonical => "non_canonical_base64url",
        }
    }
}

impl fmt::Display for Base64Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Base64Error {}

/// Why a bearer token was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum JwtError {
    /// The verification secret was empty.
    EmptySecret,
    /// The token is not three dot-separated segments.
    Malformed,
    /// The header segment is not canonical base64url.
    InvalidHeader,
    /// The header is not UTF-8.
    InvalidHeaderUtf8,
    /// The header is not JSON.
    InvalidHeaderJson,
    /// The header is not a JSON object.
    HeaderNotObject,
    /// `alg` is missing or is anything other than `HS256`.
    UnsupportedAlg,
    /// The signature is malformed or does not match.
    InvalidSignature,
    /// The payload segment is not canonical base64url.
    InvalidPayload,
    /// The payload is not UTF-8.
    InvalidPayloadUtf8,
    /// The payload is not JSON.
    InvalidPayloadJson,
    /// The payload is not a JSON object.
    PayloadNotObject,
    /// `exp` is in the past.
    Expired,
    /// `exp` is present but not a number.
    InvalidExp,
    /// `nbf` is in the future.
    NotYetValid,
    /// `nbf` is present but not a number.
    InvalidNbf,
    /// `max_calls` is present but not a non-negative integer.
    InvalidMaxCalls,
    /// `max_rows` is present but not a supported row count.
    InvalidMaxRows,
    /// A step-up proof has no `exp`.
    MissingExp,
    /// A step-up proof has no `iat`.
    MissingIat,
    /// `iat` is not a non-negative number, or is later than `exp`.
    InvalidIat,
    /// A step-up proof has no `sub`.
    MissingSub,
    /// A token offered as a step-up proof does not carry `fof_step_up: true`,
    /// so it was issued for some other purpose.
    NotStepUpProof,
}

impl JwtError {
    /// Stable machine-readable code, suitable for logs and metrics labels.
    pub fn code(&self) -> &'static str {
        match self {
            Self::EmptySecret => "jwt_empty_secret",
            Self::Malformed => "jwt_malformed",
            Self::InvalidHeader => "jwt_invalid_header",
            Self::InvalidHeaderUtf8 => "jwt_invalid_header_utf8",
            Self::InvalidHeaderJson => "jwt_invalid_header_json",
            Self::HeaderNotObject => "jwt_header_not_object",
            Self::UnsupportedAlg => "jwt_unsupported_alg",
            Self::InvalidSignature => "jwt_invalid_signature",
            Self::InvalidPayload => "jwt_invalid_payload",
            Self::InvalidPayloadUtf8 => "jwt_invalid_payload_utf8",
            Self::InvalidPayloadJson => "jwt_invalid_payload_json",
            Self::PayloadNotObject => "jwt_payload_not_object",
            Self::Expired => "jwt_expired",
            Self::InvalidExp => "jwt_invalid_exp",
            Self::NotYetValid => "jwt_not_yet_valid",
            Self::InvalidNbf => "jwt_invalid_nbf",
            Self::InvalidMaxCalls => "jwt_invalid_max_calls",
            Self::InvalidMaxRows => "jwt_invalid_max_rows",
            Self::MissingExp => "jwt_missing_exp",
            Self::MissingIat => "jwt_missing_iat",
            Self::InvalidIat => "jwt_invalid_iat",
            Self::MissingSub => "jwt_missing_sub",
            Self::NotStepUpProof => "jwt_not_step_up_proof",
        }
    }
}

impl fmt::Display for JwtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for JwtError {}

/// Why a policy bundle was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyError {
    /// The bundle is not valid JSON.
    InvalidJson(JsonError),
    /// The bundle parsed but a field is missing or has the wrong shape.
    Invalid(String),
    /// The declared SHA-256 digest does not match the bundle's contents.
    DigestMismatch { computed: String, declared: String },
    /// An HMAC secret was supplied and `hmac_sig` does not match.
    HmacMismatch,
    /// An Ed25519 key was supplied but the bundle carries no `ed25519_sig`.
    MissingEd25519Signature,
    /// The supplied Ed25519 public key is not 32 bytes of hex.
    InvalidEd25519PublicKey(HexError),
    /// `ed25519_sig` is not 64 bytes of hex.
    InvalidEd25519Signature(HexError),
    /// The Ed25519 signature does not verify under the supplied key.
    Ed25519Mismatch,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const ED: &str = "policy ed25519_sig verification failed";
        match self {
            Self::InvalidJson(e) => write!(f, "invalid policy JSON: {}", e),
            Self::Invalid(message) => f.write_str(message),
            Self::DigestMismatch { computed, declared } => write!(
                f,
                "policy sha256 verification failed: expected {}, got '{}'",
                computed, declared
            ),
            Self::HmacMismatch => f.write_str("policy hmac_sig verification failed"),
            Self::MissingEd25519Signature => write!(f, "{}: missing 'ed25519_sig'", ED),
            Self::InvalidEd25519PublicKey(e) => {
                write!(f, "{}: invalid Ed25519 public key hex: {}", ED, e)
            }
            Self::InvalidEd25519Signature(e) => {
                write!(f, "{}: invalid Ed25519 signature hex: {}", ED, e)
            }
            Self::Ed25519Mismatch => {
                write!(f, "{}: Ed25519 signature verification failed", ED)
            }
        }
    }
}

impl std::error::Error for PolicyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidJson(e) => Some(e),
            Self::InvalidEd25519PublicKey(e) | Self::InvalidEd25519Signature(e) => Some(e),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_and_messages_are_stable() {
        assert_eq!(JwtError::Expired.to_string(), "jwt_expired");
        assert_eq!(Base64Error::NonCanonical.code(), "non_canonical_base64url");
        assert_eq!(
            HexError::InvalidLength {
                expected: 64,
                found: 3
            }
            .to_string(),
            "expected 64 hex characters, got 3"
        );
        assert_eq!(
            PolicyError::MissingEd25519Signature.to_string(),
            "policy ed25519_sig verification failed: missing 'ed25519_sig'"
        );
        assert_eq!(
            PolicyError::HmacMismatch.to_string(),
            "policy hmac_sig verification failed"
        );
    }
}
