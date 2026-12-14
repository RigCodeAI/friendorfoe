//! RFC 7519 HS256 JWT verifier and RFC 4648 base64url codec.
//!
//! Built for offline and air-gapped deployments, with no external crates:
//! - Strict header algorithm enforcement (`"alg": "HS256"` only; rejects `"none"`, `"RS256"`,
//!   missing `alg`, case variants, and duplicate conflicting `alg` keys).
//! - Constant-time HMAC-SHA256 verification via the host `CryptoProvider` and `ct_eq`.
//! - Temporal claim validation (`exp`, `nbf`) and principal/scope claim extraction.

use crate::crypto::{ct_eq, CryptoProvider};
use crate::error::{Base64Error, JwtError};
use crate::json::{parse_json, JsonValue};
use crate::policy::PolicyConfig;
use crate::sha256::sha256_hex;

const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtClaims {
    pub sub: String,
    /// The partition this principal belongs to (claim `principal_scope`).
    pub principal_scope: String,
    /// Zero when omitted. The engine then uses the policy's default cap.
    pub max_rows: usize,
    pub role: Option<String>,
    pub act: Option<String>,
    pub scopes: Vec<String>,
    pub resource_ids: Vec<String>,
    pub max_calls: Option<usize>,
    pub jti: Option<String>,
    /// When the token stops being valid (claim `exp`), if it says.
    pub exp: Option<u64>,
    /// Verified task binding, independent of the per-token call budget.
    pub task_id: Option<String>,
    pub token_sig_hash: String,
}

impl JwtClaims {
    /// Return true if this JWT carries any task-scoped capability constraints
    /// (`scopes`, `resource_ids`, or `max_calls`).
    pub fn has_capability_constraints(&self) -> bool {
        !self.scopes.is_empty() || !self.resource_ids.is_empty() || self.max_calls.is_some()
    }

    /// Return the normalized actor class from the signed `act` claim (`"human"`,
    /// `"telemetry"`, `"agent"`), if present.
    pub fn actor_class(&self) -> Option<&str> {
        self.act.as_deref().filter(|s| !s.is_empty())
    }

    /// Return the token identifier for per-token budget tracking (`jti` if present,
    /// falling back to the SHA-256 hex digest of the verified JWT signature).
    pub fn effective_jti(&self) -> &str {
        self.jti
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(self.token_sig_hash.as_str())
    }

    /// Return true if `(method, norm_path)` is permitted by `self.scopes`.
    ///
    /// When `self.scopes` is empty, returns `true` (no scope restriction).
    /// Supports exact routes (`POST:/api/v1/notes`), `*` suffix wildcards
    /// (`GET:/api/v1/orders/*`, `GET:/api/v1/orders*`, `*`), and optional
    /// case-insensitive `METHOD:path` prefixes (`*:/path` matches any method).
    pub fn matches_scope(&self, method: &str, norm_path: &str) -> bool {
        if self.scopes.is_empty() {
            return true;
        }
        // Reject raw path-traversal segments before canonicalization so `/api/orders/../admin`
        // can never match `/api/orders/*`.
        if norm_path
            .split('/')
            .any(|seg| seg.split(';').next().unwrap_or("") == "..")
        {
            return false;
        }
        let req_method = method.trim().to_ascii_uppercase();
        let canon_path = PolicyConfig::canonicalize_route_path(norm_path).to_ascii_lowercase();

        for raw_scope in &self.scopes {
            let entry = raw_scope.trim();
            if entry.is_empty() {
                continue;
            }
            if entry == "*" || entry == "*:*" {
                return true;
            }

            let (scope_method, scope_path_raw) = match entry.find(':') {
                Some(idx) => (Some(entry[..idx].trim()), entry[idx + 1..].trim()),
                None => (None, entry),
            };

            if let Some(m) = scope_method {
                if m != "*"
                    && !m.eq_ignore_ascii_case("ANY")
                    && !m.eq_ignore_ascii_case(&req_method)
                {
                    continue;
                }
            }

            if scope_path_raw.is_empty() {
                continue;
            }
            if scope_path_raw == "*" || scope_path_raw == "/*" {
                return true;
            }

            if let Some(prefix_raw) = scope_path_raw.strip_suffix("/*") {
                let base = PolicyConfig::canonicalize_route_path(prefix_raw).to_ascii_lowercase();
                if base == "/" {
                    return true;
                }
                let prefix_with_slash = format!("{}/", base);
                if canon_path.starts_with(&prefix_with_slash) {
                    return true;
                }
            } else if let Some(prefix_raw) = scope_path_raw.strip_suffix('*') {
                let base = PolicyConfig::canonicalize_route_path(prefix_raw).to_ascii_lowercase();
                if base == "/"
                    || canon_path == base
                    || canon_path.starts_with(&format!("{}/", base))
                {
                    return true;
                }
            } else {
                let canon_scope =
                    PolicyConfig::canonicalize_route_path(scope_path_raw).to_ascii_lowercase();
                if canon_path == canon_scope {
                    return true;
                }
            }
        }
        false
    }

    /// Return true if `resource_id` is permitted by `self.resource_ids`.
    ///
    /// When `self.resource_ids` is empty, returns `true` (no resource-ID restriction).
    pub fn allows_resource(&self, resource_id: &str) -> bool {
        if self.resource_ids.is_empty() {
            return true;
        }
        let target = resource_id.trim();
        if target.is_empty() {
            return false;
        }
        self.resource_ids
            .iter()
            .any(|allowed| allowed.trim().eq_ignore_ascii_case(target))
    }
}

/// Pure-Rust RFC 4648 Section 5 unpadded base64url encoder.
pub fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let b0 = chunk[0];
        let b1 = chunk[1];
        let b2 = chunk[2];
        out.push(BASE64URL_ALPHABET[(b0 >> 2) as usize] as char);
        out.push(BASE64URL_ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(BASE64URL_ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        out.push(BASE64URL_ALPHABET[(b2 & 0x3f) as usize] as char);
    }

    match chunks.remainder() {
        [b0] => {
            out.push(BASE64URL_ALPHABET[(b0 >> 2) as usize] as char);
            out.push(BASE64URL_ALPHABET[((b0 & 0x03) << 4) as usize] as char);
        }
        [b0, b1] => {
            out.push(BASE64URL_ALPHABET[(b0 >> 2) as usize] as char);
            out.push(BASE64URL_ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            out.push(BASE64URL_ALPHABET[((b1 & 0x0f) << 2) as usize] as char);
        }
        _ => {}
    }
    out
}

fn decode_b64url_byte(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Pure-Rust RFC 4648 Section 5 unpadded base64url decoder.
///
/// Strictly rejects non-base64url bytes (including standard `+`, `/`, `=`, whitespace),
/// invalid lengths (`len % 4 == 1`), and non-canonical trailing bits.
pub fn base64url_decode(input: &str) -> Result<Vec<u8>, Base64Error> {
    let bytes = input.as_bytes();
    let rem = bytes.len() % 4;
    if rem == 1 {
        return Err(Base64Error::InvalidLength);
    }

    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let full_len = bytes.len() - rem;
    for chunk in bytes[..full_len].chunks_exact(4) {
        let v0 = decode_b64url_byte(chunk[0]).ok_or(Base64Error::InvalidCharacter)?;
        let v1 = decode_b64url_byte(chunk[1]).ok_or(Base64Error::InvalidCharacter)?;
        let v2 = decode_b64url_byte(chunk[2]).ok_or(Base64Error::InvalidCharacter)?;
        let v3 = decode_b64url_byte(chunk[3]).ok_or(Base64Error::InvalidCharacter)?;

        out.push((v0 << 2) | (v1 >> 4));
        out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
        out.push(((v2 & 0x03) << 6) | v3);
    }

    let tail = &bytes[full_len..];
    match tail.len() {
        0 => {}
        2 => {
            let v0 = decode_b64url_byte(tail[0]).ok_or(Base64Error::InvalidCharacter)?;
            let v1 = decode_b64url_byte(tail[1]).ok_or(Base64Error::InvalidCharacter)?;
            if (v1 & 0x0f) != 0 {
                return Err(Base64Error::NonCanonical);
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        3 => {
            let v0 = decode_b64url_byte(tail[0]).ok_or(Base64Error::InvalidCharacter)?;
            let v1 = decode_b64url_byte(tail[1]).ok_or(Base64Error::InvalidCharacter)?;
            let v2 = decode_b64url_byte(tail[2]).ok_or(Base64Error::InvalidCharacter)?;
            if (v2 & 0x03) != 0 {
                return Err(Base64Error::NonCanonical);
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
        }
        // Lengths of 1 mod 4 were rejected above; kept as an error, not a panic.
        _ => return Err(Base64Error::InvalidLength),
    }

    Ok(out)
}

fn extract_first_nonempty_str(obj: &JsonValue, keys: &[&str]) -> String {
    for key in keys {
        if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    String::new()
}

fn extract_optional_string_list(obj: &JsonValue, keys: &[&str]) -> Vec<String> {
    for key in keys {
        if let Some(val) = obj.get(key) {
            if let Some(arr) = val.as_array() {
                let mut out = Vec::new();
                for item in arr {
                    if let Some(s) = item.as_str() {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() {
                            out.push(trimmed.to_string());
                        }
                    }
                }
                return out;
            }
            if let Some(s) = val.as_str() {
                let items: Vec<String> = s
                    .split(|c: char| c.is_ascii_whitespace() || c == ',')
                    .map(|part| part.trim())
                    .filter(|part| !part.is_empty())
                    .map(|part| part.to_string())
                    .collect();
                if !items.is_empty() {
                    return items;
                }
            }
        }
    }
    Vec::new()
}

fn extract_actor_class(obj: &JsonValue) -> Option<String> {
    let val = obj.get("act")?;
    if let Some(s) = val.as_str() {
        let trimmed = s.trim().to_ascii_lowercase();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    if val.as_object().is_some() {
        for sub_key in &["type", "class", "actor_class"] {
            if let Some(s) = val.get(sub_key).and_then(|v| v.as_str()) {
                let trimmed = s.trim().to_ascii_lowercase();
                if !trimmed.is_empty() {
                    return Some(trimmed);
                }
            }
        }
    }
    None
}

/// Check an HS256 JWT's header and signature and decode its payload object.
/// Returns the payload and the raw signature bytes. No claim is judged here.
fn verified_payload(
    token: &str,
    secret: &[u8],
    crypto: &dyn CryptoProvider,
) -> Result<(JsonValue, Vec<u8>), JwtError> {
    if secret.is_empty() {
        return Err(JwtError::EmptySecret);
    }

    let mut parts = token.split('.');
    let header_b64 = parts.next().ok_or(JwtError::Malformed)?;
    let payload_b64 = parts.next().ok_or(JwtError::Malformed)?;
    let sig_b64 = parts.next().ok_or(JwtError::Malformed)?;
    if parts.next().is_some()
        || header_b64.is_empty()
        || payload_b64.is_empty()
        || sig_b64.is_empty()
    {
        return Err(JwtError::Malformed);
    }

    // 1. Decode and strictly validate header ("alg" MUST be exact "HS256")
    let header_bytes = base64url_decode(header_b64).map_err(|_| JwtError::InvalidHeader)?;
    let header_str = String::from_utf8(header_bytes).map_err(|_| JwtError::InvalidHeaderUtf8)?;
    let header_json = parse_json(&header_str).map_err(|_| JwtError::InvalidHeaderJson)?;
    let header_entries = header_json.as_object().ok_or(JwtError::HeaderNotObject)?;

    let mut alg_count = 0usize;
    for (k, v) in header_entries {
        if k == "alg" {
            alg_count += 1;
            match v.as_str() {
                Some("HS256") => {}
                _ => return Err(JwtError::UnsupportedAlg),
            }
        }
    }
    if alg_count != 1 {
        return Err(JwtError::UnsupportedAlg);
    }

    // 2. Constant-time HMAC-SHA256 signature verification over "<header_b64>.<payload_b64>"
    let sig_bytes = base64url_decode(sig_b64).map_err(|_| JwtError::InvalidSignature)?;
    if sig_bytes.len() != 32 {
        return Err(JwtError::InvalidSignature);
    }
    let signing_input = format!("{}.{}", header_b64, payload_b64);
    let expected_mac = crypto.hmac_sha256(secret, signing_input.as_bytes());
    if !ct_eq(&sig_bytes, &expected_mac) {
        return Err(JwtError::InvalidSignature);
    }

    // 3. Decode and validate payload claims
    let payload_bytes = base64url_decode(payload_b64).map_err(|_| JwtError::InvalidPayload)?;
    let payload_str = String::from_utf8(payload_bytes).map_err(|_| JwtError::InvalidPayloadUtf8)?;
    let payload_json = parse_json(&payload_str).map_err(|_| JwtError::InvalidPayloadJson)?;
    if payload_json.as_object().is_none() {
        return Err(JwtError::PayloadNotObject);
    }
    Ok((payload_json, sig_bytes))
}

/// Verify an RFC 7519 HS256 JWT using constant-time HMAC-SHA256 verification.
pub fn verify_hs256_jwt(
    token: &str,
    secret: &[u8],
    now_unix_s: u64,
    crypto: &dyn CryptoProvider,
) -> Result<JwtClaims, JwtError> {
    let (payload_json, sig_bytes) = verified_payload(token, secret, crypto)?;

    let mut exp = None;
    if let Some(exp_val) = payload_json.get("exp") {
        match exp_val.as_f64() {
            Some(n) if n.is_finite() => {
                if n < 0.0 || now_unix_s >= (n as u64) {
                    return Err(JwtError::Expired);
                }
                exp = Some(n as u64);
            }
            _ => return Err(JwtError::InvalidExp),
        }
    }

    if let Some(nbf_val) = payload_json.get("nbf") {
        match nbf_val.as_f64() {
            Some(n) if n.is_finite() => {
                if n >= 0.0 && now_unix_s < (n as u64) {
                    return Err(JwtError::NotYetValid);
                }
            }
            _ => return Err(JwtError::InvalidNbf),
        }
    }

    let sub =
        extract_first_nonempty_str(&payload_json, &["sub", "principal_id", "unit_id", "email"]);
    let scope = extract_first_nonempty_str(
        &payload_json,
        &["principal_scope", "sector", "aoi_sector", "tenant", "role"],
    );
    let mut row_claims = payload_json
        .as_object()
        .ok_or(JwtError::PayloadNotObject)?
        .iter()
        .filter(|(key, _)| key == "max_rows");
    let max_rows = match row_claims.next() {
        None => 0,
        // Preserve the historical clamp for issuers that explicitly send 0.
        Some((_, value)) if row_claims.next().is_none() => value
            .as_f64()
            .filter(|n| (0.0..=9_007_199_254_740_991.0).contains(n) && n.fract() == 0.)
            .and_then(|n| usize::try_from(n as u64).ok())
            .ok_or(JwtError::InvalidMaxRows)?
            .max(1),
        _ => return Err(JwtError::InvalidMaxRows),
    };
    let role = payload_json
        .get("role")
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let act = extract_actor_class(&payload_json);
    let scopes = extract_optional_string_list(&payload_json, &["scopes", "scope"]);
    let resource_ids = extract_optional_string_list(&payload_json, &["resource_ids"]);
    let max_calls = match payload_json.get("max_calls") {
        None | Some(JsonValue::Null) => None,
        Some(v) => match v.as_u64() {
            Some(n) => Some(n as usize),
            None => return Err(JwtError::InvalidMaxCalls),
        },
    };
    let jti = payload_json
        .get("jti")
        .and_then(|v| v.as_str())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let token_sig_hash = sha256_hex(&sig_bytes);

    // Only a complete, unambiguous binding can select a task. Policies
    // without task authorization keep their usual JWT acceptance criteria.
    let task_id = payload_json.get("fof_task_id").and_then(|value| {
        let id = value
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 128 && s.trim() == *s)?;
        let mut keys = std::collections::HashSet::new();
        let expiry = payload_json.get("exp")?.as_f64()?;
        (payload_json
            .as_object()?
            .iter()
            .all(|(k, _)| keys.insert(k))
            && payload_json.get("sub")?.as_str()? == sub
            && payload_json.get("principal_scope")?.as_str()? == scope
            && expiry.fract() == 0.0
            && expiry < 9_007_199_254_740_992.0)
            .then(|| id.to_owned())
    });

    Ok(JwtClaims {
        task_id,
        sub,
        principal_scope: scope,
        max_rows,
        role,
        act,
        scopes,
        resource_ids,
        max_calls,
        jti,
        exp,
        token_sig_hash,
    })
}

/// The claim that binds a step-up proof to one challenged action.
pub const STEP_UP_CHALLENGE_CLAIM: &str = "fof_challenge";

/// The claim that binds a step-up proof to the exact action the person was
/// shown: the digest [`crate::engine::step_up_action_digest`] gives for the
/// request. A login service that computes it from the request it displayed
/// makes the proof useless for any other request, even when a compromised
/// console hands it the challenge of a different one.
pub const STEP_UP_ACTION_CLAIM: &str = "fof_action";

/// The claim that marks a token as a step-up proof. It must be the JSON
/// boolean `true`. Without it a deployment that signs its access tokens and
/// its step-up proofs with one key would let an access token for the same
/// `sub` pass as proof that the person is present.
pub const STEP_UP_PURPOSE_CLAIM: &str = "fof_step_up";

/// The verified claims of a step-up proof: the signed, short-lived token a
/// login service issues after a real user-verification ceremony (a passkey
/// assertion, a platform authenticator prompt), and the only thing that
/// satisfies a [`crate::engine::Disposition::StepUp`].
///
/// It is signed so that neither the client nor an agent sharing the person's
/// session can assert presence on its own: only the service that ran the
/// ceremony holds the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepUpProof {
    /// Who was verified (claim `sub`). The engine requires it to equal the
    /// caller's verified principal id.
    pub sub: String,
    /// When the ceremony completed (claim `iat`), Unix seconds.
    pub iat: u64,
    /// When the proof stops being valid (claim `exp`), Unix seconds.
    pub exp: u64,
    /// The authentication context the ceremony reached (claim `acr`), if the
    /// issuer said: how a policy tells user verification from a bare touch.
    pub acr: Option<String>,
    /// The challenge this proof answers (claim `fof_challenge`): the id the
    /// engine issued for one specific action. `None` for a proof that is not
    /// bound to an action, which only ever covers low-impact writes.
    pub challenge: Option<String>,
    /// The action the person was shown (claim `fof_action`), as a
    /// [`crate::engine::step_up_action_digest`]. When present, the engine
    /// accepts the proof only on a request with that digest.
    pub action: Option<String>,
}

/// Verify a step-up proof: a compact HS256 JWT whose payload carries
/// `fof_step_up` (the boolean `true`), `sub` (non-empty string), `iat` and
/// `exp` (numbers, Unix seconds), and optionally `acr`, `fof_challenge` and
/// `fof_action` (strings).
///
/// Checked here: the header and signature exactly as [`verify_hs256_jwt`]
/// checks them, that `fof_step_up` is `true` (so a token issued for another
/// purpose under the same key is not a proof), that `sub`, `iat` and `exp`
/// are all present, that `exp` is
/// not past, that `iat` is not after `exp`, and `nbf` when present. The
/// engine then checks what depends on the request and the policy: the
/// lifetime limit, that `sub` is the caller, the accepted `acr` values, and
/// the challenge. `iat` and `exp` are required, where a bearer token may omit
/// them, because a proof without a bounded lifetime could be kept and replayed.
pub fn verify_step_up_proof(
    token: &str,
    secret: &[u8],
    now_unix_s: u64,
    crypto: &dyn CryptoProvider,
) -> Result<StepUpProof, JwtError> {
    let (payload, _) = verified_payload(token, secret, crypto)?;
    if !matches!(
        payload.get(STEP_UP_PURPOSE_CLAIM),
        Some(JsonValue::Bool(true))
    ) {
        return Err(JwtError::NotStepUpProof);
    }
    let seconds = |key: &str, missing: JwtError, invalid: JwtError| match payload.get(key) {
        None | Some(JsonValue::Null) => Err(missing),
        Some(v) => match v.as_f64() {
            Some(n) if n.is_finite() && n >= 0.0 => Ok(n as u64),
            _ => Err(invalid),
        },
    };
    let exp = seconds("exp", JwtError::MissingExp, JwtError::InvalidExp)?;
    if now_unix_s >= exp {
        return Err(JwtError::Expired);
    }
    let iat = seconds("iat", JwtError::MissingIat, JwtError::InvalidIat)?;
    if iat > exp {
        return Err(JwtError::InvalidIat);
    }
    if let Some(nbf_val) = payload.get("nbf") {
        match nbf_val.as_f64() {
            Some(n) if n.is_finite() => {
                if n >= 0.0 && now_unix_s < (n as u64) {
                    return Err(JwtError::NotYetValid);
                }
            }
            _ => return Err(JwtError::InvalidNbf),
        }
    }
    let text = |key: &str| {
        payload
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    Ok(StepUpProof {
        sub: text("sub").ok_or(JwtError::MissingSub)?,
        iat,
        exp,
        acr: text("acr"),
        challenge: text(STEP_UP_CHALLENGE_CLAIM),
        action: text(STEP_UP_ACTION_CLAIM),
    })
}

/// Sign a JSON payload string as an RFC 7519 HS256 JWT (for tests and tooling).
pub fn sign_hs256_jwt(payload_json: &str, secret: &[u8], crypto: &dyn CryptoProvider) -> String {
    const HEADER_JSON: &str = r#"{"alg":"HS256","typ":"JWT"}"#;
    let header_b64 = base64url_encode(HEADER_JSON.as_bytes());
    let payload_b64 = base64url_encode(payload_json.as_bytes());
    let signing_input = format!("{}.{}", header_b64, payload_b64);
    let mac = crypto.hmac_sha256(secret, signing_input.as_bytes());
    let sig_b64 = base64url_encode(&mac);
    format!("{}.{}", signing_input, sig_b64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestCrypto;

    #[test]
    fn test_base64url_rfc4648_vectors_and_rejections() {
        let cases: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
            (b"\xfb\xff\xfe", "-__-"),
            (
                br#"{"alg":"HS256","typ":"JWT"}"#,
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            ),
        ];
        for (raw, expected_b64) in cases {
            let encoded = base64url_encode(raw);
            assert_eq!(encoded, *expected_b64);
            let decoded = base64url_decode(&encoded).expect("valid base64url must decode");
            assert_eq!(decoded.as_slice(), *raw);
        }

        // Standard base64 chars '+' and '/' and padding '=' must be rejected
        assert!(base64url_decode("ab+c").is_err());
        assert!(base64url_decode("ab/c").is_err());
        assert!(base64url_decode("Zg==").is_err());
        assert!(base64url_decode("a").is_err());
    }

    #[test]
    fn test_verify_valid_hs256_jwt_and_claim_aliases() {
        let secret = b"test-jwt-secret-v1";
        let payload = r#"{"sub":"AMBER-1","principal_scope":"NORTH-1","max_rows":5,"nbf":1700000000,"exp":1900000000}"#;
        let token = sign_hs256_jwt(payload, secret, &TestCrypto);

        let claims = verify_hs256_jwt(&token, secret, 1800000000, &TestCrypto)
            .expect("valid JWT must verify");
        assert_eq!(claims.sub, "AMBER-1");
        assert_eq!(claims.principal_scope, "NORTH-1");
        assert_eq!(claims.max_rows, 5);

        // Fallback claim aliases: email + aoi_sector + absent max_rows inherits (explicit 0 clamps to 1)
        let alias_payload = r#"{"email":"op@north.example","aoi_sector":"NORTH-1"}"#;
        let alias_token = sign_hs256_jwt(alias_payload, secret, &TestCrypto);
        let alias_claims = verify_hs256_jwt(&alias_token, secret, 1800000000, &TestCrypto)
            .expect("alias JWT must verify");
        assert_eq!(alias_claims.sub, "op@north.example");
        assert_eq!(alias_claims.principal_scope, "NORTH-1");
        assert_eq!(alias_claims.max_rows, 0);

        let clamp_payload = r#"{"principal_id":"BIRCH-1","tenant":"SOUTH-2","max_rows":0}"#;
        let clamp_token = sign_hs256_jwt(clamp_payload, secret, &TestCrypto);
        let clamp_claims = verify_hs256_jwt(&clamp_token, secret, 1800000000, &TestCrypto)
            .expect("clamped JWT must verify");
        assert_eq!(clamp_claims.sub, "BIRCH-1");
        assert_eq!(clamp_claims.principal_scope, "SOUTH-2");
        assert_eq!(clamp_claims.max_rows, 1);
        for invalid in [
            r#"{"max_rows":1.5}"#,
            r#"{"max_rows":null}"#,
            r#"{"max_rows":2,"max_rows":4}"#,
        ] {
            let token = sign_hs256_jwt(invalid, secret, &TestCrypto);
            assert_eq!(
                verify_hs256_jwt(&token, secret, 1800000000, &TestCrypto),
                Err(JwtError::InvalidMaxRows)
            );
        }
    }

    #[test]
    fn test_reject_alg_none_rs256_case_tricks_and_missing_alg() {
        let secret = b"test-jwt-secret-v1";
        let payload_b64 = base64url_encode(br#"{"sub":"AMBER-1","principal_scope":"NORTH-1"}"#);

        for bad_header in [
            r#"{"alg":"none","typ":"JWT"}"#,
            r#"{"alg":"NONE","typ":"JWT"}"#,
            r#"{"alg":"None","typ":"JWT"}"#,
            r#"{"alg":"hs256","typ":"JWT"}"#,
            r#"{"alg":"RS256","typ":"JWT"}"#,
            r#"{"typ":"JWT"}"#,
            r#"{"alg":"none","alg":"HS256"}"#,
        ] {
            let h_b64 = base64url_encode(bad_header.as_bytes());
            let signing_input = format!("{}.{}", h_b64, payload_b64);
            let mac = TestCrypto.hmac_sha256(secret, signing_input.as_bytes());
            let forged_signed = format!("{}.{}", signing_input, base64url_encode(&mac));
            assert!(
                verify_hs256_jwt(&forged_signed, secret, 1800000000, &TestCrypto).is_err(),
                "header must be rejected even with valid HMAC: {}",
                bad_header
            );

            // Unsigned alg:none variant ("header.payload.")
            let forged_empty_sig = format!("{}.", signing_input);
            assert!(
                verify_hs256_jwt(&forged_empty_sig, secret, 1800000000, &TestCrypto).is_err(),
                "empty-sig token must be rejected: {}",
                bad_header
            );
        }
    }

    #[test]
    fn test_reject_tamper_wrong_secret_expired_and_nbf() {
        let secret = b"test-jwt-secret-v1";
        let payload =
            r#"{"sub":"AMBER-1","principal_scope":"NORTH-1","nbf":1700000100,"exp":1700000200}"#;
        let token = sign_hs256_jwt(payload, secret, &TestCrypto);

        // Wrong secret
        assert_eq!(
            verify_hs256_jwt(&token, b"wrong-secret", 1700000150, &TestCrypto).unwrap_err(),
            JwtError::InvalidSignature
        );

        // 1-byte tampered payload
        let parts: Vec<&str> = token.split('.').collect();
        let mut payload_bytes = parts[1].as_bytes().to_vec();
        payload_bytes[0] = if payload_bytes[0] == b'e' { b'f' } else { b'e' };
        let tampered = format!(
            "{}.{}.{}",
            parts[0],
            String::from_utf8(payload_bytes).unwrap(),
            parts[2]
        );
        assert_eq!(
            verify_hs256_jwt(&tampered, secret, 1700000150, &TestCrypto).unwrap_err(),
            JwtError::InvalidSignature
        );

        // Expired (now == exp and now > exp)
        assert_eq!(
            verify_hs256_jwt(&token, secret, 1700000200, &TestCrypto).unwrap_err(),
            JwtError::Expired
        );
        assert_eq!(
            verify_hs256_jwt(&token, secret, 1700000999, &TestCrypto).unwrap_err(),
            JwtError::Expired
        );

        // Not yet valid (now < nbf)
        assert_eq!(
            verify_hs256_jwt(&token, secret, 1700000099, &TestCrypto).unwrap_err(),
            JwtError::NotYetValid
        );

        // Valid window [nbf, exp)
        assert!(verify_hs256_jwt(&token, secret, 1700000100, &TestCrypto).is_ok());
        assert!(verify_hs256_jwt(&token, secret, 1700000199, &TestCrypto).is_ok());
    }

    #[test]
    fn test_task_scoped_capability_claims_and_helpers() {
        let secret = b"test-capability-jwt-secret-v1";
        let payload = r#"{
            "sub": "agent-triage-1",
            "principal_scope": "OPS-1",
            "role": "support-agent",
            "act": "Agent",
            "scopes": ["GET:/api/v1/records/*", "POST:/api/v1/notes", "get:/api/v1/records"],
            "resource_ids": ["RECORD-42", "TICKET-7"],
            "max_calls": 25,
            "jti": "tok-record-42",
            "exp": 1900000000
        }"#;
        let token = sign_hs256_jwt(payload, secret, &TestCrypto);
        let claims = verify_hs256_jwt(&token, secret, 1800000000, &TestCrypto)
            .expect("capability JWT verifies");

        assert_eq!(claims.sub, "agent-triage-1");
        assert_eq!(claims.principal_scope, "OPS-1");
        assert_eq!(claims.role.as_deref(), Some("support-agent"));
        assert_eq!(claims.actor_class(), Some("agent"));
        assert_eq!(claims.max_calls, Some(25));
        assert_eq!(claims.jti.as_deref(), Some("tok-record-42"));
        assert_eq!(claims.effective_jti(), "tok-record-42");
        assert!(claims.has_capability_constraints());

        // Scope matching: exact, wildcard, case-insensitivity, parser normalization
        assert!(claims.matches_scope("GET", "/api/v1/records"));
        assert!(claims.matches_scope("get", "/API/V1/RECORDS/RECORD-42"));
        assert!(claims.matches_scope("GET", "/api/v1/records//RECORD-42/status"));
        assert!(claims.matches_scope("POST", "/api/v1/notes"));
        assert!(claims.matches_scope("post", "/api/v1/notes/"));

        // Scope rejections: method mismatch, out-of-scope route, sibling prefix, traversal
        assert!(!claims.matches_scope("DELETE", "/api/v1/records/RECORD-42"));
        assert!(!claims.matches_scope("POST", "/api/v1/notes/extra"));
        assert!(!claims.matches_scope("GET", "/api/v1/records-admin/1"));
        assert!(!claims.matches_scope("GET", "/api/v1/billing/export"));
        assert!(!claims.matches_scope("GET", "/api/v1/records/../admin/users"));

        // Resource ID matching
        assert!(claims.allows_resource("RECORD-42"));
        assert!(claims.allows_resource("record-42"));
        assert!(claims.allows_resource("TICKET-7"));
        assert!(!claims.allows_resource("RECORD-99"));
        assert!(!claims.allows_resource(""));

        // Legacy JWT without capability claims remains backward-compatible and falls back to sig hash
        let legacy_tok = sign_hs256_jwt(
            r#"{"sub":"AMBER-1","principal_scope":"NORTH-1"}"#,
            secret,
            &TestCrypto,
        );
        let legacy =
            verify_hs256_jwt(&legacy_tok, secret, 1800000000, &TestCrypto).expect("legacy JWT");
        assert!(!legacy.has_capability_constraints());
        assert_eq!(legacy.actor_class(), None);
        assert!(legacy.jti.is_none());
        assert_eq!(legacy.effective_jti().len(), 64);
        assert!(legacy.matches_scope("DELETE", "/anything/at/all"));
        assert!(legacy.allows_resource("ANY-ID"));

        // Invalid max_calls must be rejected
        let bad_calls_tok = sign_hs256_jwt(
            r#"{"sub":"A","principal_scope":"S","max_calls":-5}"#,
            secret,
            &TestCrypto,
        );
        assert_eq!(
            verify_hs256_jwt(&bad_calls_tok, secret, 1800000000, &TestCrypto).unwrap_err(),
            JwtError::InvalidMaxCalls
        );
    }

    #[test]
    fn step_up_proof_needs_a_signature_a_subject_and_a_bounded_lifetime() {
        let key = b"step-up-key";
        let verify = |payload: &str, now: u64| {
            verify_step_up_proof(
                &sign_hs256_jwt(payload, key, &TestCrypto),
                key,
                now,
                &TestCrypto,
            )
        };
        let proof = verify(
            r#"{"fof_step_up":true,"sub":" disp-n1 ","iat":1000,"exp":1060,"acr":"uv","fof_challenge":"abc"}"#,
            1010,
        )
        .expect("a full proof verifies");
        assert_eq!(
            proof,
            StepUpProof {
                sub: "disp-n1".to_string(),
                iat: 1000,
                exp: 1060,
                acr: Some("uv".to_string()),
                challenge: Some("abc".to_string()),
                action: None,
            }
        );
        let bare = verify(
            r#"{"fof_step_up":true,"sub":"disp-n1","iat":1000,"exp":1060}"#,
            1010,
        )
        .expect("verifies");
        assert_eq!((bare.acr, bare.challenge), (None, None));

        for (payload, now, expected) in [
            (
                r#"{"fof_step_up":true,"sub":"a","iat":1000}"#,
                1010,
                JwtError::MissingExp,
            ),
            (
                r#"{"fof_step_up":true,"sub":"a","exp":1060}"#,
                1010,
                JwtError::MissingIat,
            ),
            (
                r#"{"fof_step_up":true,"iat":1000,"exp":1060}"#,
                1010,
                JwtError::MissingSub,
            ),
            (
                r#"{"fof_step_up":true,"sub":"","iat":1000,"exp":1060}"#,
                1010,
                JwtError::MissingSub,
            ),
            (
                r#"{"fof_step_up":true,"sub":"a","iat":1000,"exp":1060}"#,
                1060,
                JwtError::Expired,
            ),
            (
                r#"{"fof_step_up":true,"sub":"a","iat":"x","exp":1060}"#,
                1010,
                JwtError::InvalidIat,
            ),
            (
                r#"{"fof_step_up":true,"sub":"a","iat":1061,"exp":1060}"#,
                1010,
                JwtError::InvalidIat,
            ),
            (
                r#"{"fof_step_up":true,"sub":"a","iat":1000,"exp":"x"}"#,
                1010,
                JwtError::InvalidExp,
            ),
            (
                r#"{"fof_step_up":true,"sub":"a","iat":1000,"exp":1060,"nbf":1020}"#,
                1010,
                JwtError::NotYetValid,
            ),
        ] {
            assert_eq!(verify(payload, now), Err(expected), "{payload}");
        }

        let token = sign_hs256_jwt(
            r#"{"fof_step_up":true,"sub":"a","iat":1000,"exp":1060}"#,
            key,
            &TestCrypto,
        );
        assert_eq!(
            verify_step_up_proof(&token, b"other", 1010, &TestCrypto),
            Err(JwtError::InvalidSignature)
        );
        assert_eq!(
            verify_step_up_proof(&token, b"", 1010, &TestCrypto),
            Err(JwtError::EmptySecret)
        );
        assert_eq!(
            verify_step_up_proof("a.b", key, 1010, &TestCrypto),
            Err(JwtError::Malformed)
        );
    }

    #[test]
    fn a_token_without_the_purpose_claim_is_not_a_step_up_proof() {
        let key = b"shared-key";
        let verify = |payload: &str| {
            verify_step_up_proof(
                &sign_hs256_jwt(payload, key, &TestCrypto),
                key,
                1010,
                &TestCrypto,
            )
        };
        assert_eq!(STEP_UP_PURPOSE_CLAIM, "fof_step_up");
        // An access token signed with the same key: valid as a bearer token,
        // and everything a proof needs except the purpose.
        let access = r#"{"sub":"disp-n1","iat":1000,"exp":1060,"acr":"uv","role":"dispatcher"}"#;
        let bearer = sign_hs256_jwt(access, key, &TestCrypto);
        assert!(verify_hs256_jwt(&bearer, key, 1010, &TestCrypto).is_ok());
        assert_eq!(verify(access), Err(JwtError::NotStepUpProof));

        // Only the boolean `true` counts.
        for value in ["false", "null", "1", r#""true""#, "[true]"] {
            let payload =
                format!(r#"{{"fof_step_up":{value},"sub":"disp-n1","iat":1000,"exp":1060}}"#);
            assert_eq!(verify(&payload), Err(JwtError::NotStepUpProof), "{value}");
        }
        assert!(verify(r#"{"fof_step_up":true,"sub":"disp-n1","iat":1000,"exp":1060}"#).is_ok());
        assert_eq!(JwtError::NotStepUpProof.code(), "jwt_not_step_up_proof");
    }
}
