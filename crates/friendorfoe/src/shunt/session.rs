//! Verified and anonymous session binding for HTTP and WebSocket requests.
use crate::invariants::get_header_ci;
use crate::policy::IdentityHeaders;
use crate::sha256::sha256_hex;

/// Key the engine tracks a caller's behaviour under: 64 lowercase hex characters.
///
/// Without identity inputs the engine issues an exchange-only identifier.
/// External values from replicas or logs go through [`SessionHash::parse`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionHash(String);

impl SessionHash {
    fn from_digest(hex: String) -> Self {
        Self(hex)
    }

    /// Accept an externally supplied hash if it is exactly 64 lowercase hex characters.
    pub fn parse(raw: &str) -> Option<Self> {
        let ok = raw.len() == 64
            && raw
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        ok.then(|| Self(raw.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::ops::Deref for SessionHash {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for SessionHash {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for SessionHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl PartialEq<str> for SessionHash {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for SessionHash {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

/// Fingerprint an unverified session from the client address, certificate,
/// configured session headers and Authorization. If every input is absent
/// or blank, each call produces a fresh exchange ID instead.
pub fn compute_session_hash(
    headers: &[(String, String)],
    client_ip: &str,
    identity: &IdentityHeaders,
) -> SessionHash {
    bind_session(headers, client_ip, None, identity).0
}

/// A verified principal remains bound even if unrelated client headers or
/// the client IP change. Other callers fall back to [`compute_session_hash`].
pub fn compute_bound_session_hash(
    headers: &[(String, String)],
    client_ip: &str,
    verified_identity: Option<&str>,
    identity: &IdentityHeaders,
) -> SessionHash {
    bind_session(headers, client_ip, verified_identity, identity).0
}

/// Returns the identifier and whether it is local to this exchange.
/// Exchange-only IDs must not enter scoring history or replica batches.
pub(crate) fn bind_session(
    headers: &[(String, String)],
    client_ip: &str,
    verified_identity: Option<&str>,
    identity: &IdentityHeaders,
) -> (SessionHash, bool) {
    if let Some(id) = verified_identity.map(str::trim).filter(|id| !id.is_empty()) {
        let raw = format!("friendorfoe-verified-principal:v1|{id}");
        return (SessionHash::from_digest(sha256_hex(raw.as_bytes())), false);
    }
    let cert = identity.cert_value(headers).unwrap_or("");
    let values = identity.session_values(headers);
    let auth = get_header_ci(headers, "Authorization").unwrap_or("");
    if client_ip.trim().is_empty()
        && cert.is_empty()
        && auth.trim().is_empty()
        && values.iter().all(|v| v.trim().is_empty())
    {
        // Correlation IDs only. Use a process-local counter and salt so
        // independent replicas do not issue the same series in their logs.
        use std::hash::{BuildHasher, RandomState};
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            OnceLock,
        };
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        static SALT: OnceLock<u64> = OnceLock::new();
        let salt = SALT.get_or_init(|| RandomState::new().hash_one("friendorfoe-exchange"));
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let raw = format!("friendorfoe-exchange:v1:{salt}:{n}");
        return (SessionHash::from_digest(sha256_hex(raw.as_bytes())), true);
    }
    let session = values.join("|");
    let raw = format!("{cert}|{client_ip}|{session}|{auth}");
    (SessionHash::from_digest(sha256_hex(raw.as_bytes())), false)
}

/// Derive the verified identity string for `compute_bound_session_hash`.
/// A verified JWT is keyed by `sub` + `jti` (each issued token is its own session; the holder
/// cannot mint another). A certificate principal is keyed by the matched certificate identity.
pub fn verified_identity_key(
    principal_authenticated: bool,
    jwt_sub_and_jti: Option<(&str, &str)>,
    cert_identity: Option<&str>,
) -> Option<String> {
    if !principal_authenticated {
        return None;
    }
    if let Some((sub, jti)) = jwt_sub_and_jti {
        return Some(format!("jwt|{}|{}", sub.trim(), jti.trim()));
    }
    cert_identity
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(|c| format!("cert|{c}"))
}
