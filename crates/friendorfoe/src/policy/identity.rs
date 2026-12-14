//! Header selection for identity, session binding and approval proofs.

/// Which request headers carry caller identity in this deployment.
///
/// `cert` headers are set by the ingress after it has verified a client
/// certificate; the first one present names the principal. `session` headers
/// are client-controlled and only help tell unauthenticated callers apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityHeaders {
    pub cert: Vec<String>,
    pub session: Vec<String>,
    /// Headers in which the ingress reports what kind of client is calling,
    /// as it judged from the TLS and HTTP fingerprints: `browser` or
    /// `non_browser`, in any case. The first one present and non-blank
    /// decides; any other value, or none, is [`ClientClass::Unknown`].
    ///
    /// Trusted exactly like the `cert` headers: the ingress must set the
    /// header on every request and strip any copy the client sent, or a
    /// client can claim to be a browser. Empty by default, which leaves every
    /// caller unknown; written to the bundle only when non-empty.
    pub client_class: Vec<String>,
    /// Headers in which a retried request carries its step-up proof: the
    /// signed, short-lived token the login service issues after a
    /// user-verification ceremony (see [`crate::jwt::verify_step_up_proof`]).
    /// The first one present and non-blank is the proof.
    ///
    /// Unlike the other identity headers this one may come straight from the
    /// client: the engine trusts the token's signature, never the header.
    /// Empty by default, which means no step-up can be satisfied; written to
    /// the bundle only when non-empty.
    pub step_up_proof: Vec<String>,
}

impl Default for IdentityHeaders {
    fn default() -> Self {
        Self {
            cert: vec!["X-Client-Cert".to_string(), "X-Principal-Cert".to_string()],
            session: vec!["Cookie".to_string(), "X-Session-ID".to_string()],
            client_class: Vec::new(),
            step_up_proof: Vec::new(),
        }
    }
}

/// What kind of client sent a request, as the ingress classified it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClientClass {
    /// The ingress did not say, or said something unrecognised.
    #[default]
    Unknown,
    Browser,
    NonBrowser,
}

impl ClientClass {
    /// Read a header value: `browser` or `non_browser`, in any case, ignoring
    /// surrounding whitespace. Anything else is [`ClientClass::Unknown`].
    pub fn from_header_value(value: &str) -> Self {
        let value = value.trim();
        if value.eq_ignore_ascii_case("browser") {
            ClientClass::Browser
        } else if value.eq_ignore_ascii_case("non_browser") {
            ClientClass::NonBrowser
        } else {
            ClientClass::Unknown
        }
    }
}

impl IdentityHeaders {
    fn first_nonblank<'a>(names: &[String], headers: &'a [(String, String)]) -> Option<&'a str> {
        names
            .iter()
            .filter_map(|name| header_ci(headers, name))
            .map(str::trim)
            .find(|value| !value.is_empty())
    }

    /// The first nonblank certificate value in configured order.
    pub fn cert_value<'a>(&self, headers: &'a [(String, String)]) -> Option<&'a str> {
        Self::first_nonblank(&self.cert, headers)
    }

    /// The ingress classification in the first nonblank configured header.
    pub fn client_class_of(&self, headers: &[(String, String)]) -> ClientClass {
        Self::first_nonblank(&self.client_class, headers)
            .map_or(ClientClass::Unknown, ClientClass::from_header_value)
    }

    /// The first nonblank step-up token in configured order.
    pub fn step_up_proof_of<'a>(&self, headers: &'a [(String, String)]) -> Option<&'a str> {
        Self::first_nonblank(&self.step_up_proof, headers)
    }

    /// The values of the session headers, in declared order, blank when absent.
    pub fn session_values<'a>(&self, headers: &'a [(String, String)]) -> Vec<&'a str> {
        self.session
            .iter()
            .map(|name| header_ci(headers, name).unwrap_or(""))
            .collect()
    }
}

pub(super) fn header_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub(super) fn extract_bearer_token(headers: &[(String, String)]) -> Option<&str> {
    let raw = header_ci(headers, "Authorization")?.trim();
    let scheme = raw.get(..6)?;
    let rest = raw.get(6..)?;
    if !scheme.eq_ignore_ascii_case("bearer")
        || !rest.starts_with(|c: char| c.is_ascii_whitespace())
    {
        return None;
    }
    let token = rest.trim();
    (!token.is_empty()).then_some(token)
}

#[test]
fn bearer_scheme_and_separator_must_be_ascii() {
    for (value, expected) in [
        ("BEARER  token ", Some("token")),
        ("Bearer", None),
        ("BearerToken", None),
        ("Bearer\u{3000}token", None),
        ("Beareé", None),
    ] {
        assert_eq!(
            extract_bearer_token(&[("Authorization".into(), value.into())]),
            expected
        );
    }
}
