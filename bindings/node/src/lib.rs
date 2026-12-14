//! Node.js bindings for friendorfoe, over `friendorfoe-facade`.
//!
//! Everything here is conversion: JavaScript values in, facade calls, plain
//! JavaScript values out. Detection behaviour lives in the core library.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use friendorfoe_facade as facade;
use napi::bindgen_prelude::{Buffer, Either, Either3, Uint8Array};
use napi::{Error, Result, Status};
use napi_derive::napi;

/// `code` of the error thrown when a policy fails to parse or verify.
const POLICY_ERROR: &str = "FRIENDORFOE_POLICY";

fn to_js_error(error: facade::Error) -> Error {
    let message = match &error {
        facade::Error::Policy(_) => format!("{POLICY_ERROR}: {error}"),
        _ => error.to_string(),
    };
    Error::new(Status::InvalidArg, message)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

type Bytes = Either<Uint8Array, String>;

fn bytes(value: Option<Bytes>) -> Option<Vec<u8>> {
    value.map(|v| match v {
        Either::A(raw) => raw.to_vec(),
        Either::B(text) => text.into_bytes(),
    })
}

/// A header or query value: one string, several, or absent.
type Values = Option<Either<String, Vec<String>>>;
/// `[name, value]` pairs, or an object such as Node's `req.headers`.
type Pairs = Either<Vec<Vec<String>>, HashMap<String, Values>>;

fn pairs(value: Pairs, what: &str) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    match value {
        Either::A(list) => {
            for pair in list {
                let [name, value]: [String; 2] = pair.try_into().map_err(|_| {
                    Error::new(
                        Status::InvalidArg,
                        format!("{what} entries must be [name, value] pairs"),
                    )
                })?;
                out.push((name, value));
            }
        }
        Either::B(map) => {
            for (name, values) in map {
                match values {
                    Some(Either::A(value)) => out.push((name, value)),
                    Some(Either::B(many)) => {
                        out.extend(many.into_iter().map(|value| (name.clone(), value)))
                    }
                    None => {}
                }
            }
            // Object key order is not preserved across the boundary.
            out.sort();
        }
    }
    Ok(out)
}

/// Settings for a `Detector`.
#[napi(object)]
pub struct DetectorOptions {
    /// `"enforce"` (the default) blocks; `"observe"` only reports.
    #[napi(ts_type = "'enforce' | 'observe'")]
    pub mode: Option<String>,
    /// When set, the policy's `hmac_sig` must verify under this secret.
    pub policy_hmac_secret: Option<String>,
    /// When set, the policy's `ed25519_sig` must verify under this 32-byte
    /// public key, given as 64 hex characters.
    pub policy_ed25519_public_key: Option<String>,
    /// Secret for HS256 bearer tokens. Without it, tokens are not trusted.
    #[napi(ts_type = "Uint8Array | string")]
    pub jwt_secret: Option<Bytes>,
    /// Key for per-session canaries, at least 16 bytes.
    #[napi(ts_type = "Uint8Array | string")]
    pub session_canary_key: Option<Bytes>,
    /// Prefix of per-session canary identifiers. Defaults to `CANARY-SES-`.
    pub session_canary_prefix: Option<String>,
    /// Key your login service signs step-up proofs with (HS256). Without it
    /// no proof verifies, so a `"step_up"` can be asked for but never passed.
    #[napi(ts_type = "Uint8Array | string")]
    pub step_up_secret: Option<Bytes>,
}

/// An inbound request.
#[napi(object)]
pub struct RequestInput {
    pub method: String,
    /// The path alone, without the query string.
    pub path: String,
    /// A raw query string, `[name, value]` pairs, or an object.
    #[napi(
        ts_type = "string | [string, string][] | Record<string, string | string[] | undefined>"
    )]
    pub query: Option<Either<String, Pairs>>,
    /// `[name, value]` pairs, or an object such as Node's `req.headers`.
    #[napi(ts_type = "[string, string][] | Record<string, string | string[] | undefined>")]
    pub headers: Option<Pairs>,
    #[napi(ts_type = "Uint8Array | string")]
    pub body: Option<Bytes>,
    /// The peer address you trust. Part of the session identity.
    pub client_ip: Option<String>,
}

/// What to show the person, and what the proof must contain, when a finding's
/// disposition is `"step_up"`.
///
/// Have your login service verify the person, then retry the identical
/// request with the proof it signs in the header the policy names in
/// `identity_headers.step_up_proof`. The proof is an HS256 token with
/// `fof_step_up: true`, `sub` (the caller's principal id), `iat` and `exp` no
/// more than `maxAgeSeconds` apart, an `acr` from `acrValues` when any are
/// listed, and `fof_challenge` set to `challenge` when there is one.
#[napi(object)]
#[derive(Clone)]
pub struct StepUp {
    /// Id the proof must name in `fof_challenge`. It stands for this one
    /// action and works once. Absent when any valid proof will do.
    pub challenge: Option<String>,
    /// The action being approved, as `METHOD /path`.
    pub action: String,
    /// The `acr` values the proof may carry; empty accepts any.
    pub acr_values: Vec<String>,
    /// Longest the proof may live, in seconds, and how long the challenge
    /// stays answerable.
    pub max_age_seconds: f64,
}

/// One detection result.
#[napi(object)]
#[derive(Clone)]
pub struct Finding {
    /// The layer that fired, e.g. `"invariant"` or `"egress"`.
    pub layer: String,
    /// `"step_up"` is not a refusal: hold the request, ask the person to
    /// verify themselves (see `stepUp`) and let the client retry with the
    /// proof. Code that refuses on every blocking finding still fails closed,
    /// but never offers the prompt; handle `"step_up"` explicitly.
    #[napi(ts_type = "'deny' | 'divert' | 'conflict' | 'step_up'")]
    pub disposition: String,
    /// Stable label for what was seen.
    pub reason: String,
    /// CWE identifier, when the layer names one.
    pub cwe: Option<String>,
    /// The session's score after this finding.
    pub score: i32,
    /// Layer-specific evidence. Often empty.
    #[napi(ts_type = "Record<string, string | number | string[]>")]
    pub detail: HashMap<String, Either3<String, f64, Vec<String>>>,
    /// Present on a `"step_up"` finding, and on the `step_up_unavailable`
    /// deny a caller gets when it cannot be prompted (there without a
    /// challenge, and only to say what was wanted).
    pub step_up: Option<StepUp>,
}

impl From<facade::Finding> for Finding {
    fn from(finding: facade::Finding) -> Self {
        let detail = finding
            .detail
            .into_iter()
            .map(|(name, value)| {
                let value = match value {
                    facade::DetailValue::Text(text) => Either3::A(text),
                    facade::DetailValue::Number(number) => Either3::B(number as f64),
                    facade::DetailValue::List(items) => Either3::C(items),
                };
                (name, value)
            })
            .collect();
        Self {
            layer: finding.layer,
            disposition: finding.disposition,
            reason: finding.reason,
            cwe: finding.cwe,
            score: finding.score,
            detail,
            step_up: finding.step_up.map(|step_up| StepUp {
                challenge: step_up.challenge,
                action: step_up.action,
                acr_values: step_up.acr_values,
                max_age_seconds: step_up.max_age_seconds as f64,
            }),
        }
    }
}

fn findings(all: Vec<facade::Finding>) -> Vec<Finding> {
    all.into_iter().map(Finding::from).collect()
}

/// Result of checking an upstream response.
#[napi(object)]
pub struct ResponseCheck {
    /// True when the response may be sent to the caller.
    pub allowed: bool,
    /// The finding that withholds this response, if any.
    pub blocking: Option<Finding>,
    /// Findings that would have blocked had the detector been enforcing.
    pub observed: Vec<Finding>,
    /// Send this instead of the upstream body when present.
    pub body: Option<Buffer>,
    /// Identifiers of the decoys added to `body`.
    pub canaries_planted: Vec<String>,
    /// The session's score after this response; absent when observing.
    pub session_score: Option<i32>,
}

/// Result of `Detector.checkRequest`.
///
/// On a route the policy serializes, an allowed request holds that route for
/// its caller until `checkResponse` or `release` is called, so always call
/// one of them, including when the upstream call throws.
#[napi]
pub struct RequestCheck {
    blocking: Option<Finding>,
    observed: Vec<Finding>,
    principal_id: Option<String>,
    actor_class: String,
    session: String,
    inner: Mutex<facade::RequestCheck>,
}

#[napi]
impl RequestCheck {
    /// True when the request may be forwarded.
    #[napi(getter)]
    pub fn allowed(&self) -> bool {
        self.blocking.is_none()
    }

    /// The finding that stops this request, or holds it for a step-up
    /// (`disposition === "step_up"`), if any.
    #[napi(getter)]
    pub fn blocking(&self) -> Option<Finding> {
        self.blocking.clone()
    }

    /// Findings that would have blocked had the detector been enforcing.
    #[napi(getter)]
    pub fn observed(&self) -> Vec<Finding> {
        self.observed.clone()
    }

    /// The policy principal the caller authenticated as, if any.
    #[napi(getter)]
    pub fn principal_id(&self) -> Option<String> {
        self.principal_id.clone()
    }

    /// `"human"`, `"agent"` or another declared class.
    #[napi(getter)]
    pub fn actor_class(&self) -> String {
        self.actor_class.clone()
    }

    /// Opaque identifier of the caller's session.
    #[napi(getter)]
    pub fn session(&self) -> String {
        self.session.clone()
    }

    /// True when a missing caller identity and address prevent session history.
    #[napi(getter)]
    pub fn ephemeral_session(&self) -> bool {
        lock(&self.inner).ephemeral_session
    }

    /// True once the response was checked or the check was released.
    #[napi(getter)]
    pub fn finished(&self) -> bool {
        lock(&self.inner).is_finished()
    }

    /// Show the engine the upstream response. May be called once.
    #[napi(ts_args_type = "status: number, body?: Uint8Array | string")]
    pub fn check_response(&self, status: u16, body: Option<Bytes>) -> Result<ResponseCheck> {
        let body = bytes(body).unwrap_or_default();
        let result = lock(&self.inner)
            .finish(status, &body)
            .ok_or_else(|| Error::new(Status::GenericFailure, "this check is already finished"))?;
        Ok(ResponseCheck {
            allowed: result.blocking.is_none(),
            blocking: result.blocking.map(Finding::from),
            observed: findings(result.observed),
            body: result.body.map(Buffer::from),
            canaries_planted: result.canaries_planted,
            session_score: result.session_score,
        })
    }

    /// Give up the check without a response. Safe to call more than once.
    #[napi]
    pub fn release(&self) {
        lock(&self.inner).release();
    }
}

/// A detection engine with its policy, keys and mode fixed at construction.
#[napi]
pub struct Detector {
    inner: facade::Detector,
}

#[napi]
impl Detector {
    #[napi(constructor)]
    pub fn new(policy: String, options: Option<DetectorOptions>) -> Result<Self> {
        let mut settings = facade::Options::default();
        if let Some(options) = options {
            settings.mode = match options.mode.as_deref() {
                None | Some("enforce") => facade::Mode::Enforce,
                Some("observe") => facade::Mode::Observe,
                Some(other) => {
                    return Err(Error::new(
                        Status::InvalidArg,
                        format!("mode must be 'enforce' or 'observe', not '{other}'"),
                    ))
                }
            };
            settings.policy_hmac_secret = options.policy_hmac_secret;
            settings.policy_ed25519_public_key = options.policy_ed25519_public_key;
            settings.jwt_secret = bytes(options.jwt_secret);
            settings.session_canary_key = bytes(options.session_canary_key);
            if let Some(prefix) = options.session_canary_prefix {
                settings.session_canary_prefix = prefix;
            }
            settings.step_up_secret = bytes(options.step_up_secret);
        }
        let inner = facade::Detector::from_policy_json(&policy, settings).map_err(to_js_error)?;
        Ok(Self { inner })
    }

    #[napi(getter, ts_return_type = "'enforce' | 'observe'")]
    pub fn mode(&self) -> &'static str {
        match self.inner.mode() {
            facade::Mode::Enforce => "enforce",
            facade::Mode::Observe => "observe",
        }
    }

    /// Name of the active policy.
    #[napi(getter)]
    pub fn policy_name(&self) -> String {
        self.inner.policy_name()
    }

    /// SHA-256 digest of the active policy, as lowercase hex.
    #[napi(getter)]
    pub fn policy_sha256(&self) -> String {
        self.inner.policy_sha256()
    }

    /// Swap in a new policy, verified with the keys given at construction.
    #[napi]
    pub fn replace_policy(&self, policy: String) -> Result<()> {
        self.inner.replace_policy(&policy).map_err(to_js_error)
    }

    /// Identify the caller and run every request-side layer.
    #[napi]
    pub fn check_request(&self, request: RequestInput) -> Result<RequestCheck> {
        let mut flat = facade::Request::new(request.method, request.path);
        match request.query {
            Some(Either::A(raw)) => flat.set_query_string(raw.trim_start_matches('?')),
            Some(Either::B(decoded)) => flat.query = pairs(decoded, "query")?,
            None => {}
        }
        if let Some(headers) = request.headers {
            flat.headers = pairs(headers, "headers")?;
        }
        flat.body = bytes(request.body).unwrap_or_default();
        flat.client_ip = request.client_ip.unwrap_or_default();

        let mut check = self.inner.check_request(flat);
        Ok(RequestCheck {
            blocking: check.blocking.take().map(Finding::from),
            observed: findings(std::mem::take(&mut check.observed)),
            principal_id: check.principal_id.clone(),
            actor_class: check.actor_class.clone(),
            session: check.session.clone(),
            inner: Mutex::new(check),
        })
    }
}

/// Fill in a policy's `sha256` digest and, given a secret, its `hmac_sig`.
#[napi]
pub fn seal_policy(policy: String, hmac_secret: Option<String>) -> Result<String> {
    facade::seal_policy(&policy, hmac_secret.as_deref()).map_err(to_js_error)
}
