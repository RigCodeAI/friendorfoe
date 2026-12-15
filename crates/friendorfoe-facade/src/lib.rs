//! A flat front door to [`friendorfoe`].
//!
//! The core library is built for hosts written in Rust: it borrows request
//! data, hands back a lease tied to the engine's lifetime, and asks the host
//! for a `CryptoProvider`. That is awkward from another language. This crate
//! wraps it in owned data and two calls, with cryptography built in:
//!
//! ```
//! use friendorfoe_facade::{Detector, Options, Request};
//!
//! # let policy = friendorfoe_facade::seal_policy(r#"{"policy_name":"demo"}"#, None).unwrap();
//! let detector = Detector::from_policy_json(&policy, Options::default()).unwrap();
//!
//! let mut request = Request::new("GET", "/api/search");
//! request.query = vec![("q".into(), "1' OR '1'='1".into())];
//! let check = detector.check_request(request);
//!
//! match &check.blocking {
//!     Some(finding) => println!("refuse: {}", finding.reason),
//!     None => {
//!         // Forward the request, then show the engine the response.
//!         let response = check.check_response(200, br#"{"ok":true}"#);
//!         assert!(response.blocking.is_none());
//!     }
//! }
//! ```
//!
//! Language bindings are thin layers over this crate. Hosts that need custom
//! layers, their own clock or decoys, WebSocket frame inspection or mirrored
//! traffic should use [`friendorfoe::engine::Engine`] directly.

mod crypto;
pub mod shared;

use std::fmt;
use std::sync::Arc;

use friendorfoe::breadcrumb::SessionCanaryConfig;
use friendorfoe::crypto::{hex_lower, CryptoProvider};
use friendorfoe::engine::{self, Detail, Disposition, Engine, Layer, RequestContext, RequestView};
use friendorfoe::error::PolicyError;
use friendorfoe::json::{parse_json, JsonValue};
use friendorfoe::policy::{canonical_json_string, PolicyConfig};
use friendorfoe::sha256::sha256_hex;

pub use crate::crypto::StandardCrypto;
pub use friendorfoe::engine::Mode;
pub use friendorfoe::exchange::{Batch, ExchangeConfig, ExchangeError, Receipt};

/// Why a detector could not be built or a policy could not be sealed.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The policy bundle failed to parse or verify.
    Policy(PolicyError),
    /// An option was given a value the engine cannot use.
    InvalidOption(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(e) => write!(f, "{e}"),
            Self::InvalidOption(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Error {}

impl From<PolicyError> for Error {
    fn from(e: PolicyError) -> Self {
        Self::Policy(e)
    }
}

/// Settings for a [`Detector`]. The default enforces, and checks only the
/// policy's SHA-256 digest.
#[derive(Clone)]
pub struct Options {
    /// Whether findings block ([`Mode::Enforce`]) or are only reported.
    pub mode: Mode,
    /// When set, the policy's `hmac_sig` must verify under this secret.
    pub policy_hmac_secret: Option<String>,
    /// When set, the policy's `ed25519_sig` must verify under this 32-byte
    /// public key, given as 64 hex characters.
    pub policy_ed25519_public_key: Option<String>,
    /// Secret for HS256 bearer tokens. Without it, tokens are not trusted.
    pub jwt_secret: Option<Vec<u8>>,
    /// Key for per-session canaries. They are planted only when this is set
    /// and the policy enables `per_session_canaries`.
    pub session_canary_key: Option<Vec<u8>>,
    /// Prefix of per-session canary identifiers.
    pub session_canary_prefix: String,
    /// Key the deployment's login service signs step-up proofs with (HS256).
    /// Without it no proof verifies, so a step-up can be asked for but never
    /// satisfied. Keep it apart from [`Options::jwt_secret`] where you can;
    /// a proof must carry `fof_step_up: true` either way, so an access token
    /// signed with the same key is not a proof.
    pub step_up_secret: Option<Vec<u8>>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            mode: Mode::Enforce,
            policy_hmac_secret: None,
            policy_ed25519_public_key: None,
            jwt_secret: None,
            session_canary_key: None,
            session_canary_prefix: DEFAULT_SESSION_CANARY_PREFIX.to_string(),
            step_up_secret: None,
        }
    }
}

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let set = |present: bool| if present { "<set>" } else { "<unset>" };
        f.debug_struct("Options")
            .field("mode", &self.mode)
            .field(
                "policy_hmac_secret",
                &set(self.policy_hmac_secret.is_some()),
            )
            .field("policy_ed25519_public_key", &self.policy_ed25519_public_key)
            .field("jwt_secret", &set(self.jwt_secret.is_some()))
            .field(
                "session_canary_key",
                &set(self.session_canary_key.is_some()),
            )
            .field("session_canary_prefix", &self.session_canary_prefix)
            .field("step_up_secret", &set(self.step_up_secret.is_some()))
            .finish()
    }
}

/// Default prefix of per-session canary identifiers.
pub const DEFAULT_SESSION_CANARY_PREFIX: &str = "CANARY-SES-";

/// Shortest per-session canary key the facade accepts.
pub const MIN_SESSION_CANARY_KEY_LEN: usize = 16;

/// An inbound request, as owned data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    /// The path alone, without the query string.
    pub path: String,
    /// Decoded query parameters, in order. See [`Request::set_query_string`].
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The peer address the host trusts. Supply this for anonymous callers.
    /// Never use an untrusted forwarding header. With no identifying inputs
    /// only stateless checks apply (see [`RequestCheck::ephemeral_session`]).
    pub client_ip: String,
}

impl Request {
    pub fn new(method: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            path: path.into(),
            ..Self::default()
        }
    }

    /// Decode a raw query string (`a=1&b=two`, no leading `?`) into [`Request::query`].
    pub fn set_query_string(&mut self, raw: &str) {
        self.query = engine::parse_query_params(raw);
    }

    fn view(&self) -> RequestView<'_> {
        RequestView {
            method: &self.method,
            path: &self.path,
            query_params: &self.query,
            headers: &self.headers,
            body: &self.body,
            client_ip: &self.client_ip,
        }
    }
}

/// One value of a finding's evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetailValue {
    Text(String),
    Number(u64),
    List(Vec<String>),
}

/// What a host needs to ask a person to verify themselves and retry.
///
/// Show the person [`StepUp::action`], have the login service run a
/// user-verification ceremony, and retry the identical request with the proof
/// it signs in one of the policy's `identity_headers.step_up_proof` headers.
/// The proof is an HS256 token carrying `fof_step_up: true`, `sub` (the
/// caller's principal id), `iat` and `exp` no more than
/// [`StepUp::max_age_seconds`] apart, an `acr` from [`StepUp::acr_values`]
/// when any are listed, and `fof_challenge` set to [`StepUp::challenge`] when
/// there is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepUp {
    /// Id the proof must name in `fof_challenge`. It stands for this one
    /// action and works once. `None` when any valid proof will do.
    pub challenge: Option<String>,
    /// The action being approved, as `METHOD /path`.
    pub action: String,
    /// The `acr` values the proof may carry; empty accepts any.
    pub acr_values: Vec<String>,
    /// Longest the proof may live, in seconds, and how long the challenge
    /// stays answerable.
    pub max_age_seconds: u64,
}

/// One detection result, with every field as plain data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The layer that fired, in snake case: `invariant`, `egress`,
    /// `static_canary`, … A host-supplied layer reads `custom:<id>`.
    pub layer: String,
    /// What the engine recommends: `deny`, `divert`, `conflict` or `step_up`.
    ///
    /// `step_up` is not a refusal: the request is held until the person
    /// proves they are present (see [`Finding::step_up`]). A host that treats
    /// every blocking finding alike still fails closed, since the request is
    /// not forwarded, but the person is never offered the prompt. A
    /// disposition this crate does not know is reported as `deny`.
    pub disposition: String,
    /// Stable label for what was seen, such as `resource_scope_violation`.
    pub reason: String,
    pub cwe: Option<String>,
    /// The session's score after this finding (0 when not enforced).
    pub score: i32,
    /// Layer-specific evidence as `(name, value)` pairs. Often empty.
    pub detail: Vec<(String, DetailValue)>,
    /// Set on a `step_up` finding, and on the `step_up_unavailable` deny a
    /// caller gets when it cannot be prompted (there with no challenge, and
    /// only to say what was wanted: a deny is still a deny).
    pub step_up: Option<StepUp>,
}

impl Finding {
    fn from_engine(finding: engine::Finding) -> Self {
        Self {
            layer: layer_name(finding.layer),
            disposition: disposition_name(finding.disposition).to_string(),
            reason: finding.reason,
            cwe: finding.cwe,
            score: finding.score,
            step_up: step_up_of(&finding.detail),
            detail: flatten_detail(finding.detail),
        }
    }
}

fn layer_name(layer: Layer) -> String {
    let name = match layer {
        Layer::Custom(id) => return format!("custom:{id}"),
        Layer::Invariant => "invariant",
        Layer::SessionCanary => "session_canary",
        Layer::StaticCanary => "static_canary",
        Layer::JwtCapability => "jwt_capability",
        Layer::JwtCallBudget => "jwt_call_budget",
        Layer::StickyShunt => "sticky_shunt",
        Layer::Workflow => "workflow",
        Layer::RouteTransition => "route_transition",
        Layer::Ownership => "ownership",
        Layer::Grpc => "grpc",
        Layer::Race => "race",
        Layer::Egress => "egress",
        Layer::Envelope => "envelope",
        Layer::Prospective => "prospective",
        Layer::Campaign => "campaign",
        Layer::Coordination => "coordination",
        Layer::Consumption => "consumption",
        Layer::Task => "task",
        Layer::Action => "action",
        Layer::Catalog => "catalog",
        Layer::Adaptive => "adaptive",
        Layer::SessionChange => "session_change",
        Layer::WebSocket => "websocket",
        Layer::StepUp => "step_up",
        _ => "unknown",
    };
    name.to_string()
}

fn disposition_name(disposition: Disposition) -> &'static str {
    match disposition {
        Disposition::Deny => "deny",
        Disposition::Divert => "divert",
        Disposition::Conflict => "conflict",
        Disposition::StepUp => "step_up",
        // A disposition added to the library after this crate was written.
        // Refusing is the only safe reading of an answer nobody understands.
        _ => "deny",
    }
}

fn flatten_detail(detail: Detail) -> Vec<(String, DetailValue)> {
    use DetailValue::{List, Number, Text};
    let pairs: Vec<(&str, DetailValue)> = match detail {
        Detail::Canary { id } => vec![("canary_id", Text(id))],
        Detail::Workflow { missing } => vec![("missing", List(missing))],
        Detail::Transition { from, allowed } => {
            vec![("from", Text(from)), ("allowed", List(allowed))]
        }
        Detail::Ownership { owner } => vec![("owner", Text(owner))],
        Detail::CallBudget { max_calls, used } => vec![
            ("max_calls", Number(max_calls as u64)),
            ("used", Number(used as u64)),
        ],
        Detail::SessionChange {
            baseline_reads,
            known_resources,
            new_resources,
        } => vec![
            ("baseline_reads", Number(baseline_reads as u64)),
            ("known_resources", Number(known_resources as u64)),
            ("new_resources", Number(new_resources as u64)),
        ],
        Detail::Adaptive { usage, projected } => {
            let mut fields = vec![
                ("workload", Text(usage.workload)),
                ("metric", Text(usage.metric.into())),
                ("window_seconds", Number(usage.window_seconds)),
                ("windows", Number(usage.windows as u64)),
                ("current", Number(usage.current)),
                ("median", Number(usage.median)),
                ("mad", Number(usage.mad)),
                ("projected", Number(projected)),
                ("limit", Number(usage.limit.unwrap_or_default())),
            ];
            if let Some(peer) = usage.peer {
                fields.push(("peer_mode", Text(peer.mode.as_str().into())));
                fields.push(("peer_count", Number(peer.count as u64)));
                fields.push(("min_peers", Number(peer.minimum as u64)));
                for (name, value) in [
                    ("personal_limit", peer.personal_limit),
                    ("peer_median", peer.median),
                    ("peer_mad", peer.mad),
                    ("peer_limit", peer.limit),
                ] {
                    if let Some(n) = value {
                        fields.push((name, Number(n)));
                    }
                }
            }
            fields
        }
        Detail::Consumption {
            budget,
            window_seconds,
            projected,
            limit,
        } => vec![
            ("budget", Text(budget)),
            ("window_seconds", Number(window_seconds)),
            ("projected", Number(projected)),
            ("limit", Number(limit)),
        ],
        Detail::Campaign {
            principals,
            min_shared_resources,
            window_seconds,
        } => vec![
            ("principals", Number(principals as u64)),
            ("min_shared_resources", Number(min_shared_resources as u64)),
            ("window_seconds", Number(window_seconds)),
        ],
        Detail::Coordination {
            principals,
            resources,
            limit,
            window_seconds,
        } => vec![
            ("principals", Number(principals as u64)),
            ("resources", Number(resources as u64)),
            ("limit", Number(limit as u64)),
            ("window_seconds", Number(window_seconds)),
        ],
        Detail::Payload { sample } => vec![("sample", Text(sample))],
        Detail::Race { actor } => vec![("actor", Text(actor))],
        Detail::StepUp {
            threshold,
            ttl_seconds,
            challenge,
            action,
            acr_values,
            max_age_seconds,
        } => {
            let mut pairs = vec![
                ("threshold", Number(threshold.max(0) as u64)),
                ("ttl_seconds", Number(ttl_seconds)),
                ("action", Text(action)),
                ("acr_values", List(acr_values)),
                ("max_age_seconds", Number(max_age_seconds)),
            ];
            pairs.extend(challenge.map(|id| ("challenge", Text(id))));
            pairs
        }
        _ => Vec::new(),
    };
    pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

fn step_up_of(detail: &Detail) -> Option<StepUp> {
    match detail {
        Detail::StepUp {
            challenge,
            action,
            acr_values,
            max_age_seconds,
            ..
        } => Some(StepUp {
            challenge: challenge.clone(),
            action: action.clone(),
            acr_values: acr_values.clone(),
            max_age_seconds: *max_age_seconds,
        }),
        _ => None,
    }
}

fn flatten(findings: Vec<engine::Finding>) -> Vec<Finding> {
    findings.into_iter().map(Finding::from_engine).collect()
}

struct Inner {
    engine: Engine,
    jwt_secret: Option<Vec<u8>>,
    mode: Mode,
    policy_hmac_secret: Option<String>,
    policy_ed25519_public_key: Option<String>,
}

/// A detection engine with its policy, keys and mode fixed at construction.
///
/// Cheap to clone and safe to share between threads; every clone sees the
/// same sessions.
#[derive(Clone)]
pub struct Detector {
    inner: Arc<Inner>,
}

impl fmt::Debug for Detector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Detector")
            .field("mode", &self.inner.mode)
            .finish_non_exhaustive()
    }
}

impl Detector {
    /// Load and verify a policy bundle, then build a detector for it.
    pub fn from_policy_json(policy_json: &str, options: Options) -> Result<Self, Error> {
        let policy = PolicyConfig::from_json_str_with_keys(
            policy_json,
            options.policy_hmac_secret.as_deref(),
            options.policy_ed25519_public_key.as_deref(),
            &StandardCrypto,
        )?;
        let mut engine = Engine::new(policy, Arc::new(StandardCrypto));

        if let Some(key) = options.session_canary_key {
            if key.len() < MIN_SESSION_CANARY_KEY_LEN {
                return Err(Error::InvalidOption(format!(
                    "session_canary_key must be at least {MIN_SESSION_CANARY_KEY_LEN} bytes"
                )));
            }
            if options.session_canary_prefix.is_empty() {
                return Err(Error::InvalidOption(
                    "session_canary_prefix must not be empty".to_string(),
                ));
            }
            engine.enable_session_canaries(SessionCanaryConfig::new(
                key,
                options.session_canary_prefix,
            ));
        }

        if let Some(secret) = options.step_up_secret {
            if secret.is_empty() {
                return Err(Error::InvalidOption(
                    "step_up_secret must not be empty".to_string(),
                ));
            }
            engine.set_step_up_secret(&secret);
        }

        Ok(Self {
            inner: Arc::new(Inner {
                engine,
                jwt_secret: options.jwt_secret,
                mode: options.mode,
                policy_hmac_secret: options.policy_hmac_secret,
                policy_ed25519_public_key: options.policy_ed25519_public_key,
            }),
        })
    }

    /// Configure a fresh detector before cloning it or screening traffic.
    pub fn enable_exchange(&mut self, config: ExchangeConfig) -> Result<(), ExchangeError> {
        Arc::get_mut(&mut self.inner)
            .ok_or(ExchangeError::InvalidConfig)?
            .engine
            .enable_exchange(config)
    }

    pub fn drain_exchange(&self) -> Result<Batch, ExchangeError> {
        self.inner.engine.drain_exchange()
    }

    pub fn apply_exchange(&self, frame: &[u8]) -> Result<Receipt, ExchangeError> {
        self.inner.engine.apply_exchange(frame, self.inner.mode)
    }

    pub fn mode(&self) -> Mode {
        self.inner.mode
    }

    /// Name of the active policy.
    pub fn policy_name(&self) -> String {
        self.inner.engine.policy().policy_name.clone()
    }

    /// SHA-256 digest of the active policy, as lowercase hex.
    pub fn policy_sha256(&self) -> String {
        self.inner.engine.policy().sha256().to_string()
    }

    /// Swap in a new policy, verified with the keys the detector was built
    /// with. Sessions, scores and ownership carry over. On error the old
    /// policy stays active.
    pub fn replace_policy(&self, policy_json: &str) -> Result<(), Error> {
        let policy = PolicyConfig::from_json_str_with_keys(
            policy_json,
            self.inner.policy_hmac_secret.as_deref(),
            self.inner.policy_ed25519_public_key.as_deref(),
            &StandardCrypto,
        )?;
        self.inner.engine.replace_policy(policy);
        Ok(())
    }

    /// Current score contributions for a session returned by check_request.
    pub fn session_evidence(&self, session: &str) -> friendorfoe::shunt::EvidenceScore {
        self.inner.engine.session_evidence(session, self.inner.mode)
    }

    /// Current adaptive usage and learned limits for this detector's mode.
    pub fn adaptive_usage(
        &self,
        principal_id: &str,
        scope: &str,
    ) -> Vec<friendorfoe::adaptive::AdaptiveUsage> {
        self.inner
            .engine
            .adaptive_usage(principal_id, scope, self.inner.mode)
    }

    /// Aggregate admitted responses for one principal and their peers.
    pub fn response_usage(
        &self,
        principal_id: &str,
        scope: &str,
    ) -> Vec<friendorfoe::consumption::ResponseUsage> {
        self.inner
            .engine
            .response_usage(principal_id, scope, self.inner.mode)
    }

    /// Identify the caller and run every request-side layer.
    ///
    /// If [`RequestCheck::blocking`] is set, do not forward the request:
    /// refuse it, or, when the finding's disposition is `step_up`, ask the
    /// person to verify themselves and have the client retry with the proof
    /// (see [`StepUp`]). Otherwise forward it and pass the upstream response
    /// to [`RequestCheck::check_response`].
    pub fn check_request(&self, request: Request) -> RequestCheck {
        let engine = &self.inner.engine;
        let view = request.view();
        let mut ctx = engine.begin(&view, self.inner.jwt_secret.as_deref(), self.inner.mode);

        let screening = engine.screen(&ctx, &view);
        let mut observed = flatten(screening.shadow);
        let mut blocking = screening.blocking.map(Finding::from_engine);
        let mut serial_key = None;

        if blocking.is_none() {
            let guarding = engine.guard(&mut ctx, &view);
            observed.extend(flatten(guarding.shadow));
            blocking = guarding.blocking.map(Finding::from_engine);
            serial_key = guarding.lease.map(engine::SerialLease::detach);
        }

        RequestCheck {
            blocking,
            observed,
            principal_id: ctx.principal_id().map(str::to_string),
            actor_class: ctx.actor_class.clone(),
            session: ctx.session_hash.as_str().to_string(),
            ephemeral_session: ctx.ephemeral_session,
            pending: Some(Pending {
                inner: Arc::clone(&self.inner),
                ctx,
                request,
                serial_key,
            }),
        }
    }
}

/// What the response check needs from the request check.
struct Pending {
    inner: Arc<Inner>,
    ctx: RequestContext,
    request: Request,
    serial_key: Option<String>,
}

impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(key) = self.serial_key.take() {
            self.inner.engine.release_serial_key(&key);
        }
    }
}

/// Result of [`Detector::check_request`].
///
/// On a route the policy serializes, an allowed request holds that route for
/// its caller until this value is dropped or passed to
/// [`RequestCheck::check_response`], so keep it alive across the upstream call.
#[must_use = "a blocking finding is lost if the check is ignored"]
pub struct RequestCheck {
    /// The finding that stops this request, or holds it for a step-up.
    /// Always `None` when observing.
    pub blocking: Option<Finding>,
    /// Findings that would have blocked had the detector been enforcing.
    pub observed: Vec<Finding>,
    /// The policy principal the caller authenticated as, if any.
    pub principal_id: Option<String>,
    /// `human`, `agent` or another class the token or policy declares.
    pub actor_class: String,
    /// Opaque identifier the engine tracks this caller's session under.
    pub session: String,
    /// True when no identity inputs were supplied. The session identifier
    /// then identifies only this exchange and cannot build up history.
    pub ephemeral_session: bool,
    pending: Option<Pending>,
}

impl fmt::Debug for RequestCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestCheck")
            .field("blocking", &self.blocking)
            .field("observed", &self.observed)
            .field("principal_id", &self.principal_id)
            .field("actor_class", &self.actor_class)
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

impl RequestCheck {
    /// True when the request may be forwarded.
    pub fn allowed(&self) -> bool {
        self.blocking.is_none()
    }

    /// True once the response has been checked or the check was released.
    pub fn is_finished(&self) -> bool {
        self.pending.is_none()
    }

    /// Show the engine the upstream response: it learns ownership, checks
    /// what is leaving, plants decoys and scores the session. Returns `None`
    /// if this check is already finished.
    pub fn finish(&mut self, status: u16, body: &[u8]) -> Option<ResponseCheck> {
        self.finish_with_size(status, body, body.len() as u64)
    }

    /// As [`Self::finish`] with the upstream body size from a trusted host.
    pub fn finish_with_size(
        &mut self,
        status: u16,
        body: &[u8],
        total_bytes: u64,
    ) -> Option<ResponseCheck> {
        let pending = self.pending.take()?;
        let view = pending.request.view();
        let evaluation = pending.inner.engine.evaluate_response_with_size(
            &pending.ctx,
            &view,
            status,
            body,
            total_bytes,
        );
        Some(ResponseCheck {
            blocking: evaluation.blocking.map(Finding::from_engine),
            observed: flatten(evaluation.shadow),
            body: evaluation.rewritten_body,
            canaries_planted: evaluation
                .injections
                .into_iter()
                .map(|injection| injection.canary_id)
                .collect(),
            session_score: evaluation.response_score,
        })
    }

    /// As [`RequestCheck::finish`], consuming the check.
    pub fn check_response(mut self, status: u16, body: &[u8]) -> ResponseCheck {
        self.finish(status, body)
            .expect("a check that has not been consumed is unfinished")
    }

    /// Give up the check without a response, releasing any serialized route.
    /// Dropping the check does the same.
    pub fn release(&mut self) {
        self.pending = None;
    }
}

/// Result of checking an upstream response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[must_use = "a blocking finding or rewritten body is lost if the check is ignored"]
pub struct ResponseCheck {
    /// Set when the response must not reach the caller.
    pub blocking: Option<Finding>,
    /// Findings that would have blocked had the detector been enforcing.
    pub observed: Vec<Finding>,
    /// Send this instead of the upstream body when set: a decoy was added.
    pub body: Option<Vec<u8>>,
    /// Identifiers of the decoys added to [`ResponseCheck::body`].
    pub canaries_planted: Vec<String>,
    /// The session's score after this response. `None` when observing.
    pub session_score: Option<i32>,
}

impl ResponseCheck {
    /// True when the response may be sent to the caller.
    pub fn allowed(&self) -> bool {
        self.blocking.is_none()
    }
}

/// Compute a policy's `sha256` digest and, given a secret, its `hmac_sig`,
/// and return the bundle with both filled in.
///
/// Policies are rejected unless their digest matches, so run this after
/// writing or editing one. Any existing digest and signatures are discarded.
/// Sealing vouches for nothing by itself: sign with a secret kept away from
/// the hosts that load the policy, and have them verify it.
pub fn seal_policy(policy_json: &str, hmac_secret: Option<&str>) -> Result<String, Error> {
    let root = parse_json(policy_json).map_err(PolicyError::InvalidJson)?;
    let entries = root
        .as_object()
        .ok_or_else(|| PolicyError::Invalid("policy root must be a JSON object".to_string()))?;

    let mut sealed: Vec<(String, JsonValue)> = entries
        .iter()
        .filter(|(key, _)| !matches!(key.as_str(), "sha256" | "hmac_sig" | "ed25519_sig"))
        .cloned()
        .collect();
    let canonical = canonical_json_string(&JsonValue::Object(sealed.clone()));

    sealed.push((
        "sha256".to_string(),
        JsonValue::String(sha256_hex(canonical.as_bytes())),
    ));
    if let Some(secret) = hmac_secret {
        let mac = StandardCrypto.hmac_sha256(secret.as_bytes(), canonical.as_bytes());
        sealed.push(("hmac_sig".to_string(), JsonValue::String(hex_lower(&mac))));
    }
    let bundle = JsonValue::Object(sealed).to_json_string();
    // Reject authoring errors before returning a digest or signature.
    PolicyConfig::from_json_str_with_secret(&bundle, hmac_secret, &StandardCrypto)?;
    Ok(bundle)
}
