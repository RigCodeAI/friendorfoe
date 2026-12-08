//! I/O-free detection engine: the ordered good-actor / bad-actor pipeline.
//!
//! The engine owns every piece of detection state (policy, caller-supplied layers,
//! behavioural scorer, canary tracker, ownership cache, baseline learner and the
//! in-process serialization set) and turns a request, and later its response,
//! into [`Finding`]s. It never touches a socket, a log, the environment or
//! the filesystem, and it reads time only from its [`Clock`].
//!
//! The caller (an inline proxy, a middleware, a passive tap) decides what a finding means on the wire:
//! which status to return, whether to divert to a decoy, what to write to its
//! ledger and which counters to bump.
//!
//! Evaluation runs in stages so a caller can interleave its own steps:
//!
//! 1. [`Engine::begin`] authenticates the caller and binds a session.
//! 2. [`Engine::screen`] runs the content, identity and behaviour layers.
//! 3. [`Engine::guard`] runs the stateful business-logic guards and hands back a
//!    [`SerialLease`] when the route is serialized.
//! 4. [`Engine::evaluate_response`] runs the egress gate, canary injection and
//!    response-side behavioural scoring. [`Engine::evaluate_mirror`] replaces it
//!    for passive taps that never forward the request.
//!
//! Locks are poison-tolerant: if a host thread panics while the engine holds a
//! lock, later requests keep being evaluated against the state as it was left,
//! rather than every one of them panicking in turn.
//!
//! In [`Mode::Observe`] nothing is blocked and no session is penalised:
//! every finding is reported in the `shadow` list instead.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::baseline::{estimate_response_rows, BaselineLearner, Exchange, ShadowVerdictKind};
use crate::breadcrumb::{
    self, DecoyFactory, MirrorDecoys, SessionCanaryConfig, SessionCanaryTracker,
    DEFAULT_MAX_SESSION_CANARIES,
};
use crate::clock::{Clock, SharedClock, SystemClock};
use crate::crypto::CryptoProvider;
use crate::grpc_ws;
use crate::invariants::{
    check_egress_gate_with_policy, check_jwt_capabilities, check_request_invariants_with_policy,
    form_url_decode, get_header_ci, Action, InvariantResult,
};
use crate::json::{parse_json, JsonValue};
use crate::jwt::JwtClaims;
use crate::policy::{PolicyConfig, PolicyPrincipal};
use crate::sha256::sha256_hex;
use crate::shunt::{
    compute_bound_session_hash, verified_identity_key, BehavioralScorer, Caller, SessionHash,
    SessionReview, TrafficStep,
};

pub const MAX_OWNED_RESOURCES: usize = 10_000;

/// Which layer of the pipeline produced a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Layer {
    /// A caller-supplied [`CustomLayer`], identified by its [`CustomLayer::id`].
    Custom(&'static str),
    Invariant,
    SessionCanary,
    StaticCanary,
    JwtCapability,
    JwtCallBudget,
    StickyShunt,
    Workflow,
    RouteTransition,
    Ownership,
    Grpc,
    Race,
    Egress,
    Envelope,
    WebSocket,
}

/// A set of [`Layer`]s, used to run only part of the screening pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layers(u32);

impl Layers {
    pub const ALL: Layers = Layers(u32::MAX);

    pub const fn none() -> Self {
        Layers(0)
    }

    /// All caller-supplied layers, whatever their ids.
    pub const CUSTOM: Layers = Layers(1);

    pub const fn with(self, layer: Layer) -> Self {
        Layers(self.0 | layer.bit())
    }

    pub const fn without(self, layer: Layer) -> Self {
        Layers(self.0 & !layer.bit())
    }

    pub const fn contains(self, layer: Layer) -> bool {
        self.0 & layer.bit() != 0
    }
}

impl Layer {
    /// Bit this layer occupies in a [`Layers`] set. Custom layers share one bit.
    const fn bit(self) -> u32 {
        1 << match self {
            Layer::Custom(_) => 0,
            Layer::Invariant => 1,
            Layer::SessionCanary => 2,
            Layer::StaticCanary => 3,
            Layer::JwtCapability => 4,
            Layer::JwtCallBudget => 5,
            Layer::StickyShunt => 6,
            Layer::Workflow => 7,
            Layer::RouteTransition => 8,
            Layer::Ownership => 9,
            Layer::Grpc => 10,
            Layer::Race => 11,
            Layer::Egress => 12,
            Layer::Envelope => 13,
            Layer::WebSocket => 14,
        }
    }
}

/// Whether the engine acts on what it finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Evaluate every layer but block nothing and penalise no session.
    Observe,
    /// Block, divert and score sessions.
    Enforce,
}

/// What a [`CustomLayer`] wants done with a request it objects to.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct CustomVerdict {
    /// [`Disposition::Deny`] or [`Disposition::Divert`].
    pub disposition: Disposition,
    pub reason: String,
    pub cwe: Option<String>,
    /// Added to the session's behavioural score when enforcing.
    pub score_delta: i32,
}

/// A screening layer supplied by the caller. Custom layers run before the
/// built-in ones, in the order they were added, and must not perform I/O.
pub trait CustomLayer: Send + Sync {
    /// Stable identifier reported as [`Layer::Custom`].
    fn id(&self) -> &'static str;

    /// Return a verdict to object to the request, or `None` to let it pass.
    fn evaluate(&self, ctx: &RequestContext, req: &RequestView<'_>) -> Option<CustomVerdict>;
}

/// What the engine recommends the caller do with the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Disposition {
    /// Refuse the request outright.
    Deny,
    /// Treat the session as hostile and divert it (the proxy sends it to the twin).
    Divert,
    /// Refuse because an identical mutation by the same actor is still in flight.
    Conflict,
}

/// Layer-specific evidence attached to a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Detail {
    None,
    Canary {
        id: String,
    },
    Workflow {
        missing: Vec<String>,
    },
    Transition {
        from: String,
        allowed: Vec<String>,
    },
    Ownership {
        owner: String,
    },
    CallBudget {
        max_calls: usize,
        used: usize,
    },
    /// Offending excerpt from a gRPC message or WebSocket frame.
    Payload {
        sample: String,
    },
    Race {
        actor: String,
    },
}

/// One detection result.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct Finding {
    pub layer: Layer,
    pub disposition: Disposition,
    pub reason: String,
    /// CWE as reported by the layer. `None` only when a virtual-patch rule or
    /// invariant did not name one; the caller applies its own default.
    pub cwe: Option<String>,
    /// Session score after this finding was applied (0 when not enforced).
    pub score: i32,
    pub detail: Detail,
}

impl Finding {
    fn new(layer: Layer, disposition: Disposition, reason: &str, cwe: Option<&str>) -> Self {
        Self {
            layer,
            disposition,
            reason: reason.to_string(),
            cwe: cwe.map(|c| c.to_string()),
            score: 0,
            detail: Detail::None,
        }
    }

    /// How this finding is classified when it is only observed, not enforced.
    pub fn shadow_kind(&self) -> ShadowVerdictKind {
        match (self.layer, self.disposition) {
            (Layer::Custom(_), _) => ShadowVerdictKind::CustomRule,
            (Layer::Egress, _) => ShadowVerdictKind::EgressBlock,
            (_, Disposition::Divert) => ShadowVerdictKind::Shunt,
            (_, _) => ShadowVerdictKind::Block,
        }
    }

    /// True for the tripwires that fire on otherwise valid, authenticated traffic.
    pub fn is_valid_cred_anomaly(&self) -> bool {
        matches!(
            self.layer,
            Layer::SessionCanary | Layer::StaticCanary | Layer::Workflow | Layer::RouteTransition
        )
    }
}

/// Borrowed view of an inbound request. Nothing here is specific to a transport.
#[derive(Debug, Clone, Copy)]
pub struct RequestView<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query_params: &'a [(String, String)],
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
    pub client_ip: &'a str,
}

/// Who is calling and under which session, resolved once per request.
#[derive(Debug, Clone)]
#[must_use]
pub struct RequestContext {
    pub body_json: Option<JsonValue>,
    pub principal: Option<PolicyPrincipal>,
    pub jwt_claims: Option<JwtClaims>,
    /// `"human"`, `"agent"` or `"telemetry"`.
    pub actor_class: String,
    pub cert_header: Option<String>,
    pub session_hash: SessionHash,
    /// CWE implied by the route alone, used when a layer has no better answer.
    pub inferred_cwe_default: &'static str,
    pub mode: Mode,
    inv_result: InvariantResult,
    ownership_match: Option<(String, Option<String>)>,
}

impl RequestContext {
    pub fn enforcing(&self) -> bool {
        self.mode == Mode::Enforce
    }

    pub fn is_verified_friendly(&self) -> bool {
        self.principal.is_some()
    }

    pub fn principal_id(&self) -> Option<&str> {
        self.principal.as_ref().map(|p| p.principal_id.as_str())
    }

    pub fn principal_scope(&self) -> Option<&str> {
        self.principal.as_ref().map(|p| p.scope.as_str())
    }

    pub fn principal_role(&self) -> &str {
        self.principal
            .as_ref()
            .map(|p| p.role.as_str())
            .unwrap_or("")
    }

    /// Role used by the baseline learner: the principal's role, else its actor class.
    pub fn baseline_role(&self) -> Option<&str> {
        self.principal.as_ref().map(|p| {
            if !p.role.trim().is_empty() {
                p.role.as_str()
            } else {
                self.actor_class.as_str()
            }
        })
    }

    /// Identity a serialized mutation is attributed to.
    pub fn actor_key(&self) -> &str {
        self.principal_id().unwrap_or(&self.session_hash)
    }
}

/// Result of [`Engine::screen`].
#[derive(Debug, Default)]
#[must_use = "a blocking finding is lost if the screening is ignored"]
pub struct Screening {
    /// Findings that would have fired had the engine been enforcing.
    pub shadow: Vec<Finding>,
    /// The finding that stops this request. Always `None` when not enforcing.
    pub blocking: Option<Finding>,
}

/// Result of [`Engine::guard`].
#[derive(Debug, Default)]
#[must_use = "dropping this releases the serialization lease and discards any blocking finding"]
pub struct Guarding<'e> {
    pub shadow: Vec<Finding>,
    pub blocking: Option<Finding>,
    /// Held for the lifetime of a serialized mutation; dropping it releases the route.
    pub lease: Option<SerialLease<'e>>,
}

/// RAII claim on a `(actor, route)` pair for race-condition serialization.
#[derive(Debug)]
#[must_use = "the route is only serialized while the lease is alive"]
pub struct SerialLease<'e> {
    engine: &'e Engine,
    key: String,
}

impl SerialLease<'_> {
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Give up the RAII guard but keep the route held, returning its key.
    ///
    /// For hosts that cannot keep a borrow of the engine alive across the
    /// upstream call (a language binding, a callback API). The caller must
    /// pass the key to [`Engine::release_serial_key`] when the mutation ends.
    #[must_use = "the route stays held until the key is released"]
    pub fn detach(mut self) -> String {
        let key = std::mem::take(&mut self.key);
        // Nothing is left to release: skip the destructor.
        std::mem::forget(self);
        key
    }
}

impl Drop for SerialLease<'_> {
    fn drop(&mut self) {
        self.engine
            .inflight_mutations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
    }
}

/// Result of [`Engine::screen_upgrade`].
#[derive(Debug)]
#[must_use = "a blocking finding is lost if the screening is ignored"]
pub struct UpgradeScreening {
    pub session_hash: SessionHash,
    /// Set when the upgrade must be refused.
    pub blocking: Option<Finding>,
    /// Inspector for the client-to-server frames of this connection.
    pub frames: WsSession,
}

/// Per-connection inspection of client-to-server WebSocket frames.
#[derive(Debug)]
pub struct WsSession {
    inspector: grpc_ws::WsMessageInspector,
    immutable_fields: Vec<String>,
}

impl WsSession {
    fn new(immutable_fields: Vec<String>) -> Self {
        Self {
            inspector: grpc_ws::WsMessageInspector::new(),
            immutable_fields,
        }
    }

    /// Feed one client frame. A finding means the connection must be closed.
    pub fn inspect(&mut self, frame: &grpc_ws::WsFrame) -> Option<Finding> {
        let violation = self
            .inspector
            .inspect_frame(frame, &self.immutable_fields)?;
        let mut finding = Finding::new(
            Layer::WebSocket,
            Disposition::Deny,
            &violation.reason,
            Some(violation.cwe),
        );
        finding.detail = Detail::Payload {
            sample: violation.sample,
        };
        Some(finding)
    }
}

/// Outcome of scoring valid-credential traffic against a behavioural envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct EnvelopeOutcome {
    /// Comma-joined names of the signals that fired.
    pub signals: String,
    pub score: i32,
    pub shunted: bool,
    pub would_shunt: bool,
}

/// A decoy record the engine added to a response body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryInjection {
    pub per_session: bool,
    pub canary_id: String,
}

/// Result of [`Engine::evaluate_mirror`].
#[derive(Debug, Default)]
#[must_use]
pub struct MirrorEvaluation {
    pub shadow: Vec<Finding>,
    pub envelope: Option<EnvelopeOutcome>,
}

/// Result of [`Engine::evaluate_response`].
#[derive(Debug, Default)]
#[must_use = "a blocking finding or rewritten body is lost if the evaluation is ignored"]
pub struct ResponseEvaluation {
    /// `(route_prefix, resource_id)` pairs newly bound to the calling principal.
    pub newly_owned: Vec<(String, String)>,
    pub shadow: Vec<Finding>,
    /// Set when the egress gate stops the response. Nothing after it is evaluated.
    pub blocking: Option<Finding>,
    pub injections: Vec<CanaryInjection>,
    /// Replacement body when a decoy was injected.
    pub rewritten_body: Option<Vec<u8>>,
    /// Session score after response-side scoring. `None` when not enforcing.
    pub response_score: Option<i32>,
    pub envelope: Option<EnvelopeOutcome>,
}

/// Bounded dynamic BOLA/IDOR ownership cache mapping `(route_prefix, resource_id) -> owner_principal`.
#[derive(Debug, Default)]
pub struct OwnershipTracker {
    owners: HashMap<(String, String), String>,
    insertion_order: VecDeque<(String, String)>,
}

impl OwnershipTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn owner_of(&self, prefix: &str, resource_id: &str) -> Option<&str> {
        self.owners
            .get(&(prefix.to_string(), resource_id.to_string()))
            .map(|s| s.as_str())
    }

    pub fn bind_if_unowned(&mut self, prefix: &str, resource_id: &str, owner: &str) {
        if resource_id.is_empty() || owner.is_empty() {
            return;
        }
        let key = (prefix.to_string(), resource_id.to_string());
        if self.owners.contains_key(&key) {
            return;
        }
        if self.owners.len() >= MAX_OWNED_RESOURCES {
            if let Some(oldest) = self.insertion_order.pop_front() {
                self.owners.remove(&oldest);
            }
        }
        self.owners.insert(key.clone(), owner.to_string());
        self.insertion_order.push_back(key);
    }

    pub fn len(&self) -> usize {
        self.owners.len()
    }

    pub fn is_empty(&self) -> bool {
        self.owners.is_empty()
    }
}

/// Extract resource IDs (`id`, `order_id`, `resource_id`) from a 2xx JSON object or collection response.
pub fn extract_resource_ids(val: &JsonValue) -> Vec<String> {
    let mut out = Vec::new();
    fn pull_id(obj: &JsonValue, out: &mut Vec<String>) {
        for key in ["id", "order_id", "resource_id", "ticket_id"] {
            if let Some(id_str) = obj.get(key).and_then(|v| v.to_param_string()) {
                if !id_str.is_empty() && !id_str.contains('/') {
                    out.push(id_str);
                    return;
                }
            }
        }
    }
    match val {
        JsonValue::Object(_) => {
            pull_id(val, &mut out);
            for coll in ["orders", "items", "data", "records", "results"] {
                if let Some(arr) = val.get(coll).and_then(|v| v.as_array()) {
                    for item in arr {
                        pull_id(item, &mut out);
                    }
                }
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                pull_id(item, &mut out);
            }
        }
        _ => {}
    }
    out
}

/// CWE implied by the shape of a route when no layer names one.
pub fn infer_cwe_from_route(
    policy: &PolicyConfig,
    path: &str,
    fallback: &'static str,
) -> &'static str {
    let norm = path.trim_end_matches('/');
    if policy.is_command_route(norm) {
        "CWE-78"
    } else if policy.extract_scoped_resource(norm).is_some() {
        "CWE-732"
    } else if norm.ends_with("/search") {
        "CWE-89"
    } else {
        fallback
    }
}

/// Decode a raw query string or form body into ordered key/value pairs.
pub fn parse_query_params(raw_query: &str) -> Vec<(String, String)> {
    if raw_query.is_empty() {
        return Vec::new();
    }
    raw_query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (form_url_decode(k), form_url_decode(v)),
            None => (form_url_decode(pair), String::new()),
        })
        .collect()
}

/// Parse a request body as JSON, falling back to a form-encoded object.
fn parse_request_body(headers: &[(String, String)], body: &[u8]) -> Option<JsonValue> {
    if body.is_empty() {
        return None;
    }
    let s = String::from_utf8_lossy(body);
    if let Ok(parsed) = parse_json(&s) {
        return Some(parsed);
    }
    let is_form = get_header_ci(headers, "Content-Type")
        .map(|ct| {
            ct.to_ascii_lowercase()
                .contains("application/x-www-form-urlencoded")
        })
        .unwrap_or(false);
    if !is_form {
        return None;
    }
    let pairs = parse_query_params(s.trim());
    if pairs.is_empty() {
        None
    } else {
        Some(JsonValue::Object(
            pairs
                .into_iter()
                .map(|(k, v)| (k, JsonValue::String(v)))
                .collect(),
        ))
    }
}

/// The detection pipeline and all of its state.
pub struct Engine {
    policy: RwLock<PolicyConfig>,
    custom_layers: Vec<Arc<dyn CustomLayer>>,
    crypto: Arc<dyn CryptoProvider>,
    clock: SharedClock,
    scorer: Mutex<BehavioralScorer>,
    baseline: Mutex<BaselineLearner>,
    session_canaries: Mutex<SessionCanaryTracker>,
    session_canary_config: Option<SessionCanaryConfig>,
    decoys: Arc<dyn DecoyFactory>,
    ownership: Mutex<OwnershipTracker>,
    inflight_mutations: Mutex<HashSet<String>>,
}

/// A layer's detection, before the engine decides whether to enforce it.
struct Hit {
    finding: Finding,
    penalty: Penalty,
}

/// What enforcing a hit costs the session.
enum Penalty {
    /// Nothing further: the layer scored it already, or it carries no score.
    None,
    /// Record a behavioural signal, and optionally shunt the session.
    Signal { delta: i32, shunt: bool },
}

/// One built-in screening layer.
type ScreenStep = fn(&Engine, &RequestContext, &RequestView<'_>, Layers) -> Option<Hit>;

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine").finish_non_exhaustive()
    }
}

impl Engine {
    /// Build an engine for `policy` on the system clock. `crypto` verifies
    /// bearer-token signatures.
    pub fn new(policy: PolicyConfig, crypto: Arc<dyn CryptoProvider>) -> Self {
        Self::with_clock(policy, crypto, Arc::new(SystemClock))
    }

    /// Build an engine that reads time only from `clock`.
    pub fn with_clock(
        policy: PolicyConfig,
        crypto: Arc<dyn CryptoProvider>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let clock = SharedClock::new(clock);
        Self {
            policy: RwLock::new(policy),
            custom_layers: Vec::new(),
            crypto,
            scorer: Mutex::new(BehavioralScorer::with_clock(clock.clone())),
            baseline: Mutex::new(BaselineLearner::with_clock(clock.clone())),
            clock,
            session_canaries: Mutex::new(SessionCanaryTracker::new()),
            session_canary_config: None,
            decoys: Arc::new(MirrorDecoys),
            ownership: Mutex::new(OwnershipTracker::new()),
            inflight_mutations: Mutex::new(HashSet::new()),
        }
    }

    /// The active policy. Hold the guard briefly: replacing the policy waits on it.
    pub fn policy(&self) -> RwLockReadGuard<'_, PolicyConfig> {
        self.policy.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Mutable access to the active policy, for in-place adjustments.
    pub fn policy_mut(&self) -> RwLockWriteGuard<'_, PolicyConfig> {
        self.policy.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Swap in a new policy. Requests already past `begin` finish on the old one.
    pub fn replace_policy(&self, policy: PolicyConfig) {
        *self.policy_mut() = policy;
    }

    /// The behavioural scorer. Do not hold the guard across an engine call.
    pub fn scorer(&self) -> MutexGuard<'_, BehavioralScorer> {
        self.scorer.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The baseline learner. Do not hold the guard across an engine call.
    pub fn baseline(&self) -> MutexGuard<'_, BaselineLearner> {
        self.baseline.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Number of sessions that currently hold a per-session canary.
    pub fn tracked_session_canaries(&self) -> usize {
        self.session_canaries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Number of resources with a learned owner.
    pub fn tracked_owners(&self) -> usize {
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Record `owner` for a resource learned elsewhere (a replica, a backfill).
    /// An existing owner is never overwritten.
    pub fn bind_owner_if_unowned(&self, prefix: &str, resource_id: &str, owner: &str) {
        self.ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .bind_if_unowned(prefix, resource_id, owner);
    }

    /// Mark a serialization key as held on behalf of another node. Returns
    /// `false` if it is already held. Pair with [`Engine::release_serial_key`].
    #[must_use = "the key is not held when this returns false"]
    pub fn try_hold_serial_key(&self, key: &str) -> bool {
        self.inflight_mutations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.to_string())
    }

    /// Release a key taken with [`Engine::try_hold_serial_key`].
    pub fn release_serial_key(&self, key: &str) {
        self.inflight_mutations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
    }

    /// Supply the key and prefix for per-session canaries.
    ///
    /// Per-session canaries are planted only when the policy sets
    /// `per_session_canaries` **and** this has been called: without a key the
    /// identifiers would be predictable, so the engine plants none. Canaries
    /// already being tracked are forgotten.
    pub fn enable_session_canaries(&mut self, config: SessionCanaryConfig) {
        self.session_canaries = Mutex::new(SessionCanaryTracker::with_prefix(
            DEFAULT_MAX_SESSION_CANARIES,
            config.prefix(),
        ));
        self.session_canary_config = Some(config);
    }

    /// Replace the factory that builds decoy records. The default mirrors a
    /// neighbouring record from the same response.
    pub fn set_decoy_factory(&mut self, decoys: Arc<dyn DecoyFactory>) {
        self.decoys = decoys;
    }

    /// Add a caller-supplied layer. Layers run in the order they are added.
    pub fn add_layer(&mut self, layer: Arc<dyn CustomLayer>) {
        self.custom_layers.push(layer);
    }

    /// Record a finding as observed-only and add it to `out`.
    fn observe(&self, out: &mut Vec<Finding>, ctx: &RequestContext, finding: Finding) {
        self.baseline
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record_shadow_verdict(finding.shadow_kind(), ctx.is_verified_friendly());
        out.push(finding);
    }

    /// Return the per-session canary id found anywhere in the request, if any.
    pub fn session_canary_hit(
        &self,
        path: &str,
        query_params: &[(String, String)],
        body: &[u8],
    ) -> Option<String> {
        let tracker = self
            .session_canaries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if tracker.is_empty() {
            return None;
        }
        if let Some(id) = tracker.contains_in_text(path) {
            return Some(id);
        }
        for (k, v) in query_params {
            if let Some(id) = tracker
                .contains_in_text(k)
                .or_else(|| tracker.contains_in_text(v))
            {
                return Some(id);
            }
        }
        if !body.is_empty() {
            let body_txt = String::from_utf8_lossy(body);
            if let Some(id) = tracker.contains_in_text(&body_txt) {
                return Some(id);
            }
        }
        None
    }

    /// Authenticate the caller, classify the actor and bind the session.
    pub fn begin(
        &self,
        req: &RequestView<'_>,
        jwt_secret: Option<&[u8]>,
        mode: Mode,
    ) -> RequestContext {
        let body_json = parse_request_body(req.headers, req.body);
        self.begin_with_body(req, body_json, jwt_secret, mode)
    }

    /// As [`Engine::begin`], for callers that already hold the decoded request body.
    pub fn begin_with_body(
        &self,
        req: &RequestView<'_>,
        body_json: Option<JsonValue>,
        jwt_secret: Option<&[u8]>,
        mode: Mode,
    ) -> RequestContext {
        let (principal, jwt_claims, inv_result, inferred_cwe_default) = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            let (principal, jwt_claims) = match policy.authenticate_with_claims(
                req.headers,
                jwt_secret,
                self.clock.now_unix_secs() as u64,
                self.crypto.as_ref(),
            ) {
                Some((p, c)) => (Some(p), c),
                None => (None, None),
            };
            let inv_result = check_request_invariants_with_policy(
                &policy,
                req.method,
                req.path,
                req.query_params,
                body_json.as_ref(),
                req.headers,
                principal.as_ref(),
            );
            let cwe_hint = infer_cwe_from_route(&policy, req.path, "CWE-200");
            (principal, jwt_claims, inv_result, cwe_hint)
        };

        let actor_class = jwt_claims
            .as_ref()
            .and_then(|c| c.actor_class())
            .or_else(|| principal.as_ref().map(|p| p.actor_class()))
            .unwrap_or("human")
            .to_string();
        let identity_headers = self
            .policy
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .identity_headers
            .clone();
        let cert_header = identity_headers
            .cert_value(req.headers)
            .map(|s| s.to_string());
        let verified_identity = verified_identity_key(
            principal.is_some(),
            jwt_claims
                .as_ref()
                .map(|c| (c.sub.as_str(), c.effective_jti())),
            cert_header.as_deref(),
        );
        let session_hash = compute_bound_session_hash(
            req.headers,
            req.client_ip,
            verified_identity.as_deref(),
            &identity_headers,
        );

        RequestContext {
            body_json,
            principal,
            jwt_claims,
            actor_class,
            cert_header,
            session_hash,
            inferred_cwe_default,
            mode,
            inv_result,
            ownership_match: None,
        }
    }

    /// Run the content, identity and behaviour layers that need no response.
    pub fn screen(&self, ctx: &RequestContext, req: &RequestView<'_>) -> Screening {
        self.screen_layers(ctx, req, Layers::ALL)
    }

    /// As [`Engine::screen`], restricted to the given layers. A layer that is
    /// left out is not evaluated and leaves no trace in the session state.
    pub fn screen_layers(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Screening {
        let mut shadow: Vec<Finding> = Vec::new();

        // Caller-supplied layers run first, each in the order it was added.
        if layers.contains(Layer::Custom("")) {
            for layer in &self.custom_layers {
                let Some(verdict) = layer.evaluate(ctx, req) else {
                    continue;
                };
                let hit = Hit {
                    finding: Finding::new(
                        Layer::Custom(layer.id()),
                        verdict.disposition,
                        &verdict.reason,
                        verdict.cwe.as_deref(),
                    ),
                    penalty: Penalty::Signal {
                        delta: verdict.score_delta,
                        shunt: verdict.disposition == Disposition::Divert,
                    },
                };
                if let Some(blocking) = self.settle(&mut shadow, ctx, hit) {
                    return Screening {
                        shadow,
                        blocking: Some(blocking),
                    };
                }
            }
        }

        // Built-in layers, in evaluation order. A later layer never runs once an
        // earlier one blocks, which matters for the layers that keep state.
        const BUILT_IN: [ScreenStep; 10] = [
            Engine::screen_invariants,
            Engine::screen_session_canary,
            Engine::screen_static_canary,
            Engine::screen_token_required,
            Engine::screen_jwt_capability,
            Engine::screen_jwt_call_budget,
            Engine::screen_sticky_shunt,
            Engine::screen_long_horizon,
            Engine::screen_workflow,
            Engine::screen_route_transition,
        ];
        for step in BUILT_IN {
            let Some(hit) = step(self, ctx, req, layers) else {
                continue;
            };
            if let Some(blocking) = self.settle(&mut shadow, ctx, hit) {
                return Screening {
                    shadow,
                    blocking: Some(blocking),
                };
            }
        }

        Screening {
            shadow,
            blocking: None,
        }
    }

    /// Decide what a hit becomes. When observing it is recorded and evaluation
    /// goes on; when enforcing its penalty is applied and it is returned as the
    /// blocking finding.
    fn settle(&self, shadow: &mut Vec<Finding>, ctx: &RequestContext, hit: Hit) -> Option<Finding> {
        let Hit {
            mut finding,
            penalty,
        } = hit;
        if !ctx.enforcing() {
            self.observe(shadow, ctx, finding);
            return None;
        }
        if let Penalty::Signal { delta, shunt } = penalty {
            let mut scorer = self.scorer.lock().unwrap_or_else(PoisonError::into_inner);
            finding.score = scorer.record_signal(
                &ctx.session_hash,
                &finding.reason,
                delta,
                ctx.is_verified_friendly(),
                None,
            );
            if shunt {
                scorer.force_shunt(&ctx.session_hash, None);
            }
        }
        Some(finding)
    }

    /// First-request structural invariants, evaluated in [`Engine::begin`].
    fn screen_invariants(
        &self,
        ctx: &RequestContext,
        _req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        let inv_result = &ctx.inv_result;
        if inv_result.allowed || !layers.contains(Layer::Invariant) {
            return None;
        }
        let disposition = if inv_result.action == Action::Deny {
            Disposition::Deny
        } else {
            Disposition::Divert
        };
        Some(Hit {
            finding: Finding::new(
                Layer::Invariant,
                disposition,
                inv_result
                    .reason
                    .as_deref()
                    .unwrap_or("invariant_violation"),
                inv_result.cwe.as_deref(),
            ),
            penalty: Penalty::Signal {
                delta: inv_result.score_delta,
                shunt: disposition == Disposition::Divert,
            },
        })
    }

    /// A canary that was planted in an earlier response to some session.
    fn screen_session_canary(
        &self,
        _ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        let matched_canary_id = self
            .session_canary_hit(req.path, req.query_params, req.body)
            .filter(|_| layers.contains(Layer::SessionCanary))?;
        let mut finding = Finding::new(
            Layer::SessionCanary,
            Disposition::Divert,
            "per_session_canary_tripwire",
            Some("CWE-200"),
        );
        finding.detail = Detail::Canary {
            id: matched_canary_id,
        };
        Some(Hit {
            finding,
            penalty: Penalty::Signal {
                delta: 100,
                shunt: true,
            },
        })
    }

    /// A policy-declared breadcrumb canary in the path, query or body.
    fn screen_static_canary(
        &self,
        _ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        let breadcrumb_hit = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            policy.contains_breadcrumb_canary(req.path)
                || req.query_params.iter().any(|(k, v)| {
                    policy.contains_breadcrumb_canary(k) || policy.contains_breadcrumb_canary(v)
                })
                || (!req.body.is_empty()
                    && policy.contains_breadcrumb_canary(&String::from_utf8_lossy(req.body)))
        };
        if !breadcrumb_hit || !layers.contains(Layer::StaticCanary) {
            return None;
        }
        Some(Hit {
            finding: Finding::new(
                Layer::StaticCanary,
                Disposition::Divert,
                "breadcrumb_canary_trip",
                Some("CWE-200"),
            ),
            penalty: Penalty::Signal {
                delta: 100,
                shunt: true,
            },
        })
    }

    /// An actor class the policy says must carry a capability token, without one.
    fn screen_token_required(
        &self,
        ctx: &RequestContext,
        _req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        let principal = ctx
            .principal
            .as_ref()
            .filter(|_| layers.contains(Layer::JwtCapability))?;
        let required = {
            let rules = &self
                .policy
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .token_rules;
            // Either the class the policy gave the principal or the class its
            // token claims: a token cannot talk its holder out of the rule.
            rules.required_for(principal.actor_class()) || rules.required_for(&ctx.actor_class)
        };
        let carries_limits = ctx
            .jwt_claims
            .as_ref()
            .is_some_and(|c| c.has_capability_constraints());
        (required && !carries_limits).then(|| Hit {
            finding: Finding::new(
                Layer::JwtCapability,
                Disposition::Deny,
                "capability_token_required",
                Some("CWE-306"),
            ),
            penalty: Penalty::None,
        })
    }

    /// Task-scoped token capabilities: route scopes and resource ids.
    fn screen_jwt_capability(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        let claims = ctx
            .jwt_claims
            .as_ref()
            .filter(|c| c.has_capability_constraints())?;
        let jwt_inv = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            check_jwt_capabilities(&policy, req.method, req.path, claims)
        };
        if jwt_inv.allowed || !layers.contains(Layer::JwtCapability) {
            return None;
        }
        Some(Hit {
            finding: Finding::new(
                Layer::JwtCapability,
                Disposition::Deny,
                jwt_inv.reason.as_deref().unwrap_or("jwt_scope_violation"),
                Some(jwt_inv.cwe.as_deref().unwrap_or("CWE-863")),
            ),
            penalty: Penalty::Signal {
                delta: jwt_inv.score_delta,
                shunt: false,
            },
        })
    }

    /// Task-scoped token call budget. Each evaluation spends one call.
    fn screen_jwt_call_budget(
        &self,
        ctx: &RequestContext,
        _req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        let claims = ctx
            .jwt_claims
            .as_ref()
            .filter(|c| c.has_capability_constraints())?;
        let max_calls = claims
            .max_calls
            .filter(|_| layers.contains(Layer::JwtCallBudget))?;
        let used = self
            .scorer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .check_and_increment_token_calls(claims.effective_jti(), max_calls)
            .err()?;
        let mut finding = Finding::new(
            Layer::JwtCallBudget,
            Disposition::Deny,
            "jwt_call_budget_exceeded",
            Some("CWE-799"),
        );
        finding.detail = Detail::CallBudget { max_calls, used };
        Some(Hit {
            finding,
            penalty: Penalty::None,
        })
    }

    /// A session an earlier finding already shunted.
    fn screen_sticky_shunt(
        &self,
        ctx: &RequestContext,
        _req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        let already_shunted = layers.contains(Layer::StickyShunt)
            && self
                .scorer
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_shunted(&ctx.session_hash, None);
        already_shunted.then(|| Hit {
            finding: Finding::new(
                Layer::StickyShunt,
                Disposition::Divert,
                "sticky_session_shunt",
                Some(ctx.inferred_cwe_default),
            ),
            penalty: Penalty::None,
        })
    }

    /// A principal already at a long-window budget. Refused before the upstream
    /// call, so being over budget never earns one more served request.
    fn screen_long_horizon(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        let principal = ctx
            .principal
            .as_ref()
            .filter(|_| layers.contains(Layer::Envelope))?;
        let rules = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            policy
                .effective_envelope(ctx.principal_role(), &ctx.actor_class)
                .filter(|env| env.enabled && env.long_horizon.is_enabled())
                .map(|env| env.long_horizon)
        }?;
        let broken = self
            .scorer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .long_horizon_precheck(
                &principal.principal_id,
                &TrafficStep {
                    method: req.method,
                    path: req.path,
                    query_params: req.query_params,
                    response_rows: 0,
                },
                &rules,
                None,
            );
        if broken.is_empty() {
            return None;
        }
        Some(Hit {
            finding: Finding::new(
                Layer::Envelope,
                Disposition::Divert,
                &broken.join(","),
                Some("CWE-799"),
            ),
            penalty: Penalty::Signal {
                delta: rules.score,
                shunt: false,
            },
        })
    }

    /// Workflow prerequisites: a route reached without its required earlier step.
    /// The scorer records the signal itself when enforcing.
    fn screen_workflow(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        if !layers.contains(Layer::Workflow) {
            return None;
        }
        let (missing, score) = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            let mut scorer = self.scorer.lock().unwrap_or_else(PoisonError::into_inner);
            scorer.check_workflow_prerequisite(
                &Caller {
                    session_hash: &ctx.session_hash,
                    principal: ctx.principal.as_ref(),
                    actor_class: "human",
                    is_verified_friendly: ctx.is_verified_friendly(),
                },
                req.path,
                &policy,
                ctx.enforcing(),
                None,
            )
        }?;
        let mut finding = Finding::new(
            Layer::Workflow,
            Disposition::Divert,
            "workflow_sequence_violation",
            Some("CWE-841"),
        );
        finding.score = score;
        finding.detail = Detail::Workflow { missing };
        Some(Hit {
            finding,
            penalty: Penalty::None,
        })
    }

    /// Per-role route-transition graph: a step the role's graph does not allow.
    /// The scorer records the signal itself when enforcing.
    fn screen_route_transition(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        if !layers.contains(Layer::RouteTransition) {
            return None;
        }
        let (from, allowed, score) = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            let mut scorer = self.scorer.lock().unwrap_or_else(PoisonError::into_inner);
            scorer.check_route_transition(
                &Caller {
                    session_hash: &ctx.session_hash,
                    principal: ctx.principal.as_ref(),
                    actor_class: &ctx.actor_class,
                    is_verified_friendly: ctx.is_verified_friendly(),
                },
                req.path,
                &policy,
                ctx.enforcing(),
                None,
            )
        }?;
        let mut finding = Finding::new(
            Layer::RouteTransition,
            Disposition::Divert,
            "route_transition_violation",
            Some("CWE-841"),
        );
        finding.score = score;
        finding.detail = Detail::Transition { from, allowed };
        Some(Hit {
            finding,
            penalty: Penalty::None,
        })
    }

    /// Run the stateful business-logic guards: resource ownership, gRPC wire
    /// inspection and per-actor serialization of mutating routes.
    pub fn guard<'e>(&'e self, ctx: &mut RequestContext, req: &RequestView<'_>) -> Guarding<'e> {
        let mut shadow: Vec<Finding> = Vec::new();
        let friendly = ctx.is_verified_friendly();

        // Dynamic BOLA/IDOR Ownership Check + Per-Principal Race-Condition Mutex
        let (ownership_match, is_serialized_mutation) = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            let om = policy.match_ownership_route(req.path);
            let is_mut = matches!(req.method, "POST" | "PUT" | "PATCH" | "DELETE");
            let ser = is_mut && policy.is_serialized_route(req.path);
            (om, ser)
        };
        ctx.ownership_match = ownership_match;

        if let Some((ref owner_prefix, Some(ref res_id))) = ctx.ownership_match {
            let known_owner: Option<String> = self
                .ownership
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .owner_of(owner_prefix, res_id)
                .map(|s| s.to_string());
            if let Some(owner_id) = known_owner {
                let caller_matches = ctx
                    .principal_id()
                    .map(|cid| cid == owner_id)
                    .unwrap_or(false);
                if !caller_matches {
                    let mut finding = Finding::new(
                        Layer::Ownership,
                        Disposition::Deny,
                        "bola_ownership_violation",
                        Some("CWE-639"),
                    );
                    finding.detail = Detail::Ownership { owner: owner_id };
                    if !ctx.enforcing() {
                        self.observe(&mut shadow, ctx, finding);
                    } else {
                        return Guarding {
                            shadow,
                            blocking: Some(finding),
                            lease: None,
                        };
                    }
                }
            }
        }

        // gRPC / gRPC-Web Length-Prefixed Protobuf Wire Inspection
        if let Some(ct) = get_header_ci(req.headers, "Content-Type") {
            if grpc_ws::is_grpc_content_type(ct) {
                if let Some(violation) = grpc_ws::inspect_grpc_payload(ct, req.body) {
                    let mut finding = Finding::new(
                        Layer::Grpc,
                        Disposition::Deny,
                        &violation.reason,
                        Some(violation.cwe),
                    );
                    finding.detail = Detail::Payload {
                        sample: violation.sample,
                    };
                    if !ctx.enforcing() {
                        self.observe(&mut shadow, ctx, finding);
                    } else {
                        let mut scorer = self.scorer.lock().unwrap_or_else(PoisonError::into_inner);
                        finding.score = scorer.record_signal(
                            &ctx.session_hash,
                            "grpc_payload_violation",
                            60,
                            friendly,
                            None,
                        );
                        scorer.force_shunt(&ctx.session_hash, None);
                        return Guarding {
                            shadow,
                            blocking: Some(finding),
                            lease: None,
                        };
                    }
                }
            }
        }

        let mut lease = None;
        if ctx.enforcing() && is_serialized_mutation {
            let canon_path = PolicyConfig::canonicalize_route_path(req.path).to_ascii_lowercase();
            let actor = ctx.actor_key();
            let lock_key = format!("{}:{}", actor, canon_path);
            let acquired = self
                .inflight_mutations
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(lock_key.clone());
            if !acquired {
                let mut finding = Finding::new(
                    Layer::Race,
                    Disposition::Conflict,
                    "race_condition_concurrent_mutation",
                    Some("CWE-362"),
                );
                finding.detail = Detail::Race {
                    actor: actor.to_string(),
                };
                return Guarding {
                    shadow,
                    blocking: Some(finding),
                    lease: None,
                };
            }
            lease = Some(SerialLease {
                engine: self,
                key: lock_key,
            });
        }

        Guarding {
            shadow,
            blocking: None,
            lease,
        }
    }

    /// Screen a WebSocket upgrade handshake and prepare per-connection frame inspection.
    ///
    /// Unlike [`Engine::screen`] this always enforces, whatever the autonomy mode:
    /// an already-shunted session or an invariant violation refuses the upgrade.
    /// It records no score signal.
    pub fn screen_upgrade(
        &self,
        req: &RequestView<'_>,
        jwt_secret: Option<&[u8]>,
    ) -> UpgradeScreening {
        let (session_hash, principal) = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            let auth = policy.authenticate_with_claims(
                req.headers,
                jwt_secret,
                self.clock.now_unix_secs() as u64,
                self.crypto.as_ref(),
            );
            let cert_header = policy.identity_headers.cert_value(req.headers);
            let verified_identity = verified_identity_key(
                auth.is_some(),
                auth.as_ref()
                    .and_then(|(_, c)| c.as_ref())
                    .map(|c| (c.sub.as_str(), c.effective_jti())),
                cert_header,
            );
            let session_hash = compute_bound_session_hash(
                req.headers,
                req.client_ip,
                verified_identity.as_deref(),
                &policy.identity_headers,
            );
            (session_hash, auth.map(|(principal, _)| principal))
        };

        let already_shunted = self
            .scorer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_shunted(&session_hash, None);
        if already_shunted {
            return UpgradeScreening {
                session_hash,
                blocking: Some(Finding::new(
                    Layer::StickyShunt,
                    Disposition::Deny,
                    "sticky_session_shunt",
                    None,
                )),
                frames: WsSession::new(Vec::new()),
            };
        }

        let (inv_result, immutable_fields) = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            let res = check_request_invariants_with_policy(
                &policy,
                req.method,
                req.path,
                req.query_params,
                None,
                req.headers,
                principal.as_ref(),
            );
            (res, policy.immutable_fields.clone())
        };
        let blocking = if inv_result.allowed {
            None
        } else {
            Some(Finding::new(
                Layer::Invariant,
                Disposition::Deny,
                inv_result.reason.as_deref().unwrap_or("ws_invariant"),
                Some(inv_result.cwe.as_deref().unwrap_or("CWE-20")),
            ))
        };
        UpgradeScreening {
            session_hash,
            blocking,
            frames: WsSession::new(immutable_fields),
        }
    }

    /// Score valid-credential traffic against the caller's behavioural envelope,
    /// or just remember the route when no envelope applies.
    fn score_envelope(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        response_body: Option<&[u8]>,
        apply: bool,
        shadow: &mut Vec<Finding>,
    ) -> Option<EnvelopeOutcome> {
        let maybe_env = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            policy
                .effective_envelope(ctx.principal_role(), &ctx.actor_class)
                .cloned()
        };
        let env = match maybe_env {
            Some(env) if env.enabled => env,
            _ => {
                self.scorer
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .record_last_route(&ctx.session_hash, req.path, None);
                return None;
            }
        };
        // The body is parsed for a row count only when a row budget is set.
        let response_rows = response_body
            .filter(|_| env.long_horizon.max_response_rows > 0)
            .map(estimate_response_rows)
            .unwrap_or(0);
        let verdict = self
            .scorer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .evaluate_valid_traffic(
                &Caller {
                    session_hash: &ctx.session_hash,
                    principal: ctx.principal.as_ref(),
                    actor_class: &ctx.actor_class,
                    is_verified_friendly: ctx.is_verified_friendly(),
                },
                &TrafficStep {
                    method: req.method,
                    path: req.path,
                    query_params: req.query_params,
                    response_rows,
                },
                &env,
                apply,
                None,
            );
        if verdict.triggered_signals.is_empty() {
            return None;
        }
        let sig_names: Vec<&str> = verdict
            .triggered_signals
            .iter()
            .map(|(name, _)| *name)
            .collect();
        let outcome = EnvelopeOutcome {
            signals: sig_names.join(","),
            score: verdict.score,
            shunted: verdict.shunted,
            would_shunt: verdict.would_shunt,
        };
        if !apply && outcome.would_shunt {
            let finding = Finding::new(
                Layer::Envelope,
                Disposition::Divert,
                &outcome.signals,
                Some("CWE-799"),
            );
            self.observe(shadow, ctx, finding);
        }
        Some(outcome)
    }

    /// Review every principal's long-window record, away from the request path.
    ///
    /// The per-request layers each see one request, or a 30-second window. A
    /// caller who slows down and stays inside every rule gets past them. This
    /// looks at what each authenticated principal has done over the policy's
    /// `long_horizon` window and flags the ones whose requests keep reaching
    /// for something new. Call it on a timer, from outside the request path:
    /// it costs one pass over the tracked principals and nothing per request.
    ///
    /// In [`Mode::Enforce`] a flagged principal's latest session is scored and
    /// diverted; in [`Mode::Observe`] the reviews are only returned. Every
    /// reviewed principal comes back, flagged or not, so a host can hand the
    /// records to a heavier judge of its own and act on the answer with
    /// [`BehavioralScorer::force_shunt`].
    pub fn review_sessions(&self, mode: Mode) -> Vec<SessionReview> {
        self.scorer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .review_principals(mode == Mode::Enforce, None)
    }

    /// Observe a mirrored request that will never be forwarded. Never enforces.
    pub fn evaluate_mirror(&self, ctx: &RequestContext, req: &RequestView<'_>) -> MirrorEvaluation {
        self.observe_baseline(ctx, req, 200, 0);
        let mut shadow = Vec::new();
        let envelope = self.score_envelope(ctx, req, None, false, &mut shadow);
        MirrorEvaluation { shadow, envelope }
    }

    /// Evaluate the upstream response: ownership learning, baseline observation,
    /// egress gate, canary injection and response-side behavioural scoring.
    pub fn evaluate_response(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        status_code: u16,
        body: &[u8],
    ) -> ResponseEvaluation {
        let mut eval = ResponseEvaluation::default();
        let is_2xx = (200..300).contains(&status_code);

        if is_2xx {
            eval.newly_owned = self.learn_ownership(ctx, body);
        }

        // All traffic is observed when observing; only friendly 2xx when enforcing.
        if !ctx.enforcing() || (ctx.is_verified_friendly() && is_2xx) {
            self.observe_baseline(ctx, req, status_code, estimate_response_rows(body));
        }

        if let Some(blocking) = self.gate_egress(ctx, body, &mut eval.shadow) {
            eval.blocking = Some(blocking);
            return eval;
        }

        // Decoys go in after the egress gate and only when enforcing, so observing
        // never changes a response.
        if ctx.enforcing() && is_2xx {
            (eval.rewritten_body, eval.injections) = self.inject_canaries(ctx, req, body);
        }

        if ctx.enforcing() {
            eval.response_score = Some(self.score_response(ctx, req, status_code));
        }

        // Valid-credential behaviour: authenticated agents use their role envelope and
        // are exempt from cadence signals; humans and telemetry keep the strict checks.
        if is_2xx {
            eval.envelope =
                self.score_envelope(ctx, req, Some(body), ctx.enforcing(), &mut eval.shadow);
        }

        eval
    }

    /// Bind resources the caller just created or first touched to that caller.
    /// Returns the `(route_prefix, resource_id)` pairs that were newly bound.
    fn learn_ownership(&self, ctx: &RequestContext, body: &[u8]) -> Vec<(String, String)> {
        let mut newly_owned = Vec::new();
        let (Some((owner_prefix, opt_res_id)), Some(caller_id)) =
            (&ctx.ownership_match, ctx.principal_id())
        else {
            return newly_owned;
        };
        let mut tracker = self
            .ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut bind = |res_id: &str| {
            if tracker.owner_of(owner_prefix, res_id).is_none() {
                tracker.bind_if_unowned(owner_prefix, res_id, caller_id);
                newly_owned.push((owner_prefix.clone(), res_id.to_string()));
            }
        };
        if let Some(res_id) = opt_res_id {
            bind(res_id);
        } else if !body.is_empty() {
            if let Ok(resp_json) = parse_json(&String::from_utf8_lossy(body)) {
                for id_val in extract_resource_ids(&resp_json) {
                    bind(&id_val);
                }
            }
        }
        newly_owned
    }

    /// Feed one exchange to the baseline learner.
    fn observe_baseline(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        status_code: u16,
        response_rows: usize,
    ) {
        self.baseline
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .observe(
                &Exchange {
                    session_hash: &ctx.session_hash,
                    method: req.method,
                    path: req.path,
                    query_params: req.query_params,
                    body_json: ctx.body_json.as_ref(),
                    status_code,
                    response_rows,
                    principal_id: ctx.principal_id(),
                    cert_header: ctx.cert_header.as_deref(),
                    scope: ctx.principal_scope(),
                    role: ctx.baseline_role(),
                },
                None,
            );
    }

    /// Egress gate: canary, row-cap and out-of-scope leaks in the response body.
    /// Returns the blocking finding when enforcing; records it when observing.
    fn gate_egress(
        &self,
        ctx: &RequestContext,
        body: &[u8],
        shadow: &mut Vec<Finding>,
    ) -> Option<Finding> {
        let egress_reason = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            check_egress_gate_with_policy(&policy, body, ctx.principal.as_ref())
        }
        .err()?;
        let hit = Hit {
            finding: Finding::new(
                Layer::Egress,
                Disposition::Divert,
                egress_reason,
                Some(ctx.inferred_cwe_default),
            ),
            penalty: Penalty::Signal {
                delta: 100,
                shunt: true,
            },
        };
        self.settle(shadow, ctx, hit)
    }

    /// Plant a per-session canary and/or the policy's static decoy in a list response.
    fn inject_canaries(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        body: &[u8],
    ) -> (Option<Vec<u8>>, Vec<CanaryInjection>) {
        let session_hash = ctx.session_hash.as_str();
        let mut rewritten_body = None;
        let mut injections = Vec::new();
        let (per_session_enabled, static_canary) = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            let static_canary = if policy.should_inject_breadcrumb(req.path) {
                policy.primary_breadcrumb_canary().map(|s| s.to_string())
            } else {
                None
            };
            (policy.per_session_canaries, static_canary)
        };

        if let Some(config) = self
            .session_canary_config
            .as_ref()
            .filter(|_| per_session_enabled)
        {
            let session_not_shunted = !self
                .scorer
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_shunted(session_hash, None);
            if session_not_shunted && !body.is_empty() {
                let canary_id = breadcrumb::generate_session_canary_id(
                    config,
                    self.crypto.as_ref(),
                    session_hash,
                    req.path,
                );
                if let Some(injected) = breadcrumb::inject_session_canary_with(
                    body,
                    &canary_id,
                    req.path,
                    self.decoys.as_ref(),
                ) {
                    self.session_canaries
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .register(&canary_id, session_hash);
                    rewritten_body = Some(injected);
                    injections.push(CanaryInjection {
                        per_session: true,
                        canary_id,
                    });
                }
            }
        }

        if let Some(canary_id) = static_canary {
            let current = rewritten_body.as_deref().unwrap_or(body);
            if let Some(injected) =
                breadcrumb::inject_breadcrumb_decoy_with(current, &canary_id, self.decoys.as_ref())
            {
                rewritten_body = Some(injected);
                injections.push(CanaryInjection {
                    per_session: false,
                    canary_id,
                });
            }
        }
        (rewritten_body, injections)
    }

    /// Response-side behavioural scoring: error oracles and 404 sweeps.
    fn score_response(&self, ctx: &RequestContext, req: &RequestView<'_>, status_code: u16) -> i32 {
        let mut sorted_q = req.query_params.to_vec();
        sorted_q.sort();
        let body_preview = &req.body[..req.body.len().min(256)];
        let sig_input = format!(
            "{}:{}:{:?}:{:?}",
            req.method, req.path, sorted_q, body_preview
        );
        let payload_sig = &sha256_hex(sig_input.as_bytes())[..16];
        self.scorer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record_response(
                &ctx.session_hash,
                req.path,
                status_code,
                payload_sig,
                ctx.is_verified_friendly(),
                None,
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view<'a>(method: &'a str, path: &'a str) -> RequestView<'a> {
        RequestView {
            method,
            path,
            query_params: &[],
            headers: &[],
            body: &[],
            client_ip: "203.0.113.7",
        }
    }

    fn engine_with(configure: impl FnOnce(&mut PolicyConfig)) -> Engine {
        let mut policy = crate::testing::sample_policy();
        configure(&mut policy);
        Engine::new(policy, Arc::new(crate::testing::TestCrypto))
    }

    #[test]
    fn serialized_route_admits_one_mutation_per_actor_until_lease_drops() {
        let engine = engine_with(|p| {
            p.serialized_routes = vec!["/api/credits/redeem".to_string()];
        });
        let req = view("POST", "/api/credits/redeem");
        let mut ctx = engine.begin(&req, None, Mode::Enforce);

        let first = engine.guard(&mut ctx, &req);
        assert!(first.blocking.is_none());
        assert!(first.lease.is_some());

        let second = engine.guard(&mut ctx, &req);
        let conflict = second
            .blocking
            .expect("concurrent mutation must be refused");
        assert_eq!(conflict.layer, Layer::Race);
        assert_eq!(conflict.disposition, Disposition::Conflict);
        assert!(second.lease.is_none());

        drop(first);
        let third = engine.guard(&mut ctx, &req);
        assert!(third.blocking.is_none());
        assert!(third.lease.is_some());
    }

    #[test]
    fn detached_lease_holds_the_route_until_its_key_is_released() {
        let engine = engine_with(|p| {
            p.serialized_routes = vec!["/api/credits/redeem".to_string()];
        });
        let req = view("POST", "/api/credits/redeem");
        let mut ctx = engine.begin(&req, None, Mode::Enforce);

        let key = engine
            .guard(&mut ctx, &req)
            .lease
            .expect("first mutation takes the lease")
            .detach();
        assert!(engine.guard(&mut ctx, &req).blocking.is_some());

        engine.release_serial_key(&key);
        assert!(engine.guard(&mut ctx, &req).blocking.is_none());
    }

    #[test]
    fn serialized_route_is_not_claimed_when_observing() {
        let engine = engine_with(|p| {
            p.serialized_routes = vec!["/api/credits/redeem".to_string()];
        });
        let req = view("POST", "/api/credits/redeem");
        let mut ctx = engine.begin(&req, None, Mode::Observe);
        let first = engine.guard(&mut ctx, &req);
        let second = engine.guard(&mut ctx, &req);
        assert!(first.lease.is_none() && second.lease.is_none());
        assert!(first.blocking.is_none() && second.blocking.is_none());
    }

    #[test]
    fn foreign_resource_is_denied_when_enforcing_and_only_reported_when_observing() {
        let engine = engine_with(|p| {
            p.ownership_routes = vec!["/api/orders".to_string()];
        });
        let req = view("GET", "/api/orders/42");
        let (prefix, res_id) = engine
            .policy
            .read()
            .unwrap()
            .match_ownership_route(req.path)
            .expect("route is ownership-tracked");
        engine.ownership.lock().unwrap().bind_if_unowned(
            &prefix,
            res_id.as_deref().expect("resource id in path"),
            "alice",
        );

        let mut enforcing = engine.begin(&req, None, Mode::Enforce);
        let guarded = engine.guard(&mut enforcing, &req);
        let finding = guarded.blocking.expect("stranger must be denied");
        assert_eq!(finding.layer, Layer::Ownership);
        assert_eq!(finding.disposition, Disposition::Deny);
        assert_eq!(finding.cwe.as_deref(), Some("CWE-639"));
        assert_eq!(
            finding.detail,
            Detail::Ownership {
                owner: "alice".to_string()
            }
        );
        assert!(guarded.shadow.is_empty());

        let mut observing = engine.begin(&req, None, Mode::Observe);
        let guarded = engine.guard(&mut observing, &req);
        assert!(guarded.blocking.is_none());
        assert_eq!(guarded.shadow.len(), 1);
        assert_eq!(guarded.shadow[0].layer, Layer::Ownership);
        assert_eq!(guarded.shadow[0].shadow_kind(), ShadowVerdictKind::Block);
    }

    #[test]
    fn layer_sets_select_individual_layers() {
        let set = Layers::none().with(Layer::Invariant).with(Layer::Egress);
        assert!(set.contains(Layer::Invariant) && set.contains(Layer::Egress));
        assert!(!set.contains(Layer::StickyShunt));
        assert!(!set.without(Layer::Egress).contains(Layer::Egress));
        assert!(Layers::ALL.contains(Layer::WebSocket));
    }

    #[test]
    fn sticky_shunt_is_skipped_when_its_layer_is_left_out() {
        let engine = engine_with(|_| {});
        let req = view("GET", "/health");
        let ctx = engine.begin(&req, None, Mode::Enforce);
        engine
            .scorer
            .lock()
            .unwrap()
            .force_shunt(&ctx.session_hash, None);

        let all = engine.screen(&ctx, &req);
        assert_eq!(all.blocking.map(|f| f.layer), Some(Layer::StickyShunt));

        let without = engine.screen_layers(&ctx, &req, Layers::ALL.without(Layer::StickyShunt));
        assert!(without.blocking.is_none());
    }

    #[test]
    fn websocket_upgrade_is_refused_for_a_shunted_session() {
        let engine = engine_with(|_| {});
        let req = view("GET", "/health");
        let first = engine.screen_upgrade(&req, None);
        assert!(first.blocking.is_none());
        engine
            .scorer
            .lock()
            .unwrap()
            .force_shunt(&first.session_hash, None);

        let second = engine.screen_upgrade(&req, None);
        let finding = second.blocking.expect("shunted session must be refused");
        assert_eq!(finding.layer, Layer::StickyShunt);
        assert_eq!(finding.disposition, Disposition::Deny);
        assert_eq!(second.session_hash, first.session_hash);
    }

    /// Clock a test can move by hand.
    struct ManualClock(Mutex<f64>);

    impl Clock for ManualClock {
        fn now_unix_secs(&self) -> f64 {
            *self.0.lock().unwrap()
        }
    }

    #[test]
    fn sticky_shunt_expires_on_the_injected_clock_not_the_wall_clock() {
        let clock = Arc::new(ManualClock(Mutex::new(1_000.0)));
        let engine = Engine::with_clock(
            crate::testing::sample_policy(),
            Arc::new(crate::testing::TestCrypto),
            clock.clone(),
        );
        let req = view("GET", "/health");
        let session = engine.screen_upgrade(&req, None).session_hash;
        engine.scorer().force_shunt(&session, None);
        let ttl = engine.scorer().shunt_ttl;

        *clock.0.lock().unwrap() += ttl - 1.0;
        assert!(engine.screen_upgrade(&req, None).blocking.is_some());
        assert_eq!(engine.scorer().active_shunt_count(None), 1);

        *clock.0.lock().unwrap() += 2.0;
        assert!(engine.screen_upgrade(&req, None).blocking.is_none());
        assert_eq!(engine.scorer().active_shunt_count(None), 0);
    }

    #[test]
    fn empty_policy_leaves_every_policy_driven_layer_inert() {
        let engine = Engine::new(PolicyConfig::empty(), Arc::new(crate::testing::TestCrypto));
        let req = view("GET", "/api/v1/orders/17");
        let mut ctx = engine.begin(&req, None, Mode::Enforce);
        assert!(ctx.principal.is_none());
        assert!(engine.screen(&ctx, &req).blocking.is_none());
        assert!(engine.guard(&mut ctx, &req).blocking.is_none());
    }

    #[test]
    fn public_types_are_thread_safe() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Engine>();
        assert_send_sync::<RequestContext>();
        assert_send_sync::<Finding>();
        assert_send_sync::<Screening>();
        assert_send_sync::<ResponseEvaluation>();
        assert_send_sync::<PolicyConfig>();
        assert_send_sync::<crate::error::PolicyError>();
        assert_send_sync::<crate::clock::SharedClock>();
        fn assert_send<T: Send>() {}
        assert_send::<Guarding<'static>>();
    }

    struct RejectTeapots;

    impl CustomLayer for RejectTeapots {
        fn id(&self) -> &'static str {
            "teapot"
        }

        fn evaluate(&self, _ctx: &RequestContext, req: &RequestView<'_>) -> Option<CustomVerdict> {
            req.path.contains("teapot").then(|| CustomVerdict {
                disposition: Disposition::Deny,
                reason: "no_teapots".to_string(),
                cwe: None,
                score_delta: 10,
            })
        }
    }

    #[test]
    fn custom_layer_runs_first_and_respects_mode_and_layer_selection() {
        let mut engine = engine_with(|_| {});
        engine.add_layer(Arc::new(RejectTeapots));
        let req = view("GET", "/teapot");

        let enforcing = engine.begin(&req, None, Mode::Enforce);
        let finding = engine
            .screen(&enforcing, &req)
            .blocking
            .expect("custom layer must block");
        assert_eq!(finding.layer, Layer::Custom("teapot"));
        assert_eq!(finding.reason, "no_teapots");
        assert_eq!(finding.score, 10);

        let observing = engine.begin(&req, None, Mode::Observe);
        let screening = engine.screen(&observing, &req);
        assert!(screening.blocking.is_none());
        assert_eq!(screening.shadow[0].layer, Layer::Custom("teapot"));

        let skipped =
            engine.screen_layers(&enforcing, &req, Layers::ALL.without(Layer::Custom("")));
        assert!(skipped
            .blocking
            .is_none_or(|f| !matches!(f.layer, Layer::Custom(_))));
    }

    fn list_request<'a>(headers: &'a [(String, String)], path: &'a str) -> RequestView<'a> {
        RequestView {
            method: "GET",
            path,
            query_params: &[],
            headers,
            body: b"",
            client_ip: "192.0.2.50",
        }
    }

    #[test]
    fn session_canaries_need_a_key_and_then_catch_the_replay() {
        let mut policy = crate::testing::sample_policy();
        policy.per_session_canaries = true;
        let headers = vec![("X-Client-Cert".to_string(), "CERT-AMBER-1".to_string())];
        let listing = br#"{"orders":[{"order_id":"ORD-1","total":25}]}"#;

        // Enabled in policy but no key supplied: nothing is planted.
        let keyless = Engine::new(policy.clone(), Arc::new(crate::testing::TestCrypto));
        let req = list_request(&headers, "/api/v1/orders");
        let ctx = keyless.begin(&req, None, Mode::Enforce);
        let eval = keyless.evaluate_response(&ctx, &req, 200, listing);
        assert!(eval.injections.is_empty() && eval.rewritten_body.is_none());

        let mut engine = Engine::new(policy, Arc::new(crate::testing::TestCrypto));
        engine.enable_session_canaries(SessionCanaryConfig::new(b"k".to_vec(), "ORD-"));
        let ctx = engine.begin(&req, None, Mode::Enforce);
        let eval = engine.evaluate_response(&ctx, &req, 200, listing);
        let canary = eval.injections[0].canary_id.clone();
        assert!(canary.starts_with("ORD-"));
        let body = String::from_utf8(eval.rewritten_body.expect("rewritten")).unwrap();
        assert!(body.contains(&canary) && !body.contains("_canary"));
        assert_eq!(engine.tracked_session_canaries(), 1);

        // Following the planted identifier is what gives the caller away.
        let follow_path = format!("/api/v1/orders/{canary}");
        let follow = list_request(&headers, &follow_path);
        let ctx = engine.begin(&follow, None, Mode::Enforce);
        let blocking = engine.screen(&ctx, &follow).blocking.expect("canary hit");
        assert_eq!(blocking.layer, Layer::SessionCanary);
    }
}
