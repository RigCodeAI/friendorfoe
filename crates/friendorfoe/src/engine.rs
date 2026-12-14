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
//! every finding is reported in the `shadow` list instead. What enforcing would
//! have cost the session is kept in the scorer's shadow ledger, so the sessions
//! [`BehavioralScorer::would_shunt`] names are the ones [`Mode::Enforce`] would
//! have shunted on the same traffic.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::baseline::{BaselineLearner, Exchange as BaselineExchange, ShadowVerdictKind};
use crate::breadcrumb::{
    self, DecoyFactory, MirrorDecoys, SessionCanaryConfig, SessionCanaryTracker,
    DEFAULT_MAX_SESSION_CANARIES,
};
use crate::clock::{Clock, SharedClock, SystemClock};
use crate::crypto::CryptoProvider;
use crate::exchange::{Batch, Event, Exchange, ExchangeConfig, ExchangeError, Receipt};
use crate::grpc_ws;
use crate::invariants::{
    check_jwt_capabilities, check_request_invariants_with_policy, form_url_decode, get_header_ci,
    inspect_egress, Action, InvariantResult, ResponseBody,
};
use crate::json::{parse_json, JsonValue};
use crate::jwt::{verify_step_up_proof, JwtClaims, StepUpProof};
use crate::policy::{
    BehavioralEnvelope, ClientClass, PolicyConfig, PolicyPrincipal,
    MAX_STEP_UP_PROOF_MAX_AGE_SECONDS,
};
use crate::sha256::sha256_hex;
use crate::shunt::{
    compute_bound_session_hash, is_authorized_agent, verified_identity_key, BehavioralScorer,
    Caller, Charge, EvidenceScore, SessionHash, SessionReview, StepUpAttempt, StepUpResolution,
    TrafficStep,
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
    /// Several authenticated principals partitioning a scoped collection.
    Coordination,
    /// A response would exceed a rolling data budget.
    Consumption,
    /// A request or response exceeded the authority of a provisioned task.
    Task,
    /// A role left a bounded catalog workflow.
    Catalog,
    /// An authenticated workload exceeded its learned range.
    Adaptive,
    /// Overlapping authenticated workflows on scoped records.
    Campaign,
    /// Projected short-window score before forwarding.
    Prospective,
    WebSocket,
    /// The graduated response to a session whose score has reached the
    /// envelope's `step_up_threshold`: one of its writes is held for a
    /// step-up ([`Disposition::StepUp`]), or refused with
    /// `step_up_unavailable` ([`Disposition::Deny`]) when the caller is a
    /// client that cannot show a person a prompt.
    StepUp,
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
            Layer::StepUp => 15,
            Layer::Coordination => 16,
            Layer::Consumption => 17,
            Layer::Task => 18,
            Layer::Catalog => 19,
            Layer::Adaptive => 20,
            Layer::Campaign => 21,
            Layer::Prospective => 22,
        }
    }
}

/// Whether the engine acts on what it finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Evaluate every layer but block nothing and penalise no session.
    ///
    /// The real score and shunt never change. Instead the scorer keeps a shadow
    /// ledger of what enforcing would have recorded: signals accumulate in it
    /// over the scoring window, and a session that crosses the shunt threshold
    /// (or trips a detection that shunts outright) is reported as
    /// would-be-shunted for the shunt TTL, through
    /// [`BehavioralScorer::would_shunt`], [`EnvelopeOutcome::would_shunt`] and
    /// [`Disposition::Divert`] findings in the `shadow` lists.
    ///
    /// To keep that ledger equal to the real one under [`Mode::Enforce`], a
    /// request is charged the way enforcing would charge it: only the first
    /// finding that would have stopped it is scored, and once there is one its
    /// response is no longer scored, because enforcing would never have
    /// forwarded the request. Later findings on it are still reported.
    ///
    /// A [`Disposition::StepUp`] finding counts as one that would have stopped
    /// the request, although it charges nothing: enforcing holds the write
    /// until it is retried with a proof, so observing does not score its
    /// response either. Step-up proofs are verified and consumed, and
    /// challenges issued, exactly as when enforcing, in a record of their own
    /// beside the shadow ledger: an observed write that carries a valid proof
    /// is treated as forwarded, and one that does not as held.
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
    /// Added to the session's behavioural score when enforcing, and to its
    /// shadow score when observing.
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
    /// Hold the request and ask the person to verify themselves (a passkey
    /// or platform-authenticator ceremony run by the login service) before it
    /// proceeds. Not hostile: it adds no score and does not shunt.
    ///
    /// The finding's [`Detail::StepUp`] says what to show the person and what
    /// the proof must contain. When the ceremony succeeds the login service
    /// issues a signed step-up proof ([`crate::jwt::verify_step_up_proof`]),
    /// and the client retries the same request with the proof in one of the
    /// policy's `identity_headers.step_up_proof` headers. Nothing else
    /// satisfies a step-up: the host cannot vouch for the person by a call,
    /// so a compromised or mistaken host path cannot wave a write through.
    StepUp,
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
    /// Current window, robust estimate from prior windows and proposed usage.
    Adaptive {
        usage: crate::adaptive::AdaptiveUsage,
        projected: u64,
    },
    /// Projected usage before admitting the response, in the units of the finding.
    Consumption {
        budget: String,
        window_seconds: u64,
        projected: u64,
        limit: u64,
    },
    /// Minimum pairwise overlap with qualifying peers, including this read.
    Campaign {
        principals: usize,
        min_shared_resources: usize,
        window_seconds: u64,
    },
    /// Group counts at the budget crossing, including the proposed read.
    Coordination {
        principals: usize,
        resources: usize,
        limit: usize,
        window_seconds: u64,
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
    /// What a host needs to prompt for a step-up and retry the request.
    /// Attached to a [`Disposition::StepUp`] finding and, with no challenge,
    /// to the `step_up_unavailable` refusal.
    StepUp {
        /// The score threshold the session reached.
        threshold: i32,
        /// How long a verified proof lets the session's low-impact writes
        /// through. It never covers a high-impact write.
        ttl_seconds: u64,
        /// For a high-impact write (one to a `command_routes` route), the id
        /// the proof must carry in its `fof_challenge` claim (beside
        /// `fof_step_up: true`, which every proof carries). It stands for
        /// exactly this action (method, path, query and body) and is good
        /// once: a person's approval of one action cannot be spent on
        /// another, or twice. `None` for a low-impact write, which any valid
        /// proof satisfies.
        challenge: Option<String>,
        /// The action being approved, as `METHOD /path`, to show the person.
        action: String,
        /// The `acr` values the proof may carry; empty accepts any.
        acr_values: Vec<String>,
        /// Longest the proof may live, in seconds, and how long the
        /// challenge stays answerable.
        max_age_seconds: u64,
    },
}

/// One detection result.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct Finding {
    pub layer: Layer,
    pub disposition: Disposition,
    pub reason: String,
    /// CWE as reported by the layer. `None` when a virtual-patch rule or
    /// invariant did not name one (the caller applies its own default) and
    /// for a [`Layer::StepUp`] finding, which reports no weakness.
    pub cwe: Option<String>,
    /// Session score after this finding was applied. When the finding was only
    /// observed this is the score enforcing would have reached
    /// ([`BehavioralScorer::shadow_score`]); 0 when the layer carries no score.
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

    // Classify trusted built-in findings by layer. Host-supplied reason
    // strings cannot impersonate a built-in category. Capacity, stale
    // state and absent/expired credentials do not establish intent.
    fn evidence(&self, penalty: &Penalty) -> Option<EvidenceScore> {
        let delta = match penalty {
            Penalty::Signal { delta, .. } => *delta,
            Penalty::None => 0,
        };
        let mut points = EvidenceScore::default();
        match (self.layer, self.reason.as_str()) {
            (Layer::SessionCanary | Layer::StaticCanary, _)
            | (Layer::Invariant, "canary_trip")
            | (Layer::Egress, "canary_egress") => points.deception = delta,
            (
                Layer::Invariant,
                "resource_scope_violation"
                | "mass_assignment_immutable_field"
                | "mass_assignment_undeclared_field",
            )
            | (Layer::JwtCapability, "jwt_scope_violation" | "jwt_resource_scope_violation") => {
                points.authorization = delta
            }
            (Layer::Ownership, _)
            | (
                Layer::Task,
                "task_identity_mismatch"
                | "task_operation_denied"
                | "task_resource_denied"
                | "task_input_denied",
            ) => points.authorization = 40,
            (Layer::Task, "task_prerequisite_missing")
            | (Layer::Catalog, "catalog_workflow_violation") => points.workflow = 35,
            (Layer::Campaign, "campaign_overlap")
            | (Layer::Coordination, "coordinated_read_budget") => points.coordination = 30,
            (Layer::Task, "task_mutations_exceeded") => points.mutations = 35,
            (Layer::JwtCallBudget, _)
            | (
                Layer::Task,
                "task_calls_exceeded" | "task_records_exceeded" | "task_bytes_exceeded",
            )
            | (
                Layer::Consumption,
                "response_byte_budget"
                | "response_record_budget"
                | "response_sensitive_budget"
                | "response_coverage_budget"
                | "response_novelty_budget",
            ) => points.collection = 35,
            (Layer::Envelope, _) => points.collection = delta,
            (Layer::Adaptive, "adaptive_deviation" | "peer_deviation") => {
                let Detail::Adaptive { usage, .. } = &self.detail else {
                    return None;
                };
                if usage.metric == "writes" {
                    points.mutations = 35;
                } else {
                    points.collection = 35;
                }
            }
            _ => return None,
        }
        Some(points)
    }

    /// How this finding is classified when it is only observed, not enforced.
    pub fn shadow_kind(&self) -> ShadowVerdictKind {
        match (self.layer, self.disposition) {
            (Layer::Custom(_), _) => ShadowVerdictKind::CustomRule,
            (Layer::Egress, _) => ShadowVerdictKind::EgressBlock,
            (_, Disposition::StepUp) => ShadowVerdictKind::StepUp,
            (_, Disposition::Divert) => ShadowVerdictKind::Shunt,
            (_, _) => ShadowVerdictKind::Block,
        }
    }

    /// True for the tripwires that fire on otherwise valid, authenticated traffic.
    pub fn is_valid_cred_anomaly(&self) -> bool {
        matches!(
            self.layer,
            Layer::SessionCanary
                | Layer::StaticCanary
                | Layer::Workflow
                | Layer::RouteTransition
                | Layer::Coordination
                | Layer::Consumption
                | Layer::Task
                | Layer::Catalog
                | Layer::Adaptive
                | Layer::Campaign
                | Layer::Prospective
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
    /// What kind of client the ingress says is calling, read from the
    /// policy's `identity_headers.client_class` headers.
    pub client_class: ClientClass,
    pub session_hash: SessionHash,
    /// CWE implied by the route alone, used when a layer has no better answer.
    pub inferred_cwe_default: &'static str,
    pub mode: Mode,
    independent_evidence: bool,
    inv_result: InvariantResult,
    ownership_match: Option<(String, Option<String>)>,
    adaptive: std::sync::OnceLock<crate::adaptive::Ticket>,
    catalog: std::sync::OnceLock<()>,
    task: std::sync::OnceLock<crate::task::Ticket>,
    would_block: WouldBlock,
}

/// Set once a finding that enforcing would have stopped the request on has
/// been observed. Shared-reference stages set it, hence the atomic.
#[derive(Debug, Default)]
struct WouldBlock(AtomicBool);

impl WouldBlock {
    fn get(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    /// Set the flag and return what it was.
    fn set(&self) -> bool {
        self.0.swap(true, Ordering::Relaxed)
    }
}

impl Clone for WouldBlock {
    fn clone(&self) -> Self {
        Self(AtomicBool::new(self.get()))
    }
}

impl RequestContext {
    pub fn enforcing(&self) -> bool {
        self.mode == Mode::Enforce
    }

    /// True once an observed finding on this request is one enforcing would
    /// have stopped it on. Always false when enforcing: there the finding is
    /// returned as `blocking` instead.
    pub fn would_block(&self) -> bool {
        self.would_block.get()
    }

    /// The ledger the next detection on this request is charged to. When
    /// observing, the first finding that would have stopped the request goes to
    /// the shadow ledger and marks the request; anything after it is reported
    /// only, because enforcing would never have evaluated it.
    fn next_charge(&self) -> Charge {
        if self.enforcing() {
            Charge::Enforce
        } else if self.would_block.set() {
            Charge::ReportOnly
        } else {
            Charge::Shadow
        }
    }

    pub fn is_verified_friendly(&self) -> bool {
        self.principal.is_some()
    }

    /// True for an authenticated principal of the `agent` actor class: the
    /// caller the cadence, client-class and step-up checks leave alone.
    pub fn is_authorized_agent(&self) -> bool {
        is_authorized_agent(self.is_verified_friendly(), &self.actor_class)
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
    /// Findings that were observed, not enforced. Any one of them would have
    /// stopped the request had the engine been enforcing; enforcing stops at
    /// the first, so only the first is charged to the session's shadow score.
    /// A [`Disposition::Divert`] finding marks a session enforcing would shunt,
    /// and a `sticky_session_shunt` one a session it would already be diverting.
    /// A [`Disposition::StepUp`] finding is never charged and only appears
    /// when nothing before it would have stopped the request.
    pub shadow: Vec<Finding>,
    /// The finding that stops this request. Always `None` when not enforcing.
    /// A [`Disposition::StepUp`] here means hold the request, not refuse it.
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
    /// Session score after response-side scoring. `None` when not enforcing:
    /// the response is then scored into the shadow ledger, and a session it
    /// takes over the shunt threshold is reported as a [`Layer::Envelope`]
    /// [`Disposition::Divert`] finding in `shadow`.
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
    exchange: Option<Arc<Exchange>>,
    policy: RwLock<PolicyConfig>,
    custom_layers: Vec<Arc<dyn CustomLayer>>,
    crypto: Arc<dyn CryptoProvider>,
    clock: SharedClock,
    scorer: Mutex<BehavioralScorer>,
    campaign: [Mutex<crate::campaign::Tracker>; 2],
    coordination: Mutex<crate::coordination::Tracker>,
    adaptive: [Mutex<crate::adaptive::Tracker>; 2],
    catalogs: [Mutex<crate::catalog::Tracker>; 2],
    tasks: Mutex<crate::task::Ledger>,
    consumption: Mutex<crate::consumption::Tracker>,
    record_hash: std::hash::RandomState,
    baseline: Mutex<BaselineLearner>,
    session_canaries: Mutex<SessionCanaryTracker>,
    session_canary_config: Option<SessionCanaryConfig>,
    decoys: Arc<dyn DecoyFactory>,
    ownership: Mutex<OwnershipTracker>,
    inflight_mutations: Mutex<HashSet<String>>,
    /// HS256 key step-up proofs are verified with. Empty: none verifies.
    step_up_secret: RwLock<Vec<u8>>,
}

/// Longest step-up proof token the engine will look at, in bytes.
const MAX_STEP_UP_PROOF_BYTES: usize = 4096;

/// Who a step-up is being decided for.
struct StepUpSubject<'a> {
    session_hash: &'a str,
    principal_id: Option<&'a str>,
    role: &'a str,
    actor_class: &'a str,
    /// Whether the caller can be shown a prompt. When it cannot, a due
    /// step-up is a refusal and no challenge is issued.
    promptable: bool,
    enforce: bool,
}

/// The action a step-up is asked for: what to show the person, and the
/// digest a challenge is bound to. The digest covers the method, the
/// canonical path, the query and the body, so a proof for one action does
/// not fit another on the same route.
fn step_up_action(req: &RequestView<'_>) -> (String, String) {
    let method = req.method.trim().to_ascii_uppercase();
    let path = PolicyConfig::canonicalize_route_path(req.path).to_ascii_lowercase();
    let digest = action_digest(&method, &path, req.query_params, req.body);
    (format!("{method} {path}"), digest)
}

/// The digest that identifies one action for a step-up: the method, the
/// route, the query string and the exact body bytes.
///
/// A login service computes this from the request it shows the person and
/// puts it in the proof's `fof_action` claim
/// ([`crate::jwt::STEP_UP_ACTION_CLAIM`]). The engine then accepts that proof
/// only on a request with the same digest, so the person approves what they
/// saw and nothing else. `raw_query` is the query string without the `?`.
///
/// It is `sha256_hex("{METHOD}\n{path}\n{q}\n{b}")`, where the path is
/// canonical and lower-case, `b` is the hex SHA-256 of the body and `q` the
/// hex SHA-256 of each decoded query key and value in order, each preceded by
/// its length as eight big-endian bytes. With no query, `q` is the SHA-256 of
/// nothing.
pub fn step_up_action_digest(method: &str, path: &str, raw_query: &str, body: &[u8]) -> String {
    let method = method.trim().to_ascii_uppercase();
    let path = PolicyConfig::canonicalize_route_path(path).to_ascii_lowercase();
    action_digest(&method, &path, &parse_query_params(raw_query), body)
}

fn action_digest(
    method: &str,
    path: &str,
    query_params: &[(String, String)],
    body: &[u8],
) -> String {
    let mut query = Vec::new();
    for (key, value) in query_params {
        for part in [key, value] {
            query.extend_from_slice(&(part.len() as u64).to_be_bytes());
            query.extend_from_slice(part.as_bytes());
        }
    }
    sha256_hex(
        format!(
            "{method}\n{path}\n{}\n{}",
            sha256_hex(&query),
            sha256_hex(body)
        )
        .as_bytes(),
    )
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
            exchange: None,
            policy: RwLock::new(policy),
            custom_layers: Vec::new(),
            crypto,
            scorer: Mutex::new(BehavioralScorer::with_clock(clock.clone())),
            campaign: Default::default(),
            coordination: Mutex::default(),
            adaptive: Default::default(),
            catalogs: Default::default(),
            tasks: Mutex::default(),
            consumption: Mutex::default(),
            record_hash: std::hash::RandomState::new(),
            baseline: Mutex::new(BaselineLearner::with_clock(clock.clone())),
            clock,
            session_canaries: Mutex::new(SessionCanaryTracker::new()),
            session_canary_config: None,
            decoys: Arc::new(MirrorDecoys),
            ownership: Mutex::new(OwnershipTracker::new()),
            inflight_mutations: Mutex::new(HashSet::new()),
            step_up_secret: RwLock::new(Vec::new()),
        }
    }

    /// Set the HS256 key step-up proofs are verified with: the key the
    /// deployment's login service signs them with after a user-verification
    /// ceremony. Replaces any earlier key; an empty key, the default, means
    /// no proof ever verifies and so no step-up can be satisfied.
    ///
    /// This is deliberately not the bearer-token secret passed to
    /// [`Engine::begin`]. Use a key of its own: under a shared key any
    /// short-lived token the login service signs for the same person, such
    /// as an access token an agent already holds, could be shown as proof
    /// that the person is present.
    pub fn set_step_up_secret(&self, secret: &[u8]) {
        *self
            .step_up_secret
            .write()
            .unwrap_or_else(PoisonError::into_inner) = secret.to_vec();
    }

    /// Enable authenticated state exchange on a fresh engine before the first
    /// request. Use a new engine and generation when changing the policy.
    pub fn enable_exchange(&mut self, config: ExchangeConfig) -> Result<(), ExchangeError> {
        if self.exchange.is_some() {
            return Err(ExchangeError::InvalidConfig);
        }
        let exchange = Arc::new(Exchange::new(config, &self.policy(), self.crypto.clone())?);
        self.scorer().exchange = Some(exchange.clone());
        self.exchange = Some(exchange);
        Ok(())
    }

    /// Take ownership of queued frames. Deliver each to every other trusted
    /// replica, in order, retaining copies on the host until acknowledged.
    pub fn drain_exchange(&self) -> Result<Batch, ExchangeError> {
        self.exchange
            .as_ref()
            .ok_or(ExchangeError::Disabled)?
            .drain()
    }

    /// Import one authenticated frame for the specified mode. Independent
    /// nodes do not coordinate simultaneous admissions through this API.
    pub fn apply_exchange(&self, frame: &[u8], mode: Mode) -> Result<Receipt, ExchangeError> {
        let policy = self.policy();
        let exchange = self.exchange.as_ref().ok_or(ExchangeError::Disabled)?;
        let now = self.clock.now_unix_secs();
        let enforce = mode == Mode::Enforce;
        exchange.receive(frame, mode, now, |event, at| {
            match event {
                Event::Score(id, points, until) => self
                    .scorer()
                    .merge_remote(id, points, until, enforce, at, now),
                Event::Partition(key, denied) => {
                    let rule = policy
                        .coordinated_reads
                        .as_ref()
                        .ok_or(ExchangeError::InvalidFrame)?;
                    if now - at > rule.window_seconds as f64 {
                        return Err(ExchangeError::Expired);
                    }
                    self.coordination
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .merge(key, rule, enforce, at, now, denied);
                }
                Event::Campaign(key, step) => {
                    let rule = policy
                        .campaign
                        .as_ref()
                        .ok_or(ExchangeError::InvalidFrame)?;
                    if !rule.accepts(step, now - at) {
                        return Err(ExchangeError::Expired);
                    }
                    self.campaign[usize::from(enforce)]
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .check_key(rule, key, step, at, true);
                }
            }
            Ok(())
        })
    }

    /// The active policy. Hold the guard briefly: replacing the policy waits on it.
    pub fn policy(&self) -> RwLockReadGuard<'_, PolicyConfig> {
        self.policy.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Mutable access to the active policy, for in-place adjustments.
    /// Obtaining a mutable guard disables exchange for this engine.
    pub fn policy_mut(&self) -> RwLockWriteGuard<'_, PolicyConfig> {
        let policy = self.policy.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(exchange) = &self.exchange {
            exchange.disable();
        }
        policy
    }

    /// Swap in a new policy and clear the read and response histories. Identity and
    /// invariants already resolved by `begin` stay on the request context.
    pub fn replace_policy(&self, policy: PolicyConfig) {
        let mut current = self.policy_mut();
        *current = policy;
        for tracker in &self.campaign {
            *tracker.lock().unwrap_or_else(PoisonError::into_inner) = Default::default();
        }
        for tracker in &self.adaptive {
            *tracker.lock().unwrap_or_else(PoisonError::into_inner) = Default::default();
        }
        *self
            .consumption
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Default::default();
        *self
            .coordination
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Default::default();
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
        let (
            principal,
            jwt_claims,
            inv_result,
            inferred_cwe_default,
            identity_headers,
            independent_evidence,
        ) = {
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
            (
                principal,
                jwt_claims,
                inv_result,
                cwe_hint,
                policy.identity_headers.clone(),
                policy.independent_evidence,
            )
        };

        let actor_class = jwt_claims
            .as_ref()
            .and_then(|c| c.actor_class())
            .or_else(|| principal.as_ref().map(|p| p.actor_class()))
            .unwrap_or("human")
            .to_string();
        let cert_header = identity_headers
            .cert_value(req.headers)
            .map(|s| s.to_string());
        let client_class = identity_headers.client_class_of(req.headers);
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
            independent_evidence,
            body_json,
            principal,
            jwt_claims,
            actor_class,
            cert_header,
            client_class,
            session_hash,
            inferred_cwe_default,
            mode,
            inv_result,
            ownership_match: None,
            adaptive: Default::default(),
            catalog: Default::default(),
            task: Default::default(),
            would_block: WouldBlock::default(),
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
        const BUILT_IN: [ScreenStep; 12] = [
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
            Engine::screen_catalog,
            Engine::screen_coordination,
        ];
        for step in BUILT_IN {
            let Some(hit) = step(self, ctx, req, layers) else {
                continue;
            };
            let already_diverted = hit.finding.layer == Layer::StickyShunt;
            // Observing, and an earlier finding on this very request is what
            // would shunt the session: that finding already says so.
            if already_diverted && ctx.would_block() {
                break;
            }
            if let Some(blocking) = self.settle(&mut shadow, ctx, hit) {
                return Screening {
                    shadow,
                    blocking: Some(blocking),
                };
            }
            // Observing a session enforcing would already be diverting: the
            // workflow and transition layers would judge it against steps that
            // enforcing never let it take, so they are not run.
            if already_diverted {
                break;
            }
        }

        // Reserve a task attempt only after any step-up challenge is resolved.
        let blocking = self
            .screen_step_up(ctx, req, layers)
            .and_then(|finding| self.settle_step_up(&mut shadow, ctx, finding))
            .or_else(|| {
                if !layers.contains(Layer::Task) || ctx.would_block() {
                    return None;
                }
                let reason = self.screen_task(ctx, req).err()?;
                self.settle(&mut shadow, ctx, Self::task_hit(reason))
            })
            .or_else(|| {
                let hit = self.screen_prospective(ctx, req, layers)?;
                self.settle(&mut shadow, ctx, hit)
            })
            .or_else(|| {
                let hit = self.screen_campaign(ctx, req, layers)?;
                self.settle(&mut shadow, ctx, hit)
            })
            .or_else(|| {
                if !layers.contains(Layer::Adaptive) || ctx.would_block() {
                    return None;
                }
                let hit = self.screen_adaptive(ctx, req)?;
                self.settle(&mut shadow, ctx, hit)
            });
        Screening { shadow, blocking }
    }

    fn adaptive_hit(error: crate::adaptive::Rejection) -> Hit {
        use crate::adaptive::Rejection;
        let (reason, detail) = match error {
            Rejection::Capacity => ("adaptive_capacity", Detail::None),
            Rejection::Stale => ("adaptive_stale_request", Detail::None),
            Rejection::Deviation(usage, projected) => {
                let peer_crossing = usage.peer.as_ref().is_some_and(|p| {
                    p.limit.is_some_and(|limit| projected > limit)
                        && p.personal_limit.is_none_or(|limit| projected <= limit)
                });
                let reason = if peer_crossing {
                    "peer_deviation"
                } else {
                    "adaptive_deviation"
                };
                (reason, Detail::Adaptive { usage, projected })
            }
        };
        let mut finding = Finding::new(Layer::Adaptive, Disposition::Deny, reason, Some("CWE-799"));
        finding.detail = detail;
        Hit {
            finding,
            penalty: Penalty::None,
        }
    }

    fn screen_adaptive(&self, ctx: &RequestContext, req: &RequestView<'_>) -> Option<Hit> {
        let principal = ctx.principal.as_ref()?;
        let policy = self.policy();
        let rules = policy.adaptive_baselines.as_ref()?;
        let sample = rules.sample(principal, &ctx.actor_class, req, &self.record_hash)?;
        let mut tracker = self.adaptive[usize::from(ctx.enforcing())]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if ctx.adaptive.get().is_some() {
            return Some(Self::adaptive_hit(crate::adaptive::Rejection::Stale));
        }
        match tracker.reserve(rules, sample, self.clock.now_unix_secs() as u64) {
            Ok(ticket) => {
                let _ = ctx.adaptive.set(ticket);
                None
            }
            Err(e) => Some(Self::adaptive_hit(e)),
        }
    }

    fn catalog_hit(reason: &'static str) -> Hit {
        Hit {
            finding: Finding::new(Layer::Catalog, Disposition::Deny, reason, Some("CWE-841")),
            penalty: Penalty::None,
        }
    }

    fn screen_catalog(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        if !layers.contains(Layer::Catalog) || ctx.would_block() {
            return None;
        }
        let policy = self.policy();
        let rules = policy.catalog_workflows.as_ref()?;
        let _ = ctx.catalog.set(());
        let binding = rules.restriction(ctx, &self.record_hash)?;
        let mut tracker = self.catalogs[usize::from(ctx.enforcing())]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        tracker
            .check(&binding, req, self.clock.now_unix_secs(), false)
            .err()
            .map(Self::catalog_hit)
    }

    fn screen_task(&self, ctx: &RequestContext, req: &RequestView<'_>) -> Result<(), &'static str> {
        let policy = self.policy();
        let Some(rules) = policy.task_authorization.as_ref() else {
            return Ok(());
        };
        // Traverse caller-controlled arrays outside the shared ledger lock.
        let ticket = rules.prepare(ctx, req)?;
        let mut ledger = self.tasks.lock().unwrap_or_else(PoisonError::into_inner);
        if ctx.task.get().is_some() {
            return Err("task_already_screened");
        }
        ledger.admit(
            rules,
            &ticket,
            ctx.enforcing(),
            self.clock.now_unix_secs() as u64,
        )?;
        ctx.task.set(ticket).map_err(|_| "task_already_screened")
    }

    /// Graduated response: a write from a session whose score has reached the
    /// envelope's `step_up_threshold`, short of a shunt, is held until it is
    /// retried with a signed step-up proof. Reads never step up, and neither
    /// does an authorized agent, which has no person to ask. When observing,
    /// the shadow score and would-be shunt decide.
    ///
    /// A high-impact write (a `command_routes` route) needs a proof bound to
    /// a challenge issued for exactly that action, good once. Any other write
    /// passes on any valid proof, and for `step_up_ttl_seconds` after one.
    /// A caller the ingress classed as not a browser cannot be prompted, so
    /// for it a due step-up is a refusal.
    fn screen_step_up(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Finding> {
        let is_read = ["GET", "HEAD", "OPTIONS"]
            .iter()
            .any(|m| req.method.eq_ignore_ascii_case(m));
        // Observing a request an earlier finding would have stopped: enforcing
        // would never have got this far.
        if !layers.contains(Layer::StepUp)
            || is_read
            || ctx.is_authorized_agent()
            || ctx.would_block()
        {
            return None;
        }
        self.step_up_finding(
            &StepUpSubject {
                session_hash: &ctx.session_hash,
                principal_id: ctx.principal_id(),
                role: ctx.principal_role(),
                actor_class: &ctx.actor_class,
                promptable: ctx.client_class != ClientClass::NonBrowser,
                enforce: ctx.enforcing(),
            },
            req,
        )
    }

    /// The step-up or refusal due for this request, or `None` when nothing is
    /// due or the proof it carries satisfies what is. Proofs are consumed and
    /// challenges issued here; no score changes.
    fn step_up_finding(&self, who: &StepUpSubject<'_>, req: &RequestView<'_>) -> Option<Finding> {
        let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
        let env = policy
            .effective_envelope(who.role, who.actor_class)
            .filter(|env| env.enabled)?;
        // An approval route is held whatever the score: a valid credential
        // following the allowed workflow gives the scorer nothing to see.
        let always = env.requires_approval(req.path);
        if !always && env.step_up_threshold <= 0 {
            return None;
        }
        let high_impact = always || policy.is_command_route(req.path);
        let now = self.clock.now_unix_secs();
        let score = {
            let mut scorer = self.scorer.lock().unwrap_or_else(PoisonError::into_inner);
            if always {
                scorer.approval_due(who.session_hash, who.enforce, Some(now))
            } else {
                scorer.step_up_due(who.session_hash, env, who.enforce, high_impact, Some(now))
            }
        }?;

        // Only a request that is due pays for the signature check and digest.
        let (action, digest) = step_up_action(req);
        // A proof that names an action is proof for that action alone.
        let proof = self
            .verified_step_up_proof(&policy, env, who.principal_id, req, now)
            .filter(|proof| proof.action.as_deref().is_none_or(|named| named == digest));
        let resolution = self
            .scorer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .resolve_step_up(StepUpAttempt {
                session_hash: who.session_hash,
                envelope: env,
                enforce: who.enforce,
                now,
                action: high_impact.then_some(digest.as_str()),
                proof: proof.as_ref(),
                issue: who.promptable,
            });
        let challenge = match resolution {
            StepUpResolution::Passed => return None,
            StepUpResolution::Held { challenge } => challenge,
        };
        let mut finding = if who.promptable {
            Finding::new(Layer::StepUp, Disposition::StepUp, "step_up_required", None)
        } else {
            Finding::new(
                Layer::StepUp,
                Disposition::Deny,
                "step_up_unavailable",
                None,
            )
        };
        finding.score = score;
        finding.detail = Detail::StepUp {
            threshold: env.step_up_threshold,
            ttl_seconds: env.step_up_ttl_seconds,
            challenge,
            action,
            acr_values: env.step_up_acr_values.clone(),
            max_age_seconds: env
                .step_up_proof_max_age_seconds
                .min(MAX_STEP_UP_PROOF_MAX_AGE_SECONDS),
        };
        Some(finding)
    }

    /// The step-up proof on the request, if it carries one that holds: signed
    /// with the step-up key, unexpired, issued with `iat` and living no
    /// longer than the envelope allows, about this caller, and at an accepted
    /// `acr`. Whether it answers a challenge is the scorer's to decide.
    fn verified_step_up_proof(
        &self,
        policy: &PolicyConfig,
        env: &BehavioralEnvelope,
        principal_id: Option<&str>,
        req: &RequestView<'_>,
        now: f64,
    ) -> Option<StepUpProof> {
        let token = policy.identity_headers.step_up_proof_of(req.headers)?;
        // Without a verified principal there is nobody for `sub` to name.
        let principal_id = principal_id.filter(|id| !id.is_empty())?;
        if token.len() > MAX_STEP_UP_PROOF_BYTES {
            return None;
        }
        let now = now as u64;
        let proof = {
            let secret = self
                .step_up_secret
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            verify_step_up_proof(token, &secret, now, self.crypto.as_ref()).ok()?
        };
        // `exp` is after now and not before `iat`: the verifier checked both.
        let max_age = env
            .step_up_proof_max_age_seconds
            .min(MAX_STEP_UP_PROOF_MAX_AGE_SECONDS);
        let short_lived = proof.exp - proof.iat <= max_age && proof.exp - now <= max_age;
        let acr_accepted = env.step_up_acr_values.is_empty()
            || proof
                .acr
                .as_ref()
                .is_some_and(|acr| env.step_up_acr_values.contains(acr));
        (short_lived && proof.sub == principal_id && acr_accepted).then_some(proof)
    }

    /// Decide what a step-up, or the refusal that stands in for one, becomes.
    /// It charges nothing in either mode. Enforcing, it is the blocking
    /// finding. Observing, it is recorded and the request is marked as one
    /// enforcing would not have forwarded, so the guards after it charge
    /// nothing and its response is not scored.
    fn settle_step_up(
        &self,
        shadow: &mut Vec<Finding>,
        ctx: &RequestContext,
        finding: Finding,
    ) -> Option<Finding> {
        if ctx.enforcing() {
            return Some(finding);
        }
        ctx.would_block.set();
        self.observe(shadow, ctx, finding);
        None
    }

    fn task_hit(reason: &'static str) -> Hit {
        Hit {
            finding: Finding::new(Layer::Task, Disposition::Deny, reason, Some("CWE-863")),
            penalty: Penalty::None,
        }
    }

    /// Decide what a hit becomes. When enforcing its penalty is applied and it
    /// is returned as the blocking finding. When observing it is recorded and
    /// evaluation goes on; its penalty goes to the shadow ledger if it is the
    /// first hit that would have stopped this request, and nowhere otherwise.
    fn settle(&self, shadow: &mut Vec<Finding>, ctx: &RequestContext, hit: Hit) -> Option<Finding> {
        let Hit {
            mut finding,
            penalty,
        } = hit;
        let charge = ctx.next_charge();
        if let Some(points) = ctx
            .independent_evidence
            .then(|| finding.evidence(&penalty))
            .flatten()
        {
            let force = matches!(penalty, Penalty::Signal { shunt: true, .. });
            finding.score = self.scorer().charge_evidence(
                &ctx.session_hash,
                points,
                force,
                charge,
                self.clock.now_unix_secs(),
            );
        } else if let Penalty::Signal { delta, shunt } = penalty {
            let now = self.clock.now_unix_secs();
            finding.score = self
                .scorer
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .charge(
                    &ctx.session_hash,
                    &finding.reason,
                    delta,
                    ctx.is_verified_friendly(),
                    shunt,
                    charge,
                    now,
                );
        }
        if !ctx.enforcing() {
            self.observe(shadow, ctx, finding);
            return None;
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

    /// A session an earlier finding already shunted or, when observing, one
    /// that enforcing would have shunted by now.
    fn screen_sticky_shunt(
        &self,
        ctx: &RequestContext,
        _req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        let already_shunted = layers.contains(Layer::StickyShunt) && {
            let mut scorer = self.scorer.lock().unwrap_or_else(PoisonError::into_inner);
            if ctx.enforcing() {
                scorer.is_shunted(&ctx.session_hash, None)
            } else {
                scorer.would_shunt(&ctx.session_hash, None)
            }
        };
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

    fn screen_prospective(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        if !layers.contains(Layer::Prospective) || ctx.would_block() {
            return None;
        }
        let principal = ctx.principal.as_ref()?;
        let policy = self.policy();
        let rule = policy.prospective_scoring.as_ref()?;
        let env = policy
            .effective_envelope(ctx.principal_role(), &ctx.actor_class)
            .filter(|e| e.enabled)?;
        let catalog = ctx
            .catalog
            .get()
            .and(policy.catalog_workflows.as_ref())
            .and_then(|rules| rules.group(ctx, req, &self.record_hash));
        let mut inherited;
        let effective = if let Some(wide) = policy.behavioral_envelope.as_ref().filter(|w| {
            w.enabled && !w.console_only_roles.is_empty() && env.console_only_roles.is_empty()
        }) {
            inherited = env.clone();
            inherited
                .console_only_roles
                .clone_from(&wide.console_only_roles);
            &inherited
        } else {
            env
        };
        let (signals, score) = self.scorer().prospective_crossing(
            &Caller {
                session_hash: &ctx.session_hash,
                principal: Some(principal),
                actor_class: &ctx.actor_class,
                is_verified_friendly: true,
            },
            &TrafficStep {
                method: req.method,
                path: req.path,
                query_params: req.query_params,
                response_rows: 0,
            },
            ctx.client_class,
            effective,
            ctx.enforcing(),
            (catalog, rule, ctx.independent_evidence),
        )?;
        let mut finding = Finding::new(
            Layer::Prospective,
            Disposition::Divert,
            &signals,
            Some("CWE-799"),
        );
        finding.score = score;
        Some(Hit {
            finding,
            penalty: Penalty::None,
        })
    }

    /// Check the proposed workflow step before forwarding.
    fn screen_campaign(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        if !layers.contains(Layer::Campaign)
            || ctx.would_block()
            || !req.method.eq_ignore_ascii_case("GET")
        {
            return None;
        }
        let who = ctx.principal.as_ref()?;
        let policy = self.policy();
        let rule = policy.campaign.as_ref()?;
        let (resource, suffix) =
            policy.scoped_action(&crate::invariants::percent_decode(req.path))?;
        if policy.resource_scope(&resource)? != who.scope {
            return None;
        }
        let step = rule.step(who, suffix)?;
        let mut tracker = self.campaign[usize::from(ctx.enforcing())]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.now_unix_secs();
        let hit = if let Some(exchange) = &self.exchange {
            let key = exchange.read_key(who, &resource);
            let result = tracker.check_key(rule, key, step, now, false);
            if result.is_none() {
                exchange.campaign(ctx.enforcing(), now, key, step);
            }
            result
        } else {
            tracker.check(rule, who, &resource, step, now)
        }?;
        let mut finding = Finding::new(
            Layer::Campaign,
            Disposition::Deny,
            "campaign_overlap",
            Some("CWE-799"),
        );
        finding.detail = Detail::Campaign {
            principals: hit.principals,
            min_shared_resources: hit.shared,
            window_seconds: hit.seconds,
        };
        Some(Hit {
            finding,
            penalty: Penalty::None,
        })
    }

    /// Count eligible read attempts at screening, before any upstream work.
    /// A denial does not consume budget or refresh the breach lifetime.
    fn screen_coordination(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        if !layers.contains(Layer::Coordination)
            || ctx.would_block()
            || !req.method.eq_ignore_ascii_case("GET")
        {
            return None;
        }
        let principal = ctx.principal.as_ref()?;
        let policy = self.policy();
        let rule = policy.coordinated_reads.as_ref()?;
        if principal.principal_id.trim().is_empty()
            || principal.scope.trim().is_empty()
            || rule
                .exempt_roles
                .iter()
                .any(|role| role.eq_ignore_ascii_case(principal.role.trim()))
        {
            return None;
        }
        let resource =
            policy.extract_scoped_resource(&crate::invariants::percent_decode(req.path))?;
        if policy.resource_scope(&resource)? != principal.scope {
            return None;
        }
        let mut tracker = self
            .coordination
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.now_unix_secs();
        let mut boundary_score = None;
        let check = ctx.independent_evidence.then_some(|| {
            let mut scorer = self.scorer();
            // Filling the budget is allowed. It can contribute weak evidence,
            // but must never be sufficient by itself even at a low threshold.
            let weight = 20.min(scorer.shunt_threshold.saturating_sub(1));
            if weight <= 0 {
                return false;
            }
            let charge = if ctx.enforcing() {
                Charge::Enforce
            } else {
                Charge::Shadow
            };
            let score = scorer.charge_evidence(
                &ctx.session_hash,
                EvidenceScore {
                    coordination: weight,
                    ..Default::default()
                },
                false,
                charge,
                now,
            );
            if score >= scorer.shunt_threshold {
                boundary_score = Some(score);
                return true;
            }
            false
        });
        let evidence = if let Some(exchange) = &self.exchange {
            let key = exchange.read_key(principal, &resource);
            let result = tracker.admit_key(key, rule, ctx.enforcing(), now, check);
            if boundary_score.is_none() {
                exchange.partition(ctx.enforcing(), now, key, result.is_some());
            }
            result
        } else {
            tracker.admit_with_check(principal, &resource, rule, ctx.enforcing(), now, check)
        }?;
        let mut finding = if let Some(score) = boundary_score {
            let mut hit = Finding::new(
                Layer::Coordination,
                Disposition::Divert,
                "coordinated_read_corroborated",
                Some("CWE-799"),
            );
            hit.score = score;
            hit
        } else {
            Finding::new(
                Layer::Coordination,
                Disposition::Deny,
                "coordinated_read_budget",
                Some("CWE-799"),
            )
        };
        finding.detail = Detail::Coordination {
            principals: evidence.principals,
            resources: evidence.resources,
            limit: rule.max_distinct_resources,
            window_seconds: rule.window_seconds,
        };
        Some(Hit {
            finding,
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
    /// The scorer records the signal itself, in the ledger the request is charged to.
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
            let caller = Caller {
                session_hash: &ctx.session_hash,
                principal: ctx.principal.as_ref(),
                actor_class: "human",
                is_verified_friendly: ctx.is_verified_friendly(),
            };
            // Look before charging: the request is only marked as one that
            // would have been stopped if there is a violation.
            let now = Some(self.clock.now_unix_secs());
            scorer.check_workflow_prerequisite_charged(
                &caller,
                req.path,
                &policy,
                Charge::ReportOnly,
                now,
            )?;
            scorer.check_workflow_prerequisite_charged(
                &caller,
                req.path,
                &policy,
                ctx.next_charge(),
                now,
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
    /// The scorer records the signal itself, in the ledger the request is charged to.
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
            let caller = Caller {
                session_hash: &ctx.session_hash,
                principal: ctx.principal.as_ref(),
                actor_class: &ctx.actor_class,
                is_verified_friendly: ctx.is_verified_friendly(),
            };
            let now = Some(self.clock.now_unix_secs());
            scorer.check_route_transition_charged(
                &caller,
                req.path,
                &policy,
                Charge::ReportOnly,
                now,
            )?;
            scorer.check_route_transition_charged(
                &caller,
                req.path,
                &policy,
                ctx.next_charge(),
                now,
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
                    if let Some(blocking) = self.settle(
                        &mut shadow,
                        ctx,
                        Hit {
                            finding,
                            penalty: Penalty::None,
                        },
                    ) {
                        return Guarding {
                            shadow,
                            blocking: Some(blocking),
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
                    let now = self.clock.now_unix_secs();
                    finding.score = self
                        .scorer
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .charge(
                            &ctx.session_hash,
                            "grpc_payload_violation",
                            60,
                            friendly,
                            true,
                            ctx.next_charge(),
                            now,
                        );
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
    /// So does a session a step-up is due for (`step_up_unavailable`): frames
    /// on an open connection cannot be held for a prompt one by one, so the
    /// connection is not opened until the session has shown a valid step-up
    /// proof, on a write or on the upgrade request itself.
    /// It records no score signal.
    pub fn screen_upgrade(
        &self,
        req: &RequestView<'_>,
        jwt_secret: Option<&[u8]>,
    ) -> UpgradeScreening {
        let (session_hash, principal, actor_class) = {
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
            if policy.task_authorization.is_some() {
                return UpgradeScreening {
                    session_hash,
                    blocking: Some(Self::task_hit("task_upgrade_denied").finding),
                    frames: WsSession::new(Vec::new()),
                };
            }
            let actor_class = auth
                .as_ref()
                .and_then(|(principal, claims)| {
                    claims
                        .as_ref()
                        .and_then(|c| c.actor_class())
                        .or(Some(principal.actor_class()))
                })
                .unwrap_or("human")
                .to_string();
            (
                session_hash,
                auth.map(|(principal, _)| principal),
                actor_class,
            )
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
        let blocking = if !inv_result.allowed {
            Some(Finding::new(
                Layer::Invariant,
                Disposition::Deny,
                inv_result.reason.as_deref().unwrap_or("ws_invariant"),
                Some(inv_result.cwe.as_deref().unwrap_or("CWE-20")),
            ))
        } else if is_authorized_agent(principal.is_some(), &actor_class) {
            None
        } else {
            self.step_up_finding(
                &StepUpSubject {
                    session_hash: &session_hash,
                    principal_id: principal.as_ref().map(|p| p.principal_id.as_str()),
                    role: principal.as_ref().map_or("", |p| p.role.as_str()),
                    actor_class: &actor_class,
                    promptable: false,
                    enforce: true,
                },
                req,
            )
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
        response_body: Option<&ResponseBody<'_>>,
        apply: bool,
        shadow: &mut Vec<Finding>,
    ) -> Option<EnvelopeOutcome> {
        let (maybe_env, workflow_lookback, catalog) = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            let policy_wide = policy
                .behavioral_envelope
                .as_ref()
                .filter(|env| env.enabled);
            let mut effective = policy
                .effective_envelope(ctx.principal_role(), &ctx.actor_class)
                .cloned();
            // Which roles are console-only is said once, on the policy-wide
            // envelope; a role envelope that names none inherits them.
            if let (Some(env), Some(wide)) = (effective.as_mut(), policy_wide) {
                if env.console_only_roles.is_empty() {
                    env.console_only_roles.clone_from(&wide.console_only_roles);
                }
            }
            (
                effective,
                policy_wide.map_or(0, |env| env.workflow_lookback_seconds),
                ctx.catalog
                    .get()
                    .and(response_body)
                    .and(policy.catalog_workflows.as_ref())
                    .and_then(|rules| rules.group(ctx, req, &self.record_hash)),
            )
        };
        let env = match maybe_env {
            // Prerequisites are checked against the policy-wide envelope, so
            // its lookback decides how long this step is remembered for them,
            // whichever role envelope scores the step.
            Some(mut env) if env.enabled => {
                env.workflow_lookback_seconds = workflow_lookback;
                env
            }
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
            .map(ResponseBody::rows)
            .unwrap_or(0);
        let verdict = self
            .scorer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .evaluate_catalog_traffic(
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
                ctx.client_class,
                &env,
                apply,
                (None, catalog, ctx.independent_evidence),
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
            let mut finding = Finding::new(
                Layer::Envelope,
                Disposition::Divert,
                &outcome.signals,
                Some("CWE-799"),
            );
            finding.score = outcome.score;
            self.observe(shadow, ctx, finding);
        }
        Some(outcome)
    }

    /// Active category contributions to one bound session's score.
    pub fn session_evidence(&self, session: &str, mode: Mode) -> EvidenceScore {
        self.scorer().evidence(session, mode == Mode::Observe, None)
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
        let independent = self.policy().independent_evidence;
        self.scorer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .review_with_evidence(mode == Mode::Enforce, None, independent)
    }

    /// Observe a mirrored request that will never be forwarded. Never enforces.
    ///
    /// The envelope is scored into the shadow ledger, so `would_shunt` builds
    /// up across requests as a real score would. A request that
    /// [`Engine::screen`] already found enforcing would have stopped
    /// ([`RequestContext::would_block`]) is not scored.
    pub fn evaluate_mirror(&self, ctx: &RequestContext, req: &RequestView<'_>) -> MirrorEvaluation {
        self.observe_baseline(ctx, req, 200, 0);
        let mut shadow = Vec::new();
        let envelope = if ctx.would_block() {
            None
        } else {
            self.score_envelope(ctx, req, None, false, &mut shadow)
        };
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
        self.evaluate_response_with_size(ctx, req, status_code, body, body.len() as u64)
    }

    /// Evaluate a response with a trusted total body size when the host
    /// supplies only part of it. JSON checks still need a complete body.
    pub fn evaluate_response_with_size(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        status_code: u16,
        body: &[u8],
        total_bytes: u64,
    ) -> ResponseEvaluation {
        let mut eval = ResponseEvaluation::default();
        let response = ResponseBody::new(body);
        let is_2xx = (200..300).contains(&status_code);

        if is_2xx {
            eval.newly_owned = self.learn_ownership(ctx, &response);
        }

        // All traffic is observed when observing; only friendly 2xx when enforcing.
        if !ctx.enforcing() || (ctx.is_verified_friendly() && is_2xx) {
            self.observe_baseline(ctx, req, status_code, response.rows());
        }

        let bytes = total_bytes.max(body.len() as u64);
        if let Some(hit) = self.gate_egress(ctx, req, &response, bytes, is_2xx) {
            eval.blocking = self.settle(&mut eval.shadow, ctx, hit);
            return eval;
        }

        // Decoys go in after the egress gate and only when enforcing, so observing
        // never changes a response.
        if ctx.enforcing() && is_2xx {
            (eval.rewritten_body, eval.injections) = self.inject_canaries(ctx, req, body);
        }

        // Enforcing would have stopped this request before it was forwarded (or
        // stopped its response at the egress gate just now), so the response is
        // one the session would never have earned a score from.
        if ctx.would_block() {
            return eval;
        }

        if ctx.enforcing() {
            eval.response_score = Some(self.score_response(ctx, req, status_code));
        } else {
            self.observe_response_score(ctx, req, status_code, &mut eval.shadow);
        }

        // Valid-credential behaviour: authenticated agents use their role envelope and
        // are exempt from cadence signals; humans and telemetry keep the strict checks.
        if is_2xx {
            eval.envelope =
                self.score_envelope(ctx, req, Some(&response), ctx.enforcing(), &mut eval.shadow);
            if let Some(ticket) = ctx.adaptive.get() {
                let shunted = {
                    let mut scorer = self.scorer();
                    if ctx.enforcing() {
                        scorer.is_shunted(&ctx.session_hash, None)
                    } else {
                        scorer.would_shunt(&ctx.session_hash, None)
                    }
                };
                if !shunted && !ctx.would_block() {
                    self.adaptive[usize::from(ctx.enforcing())]
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .complete(ticket);
                }
            }
        }

        eval
    }

    /// Inspect adaptive training progress and current limits without recording traffic.
    pub fn adaptive_usage(
        &self,
        principal_id: &str,
        scope: &str,
        mode: Mode,
    ) -> Vec<crate::adaptive::AdaptiveUsage> {
        let policy = self.policy();
        let Some(rules) = policy.adaptive_baselines.as_ref() else {
            return vec![];
        };
        self.adaptive[usize::from(mode == Mode::Enforce)]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .usage(
                rules,
                principal_id,
                scope,
                &self.record_hash,
                self.clock.now_unix_secs() as u64,
            )
    }

    /// Off-path review of one principal's admitted usage and active peers.
    pub fn response_usage(
        &self,
        principal_id: &str,
        scope: &str,
        mode: Mode,
    ) -> Vec<crate::consumption::ResponseUsage> {
        let policy = self.policy();
        self.consumption
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .usage(
                &policy.response_budgets,
                principal_id,
                scope,
                mode == Mode::Enforce,
                self.clock.now_unix_secs(),
            )
    }

    /// First apply the existing egress checks. Only successful responses
    /// that would reach the caller consume budget, before decoy injection.
    fn gate_egress(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        body: &ResponseBody<'_>,
        bytes: u64,
        is_2xx: bool,
    ) -> Option<Hit> {
        let policy = self.policy();
        let json = match inspect_egress(&policy, body, ctx.principal.as_ref()) {
            Ok(json) => json,
            Err(reason) => {
                return Some(Hit {
                    finding: Finding::new(
                        Layer::Egress,
                        Disposition::Divert,
                        reason,
                        Some(ctx.inferred_cwe_default),
                    ),
                    penalty: Penalty::Signal {
                        delta: 100,
                        shunt: true,
                    },
                })
            }
        };
        // An error or redirect must never carry unbudgeted task data.
        if ctx.would_block() {
            return None;
        }
        if !is_2xx {
            return (ctx.task.get().is_some() && bytes > 0)
                .then(|| Self::task_hit("task_error_body_denied"));
        }
        let principal = ctx.principal.as_ref()?;
        let samples = crate::consumption::samples(
            &policy.response_budgets,
            principal,
            req.path,
            json,
            bytes,
            &self.record_hash,
        );
        let binding = ctx
            .catalog
            .get()
            .and(policy.catalog_workflows.as_ref())
            .and_then(|r| r.restriction(ctx, &self.record_hash));
        if samples.is_empty()
            && ctx.task.get().is_none()
            && binding.is_none()
            && ctx.adaptive.get().is_none()
        {
            return None;
        }
        let task = if let Some(ticket) = ctx.task.get() {
            let Some(rules) = policy.task_authorization.as_ref() else {
                return Some(Self::task_hit("task_policy_changed"));
            };
            if body
                .valid_text()
                .is_none_or(|text| bytes != text.len() as u64)
            {
                return Some(Self::task_hit("task_response_incomplete"));
            }
            let records = match rules.response_records(
                ticket,
                ctx,
                self.clock.now_unix_secs() as u64,
                json,
                bytes,
            ) {
                Ok(n) => n,
                Err(reason) => return Some(Self::task_hit(reason)),
            };
            let ledger = self.tasks.lock().unwrap_or_else(PoisonError::into_inner);
            if let Err(reason) =
                ledger.check_response(rules, ticket, ctx.enforcing(), records, bytes)
            {
                return Some(Self::task_hit(reason));
            }
            Some((ledger, rules, ticket, records))
        } else {
            None
        };
        // Keep task, catalog, adaptive and rolling budget checks atomic, in that lock order.
        let catalog = if let Some(binding) = binding {
            let mut tracker = self.catalogs[usize::from(ctx.enforcing())]
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match tracker.check(&binding, req, self.clock.now_unix_secs(), true) {
                Ok(pending) => Some((tracker, pending)),
                Err(reason) => return Some(Self::catalog_hit(reason)),
            }
        } else {
            None
        };
        let adaptive = if let Some(ticket) = ctx.adaptive.get() {
            let Some(rules) = policy.adaptive_baselines.as_ref() else {
                return Some(Self::adaptive_hit(crate::adaptive::Rejection::Stale));
            };
            let mut tracker = self.adaptive[usize::from(ctx.enforcing())]
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Err(e) =
                tracker.response(rules, ticket, bytes, self.clock.now_unix_secs() as u64)
            {
                return Some(Self::adaptive_hit(e));
            }
            Some((tracker, ticket))
        } else {
            None
        };
        let excess = if samples.is_empty() {
            None
        } else {
            self.consumption
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .admit(
                    principal,
                    ctx.enforcing(),
                    samples,
                    self.clock.now_unix_secs(),
                )
                .err()
        };
        let Some(excess) = excess else {
            if let Some((mut tracker, ticket)) = adaptive {
                tracker.commit(ticket, bytes);
            }
            if let Some((mut tracker, pending)) = catalog {
                tracker.commit(pending)
            }
            if let Some((mut ledger, rules, ticket, records)) = task {
                ledger.commit(rules, ticket, ctx.enforcing(), records, bytes)
            }
            return None;
        };
        let mut finding = Finding::new(
            Layer::Consumption,
            Disposition::Deny,
            excess.reason,
            Some("CWE-799"),
        );
        finding.detail = Detail::Consumption {
            budget: excess.budget,
            window_seconds: excess.window_seconds,
            projected: excess.projected,
            limit: excess.limit,
        };
        Some(Hit {
            finding,
            penalty: Penalty::None,
        })
    }

    /// Bind resources the caller just created or first touched to that caller.
    /// Returns the `(route_prefix, resource_id)` pairs that were newly bound.
    fn learn_ownership(
        &self,
        ctx: &RequestContext,
        body: &ResponseBody<'_>,
    ) -> Vec<(String, String)> {
        let mut newly_owned = Vec::new();
        let (Some((owner_prefix, opt_res_id)), Some(caller_id)) =
            (&ctx.ownership_match, ctx.principal_id())
        else {
            return newly_owned;
        };
        // Do the parse and ID extraction outside the shared ownership lock.
        let ids = if opt_res_id.is_none() {
            body.json().map(extract_resource_ids).unwrap_or_default()
        } else {
            Vec::new()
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
        } else {
            for id in ids {
                bind(&id);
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
                &BaselineExchange {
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

    /// Signature of the request a response answers, for telling distinct
    /// error-provoking payloads apart.
    fn payload_signature(req: &RequestView<'_>) -> String {
        let mut sorted_q = req.query_params.to_vec();
        sorted_q.sort();
        let body_preview = &req.body[..req.body.len().min(256)];
        let sig_input = format!(
            "{}:{}:{:?}:{:?}",
            req.method, req.path, sorted_q, body_preview
        );
        sha256_hex(sig_input.as_bytes())[..16].to_string()
    }

    /// The policy-wide envelope's limit on distinct `404` paths and its
    /// window in seconds; `(0, _)` when it is off.
    fn unknown_id_limits(&self) -> (usize, f64) {
        let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
        policy
            .behavioral_envelope
            .as_ref()
            .filter(|env| env.enabled)
            .map_or((0, 300.0), |env| {
                (
                    env.max_distinct_not_found,
                    env.not_found_window_seconds as f64,
                )
            })
    }

    /// Response-side behavioural scoring: error oracles, 404 sweeps and
    /// identifier guessing.
    fn score_response(&self, ctx: &RequestContext, req: &RequestView<'_>, status_code: u16) -> i32 {
        let (threshold, window) = self.unknown_id_limits();
        let mut scorer = self.scorer.lock().unwrap_or_else(PoisonError::into_inner);
        scorer.unknown_id_threshold = threshold;
        scorer.unknown_id_window = window;
        scorer.record_response(
            &ctx.session_hash,
            req.path,
            status_code,
            &Self::payload_signature(req),
            ctx.is_verified_friendly(),
            None,
        )
    }

    /// Response-side behavioural scoring when observing: the same detection,
    /// charged to the shadow ledger. Enforcing reports a shunt earned this way
    /// only through the session's state, so here the response that takes the
    /// session over the threshold is reported as a finding.
    fn observe_response_score(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        status_code: u16,
        shadow: &mut Vec<Finding>,
    ) {
        let (threshold, window) = self.unknown_id_limits();
        let (was_flagged, verdict) = {
            let mut scorer = self.scorer.lock().unwrap_or_else(PoisonError::into_inner);
            scorer.unknown_id_threshold = threshold;
            scorer.unknown_id_window = window;
            let now = Some(self.clock.now_unix_secs());
            (
                scorer.would_shunt(&ctx.session_hash, now),
                scorer.observe_response(
                    &ctx.session_hash,
                    req.path,
                    status_code,
                    &Self::payload_signature(req),
                    ctx.is_verified_friendly(),
                    now,
                ),
            )
        };
        if was_flagged || !verdict.would_shunt {
            return;
        }
        let signals: Vec<&str> = verdict
            .triggered_signals
            .iter()
            .map(|(name, _)| *name)
            .collect();
        let mut finding = Finding::new(
            Layer::Envelope,
            Disposition::Divert,
            &signals.join(","),
            Some("CWE-799"),
        );
        finding.score = verdict.score;
        self.observe(shadow, ctx, finding);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::BehavioralEnvelope;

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

    fn clocked_engine(configure: impl FnOnce(&mut PolicyConfig)) -> (Engine, Arc<ManualClock>) {
        let mut policy = crate::testing::sample_policy();
        configure(&mut policy);
        let clock = Arc::new(ManualClock(Mutex::new(10_000.0)));
        let engine =
            Engine::with_clock(policy, Arc::new(crate::testing::TestCrypto), clock.clone());
        (engine, clock)
    }

    /// Fan-out only, with an actuate route that needs a status read first.
    fn parity_envelope() -> BehavioralEnvelope {
        let mut workflow = HashMap::new();
        workflow.insert("/plc/actuate".to_string(), vec!["/plc/status".to_string()]);
        BehavioralEnvelope {
            enabled: true,
            max_distinct_resources: 2,
            max_distinct_routes: 0,
            min_machine_cadence_ms: 0,
            llm_chain_min_ms: 0,
            workflow_prerequisites: workflow,
            ..BehavioralEnvelope::default()
        }
    }

    /// Replay `(seconds, method, path, status)` steps the way a host does:
    /// a blocked request is not forwarded, so its response is never evaluated.
    /// Returns, per step, whether the session is (or would be) shunted after it.
    fn replay(
        engine: &Engine,
        clock: &ManualClock,
        mode: Mode,
        steps: &[(f64, &str, &str, u16)],
    ) -> Vec<bool> {
        let start = clock.now_unix_secs();
        let mut flagged = Vec::new();
        for (at, method, path, status) in steps {
            *clock.0.lock().unwrap() = start + at;
            let req = view(method, path);
            let mut ctx = engine.begin(&req, None, mode);
            let screening = engine.screen(&ctx, &req);
            let mut blocked = screening.blocking.is_some();
            if !blocked {
                blocked = engine.guard(&mut ctx, &req).blocking.is_some();
            }
            if !blocked {
                blocked = engine
                    .evaluate_response(&ctx, &req, *status, b"{}")
                    .blocking
                    .is_some();
            }
            assert!(
                mode == Mode::Enforce || !blocked,
                "observing blocks nothing"
            );
            let mut scorer = engine.scorer();
            flagged.push(match mode {
                Mode::Enforce => scorer.is_shunted(&ctx.session_hash, None),
                Mode::Observe => scorer.would_shunt(&ctx.session_hash, None),
            });
        }
        flagged
    }

    /// Run the same steps through an enforcing and an observing engine and
    /// check they flag the session at the same step. Returns the observing
    /// engine and the per-step flags.
    fn assert_parity(
        configure: impl Fn(&mut PolicyConfig),
        steps: &[(f64, &str, &str, u16)],
    ) -> (Engine, Vec<bool>) {
        let (enforcing, enforcing_clock) = clocked_engine(&configure);
        let (observing, observing_clock) = clocked_engine(&configure);
        let enforced = replay(&enforcing, &enforcing_clock, Mode::Enforce, steps);
        let observed = replay(&observing, &observing_clock, Mode::Observe, steps);
        assert_eq!(observed, enforced, "observe and enforce must flag alike");

        let session = observing
            .begin(&view("GET", "/"), None, Mode::Observe)
            .session_hash;
        let mut scorer = observing.scorer();
        assert_eq!(scorer.get_score(&session, None), 0);
        assert!(!scorer.is_shunted(&session, None));
        assert_eq!(scorer.active_shunt_count(None), 0);
        drop(scorer);
        (observing, observed)
    }

    #[test]
    fn observing_flags_a_session_that_crosses_on_signals_seconds_apart() {
        // Error-oracle burst (25) from three failing payloads, then a resource
        // fan-out (40) a few seconds later: 65 only when the two are added up.
        let steps = [
            (0.0, "POST", "/login/a", 500),
            (1.0, "POST", "/login/b", 500),
            (2.0, "POST", "/login/c", 500),
            (5.0, "GET", "/orders/1", 200),
            (6.0, "GET", "/orders/2", 200),
            (7.0, "GET", "/orders/3", 200),
            (8.0, "GET", "/orders/3", 200),
        ];
        let (observing, flagged) =
            assert_parity(|p| p.behavioral_envelope = Some(parity_envelope()), &steps);
        assert_eq!(flagged, [false, false, false, false, false, true, true]);

        // From then on the session is reported as one enforcing would divert.
        let req = view("GET", "/orders/3");
        let ctx = observing.begin(&req, None, Mode::Observe);
        let screening = observing.screen(&ctx, &req);
        assert!(screening.blocking.is_none());
        assert_eq!(screening.shadow.len(), 1);
        assert_eq!(screening.shadow[0].layer, Layer::StickyShunt);
        assert_eq!(screening.shadow[0].disposition, Disposition::Divert);
        assert!(ctx.would_block());
    }

    #[test]
    fn observing_reports_the_response_that_takes_a_session_over_the_threshold() {
        // Three sweeps of six 404s: 3 x 20, with no finding of its own when enforcing.
        let paths: Vec<String> = (0..18).map(|i| format!("/admin/{i}")).collect();
        let steps: Vec<(f64, &str, &str, u16)> = paths
            .iter()
            .enumerate()
            .map(|(i, path)| (i as f64 * 0.2, "GET", path.as_str(), 404))
            .collect();
        let (enforcing, enforcing_clock) = clocked_engine(|_| {});
        let (observing, observing_clock) = clocked_engine(|_| {});
        let enforced = replay(&enforcing, &enforcing_clock, Mode::Enforce, &steps);
        assert_eq!(enforced.iter().filter(|f| **f).count(), 1);

        let (last, earlier) = steps.split_last().unwrap();
        let observed = replay(&observing, &observing_clock, Mode::Observe, earlier);
        assert_eq!(observed, enforced[..earlier.len()]);

        *observing_clock.0.lock().unwrap() = 10_000.0 + last.0;
        let req = view(last.1, last.2);
        let ctx = observing.begin(&req, None, Mode::Observe);
        let eval = observing.evaluate_response(&ctx, &req, last.3, b"{}");
        assert!(eval.blocking.is_none() && eval.response_score.is_none());
        assert_eq!(eval.shadow.len(), 1);
        assert_eq!(eval.shadow[0].layer, Layer::Envelope);
        assert_eq!(eval.shadow[0].disposition, Disposition::Divert);
        assert_eq!(eval.shadow[0].reason, "route_sweep");
        assert_eq!(eval.shadow[0].score, 60);
        assert!(observing.scorer().would_shunt(&ctx.session_hash, None));
        assert!(!observing.scorer().is_shunted(&ctx.session_hash, None));
    }

    #[test]
    fn observing_charges_only_the_finding_enforcing_would_have_stopped_on() {
        // One request is refused by a custom layer (10, no shunt) and also
        // breaks a workflow prerequisite (60, shunts). Enforcing stops at the
        // first and never evaluates the second, so the session is not shunted.
        let build = || {
            let (mut engine, clock) = clocked_engine(|p| {
                let mut envelope = parity_envelope();
                envelope.workflow_prerequisites.insert(
                    "/teapot/actuate".to_string(),
                    vec!["/plc/status".to_string()],
                );
                p.behavioral_envelope = Some(envelope);
            });
            engine.add_layer(Arc::new(RejectTeapots));
            (engine, clock)
        };
        let req = view("POST", "/teapot/actuate");

        let (enforcing, _) = build();
        let ctx = enforcing.begin(&req, None, Mode::Enforce);
        let blocking = enforcing.screen(&ctx, &req).blocking.expect("blocked");
        assert_eq!(blocking.layer, Layer::Custom("teapot"));
        assert_eq!(enforcing.scorer().get_score(&ctx.session_hash, None), 10);
        assert!(!enforcing.scorer().is_shunted(&ctx.session_hash, None));

        let (observing, _) = build();
        let ctx = observing.begin(&req, None, Mode::Observe);
        assert!(!ctx.would_block());
        let screening = observing.screen(&ctx, &req);
        assert!(screening.blocking.is_none());
        let layers: Vec<Layer> = screening.shadow.iter().map(|f| f.layer).collect();
        assert_eq!(layers, [Layer::Custom("teapot"), Layer::Workflow]);
        assert_eq!(screening.shadow[0].score, 10);
        assert_eq!(
            screening.shadow[1].score, 70,
            "what it would lead to, not charged"
        );
        assert!(ctx.would_block());
        assert_eq!(observing.scorer().shadow_score(&ctx.session_hash, None), 10);
        assert!(!observing.scorer().would_shunt(&ctx.session_hash, None));
        assert_eq!(observing.scorer().get_score(&ctx.session_hash, None), 0);

        // Enforcing would not have forwarded it, so its response scores nothing.
        let eval = observing.evaluate_response(&ctx, &req, 200, b"{}");
        assert!(eval.envelope.is_none() && eval.shadow.is_empty());
        let mirrored = observing.evaluate_mirror(&ctx, &req);
        assert!(mirrored.envelope.is_none() && mirrored.shadow.is_empty());
        assert_eq!(observing.scorer().shadow_score(&ctx.session_hash, None), 10);
    }

    #[test]
    fn the_request_that_would_shunt_is_not_also_reported_as_already_shunted() {
        let (observing, _) = clocked_engine(|p| {
            p.behavioral_envelope = Some(parity_envelope());
            p.restricted_prefixes = vec!["/admin".to_string()];
        });
        let req = view("GET", "/admin/users");
        let ctx = observing.begin(&req, None, Mode::Observe);
        let screening = observing.screen(&ctx, &req);
        let layers: Vec<Layer> = screening.shadow.iter().map(|f| f.layer).collect();
        assert_eq!(layers, [Layer::Invariant]);
        assert_eq!(screening.shadow[0].score, 80);
        assert!(observing.scorer().would_shunt(&ctx.session_hash, None));

        let clean = view("GET", "/health");
        let next = observing.begin(&clean, None, Mode::Observe);
        let screening = observing.screen(&next, &clean);
        let layers: Vec<Layer> = screening.shadow.iter().map(|f| f.layer).collect();
        assert_eq!(layers, [Layer::StickyShunt]);
    }

    #[test]
    fn observing_matches_enforcing_on_a_workflow_violation() {
        let steps = [
            (0.0, "GET", "/orders/1", 200),
            (3.0, "POST", "/plc/actuate", 200),
            (4.0, "GET", "/orders/1", 200),
        ];
        let (_, flagged) =
            assert_parity(|p| p.behavioral_envelope = Some(parity_envelope()), &steps);
        assert_eq!(flagged, [false, true, true]);

        let in_order = [
            (0.0, "GET", "/plc/status", 200),
            (3.0, "POST", "/plc/actuate", 200),
        ];
        let (_, flagged) = assert_parity(
            |p| p.behavioral_envelope = Some(parity_envelope()),
            &in_order,
        );
        assert_eq!(flagged, [false, false]);
    }

    #[test]
    fn workflow_lookback_reaches_past_the_window_in_both_modes() {
        // Read, think for 40 s (longer than the 30 s window), then act.
        let steps = [
            (0.0, "GET", "/plc/status", 200),
            (40.0, "POST", "/plc/actuate", 200),
        ];
        let with_lookback = |lookback: u64| {
            move |p: &mut PolicyConfig| {
                let mut envelope = parity_envelope();
                envelope.workflow_lookback_seconds = lookback;
                p.behavioral_envelope = Some(envelope);
                // A role envelope scores the step; the policy-wide lookback still applies.
                p.role_envelopes.insert(
                    "human".to_string(),
                    BehavioralEnvelope {
                        enabled: true,
                        min_machine_cadence_ms: 0,
                        llm_chain_min_ms: 0,
                        ..BehavioralEnvelope::default()
                    },
                );
            }
        };
        let (_, flagged) = assert_parity(with_lookback(0), &steps);
        assert_eq!(flagged, [false, true], "no lookback: the read has expired");
        let (_, flagged) = assert_parity(with_lookback(600), &steps);
        assert_eq!(flagged, [false, false], "inside the lookback");
        let (_, flagged) = assert_parity(with_lookback(35), &steps);
        assert_eq!(flagged, [false, true], "older than the lookback");
    }

    const CLASS_HEADER: &str = "X-Client-Class";

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn view_with<'a>(
        method: &'a str,
        path: &'a str,
        headers: &'a [(String, String)],
    ) -> RequestView<'a> {
        RequestView {
            headers,
            ..view(method, path)
        }
    }

    /// AMBER-1 is a console-only dispatcher, AMBER-2 an agent with the same
    /// role; the ingress reports the client class in `X-Client-Class`. Only
    /// `non_console_client` can fire.
    fn console_policy(p: &mut PolicyConfig) {
        p.identity_headers.client_class = vec![CLASS_HEADER.to_string()];
        p.principals.get_mut("CERT-AMBER-1").expect("AMBER-1").role = "dispatcher".to_string();
        let agent = p.principals.get_mut("CERT-AMBER-2").expect("AMBER-2");
        agent.role = "dispatcher".to_string();
        agent.principal_type = "agent".to_string();
        p.behavioral_envelope = Some(BehavioralEnvelope {
            enabled: true,
            max_distinct_resources: 0,
            max_distinct_routes: 0,
            cadence_burst_count: 0,
            min_requests_for_write_ratio: 0,
            llm_chain_min_routes: 0,
            console_only_roles: vec!["dispatcher".to_string()],
            ..BehavioralEnvelope::default()
        });
    }

    #[test]
    fn begin_resolves_the_client_class_from_the_trusted_header() {
        let engine = engine_with(console_policy);
        let class_of = |engine: &Engine, pairs: &[(&str, &str)]| {
            let headers = headers(pairs);
            engine
                .begin(&view_with("GET", "/health", &headers), None, Mode::Enforce)
                .client_class
        };
        assert_eq!(
            class_of(&engine, &[(CLASS_HEADER, "browser")]),
            ClientClass::Browser
        );
        assert_eq!(
            class_of(&engine, &[("x-client-class", "Non_Browser")]),
            ClientClass::NonBrowser
        );
        assert_eq!(
            class_of(&engine, &[(CLASS_HEADER, "python-requests")]),
            ClientClass::Unknown
        );
        assert_eq!(class_of(&engine, &[]), ClientClass::Unknown);

        // A policy that declares no header trusts none.
        let undeclared = engine_with(|_| {});
        assert_eq!(
            class_of(&undeclared, &[(CLASS_HEADER, "non_browser")]),
            ClientClass::Unknown
        );
    }

    /// Send one successful read and return the envelope signals it fired.
    fn read_signals(engine: &Engine, mode: Mode, pairs: &[(&str, &str)]) -> String {
        let headers = headers(pairs);
        let req = view_with("GET", "/health", &headers);
        let ctx = engine.begin(&req, None, mode);
        assert!(engine.screen(&ctx, &req).blocking.is_none());
        engine
            .evaluate_response(&ctx, &req, 200, b"{}")
            .envelope
            .map(|outcome| outcome.signals)
            .unwrap_or_default()
    }

    #[test]
    fn a_console_only_credential_on_a_non_browser_client_scores_once() {
        let dispatcher = [
            ("X-Client-Cert", "CERT-AMBER-1"),
            (CLASS_HEADER, "non_browser"),
        ];

        let engine = engine_with(console_policy);
        assert_eq!(
            read_signals(&engine, Mode::Enforce, &dispatcher),
            "non_console_client"
        );
        assert_eq!(
            read_signals(&engine, Mode::Enforce, &dispatcher),
            "",
            "once per window"
        );
        let session = engine
            .begin(
                &view_with("GET", "/health", &headers(&dispatcher)),
                None,
                Mode::Enforce,
            )
            .session_hash;
        assert_eq!(engine.scorer().get_score(&session, None), 35);

        // Observing charges the shadow ledger and nothing else.
        let engine = engine_with(console_policy);
        assert_eq!(
            read_signals(&engine, Mode::Observe, &dispatcher),
            "non_console_client"
        );
        assert_eq!(read_signals(&engine, Mode::Observe, &dispatcher), "");
        assert_eq!(engine.scorer().get_score(&session, None), 0);
        assert_eq!(engine.scorer().shadow_score(&session, None), 35);
    }

    #[test]
    fn non_console_client_spares_browsers_unknowns_agents_and_other_roles() {
        let cases: [&[(&str, &str)]; 5] = [
            &[("X-Client-Cert", "CERT-AMBER-1"), (CLASS_HEADER, "browser")],
            &[("X-Client-Cert", "CERT-AMBER-1"), (CLASS_HEADER, "junk")],
            &[("X-Client-Cert", "CERT-AMBER-1")],
            // An authorized agent with the same role.
            &[
                ("X-Client-Cert", "CERT-AMBER-2"),
                (CLASS_HEADER, "non_browser"),
            ],
            // A principal whose role is not console-only.
            &[
                ("X-Client-Cert", "CERT-BIRCH-1"),
                (CLASS_HEADER, "non_browser"),
            ],
        ];
        for case in cases {
            let engine = engine_with(console_policy);
            assert_eq!(read_signals(&engine, Mode::Enforce, case), "", "{case:?}");
        }
        // Unauthenticated: no principal, so no role.
        let engine = engine_with(console_policy);
        assert_eq!(
            read_signals(&engine, Mode::Enforce, &[(CLASS_HEADER, "non_browser")]),
            ""
        );
        // No console-only role listed: off.
        let engine = engine_with(|p| {
            console_policy(p);
            p.behavioral_envelope
                .as_mut()
                .expect("envelope")
                .console_only_roles
                .clear();
        });
        let dispatcher = [
            ("X-Client-Cert", "CERT-AMBER-1"),
            (CLASS_HEADER, "non_browser"),
        ];
        assert_eq!(read_signals(&engine, Mode::Enforce, &dispatcher), "");
    }

    #[test]
    fn a_role_envelope_inherits_the_policy_wide_console_only_roles() {
        let engine = engine_with(|p| {
            console_policy(p);
            let mut role_envelope = p.behavioral_envelope.clone().expect("envelope");
            role_envelope.console_only_roles.clear();
            role_envelope.non_console_client_score = 50;
            p.role_envelopes
                .insert("dispatcher".to_string(), role_envelope);
        });
        let dispatcher = [
            ("X-Client-Cert", "CERT-AMBER-1"),
            (CLASS_HEADER, "non_browser"),
        ];
        assert_eq!(
            read_signals(&engine, Mode::Enforce, &dispatcher),
            "non_console_client"
        );
        let session = engine
            .begin(
                &view_with("GET", "/health", &headers(&dispatcher)),
                None,
                Mode::Enforce,
            )
            .session_hash;
        // Scored at the role envelope's own price.
        assert_eq!(engine.scorer().get_score(&session, None), 50);
    }

    const AMBER: [(&str, &str); 1] = [("X-Client-Cert", "CERT-AMBER-1")];
    const AGENT: [(&str, &str); 1] = [("X-Client-Cert", "CERT-AMBER-2")];

    const PROOF_HEADER: &str = "X-Step-Up-Proof";
    const STEP_UP_KEY: &[u8] = b"step-up-test-key";
    const PING: &str = "/api/v1/diag/ping";
    const TRACE: &str = "/api/v1/diag/trace";

    /// Step-up at 30 for five minutes; AMBER-2 is an agent. No envelope
    /// signal can fire, so the score is whatever the test records. `PING`
    /// and `TRACE` are the high-impact routes; the proof travels in
    /// `PROOF_HEADER` and the ingress reports the client in `CLASS_HEADER`.
    fn step_up_policy(p: &mut PolicyConfig) {
        p.identity_headers.step_up_proof = vec![PROOF_HEADER.to_string()];
        p.identity_headers.client_class = vec![CLASS_HEADER.to_string()];
        p.command_routes = vec![PING.to_string(), TRACE.to_string()];
        p.principals
            .get_mut("CERT-AMBER-2")
            .expect("AMBER-2")
            .principal_type = "agent".to_string();
        p.behavioral_envelope = Some(BehavioralEnvelope {
            enabled: true,
            max_distinct_resources: 0,
            max_distinct_routes: 0,
            cadence_burst_count: 0,
            min_requests_for_write_ratio: 0,
            llm_chain_min_routes: 0,
            step_up_threshold: 30,
            step_up_ttl_seconds: 300,
            ..BehavioralEnvelope::default()
        });
    }

    fn session_of(engine: &Engine, pairs: &[(&str, &str)]) -> SessionHash {
        engine
            .begin(
                &view_with("GET", "/health", &headers(pairs)),
                None,
                Mode::Enforce,
            )
            .session_hash
    }

    /// Screen one request and return the screening with its context.
    fn screen_as(
        engine: &Engine,
        mode: Mode,
        method: &str,
        pairs: &[(&str, &str)],
    ) -> (Screening, RequestContext) {
        let headers = headers(pairs);
        let req = view_with(method, "/api/notes", &headers);
        let ctx = engine.begin(&req, None, mode);
        (engine.screen(&ctx, &req), ctx)
    }

    #[test]
    fn a_write_from_a_suspicious_session_is_held_for_a_presence_check() {
        let engine = engine_with(step_up_policy);
        let session = session_of(&engine, &AMBER);

        // Below the threshold nothing is asked.
        engine
            .scorer()
            .record_signal(&session, "probe", 29, true, None);
        assert!(screen_as(&engine, Mode::Enforce, "POST", &AMBER)
            .0
            .blocking
            .is_none());

        engine
            .scorer()
            .record_signal(&session, "probe", 11, true, None);
        for method in ["POST", "put", "PATCH", "DELETE"] {
            let (screening, _) = screen_as(&engine, Mode::Enforce, method, &AMBER);
            let finding = screening.blocking.expect("a write is held");
            assert_eq!(finding.layer, Layer::StepUp);
            assert_eq!(finding.disposition, Disposition::StepUp);
            assert_eq!(finding.reason, "step_up_required");
            assert_eq!(finding.score, 40);
            assert_eq!(finding.cwe, None);
            assert_eq!(
                finding.detail,
                Detail::StepUp {
                    threshold: 30,
                    ttl_seconds: 300,
                    challenge: None,
                    action: format!("{} /api/notes", method.to_ascii_uppercase()),
                    acr_values: Vec::new(),
                    max_age_seconds: 120,
                }
            );
            assert_eq!(finding.shadow_kind(), ShadowVerdictKind::StepUp);
            assert!(screening.shadow.is_empty());
        }
        for method in ["GET", "HEAD", "OPTIONS", "get"] {
            let (screening, _) = screen_as(&engine, Mode::Enforce, method, &AMBER);
            assert!(screening.blocking.is_none(), "{method} is a read");
        }
        // Asking costs the session nothing and does not shunt it.
        let mut scorer = engine.scorer();
        assert_eq!(scorer.get_score(&session, None), 40);
        assert!(!scorer.is_shunted(&session, None));
    }

    #[test]
    fn step_up_spares_agents_and_is_off_unless_the_policy_sets_it() {
        let engine = engine_with(step_up_policy);
        let agent = session_of(&engine, &AGENT);
        engine
            .scorer()
            .record_signal(&agent, "probe", 40, true, None);
        assert!(screen_as(&engine, Mode::Enforce, "POST", &AGENT)
            .0
            .blocking
            .is_none());

        for threshold_off in [true, false] {
            let engine = engine_with(|p| {
                step_up_policy(p);
                let envelope = p.behavioral_envelope.as_mut().expect("envelope");
                if threshold_off {
                    envelope.step_up_threshold = 0;
                } else {
                    envelope.enabled = false;
                }
            });
            let session = session_of(&engine, &AMBER);
            engine
                .scorer()
                .record_signal(&session, "probe", 40, true, None);
            for mode in [Mode::Enforce, Mode::Observe] {
                let (screening, ctx) = screen_as(&engine, mode, "POST", &AMBER);
                assert!(screening.blocking.is_none() && screening.shadow.is_empty());
                assert!(!ctx.would_block());
            }
        }

        // A caller can leave the layer out.
        let engine = engine_with(step_up_policy);
        let session = session_of(&engine, &AMBER);
        engine
            .scorer()
            .record_signal(&session, "probe", 40, true, None);
        let headers = headers(&AMBER);
        let req = view_with("POST", "/api/notes", &headers);
        let ctx = engine.begin(&req, None, Mode::Enforce);
        let screening = engine.screen_layers(&ctx, &req, Layers::ALL.without(Layer::StepUp));
        assert!(screening.blocking.is_none());
    }

    #[test]
    fn a_shunted_session_is_diverted_not_challenged() {
        let engine = engine_with(step_up_policy);
        let session = session_of(&engine, &AMBER);
        engine
            .scorer()
            .record_signal(&session, "probe", 70, true, None);
        let (screening, _) = screen_as(&engine, Mode::Enforce, "POST", &AMBER);
        let finding = screening.blocking.expect("diverted");
        assert_eq!(finding.layer, Layer::StickyShunt);
        assert_eq!(finding.disposition, Disposition::Divert);

        // Even with the sticky-shunt layer left out there is no challenge.
        let headers = headers(&AMBER);
        let req = view_with("POST", "/api/notes", &headers);
        let ctx = engine.begin(&req, None, Mode::Enforce);
        let screening = engine.screen_layers(&ctx, &req, Layers::none().with(Layer::StepUp));
        assert!(screening.blocking.is_none());

        // Observing a session enforcing would have shunted: the same.
        let engine = engine_with(step_up_policy);
        engine
            .scorer()
            .record_shadow_signal(&session, "probe", 70, true, None);
        let (screening, _) = screen_as(&engine, Mode::Observe, "POST", &AMBER);
        assert_eq!(screening.shadow.len(), 1);
        assert_eq!(screening.shadow[0].layer, Layer::StickyShunt);
    }

    /// A clocked engine on `step_up_policy` that verifies proofs signed with
    /// `STEP_UP_KEY`, and AMBER-1's session in it, already at a score of 40
    /// in the ledger `mode` reads.
    fn step_up_engine(
        mode: Mode,
        configure: impl FnOnce(&mut PolicyConfig),
    ) -> (Engine, Arc<ManualClock>, SessionHash) {
        let (engine, clock) = clocked_engine(|p| {
            step_up_policy(p);
            configure(p);
        });
        engine.set_step_up_secret(STEP_UP_KEY);
        let session = session_of(&engine, &AMBER);
        if mode == Mode::Enforce {
            engine
                .scorer()
                .record_signal(&session, "probe", 40, true, None);
        } else {
            engine
                .scorer()
                .record_shadow_signal(&session, "probe", 40, true, None);
        }
        (engine, clock, session)
    }

    /// A step-up proof for AMBER-1 issued now and good for a minute, with
    /// `extra` claims (each written as `,"name":value`).
    fn mint(clock: &ManualClock, extra: &str) -> String {
        let now = clock.now_unix_secs() as u64;
        sign(&format!(
            r#"{{"fof_step_up":true,"sub":"AMBER-1","iat":{now},"exp":{}{extra}}}"#,
            now + 60
        ))
    }

    fn sign(payload: &str) -> String {
        crate::jwt::sign_hs256_jwt(payload, STEP_UP_KEY, &crate::testing::TestCrypto)
    }

    fn bound_to(clock: &ManualClock, challenge: &str) -> String {
        mint(clock, &format!(r#","fof_challenge":"{challenge}""#))
    }

    /// Send a write as AMBER-1, with a proof if one is given, and return the
    /// finding that held it: the blocking one, or the observed step-up.
    fn write(
        engine: &Engine,
        mode: Mode,
        path: &str,
        body: &[u8],
        proof: Option<&str>,
    ) -> Option<Finding> {
        let mut pairs = AMBER.to_vec();
        pairs.extend(proof.map(|token| (PROOF_HEADER, token)));
        let headers = headers(&pairs);
        let req = RequestView {
            body,
            ..view_with("POST", path, &headers)
        };
        let ctx = engine.begin(&req, None, mode);
        let screening = engine.screen(&ctx, &req);
        let held = screening.blocking.or(screening.shadow.into_iter().next());
        assert_eq!(
            ctx.would_block(),
            mode == Mode::Observe && held.is_some(),
            "observing marks exactly the writes enforcing would hold"
        );
        held
    }

    /// The challenge id of a step-up finding on a high-impact write.
    fn challenge_in(finding: Option<Finding>) -> String {
        let finding = finding.expect("the write is held");
        assert_eq!(finding.layer, Layer::StepUp);
        assert_eq!(finding.disposition, Disposition::StepUp);
        assert_eq!(finding.reason, "step_up_required");
        match finding.detail {
            Detail::StepUp {
                challenge: Some(id),
                ..
            } => id,
            other => panic!("expected a challenge, got {other:?}"),
        }
    }

    fn is_step_up(finding: &Option<Finding>) -> bool {
        finding
            .as_ref()
            .is_some_and(|f| f.disposition == Disposition::StepUp)
    }

    #[test]
    fn a_valid_proof_lets_low_impact_writes_through_until_the_ttl_lapses() {
        let (engine, clock, session) = step_up_engine(Mode::Enforce, |_| {});
        let notes = |proof: Option<&str>| write(&engine, Mode::Enforce, "/api/notes", b"", proof);
        assert!(is_step_up(&notes(None)));

        let proof = mint(&clock, "");
        assert!(notes(Some(&proof)).is_none(), "the retried write passes");
        assert!(notes(None).is_none(), "and so do later ones");
        assert_eq!(
            engine.scorer().get_score(&session, None),
            40,
            "the score is not lowered"
        );

        // Still scoring just inside the TTL: no new step-up.
        *clock.0.lock().unwrap() += 299.0;
        engine
            .scorer()
            .record_signal(&session, "probe", 40, true, None);
        assert!(notes(None).is_none());
        // The TTL has lapsed: asked again, and the old proof has expired.
        *clock.0.lock().unwrap() += 1.0;
        assert!(is_step_up(&notes(None)));
        assert!(is_step_up(&notes(Some(&proof))));
        // A proof bound to some challenge is still proof of presence.
        let bound = bound_to(&clock, "anything");
        assert!(notes(Some(&bound)).is_none());
    }

    #[test]
    fn a_high_impact_write_is_challenged_and_its_proof_is_good_once() {
        let (engine, clock, session) = step_up_engine(Mode::Enforce, |p| {
            let envelope = p.behavioral_envelope.as_mut().expect("envelope");
            envelope.step_up_acr_values = vec!["urn:example:uv".to_string()];
            envelope.step_up_proof_max_age_seconds = 90;
        });
        let ping = |proof: Option<&str>| write(&engine, Mode::Enforce, PING, b"{\"n\":1}", proof);

        let held = ping(None).expect("held");
        assert_eq!(held.score, 40);
        assert_eq!(held.cwe, None);
        let Detail::StepUp {
            threshold,
            ttl_seconds,
            challenge,
            action,
            acr_values,
            max_age_seconds,
        } = held.detail
        else {
            panic!("a step-up detail");
        };
        assert_eq!((threshold, ttl_seconds, max_age_seconds), (30, 300, 90));
        assert_eq!(action, format!("POST {PING}"));
        assert_eq!(acr_values, ["urn:example:uv"]);
        let id = challenge.expect("a high-impact write gets a challenge");
        assert_eq!(id.len(), 64);

        // Sending the paused action again returns the same challenge.
        assert_eq!(challenge_in(ping(None)), id);
        // An unbound proof, however valid, does not answer it.
        let unbound = mint(&clock, r#","acr":"urn:example:uv""#);
        assert_eq!(challenge_in(ping(Some(&unbound))), id);

        let proof = mint(
            &clock,
            &format!(r#","acr":"urn:example:uv","fof_challenge":"{id}""#),
        );
        assert!(ping(Some(&proof)).is_none(), "the bound proof passes");
        // Shown again it runs nothing: the write is held under a new challenge.
        let second = challenge_in(ping(Some(&proof)));
        assert_ne!(second, id);
        assert_eq!(challenge_in(ping(None)), second);

        // Asking costs the session nothing and does not shunt it.
        let mut scorer = engine.scorer();
        assert_eq!(scorer.get_score(&session, None), 40);
        assert!(!scorer.is_shunted(&session, None));
    }

    #[test]
    fn a_proof_for_one_action_does_not_satisfy_another() {
        let (engine, clock, _) = step_up_engine(Mode::Enforce, |_| {});
        let send = |path: &str, body: &[u8], proof: Option<&str>| {
            write(&engine, Mode::Enforce, path, body, proof)
        };
        let id = challenge_in(send(PING, b"{\"n\":1}", None));
        let proof = bound_to(&clock, &id);

        // Another route, the same route with another body, and the same
        // route with another query are all other actions.
        assert_ne!(challenge_in(send(TRACE, b"{\"n\":1}", Some(&proof))), id);
        assert_ne!(challenge_in(send(PING, b"{\"n\":2}", Some(&proof))), id);
        let mut pairs = AMBER.to_vec();
        pairs.push((PROOF_HEADER, &proof));
        let headers = headers(&pairs);
        let query = [("target".to_string(), "other".to_string())];
        let req = RequestView {
            body: b"{\"n\":1}",
            query_params: &query,
            ..view_with("POST", PING, &headers)
        };
        let ctx = engine.begin(&req, None, Mode::Enforce);
        assert_ne!(challenge_in(engine.screen(&ctx, &req).blocking), id);

        // None of that spent it: the action it was issued for still passes,
        // spelled the way the route matcher reads it.
        assert!(send("/api/v1//diag/PING/", b"{\"n\":1}", Some(&proof)).is_none());
    }

    #[test]
    fn presence_proved_for_one_action_does_not_cover_the_next_high_impact_write() {
        // The hole being closed: the person approves action 1; an agent on
        // the same session then tries a different high-impact write.
        let (engine, clock, _) = step_up_engine(Mode::Enforce, |_| {});
        let send = |path: &str, body: &[u8], proof: Option<&str>| {
            write(&engine, Mode::Enforce, path, body, proof)
        };
        let id = challenge_in(send(PING, b"mine", None));
        let proof = bound_to(&clock, &id);
        assert!(send(PING, b"mine", Some(&proof)).is_none());

        for (path, body) in [
            (TRACE, &b"mine"[..]),
            (PING, b"the agent's"),
            (PING, b"mine"),
        ] {
            assert!(is_step_up(&send(path, body, None)), "{path} is held");
            assert!(
                is_step_up(&send(path, body, Some(&proof))),
                "{path} is held even with the spent proof"
            );
        }
        // The same person's low-impact writes are covered for the TTL.
        assert!(send("/api/notes", b"", None).is_none());

        // And a window opened by an unbound proof covers no high-impact write.
        let (engine, clock, _) = step_up_engine(Mode::Enforce, |_| {});
        let unbound = mint(&clock, "");
        assert!(write(&engine, Mode::Enforce, "/api/notes", b"", Some(&unbound)).is_none());
        assert!(write(&engine, Mode::Enforce, "/api/notes", b"", None).is_none());
        challenge_in(write(&engine, Mode::Enforce, PING, b"", None));
        challenge_in(write(&engine, Mode::Enforce, PING, b"", Some(&unbound)));
    }

    #[test]
    fn a_proof_that_does_not_hold_is_rejected() {
        let acr_policy = |p: &mut PolicyConfig| {
            let envelope = p.behavioral_envelope.as_mut().expect("envelope");
            envelope.step_up_acr_values = vec!["uv".to_string()];
        };
        let (engine, clock, _) = step_up_engine(Mode::Enforce, acr_policy);
        let now = clock.now_unix_secs() as u64;
        let notes = |proof: &str| write(&engine, Mode::Enforce, "/api/notes", b"", Some(proof));
        let good = format!(
            r#"{{"fof_step_up":true,"sub":"AMBER-1","acr":"uv","iat":{now},"exp":{}}}"#,
            now + 60
        );

        let forged = crate::jwt::sign_hs256_jwt(&good, b"not-the-key", &crate::testing::TestCrypto);
        let rejected = [
            ("wrong signature", forged),
            (
                "expired",
                sign(&format!(
                    r#"{{"fof_step_up":true,"sub":"AMBER-1","acr":"uv","iat":{},"exp":{now}}}"#,
                    now - 60
                )),
            ),
            (
                "no iat",
                sign(&format!(
                    r#"{{"fof_step_up":true,"sub":"AMBER-1","acr":"uv","exp":{}}}"#,
                    now + 60
                )),
            ),
            (
                "no exp",
                sign(&format!(
                    r#"{{"fof_step_up":true,"sub":"AMBER-1","acr":"uv","iat":{now}}}"#
                )),
            ),
            (
                "lives too long",
                sign(&format!(
                    r#"{{"fof_step_up":true,"sub":"AMBER-1","acr":"uv","iat":{now},"exp":{}}}"#,
                    now + 121
                )),
            ),
            (
                "valid too far ahead",
                sign(&format!(
                    r#"{{"fof_step_up":true,"sub":"AMBER-1","acr":"uv","iat":{},"exp":{}}}"#,
                    now + 100,
                    now + 200
                )),
            ),
            (
                "someone else",
                sign(&format!(
                    r#"{{"fof_step_up":true,"sub":"AMBER-2","acr":"uv","iat":{now},"exp":{}}}"#,
                    now + 60
                )),
            ),
            (
                "wrong acr",
                sign(&format!(
                    r#"{{"fof_step_up":true,"sub":"AMBER-1","acr":"touch","iat":{now},"exp":{}}}"#,
                    now + 60
                )),
            ),
            (
                "no acr",
                sign(&format!(
                    r#"{{"fof_step_up":true,"sub":"AMBER-1","iat":{now},"exp":{}}}"#,
                    now + 60
                )),
            ),
            (
                "an access token under the same key, with no purpose claim",
                sign(&format!(
                    r#"{{"sub":"AMBER-1","acr":"uv","iat":{now},"exp":{}}}"#,
                    now + 60
                )),
            ),
            (
                "a purpose claim that is not true",
                sign(&format!(
                    r#"{{"fof_step_up":"true","sub":"AMBER-1","acr":"uv","iat":{now},"exp":{}}}"#,
                    now + 60
                )),
            ),
            ("not a token", "let-me-in".to_string()),
        ];
        for (why, token) in &rejected {
            assert!(is_step_up(&notes(token)), "{why} must not pass");
        }
        assert!(notes(&sign(&good)).is_none(), "the good one passes");

        // With no key configured nothing verifies, not even a token signed
        // with the empty key.
        let (engine, _) = clocked_engine(|p| {
            step_up_policy(p);
        });
        let session = session_of(&engine, &AMBER);
        engine
            .scorer()
            .record_signal(&session, "probe", 40, true, None);
        let no_acr = format!(
            r#"{{"fof_step_up":true,"sub":"AMBER-1","iat":{now},"exp":{}}}"#,
            now + 60
        );
        for key in [STEP_UP_KEY, b""] {
            let token = crate::jwt::sign_hs256_jwt(&no_acr, key, &crate::testing::TestCrypto);
            let held = write(&engine, Mode::Enforce, "/api/notes", b"", Some(&token));
            assert!(is_step_up(&held));
        }
        // Nor does a proof in a header the policy does not name.
        engine.set_step_up_secret(STEP_UP_KEY);
        engine.policy_mut().identity_headers.step_up_proof.clear();
        let held = write(
            &engine,
            Mode::Enforce,
            "/api/notes",
            b"",
            Some(&sign(&no_acr)),
        );
        assert!(is_step_up(&held));
    }

    #[test]
    fn a_client_that_cannot_prompt_is_refused_instead_of_challenged() {
        let (engine, clock, session) = step_up_engine(Mode::Enforce, |_| {});
        let send = |class: &'static str, path: &str, proof: Option<&str>| {
            let mut pairs = AMBER.to_vec();
            pairs.push((CLASS_HEADER, class));
            pairs.extend(proof.map(|token| (PROOF_HEADER, token)));
            let headers = headers(&pairs);
            let req = view_with("POST", path, &headers);
            let ctx = engine.begin(&req, None, Mode::Enforce);
            engine.screen(&ctx, &req).blocking
        };
        for path in ["/api/notes", PING] {
            let refused = send("non_browser", path, None).expect("refused");
            assert_eq!(refused.layer, Layer::StepUp);
            assert_eq!(refused.disposition, Disposition::Deny);
            assert_eq!(refused.reason, "step_up_unavailable");
            assert_eq!(refused.score, 40);
            assert!(
                matches!(
                    refused.detail,
                    Detail::StepUp {
                        challenge: None,
                        ..
                    }
                ),
                "no challenge is issued to a client that cannot answer one"
            );
        }
        // A browser, and a client the ingress said nothing about, are asked.
        assert!(is_step_up(&send("browser", "/api/notes", None)));
        assert!(is_step_up(&send("", "/api/notes", None)));
        // A refusal costs nothing either.
        assert_eq!(engine.scorer().get_score(&session, None), 40);
        assert!(!engine.scorer().is_shunted(&session, None));

        // A request that already carries a valid proof is not refused.
        let proof = mint(&clock, "");
        assert!(send("non_browser", "/api/notes", Some(&proof)).is_none());
        // That covers its low-impact writes, never a high-impact one.
        assert!(send("non_browser", "/api/notes", None).is_none());
        let refused = send("non_browser", PING, Some(&proof)).expect("refused");
        assert_eq!(refused.reason, "step_up_unavailable");
    }

    /// An engine whose only step-up rule is an approval route: no score
    /// threshold, and nothing has scored.
    fn approval_engine(route: &str) -> (Engine, Arc<ManualClock>, SessionHash) {
        let (engine, clock) = clocked_engine(|p| {
            step_up_policy(p);
            let envelope = p.behavioral_envelope.as_mut().expect("envelope");
            envelope.step_up_threshold = 0;
            envelope.approval_routes = vec![route.to_string()];
        });
        engine.set_step_up_secret(STEP_UP_KEY);
        let session = session_of(&engine, &AMBER);
        (engine, clock, session)
    }

    #[test]
    fn an_approval_route_is_held_at_any_score_and_each_write_needs_its_own_proof() {
        let (engine, clock, session) = approval_engine("/api/notes");
        assert_eq!(engine.scorer().get_score(&session, None), 0);
        let notes = |body: &[u8], proof: Option<&str>| {
            write(&engine, Mode::Enforce, "/api/notes", body, proof)
        };

        // A quiet session is held all the same, with a challenge to answer.
        let held = notes(b"{\"n\":1}", None);
        assert_eq!(held.as_ref().map(|f| f.score), Some(0));
        let id = challenge_in(held);
        // Presence alone, or a proof for another action, does not pass.
        assert!(is_step_up(&notes(b"{\"n\":1}", Some(&mint(&clock, "")))));
        assert!(is_step_up(&notes(
            b"{\"n\":2}",
            Some(&bound_to(&clock, &id))
        )));
        // The proof bound to this action passes it once.
        let id = challenge_in(notes(b"{\"n\":1}", None));
        let proof = bound_to(&clock, &id);
        assert!(notes(b"{\"n\":1}", Some(&proof)).is_none());
        assert!(is_step_up(&notes(b"{\"n\":1}", Some(&proof))), "good once");
        assert!(is_step_up(&notes(b"{\"n\":1}", None)), "no grace window");
        // Nothing was charged for being asked.
        assert_eq!(engine.scorer().get_score(&session, None), 0);

        // Other routes and reads are untouched with the threshold off.
        assert!(write(&engine, Mode::Enforce, "/api/other", b"", None).is_none());
        let headers = headers(&AMBER);
        let read = view_with("GET", "/api/notes", &headers);
        let ctx = engine.begin(&read, None, Mode::Enforce);
        assert!(engine.screen(&ctx, &read).blocking.is_none());
    }

    #[test]
    fn a_proof_that_names_an_action_passes_only_the_request_the_person_saw() {
        let (engine, clock, _session) = approval_engine("/api/notes");
        let notes = |body: &[u8], proof: Option<&str>| {
            write(&engine, Mode::Enforce, "/api/notes", body, proof)
        };
        let shown = b"{\"mission\":\"M-1\"}";
        let other = b"{\"mission\":\"M-2\"}";
        let seen = step_up_action_digest("post", "/api/notes", "", shown);
        // The digest is a fixed, documented format a login service can compute.
        let inner = format!(
            "POST\n/api/notes\n{}\n{}",
            sha256_hex(b""),
            sha256_hex(shown)
        );
        assert_eq!(seen, sha256_hex(inner.as_bytes()));

        // A console hands the login service the challenge of another request
        // while showing the person this one: the proof does not fit.
        let swapped = challenge_in(notes(other, None));
        let claims = |id: &str| format!(r#","fof_challenge":"{id}","fof_action":"{seen}""#);
        assert!(is_step_up(&notes(
            other,
            Some(&mint(&clock, &claims(&swapped)))
        )));
        // On the request the person saw, it passes.
        let id = challenge_in(notes(shown, None));
        assert!(notes(shown, Some(&mint(&clock, &claims(&id)))).is_none());
    }

    #[test]
    fn an_approval_route_spares_agents_refuses_unpromptable_clients_and_is_observed() {
        let (engine, _clock, _session) = approval_engine("/api/notes");
        let send = |pairs: &[(&str, &str)]| {
            let headers = headers(pairs);
            let req = view_with("POST", "/api/notes", &headers);
            let ctx = engine.begin(&req, None, Mode::Enforce);
            engine.screen(&ctx, &req).blocking
        };
        // An authorized agent has nobody to ask: exempt, as from any step-up.
        assert!(send(&AGENT).is_none());
        // A caller that cannot be prompted is refused outright.
        let mut pairs = AMBER.to_vec();
        pairs.push((CLASS_HEADER, "non_browser"));
        let refused = send(&pairs).expect("refused");
        assert_eq!(refused.disposition, Disposition::Deny);
        assert_eq!(refused.reason, "step_up_unavailable");

        // Observing reports the hold enforcing would make.
        let (engine, _clock, _session) = approval_engine("/api/notes");
        let seen = write(&engine, Mode::Observe, "/api/notes", b"", None);
        assert!(is_step_up(&seen));
    }

    #[test]
    fn an_upgrade_is_refused_while_a_step_up_is_due() {
        let (engine, clock, session) = step_up_engine(Mode::Enforce, |_| {});
        let upgrade = |pairs: &[(&str, &str)]| {
            let headers = headers(pairs);
            engine
                .screen_upgrade(&view_with("GET", "/ws/feed", &headers), None)
                .blocking
        };
        let refused = upgrade(&AMBER).expect("refused");
        assert_eq!(refused.layer, Layer::StepUp);
        assert_eq!(refused.disposition, Disposition::Deny);
        assert_eq!(refused.reason, "step_up_unavailable");
        assert_eq!(engine.scorer().get_score(&session, None), 40);

        // An agent has nobody to ask, and a quiet session nothing to answer.
        let agent = session_of(&engine, &AGENT);
        engine
            .scorer()
            .record_signal(&agent, "probe", 40, true, None);
        assert!(upgrade(&AGENT).is_none());
        assert!(upgrade(&[("X-Client-Cert", "CERT-BIRCH-1")]).is_none());

        // Once the person has shown a valid proof the upgrade goes through.
        let proof = mint(&clock, "");
        assert!(write(&engine, Mode::Enforce, "/api/notes", b"", Some(&proof)).is_none());
        assert!(upgrade(&AMBER).is_none());
        *clock.0.lock().unwrap() += 300.0;
        engine
            .scorer()
            .record_signal(&session, "probe", 40, true, None);
        assert!(upgrade(&AMBER).is_some());
        // The upgrade request may carry the proof itself.
        let proof = mint(&clock, "");
        let mut pairs = AMBER.to_vec();
        pairs.push((PROOF_HEADER, &proof));
        assert!(upgrade(&pairs).is_none());
    }

    #[test]
    fn observing_verifies_and_consumes_proofs_like_enforcing_and_spares_the_real_ledger() {
        let (enforcing, clock, session) = step_up_engine(Mode::Enforce, |_| {});
        let (observing, observed_clock, _) = step_up_engine(Mode::Observe, |_| {});
        assert_eq!(clock.now_unix_secs(), observed_clock.now_unix_secs());

        // The same steps through both engines hold the same writes.
        let both = |path: &str, body: &[u8], proof: Option<&str>| {
            let enforced = write(&enforcing, Mode::Enforce, path, body, proof);
            let observed = write(&observing, Mode::Observe, path, body, proof);
            assert_eq!(enforced, observed, "{path}");
            enforced
        };
        // Challenge ids are derived alike, so one proof answers both.
        let id = challenge_in(both(PING, b"go", None));
        assert_eq!(challenge_in(both(PING, b"go", None)), id);
        let proof = bound_to(&clock, &id);
        assert!(is_step_up(&both(TRACE, b"go", Some(&proof))));
        assert!(both(PING, b"go", Some(&proof)).is_none());
        assert_ne!(challenge_in(both(PING, b"go", Some(&proof))), id);
        assert!(both("/api/notes", b"", None).is_none(), "grace opened");
        assert!(is_step_up(&both(PING, b"again", None)));

        // A forwarded write is scored as usual; a held one is not.
        let headers = headers(&[AMBER[0], (PROOF_HEADER, &proof)]);
        let req = view_with("POST", "/api/notes", &headers);
        let ctx = observing.begin(&req, None, Mode::Observe);
        assert!(observing.screen(&ctx, &req).shadow.is_empty());
        assert!(!ctx.would_block());

        let mut scorer = observing.scorer();
        assert_eq!(scorer.get_score(&session, None), 0, "real score untouched");
        assert!(!scorer.is_shunted(&session, None));
        assert!(
            !scorer.has_user_presence(&session, 300, None),
            "the proof was recorded beside the shadow ledger only"
        );
        assert_eq!(scorer.shadow_score(&session, None), 40);
        assert!(!scorer.would_shunt(&session, None));
        drop(scorer);
        // So an enforced write on the observing engine is not covered by it.
        observing
            .scorer()
            .record_signal(&session, "probe", 40, true, None);
        assert!(is_step_up(&write(
            &observing,
            Mode::Enforce,
            "/api/notes",
            b"",
            None
        )));
    }

    #[test]
    fn observing_reports_the_step_up_enforcing_would_make_and_charges_nothing() {
        let enforcing = engine_with(step_up_policy);
        let observing = engine_with(step_up_policy);
        let session = session_of(&enforcing, &AMBER);
        enforcing
            .scorer()
            .record_signal(&session, "probe", 40, true, None);
        observing
            .scorer()
            .record_shadow_signal(&session, "probe", 40, true, None);

        let (enforced, _) = screen_as(&enforcing, Mode::Enforce, "POST", &AMBER);
        let enforced = enforced.blocking.expect("held when enforcing");

        let headers = headers(&AMBER);
        let req = view_with("POST", "/api/notes", &headers);
        let mut ctx = observing.begin(&req, None, Mode::Observe);
        let screening = observing.screen(&ctx, &req);
        assert!(screening.blocking.is_none(), "observing blocks nothing");
        assert_eq!(
            screening.shadow,
            [enforced],
            "the same finding, only reported"
        );
        assert!(ctx.would_block(), "enforcing would not have forwarded it");

        // Like the held write under enforcement, its response earns nothing:
        // no envelope step, no response score, no charge from a later guard.
        assert!(observing.guard(&mut ctx, &req).blocking.is_none());
        let eval = observing.evaluate_response(&ctx, &req, 500, b"{}");
        assert!(eval.envelope.is_none() && eval.shadow.is_empty());
        {
            let mut scorer = observing.scorer();
            assert_eq!(
                scorer.shadow_score(&session, None),
                40,
                "a step-up carries no charge"
            );
            assert!(!scorer.would_shunt(&session, None));
            assert_eq!(
                scorer.get_score(&session, None),
                0,
                "the real ledger is untouched"
            );
            assert!(!scorer.is_shunted(&session, None));
        }
        // Counted as a step-up, not as an alert on a friendly principal.
        let baseline = observing.baseline();
        assert_eq!(baseline.shadow_would_step_up, 1);
        assert_eq!(baseline.shadow_friendly_alerts, 0);
        assert_eq!(baseline.shadow_would_block, 0);
        drop(baseline);

        // A read from the same session is not held and is scored as usual.
        let (screening, ctx) = screen_as(&observing, Mode::Observe, "GET", &AMBER);
        assert!(screening.shadow.is_empty() && !ctx.would_block());

        // The real score alone does not make observing ask: it previews
        // enforcement from the shadow ledger, which includes the real score.
        let observing = engine_with(step_up_policy);
        observing
            .scorer()
            .record_signal(&session, "probe", 40, true, None);
        let (screening, _) = screen_as(&observing, Mode::Observe, "POST", &AMBER);
        assert_eq!(screening.shadow.len(), 1);
        assert_eq!(screening.shadow[0].disposition, Disposition::StepUp);
    }

    #[test]
    fn an_observed_step_up_never_follows_a_finding_that_would_block() {
        // A write that trips the static canary and would also step up:
        // enforcing stops at the canary, so observing reports only that.
        let observing = engine_with(step_up_policy);
        let session = session_of(&observing, &AMBER);
        observing
            .scorer()
            .record_shadow_signal(&session, "probe", 40, true, None);
        let headers = headers(&AMBER);
        let canary = observing.policy().canary_markers()[0].clone();
        let path = format!("/api/notes/{canary}");
        let req = view_with("POST", &path, &headers);
        let ctx = observing.begin(&req, None, Mode::Observe);
        let screening = observing.screen(&ctx, &req);
        assert!(!screening.shadow.is_empty());
        assert!(screening
            .shadow
            .iter()
            .all(|f| f.disposition != Disposition::StepUp));
    }

    #[test]
    fn the_envelope_turns_on_unknown_id_guessing_for_a_signed_in_caller() {
        let run = |limit: usize| {
            let (engine, _clock) = clocked_engine(|p| {
                step_up_policy(p);
                let envelope = p.behavioral_envelope.as_mut().expect("envelope");
                envelope.step_up_threshold = 0;
                envelope.max_distinct_not_found = limit;
            });
            let session = session_of(&engine, &AMBER);
            let headers = headers(&AMBER);
            for id in 1..=4 {
                let path = format!("/api/v1/missions/M-{id}");
                let req = view_with("GET", &path, &headers);
                let ctx = engine.begin(&req, None, Mode::Enforce);
                assert!(engine.screen(&ctx, &req).blocking.is_none());
                let eval = engine.evaluate_response(&ctx, &req, 404, b"{}");
                assert!(eval.blocking.is_none());
            }
            let shunted = engine.scorer().is_shunted(&session, None);
            shunted
        };
        assert!(!run(0), "off unless the policy sets a limit");
        assert!(!run(4), "four distinct misses are within a limit of four");
        assert!(run(3), "the fourth distinct miss is over a limit of three");
    }
}
