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

mod guard;
mod ownership;
mod response;
mod screening;

pub use ownership::{extract_resource_ids, OwnershipTracker};
use std::collections::HashSet;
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
    /// A write lacks required byte budget or a response exceeds a rolling limit.
    Consumption,
    /// A request or response exceeded the authority of a provisioned task.
    Task,
    /// A write lacks a matching single-use action grant.
    Action,
    /// A role left a bounded catalog workflow.
    Catalog,
    /// An authenticated workload exceeded its learned range.
    Adaptive,
    /// A verified caller departed from an established working set.
    SessionChange,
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
            Layer::Action => 23,
            Layer::SessionChange => 24,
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
    /// Distinct resources in the established and proposed sets. No raw identifiers.
    SessionChange {
        baseline_reads: usize,
        known_resources: usize,
        new_resources: usize,
    },
    /// Current window, robust estimate from prior windows and proposed usage.
    Adaptive {
        usage: crate::adaptive::AdaptiveUsage,
        projected: u64,
    },
    /// Projected usage before admitting a write or response, in the units of the finding.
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
            | (
                Layer::Catalog,
                "catalog_workflow_violation"
                | "catalog_unlisted_after_snapshot"
                | "catalog_distinct_miss",
            ) => points.workflow = 35,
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
            (Layer::SessionChange, "session_write_shift") => points.mutations = 35,
            (Layer::SessionChange, "session_workflow_shift") => points.workflow = 35,
            (Layer::SessionChange, "session_resource_shift") => points.collection = 35,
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
        if self.layer == Layer::SessionChange && self.disposition == Disposition::Conflict {
            return false;
        }
        matches!(
            self.layer,
            Layer::SessionCanary
                | Layer::StaticCanary
                | Layer::Workflow
                | Layer::RouteTransition
                | Layer::Coordination
                | Layer::Consumption
                | Layer::Task
                | Layer::Action
                | Layer::Catalog
                | Layer::SessionChange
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
    /// Trusted peer address. Without this or another session input the
    /// engine performs stateless inspection only. Never trust a raw forwarded header.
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
    /// No verified identity, address or session inputs. This exchange has
    /// its own ID and cannot contribute to cross-request scoring.
    pub ephemeral_session: bool,
    /// CWE implied by the route alone, used when a layer has no better answer.
    pub inferred_cwe_default: &'static str,
    pub mode: Mode,
    independent_evidence: bool,
    inv_result: InvariantResult,
    ownership_match: Option<(String, Option<String>)>,
    change: std::sync::OnceLock<Arc<crate::session_change::Ticket>>,
    adaptive: std::sync::OnceLock<crate::adaptive::Ticket>,
    catalog: std::sync::OnceLock<Option<Arc<crate::catalog::ReadTicket>>>,
    reservations: crate::reservation::Pending,
    pub(crate) task: std::sync::OnceLock<crate::task::Ticket>,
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
        if self.ephemeral_session {
            if !self.enforcing() {
                self.would_block.set();
            }
            Charge::ReportOnly
        } else if self.enforcing() {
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
    change: [Mutex<crate::session_change::Tracker>; 2],
    adaptive: [Mutex<crate::adaptive::Tracker>; 2],
    catalogs: [Mutex<crate::catalog::Tracker>; 2],
    tasks: Mutex<crate::task::Ledger>,
    actions: [Mutex<crate::action::Ledger>; 2],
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
            change: Default::default(),
            adaptive: Default::default(),
            catalogs: Default::default(),
            tasks: Mutex::default(),
            actions: Default::default(),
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
    /// Obtaining a mutable guard disables exchange and resets session change and catalog read evidence.
    pub fn policy_mut(&self) -> RwLockWriteGuard<'_, PolicyConfig> {
        let policy = self.policy.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(exchange) = &self.exchange {
            exchange.disable();
        }
        for tracker in &self.change {
            *tracker.lock().unwrap_or_else(PoisonError::into_inner) = Default::default();
        }
        for tracker in &self.catalogs {
            tracker
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .reset_evidence();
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
        // Screen text without passing it to the application's JSON guards.
        let text = if body_json.is_none()
            && !req.body.is_empty()
            && req.headers.iter().any(|(name, v)| {
                let mime = v.split(';').next().unwrap_or_default().trim();
                name.eq_ignore_ascii_case("content-type")
                    && [
                        "text/plain",
                        "text/html",
                        "application/xhtml+xml",
                        "image/svg+xml",
                    ]
                    .iter()
                    .any(|ct| mime.eq_ignore_ascii_case(ct))
            }) {
            Some(JsonValue::String(
                String::from_utf8_lossy(req.body).into_owned(),
            ))
        } else {
            None
        };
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
                body_json.as_ref().or(text.as_ref()),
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
        let (session_hash, ephemeral_session) = crate::shunt::bind_session(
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
            ephemeral_session,
            inferred_cwe_default,
            mode,
            inv_result,
            ownership_match: None,
            change: Default::default(),
            adaptive: Default::default(),
            catalog: Default::default(),
            reservations: Default::default(),
            task: Default::default(),
            would_block: WouldBlock::default(),
        }
    }
}

#[cfg(test)]
mod tests;
