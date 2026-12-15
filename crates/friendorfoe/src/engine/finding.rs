//! Request and response findings and their contribution to scoring.
use super::*;

/// What the engine recommends the caller do with the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Disposition {
    /// Refuse the request outright.
    Deny,
    /// Treat the session as hostile and divert it (the proxy sends it to the twin).
    Divert,
    /// Refuse because of concurrent work or a temporary capacity limit.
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
    pub(super) fn new(
        layer: Layer,
        disposition: Disposition,
        reason: &str,
        cwe: Option<&str>,
    ) -> Self {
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
    pub(super) fn evidence(&self, penalty: &Penalty) -> Option<EvidenceScore> {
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
