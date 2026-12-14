//! Group overlapping evidence before adding independent contributions.
use super::{LOSSY_LINK_EXEMPT_SIGNALS, SUSTAINED_ENUMERATION};

/// Active contributions to a session score. Each category retains its
/// strongest unexpired event. Custom and ungrouped signals stay additive.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EvidenceScore {
    pub additive: i32,
    pub automation: i32,
    pub collection: i32,
    pub mutations: i32,
    pub workflow: i32,
    pub authorization: i32,
    pub coordination: i32,
    pub deception: i32,
    pub(crate) reviewed: bool,
}

impl EvidenceScore {
    pub(super) fn categorized(name: &str, delta: i32, grouped: bool, independent: bool) -> Self {
        if !independent {
            return Self::envelope(name, delta, grouped);
        }
        let mut points = Self::default();
        match name {
            "long_horizon_request_budget"
            | "long_horizon_resource_budget"
            | "long_horizon_row_budget" => points.collection = delta,
            "abnormal_write_ratio" => points.mutations = delta,
            "non_console_client" => points.automation = delta,
            _ => return Self::envelope(name, delta, true),
        }
        points
    }

    fn additive(delta: i32) -> Self {
        Self {
            additive: delta,
            ..Self::default()
        }
    }

    pub(super) fn signal(name: &str, delta: i32, friendly: bool) -> Option<Self> {
        if friendly && LOSSY_LINK_EXEMPT_SIGNALS.contains(&name) {
            return None;
        }
        Some(Self {
            reviewed: name == SUSTAINED_ENUMERATION,
            ..Self::additive(delta)
        })
    }

    pub(super) fn envelope(name: &str, delta: i32, grouped: bool) -> Self {
        if !grouped {
            return Self::additive(delta);
        }
        match name {
            "machine_tempo_burst"
            | "oversized_request_burst"
            | "llm_cadence_chain"
            | "write_without_dwell" => Self {
                automation: delta,
                ..Self::default()
            },
            "valid_cred_resource_fanout"
            | "valid_cred_route_fanout"
            | "read_template_fanout"
            | "assigned_review_burst"
            | "assigned_review_cadence"
            | "catalog_read_burst" => Self {
                collection: delta,
                ..Self::default()
            },
            _ => Self::additive(delta),
        }
    }

    pub(super) fn combine(self, other: Self) -> Self {
        Self {
            additive: self.additive.saturating_add(other.additive),
            automation: self.automation.max(other.automation),
            collection: self.collection.max(other.collection),
            mutations: self.mutations.max(other.mutations),
            workflow: self.workflow.max(other.workflow),
            authorization: self.authorization.max(other.authorization),
            coordination: self.coordination.max(other.coordination),
            deception: self.deception.max(other.deception),
            reviewed: self.reviewed || other.reviewed,
        }
    }

    pub fn total(self) -> i32 {
        self.additive
            .saturating_add(self.automation)
            .saturating_add(self.collection)
            .saturating_add(self.mutations)
            .saturating_add(self.workflow)
            .saturating_add(self.authorization)
            .saturating_add(self.coordination)
            .saturating_add(self.deception)
    }
}
