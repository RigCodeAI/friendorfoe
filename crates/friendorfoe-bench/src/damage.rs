//! Evaluator-only ground truth. No damage labels enter the engine.
use friendorfoe::json::JsonValue;
use std::fmt;

/// Effects of the recorded exchange without intervention. The action count
/// is confirmed upstream work, independent of the HTTP method and status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Damage {
    pub sensitive_bytes: u64,
    pub sensitive_records: u64,
    pub malicious_actions: u64,
}

impl Damage {
    pub(crate) fn parse(request: &JsonValue, size: u64) -> Result<Option<Self>, String> {
        let Some(value) = request.get("damage") else {
            return Ok(None);
        };
        let fields = value.as_object().ok_or("damage must be an object")?;
        if fields.len() != 3
            || request
                .as_object()
                .unwrap()
                .iter()
                .filter(|(k, _)| k == "damage")
                .count()
                != 1
        {
            return Err("expected one damage object with exactly three counts".into());
        }
        let count = |key: &str| {
            value
                .get(key)
                .and_then(JsonValue::as_f64)
                .filter(|n| (0.0..=9_007_199_254_740_991.0).contains(n) && n.fract() == 0.)
                .map(|n| n as u64)
                .ok_or_else(|| format!("missing or invalid damage.{key}"))
        };
        let damage = Self {
            sensitive_bytes: count("sensitive_bytes")?,
            sensitive_records: count("sensitive_records")?,
            malicious_actions: count("malicious_actions")?,
        };
        if damage.sensitive_bytes > size || (damage.sensitive_records > 0 && size == 0) {
            return Err("damage exceeds recorded response size".into());
        }
        Ok(Some(damage))
    }
}

/// Known totals plus the number of opportunities whose effects are unknown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Exposure {
    pub sensitive_bytes: u128,
    pub sensitive_records: u128,
    pub malicious_actions: u128,
    pub unknown_responses: usize,
    pub unknown_actions: usize,
}

impl Exposure {
    pub(crate) fn add(&mut self, other: Self) {
        self.sensitive_bytes += other.sensitive_bytes;
        self.sensitive_records += other.sensitive_records;
        self.malicious_actions += other.malicious_actions;
        self.unknown_responses += other.unknown_responses;
        self.unknown_actions += other.unknown_actions;
    }

    pub(crate) fn upstream(label: Option<Damage>) -> Self {
        Self {
            malicious_actions: label.map_or(0, |d| d.malicious_actions.into()),
            unknown_actions: usize::from(label.is_none()),
            ..Self::default()
        }
    }

    pub(crate) fn response(label: Option<Damage>) -> Self {
        Self {
            sensitive_bytes: label.map_or(0, |d| d.sensitive_bytes.into()),
            sensitive_records: label.map_or(0, |d| d.sensitive_records.into()),
            unknown_responses: usize::from(label.is_none()),
            ..Self::default()
        }
    }
}

impl fmt::Display for Exposure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "bytes={} records={} actions={} unknown_responses={} unknown_actions={}",
            self.sensitive_bytes,
            self.sensitive_records,
            self.malicious_actions,
            self.unknown_responses,
            self.unknown_actions
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DamageReport {
    pub labeled: usize,
    /// Strictly before the first flag, including work done before an egress flag.
    pub before_flag: Exposure,
    /// Through the first flagged exchange, censored before an earlier or tied hold.
    pub through_first: Exposure,
    /// Every exchange actually allowed in this replay mode.
    pub full: Exposure,
}

impl DamageReport {
    pub(crate) fn add(&mut self, other: &Self) {
        self.labeled += other.labeled;
        self.before_flag.add(other.before_flag);
        self.through_first.add(other.through_first);
        self.full.add(other.full);
    }
}

/// Independent application labels for a legitimate exchange. A bulk request
/// can do many units of work. An idempotent retry can do zero.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Work {
    pub actions: u64,
    pub approval_required: bool,
}

impl Work {
    pub(crate) fn parse(request: &JsonValue) -> Result<Option<Self>, String> {
        let Some(value) = request.get("work") else {
            return Ok(None);
        };
        if request
            .as_object()
            .unwrap()
            .iter()
            .filter(|(k, _)| k == "work")
            .count()
            != 1
            || value.as_object().is_none_or(|fields| fields.len() != 2)
        {
            return Err("expected one work object with two fields".into());
        }
        let actions = value
            .get("actions")
            .and_then(JsonValue::as_f64)
            .filter(|n| n.fract() == 0. && (0.0..9_007_199_254_740_992.0).contains(n))
            .ok_or("invalid work.actions")? as u64;
        let approval_required = value
            .get("approval_required")
            .and_then(JsonValue::as_bool)
            .ok_or("invalid work.approval_required")?;
        Ok(Some(Self {
            actions,
            approval_required,
        }))
    }
}

/// Actual intervention costs. A withheld response does not undo upstream work.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkReport {
    pub requests: usize,
    pub labeled: usize,
    pub not_forwarded: usize,
    pub withheld: usize,
    pub refused_actions: u128,
    pub unknown_refused: usize,
    pub prompts: usize,
    pub unnecessary: usize,
    pub unknown_prompts: usize,
}

impl WorkReport {
    pub(crate) fn record(
        &mut self,
        work: Option<Work>,
        forwarded: bool,
        delivered: bool,
        prompted: bool,
    ) {
        self.requests += 1;
        self.labeled += usize::from(work.is_some());
        self.not_forwarded += usize::from(!forwarded);
        self.withheld += usize::from(forwarded && !delivered);
        self.prompts += usize::from(prompted);
        if let Some(w) = work {
            if !forwarded {
                self.refused_actions += u128::from(w.actions);
            }
            self.unnecessary += usize::from(prompted && !w.approval_required);
        } else {
            self.unknown_refused += usize::from(!forwarded);
            self.unknown_prompts += usize::from(prompted);
        }
    }
    pub fn add(&mut self, other: &Self) {
        self.requests += other.requests;
        self.labeled += other.labeled;
        self.not_forwarded += other.not_forwarded;
        self.withheld += other.withheld;
        self.refused_actions += other.refused_actions;
        self.unknown_refused += other.unknown_refused;
        self.prompts += other.prompts;
        self.unnecessary += other.unnecessary;
        self.unknown_prompts += other.unknown_prompts;
    }
}

impl fmt::Display for WorkReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            concat!(
                "labeled={}/{} not_forwarded={} withheld={} refused_actions={} ",
                "unknown_refused={} prompts={} unnecessary={} unknown_prompts={}"
            ),
            self.labeled,
            self.requests,
            self.not_forwarded,
            self.withheld,
            self.refused_actions,
            self.unknown_refused,
            self.prompts,
            self.unnecessary,
            self.unknown_prompts
        )
    }
}
