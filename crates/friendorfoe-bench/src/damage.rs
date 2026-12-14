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
