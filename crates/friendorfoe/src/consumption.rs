//! Rolling, per-principal budgets on successful upstream responses.
//! Values are inspected once and discarded. State holds only aggregate
//! counts, timestamps and engine-local fingerprints.
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};

use crate::json::JsonValue;
use crate::policy::{PolicyConfig, PolicyPrincipal};
use crate::shunt::normalize_route_template;

const MAX_ACCOUNTS: usize = 4096;
const MAX_RECORDS: usize = 4096;
const MAX_EVENTS: usize = 256;
const MAX_RULES: usize = 32;
const WEEK: u64 = 604_800;

/// One independently named rolling budget. Multiple rules may cover a route.
/// Empty roles match all verified principals. Zero disables a numeric limit.
#[derive(Clone, Debug, Default, Hash, PartialEq, Eq)]
pub struct ResponseBudget {
    pub name: String,
    pub routes: Vec<String>,
    pub roles: Vec<String>,
    pub window_seconds: u64,
    /// A record is new after this much inactivity. At least the budget window.
    pub history_seconds: u64,
    pub record_id_paths: Vec<String>,
    pub sensitive_paths: Vec<String>,
    pub max_bytes: u64,
    /// Bytes to hold for every matching request until its response or cancellation.
    pub reserve_bytes: u64,
    /// Worst-case new distinct IDs per request.
    pub reserve_records: u64,
    /// Sensitive scalar values per request.
    pub reserve_sensitive_values: u64,
    /// Minimum unspent byte budget required before a write. No precharge.
    pub min_remaining_bytes_for_write: u64,
    pub max_distinct_records: u64,
    pub max_new_records: u64,
    pub max_sensitive_values: u64,
    pub collection_size: u64,
    pub max_coverage_percent: u64,
}

fn strings(value: &JsonValue, key: &str) -> Result<Vec<String>, String> {
    let Some(raw) = value.get(key) else {
        return Ok(vec![]);
    };
    let items = raw
        .as_array()
        .ok_or_else(|| format!("{key} must be an array"))?;
    let mut out = Vec::new();
    for item in items {
        let text = item
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("invalid string in {key}"))?;
        let name = match key {
            "routes" if text.starts_with('/') => {
                PolicyConfig::canonicalize_route_path(text).to_ascii_lowercase()
            }
            "routes" => return Err("budget routes must start with /".into()),
            "roles" => text.to_ascii_lowercase(),
            _ if text
                .split('.')
                .all(|s| !s.is_empty() && s.trim() == s && !s.contains(['[', ']', '*'])) =>
            {
                text.to_ascii_lowercase()
            }
            _ => return Err(format!("invalid field path in {key}")),
        };
        if out.contains(&name) {
            return Err(format!("duplicate entry in {key}"));
        }
        out.push(name);
    }
    Ok(out)
}

impl ResponseBudget {
    pub(crate) fn reserves(&self) -> bool {
        self.reserve_bytes > 0 || self.reserve_records > 0 || self.reserve_sensitive_values > 0
    }

    pub(crate) fn parse_all(root: &JsonValue) -> Result<Vec<Self>, String> {
        let Some(raw) = root.get("response_budgets") else {
            return Ok(vec![]);
        };
        let items = raw
            .as_array()
            .filter(|v| v.len() <= MAX_RULES)
            .ok_or("response_budgets must be an array of at most 32 rules")?;
        let mut names = HashSet::new();
        let mut out = Vec::new();
        for item in items {
            let name = item
                .get("name")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= 128)
                .ok_or("invalid response budget name")?;
            if !names.insert(name) {
                return Err("duplicate response budget name".into());
            }
            let number = |key: &str, default: u64, max: u64| -> Result<u64, String> {
                let Some(v) = item.get(key) else {
                    return Ok(default);
                };
                v.as_f64()
                    .filter(|n| n.fract() == 0.0 && *n >= 0.0 && *n <= max as f64)
                    .map(|n| n as u64)
                    .ok_or_else(|| format!("invalid {key} in response budget {name}"))
            };
            let window_seconds = number("window_seconds", 0, WEEK)?;
            let rule = Self {
                name: name.into(),
                routes: strings(item, "routes")?,
                roles: strings(item, "roles")?,
                window_seconds,
                history_seconds: number("history_seconds", window_seconds, WEEK)?,
                record_id_paths: strings(item, "record_id_paths")?,
                sensitive_paths: strings(item, "sensitive_paths")?,
                max_bytes: number("max_bytes", 0, (1 << 53) - 1)?,
                reserve_records: number("reserve_records", 0, MAX_RECORDS as u64)?,
                reserve_sensitive_values: number("reserve_sensitive_values", 0, (1 << 53) - 1)?,
                reserve_bytes: number("reserve_bytes", 0, (1 << 53) - 1)?,
                min_remaining_bytes_for_write: number(
                    "min_remaining_bytes_for_write",
                    0,
                    (1 << 53) - 1,
                )?,
                max_distinct_records: number("max_distinct_records", 0, MAX_RECORDS as u64)?,
                max_new_records: number("max_new_records", 0, MAX_RECORDS as u64)?,
                max_sensitive_values: number("max_sensitive_values", 0, (1 << 53) - 1)?,
                collection_size: number("collection_size", 0, u32::MAX as u64)?,
                max_coverage_percent: number("max_coverage_percent", 0, 100)?,
            };
            if rule.reserve_sensitive_values > rule.max_sensitive_values
                || (rule.reserve_records > 0
                    && rule.max_distinct_records == 0
                    && rule.max_new_records == 0
                    && rule.max_coverage_percent == 0)
                || (rule.max_distinct_records > 0
                    && rule.reserve_records > rule.max_distinct_records)
                || (rule.max_new_records > 0 && rule.reserve_records > rule.max_new_records)
                || (rule.max_coverage_percent > 0
                    && coverage(rule.reserve_records, rule.collection_size)
                        > rule.max_coverage_percent)
            {
                return Err(format!(
                    "invalid record or sensitive reservation in response budget {name}"
                ));
            }
            if rule.reserve_bytes > rule.max_bytes {
                return Err(format!(
                    "reserve_bytes exceeds max_bytes in response budget {name}"
                ));
            }
            if rule.min_remaining_bytes_for_write > rule.max_bytes {
                return Err(format!(
                    "min_remaining_bytes_for_write exceeds max_bytes in response budget {name}"
                ));
            }
            if rule.routes.is_empty()
                || window_seconds == 0
                || rule.history_seconds < window_seconds
            {
                return Err(format!(
                    "invalid routes or window in response budget {name}"
                ));
            }
            if (rule.max_distinct_records > 0
                || rule.max_new_records > 0
                || rule.collection_size > 0)
                && rule.record_id_paths.is_empty()
                || rule.max_sensitive_values > 0 && rule.sensitive_paths.is_empty()
                || rule.max_coverage_percent > 0 && rule.collection_size == 0
            {
                return Err(format!(
                    "missing field paths or collection size in response budget {name}"
                ));
            }
            if rule.max_bytes == 0
                && rule.max_distinct_records == 0
                && rule.max_new_records == 0
                && rule.max_sensitive_values == 0
                && rule.max_coverage_percent == 0
            {
                return Err(format!("response budget {name} has no limits"));
            }
            out.push(rule);
        }
        Ok(out)
    }

    pub(crate) fn to_json(&self) -> JsonValue {
        let mut fields = vec![("name".into(), JsonValue::String(self.name.clone()))];
        for (key, values) in [
            ("routes", &self.routes),
            ("roles", &self.roles),
            ("record_id_paths", &self.record_id_paths),
            ("sensitive_paths", &self.sensitive_paths),
        ] {
            if !values.is_empty() {
                fields.push((
                    key.into(),
                    JsonValue::Array(values.iter().cloned().map(JsonValue::String).collect()),
                ));
            }
        }
        for (key, n) in [
            ("window_seconds", self.window_seconds),
            ("history_seconds", self.history_seconds),
            ("max_bytes", self.max_bytes),
            ("reserve_bytes", self.reserve_bytes),
            ("reserve_records", self.reserve_records),
            ("reserve_sensitive_values", self.reserve_sensitive_values),
            (
                "min_remaining_bytes_for_write",
                self.min_remaining_bytes_for_write,
            ),
            ("max_distinct_records", self.max_distinct_records),
            ("max_new_records", self.max_new_records),
            ("max_sensitive_values", self.max_sensitive_values),
            ("collection_size", self.collection_size),
            ("max_coverage_percent", self.max_coverage_percent),
        ] {
            if n != 0 && !(key == "history_seconds" && n == self.window_seconds) {
                fields.push((key.into(), JsonValue::Number(n as f64)));
            }
        }
        JsonValue::Object(fields)
    }
}

/// Counts of admitted upstream data. Coverage is rounded up to whole percent.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Totals {
    pub bytes: u64,
    pub distinct_records: u64,
    pub new_records: u64,
    pub sensitive_values: u64,
    pub coverage_percent: u64,
}

/// Snapshot for a caller. Peer totals exclude this principal and include
/// only other active principals in the same scope, role, mode and budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseUsage {
    pub budget: String,
    pub window_seconds: u64,
    pub usage: Totals,
    pub peer_count: usize,
    pub peer_totals: Totals,
}

#[derive(Debug)]
pub(crate) struct Excess {
    pub reason: &'static str,
    pub budget: String,
    pub window_seconds: u64,
    pub projected: u64,
    pub limit: u64,
}

fn visit(value: &JsonValue, path: Option<&str>, f: &mut impl FnMut(&JsonValue)) {
    match (value, path) {
        (JsonValue::Array(items), _) => {
            for item in items {
                visit(item, path, f)
            }
        }
        (JsonValue::Object(fields), Some(path)) => {
            let (key, rest) = path
                .split_once('.')
                .map_or((path, None), |(k, v)| (k, Some(v)));
            for (name, v) in fields {
                if key.eq_ignore_ascii_case(name) {
                    visit(v, rest, f);
                }
            }
        }
        (JsonValue::Null | JsonValue::Object(_), _) => {}
        (_, None) => f(value),
        _ => {}
    }
}

#[derive(Default)]
pub(crate) struct Sample {
    bytes: u64,
    pub(crate) sensitive: u64,
    pub(crate) ids: HashSet<u64>,
}

/// Match the same routes and principal for request screening and response accounting.
pub(crate) fn matching<'a, 'p>(
    rules: &'a [ResponseBudget],
    principal: &'p PolicyPrincipal,
    path: &str,
) -> impl Iterator<Item = &'a ResponseBudget> + use<'a, 'p> {
    let eligible = !rules.is_empty()
        && !principal.principal_id.trim().is_empty()
        && !principal.scope.trim().is_empty();
    let routes = eligible.then(|| {
        let route = PolicyConfig::canonicalize_route_path(&crate::invariants::percent_decode(path))
            .to_ascii_lowercase();
        let template = normalize_route_template(&route);
        (route, template)
    });
    rules.iter().filter(move |rule| {
        routes.as_ref().is_some_and(|(route, template)| {
            rule.routes.iter().any(|r| r == route || r == template)
        }) && (rule.roles.is_empty()
            || rule
                .roles
                .iter()
                .any(|role| role.eq_ignore_ascii_case(principal.role.trim())))
    })
}

/// Resolve role and route and extract fingerprints outside the accounting lock.
pub(crate) fn samples<'a>(
    rules: &'a [ResponseBudget],
    principal: &PolicyPrincipal,
    path: &str,
    json: Option<&JsonValue>,
    bytes: u64,
    hash: &RandomState,
) -> Vec<(&'a ResponseBudget, Sample)> {
    let mut out = Vec::new();
    for rule in matching(rules, principal, path) {
        let mut sample = Sample {
            bytes,
            ..Sample::default()
        };
        if let Some(value) = json {
            for path in &rule.record_id_paths {
                visit(value, Some(path), &mut |v| {
                    if sample.ids.len() > MAX_RECORDS {
                        return;
                    }
                    match v {
                        JsonValue::String(s) if !s.is_empty() => {
                            sample.ids.insert(hash.hash_one(s));
                        }
                        JsonValue::Number(n)
                            if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 =>
                        {
                            sample.ids.insert(hash.hash_one((*n as i64).to_string()));
                        }
                        _ => {}
                    }
                });
            }
            for path in &rule.sensitive_paths {
                visit(value, Some(path), &mut |_| {
                    sample.sensitive = sample.sensitive.saturating_add(1)
                });
            }
        }
        out.push((rule, sample));
    }
    out
}

#[derive(Clone, Copy, Debug)]
struct Event {
    start: f64,
    at: f64,
    bytes: u64,
    sensitive: u64,
}

#[derive(Debug)]
struct Seen {
    first: f64,
    last: f64,
}

#[derive(Default, Debug)]
struct Account {
    reserved: crate::reservation::Counter,
    reserved_records: crate::reservation::Counter,
    reserved_sensitive: crate::reservation::Counter,
    events: VecDeque<Event>,
    records: HashMap<u64, Seen>,
    role: u64,
    expires: f64,
}

impl Account {
    fn recent_events(&self, cutoff: f64) -> impl Iterator<Item = &Event> {
        self.events.iter().filter(move |e| e.at > cutoff)
    }

    fn totals(&self, rule: &ResponseBudget, now: f64) -> Totals {
        let cutoff = now - rule.window_seconds as f64;
        let mut totals = Totals::default();
        for e in self.recent_events(cutoff) {
            totals.bytes = totals.bytes.saturating_add(e.bytes);
            totals.sensitive_values = totals.sensitive_values.saturating_add(e.sensitive);
        }
        for seen in self.records.values() {
            totals.distinct_records += u64::from(seen.last > cutoff);
            totals.new_records += u64::from(seen.first > cutoff);
        }
        totals.coverage_percent = coverage(totals.distinct_records, rule.collection_size);
        totals
    }

    fn check(&mut self, rule: &ResponseBudget, sample: &Sample, now: f64) -> Result<(), Excess> {
        let cutoff = now - rule.window_seconds as f64;
        self.events.retain(|e| e.at > cutoff);
        self.records.retain(|_, seen| {
            seen.last > now - rule.history_seconds.max(rule.window_seconds) as f64
        });
        let usage = self.totals(rule, now);
        let mut distinct = usage.distinct_records;
        let mut novel = usage.new_records;
        let mut retained = self.records.len() as u64;
        for key in &sample.ids {
            match self.records.get(key) {
                None => {
                    distinct += 1;
                    novel += 1;
                    retained += 1;
                }
                Some(old) if old.last <= cutoff => distinct += 1,
                _ => {}
            }
        }
        self.limits(
            rule,
            Totals {
                bytes: usage.bytes.saturating_add(sample.bytes),
                distinct_records: distinct,
                new_records: novel,
                sensitive_values: usage.sensitive_values.saturating_add(sample.sensitive),
                ..Totals::default()
            },
            retained,
            false,
        )
    }

    fn limits(
        &self,
        rule: &ResponseBudget,
        used: Totals,
        retained: u64,
        screening: bool,
    ) -> Result<(), Excess> {
        let records = self.reserved_records.pending();
        for (reason, base, projected, limit) in [
            (
                "response_byte_budget",
                used.bytes,
                used.bytes.saturating_add(self.reserved.pending()),
                rule.max_bytes,
            ),
            (
                "response_record_budget",
                used.distinct_records,
                used.distinct_records + records,
                rule.max_distinct_records,
            ),
            (
                "response_sensitive_budget",
                used.sensitive_values,
                used.sensitive_values
                    .saturating_add(self.reserved_sensitive.pending()),
                rule.max_sensitive_values,
            ),
            (
                "response_coverage_budget",
                coverage(used.distinct_records, rule.collection_size),
                coverage(used.distinct_records + records, rule.collection_size),
                rule.max_coverage_percent,
            ),
            (
                "response_novelty_budget",
                used.new_records,
                used.new_records + records,
                rule.max_new_records,
            ),
            (
                "response_record_capacity",
                retained,
                retained + records,
                MAX_RECORDS as u64,
            ),
        ] {
            if limit > 0 && projected > limit {
                return Err(Excess {
                    reason: if screening && base <= limit {
                        "response_budget_busy"
                    } else {
                        reason
                    },
                    budget: rule.name.clone(),
                    window_seconds: rule.window_seconds,
                    projected,
                    limit,
                });
            }
        }
        Ok(())
    }

    fn commit(&mut self, rule: &ResponseBudget, sample: Sample, role: u64, now: f64) {
        self.role = role;
        self.expires = now + rule.history_seconds.max(rule.window_seconds) as f64;
        for key in sample.ids {
            self.records
                .entry(key)
                .or_insert(Seen {
                    first: now,
                    last: now,
                })
                .last = now;
        }
        // Coalesce counters only inside a fixed-width slice. Keep its
        // latest timestamp, so expiry is conservative by at most one slice.
        let width = rule.window_seconds as f64 / (MAX_EVENTS - 1) as f64;
        if let Some(last) = self.events.back_mut().filter(|e| now < e.start + width) {
            last.bytes = last.bytes.saturating_add(sample.bytes);
            last.sensitive = last.sensitive.saturating_add(sample.sensitive);
            last.at = now;
        } else {
            if self.events.len() == MAX_EVENTS {
                self.events.pop_front();
            }
            self.events.push_back(Event {
                start: now,
                at: now,
                bytes: sample.bytes,
                sensitive: sample.sensitive,
            });
        }
    }
}

fn coverage(count: u64, size: u64) -> u64 {
    if size == 0 {
        0
    } else {
        (count * 100).div_ceil(size)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    group: u64,
    principal: u64,
}

#[derive(Default, Debug)]
pub(crate) struct Tracker {
    accounts: HashMap<Key, Account>,
    generation: std::sync::Arc<()>,
    hash: RandomState,
}

impl Tracker {
    fn key(&self, rule: &ResponseBudget, scope: &str, id: &str, enforce: bool) -> Key {
        Key {
            group: self.hash.hash_one((scope, rule, enforce)),
            principal: self.hash.hash_one(id),
        }
    }

    pub fn current(&self, holds: &crate::reservation::Holds) -> bool {
        holds
            .generation
            .as_ref()
            .is_none_or(|g| g.ptr_eq(&std::sync::Arc::downgrade(&self.generation)))
    }

    fn reclaim(&mut self, now: f64, additional: usize) {
        if self.accounts.len() + additional > MAX_ACCOUNTS {
            self.accounts.retain(|_, a| {
                a.expires > now
                    || a.reserved.pending() > 0
                    || a.reserved_records.pending() > 0
                    || a.reserved_sensitive.pending() > 0
            });
        }
    }

    pub fn reserve(
        &mut self,
        principal: &PolicyPrincipal,
        enforce: bool,
        rules: &[&ResponseBudget],
        write: bool,
        now: f64,
        holds: &mut crate::reservation::Holds,
    ) -> Result<(), Excess> {
        self.reclaim(now, rules.len());
        let mut pending = Vec::new();
        let mut missing = 0;
        for &rule in rules {
            let key = self.key(rule, &principal.scope, &principal.principal_id, enforce);
            let empty = Account::default();
            let account = self.accounts.get(&key).unwrap_or_else(|| {
                missing += 1;
                &empty
            });
            let mut projected = account.totals(rule, now);
            let required = if write {
                rule.reserve_bytes.max(rule.min_remaining_bytes_for_write)
            } else {
                rule.reserve_bytes
            };
            projected.bytes = projected.bytes.saturating_add(required);
            projected.distinct_records += rule.reserve_records;
            projected.new_records += rule.reserve_records;
            projected.sensitive_values = projected
                .sensitive_values
                .saturating_add(rule.reserve_sensitive_values);
            let cutoff = now - rule.history_seconds.max(rule.window_seconds) as f64;
            let retained = account.records.values().filter(|r| r.last > cutoff).count() as u64;
            account.limits(rule, projected, retained + rule.reserve_records, true)?;
            if self.accounts.len() + missing > MAX_ACCOUNTS {
                return Err(Excess {
                    reason: "response_account_capacity",
                    budget: rule.name.clone(),
                    window_seconds: rule.window_seconds,
                    projected: (self.accounts.len() + missing) as u64,
                    limit: MAX_ACCOUNTS as u64,
                });
            }
            pending.push((key, rule));
        }
        for (key, rule) in pending {
            let a = self.accounts.entry(key).or_default();
            a.reserved.reserve(rule.reserve_bytes, &mut holds.rolling);
            a.reserved_records
                .reserve(rule.reserve_records, &mut holds.rolling);
            a.reserved_sensitive
                .reserve(rule.reserve_sensitive_values, &mut holds.rolling);
        }
        holds.generation = Some(std::sync::Arc::downgrade(&self.generation));
        Ok(())
    }

    /// Only previously admitted responses are knowable at request time.
    /// Do not allocate accounts, consume budget or change expiry on a check.
    pub fn check_write(
        &self,
        principal: &PolicyPrincipal,
        enforce: bool,
        rules: &[&ResponseBudget],
        now: f64,
    ) -> Option<Excess> {
        for &rule in rules {
            let key = self.key(rule, &principal.scope, &principal.principal_id, enforce);
            let Some(account) = self.accounts.get(&key) else {
                continue;
            };
            let projected = account
                .recent_events(now - rule.window_seconds as f64)
                .fold(0u64, |sum, e| sum.saturating_add(e.bytes))
                .saturating_add(rule.min_remaining_bytes_for_write);
            if projected > rule.max_bytes {
                return Some(Excess {
                    reason: "write_insufficient_response_budget",
                    budget: rule.name.clone(),
                    window_seconds: rule.window_seconds,
                    projected,
                    limit: rule.max_bytes,
                });
            }
        }
        None
    }

    /// Check all overlapping windows before committing any of them. A
    /// refused response contributes no bytes, IDs or values to later checks.
    pub fn admit(
        &mut self,
        principal: &PolicyPrincipal,
        enforce: bool,
        samples: Vec<(&ResponseBudget, Sample)>,
        now: f64,
    ) -> Result<(), Excess> {
        let mut pending = Vec::with_capacity(samples.len());
        let mut missing = 0;
        self.reclaim(now, samples.len());
        for (rule, sample) in samples {
            let key = self.key(rule, &principal.scope, &principal.principal_id, enforce);
            if let Some(account) = self.accounts.get_mut(&key) {
                account.check(rule, &sample, now)?;
            } else {
                Account::default().check(rule, &sample, now)?;
                missing += 1;
                if self.accounts.len() + missing > MAX_ACCOUNTS {
                    return Err(Excess {
                        reason: "response_account_capacity",
                        budget: rule.name.clone(),
                        window_seconds: rule.window_seconds,
                        projected: (self.accounts.len() + missing) as u64,
                        limit: MAX_ACCOUNTS as u64,
                    });
                }
            }
            pending.push((key, rule, sample));
        }
        let role = self
            .hash
            .hash_one(principal.role.trim().to_ascii_lowercase());
        for (key, rule, sample) in pending {
            self.accounts
                .entry(key)
                .or_default()
                .commit(rule, sample, role, now);
        }
        Ok(())
    }

    pub fn usage(
        &self,
        rules: &[ResponseBudget],
        id: &str,
        scope: &str,
        enforce: bool,
        now: f64,
    ) -> Vec<ResponseUsage> {
        let mut out = Vec::new();
        for rule in rules {
            let key = self.key(rule, scope, id, enforce);
            let Some(account) = self.accounts.get(&key).filter(|a| a.expires > now) else {
                continue;
            };
            let mut peers = Totals::default();
            let mut peer_count = 0;
            for (other, a) in &self.accounts {
                if other.group != key.group
                    || other.principal == key.principal
                    || a.role != account.role
                    || !a
                        .events
                        .back()
                        .is_some_and(|e| e.at > now - rule.window_seconds as f64)
                {
                    continue;
                }
                let totals = a.totals(rule, now);
                peers.bytes = peers.bytes.saturating_add(totals.bytes);
                peers.distinct_records += totals.distinct_records;
                peers.new_records += totals.new_records;
                peers.sensitive_values = peers
                    .sensitive_values
                    .saturating_add(totals.sensitive_values);
                peers.coverage_percent += totals.coverage_percent;
                peer_count += 1;
            }
            out.push(ResponseUsage {
                budget: rule.name.clone(),
                window_seconds: rule.window_seconds,
                usage: account.totals(rule, now),
                peer_count,
                peer_totals: peers,
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule() -> ResponseBudget {
        ResponseBudget {
            name: "records".into(),
            routes: vec!["/records".into()],
            window_seconds: 60,
            history_seconds: 600,
            max_bytes: 100_000,
            record_id_paths: vec!["results.id".into()],
            sensitive_paths: vec!["results.private".into()],
            collection_size: 4,
            ..ResponseBudget::default()
        }
    }
    fn caller(id: &str) -> PolicyPrincipal {
        PolicyPrincipal {
            principal_id: id.into(),
            scope: "north".into(),
            role: "reader".into(),
            ..Default::default()
        }
    }

    #[test]
    fn arrays_are_walked_without_counting_duplicate_ids_or_unselected_fields() {
        let rules = [rule()];
        let p = caller("a");
        let hash = RandomState::new();
        let body=br#"[{"results":[{"ID":1,"private":["a",null,1,false]},{"id":"1","private":null}]},{"results":{"id":"2","private":"x"},"other":{"private":"x"}}]"#;
        let json = crate::json::parse_json(std::str::from_utf8(body).unwrap()).unwrap();
        let mut tracker = Tracker::default();
        for ts in [0., 1., 62.] {
            let batch = samples(
                &rules,
                &p,
                "/Records/",
                Some(&json),
                body.len() as u64,
                &hash,
            );
            tracker.admit(&p, true, batch, ts).unwrap();
            let usage = tracker.usage(&rules, "a", "north", true, ts)[0].usage;
            assert_eq!(usage.distinct_records, 2);
            assert_eq!(usage.new_records, if ts < 60. { 2 } else { 0 });
            assert_eq!(usage.coverage_percent, 50);
            assert_eq!(usage.sensitive_values, if ts == 1. { 8 } else { 4 });
        }
        let batch = samples(
            &rules,
            &p,
            "/records",
            Some(&json),
            body.len() as u64,
            &hash,
        );
        tracker.admit(&p, true, batch, 662.).unwrap();
        assert_eq!(
            tracker.usage(&rules, "a", "north", true, 662.)[0]
                .usage
                .new_records,
            2
        );
    }

    #[test]
    fn peer_review_excludes_other_roles_scopes_modes_and_idle_accounts() {
        let rules = [rule()];
        let mut t = Tracker::default();
        let hash = RandomState::new();
        for (id, role, scope, enforce, ts) in [
            ("a", "reader", "north", true, 80.),
            ("b", "READER", "north", true, 80.),
            ("c", "other", "north", true, 80.),
            ("d", "reader", "south", true, 80.),
            ("e", "reader", "north", false, 80.),
            ("f", "reader", "north", true, 0.),
        ] {
            let p = PolicyPrincipal {
                role: role.into(),
                scope: scope.into(),
                ..caller(id)
            };
            t.admit(
                &p,
                enforce,
                samples(&rules, &p, "/records", None, 10, &hash),
                ts,
            )
            .unwrap();
        }
        let snapshot = t.usage(&rules, "a", "north", true, 81.);
        assert_eq!(snapshot[0].peer_count, 1);
        assert_eq!(snapshot[0].peer_totals.bytes, 10);
        let limited = [ResponseBudget {
            roles: vec!["admin".into()],
            ..rule()
        }];
        assert!(samples(&limited, &caller("a"), "/records", None, 1, &hash).is_empty());
        assert!(samples(&rules, &caller("a"), "/records/other", None, 1, &hash).is_empty());
        assert!(samples(&rules, &caller(""), "/records", None, 1, &hash).is_empty());
    }

    #[test]
    fn hot_accounts_and_distinct_id_history_stay_bounded() {
        let mut account = Account::default();
        let rule = rule();
        for i in 0..20_000 {
            let time = i as f64 / 100.;
            let sample = Sample {
                bytes: 1,
                ..Default::default()
            };
            account.check(&rule, &sample, time).unwrap();
            account.commit(&rule, sample, 1, time);
            assert!(account.events.len() <= MAX_EVENTS);
        }
        let total = account.totals(&rule, 199.99);
        assert!((6000..=6024).contains(&total.bytes));
        let full = Sample {
            ids: (0..MAX_RECORDS as u64).collect(),
            ..Default::default()
        };
        account.commit(&rule, full, 1, 200.);
        let next = Sample {
            ids: HashSet::from([9999]),
            ..Default::default()
        };
        assert_eq!(
            account.check(&rule, &next, 201.).unwrap_err().reason,
            "response_record_capacity"
        );
        assert_eq!(account.records.len(), MAX_RECORDS);
        assert!(account.check(&rule, &next, 800.).is_ok());
    }

    #[test]
    fn full_tracker_reclaims_expired_accounts_without_dropping_live_budgets() {
        let mut tracker = Tracker::default();
        let rule = rule();
        for i in 0..MAX_ACCOUNTS {
            tracker
                .admit(
                    &caller(&i.to_string()),
                    true,
                    vec![(&rule, Sample::default())],
                    0.,
                )
                .unwrap();
        }
        assert_eq!(
            tracker
                .admit(&caller("new"), true, vec![(&rule, Sample::default())], 1.)
                .unwrap_err()
                .reason,
            "response_account_capacity"
        );
        assert_eq!(tracker.accounts.len(), MAX_ACCOUNTS);
        tracker
            .admit(&caller("new"), true, vec![(&rule, Sample::default())], 600.)
            .unwrap();
        assert_eq!(tracker.accounts.len(), 1);
    }
}
