//! Live baselines for authenticated workloads. Only complete, clean, active
//! windows are training samples. The current window never sets its own limit.
use crate::engine::RequestView;
use crate::invariants::percent_decode;
use crate::json::JsonValue as Json;
use crate::policy::{canonical_json_string, PolicyConfig, PolicyPrincipal};
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

const MAX_ACCOUNTS: usize = 4096;
const MAX_PATHS: usize = 512;
const MAX_HISTORY: usize = 31;
const METRICS: [&str; 4] = ["requests", "writes", "distinct_paths", "bytes"];
type Totals = [u64; 4];

#[derive(Clone, Debug)]
struct Rule {
    name: String,
    roles: Vec<String>,
    routes: Vec<String>,
    seconds: u64,
    retention: u64,
    minimum: usize,
    floors: Totals,
    peers: Option<PeerRule>,
}

/// How a sufficiently large population affects a personal threshold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerMode {
    /// Use peers until there is enough personal history.
    ColdStart,
    /// Either threshold can stop a deviation.
    Either,
    /// When both limits exist, require both to be exceeded.
    Corroborate,
}

impl PeerMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ColdStart => "cold_start",
            Self::Either => "either",
            Self::Corroborate => "corroborate",
        }
    }

    fn limit(self, personal: Option<u64>, population: Option<u64>) -> Option<u64> {
        match (personal, population) {
            (Some(a), Some(b)) => Some(match self {
                Self::ColdStart => a,
                Self::Either => a.min(b),
                Self::Corroborate => a.max(b),
            }),
            _ => personal.or(population),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct PeerRule {
    minimum: usize,
    mode: PeerMode,
}

impl PeerRule {
    fn parse(spec: &Json) -> Result<Self, String> {
        let mut keys = HashSet::new();
        for (key, _) in spec.as_object().ok_or("expected peer_profile object")? {
            if !matches!(key.as_str(), "min_peers" | "mode") || !keys.insert(key) {
                return Err("unknown or duplicate peer_profile field".into());
            }
        }
        let minimum =
            spec.get("min_peers")
                .and_then(Json::as_f64)
                .filter(|n| n.fract() == 0. && (3.0..MAX_ACCOUNTS as f64).contains(n))
                .ok_or("peer_profile requires 3..4095 other principals")? as usize;
        let mode = match spec.get("mode").and_then(Json::as_str) {
            Some("cold_start") => PeerMode::ColdStart,
            Some("either") => PeerMode::Either,
            Some("corroborate") => PeerMode::Corroborate,
            _ => return Err("invalid or missing peer_profile mode".into()),
        };
        Ok(Self { minimum, mode })
    }
}

/// Validated workload definitions, supplied in the policy bundle.
#[derive(Clone, Debug)]
pub struct AdaptiveBaselines {
    raw: Json,
    digest: String,
    version: Arc<()>,
    rules: Vec<Rule>,
}

fn strings(spec: &Json, key: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let Some(value) = spec.get(key) else {
        return Ok(out);
    };
    for item in value
        .as_array()
        .filter(|v| !v.is_empty() && v.len() <= 32)
        .ok_or("invalid adaptive list")?
    {
        let name = item
            .as_str()
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 256
                    && *s == s.trim()
                    && !s.chars().any(char::is_control)
            })
            .ok_or("invalid adaptive entry")?
            .to_ascii_lowercase();
        if out.contains(&name) {
            return Err("duplicate adaptive entry".into());
        }
        out.push(name);
    }
    Ok(out)
}

fn same_shape(left: &str, right: &str, templates: bool) -> bool {
    let mut parts = right.split('/');
    left.split('/').all(|p| {
        parts
            .next()
            .is_some_and(|v| p == v || (p == "{id}" && !v.is_empty()) || (templates && v == "{id}"))
    }) && parts.next().is_none()
}

impl AdaptiveBaselines {
    pub(crate) fn parse(root: &Json) -> Result<Option<Self>, String> {
        let Some(raw) = root.get("adaptive_baselines") else {
            return Ok(None);
        };
        if root
            .as_object()
            .unwrap_or_default()
            .iter()
            .filter(|(k, _)| k == "adaptive_baselines")
            .count()
            != 1
        {
            return Err("duplicate adaptive_baselines".into());
        }
        let mut rules: Vec<Rule> = vec![];
        for spec in raw
            .as_array()
            .filter(|items| !items.is_empty() && items.len() <= 16)
            .ok_or("expected 1..16 adaptive workloads")?
        {
            let mut keys = HashSet::new();
            for (k, _) in spec
                .as_object()
                .ok_or("expected adaptive workload object")?
            {
                if !matches!(
                    k.as_str(),
                    "name"
                        | "roles"
                        | "routes"
                        | "window_seconds"
                        | "history_seconds"
                        | "min_windows"
                        | "peer_profile"
                        | "request_floor"
                        | "write_floor"
                        | "path_floor"
                        | "byte_floor"
                ) || !keys.insert(k)
                {
                    return Err("unknown or duplicate adaptive field".into());
                }
            }
            let name = spec
                .get("name")
                .and_then(Json::as_str)
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 64
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                })
                .ok_or("invalid adaptive name")?
                .to_owned();
            let roles = strings(spec, "roles")?;
            let routes = strings(spec, "routes")?;
            if routes.is_empty()
                || routes.iter().any(|s| {
                    !s.starts_with('/')
                        || s[1..].split('/').any(|p| {
                            p != "{id}"
                                && (matches!(p, "" | "." | "..")
                                    || !p
                                        .bytes()
                                        .all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b)))
                        })
                })
            {
                return Err("adaptive routes require literal segments or {id}".into());
            }
            for prior in &rules {
                let shared_role = roles.is_empty()
                    || prior.roles.is_empty()
                    || roles.iter().any(|r| prior.roles.contains(r));
                if prior.name == name
                    || (shared_role
                        && routes
                            .iter()
                            .any(|r| prior.routes.iter().any(|p| same_shape(p, r, true))))
                {
                    return Err("duplicate name or overlapping adaptive workloads".into());
                }
            }
            let number = |k: &str, min: u64, max: u64| -> Result<u64, String> {
                spec.get(k)
                    .and_then(Json::as_f64)
                    .filter(|v| v.fract() == 0. && *v >= min as f64 && *v <= max as f64)
                    .map(|v| v as u64)
                    .ok_or_else(|| format!("invalid adaptive {k}"))
            };
            let seconds = number("window_seconds", 1, 86400)?;
            let minimum = number("min_windows", 3, MAX_HISTORY as u64)?;
            let retention = number("history_seconds", minimum * seconds, 31 * 86400)?;
            let floor = |k: &str, max| {
                if spec.get(k).is_none() {
                    Ok(0)
                } else {
                    number(k, 1, max)
                }
            };
            let floors = [
                floor("request_floor", 1 << 32)?,
                floor("write_floor", 1 << 32)?,
                floor("path_floor", MAX_PATHS as u64)?,
                floor("byte_floor", (1 << 53) - 1)?,
            ];
            if floors == [0; 4] {
                return Err("adaptive workload requires a metric floor".into());
            }
            rules.push(Rule {
                name,
                roles,
                routes,
                seconds,
                minimum: minimum as usize,
                peers: spec.get("peer_profile").map(PeerRule::parse).transpose()?,
                retention,
                floors,
            });
        }
        Ok(Some(Self {
            version: Arc::default(),
            raw: raw.clone(),
            digest: crate::sha256::sha256_hex(canonical_json_string(raw).as_bytes()),
            rules,
        }))
    }

    pub(crate) fn to_json(&self) -> Json {
        self.raw.clone()
    }

    fn key(&self, index: usize, id: &str, scope: &str, hash: &RandomState) -> u64 {
        hash.hash_one((&self.digest, index, id, scope))
    }

    pub(crate) fn sample(
        &self,
        p: &PolicyPrincipal,
        actor_class: &str,
        req: &RequestView<'_>,
        hash: &RandomState,
    ) -> Option<Sample> {
        if p.principal_id.trim().is_empty() || p.scope.trim().is_empty() {
            return None;
        }
        let path = PolicyConfig::canonicalize_route_path(&percent_decode(req.path));
        let route = path.to_ascii_lowercase();
        let index = self.rules.iter().position(|rule| {
            (rule.roles.is_empty()
                || rule
                    .roles
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(p.role.trim())))
                && rule.routes.iter().any(|r| same_shape(r, &route, false))
        })?;
        let cohort = self.rules[index]
            .peers
            .filter(|_| !p.role.trim().is_empty() && !actor_class.trim().is_empty())
            .map(|_| {
                hash.hash_one((
                    &self.digest,
                    index,
                    &p.scope,
                    p.role.trim().to_ascii_lowercase(),
                    actor_class.trim().to_ascii_lowercase(),
                ))
            });
        Some(Sample {
            cohort,
            index,
            key: self.key(index, &p.principal_id, &p.scope, hash),
            path: hash.hash_one(path),
            write: !matches!(
                req.method.to_ascii_uppercase().as_str(),
                "GET" | "HEAD" | "OPTIONS"
            ),
        })
    }
}

pub(crate) struct Sample {
    cohort: Option<u64>,
    index: usize,
    key: u64,
    path: u64,
    write: bool,
}

/// Aggregate evidence only. No peer identifiers or individual samples leave the tracker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerUsage {
    pub mode: PeerMode,
    pub count: usize,
    pub minimum: usize,
    pub personal_limit: Option<u64>,
    /// Withheld until enough other principals qualify.
    pub median: Option<u64>,
    pub mad: Option<u64>,
    pub limit: Option<u64>,
}

/// Per-metric evidence. An absent limit means the workload is still warming up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdaptiveUsage {
    pub workload: String,
    pub metric: &'static str,
    pub window_seconds: u64,
    pub windows: usize,
    pub current: u64,
    pub median: u64,
    pub mad: u64,
    /// Effective limit after applying any peer rule.
    pub limit: Option<u64>,
    pub peer: Option<Box<PeerUsage>>,
}

#[derive(Debug)]
pub(crate) enum Rejection {
    Deviation(AdaptiveUsage, u64),
    Capacity,
    Stale,
}

#[derive(Default, Clone, Copy)]
struct Estimate {
    median: u64,
    mad: u64,
    limit: Option<u64>,
}

fn median(values: &mut [u64]) -> u64 {
    let mid = values.len() / 2;
    *values.select_nth_unstable(mid).1
}

impl Estimate {
    fn from_values(values: &mut [u64], floor: u64, minimum: usize) -> Self {
        let center = median(values);
        for value in values.iter_mut() {
            *value = value.abs_diff(center);
        }
        let mad = median(values);
        let limit = floor
            .max(center.saturating_mul(2))
            .max(center.saturating_add(mad.saturating_mul(6)));
        Self {
            median: center,
            mad,
            limit: (values.len() >= minimum).then_some(limit),
        }
    }
}

#[derive(Default)]
struct Population {
    count: usize,
    estimates: [Estimate; 4],
}

#[derive(Default)]
struct Window {
    totals: Totals,
    paths: HashSet<u64>,
    completed: u64,
    tainted: bool,
}

#[derive(Default)]
struct Account {
    identity: Arc<()>,
    cohort: Option<u64>,
    population: Option<Box<Population>>,
    start: u64,
    expires: u64,
    current: Window,
    history: VecDeque<(u64, Totals)>,
    estimates: [Estimate; 4],
}

impl Account {
    fn needs_snapshot(&self, rule: &Rule) -> Option<(PeerRule, u64)> {
        rule.peers
            .zip(self.cohort)
            .filter(|_| self.population.is_none())
    }

    fn advance(&mut self, rule: &Rule, now: u64) {
        let start = now - now % rule.seconds;
        if self.expires != 0 && start <= self.start {
            return;
        }
        if self.current.completed > 0
            && self.current.completed == self.current.totals[0]
            && !self.current.tainted
        {
            if self.history.len() == MAX_HISTORY {
                self.history.pop_front();
            }
            self.history.push_back((self.start, self.current.totals));
        }
        self.history
            .retain(|(t, _)| start.saturating_sub(*t) <= rule.retention);
        self.start = start;
        self.current = Window::default();
        self.population = None;
        self.estimates = [Estimate::default(); 4];
        if self.history.is_empty() {
            return;
        }
        for (i, &floor) in rule.floors.iter().enumerate() {
            if floor == 0 {
                continue;
            }
            let mut values = [0; MAX_HISTORY];
            let v = &mut values[..self.history.len()];
            for (value, (_, totals)) in v.iter_mut().zip(&self.history) {
                *value = totals[i]
            }
            self.estimates[i] = Estimate::from_values(v, floor, rule.minimum);
        }
    }

    fn limit(&self, rule: &Rule, i: usize) -> Option<u64> {
        let personal = self.estimates[i].limit;
        match (rule.peers, &self.population) {
            (Some(config), Some(pop)) => config.mode.limit(personal, pop.estimates[i].limit),
            _ => personal,
        }
    }

    fn usage(&self, rule: &Rule, i: usize) -> AdaptiveUsage {
        let e = self.estimates[i];
        AdaptiveUsage {
            workload: rule.name.clone(),
            metric: METRICS[i],
            window_seconds: rule.seconds,
            windows: self.history.len(),
            current: self.current.totals[i],
            median: e.median,
            mad: e.mad,
            limit: self.limit(rule, i),
            peer: rule.peers.map(|config| {
                let estimate = self
                    .population
                    .as_ref()
                    .map_or_else(Estimate::default, |pop| pop.estimates[i]);
                Box::new(PeerUsage {
                    mode: config.mode,
                    minimum: config.minimum,
                    count: self.population.as_ref().map_or(0, |pop| pop.count),
                    personal_limit: e.limit,
                    median: estimate.limit.map(|_| estimate.median),
                    mad: estimate.limit.map(|_| estimate.mad),
                    limit: estimate.limit,
                })
            }),
        }
    }

    fn check(&mut self, rule: &Rule, i: usize, projected: u64) -> Result<(), Rejection> {
        if self.limit(rule, i).is_some_and(|limit| projected > limit) {
            self.current.tainted = true;
            return Err(Rejection::Deviation(self.usage(rule, i), projected));
        }
        Ok(())
    }

    fn reserve(&mut self, rule: &Rule, sample: &Sample) -> Result<(), Rejection> {
        let mut next = self.current.totals;
        next[0] = next[0].saturating_add(1);
        next[1] = next[1].saturating_add(u64::from(sample.write));
        let novel = rule.floors[2] != 0 && !self.current.paths.contains(&sample.path);
        next[2] += u64::from(novel);
        for (i, &value) in next[..3].iter().enumerate() {
            self.check(rule, i, value)?;
        }
        if novel {
            if self.current.paths.len() >= MAX_PATHS {
                self.current.tainted = true;
                return Err(Rejection::Capacity);
            }
            self.current.paths.insert(sample.path);
        }
        self.current.totals = next;
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Ticket {
    key: u64,
    index: usize,
    start: u64,
    identity: Weak<()>,
    version: Weak<()>,
    finished: Arc<AtomicBool>,
}

#[derive(Default)]
pub(crate) struct Tracker {
    accounts: HashMap<u64, Account>,
    // Avoid a full scan on every new identity when at capacity.
    next_prune: u64,
}

impl Tracker {
    // Roll idle peers too, so their last complete window can count even
    // without a new request. Freeze the subject's estimate for this window.
    fn snapshot(
        &mut self,
        key: u64,
        rule: &Rule,
        config: PeerRule,
        cohort: u64,
        now: u64,
    ) -> &mut Account {
        let mut samples = Vec::new();
        for (&other, peer) in &mut self.accounts {
            if key == other || peer.cohort != Some(cohort) || now >= peer.expires {
                continue;
            }
            peer.advance(rule, now);
            if peer.history.len() >= rule.minimum {
                samples.push(peer.estimates.map(|e| e.median));
            }
        }
        let mut pop = Population {
            count: samples.len(),
            ..Default::default()
        };
        if pop.count >= config.minimum {
            let mut values = Vec::with_capacity(pop.count);
            for (i, &floor) in rule.floors.iter().enumerate() {
                if floor == 0 {
                    continue;
                }
                values.clear();
                values.extend(samples.iter().map(|s| s[i]));
                pop.estimates[i] = Estimate::from_values(&mut values, floor, config.minimum);
            }
        }
        let account = self.accounts.get_mut(&key).unwrap();
        account.population = Some(Box::new(pop));
        account
    }

    pub(crate) fn reserve(
        &mut self,
        policy: &AdaptiveBaselines,
        sample: Sample,
        now: u64,
    ) -> Result<Ticket, Rejection> {
        if self.accounts.len() >= MAX_ACCOUNTS && !self.accounts.contains_key(&sample.key) {
            if now >= self.next_prune {
                self.accounts.retain(|_, a| a.expires > now);
                self.next_prune = self.accounts.values().map(|a| a.expires).min().unwrap_or(0);
            }
            if self.accounts.len() >= MAX_ACCOUNTS {
                return Err(Rejection::Capacity);
            }
        }
        let rule = &policy.rules[sample.index];
        let account = self.accounts.entry(sample.key).or_default();
        // Credential aliases share a personal budget. If their trusted
        // classes disagree, keep that mixed history out of peer estimates.
        if account.expires <= now {
            if account.expires != 0 {
                // An old in-flight ticket must not debit a reactivated account.
                *account = Account::default();
            }
            account.cohort = sample.cohort;
        } else if account.cohort != sample.cohort {
            account.cohort = None;
            account.population = None;
        }
        account.advance(rule, now);
        account.expires = account
            .start
            .saturating_add(rule.retention)
            .saturating_add(rule.seconds);
        self.next_prune = self.next_prune.min(account.expires);
        let account = if let Some((config, cohort)) = account.needs_snapshot(rule) {
            self.snapshot(sample.key, rule, config, cohort, now)
        } else {
            account
        };
        account.reserve(rule, &sample)?;
        Ok(Ticket {
            key: sample.key,
            index: sample.index,
            start: account.start,
            identity: Arc::downgrade(&account.identity),
            version: Arc::downgrade(&policy.version),
            finished: Arc::new(AtomicBool::new(false)),
        })
    }

    pub(crate) fn response(
        &mut self,
        policy: &AdaptiveBaselines,
        ticket: &Ticket,
        bytes: u64,
        now: u64,
    ) -> Result<(), Rejection> {
        let a = self.accounts.get_mut(&ticket.key).ok_or(Rejection::Stale)?;
        let rule = policy.rules.get(ticket.index).ok_or(Rejection::Stale)?;
        if now >= a.expires
            || !ticket.version.ptr_eq(&Arc::downgrade(&policy.version))
            || !ticket.identity.ptr_eq(&Arc::downgrade(&a.identity))
            || ticket.finished.swap(true, Ordering::Relaxed)
        {
            return Err(Rejection::Stale);
        }
        a.advance(rule, now);
        let a = if let Some((config, cohort)) = a.needs_snapshot(rule) {
            self.snapshot(ticket.key, rule, config, cohort, now)
        } else {
            a
        };
        // A late response contributes bytes in its delivery window. Neither
        // half of a split exchange is a complete training observation.
        if a.start != ticket.start {
            a.current.tainted = true;
        }
        a.check(rule, 3, a.current.totals[3].saturating_add(bytes))
    }

    // Held under the same lock as response(), after all egress rules admit.
    pub(crate) fn commit(&mut self, ticket: &Ticket, bytes: u64) {
        if let Some(a) = self.accounts.get_mut(&ticket.key) {
            a.current.totals[3] = a.current.totals[3].saturating_add(bytes);
        }
    }

    // A concurrent rollover excludes the unfinished window from training.
    pub(crate) fn complete(&mut self, ticket: &Ticket) {
        if let Some(a) = self.accounts.get_mut(&ticket.key) {
            if a.start == ticket.start && ticket.identity.ptr_eq(&Arc::downgrade(&a.identity)) {
                a.current.completed += 1;
            }
        }
    }

    pub(crate) fn usage(
        &mut self,
        policy: &AdaptiveBaselines,
        id: &str,
        scope: &str,
        hash: &RandomState,
        now: u64,
    ) -> Vec<AdaptiveUsage> {
        let mut out = vec![];
        for (index, rule) in policy.rules.iter().enumerate() {
            let key = policy.key(index, id, scope, hash);
            if let Some(a) = self.accounts.get_mut(&key).filter(|a| now < a.expires) {
                a.advance(rule, now);
                let a = if let Some((config, cohort)) = a.needs_snapshot(rule) {
                    self.snapshot(key, rule, config, cohort, now)
                } else {
                    a
                };
                for (i, &floor) in rule.floors.iter().enumerate() {
                    if floor != 0 {
                        out.push(a.usage(rule, i))
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rules() -> AdaptiveBaselines {
        let raw=crate::json::parse_json(r#"{"adaptive_baselines":[{"name":"sync","routes":["/data/{id}"],"min_windows":3,"window_seconds":10,"history_seconds":600,"request_floor":2,"path_floor":512,"byte_floor":10}]}"#).unwrap();
        AdaptiveBaselines::parse(&raw).unwrap().unwrap()
    }
    fn sample(key: u64, path: u64) -> Sample {
        Sample {
            cohort: None,
            index: 0,
            key,
            path,
            write: false,
        }
    }

    #[test]
    fn a_response_cannot_charge_an_expired_and_reactivated_account() {
        let policy = rules();
        let mut tracker = Tracker::default();
        let stale = tracker.reserve(&policy, sample(1, 1), 0).unwrap();
        let fresh = tracker.reserve(&policy, sample(1, 1), 610).unwrap();
        assert!(matches!(
            tracker.response(&policy, &stale, 20, 610),
            Err(Rejection::Stale)
        ));
        tracker.response(&policy, &fresh, 10, 610).unwrap();
        tracker.commit(&fresh, 10);
        tracker.complete(&fresh);
        assert_eq!(tracker.accounts[&1].current.totals[3], 10);
        assert!(!tracker.accounts[&1].current.tainted);
    }

    #[test]
    fn capacity_keeps_active_accounts_and_reclaims_expired_ones() {
        let policy = rules();
        let mut tracker = Tracker::default();
        for key in 0..MAX_ACCOUNTS as u64 {
            tracker.reserve(&policy, sample(key, 0), 0).unwrap();
        }
        for t in [10, 20, 609] {
            assert!(matches!(
                tracker.reserve(&policy, sample(9999, 0), t),
                Err(Rejection::Capacity)
            ));
        }
        tracker.reserve(&policy, sample(0, 0), 600).unwrap();
        tracker.reserve(&policy, sample(9999, 0), 610).unwrap();
        assert_eq!(tracker.accounts.len(), 2);
        assert!(tracker.accounts.contains_key(&0));
        for path in 1..MAX_PATHS as u64 {
            tracker.reserve(&policy, sample(9999, path), 610).unwrap();
        }
        assert!(matches!(
            tracker.reserve(&policy, sample(9999, 700), 610),
            Err(Rejection::Capacity)
        ));
        tracker.reserve(&policy, sample(9999, 1), 610).unwrap();
        assert_eq!(tracker.accounts[&9999].current.paths.len(), MAX_PATHS);
    }

    #[test]
    fn estimates_follow_gradual_change_ignore_single_outlier_and_bound_history() {
        let policy = rules();
        let rule = &policy.rules[0];
        let mut tracker = Tracker::default();
        let mut periods = vec![10, 10, 1000, 15, 15, 15];
        periods.extend([15; 40]);
        for (n, bytes) in periods.into_iter().enumerate() {
            let now = n as u64 * 10;
            let ticket = tracker.reserve(&policy, sample(1, 1), now).unwrap();
            let stat = tracker.accounts[&1].usage(rule, 3);
            if n < 3 {
                assert_eq!(stat.limit, None);
            }
            if n == 3 {
                assert_eq!((stat.median, stat.mad, stat.limit), (10, 0, Some(20)));
            }
            // At six observations exactly half still differ from 15.
            // The upper middle absolute deviation is five until the seventh.
            if n == 6 {
                assert_eq!((stat.median, stat.mad, stat.limit), (15, 5, Some(45)));
            }
            if n >= 7 {
                assert_eq!((stat.median, stat.mad, stat.limit), (15, 0, Some(30)));
            }
            tracker.response(&policy, &ticket, bytes, now).unwrap();
            tracker.commit(&ticket, bytes);
            tracker.complete(&ticket);
        }
        assert_eq!(tracker.accounts[&1].history.len(), MAX_HISTORY);
    }

    #[test]
    fn variable_traffic_gets_robust_spread_and_saturating_limits() {
        let p = rules();
        let mut t = Tracker::default();
        for (i, n) in [2, 10, 18].into_iter().enumerate() {
            let tick = i as u64 * 10;
            let ticket = t.reserve(&p, sample(1, 1), tick).unwrap();
            t.response(&p, &ticket, n, tick).unwrap();
            t.commit(&ticket, n);
            t.complete(&ticket);
        }
        let ticket = t.reserve(&p, sample(1, 1), 30).unwrap();
        let usage = t.accounts[&1].usage(&p.rules[0], 3);
        assert_eq!((usage.median, usage.mad, usage.limit), (10, 8, Some(58)));
        assert!(matches!(
            t.response(&p, &ticket, u64::MAX, 30),
            Err(Rejection::Deviation(_, u64::MAX))
        ));
    }
}
