//! Correlate ordered reads of the same records across verified identities.
use crate::json::JsonValue as Json;
use crate::policy::{PolicyConfig, PolicyPrincipal};
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};

const SCOPES: usize = 128;
const PAIRS: usize = 512;
const STEPS: usize = 8;

#[derive(Debug, Clone)]
struct Window {
    seconds: u64,
    principals: usize,
    resources: usize,
}

/// An ordered sequence of scoped GET suffixes and one or more overlap thresholds.
#[derive(Debug, Clone)]
pub struct Campaign {
    version: std::sync::Arc<()>,
    raw: Json,
    steps: Vec<String>,
    exempt: Vec<String>,
    windows: Vec<Window>,
}

fn fields(obj: &Json, names: &[&str]) -> Result<(), String> {
    let mut seen = HashSet::new();
    for (key, _) in obj.as_object().ok_or("expected campaign object")? {
        if !names.contains(&key.as_str()) || !seen.insert(key) {
            return Err(format!("unknown or duplicate campaign field {key}"));
        }
    }
    Ok(())
}

impl Campaign {
    pub(crate) fn accepts(&self, step: usize, age: f64) -> bool {
        step < self.steps.len() && self.windows.last().is_some_and(|w| age <= w.seconds as f64)
    }

    pub(crate) fn parse(root: &Json) -> Result<Option<Self>, String> {
        let Some(raw) = root.get("campaign") else {
            return Ok(None);
        };
        if root
            .as_object()
            .unwrap_or_default()
            .iter()
            .filter(|(k, _)| k == "campaign")
            .count()
            != 1
            || root
                .get("scope_route_prefix")
                .and_then(Json::as_str)
                .is_none_or(|s| s.trim().is_empty())
            || root
                .get("resource_scopes")
                .and_then(Json::as_object)
                .is_none_or(|m| m.is_empty())
        {
            return Err("campaign requires one definition and scoped routes and records".into());
        }
        fields(raw, &["steps", "windows", "exempt_roles"])?;
        let mut steps = Vec::new();
        for item in raw
            .get("steps")
            .and_then(Json::as_array)
            .filter(|a| (2..=STEPS).contains(&a.len()))
            .ok_or("campaign requires 2..8 steps")?
        {
            let suffix = item
                .as_str()
                .ok_or("expected campaign suffix")?
                .to_ascii_lowercase();
            let known = root
                .get("scope_route_suffix")
                .and_then(Json::as_str)
                .into_iter()
                .chain(
                    root.get("scope_route_suffixes")
                        .and_then(Json::as_array)
                        .unwrap_or_default()
                        .iter()
                        .filter_map(Json::as_str),
                );
            if suffix.len() > 256
                || suffix.len() < 2
                || !suffix.starts_with('/')
                || suffix.contains(['?', '#', '%'])
                || PolicyConfig::canonicalize_route_path(&suffix) != suffix
                || steps.contains(&suffix)
                || !known.into_iter().any(|s| s.eq_ignore_ascii_case(&suffix))
            {
                return Err("campaign steps must be distinct canonical scoped suffixes".into());
            }
            steps.push(suffix);
        }
        let mut exempt = Vec::new();
        if let Some(roles) = raw.get("exempt_roles") {
            for role in roles
                .as_array()
                .filter(|a| a.len() <= 32)
                .ok_or("invalid campaign roles")?
            {
                let name = role
                    .as_str()
                    .filter(|s| !s.is_empty() && s.len() <= 128 && s.trim() == *s)
                    .ok_or("invalid campaign role")?
                    .to_ascii_lowercase();
                if exempt.contains(&name) {
                    return Err("duplicate campaign role".into());
                }
                exempt.push(name);
            }
        }
        let mut windows = Vec::new();
        for spec in raw
            .get("windows")
            .and_then(Json::as_array)
            .filter(|a| (1..=4).contains(&a.len()))
            .ok_or("campaign requires 1..4 windows")?
        {
            fields(spec, &["seconds", "min_principals", "min_shared_resources"])?;
            let number = |key: &str, min, max| {
                spec.get(key)
                    .and_then(Json::as_f64)
                    .filter(|n| n.fract() == 0. && (min..=max).contains(n))
                    .map(|n| n as usize)
                    .ok_or_else(|| format!("invalid campaign {key}"))
            };
            let seconds = number("seconds", 1., 86400.)? as u64;
            let principals = number("min_principals", 2., PAIRS as f64)?;
            let resources = number("min_shared_resources", 2., PAIRS as f64)?;
            if principals * resources > PAIRS
                || windows.iter().any(|w: &Window| w.seconds == seconds)
            {
                return Err("campaign window duplicated or exceeds capacity".into());
            }
            windows.push(Window {
                seconds,
                principals,
                resources,
            });
        }
        windows.sort_by_key(|w| w.seconds);
        Ok(Some(Self {
            version: Default::default(),
            raw: raw.clone(),
            steps,
            exempt,
            windows,
        }))
    }

    pub(crate) fn to_json(&self) -> Json {
        self.raw.clone()
    }

    pub(crate) fn step(&self, who: &PolicyPrincipal, suffix: &str) -> Option<usize> {
        if who.principal_id.trim().is_empty()
            || who.scope.trim().is_empty()
            || self
                .exempt
                .iter()
                .any(|r| r.eq_ignore_ascii_case(who.role.trim()))
        {
            return None;
        }
        self.steps
            .iter()
            .position(|s| s.eq_ignore_ascii_case(suffix))
    }
}

#[derive(Debug)]
pub(crate) struct Evidence {
    pub principals: usize,
    pub shared: usize,
    pub seconds: u64,
}

// Each slot holds the most recent start of a matching prefix. Replaying a
// final step cannot renew the lifetime of the earlier evidence.
#[derive(Default, Clone, Copy)]
struct Progress {
    starts: [Option<f64>; STEPS],
    latest: f64,
}

#[derive(Default)]
struct History {
    pairs: HashMap<(u64, u64), Progress>,
}

impl History {
    fn check(
        &mut self,
        rule: &Campaign,
        who: u64,
        target: u64,
        step: usize,
        now: f64,
        imported: bool,
    ) -> Option<Evidence> {
        let oldest = now - rule.windows.last()?.seconds as f64;
        let key = (who, target);
        if self.pairs.get(&key).is_some_and(|p| p.latest > now) {
            return None;
        }
        let mut times = self.pairs.get(&key).map(|p| p.starts).unwrap_or_default();
        let start = if step == 0 {
            now
        } else {
            times[step - 1].filter(|t| *t >= oldest)?
        };
        let last = rule.steps.len() - 1;
        if step == last && !imported {
            for window in &rule.windows {
                let cutoff = now - window.seconds as f64;
                if start < cutoff {
                    continue;
                }
                if let Some(hit) = self.overlap(who, target, last, cutoff, window) {
                    return Some(hit);
                }
            }
        }
        times[step] = Some(start);
        if self.pairs.len() == PAIRS && !self.pairs.contains_key(&key) {
            // Evict the least recently started pair. Missing data can only
            // remove supporting evidence, never fabricate an intervention.
            let oldest_key = *self
                .pairs
                .iter()
                .min_by(|a, b| {
                    a.1.starts[0]
                        .partial_cmp(&b.1.starts[0])
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then(a.0.cmp(b.0))
                })?
                .0;
            self.pairs.remove(&oldest_key);
        }
        self.pairs.insert(
            key,
            Progress {
                starts: times,
                latest: now,
            },
        );
        None
    }

    fn overlap(
        &self,
        who: u64,
        target: u64,
        last: usize,
        cutoff: f64,
        w: &Window,
    ) -> Option<Evidence> {
        let finished = |p: &Progress| p.starts[last].is_some_and(|t| t >= cutoff);
        let mut peers = HashMap::new();
        for (&(id, record), times) in &self.pairs {
            if id != who && record == target && finished(times) {
                peers.insert(id, 1usize);
            }
        }
        if peers.len() + 1 < w.principals {
            return None;
        }
        for (&(id, record), times) in &self.pairs {
            if record != target && finished(times) {
                if let Some(count) = peers.get_mut(&id) {
                    if self.pairs.get(&(who, record)).is_some_and(finished) {
                        *count += 1;
                    }
                }
            }
        }
        peers.retain(|_, count| *count >= w.resources);
        (peers.len() + 1 >= w.principals).then(|| Evidence {
            principals: peers.len() + 1,
            shared: peers.values().min().copied().unwrap_or_default(),
            seconds: w.seconds,
        })
    }
}

#[derive(Default)]
pub(crate) struct Tracker {
    version: std::sync::Weak<()>,
    hash: RandomState,
    scopes: HashMap<u64, History>,
    order: VecDeque<u64>,
}

impl Tracker {
    pub(crate) fn check(
        &mut self,
        rule: &Campaign,
        who: &PolicyPrincipal,
        resource: &str,
        step: usize,
        now: f64,
    ) -> Option<Evidence> {
        let key = crate::exchange::ReadKey {
            scope: self.hash.hash_one(&who.scope),
            principal: self.hash.hash_one(&who.principal_id),
            resource: self.hash.hash_one(resource),
        };
        self.check_key(rule, key, step, now, false)
    }

    pub(crate) fn check_key(
        &mut self,
        rule: &Campaign,
        key: crate::exchange::ReadKey,
        step: usize,
        now: f64,
        imported: bool,
    ) -> Option<Evidence> {
        let version = std::sync::Arc::downgrade(&rule.version);
        if !self.version.ptr_eq(&version) {
            self.scopes.clear();
            self.order.clear();
            self.version = version;
        }
        let scope = key.scope;
        if !self.scopes.contains_key(&scope) {
            if self.order.len() == SCOPES {
                if let Some(old) = self.order.pop_front() {
                    self.scopes.remove(&old);
                }
            }
            self.order.push_back(scope);
        }
        self.scopes.entry(scope).or_default().check(
            rule,
            key.principal,
            key.resource,
            step,
            now,
            imported,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rule() -> Campaign {
        Campaign {
            version: Default::default(),
            raw: Json::Null,
            steps: vec!["/a".into(), "/b".into(), "/c".into()],
            exempt: vec![],
            windows: vec![Window {
                seconds: 10,
                principals: 3,
                resources: 2,
            }],
        }
    }

    #[test]
    fn inclusive_window_counts_the_whole_sequence_and_refusals_never_refresh_it() {
        let mut history = History::default();
        let rule = rule();
        for who in 0..3 {
            for record in 0..2 {
                for step in 0..3 {
                    if (who, record, step) != (2, 1, 2) {
                        assert!(history.check(&rule, who, record, step, 0., false).is_none());
                    }
                }
            }
        }
        assert!(history.check(&rule, 2, 1, 2, 10., false).is_some());
        assert!(history.pairs[&(2, 1)].starts[2].is_none());
        assert!(history.check(&rule, 2, 1, 2, 10.01, false).is_none());
        assert!(history.check(&rule, 2, 1, 0, 11., false).is_none());
        assert!(history.check(&rule, 2, 1, 2, 11., false).is_none());
        assert!(history.pairs[&(2, 1)].starts[2].is_none());
    }

    #[test]
    fn overlap_requires_each_peer_to_share_the_current_target() {
        let mut history = History::default();
        let rule = rule();
        for (who, records) in [(0, [1, 2]), (1, [2, 3]), (2, [1, 3])] {
            for record in records {
                for step in 0..3 {
                    assert!(history.check(&rule, who, record, step, 0., false).is_none());
                }
            }
        }
        history.check(&rule, 2, 2, 0, 1., false);
        history.check(&rule, 2, 2, 1, 1., false);
        let hit = history.check(&rule, 2, 2, 2, 1., false).unwrap();
        assert_eq!((hit.principals, hit.shared, hit.seconds), (3, 2, 10));
    }

    #[test]
    fn bounded_history_evicts_old_entries_and_discards_unknown_prefixes() {
        let mut tracker = Tracker::default();
        let rule = rule();
        let mut who = PolicyPrincipal {
            principal_id: "one".into(),
            ..Default::default()
        };
        for i in 0..=SCOPES {
            who.scope = i.to_string();
            tracker.check(&rule, &who, "other", 1, 0.);
            tracker.check(&rule, &who, "first", 0, 0.);
        }
        assert_eq!(tracker.scopes.len(), SCOPES);
        assert!(!tracker.scopes.contains_key(&tracker.hash.hash_one("0")));
        let scope = tracker.hash.hash_one(&who.scope);
        assert_eq!(tracker.scopes[&scope].pairs.len(), 1);
        for i in 1..=PAIRS {
            tracker.check(&rule, &who, &i.to_string(), 0, i as f64);
        }
        let pairs = &tracker.scopes[&scope].pairs;
        assert_eq!(pairs.len(), PAIRS);
        assert!(
            !pairs.contains_key(&(tracker.hash.hash_one("one"), tracker.hash.hash_one("first")))
        );
    }
}
