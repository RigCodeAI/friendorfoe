//! Cross-principal accounting for one policy's scoped collection.
//! Only fingerprints of verified identities and known resources are retained.
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};

use crate::policy::{CoordinatedReads, PolicyPrincipal};

const MAX_SCOPES: usize = 1024;
pub(crate) const MAX_PAIRS: usize = 512;

#[derive(Clone, Copy, Debug)]
struct Read {
    at: f64,
    principal: u64,
    resource: u64,
}

#[derive(Debug, Default)]
struct Window {
    reads: VecDeque<Read>,
    breach: Option<Breach>,
}

/// Keep only the participants of the first breach until its oldest
/// supporting read expires. Refused requests cannot extend this lifetime.
#[derive(Debug)]
struct Breach {
    participants: HashSet<u64>,
    oldest: f64,
    evidence: Evidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Evidence {
    pub principals: usize,
    pub resources: usize,
}

impl Window {
    /// Test the proposed read together with admitted reads in this window.
    /// Only count resources unique to one reader. A shared dashboard cannot
    /// supply a second participant just by refreshing the same records.
    fn admit(
        &mut self,
        read: Read,
        rule: &CoordinatedReads,
        at_limit: Option<impl FnOnce() -> bool>,
    ) -> Option<Evidence> {
        let cutoff = read.at - rule.window_seconds as f64;
        self.reads.retain(|old| old.at >= cutoff);
        if self.breach.as_ref().is_some_and(|hit| hit.oldest < cutoff) {
            self.breach = None;
        }
        if let Some(old) = self
            .reads
            .iter_mut()
            .find(|old| old.principal == read.principal && old.resource == read.resource)
        {
            old.at = read.at;
            return None;
        }
        if let Some(hit) = &self.breach {
            if hit.participants.contains(&read.principal) {
                return Some(hit.evidence);
            }
        }
        let minimum = rule
            .max_distinct_resources
            .saturating_add(usize::from(at_limit.is_none()));
        if let Some(hit) = self.projected_breach(read, rule, minimum) {
            let evidence = hit.evidence;
            if evidence.resources > rule.max_distinct_resources {
                self.breach.get_or_insert(hit);
                return Some(evidence);
            }
            // A corroborated diversion at the boundary concerns only this
            // caller. Never latch a group breach or admit the refused read.
            if at_limit.is_some_and(|check| check()) {
                return Some(evidence);
            }
        }
        if self.reads.len() == MAX_PAIRS {
            self.reads.pop_front();
        }
        self.reads.push_back(read);
        None
    }

    fn projected_breach(
        &self,
        read: Read,
        rule: &CoordinatedReads,
        minimum: usize,
    ) -> Option<Breach> {
        if self.reads.len() + 1 < minimum {
            return None;
        }
        // Each pair occurs once. A second principal makes this resource
        // shared and therefore ineligible for the partition count.
        let mut owners = HashMap::new();
        for r in self.reads.iter().chain(std::iter::once(&read)) {
            owners
                .entry(r.resource)
                .and_modify(|owner| *owner = None)
                .or_insert(Some(r.principal));
        }
        if owners.get(&read.resource) != Some(&Some(read.principal)) {
            return None;
        }
        let mut counts = HashMap::<u64, usize>::new();
        for principal in owners.values().flatten() {
            *counts.entry(*principal).or_default() += 1;
        }
        counts.retain(|_, count| *count >= rule.min_resources_per_principal);
        if counts.len() < rule.min_principals || !counts.contains_key(&read.principal) {
            return None;
        }
        let resources = counts.values().sum();
        if resources < minimum {
            return None;
        }
        let evidence = Evidence {
            principals: counts.len(),
            resources,
        };
        let participants: HashSet<_> = counts.into_keys().collect();
        let oldest = self
            .reads
            .iter()
            .filter(|r| {
                participants.contains(&r.principal)
                    && owners.get(&r.resource) == Some(&Some(r.principal))
            })
            .map(|r| r.at)
            .fold(read.at, f64::min);
        Some(Breach {
            participants,
            oldest,
            evidence,
        })
    }
}

#[derive(Debug, Default)]
pub(crate) struct Tracker {
    hash: RandomState,
    windows: HashMap<u64, Window>,
    order: VecDeque<u64>,
}

impl Tracker {
    #[cfg(test)]
    fn admit(
        &mut self,
        principal: &PolicyPrincipal,
        resource: &str,
        rule: &CoordinatedReads,
        enforce: bool,
        now: f64,
    ) -> Option<Evidence> {
        self.admit_with_check(
            principal,
            resource,
            rule,
            enforce,
            now,
            None::<fn() -> bool>,
        )
    }

    /// Under the engine lock, check the hard limit first. At exactly the
    /// boundary, an optional callback can divert this request before admission.
    pub fn admit_with_check(
        &mut self,
        principal: &PolicyPrincipal,
        resource: &str,
        rule: &CoordinatedReads,
        enforce: bool,
        now: f64,
        at_limit: Option<impl FnOnce() -> bool>,
    ) -> Option<Evidence> {
        let key = crate::exchange::ReadKey {
            scope: self.hash.hash_one(&principal.scope),
            principal: self.hash.hash_one(&principal.principal_id),
            resource: self.hash.hash_one(resource),
        };
        self.admit_key(key, rule, enforce, now, at_limit)
    }

    fn window(
        &mut self,
        key: crate::exchange::ReadKey,
        rule: &CoordinatedReads,
        enforce: bool,
    ) -> &mut Window {
        let scope = self.hash.hash_one((key.scope, enforce, rule));
        if !self.windows.contains_key(&scope) {
            if self.order.len() == MAX_SCOPES {
                if let Some(old) = self.order.pop_front() {
                    self.windows.remove(&old);
                }
            }
            self.order.push_back(scope);
        }
        self.windows.entry(scope).or_default()
    }

    pub(crate) fn admit_key(
        &mut self,
        key: crate::exchange::ReadKey,
        rule: &CoordinatedReads,
        enforce: bool,
        now: f64,
        at_limit: Option<impl FnOnce() -> bool>,
    ) -> Option<Evidence> {
        let read = Read {
            at: now,
            principal: key.principal,
            resource: key.resource,
        };
        self.window(key, rule, enforce).admit(read, rule, at_limit)
    }

    // A remote read was already admitted by its origin. Import it as
    // evidence only, without imposing a retrospective group breach.
    pub(crate) fn merge(
        &mut self,
        key: crate::exchange::ReadKey,
        rule: &CoordinatedReads,
        enforce: bool,
        at: f64,
        now: f64,
        denied: bool,
    ) {
        let window = self.window(key, rule, enforce);
        let cutoff = now - rule.window_seconds as f64;
        window.reads.retain(|r| r.at >= cutoff);
        if denied {
            // Never count a refused read. Reconstruct a breach only when
            // this replica has the supporting reads at the original time.
            if window.breach.as_ref().is_none_or(|b| b.oldest < cutoff)
                && window.reads.iter().all(|r| r.at <= at)
                && !window
                    .reads
                    .iter()
                    .any(|r| r.principal == key.principal && r.resource == key.resource)
            {
                window.breach = window.projected_breach(
                    Read {
                        at,
                        principal: key.principal,
                        resource: key.resource,
                    },
                    rule,
                    rule.max_distinct_resources + 1,
                );
            }
            return;
        }
        let reads = &mut window.reads;
        if let Some(old) = reads
            .iter_mut()
            .find(|r| r.principal == key.principal && r.resource == key.resource)
        {
            old.at = old.at.max(at);
            return;
        }
        if reads.len() == MAX_PAIRS {
            reads.pop_front();
        }
        reads.push_back(Read {
            at,
            principal: key.principal,
            resource: key.resource,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule() -> CoordinatedReads {
        CoordinatedReads {
            window_seconds: 10,
            min_principals: 3,
            min_resources_per_principal: 2,
            max_distinct_resources: 5,
            exempt_roles: vec![],
        }
    }

    fn actor(id: usize, scope: &str) -> PolicyPrincipal {
        PolicyPrincipal {
            principal_id: id.to_string(),
            scope: scope.into(),
            ..Default::default()
        }
    }

    #[test]
    fn a_breach_only_limits_participants_new_reads_and_expires_without_extension() {
        let mut t = Tracker::default();
        let mut read =
            |id, resource: &str, now| t.admit(&actor(id, "north"), resource, &rule(), true, now);
        for (id, key) in [(1, "a"), (2, "b"), (3, "c"), (1, "d"), (2, "e")] {
            assert_eq!(read(id, key, 0.0), None);
        }
        let hit = Some(Evidence {
            principals: 3,
            resources: 6,
        });
        assert_eq!(read(3, "f", 1.0), hit);
        assert_eq!(read(1, "a", 2.0), None);
        assert_eq!(read(4, "g", 3.0), None);
        assert_eq!(read(2, "h", 9.0), hit);
        assert_eq!(read(3, "f", 10.0), hit);
        assert_eq!(read(3, "f", 10.1), None);
    }

    #[test]
    fn no_pooling_between_scopes_modes_or_different_budgets() {
        let mut t = Tracker::default();
        for i in 0..5 {
            assert!(t
                .admit(&actor(i % 3, "a"), &i.to_string(), &rule(), false, 0.0)
                .is_none());
        }
        let p = actor(2, "a");
        assert!(t.admit(&actor(2, "b"), "6", &rule(), false, 1.0).is_none());
        assert!(t.admit(&p, "6", &rule(), true, 1.0).is_none());
        assert!(t
            .admit(
                &p,
                "6",
                &CoordinatedReads {
                    window_seconds: 20,
                    ..rule()
                },
                false,
                1.0
            )
            .is_none());
        assert!(t.admit(&p, "6", &rule(), false, 1.0).is_some());
    }

    #[test]
    fn common_reads_and_rotating_sessions_do_not_supply_an_extra_participant() {
        let mut t = Tracker::default();
        for i in 0..12 {
            assert!(t
                .admit(&actor(i % 2, "a"), &i.to_string(), &rule(), true, 0.0)
                .is_none());
        }
        for i in 0..8 {
            assert!(t
                .admit(&actor(2, "a"), &i.to_string(), &rule(), true, 1.0)
                .is_none());
        }
        // Six distinct records and three readers, but only one private record each.
        for i in 0..3 {
            for key in ["x".into(), "y".into(), "z".into(), i.to_string()] {
                assert!(t.admit(&actor(i, "b"), &key, &rule(), true, 1.0).is_none());
            }
        }
    }

    #[test]
    fn storage_is_bounded_and_retries_do_not_grow_history() {
        let mut t = Tracker::default();
        let p = actor(1, "a");
        let r = CoordinatedReads {
            max_distinct_resources: MAX_PAIRS - 1,
            ..rule()
        };
        for _ in 0..100 {
            t.admit(&p, "same", &r, true, 0.0);
        }
        assert_eq!(t.windows.values().next().unwrap().reads.len(), 1);
        for i in 0..MAX_PAIRS + 5 {
            t.admit(&p, &i.to_string(), &r, true, 1.0);
        }
        assert_eq!(t.windows.values().next().unwrap().reads.len(), MAX_PAIRS);
        for i in 0..MAX_SCOPES + 1 {
            t.admit(&actor(1, &i.to_string()), "r", &r, true, 2.0);
        }
        assert_eq!(t.windows.len(), MAX_SCOPES);
        assert_eq!(t.order.len(), MAX_SCOPES);
    }
}
