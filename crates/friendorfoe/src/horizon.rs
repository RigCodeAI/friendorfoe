//! What one authenticated principal has done over a long window.
//!
//! The behavioural envelope judges a 30-second window, which a caller defeats
//! by slowing down. This module keeps a compact, bounded record per principal
//! over minutes to days: how many requests, how many rows read, how many
//! different resources, and how many of the requests reached for something
//! the principal had not touched before. The scorer turns that record into
//! budget signals on the request path, and [`HorizonTracker::usages`] lets a
//! host review every principal off the request path.
//!
//! Only authenticated principals are tracked. An unauthenticated caller picks
//! its own identity, so a long-window total for one means nothing, and tracking
//! them would let a flood of invented identities push real ones out.

use std::collections::{HashMap, VecDeque};

use crate::policy::LongHorizon;

/// Principals tracked at once. Past this, the longest-idle half is dropped.
pub const MAX_TRACKED_PRINCIPALS: usize = 10_000;
/// Distinct resources remembered per principal. Budgets are clamped below it,
/// so a principal that fills it is already over any budget.
pub const MAX_RESOURCES_PER_PRINCIPAL: usize = 4096;
/// Slices the window is counted in. Totals are exact to one slice.
const SLICES: u64 = 60;

/// Totals for one principal over its long window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HorizonUsage {
    pub requests: u64,
    pub response_rows: u64,
    pub distinct_resources: usize,
    /// Requests for a resource the principal had not touched in the window.
    pub novel_requests: u64,
    /// Seconds between the principal's first and latest request in the window.
    pub active_seconds: u64,
}

impl HorizonUsage {
    /// Share of requests that reached for something new, 0-100.
    pub fn novelty_percent(&self) -> u8 {
        if self.requests == 0 {
            return 0;
        }
        ((self.novel_requests.saturating_mul(100)) / self.requests).min(100) as u8
    }
}

/// One principal's totals, with the rules that were in force when it last made a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalUsage {
    pub principal_id: String,
    /// The session the principal was last seen under.
    pub session_hash: String,
    pub rules: LongHorizon,
    pub usage: HorizonUsage,
}

#[derive(Debug, Clone, Copy)]
struct Slice {
    start: f64,
    requests: u64,
    rows: u64,
    novel: u64,
}

#[derive(Debug)]
struct PrincipalHorizon {
    rules: LongHorizon,
    /// Resource fingerprint -> when it was last requested.
    resources: HashMap<u64, f64>,
    slices: VecDeque<Slice>,
    last_seen: f64,
    last_session: String,
}

impl PrincipalHorizon {
    fn new(rules: LongHorizon) -> Self {
        Self {
            rules,
            resources: HashMap::new(),
            slices: VecDeque::new(),
            last_seen: 0.0,
            last_session: String::new(),
        }
    }

    fn window(&self) -> f64 {
        self.rules.window_seconds as f64
    }

    fn slice_seconds(&self) -> f64 {
        self.window() / SLICES as f64
    }

    /// Drop slices and resources that have left the window.
    fn expire(&mut self, now: f64) {
        let cutoff = now - self.window();
        let before = self.slices.len();
        while self
            .slices
            .front()
            .is_some_and(|s| s.start + self.slice_seconds() <= cutoff)
        {
            self.slices.pop_front();
        }
        // Resources are swept only when a slice expired or the set is full, so
        // a busy principal does not pay for a sweep on every request.
        if self.slices.len() != before || self.resources.len() >= MAX_RESOURCES_PER_PRINCIPAL {
            self.resources.retain(|_, seen| *seen > cutoff);
        }
    }

    fn usage(&self) -> HorizonUsage {
        let mut usage = HorizonUsage {
            distinct_resources: self.resources.len(),
            ..HorizonUsage::default()
        };
        for slice in &self.slices {
            usage.requests += slice.requests;
            usage.response_rows += slice.rows;
            usage.novel_requests += slice.novel;
        }
        if let Some(first) = self.slices.front() {
            usage.active_seconds = (self.last_seen - first.start).max(0.0) as u64;
        }
        usage
    }

    fn record(&mut self, resource_key: &str, rows: usize, now: f64) -> HorizonUsage {
        self.expire(now);
        let fingerprint = fnv1a64(resource_key.as_bytes());
        let novel = match self.resources.get_mut(&fingerprint) {
            Some(seen) => {
                *seen = now;
                false
            }
            None => {
                if self.resources.len() < MAX_RESOURCES_PER_PRINCIPAL {
                    self.resources.insert(fingerprint, now);
                }
                true
            }
        };
        let slice_seconds = self.slice_seconds();
        if self
            .slices
            .back()
            .is_none_or(|s| now >= s.start + slice_seconds)
        {
            self.slices.push_back(Slice {
                start: now,
                requests: 0,
                rows: 0,
                novel: 0,
            });
        }
        if let Some(slice) = self.slices.back_mut() {
            slice.requests += 1;
            slice.rows = slice.rows.saturating_add(rows as u64);
            slice.novel += u64::from(novel);
        }
        self.last_seen = now;
        self.usage()
    }
}

/// Long-window record for every tracked principal.
#[derive(Debug, Default)]
pub struct HorizonTracker {
    principals: HashMap<String, PrincipalHorizon>,
}

impl HorizonTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Principals currently tracked.
    pub fn len(&self) -> usize {
        self.principals.len()
    }

    pub fn is_empty(&self) -> bool {
        self.principals.is_empty()
    }

    /// Count one successful request and return the principal's totals.
    pub fn record(
        &mut self,
        principal_id: &str,
        session_hash: &str,
        resource_key: &str,
        response_rows: usize,
        rules: &LongHorizon,
        now: f64,
    ) -> HorizonUsage {
        if !self.principals.contains_key(principal_id)
            && self.principals.len() >= MAX_TRACKED_PRINCIPALS
        {
            self.evict(now);
        }
        let entry = self
            .principals
            .entry(principal_id.to_string())
            .or_insert_with(|| PrincipalHorizon::new(*rules));
        // A policy reload may change the window; totals already counted stay.
        entry.rules = *rules;
        if entry.last_session != session_hash {
            entry.last_session = session_hash.to_string();
        }
        entry.record(resource_key, response_rows, now)
    }

    /// The principal's totals as they stand, and whether `resource_key` would
    /// be new to it. Counts nothing. `None` for a principal with no record.
    pub fn peek(
        &mut self,
        principal_id: &str,
        resource_key: &str,
        now: f64,
    ) -> Option<(HorizonUsage, bool)> {
        let entry = self.principals.get_mut(principal_id)?;
        entry.expire(now);
        let novel = !entry
            .resources
            .contains_key(&fnv1a64(resource_key.as_bytes()));
        Some((entry.usage(), novel))
    }

    /// Every principal with activity in its window, for an off-path review.
    pub fn usages(&mut self, now: f64) -> Vec<PrincipalUsage> {
        self.principals.retain(|_, p| {
            p.expire(now);
            !p.slices.is_empty()
        });
        let mut out: Vec<PrincipalUsage> = self
            .principals
            .iter()
            .map(|(id, p)| PrincipalUsage {
                principal_id: id.clone(),
                session_hash: p.last_session.clone(),
                rules: p.rules,
                usage: p.usage(),
            })
            .collect();
        out.sort_by(|a, b| a.principal_id.cmp(&b.principal_id));
        out
    }

    /// Make room: drop principals whose window has emptied, then the
    /// longest-idle half if that was not enough.
    fn evict(&mut self, now: f64) {
        self.principals.retain(|_, p| {
            p.expire(now);
            !p.slices.is_empty()
        });
        if self.principals.len() < MAX_TRACKED_PRINCIPALS {
            return;
        }
        let mut by_idle: Vec<(String, f64)> = self
            .principals
            .iter()
            .map(|(id, p)| (id.clone(), p.last_seen))
            .collect();
        by_idle.sort_by(|a, b| a.1.total_cmp(&b.1));
        for (id, _) in by_idle.into_iter().take(MAX_TRACKED_PRINCIPALS / 2) {
            self.principals.remove(&id);
        }
    }
}

/// FNV-1a, 64-bit. Resources are remembered by fingerprint to keep a
/// principal's record small; a collision only undercounts by one.
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hourly() -> LongHorizon {
        LongHorizon {
            window_seconds: 3600,
            max_distinct_resources: 40,
            ..LongHorizon::default()
        }
    }

    #[test]
    fn totals_count_requests_rows_and_new_resources() {
        let mut tracker = HorizonTracker::new();
        let rules = hourly();
        let mut usage = HorizonUsage::default();
        for i in 0..10 {
            let key = format!("/records/{}", i % 4);
            usage = tracker.record("AMBER-1", "s1", &key, 5, &rules, 1000.0 + i as f64 * 30.0);
        }
        assert_eq!(usage.requests, 10);
        assert_eq!(usage.response_rows, 50);
        assert_eq!(usage.distinct_resources, 4);
        assert_eq!(usage.novel_requests, 4);
        assert_eq!(usage.novelty_percent(), 40);
        assert_eq!(usage.active_seconds, 270);
    }

    #[test]
    fn activity_leaves_the_window() {
        let mut tracker = HorizonTracker::new();
        let rules = hourly();
        for i in 0..30 {
            tracker.record(
                "AMBER-1",
                "s1",
                &format!("/records/{i}"),
                1,
                &rules,
                1000.0 + i as f64,
            );
        }
        // Two hours on, the earlier hour has gone and the resource is new again.
        let usage = tracker.record("AMBER-1", "s1", "/records/0", 1, &rules, 1000.0 + 7200.0);
        assert_eq!(usage.requests, 1);
        assert_eq!(usage.distinct_resources, 1);
        assert_eq!(usage.novel_requests, 1);

        assert_eq!(tracker.usages(1000.0 + 7300.0).len(), 1);
        assert!(tracker.usages(1000.0 + 3.0 * 7200.0).is_empty());
        assert!(tracker.is_empty());
    }

    #[test]
    fn a_principal_cannot_grow_its_record_without_limit() {
        let mut tracker = HorizonTracker::new();
        let rules = hourly();
        let mut usage = HorizonUsage::default();
        for i in 0..(MAX_RESOURCES_PER_PRINCIPAL + 500) {
            usage = tracker.record(
                "AMBER-1",
                "s1",
                &format!("/records/{i}"),
                0,
                &rules,
                1000.0 + i as f64 * 0.01,
            );
        }
        assert_eq!(usage.distinct_resources, MAX_RESOURCES_PER_PRINCIPAL);
        assert_eq!(
            usage.novel_requests,
            (MAX_RESOURCES_PER_PRINCIPAL + 500) as u64
        );
    }

    #[test]
    fn the_tracker_drops_idle_principals_before_busy_ones() {
        let mut tracker = HorizonTracker::new();
        let rules = hourly();
        for i in 0..MAX_TRACKED_PRINCIPALS {
            tracker.record(
                &format!("P-{i}"),
                "s",
                "/r",
                0,
                &rules,
                1000.0 + i as f64 * 0.001,
            );
        }
        assert_eq!(tracker.len(), MAX_TRACKED_PRINCIPALS);
        tracker.record("NEWCOMER", "s", "/r", 0, &rules, 1011.0);
        assert_eq!(tracker.len(), MAX_TRACKED_PRINCIPALS / 2 + 1);
        let ids: Vec<String> = tracker
            .usages(1011.0)
            .into_iter()
            .map(|u| u.principal_id)
            .collect();
        assert!(ids.contains(&"NEWCOMER".to_string()));
        assert!(ids.contains(&format!("P-{}", MAX_TRACKED_PRINCIPALS - 1)));
        assert!(!ids.contains(&"P-0".to_string()));
    }
}
