//! Accumulate short-lived evidence about reads in a closed catalog.
//! An unlisted ID alone is inconclusive. Require a recent complete list
//! or an earlier, distinct unlisted ID that the service confirmed missing.
use super::{
    segment, Catalog, CatalogWorkflows, HashMap, HashSet, Json, RandomState, RequestContext,
    RequestView, Tracker, MAX_ACTIVE,
};
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Debug)]
pub(super) struct Rule {
    snapshot: Option<Snapshot>,
    window: f64,
}

#[derive(Clone, Debug)]
struct Snapshot {
    items: String,
    id: String,
}

fn unique<'a>(value: &'a Json, field: &str) -> Option<&'a Json> {
    let mut hits = value.as_object()?.iter().filter(|(name, _)| name == field);
    let (_, v) = hits.next()?;
    hits.next().is_none().then_some(v)
}

impl Rule {
    pub(super) fn parse(raw: &Json) -> Result<Self, String> {
        let field = |key| {
            unique(raw, key)
                .and_then(Json::as_str)
                .filter(|v| segment(v))
                .map(str::to_owned)
                .ok_or("invalid read_evidence field")
        };
        let window = unique(raw, "window_seconds")
            .and_then(Json::as_f64)
            .filter(|n| n.fract() == 0. && (1.0..=300.0).contains(n))
            .ok_or("invalid read_evidence window_seconds")?;
        let snapshot = match raw.as_object().map(|e| e.len()) {
            Some(1) => None,
            Some(3) => Some(Snapshot {
                items: field("items")?,
                id: field("id_field")?,
            }),
            _ => {
                return Err(
                    "expected window_seconds and optional items and id_field together".into(),
                )
            }
        };
        Ok(Self { snapshot, window })
    }
}

impl Snapshot {
    fn complete(&self, json: &Json, catalog: &Catalog) -> bool {
        let Some(rows) = unique(json, &self.items).and_then(Json::as_array) else {
            return false;
        };
        if rows.len() != catalog.members.len() {
            return false;
        }
        let mut found = HashSet::with_capacity(rows.len());
        rows.iter().all(|row| {
            unique(row, &self.id)
                .and_then(Json::as_str)
                .is_some_and(|id| catalog.members.contains(id) && found.insert(id))
        })
    }
}

#[derive(Clone, Copy, Debug)]
enum Action {
    List,
    Listed,
    Outside(u64),
}

#[derive(Debug)]
pub(crate) struct ReadTicket {
    settled: AtomicBool,
    started: f64,
    key: u64,
    rule: usize,
    action: Action,
    generation: u64,
    window: f64,
}

pub(crate) enum Observation {
    Snapshot,
    Missing(u64),
    Clear,
    Ignore,
}

impl CatalogWorkflows {
    pub(crate) fn read_ticket(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        hash: &RandomState,
    ) -> Option<ReadTicket> {
        if ctx.ephemeral_session
            || req.method != "GET"
            || !req.body.is_empty()
            || ctx.body_json.is_some()
            || !req.query_params.is_empty()
        {
            return None;
        }
        let principal = ctx.principal.as_ref()?;
        if principal.principal_id.trim().is_empty() || principal.scope.trim().is_empty() {
            return None;
        }
        let (rule, catalog) = self.rules.iter().enumerate().find(|(_, r)| {
            r.evidence.is_some()
                && r.grouped
                    .iter()
                    .any(|role| role.eq_ignore_ascii_case(principal.role.trim()))
        })?;
        let window = catalog.evidence.as_ref()?.window;
        let action = if req.path == catalog.root {
            Action::List
        } else {
            let id = req.path.strip_prefix(&catalog.root)?.strip_prefix('/')?;
            if !segment(id) {
                return None;
            }
            if catalog.members.contains(id) {
                Action::Listed
            } else {
                Action::Outside(hash.hash_one(id))
            }
        };
        let key = hash.hash_one((
            &self.digest,
            rule,
            &ctx.session_hash,
            &principal.principal_id,
            &principal.scope,
            &principal.role,
        ));
        Some(ReadTicket {
            started: 0.,
            settled: AtomicBool::new(false),
            key,
            rule,
            action,
            generation: 0,
            window,
        })
    }

    pub(crate) fn observation(
        &self,
        ticket: &ReadTicket,
        status: u16,
        body: Option<&Json>,
    ) -> Observation {
        use Observation::*;
        match (ticket.action, status) {
            (Action::List, 200)
                if self.rules.get(ticket.rule).is_some_and(|catalog| {
                    catalog
                        .evidence
                        .as_ref()
                        .and_then(|e| e.snapshot.as_ref())
                        .is_some_and(|rule| body.is_some_and(|v| rule.complete(v, catalog)))
                }) =>
            {
                Snapshot
            }
            (Action::Outside(id), 404) => Missing(id),
            // Contradictory or incomplete results invalidate earlier confidence.
            (Action::Outside(_), 200..=299) | (Action::Listed, 404) | (Action::List, _) => Clear,
            _ => Ignore,
        }
    }
}

#[derive(Default)]
pub(super) struct History {
    generation: u64,
    sessions: HashMap<u64, Entry>,
}

struct Entry {
    at: f64,
    until: f64,
    // None denotes a complete list. A miss is retained by hash only.
    missing: Option<u64>,
}

impl Entry {
    fn fresh(&self, now: f64) -> bool {
        self.at <= now && now < self.until
    }
}

impl Tracker {
    pub(crate) fn reset_evidence(&mut self) {
        self.evidence.generation = self.evidence.generation.wrapping_add(1);
        self.evidence.sessions.clear();
    }

    pub(crate) fn preview_read(
        &self,
        ticket: Option<ReadTicket>,
        now: f64,
    ) -> Result<Option<ReadTicket>, &'static str> {
        let Some(mut ticket) = ticket else {
            return Ok(None);
        };
        ticket.started = now;
        ticket.generation = self.evidence.generation;
        if let Action::Outside(id) = ticket.action {
            if let Some(entry) = self
                .evidence
                .sessions
                .get(&ticket.key)
                .filter(|e| e.fresh(now))
            {
                match entry.missing {
                    None => return Err("catalog_unlisted_after_snapshot"),
                    Some(previous) if previous != id => return Err("catalog_distinct_miss"),
                    _ => {}
                }
            }
        }
        Ok(Some(ticket))
    }

    pub(crate) fn record_read(&mut self, ticket: &ReadTicket, result: Observation, now: f64) {
        // Count time in flight. Delayed delivery or a duplicate settlement
        // must never grant a fresh window to old evidence.
        if self.evidence.generation != ticket.generation
            || ticket.settled.swap(true, Ordering::Relaxed)
            || !now.is_finite()
            || !ticket.started.is_finite()
            || now < ticket.started
            || now >= ticket.started + ticket.window
        {
            return;
        }
        let sessions = &mut self.evidence.sessions;
        if sessions
            .get(&ticket.key)
            .is_some_and(|e| e.at > ticket.started)
        {
            return;
        }
        let missing = match result {
            Observation::Ignore => return,
            Observation::Clear => {
                sessions.remove(&ticket.key);
                return;
            }
            Observation::Snapshot => None,
            Observation::Missing(id) => {
                // Retries and concurrent responses cannot renew a running window.
                if sessions.get(&ticket.key).is_some_and(|e| e.fresh(now)) {
                    return;
                }
                Some(id)
            }
        };
        if sessions.len() >= MAX_ACTIVE && !sessions.contains_key(&ticket.key) {
            sessions.retain(|_, e| e.until > now);
            // Missing evidence must never become a reason to flag a caller.
            if sessions.len() >= MAX_ACTIVE {
                return;
            }
        }
        sessions.insert(
            ticket.key,
            Entry {
                at: ticket.started,
                until: ticket.started + ticket.window,
                missing,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ticket(key: u64, action: Action) -> ReadTicket {
        ReadTicket {
            key,
            rule: 0,
            action,
            window: 10.,
            generation: 0,
            started: 0.,
            settled: AtomicBool::new(false),
        }
    }

    #[test]
    fn capacity_abstains_without_evicting_live_evidence() {
        let mut t = Tracker::default();
        for key in 0..=MAX_ACTIVE as u64 {
            t.record_read(&ticket(key, Action::List), Observation::Snapshot, 0.);
        }
        assert_eq!(t.evidence.sessions.len(), MAX_ACTIVE);
        assert!(t
            .preview_read(Some(ticket(0, Action::Outside(1))), 1.)
            .is_err());
        let new = MAX_ACTIVE as u64;
        assert!(t
            .preview_read(Some(ticket(new, Action::Outside(1))), 1.)
            .is_ok());
        let next = t
            .preview_read(Some(ticket(new, Action::List)), 10.)
            .unwrap()
            .unwrap();
        t.record_read(&next, Observation::Snapshot, 10.);
        assert_eq!(t.evidence.sessions.len(), 1);
        assert!(t
            .preview_read(Some(ticket(new, Action::Outside(1))), 11.)
            .is_err());
    }
}
