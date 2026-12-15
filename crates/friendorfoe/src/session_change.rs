//! Detect a change of work within one verified session. Successful reads
//! establish the working set. Proposed reads reserve novelty before dispatch.
use crate::engine::{RequestContext, RequestView};
use crate::invariants::percent_decode;
use crate::json::JsonValue as Json;
use crate::policy::PolicyConfig;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

const MAX_SESSIONS: usize = 4096;
const MAX_PENDING: usize = 64;

/// One resource family. All templates must refer to the same ID namespace.
#[derive(Clone, Debug)]
pub struct SessionChanges {
    raw: Json,
    roles: Vec<String>,
    resources: Vec<String>,
    sensitive: Vec<String>,
    min_reads: usize,
    max_known: usize,
    window: f64,
    burst: f64,
    threshold: usize,
}

fn literal(s: &str) -> bool {
    !s.is_empty()
        && !matches!(s, "." | "..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
}

fn resource_id<'a>(template: &str, path: &'a str) -> Option<&'a str> {
    let (prefix, suffix) = template.split_once("{id}")?;
    let id = path.strip_prefix(prefix)?.strip_suffix(suffix)?;
    (!id.is_empty() && !id.contains('/')).then_some(id)
}

impl SessionChanges {
    pub(crate) fn parse(root: &Json) -> Result<Option<Self>, String> {
        let Some(spec) = root.get("session_changes") else {
            return Ok(None);
        };
        let mut seen = HashSet::new();
        for (key, _) in spec.as_object().ok_or("expected session_changes object")? {
            if !matches!(
                key.as_str(),
                "roles"
                    | "resources"
                    | "sensitive_actions"
                    | "min_reads"
                    | "max_known_resources"
                    | "window_seconds"
                    | "burst_seconds"
                    | "new_resources"
            ) || !seen.insert(key)
            {
                return Err("unknown or duplicate session_changes field".into());
            }
        }
        let number = |key: &str, min: usize, max: usize| {
            spec.get(key)
                .and_then(Json::as_f64)
                .filter(|v| v.fract() == 0. && *v >= min as f64 && *v <= max as f64)
                .map(|v| v as usize)
                .ok_or_else(|| format!("session_changes requires {key} in {min}..={max}"))
        };
        let list = |key: &str| -> Result<Vec<String>, String> {
            let mut out = Vec::new();
            for item in spec
                .get(key)
                .and_then(Json::as_array)
                .filter(|v| (1..=32).contains(&v.len()))
                .ok_or_else(|| format!("expected 1..32 session_changes {key}"))?
            {
                let name = item
                    .as_str()
                    .filter(|s| s.len() <= 256)
                    .ok_or("invalid session_changes entry")?
                    .to_ascii_lowercase();
                if out.contains(&name) {
                    return Err("duplicate session_changes entry".into());
                }
                out.push(name);
            }
            Ok(out)
        };
        let roles = list("roles")?;
        if !roles.iter().all(|r| literal(r)) {
            return Err("invalid session_changes role".into());
        }
        let resources = list("resources")?;
        for (i, route) in resources.iter().enumerate() {
            if !route.starts_with('/')
                || route.split('/').filter(|s| *s == "{id}").count() != 1
                || !route[1..].split('/').all(|s| s == "{id}" || literal(s))
            {
                return Err("expected a resource path with one {id} segment".into());
            }
            for other in &resources[..i] {
                if route.split('/').count() == other.split('/').count()
                    && route
                        .split('/')
                        .zip(other.split('/'))
                        .all(|(a, b)| a == b || a == "{id}" || b == "{id}")
                {
                    return Err("ambiguous session_changes resources".into());
                }
            }
        }
        let sensitive = if spec.get("sensitive_actions").is_some() {
            list("sensitive_actions")?
        } else {
            vec![]
        };
        for action in &sensitive {
            let Some(("get" | "post" | "put" | "patch" | "delete", path)) = action.split_once(' ')
            else {
                return Err("invalid sensitive action".into());
            };
            if !path.starts_with('/')
                || !path[1..].split('/').all(literal)
                || resources.iter().any(|r| resource_id(r, path).is_some())
            {
                return Err("expected a separate literal sensitive action path".into());
            }
        }
        let min_reads = number("min_reads", 3, 64)?;
        let window = number("window_seconds", 2, 3600)?;
        Ok(Some(Self {
            raw: spec.clone(),
            roles,
            resources,
            sensitive,
            min_reads,
            max_known: number("max_known_resources", 1, min_reads - 1)?,
            window: window as f64,
            burst: number("burst_seconds", 1, window - 1)? as f64,
            threshold: number("new_resources", 2, 32)?,
        }))
    }
    pub(crate) fn to_json(&self) -> Json {
        self.raw.clone()
    }

    pub(crate) fn sample(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        hash: &RandomState,
    ) -> Option<Sample> {
        let p = ctx.principal.as_ref()?;
        if ctx.ephemeral_session
            || p.principal_id.trim().is_empty()
            || p.scope.trim().is_empty()
            || !self
                .roles
                .iter()
                .any(|role| role.eq_ignore_ascii_case(p.role.trim()))
        {
            return None;
        }
        let canonical = PolicyConfig::canonicalize_route_path(&percent_decode(req.path));
        let path = canonical.to_ascii_lowercase();
        let method = req.method.to_ascii_lowercase();
        let action = if self
            .sensitive
            .iter()
            .any(|s| s.split_once(' ') == Some((&method, &path)))
        {
            Action::Sensitive
        } else {
            let id = self.resources.iter().find_map(|route| {
                resource_id(route, &path)?;
                // Lowercase only the literal route. Keep resource IDs case-sensitive.
                let (prefix, suffix) = route.split_once("{id}")?;
                Some(hash.hash_one(&canonical[prefix.len()..canonical.len() - suffix.len()]))
            })?;
            match method.as_str() {
                "get" if req.body.is_empty() && ctx.body_json.is_none() => Action::Read(id),
                "post" | "put" | "patch" | "delete" => Action::Write(id),
                _ => return None,
            }
        };
        let key = hash.hash_one((
            &ctx.session_hash,
            &p.principal_id,
            &p.scope,
            &p.role,
            &ctx.actor_class,
        ));
        Some(Sample { key, action })
    }
}

enum Action {
    Read(u64),
    Write(u64),
    Sensitive,
}
pub(crate) struct Sample {
    key: u64,
    action: Action,
}

#[derive(Debug)]
pub(crate) struct Ticket {
    key: u64,
    id: u64,
    started: f64,
    novel: bool,
    settled: AtomicBool,
    generation: Weak<()>,
}

#[derive(Default)]
struct Session {
    reads: VecDeque<(f64, u64)>,
    novel: HashMap<u64, f64>,
    pending: Vec<Weak<Ticket>>,
}

impl Session {
    // Only unfamiliar reads need a reservation while awaiting a response.
    fn project(&self, rule: &SessionChanges, action: &Action) -> Result<bool, Rejection> {
        if self.reads.len() < rule.min_reads {
            return Ok(false);
        }
        let known: HashSet<_> = self.reads.iter().map(|(_, id)| *id).collect();
        if known.len() > rule.max_known {
            return Ok(false);
        }
        let reject = |reason, new_resources| Rejection::Shift {
            reason,
            baseline_reads: self.reads.len(),
            known_resources: known.len(),
            new_resources,
        };
        match *action {
            Action::Sensitive => Err(reject("session_workflow_shift", 0)),
            Action::Write(id) if !known.contains(&id) => Err(reject("session_write_shift", 1)),
            Action::Read(id) if !known.contains(&id) => {
                let mut distinct: HashSet<_> = self.novel.keys().copied().collect();
                distinct.extend(self.pending.iter().filter_map(Weak::upgrade).map(|t| t.id));
                distinct.insert(id);
                if distinct.len() >= rule.threshold {
                    return Err(reject("session_resource_shift", distinct.len()));
                }
                if self.pending.len() >= MAX_PENDING {
                    return Err(Rejection::Capacity);
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn prune(&mut self, rule: &SessionChanges, now: f64) {
        self.reads
            .retain(|(at, _)| *at <= now && now - *at < rule.window);
        self.novel
            .retain(|_, at| *at <= now && now - *at < rule.burst);
        self.pending.retain(|weak| {
            weak.upgrade().is_some_and(|t| {
                !t.settled.load(Ordering::Relaxed)
                    && t.started <= now
                    && now - t.started < rule.burst
            })
        });
        if self.reads.len() < rule.min_reads {
            self.novel.clear();
            self.pending.clear();
        }
    }
}

#[derive(Default)]
pub(crate) struct Tracker {
    sessions: HashMap<u64, Session>,
    generation: Arc<()>,
    next_expiry: f64,
}

pub(crate) enum Rejection {
    Capacity,
    Shift {
        reason: &'static str,
        baseline_reads: usize,
        known_resources: usize,
        new_resources: usize,
    },
}

impl Tracker {
    pub(crate) fn screen(
        &mut self,
        rule: &SessionChanges,
        sample: Sample,
        now: f64,
    ) -> Result<Option<Arc<Ticket>>, Rejection> {
        let Sample { key, action } = sample;
        if !now.is_finite() {
            return Ok(None);
        }
        let mut history = self.sessions.get_mut(&key);
        let novel = if let Some(h) = history.as_deref_mut() {
            h.prune(rule, now);
            h.project(rule, &action)?
        } else {
            false
        };
        let Action::Read(id) = action else {
            return Ok(None);
        };
        let ticket = Arc::new(Ticket {
            key,
            id,
            started: now,
            novel,
            settled: AtomicBool::new(false),
            generation: Arc::downgrade(&self.generation),
        });
        if let Some(h) = history.filter(|_| novel) {
            h.pending.push(Arc::downgrade(&ticket));
        }
        Ok(Some(ticket))
    }

    pub(crate) fn finish(&mut self, rule: &SessionChanges, t: &Ticket, now: f64, clean: bool) {
        if t.settled.swap(true, Ordering::Relaxed)
            || !clean
            || !now.is_finite()
            || !t.generation.ptr_eq(&Arc::downgrade(&self.generation))
            || now < t.started
            || now - t.started >= rule.window
        {
            return;
        }
        if t.novel {
            if let Some(h) = self.sessions.get_mut(&t.key) {
                // An expired baseline may have been replaced before this response.
                if !h.pending.iter().any(|w| std::ptr::eq(w.as_ptr(), t)) {
                    return;
                }
                h.prune(rule, now);
                if h.reads.len() == rule.min_reads && now - t.started < rule.burst {
                    h.novel
                        .entry(t.id)
                        .and_modify(|at| *at = at.max(t.started))
                        .or_insert(t.started);
                }
            }
            return;
        }
        if self.sessions.len() >= MAX_SESSIONS && !self.sessions.contains_key(&t.key) {
            // Avoid rescanning a full table on every new identity.
            if now < self.next_expiry {
                return;
            }
            let mut next = f64::INFINITY;
            self.sessions.retain(|_, h| {
                h.reads.back().is_some_and(|(at, _)| {
                    let expires = at + rule.window;
                    if expires <= now {
                        return false;
                    }
                    next = next.min(expires);
                    true
                })
            });
            self.next_expiry = next.min(now + rule.window);
            if self.sessions.len() >= MAX_SESSIONS {
                return;
            }
        }
        let h = self.sessions.entry(t.key).or_default();
        h.prune(rule, now);
        // Never let a cold, in-flight read widen an already established set.
        if h.reads.len() == rule.min_reads {
            let ids: HashSet<_> = h.reads.iter().map(|(_, id)| *id).collect();
            if ids.len() <= rule.max_known && !ids.contains(&t.id) {
                return;
            }
            h.reads.pop_front();
        }
        h.reads.push_back((now, t.id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturation_preserves_active_sessions_and_reclaims_expired_slots() {
        let rule = SessionChanges {
            raw: Json::Null,
            roles: vec![],
            resources: vec![],
            sensitive: vec![],
            min_reads: 3,
            max_known: 1,
            window: 60.,
            burst: 5.,
            threshold: 3,
        };
        let mut tracker = Tracker::default();
        let read = |tracker: &mut Tracker, key, now| {
            let t = tracker
                .screen(
                    &rule,
                    Sample {
                        key,
                        action: Action::Read(1),
                    },
                    now,
                )
                .ok()
                .flatten()
                .unwrap();
            tracker.finish(&rule, &t, now, true);
        };
        for key in 1..=MAX_SESSIONS as u64 {
            read(&mut tracker, key, 0.);
        }
        read(&mut tracker, 0, 1.);
        assert!(!tracker.sessions.contains_key(&0));
        read(&mut tracker, 1, 2.);
        read(&mut tracker, 1, 3.);
        read(&mut tracker, 0, 60.);
        assert_eq!(tracker.sessions.len(), 2);
        assert_eq!(tracker.sessions[&1].reads.len(), 3);
        assert!(tracker.sessions.contains_key(&0));
    }
}
