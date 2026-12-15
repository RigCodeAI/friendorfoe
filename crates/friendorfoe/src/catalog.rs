//! Policy-defined collection reads. Grouping is limited to a complete,
//! uninterrupted list-then-detail window. A separate role rule can confine
//! an agent to that catalog for a short period after a successful detail read.
use crate::engine::{RequestContext, RequestView};
use crate::json::JsonValue as Json;
use crate::policy::PolicyConfig;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};

mod evidence;
mod review;
pub(crate) use evidence::ReadTicket;

const MAX_ACTIVE: usize = 4096;

#[derive(Clone, Debug)]
struct Catalog {
    root: String,
    members: HashSet<String>,
    evidence: Option<evidence::Rule>,
    grouped: HashSet<String>,
    restricted: HashSet<String>,
    allowed: HashSet<String>,
    seconds: u64,
}

/// Validated top-level catalog rules. Roles may belong to only one rule.
#[derive(Clone)]
pub struct CatalogWorkflows {
    raw: Json,
    rules: Vec<Catalog>,
    reviews: Vec<review::Review>,
    digest: String,
}

impl std::fmt::Debug for CatalogWorkflows {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CatalogWorkflows")
            .field("rules", &self.rules.len())
            .finish_non_exhaustive()
    }
}

fn segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !matches!(s, "." | "..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b))
}

fn path(s: &str) -> bool {
    s.len() <= 256
        && s.strip_prefix('/')
            .is_some_and(|tail| tail.split('/').all(segment))
}

fn strings(obj: &Json, key: &str, valid: impl Fn(&str) -> bool) -> Result<HashSet<String>, String> {
    let mut out = HashSet::new();
    if let Some(value) = obj.get(key) {
        let items = value
            .as_array()
            .filter(|v| !v.is_empty() && v.len() <= 128)
            .ok_or("invalid catalog list")?;
        for item in items {
            let s = item
                .as_str()
                .filter(|s| valid(s))
                .ok_or_else(|| format!("invalid {key} entry"))?;
            if !out.insert(s.to_owned()) {
                return Err(format!("duplicate {key} entry"));
            }
        }
    }
    Ok(out)
}

impl CatalogWorkflows {
    pub(crate) fn parse(root: &Json) -> Result<Option<Self>, String> {
        let Some(raw) = root.get("catalog_workflows") else {
            return Ok(None);
        };
        if root
            .as_object()
            .unwrap_or_default()
            .iter()
            .filter(|(k, _)| k == "catalog_workflows")
            .count()
            != 1
        {
            return Err("duplicate catalog_workflows".into());
        }
        let mut rules = vec![];
        let mut reviews = Vec::new();
        let mut credentials = HashSet::new();
        let mut roles = HashSet::new();
        for spec in raw
            .as_array()
            .filter(|a| !a.is_empty() && a.len() <= 32)
            .ok_or("expected 1..32 catalog rules")?
        {
            if let Some(value) = spec.get("assigned_review") {
                let review = review::Review::parse(value, root)?;
                if spec.as_object().map(|v| v.len()) != Some(1)
                    || !credentials.insert(review.credential.clone())
                {
                    return Err("a credential may select only one review".into());
                }
                reviews.push(review);
                continue;
            }
            let mut keys = HashSet::new();
            for (k, _) in spec.as_object().ok_or("expected catalog object")? {
                if !matches!(
                    k.as_str(),
                    "collection"
                        | "member_ids"
                        | "group_roles"
                        | "restricted_roles"
                        | "restriction_seconds"
                        | "allowed_actions"
                        | "read_evidence"
                ) || !keys.insert(k)
                {
                    return Err("unknown or duplicate catalog field".into());
                }
            }
            let root = spec
                .get("collection")
                .and_then(Json::as_str)
                .filter(|s| path(s))
                .ok_or("invalid catalog collection")?
                .to_owned();
            let members = strings(spec, "member_ids", segment)?;
            let role = |s: &str| segment(s) && s == s.to_ascii_lowercase();
            let grouped = strings(spec, "group_roles", role)?;
            let restricted = strings(spec, "restricted_roles", role)?;
            if members.is_empty()
                || (grouped.is_empty() && restricted.is_empty())
                || !grouped
                    .iter()
                    .chain(&restricted)
                    .all(|r| roles.insert(r.clone()))
            {
                return Err("catalog requires members and unambiguous roles".into());
            }
            let allowed = strings(spec, "allowed_actions", |s| {
                s.split_once(' ').is_some_and(|(method, route)| {
                    matches!(method, "GET" | "POST" | "HEAD") && path(route)
                })
            })?;
            let seconds = match (restricted.is_empty(), spec.get("restriction_seconds")) {
                (true, None) if allowed.is_empty() => 0,
                (false, Some(v)) => {
                    v.as_f64()
                        .filter(|s| s.fract() == 0.0 && (1.0..=3600.0).contains(s))
                        .ok_or("invalid restriction_seconds")? as u64
                }
                _ => return Err("catalog duration must accompany restricted roles".into()),
            };
            let evidence = spec
                .get("read_evidence")
                .map(evidence::Rule::parse)
                .transpose()?;
            if evidence.is_some() && grouped.is_empty() {
                return Err("read_evidence requires group_roles".into());
            }
            rules.push(Catalog {
                evidence,
                root,
                members,
                grouped,
                restricted,
                allowed,
                seconds,
            });
        }
        Ok(Some(Self {
            rules,
            reviews,
            raw: raw.clone(),
            digest: crate::sha256::sha256_hex(crate::policy::canonical_json_string(raw).as_bytes()),
        }))
    }

    pub(crate) fn to_json(&self) -> Json {
        self.raw.clone()
    }

    pub(crate) fn group(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        hash: &RandomState,
        headers: &crate::policy::IdentityHeaders,
        now: u64,
    ) -> Option<Read> {
        let principal = ctx.principal.as_ref()?;
        if req.method != "GET" || !req.body.is_empty() || ctx.body_json.is_some() {
            return None;
        }
        if principal.principal_id.trim().is_empty() || principal.scope.trim().is_empty() {
            return None;
        }
        for review in &self.reviews {
            if let Some(index) = review.position(ctx, req, headers, now) {
                return Some(Read {
                    tag: hash.hash_one((&self.digest, &review.credential, ctx.enforcing())),
                    list: index == 0,
                    limit: review.size(),
                    position: Some(index),
                });
            }
        }
        if !req.query_params.is_empty() {
            return None;
        }
        let role = principal.role.trim().to_ascii_lowercase();
        let rule = self.rules.iter().find(|r| r.grouped.contains(&role))?;
        let list = req.path == rule.root;
        if !list && !rule.member(req.path) {
            return None;
        }
        Some(Read {
            tag: hash.hash_one((
                &self.digest,
                &role,
                &principal.scope,
                &principal.principal_id,
                ctx.enforcing(),
            )),
            list,
            limit: rule.members.len(),
            position: None,
        })
    }

    pub(crate) fn restriction<'a>(
        &'a self,
        ctx: &RequestContext,
        hash: &RandomState,
    ) -> Option<Restriction<'a>> {
        let p = ctx.principal.as_ref()?;
        let role = p.role.trim().to_ascii_lowercase();
        let rule = self.rules.iter().find(|r| r.restricted.contains(&role))?;
        Some(Restriction {
            rule,
            key: hash.hash_one((&self.digest, role, &p.principal_id, &p.scope)),
        })
    }
}

impl Catalog {
    fn member(&self, route: &str) -> bool {
        route
            .strip_prefix(&self.root)
            .and_then(|s| s.strip_prefix('/'))
            .is_some_and(|id| self.members.contains(id))
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Read {
    pub tag: u64,
    pub list: bool,
    pub position: Option<usize>,
    pub limit: usize,
}

pub(crate) struct Restriction<'a> {
    rule: &'a Catalog,
    key: u64,
}

#[derive(Default)]
pub(crate) struct Tracker {
    evidence: evidence::History,
    until: HashMap<u64, f64>,
}

impl Tracker {
    // Check again at egress for concurrent reads admitted before a detail
    // reached the client. Only commit after all other budgets pass.
    pub(crate) fn check(
        &mut self,
        binding: &Restriction<'_>,
        req: &RequestView<'_>,
        now: f64,
        egress: bool,
    ) -> Result<Option<(u64, f64)>, &'static str> {
        let rule = binding.rule;
        let active = self.until.get(&binding.key).is_some_and(|t| *t > now);
        let detail = req.method == "GET" && rule.member(req.path);
        if active
            && !(req.query_params.is_empty()
                && ((req.method == "GET"
                    && req.body.is_empty()
                    && (detail || req.path == rule.root))
                    || rule
                        .allowed
                        .contains(&format!("{} {}", req.method, req.path))))
        {
            return Err("catalog_workflow_violation");
        }
        if !egress || !req.method.eq_ignore_ascii_case("GET") {
            return Ok(None);
        }
        let decoded = crate::invariants::percent_decode(req.path);
        let canonical = PolicyConfig::canonicalize_route_path(&decoded);
        if !rule.member(&canonical) {
            return Ok(None);
        }
        if !active && self.until.len() >= MAX_ACTIVE {
            self.until.retain(|_, until| *until > now);
            if self.until.len() >= MAX_ACTIVE {
                return Err("catalog_tracking_capacity");
            }
        }
        Ok(Some((binding.key, now + rule.seconds as f64)))
    }

    pub(crate) fn commit(&mut self, reservation: Option<(u64, f64)>) {
        if let Some((key, until)) = reservation {
            self.until.insert(key, until);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_refuses_new_bindings_without_evicting_active_ones() {
        let rule = Catalog {
            root: "/catalog".into(),
            evidence: None,
            members: HashSet::from(["A".into()]),
            grouped: HashSet::new(),
            restricted: HashSet::new(),
            allowed: HashSet::new(),
            seconds: 10,
        };
        let req = RequestView {
            method: "GET",
            path: "/catalog/A",
            headers: &[],
            query_params: &[],
            client_ip: "",
            body: b"",
        };
        let mut tracker = Tracker::default();
        for key in 0..MAX_ACTIVE as u64 {
            let slot = tracker
                .check(&Restriction { rule: &rule, key }, &req, 0., true)
                .unwrap();
            tracker.commit(slot);
        }
        let next = Restriction {
            rule: &rule,
            key: MAX_ACTIVE as u64,
        };
        assert_eq!(
            tracker.check(&next, &req, 9., true),
            Err("catalog_tracking_capacity")
        );
        let old = Restriction {
            rule: &rule,
            key: 0,
        };
        let slot = tracker.check(&old, &req, 9., true).unwrap();
        tracker.commit(slot);
        let slot = tracker.check(&next, &req, 10., true).unwrap();
        tracker.commit(slot);
        assert_eq!(tracker.until.len(), 2);
        assert_eq!(tracker.until[&0], 19.);
    }
}
