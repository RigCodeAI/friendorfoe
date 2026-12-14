//! Single-use write grants from the host's trusted policy. The action ID
//! selects a grant. It never establishes a caller's identity or approval.
use crate::engine::{RequestContext, RequestView};
use crate::json::{parse_json, JsonValue as Json};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

const MAX_GRANTS: usize = 1024;
const MAX_SPENT: usize = 4096;
type Result<T> = std::result::Result<T, &'static str>;

/// An immutable snapshot. Avoid printing approved request bodies in diagnostics.
#[derive(Clone)]
pub struct ActionPolicy(Arc<Rules>);

struct Rules {
    raw: Json,
    grants: HashMap<String, Grant>,
    approvers: HashSet<String>,
}

struct Grant {
    principal: String,
    scope: String,
    task: Option<String>,
    method: String,
    path: String,
    version: String,
    expires: u64,
    approved_by: Option<String>,
    body: Option<Json>,
}

impl std::fmt::Debug for ActionPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActionPolicy")
            .field("grants", &self.0.grants.len())
            .finish_non_exhaustive()
    }
}

fn token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !matches!(s, "." | "..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b))
}

fn text(v: &Json) -> Result<String> {
    v.as_str()
        .filter(|s| {
            !s.is_empty() && s.len() <= 512 && s.trim() == *s && !s.chars().any(char::is_control)
        })
        .map(str::to_owned)
        .ok_or("invalid action string")
}

fn field<'a>(v: &'a Json, name: &str) -> Result<&'a Json> {
    v.get(name).ok_or("missing action field")
}

fn object<'a>(v: &'a Json, keys: &[&str], limit: usize) -> Result<&'a [(String, Json)]> {
    let entries = v.as_object().ok_or("expected action object")?;
    let mut seen = HashSet::new();
    if entries.is_empty()
        || entries.len() > limit
        || entries.iter().any(|(k, _)| {
            !token(k)
                || !seen.insert(k.to_ascii_lowercase())
                || (!keys.is_empty() && !keys.contains(&k.as_str()))
        })
    {
        return Err("empty, oversized, duplicate or unknown action field");
    }
    Ok(entries)
}

// Reject lossy JSON numbers, unbounded collections and field aliases.
// Object order is irrelevant. Every key and leaf must match exactly.
fn validate_body(v: &Json, depth: usize) -> Result<()> {
    if depth > 8 {
        return Err("action body too deep");
    }
    for (_, child) in object(v, &[], 32)? {
        match child {
            Json::Object(_) => validate_body(child, depth + 1)?,
            Json::String(s) if s.len() <= 1024 => (),
            Json::Bool(_) => (),
            _ => return Err("expected action object, string or boolean"),
        }
    }
    Ok(())
}

fn same_value(expected: &Json, actual: &Json) -> bool {
    match (expected, actual) {
        (Json::Object(fields), Json::Object(got)) => {
            fields.len() == got.len()
                && fields
                    .iter()
                    .all(|(k, v)| actual.get(k).is_some_and(|a| same_value(v, a)))
        }
        _ => expected == actual,
    }
}

impl Grant {
    fn parse(v: &Json, approvers: &HashSet<String>) -> Result<Self> {
        object(
            v,
            &[
                "principal_id",
                "scope",
                "task_id",
                "method",
                "path",
                "version",
                "expires_at",
                "approved_by",
                "body",
            ],
            9,
        )?;
        let grant = Self {
            principal: text(field(v, "principal_id")?)?,
            scope: text(field(v, "scope")?)?,
            task: v.get("task_id").map(text).transpose()?,
            method: text(field(v, "method")?)?,
            path: text(field(v, "path")?)?,
            version: text(field(v, "version")?)?,
            expires: field(v, "expires_at")?
                .as_f64()
                .filter(|n| n.fract() == 0. && (1.0..9_007_199_254_740_992.0).contains(n))
                .ok_or("invalid action expiry")? as u64,
            approved_by: v.get("approved_by").map(text).transpose()?,
            body: v.get("body").cloned(),
        };
        if !matches!(grant.method.as_str(), "POST" | "PATCH" | "PUT" | "DELETE")
            || !grant.path.starts_with('/')
            || !grant.path[1..].split('/').all(token)
            || !token(&grant.version)
        {
            return Err("invalid action method, path or version");
        }
        if let Some(by) = &grant.approved_by {
            if by == &grant.principal || !approvers.contains(by) {
                return Err("action needs a distinct authorized approver");
            }
        }
        if let Some(body) = &grant.body {
            validate_body(body, 1)?;
        }
        Ok(grant)
    }

    fn check(&self, ctx: &RequestContext, req: &RequestView<'_>, now: u64) -> Result<()> {
        let who = ctx.principal.as_ref().ok_or("action_identity_mismatch")?;
        if who.principal_id != self.principal || who.scope != self.scope {
            return Err("action_identity_mismatch");
        }
        if now >= self.expires {
            return Err("action_expired");
        }
        if req.method != self.method || req.path != self.path || !req.query_params.is_empty() {
            return Err("action_operation_denied");
        }
        let tag = header(req, "If-Match")?;
        if tag != format!("\"{}\"", self.version) {
            return Err("action_version_mismatch");
        }
        if let Some(expected) = &self.body {
            let ct = header(req, "Content-Type")?;
            if !ct.eq_ignore_ascii_case("application/json")
                && !ct.eq_ignore_ascii_case("application/json; charset=utf-8")
            {
                return Err("action_input_denied");
            }
            // Check the bytes to be forwarded, even with Engine::begin_with_body.
            let raw = std::str::from_utf8(req.body).map_err(|_| "action_input_denied")?;
            let actual = parse_json(raw).map_err(|_| "action_input_denied")?;
            if !same_value(expected, &actual) {
                return Err("action_change_denied");
            }
        } else if !req.body.is_empty() {
            return Err("action_change_denied");
        }
        Ok(())
    }
}

fn header<'a>(req: &'a RequestView<'_>, name: &str) -> Result<&'a str> {
    let mut matches = req
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name));
    let (_, v) = matches.next().ok_or("action_header_required")?;
    if matches.next().is_some() {
        return Err("action_input_denied");
    }
    Ok(v)
}

pub(crate) fn has_method_override(req: &RequestView<'_>) -> bool {
    req.headers.iter().any(|(k, _)| {
        [
            "X-HTTP-Method-Override",
            "X-Method-Override",
            "X-HTTP-Method",
        ]
        .iter()
        .any(|h| k.eq_ignore_ascii_case(h))
    })
}

impl ActionPolicy {
    pub(crate) fn parse(v: &Json) -> Result<Self> {
        object(v, &["approvers", "grants"], 2)?;
        let mut approvers = HashSet::new();
        for by in field(v, "approvers")?
            .as_array()
            .filter(|a| a.len() <= 128)
            .ok_or("invalid action approvers")?
        {
            if !approvers.insert(text(by)?) {
                return Err("duplicate action approver");
            }
        }
        let mut grants = HashMap::new();
        for (id, g) in object(field(v, "grants")?, &[], MAX_GRANTS)? {
            grants.insert(id.clone(), Grant::parse(g, &approvers)?);
        }
        Ok(Self(Arc::new(Rules {
            raw: v.clone(),
            grants,
            approvers,
        })))
    }

    pub(crate) fn to_json(&self) -> Json {
        self.0.raw.clone()
    }

    pub(crate) fn requires_approver(&self) -> bool {
        !self.0.approvers.is_empty()
    }

    pub(crate) fn prepare(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        now: u64,
        tasks: Option<&crate::task::TaskPolicy>,
    ) -> Result<Option<Ticket>> {
        if has_method_override(req) {
            return Err("action_input_denied");
        }
        if matches!(req.method, "GET" | "HEAD" | "OPTIONS") {
            return Ok(None);
        }
        if req
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        {
            return Err("action_input_denied");
        }
        let id = header(req, "X-FoF-Action")?;
        let grant = self.0.grants.get(id).ok_or("action_unknown")?;
        grant.check(ctx, req, now)?;
        if !self.0.approvers.is_empty() && grant.approved_by.is_none() {
            return Err("action_approval_required");
        }
        let task = ctx.jwt_claims.as_ref().and_then(|c| c.task_id.as_deref());
        match (tasks, grant.task.as_deref(), task) {
            (None, None, None) => (),
            (Some(policy), Some(expected), Some(actual))
                if actual == expected
                    && policy.independent_of(actual, grant.approved_by.as_deref()) => {}
            _ => return Err("action_task_mismatch"),
        }
        Ok(Some(Ticket {
            policy: self.clone(),
            id: id.into(),
            expires: grant.expires,
        }))
    }
}

pub(crate) struct Ticket {
    policy: ActionPolicy,
    id: String,
    expires: u64,
}

/// Never evict live spends on policy reload, capacity pressure or a client retry.
#[derive(Default)]
pub(crate) struct Ledger(HashMap<String, u64>);

impl Ledger {
    pub(crate) fn check_unused(&self, ticket: &Ticket) -> Result<()> {
        if self.0.contains_key(&ticket.id) {
            return Err("action_already_used");
        }
        Ok(())
    }

    pub(crate) fn consume(
        &mut self,
        ticket: Ticket,
        current: Option<&ActionPolicy>,
        now: u64,
    ) -> Result<()> {
        if !current.is_some_and(|p| Arc::ptr_eq(&p.0, &ticket.policy.0)) {
            return Err("action_policy_changed");
        }
        if now >= ticket.expires {
            return Err("action_expired");
        }
        if self.0.len() >= MAX_SPENT {
            self.0.retain(|_, expires| *expires > now);
        }
        self.check_unused(&ticket)?;
        if self.0.len() >= MAX_SPENT {
            return Err("action_capacity");
        }
        self.0.insert(ticket.id, ticket.expires);
        Ok(())
    }
}

impl Ticket {
    pub(crate) fn shared(&self, plan: &mut crate::shared::Plan) {
        plan.expire(self.expires);
        plan.charge(&["action", &self.id], 0, 1, 1, 0, true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_spends_survive_capacity_pressure_and_stale_tickets_fail_closed() {
        let policy = || {
            ActionPolicy::parse(
                &parse_json(
                    r#"{"approvers":[],"grants":{"id":{
            "principal_id":"alice","scope":"north","method":"DELETE","path":"/jobs/5",
            "version":"v1","expires_at":20}}}"#,
                )
                .unwrap(),
            )
            .unwrap()
        };
        let original = policy();
        let ticket = || Ticket {
            policy: original.clone(),
            id: "id".into(),
            expires: 20,
        };
        let mut ledger = Ledger::default();
        for i in 0..MAX_SPENT {
            ledger.0.insert(format!("used-{i}"), 10);
        }
        assert_eq!(
            ledger.consume(ticket(), Some(&original), 9),
            Err("action_capacity")
        );
        assert_eq!(
            ledger.consume(ticket(), Some(&policy()), 10),
            Err("action_policy_changed")
        );
        assert_eq!(
            ledger.consume(ticket(), None, 10),
            Err("action_policy_changed")
        );
        assert_eq!(ledger.consume(ticket(), Some(&original), 10), Ok(()));
        assert_eq!(
            ledger.consume(ticket(), Some(&original), 11),
            Err("action_already_used")
        );
        assert_eq!(
            ledger.consume(ticket(), Some(&original), 20),
            Err("action_expired")
        );
    }
}
