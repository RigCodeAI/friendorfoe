//! Task-only authorization. The policy provisions grants, a verified JWT
//! selects one, and the engine owns the usage ledger across token refreshes.
use crate::engine::{RequestContext, RequestView};
use crate::json::JsonValue as Json;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Weak};

type Names = HashSet<String>;
type Decision<T> = Result<T, &'static str>;

#[derive(Debug)]
struct Operation {
    reserve_bytes: u64,
    reserve_records: u64,
    method: String,
    path: String,
    query_ids: Names,
    body_ids: Names,
    response_id: Option<String>,
    requires: Names,
}

#[derive(Debug)]
struct Grant {
    principal: String,
    scope: String,
    expires: u64,
    operations: Names,
    resources: Names,
    operation_resources: HashMap<String, Names>,
    delegates: Names,
    parent: Option<String>,
    limits: Counts,
}

#[derive(Debug, Default, Clone, Copy)]
struct Counts {
    calls: u64,
    mutations: u64,
    records: u64,
    bytes: u64,
}

#[derive(Debug)]
struct Rules {
    raw: Json,
    digest: String,
    operations: HashMap<String, Operation>,
    grants: HashMap<String, Grant>,
}

/// Immutable, validated rules. Enabling this section requires a grant on
/// every request handled by the engine.
#[derive(Clone)]
pub struct TaskPolicy(Arc<Rules>);

impl std::fmt::Debug for TaskPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskPolicy")
            .field("grants", &self.0.grants.len())
            .finish_non_exhaustive()
    }
}

fn object<'a>(value: &'a Json, allowed: &[&str], max: usize) -> Decision<&'a [(String, Json)]> {
    let fields = value.as_object().ok_or("expected task object")?;
    let mut seen = HashSet::new();
    if fields.is_empty()
        || fields.len() > max
        || fields.iter().any(|(k, _)| {
            !valid(k) || !seen.insert(k) || (!allowed.is_empty() && !allowed.contains(&k.as_str()))
        })
    {
        return Err("invalid, duplicate or unknown task field");
    }
    Ok(fields)
}

fn valid(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.trim() == s && !s.chars().any(char::is_control)
}

fn string(v: &Json) -> Decision<String> {
    v.as_str()
        .filter(|s| valid(s))
        .map(str::to_owned)
        .ok_or("invalid task string")
}

fn field<'a>(v: &'a Json, k: &str) -> Decision<&'a Json> {
    v.get(k).ok_or("missing required task field")
}

fn names(v: &Json, k: &str, max: usize) -> Decision<Names> {
    let Some(list) = v.get(k) else {
        return Ok(Names::new());
    };
    let mut set = Names::new();
    for item in list
        .as_array()
        .filter(|a| a.len() <= max)
        .ok_or("invalid task list")?
    {
        if !set.insert(string(item)?) {
            return Err("duplicate task entry");
        }
    }
    Ok(set)
}

fn number(v: &Json, k: &str) -> Decision<u64> {
    field(v, k)?
        .as_f64()
        .filter(|n| (0.0..9_007_199_254_740_992.0).contains(n) && n.fract() == 0.0)
        .map(|n| n as u64)
        .ok_or("invalid task limit or expiry")
}

fn literal(s: &str) -> bool {
    !s.is_empty()
        && !matches!(s, "." | "..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b))
}

impl Operation {
    fn parse(v: &Json) -> Decision<Self> {
        object(
            v,
            &[
                "method",
                "path",
                "query_ids",
                "body_ids",
                "response_id",
                "requires",
                "reserve_bytes",
                "reserve_records",
            ],
            8,
        )?;
        let optional = |k| {
            if v.get(k).is_some() {
                number(v, k)
            } else {
                Ok(0)
            }
        };
        let op = Self {
            reserve_bytes: optional("reserve_bytes")?,
            reserve_records: optional("reserve_records")?,
            method: string(field(v, "method")?)?,
            path: string(field(v, "path")?)?,
            query_ids: names(v, "query_ids", 16)?,
            body_ids: names(v, "body_ids", 16)?,
            response_id: v.get("response_id").map(string).transpose()?,
            requires: names(v, "requires", 64)?,
        };
        if op.response_id.is_none() && (op.reserve_bytes > 0 || op.reserve_records > 0) {
            return Err("task reservations require response_id");
        }
        if !matches!(
            op.method.as_str(),
            "GET" | "HEAD" | "POST" | "PATCH" | "PUT" | "DELETE"
        ) || !op.path.starts_with('/')
            || !op.path[1..].split('/').all(|s| s == "{id}" || literal(s))
            || !op.query_ids.iter().all(|s| literal(s))
            || !op
                .body_ids
                .iter()
                .chain(&op.response_id)
                .all(|s| s.split('.').all(literal))
        {
            return Err("invalid task method, route or selector");
        }
        Ok(op)
    }

    fn matches(&self, req: &RequestView<'_>) -> bool {
        if self.method != req.method {
            return false;
        }
        let mut parts = req.path.split('/');
        self.path.split('/').all(|s| {
            parts
                .next()
                .is_some_and(|p| if s == "{id}" { literal(p) } else { p == s })
        }) && parts.next().is_none()
    }

    fn check_ids(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        allows: &impl Fn(&str) -> bool,
    ) -> Decision<()> {
        for (s, p) in self.path.split('/').zip(req.path.split('/')) {
            if s == "{id}" && !allows(p) {
                return Err("task_resource_denied");
            }
        }
        let mut seen = HashSet::new();
        for (k, v) in req.query_params {
            if !self.query_ids.contains(k) || !allows(v) {
                return Err("task_resource_denied");
            }
            seen.insert(k);
        }
        if seen.len() != self.query_ids.len() || (self.body_ids.is_empty() && !req.body.is_empty())
        {
            return Err("task_input_denied");
        }
        for path in &self.body_ids {
            let json = ctx.body_json.as_ref().ok_or("task_input_denied")?;
            if count_ids(json, path, allows).unwrap_or(0) == 0 {
                return Err("task_resource_denied");
            }
        }
        Ok(())
    }
}

// Every branch must reach a string ID. Empty response collections cost
// zero records. Repeated records are charged each time they are returned.
fn count_ids(v: &Json, path: &str, allows: &impl Fn(&str) -> bool) -> Option<u64> {
    if path.is_empty() {
        return allows(v.as_str()?).then_some(1);
    }
    if let Json::Array(items) = v {
        return items.iter().try_fold(0u64, |n, item| {
            n.checked_add(count_ids(item, path, allows)?)
        });
    }
    let (key, rest) = path.split_once('.').unwrap_or((path, ""));
    let mut values = v
        .as_object()?
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(key));
    let (name, value) = values.next()?;
    if name != key || values.next().is_some() {
        return None;
    }
    count_ids(value, rest, allows)
}

impl Grant {
    fn parse(v: &Json) -> Decision<Self> {
        object(
            v,
            &[
                "principal_id",
                "scope",
                "expires_at",
                "operations",
                "resource_ids",
                "operation_resources",
                "delegate_to",
                "parent_task_id",
                "max_calls",
                "max_mutations",
                "max_records",
                "max_bytes",
            ],
            12,
        )?;
        let mut operation_resources = HashMap::new();
        if let Some(map) = v.get("operation_resources") {
            for (name, _) in object(map, &[], 64)? {
                operation_resources.insert(name.clone(), names(map, name, 1024)?);
            }
        }
        let grant = Self {
            principal: string(field(v, "principal_id")?)?,
            scope: string(field(v, "scope")?)?,
            expires: number(v, "expires_at")?,
            operations: names(v, "operations", 64)?,
            resources: names(v, "resource_ids", 1024)?,
            operation_resources,
            delegates: names(v, "delegate_to", 64)?,
            parent: v.get("parent_task_id").map(string).transpose()?,
            limits: Counts {
                calls: number(v, "max_calls")?,
                mutations: number(v, "max_mutations")?,
                records: number(v, "max_records")?,
                bytes: number(v, "max_bytes")?,
            },
        };
        if grant.operations.is_empty()
            || grant.resources.is_empty()
            || grant.expires == 0
            || grant.limits.calls == 0
        {
            return Err("empty task grant");
        }
        Ok(grant)
    }

    fn permits(&self, child: &Grant) -> bool {
        self.delegates.contains(&child.principal)
            && child.scope == self.scope
            && child.expires <= self.expires
            && child.operations.is_subset(&self.operations)
            && child.resources.is_subset(&self.resources)
            && child.delegates.is_subset(&self.delegates)
            && child.limits.calls <= self.limits.calls
            && child.limits.mutations <= self.limits.mutations
            && child.limits.records <= self.limits.records
            && child.limits.bytes <= self.limits.bytes
    }
}

impl TaskPolicy {
    pub(crate) fn parse(root: &Json) -> Result<Option<Self>, String> {
        let mut sections = root
            .as_object()
            .unwrap_or_default()
            .iter()
            .filter(|(k, _)| k == "task_authorization");
        let Some((_, raw)) = sections.next() else {
            return Ok(None);
        };
        if sections.next().is_some() {
            return Err("duplicate task_authorization".into());
        }
        object(raw, &["operations", "grants"], 2)?;
        let mut operations = HashMap::new();
        for (name, v) in object(field(raw, "operations")?, &[], 64)? {
            operations.insert(name.clone(), Operation::parse(v)?);
        }
        let mut reachable = Names::new();
        while reachable.len() < operations.len() {
            let before = reachable.len();
            for (name, op) in &operations {
                if op.requires.is_subset(&reachable) {
                    reachable.insert(name.clone());
                }
            }
            if before == reachable.len() {
                return Err("cyclic or unknown task prerequisite".into());
            }
        }
        let mut grants = HashMap::new();
        for (id, v) in object(field(raw, "grants")?, &[], 1024)? {
            let grant = Grant::parse(v)?;
            if !grant.operations.iter().all(|op| {
                operations.get(op).is_some_and(|o| {
                    o.requires.is_subset(&grant.operations)
                        && o.reserve_bytes <= grant.limits.bytes
                        && o.reserve_records <= grant.limits.records
                })
            }) {
                return Err("unknown or unreachable task operation".into());
            }
            for (name, ids) in &grant.operation_resources {
                if !grant.operations.contains(name)
                    || ids.is_empty()
                    || !ids.is_subset(&grant.resources)
                {
                    return Err("invalid task operation resources".into());
                }
                let op = &operations[name];
                let read = matches!(op.method.as_str(), "GET" | "HEAD");
                if !op.path.split('/').any(|part| part == "{id}")
                    && op.body_ids.is_empty()
                    && op.query_ids.is_empty()
                    && !(read && op.response_id.is_some())
                {
                    return Err("task operation needs a resource selector".into());
                }
            }
            grants.insert(id.clone(), grant);
        }
        for grant in grants.values() {
            let mut current = grant;
            let mut depth = 1;
            while let Some(id) = &current.parent {
                let parent = grants.get(id).ok_or("missing parent task")?;
                depth += 1;
                // An omitted child restriction inherits every ancestor's limit.
                // Explicit child lists may only narrow it, including across gaps.
                let widens = grant.operation_resources.iter().any(|(name, ids)| {
                    parent
                        .operation_resources
                        .get(name)
                        .is_some_and(|allowed| !ids.is_subset(allowed))
                });
                if depth > 8 || !parent.permits(current) || widens {
                    return Err("invalid task delegation".into());
                }
                current = parent;
            }
        }
        Ok(Some(Self(Arc::new(Rules {
            raw: raw.clone(),
            digest: crate::sha256::sha256_hex(crate::policy::canonical_json_string(raw).as_bytes()),
            operations,
            grants,
        }))))
    }

    pub(crate) fn to_json(&self) -> Json {
        self.0.raw.clone()
    }
}

#[derive(Clone)]
pub(crate) struct Ticket {
    rules: Weak<Rules>,
    id: String,
    operation: String,
    exp: u64,
}

impl std::fmt::Debug for Ticket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TaskTicket")
    }
}

#[derive(Default)]
struct Usage {
    reserved_bytes: crate::reservation::Counter,
    reserved_records: crate::reservation::Counter,
    counts: Counts,
    completed: Names,
}

#[derive(Default)]
pub(crate) struct Ledger {
    accounts: HashMap<String, [Usage; 2]>,
    digest: String,
    rules: Weak<Rules>,
}

impl Rules {
    fn permits_resource(&self, task: &str, operation: &str, resource: &str) -> bool {
        self.grants[task].resources.contains(resource)
            && self.chain(task).all(|(_, g)| {
                g.operation_resources
                    .get(operation)
                    .is_none_or(|ids| ids.contains(resource))
            })
    }

    // Parent chains are validated and bounded when the bundle is loaded.
    fn chain<'a>(&'a self, id: &'a str) -> impl Iterator<Item = (&'a str, &'a Grant)> {
        std::iter::successors(Some(id), |key| self.grants[*key].parent.as_deref())
            .map(|key| (key, &self.grants[key]))
    }
}

impl Ledger {
    fn sync(&mut self, rules: &Arc<Rules>) {
        if self.rules.ptr_eq(&Arc::downgrade(rules)) {
            return;
        }
        // Retain spent amounts for surviving IDs. A changed operation must
        // earn its workflow credit again.
        let unchanged = self.digest == rules.digest;
        self.digest.clone_from(&rules.digest);
        self.accounts.retain(|id, usages| {
            if !unchanged {
                for u in usages {
                    u.completed.clear()
                }
            }
            rules.grants.contains_key(id)
        });
        self.rules = Arc::downgrade(rules);
    }

    pub(crate) fn admit(
        &mut self,
        policy: &TaskPolicy,
        ticket: &Ticket,
        enforcing: bool,
        now: u64,
        holds: &mut crate::reservation::Holds,
    ) -> Decision<()> {
        let rules = &policy.0;
        let id = &ticket.id;
        let op = &rules.operations[&ticket.operation];
        if now >= rules.grants[id].expires.min(ticket.exp) {
            return Err("task_expired");
        }
        self.sync(rules);
        let mode = usize::from(enforcing);
        let mutation = u64::from(!matches!(op.method.as_str(), "GET" | "HEAD"));
        for (key, g) in rules.chain(id) {
            let usage = &self.accounts.entry(key.to_owned()).or_default()[mode];
            if !op.requires.is_subset(&usage.completed) {
                return Err("task_prerequisite_missing");
            }
            for (used, pending, ask, limit, reason) in [
                (
                    usage.counts.bytes,
                    usage.reserved_bytes.pending(),
                    op.reserve_bytes,
                    g.limits.bytes,
                    "task_bytes_exceeded",
                ),
                (
                    usage.counts.records,
                    usage.reserved_records.pending(),
                    op.reserve_records,
                    g.limits.records,
                    "task_records_exceeded",
                ),
            ] {
                if ask > 0 {
                    let remaining = limit.saturating_sub(used);
                    if ask > remaining {
                        return Err(reason);
                    }
                    if ask > remaining.saturating_sub(pending) {
                        return Err("task_budget_busy");
                    }
                }
            }
            if usage.counts.calls >= g.limits.calls {
                return Err("task_calls_exceeded");
            }
            if mutation > 0 && usage.counts.mutations >= g.limits.mutations {
                return Err("task_mutations_exceeded");
            }
        }
        for (key, _) in rules.chain(id) {
            let usage = &mut self.accounts.get_mut(key).unwrap()[mode];
            usage
                .reserved_bytes
                .reserve(op.reserve_bytes, &mut holds.tasks);
            usage
                .reserved_records
                .reserve(op.reserve_records, &mut holds.tasks);
            let c = &mut usage.counts;
            c.calls += 1;
            c.mutations += mutation;
        }
        Ok(())
    }

    pub(crate) fn check_response(
        &self,
        policy: &TaskPolicy,
        ticket: &Ticket,
        enforcing: bool,
        records: u64,
        bytes: u64,
    ) -> Decision<()> {
        let rules = &policy.0;
        for (key, g) in rules.chain(&ticket.id) {
            let usage =
                &self.accounts.get(key).ok_or("task_policy_changed")?[usize::from(enforcing)];
            let c = &usage.counts;
            if records
                > g.limits
                    .records
                    .saturating_sub(c.records)
                    .saturating_sub(usage.reserved_records.pending())
            {
                return Err("task_records_exceeded");
            }
            if bytes
                > g.limits
                    .bytes
                    .saturating_sub(c.bytes)
                    .saturating_sub(usage.reserved_bytes.pending())
            {
                return Err("task_bytes_exceeded");
            }
        }
        Ok(())
    }

    // Called under the same lock after both task and rolling budgets pass.
    pub(crate) fn commit(
        &mut self,
        policy: &TaskPolicy,
        ticket: &Ticket,
        enforcing: bool,
        records: u64,
        bytes: u64,
    ) {
        for (key, _) in policy.0.chain(&ticket.id) {
            let usage = &mut self.accounts.get_mut(key).unwrap()[usize::from(enforcing)];
            usage.counts.records += records;
            usage.counts.bytes += bytes;
            usage.completed.insert(ticket.operation.clone());
        }
    }
}

impl TaskPolicy {
    // The worker and every principal in its delegation chain are participants.
    pub(crate) fn independent_of(&self, id: &str, approver: Option<&str>) -> bool {
        self.0.grants.contains_key(id)
            && self
                .0
                .chain(id)
                .all(|(_, g)| Some(g.principal.as_str()) != approver)
    }

    pub(crate) fn prepare(&self, ctx: &RequestContext, req: &RequestView<'_>) -> Decision<Ticket> {
        let rules = &self.0;
        let claims = ctx.jwt_claims.as_ref().ok_or("task_token_required")?;
        let principal = ctx.principal.as_ref().ok_or("task_token_required")?;
        let id = claims.task_id.as_deref().ok_or("task_token_required")?;
        let exp = claims.exp.ok_or("task_token_required")?;
        let grant = rules.grants.get(id).ok_or("task_unknown")?;
        if claims.sub != grant.principal
            || principal.principal_id != grant.principal
            || claims.principal_scope != grant.scope
            || principal.scope != grant.scope
        {
            return Err("task_identity_mismatch");
        }

        let mut matches = rules.operations.iter().filter(|(_, o)| o.matches(req));
        let (name, op) = matches.next().ok_or("task_operation_denied")?;
        if matches.next().is_some() || !grant.operations.contains(name) {
            return Err("task_operation_denied");
        }
        if req
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .count()
            != 1
            || std::str::from_utf8(req.body).is_err()
        {
            return Err("task_input_denied");
        }
        op.check_ids(ctx, req, &|resource| {
            rules.permits_resource(id, name, resource) && claims.allows_resource(resource)
        })?;
        Ok(Ticket {
            rules: Arc::downgrade(rules),
            id: id.into(),
            operation: name.clone(),
            exp,
        })
    }

    pub(crate) fn response_records(
        &self,
        ticket: &Ticket,
        ctx: &RequestContext,
        now: u64,
        json: Option<&Json>,
        bytes: u64,
    ) -> Decision<u64> {
        let rules = &self.0;
        if !ticket.rules.ptr_eq(&Arc::downgrade(rules)) {
            return Err("task_policy_changed");
        }
        let grant = &rules.grants[&ticket.id];
        if now >= grant.expires.min(ticket.exp) {
            return Err("task_expired");
        }

        let claims = ctx.jwt_claims.as_ref().ok_or("task_token_required")?;
        let op = &rules.operations[&ticket.operation];
        let records = match (&op.response_id, bytes) {
            (None, 0) => 0,
            (Some(path), _) => json
                .and_then(|v| {
                    count_ids(v, path, &|id| {
                        rules.permits_resource(&ticket.id, &ticket.operation, id)
                            && claims.allows_resource(id)
                    })
                })
                .ok_or("task_response_denied")?,
            _ => return Err("task_response_denied"),
        };
        Ok(records)
    }
}
impl TaskPolicy {
    pub(crate) fn shared(
        &self,
        plan: &mut crate::shared::Plan,
        ticket: &Ticket,
        bytes: u64,
        records: Option<u64>,
    ) {
        let rules = &self.0;
        let op = &rules.operations[&ticket.operation];
        plan.expire(ticket.exp);
        for (id, grant) in rules.chain(&ticket.id) {
            plan.expire(grant.expires);
            let limits = grant.limits;
            plan.charge(&["task", id, "calls"], 0, limits.calls, 1, 0, true);
            if !matches!(op.method.as_str(), "GET" | "HEAD") {
                plan.charge(&["task", id, "mutations"], 0, limits.mutations, 1, 0, true);
            }
            plan.charge(
                &["task", id, "records"],
                0,
                limits.records,
                records.unwrap_or(op.reserve_records),
                0,
                false,
            );
            plan.charge(
                &["task", id, "bytes"],
                0,
                limits.bytes,
                if records.is_some() {
                    bytes
                } else {
                    op.reserve_bytes
                },
                0,
                false,
            );
        }
    }
}
