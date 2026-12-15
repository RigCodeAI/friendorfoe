//! First-request structural invariants and the response egress gate.
//!
//! All principals, resource scopes, canary markers, command routes, and sensitive
//! egress tokens are driven dynamically by `crate::policy::PolicyConfig`.

mod command;
mod egress;
mod payload;
mod sql;

pub use command::{matches_cmdi, matches_universal_cmdi};
pub use payload::matches_xss;
pub use sql::matches_sqli;

use crate::json::JsonValue;
use crate::policy::{PolicyConfig, PolicyPrincipal};
pub use egress::check_egress_gate_with_policy;
pub(crate) use egress::{inspect_egress, ResponseBody};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Action {
    /// Let the request through.
    Allow,
    /// Hand the caller to a decoy instead of the real service.
    Divert,
    /// Refuse the request outright.
    Deny,
}

impl Action {
    pub fn as_str(&self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Divert => "shunt_twin",
            Action::Deny => "deny_403",
        }
    }

    /// Parse a wire label. Anything unrecognised diverts, the cautious default.
    pub fn from_str_or_divert(s: &str) -> Self {
        match s {
            "allow" => Action::Allow,
            "deny_403" => Action::Deny,
            _ => Action::Divert,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct InvariantResult {
    pub allowed: bool,
    pub cwe: Option<String>,
    pub reason: Option<String>,
    pub score_delta: i32,
    pub action: Action,
}

impl InvariantResult {
    pub fn allow() -> Self {
        Self {
            allowed: true,
            cwe: None,
            reason: None,
            score_delta: 0,
            action: Action::Allow,
        }
    }

    pub fn deny(cwe: &str, reason: &str, score_delta: i32, action: Action) -> Self {
        Self {
            allowed: false,
            cwe: Some(cwe.to_string()),
            reason: Some(reason.to_string()),
            score_delta,
            action,
        }
    }
}

pub fn get_header_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

// Match the original and at most two additional percent-decoding layers.
// Query and form parsing already handle plus signs. Never rewrite JSON pluses.
fn decoded_match(text: &str, check: impl Fn(&str) -> bool) -> bool {
    if check(text) {
        return true;
    }
    if !text.contains('%') {
        return false;
    }
    let once = percent_decode(text);
    if once == text {
        return false;
    }
    if check(&once) {
        return true;
    }
    if !once.contains('%') {
        return false;
    }
    let twice = percent_decode(&once);
    twice != once && check(&twice)
}

pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn form_url_decode(input: &str) -> String {
    let replaced = input.replace('+', " ");
    percent_decode(&replaced)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn contains_canary_token_with_policy(policy: &PolicyConfig, text: &str) -> bool {
    if policy.contains_canary_raw(text) {
        return true;
    }
    let decoded = percent_decode(text);
    decoded != text && policy.contains_canary_raw(&decoded)
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn skip_ws_bytes(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    idx
}

fn matches_traversal_or_null_single(text: &str) -> bool {
    if text.as_bytes().contains(&0) {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    // Repeated dot segments interspersed with redundant separators.
    // One relative segment or a normal double slash is insufficient.
    let mut dots = 0;
    let mut redundant = false;
    if lower.contains("/./") || lower.contains("\\.\\") {
        for part in lower.split(['/', '\\']) {
            match part {
                "." => dots += 1,
                "" if dots > 0 => redundant = true,
                _ => {
                    dots = 0;
                    redundant = false;
                }
            }
            if dots >= 4 && redundant {
                return true;
            }
        }
    }
    lower.contains("%00")
        || lower.contains("%2500")
        || lower.contains("../")
        || lower.contains("..\\")
        || lower.contains("/..")
        || lower.contains("\\..")
        || lower.contains("....//")
        || lower.contains("%2e%2e")
        || lower.contains("..%2f")
        || lower.contains("..%5c")
}

/// Well-known sensitive files requested directly, with no `../` needed.
const SENSITIVE_FILES: [&str; 8] = [
    "/etc/passwd",
    "/etc/shadow",
    "/proc/self/",
    "boot.ini",
    "win.ini",
    "web-inf/web.xml",
    "file:/",
    "0x2e0x2e",
];

fn matches_sensitive_file_single(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let normalized = if lower.contains('\\') {
        lower.replace('\\', "/")
    } else {
        lower
    };
    let path = normalized.split(['?', '#']).next().unwrap_or_default();
    SENSITIVE_FILES
        .iter()
        .any(|needle| normalized.contains(needle))
        || path.ends_with("/global.asa")
        || path.ends_with("/windows/system32/drivers/etc/hosts")
}

/// A direct reference to a well-known sensitive file (`/etc/passwd`,
/// `c:/boot.ini`, `file:/…`), raw or percent-encoded up to twice.
pub fn matches_sensitive_file(text: &str) -> bool {
    decoded_match(text, matches_sensitive_file_single)
}

pub fn matches_traversal_or_null_byte(text: &str) -> bool {
    decoded_match(text, matches_traversal_or_null_single)
}

/// Evaluate the structural invariants on an incoming request using `PolicyConfig`.
pub fn check_request_invariants_with_policy(
    policy: &PolicyConfig,
    method: &str,
    path: &str,
    query_params: &[(String, String)],
    body_json: Option<&JsonValue>,
    _headers: &[(String, String)],
    principal: Option<&PolicyPrincipal>,
) -> InvariantResult {
    let norm_path = percent_decode(path);
    let raw_text_fields = policy.raw_text_fields_for(&norm_path);
    let mut body_strings = Vec::new();
    let mut syntax_body_strings = Vec::new();
    if let Some(body) = body_json {
        collect_strings(body, &mut body_strings);
        if let Some(exempt) = raw_text_fields {
            collect_syntax_check_strings(body, exempt, &mut syntax_body_strings);
        }
    }
    let req = InvariantInput {
        policy,
        method,
        path,
        norm_path: &norm_path,
        query_params,
        body_json,
        principal,
        raw_text_fields,
        body_strings: &body_strings,
        syntax_body_strings: if raw_text_fields.is_some() {
            &syntax_body_strings
        } else {
            &body_strings
        },
    };

    // Order is part of the contract: the first failing check names the finding.
    const CHECKS: [fn(&InvariantInput<'_>) -> Option<InvariantResult>; 9] = [
        check_canary_trip,
        check_traversal,
        check_restricted_prefix,
        check_resource_scope,
        check_command_injection,
        check_sql_injection,
        check_sensitive_file,
        check_mass_assignment,
        payload::inspect,
    ];
    CHECKS
        .iter()
        .find_map(|check| check(&req))
        .unwrap_or_else(InvariantResult::allow)
}

/// Everything the request invariant checks read, gathered once per request.
struct InvariantInput<'a> {
    policy: &'a PolicyConfig,
    method: &'a str,
    path: &'a str,
    norm_path: &'a str,
    query_params: &'a [(String, String)],
    body_json: Option<&'a JsonValue>,
    principal: Option<&'a PolicyPrincipal>,
    raw_text_fields: Option<&'a [String]>,
    /// Every string value in the JSON body.
    body_strings: &'a [&'a str],
    /// Body string values minus the fields the policy declares as raw text.
    syntax_body_strings: &'a [&'a str],
}

/// Canary marker tripwire across path, query, and JSON body.
fn check_canary_trip(req: &InvariantInput<'_>) -> Option<InvariantResult> {
    let hit = |s: &str| contains_canary_token_with_policy(req.policy, s);
    let tripped = hit(req.path)
        || req.query_params.iter().any(|(k, v)| hit(k) || hit(v))
        || req.body_strings.iter().any(|s| hit(s));
    tripped.then(|| InvariantResult::deny("CWE-200", "canary_trip", 100, Action::Divert))
}

/// CWE-22 / CWE-158 path traversal and poison null byte (handles double encoding).
fn check_traversal(req: &InvariantInput<'_>) -> Option<InvariantResult> {
    let found = matches_traversal_or_null_byte(req.path)
        || req
            .query_params
            .iter()
            .any(|(_, v)| matches_traversal_or_null_byte(v))
        || req
            .body_strings
            .iter()
            .any(|s| matches_traversal_or_null_byte(s));
    found
        .then(|| InvariantResult::deny("CWE-22", "path_traversal_or_null_byte", 80, Action::Divert))
}

/// CWE-548 / CWE-200 policy-declared restricted path prefixes (e.g. /ftp, /metrics,
/// /.git). Unauthenticated access is diverted so recon tools receive decoys.
fn check_restricted_prefix(req: &InvariantInput<'_>) -> Option<InvariantResult> {
    (req.principal.is_none() && req.policy.is_restricted_prefix(req.norm_path))
        .then(|| InvariantResult::deny("CWE-548", "restricted_prefix_access", 80, Action::Divert))
}

/// Follow only named object fields. Arrays consume no path component, so
/// the same selector works for a single record, a batch, or a list of IDs.
/// Visit every matching key, including duplicates. No per-item allocation.
fn any_scoped_value(
    value: &JsonValue,
    path: Option<&str>,
    foreign: &impl Fn(&str) -> bool,
) -> bool {
    match (value, path) {
        (JsonValue::Array(items), _) => items.iter().any(|v| any_scoped_value(v, path, foreign)),
        (JsonValue::Object(fields), Some(path)) => {
            let (name, rest) = path
                .split_once('.')
                .map_or((path, None), |(head, tail)| (head, Some(tail)));
            fields
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case(name) && any_scoped_value(v, rest, foreign))
        }
        (JsonValue::String(s), None) => foreign(s),
        _ => false,
    }
}

/// CWE-732 scope check on `GET <scope_route_prefix>{id}<scope_route_suffix>`,
/// and, on any method, on the query and body fields the policy names in
/// `scope_resource_fields`, `scope_value_fields` and the two JSON path maps.
fn check_resource_scope(req: &InvariantInput<'_>) -> Option<InvariantResult> {
    let deny = || InvariantResult::deny("CWE-732", "resource_scope_violation", 40, Action::Deny);
    let foreign_resource =
        |resource_id: &str| match (req.principal, req.policy.resource_scope(resource_id)) {
            (None, _) => true,
            (Some(p), Some(target_scope)) => p.scope != target_scope,
            (Some(_), None) => false,
        };
    if req.method.eq_ignore_ascii_case("GET")
        && req
            .policy
            .extract_scoped_resource(req.norm_path)
            .is_some_and(|id| foreign_resource(&id))
    {
        return Some(deny());
    }

    let foreign_scope = |scope: &str| req.principal.is_none_or(|p| p.scope != scope);
    let policy = req.policy;
    let check_paths = req.body_json.is_some()
        && (!policy.scope_resource_paths.is_empty() || !policy.scope_value_paths.is_empty());
    if !check_paths
        && policy.required_scope_query.is_empty()
        && policy.scope_resource_fields.is_empty()
        && policy.scope_value_fields.is_empty()
    {
        return None;
    }
    let route = PolicyConfig::canonicalize_route_path(req.norm_path).to_ascii_lowercase();
    if let Some(keys) = policy.required_scope_query.get(&route) {
        for key in keys {
            let mut matching = req
                .query_params
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case(key));
            let Some((name, value)) = matching.next() else {
                return Some(deny());
            };
            if name != key
                || matching.next().is_some()
                || value.trim().is_empty()
                || foreign_scope(value)
            {
                return Some(deny());
            }
        }
    }
    if let Some(body) = req.body_json.filter(|_| check_paths) {
        let resources = policy.scope_resource_paths.get(&route);
        let scopes = policy.scope_value_paths.get(&route);
        if resources
            .into_iter()
            .flatten()
            .any(|p| any_scoped_value(body, Some(p), &foreign_resource))
            || scopes
                .into_iter()
                .flatten()
                .any(|p| any_scoped_value(body, Some(p), &foreign_scope))
        {
            return Some(deny());
        }
    }
    let (resource_fields, scope_fields) = policy.scoped_fields_on_route(&route);
    if resource_fields.is_empty() && scope_fields.is_empty() {
        return None;
    }
    let named = |fields: &[String], key: &str| fields.iter().any(|f| f.eq_ignore_ascii_case(key));
    let body = req
        .body_json
        .and_then(JsonValue::as_object)
        .unwrap_or_default();
    let values = req
        .query_params
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .chain(
            body.iter()
                .filter_map(|(k, v)| v.as_str().map(|v| (k.as_str(), v))),
        );
    for (key, value) in values {
        if (named(resource_fields, key) && foreign_resource(value))
            || (named(scope_fields, key) && foreign_scope(value))
        {
            return Some(deny());
        }
    }
    None
}

/// CWE-78 OS command injection on configured command routes, any `target`
/// parameter, and the universal patterns everywhere else.
fn check_command_injection(req: &InvariantInput<'_>) -> Option<InvariantResult> {
    let injection = || InvariantResult::deny("CWE-78", "command_injection", 80, Action::Divert);
    let universal =
        || InvariantResult::deny("CWE-78", "cmdi_universal_invariant", 80, Action::Divert);

    if req.policy.is_command_route(req.norm_path) {
        let found = req.query_params.iter().any(|(_, v)| matches_cmdi(v))
            || req.syntax_body_strings.iter().any(|s| matches_cmdi(s));
        return found.then(injection);
    }
    for (k, v) in req.query_params {
        if k == "target" && matches_cmdi(v) {
            return Some(injection());
        }
        if matches_universal_cmdi(v) {
            return Some(universal());
        }
    }
    if body_target_has_cmdi(req) {
        return Some(injection());
    }
    req.syntax_body_strings
        .iter()
        .any(|s| matches_universal_cmdi(s))
        .then(universal)
}

/// Whether the body's top-level `target` value carries shell metacharacters,
/// unless the policy declares `target` as a raw-text string field.
fn body_target_has_cmdi(req: &InvariantInput<'_>) -> bool {
    let Some(target_val) = req.body_json.and_then(|body| body.get("target")) else {
        return false;
    };
    let exempt_raw = matches!(target_val, JsonValue::String(_))
        && req
            .raw_text_fields
            .map(|fields| fields.iter().any(|f| f.eq_ignore_ascii_case("target")))
            .unwrap_or(false);
    if exempt_raw {
        return false;
    }
    let mut target_strs = Vec::new();
    target_val.collect_strings(&mut target_strs);
    target_strs.iter().any(|s| matches_cmdi(s))
}

/// CWE-89 SQLi and encoded-exfil guard across query and non-exempt body strings.
fn check_sql_injection(req: &InvariantInput<'_>) -> Option<InvariantResult> {
    let found = req.query_params.iter().any(|(_, v)| matches_sqli(v))
        || req.syntax_body_strings.iter().any(|s| matches_sqli(s));
    found.then(|| InvariantResult::deny("CWE-89", "sql_injection", 80, Action::Divert))
}

/// CWE-22 direct sensitive-file reference in the path, query or non-exempt
/// body strings. Runs after the injection checks so a payload such as
/// `; cat /etc/passwd` keeps its more specific finding.
fn check_sensitive_file(req: &InvariantInput<'_>) -> Option<InvariantResult> {
    let found = matches_sensitive_file(req.path)
        || req
            .query_params
            .iter()
            .any(|(_, v)| matches_sensitive_file(v))
        || req
            .syntax_body_strings
            .iter()
            .any(|s| matches_sensitive_file(s));
    found.then(|| InvariantResult::deny("CWE-22", "sensitive_file_access", 80, Action::Divert))
}

/// CWE-915 mass assignment: immutable fields anywhere in the body, then
/// undeclared top-level fields on routes with a strict body schema.
fn check_mass_assignment(req: &InvariantInput<'_>) -> Option<InvariantResult> {
    if !matches!(
        req.method.to_ascii_uppercase().as_str(),
        "POST" | "PUT" | "PATCH"
    ) {
        return None;
    }
    let body = req.body_json?;
    let policy = req.policy;
    if !policy.immutable_fields.is_empty() {
        let mut all_keys = Vec::new();
        collect_object_keys(body, &mut all_keys);
        let touches_immutable = all_keys.iter().any(|k| {
            let kl = k.to_ascii_lowercase();
            policy.immutable_fields.iter().any(|imm| imm == &kl)
        });
        if touches_immutable {
            return Some(InvariantResult::deny(
                "CWE-915",
                "mass_assignment_immutable_field",
                40,
                Action::Deny,
            ));
        }
    }
    let allowed_fields = policy.allowed_body_fields_for(req.norm_path)?;
    let undeclared = body.as_object()?.iter().any(|(k, _)| {
        let kl = k.to_ascii_lowercase();
        !allowed_fields.iter().any(|a| a == &kl)
    });
    undeclared.then(|| {
        InvariantResult::deny(
            "CWE-915",
            "mass_assignment_undeclared_field",
            40,
            Action::Deny,
        )
    })
}

// Borrow decoded values once across the request checks. Large text bodies
// must not be copied for every rule.
fn collect_strings<'a>(body: &'a JsonValue, out: &mut Vec<&'a str>) {
    match body {
        JsonValue::String(s) => out.push(s),
        JsonValue::Array(items) => {
            for v in items {
                collect_strings(v, out);
            }
        }
        JsonValue::Object(fields) => {
            for (_, v) in fields {
                collect_strings(v, out);
            }
        }
        _ => {}
    }
}

fn collect_syntax_check_strings<'a>(
    body: &'a JsonValue,
    exempt: &[String],
    out: &mut Vec<&'a str>,
) {
    match body {
        JsonValue::Object(entries) => {
            for (k, v) in entries {
                let is_exempt = matches!(v, JsonValue::String(_))
                    && exempt.iter().any(|rf| rf.eq_ignore_ascii_case(k));
                if !is_exempt {
                    collect_strings(v, out);
                }
            }
        }
        _ => collect_strings(body, out),
    }
}

/// Extract a concrete resource identifier from `norm_path` for task-scoped JWT `resource_ids`
/// enforcement. Checks `scope_route_prefix`, `ownership_routes`, `resource_scopes`,
/// and canonical collection/item URL segments while skipping collection-only endpoints and
/// static action sub-routes so 0% FP is maintained.
/// Path segments that name a collection; the segment after one is usually an id.
const COLLECTION_SEGMENTS: &[&str] = &[
    "units",
    "unit",
    "nodes",
    "node",
    "devices",
    "device",
    "plc",
    "plcs",
    "registers",
    "register",
    "coils",
    "coil",
    "sensors",
    "sensor",
    "orders",
    "order",
    "missions",
    "mission",
    "tickets",
    "ticket",
    "sessions",
    "session",
    "assets",
    "asset",
    "users",
    "user",
    "items",
    "item",
    "targets",
    "target",
    "depots",
    "depot",
    "shipments",
    "shipment",
    "manifests",
    "manifest",
    "records",
    "record",
    "accounts",
    "account",
    "wallets",
    "wallet",
    "projects",
    "project",
    "tasks",
    "task",
    "documents",
    "document",
    "invoices",
    "invoice",
    "customers",
    "customer",
];

/// Path segments that name an action or view, never a resource id.
const STATIC_ACTION_SEGMENTS: &[&str] = &[
    "search",
    "list",
    "status",
    "health",
    "arm",
    "disarm",
    "actuate",
    "command",
    "telemetry",
    "export",
    "all",
    "create",
    "update",
    "delete",
    "ping",
    "diag",
    "login",
    "auth",
    "config",
    "summary",
    "active",
    "new",
    "me",
    "profile",
    "balance",
    "open",
    "closed",
    "recent",
    "count",
    "stats",
    "metrics",
    "details",
    "history",
    "logs",
    "position",
    "manifest",
    "cancel",
    "approve",
];

pub fn extract_jwt_resource_id(
    policy: &PolicyConfig,
    norm_path: &str,
    allowed_ids: &[String],
) -> Option<String> {
    if let Some(id) = policy.extract_scoped_resource(norm_path) {
        return Some(id);
    }
    if let Some((_, Some(id))) = policy.match_ownership_route(norm_path) {
        return Some(id);
    }

    let canon = PolicyConfig::canonicalize_route_path(norm_path);
    if canon == "/" {
        return None;
    }
    let segs: Vec<&str> = canon
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    let allow_non_digit_after_collection = allowed_ids
        .iter()
        .any(|id| !id.trim().is_empty() && !id.bytes().any(|b| b.is_ascii_digit()));

    for (idx, seg) in segs.iter().enumerate() {
        let lower = seg.to_ascii_lowercase();
        if matches!(lower.as_str(), "api" | "rest" | "v1" | "v2" | "v3") {
            continue;
        }
        if !policy.resource_scopes.is_empty() && policy.resource_scopes.contains_key(*seg) {
            return Some((*seg).to_string());
        }
        if STATIC_ACTION_SEGMENTS.contains(&lower.as_str()) {
            continue;
        }
        if looks_like_resource_id(seg) {
            return Some((*seg).to_string());
        }
        // Segment immediately following a known collection segment
        let prev_is_collection = idx
            .checked_sub(1)
            .is_some_and(|p| COLLECTION_SEGMENTS.contains(&segs[p].to_ascii_lowercase().as_str()));
        if prev_is_collection
            && (seg.bytes().any(|b| b.is_ascii_digit()) || allow_non_digit_after_collection)
        {
            return Some((*seg).to_string());
        }
    }

    None
}

/// Whether a path segment has the shape of an identifier on its own.
fn looks_like_resource_id(seg: &str) -> bool {
    // Pure numeric ID (e.g. 42, 1001)
    if seg.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // UUID or hex digest with digits
    if seg.len() >= 8
        && seg.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        && seg.bytes().any(|b| b.is_ascii_digit())
    {
        return true;
    }
    // Domain ID with trailing digits after '-' or '_' (e.g. ORDER-42, TICKET-7, NODE-1)
    seg.rfind(['-', '_']).is_some_and(|pos| {
        let prefix = &seg[..pos];
        let suffix = &seg[pos + 1..];
        !prefix.is_empty()
            && !suffix.is_empty()
            && suffix.bytes().all(|b| b.is_ascii_digit())
            && !prefix.eq_ignore_ascii_case("v")
    })
}

/// Enforce task-scoped JWT capability constraints (`scopes` and `resource_ids`) on an incoming
/// request. Out-of-scope routes deny immediately with `403` (`CWE-863`,
/// `jwt_scope_violation`); unauthorized resource IDs deny immediately with `403` (`CWE-639`,
/// `jwt_resource_scope_violation`) even within the same tenant.
pub fn check_jwt_capabilities(
    policy: &PolicyConfig,
    method: &str,
    path: &str,
    claims: &crate::jwt::JwtClaims,
) -> InvariantResult {
    let norm_path = percent_decode(path);

    if !claims.scopes.is_empty() && !claims.matches_scope(method, &norm_path) {
        return InvariantResult::deny("CWE-863", "jwt_scope_violation", 40, Action::Deny);
    }

    if !claims.resource_ids.is_empty() {
        if let Some(res_id) = extract_jwt_resource_id(policy, &norm_path, &claims.resource_ids) {
            if !claims.allows_resource(&res_id) {
                return InvariantResult::deny(
                    "CWE-639",
                    "jwt_resource_scope_violation",
                    40,
                    Action::Deny,
                );
            }
        }
    }

    InvariantResult::allow()
}

fn collect_object_keys(val: &JsonValue, out: &mut Vec<String>) {
    match val {
        JsonValue::Object(entries) => {
            for (k, v) in entries {
                out.push(k.clone());
                collect_object_keys(v, out);
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                collect_object_keys(item, out);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests;
