//! Field-specific request checks. HTML output still requires contextual escaping.
use super::{Action, InvariantInput, InvariantResult, JsonValue};
use crate::{json::parse_json, policy::PayloadKind};
mod markup;

/// Detect likely active markup or a script URI in a decoded input value.
pub fn matches_xss(text: &str) -> bool {
    markup::matches(text, false)
}

fn invalid() -> InvariantResult {
    InvariantResult::deny("CWE-20", "invalid_payload_field", 40, Action::Deny)
}

fn xss() -> InvariantResult {
    InvariantResult::deny("CWE-79", "cross_site_scripting", 80, Action::Divert)
}

// A narrow shape contract, not a destination allowlist or URL parser.
fn web_url(value: &str) -> bool {
    if value
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return false;
    }
    if value.starts_with('/') {
        return !value.starts_with("//");
    }
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    (scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
        && !host.is_empty()
        && !host.contains('@')
}

fn field(
    value: &str,
    kind: Option<PayloadKind>,
    req: &InvariantInput<'_>,
) -> Option<InvariantResult> {
    use PayloadKind::*;
    match kind {
        Some(Code) => return None,
        Some(Identifier) => {
            return (value.is_empty()
                || value.len() > 128
                || !value
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)))
            .then(invalid);
        }
        Some(Url) if !web_url(value) => return Some(invalid()),
        Some(Structured) => {
            // Decode one embedded document only. Never reinterpret strings
            // recursively as further documents or as authorization data.
            if value.len() > 65536 {
                return Some(invalid());
            }
            let Ok(doc @ (JsonValue::Array(_) | JsonValue::Object(_))) = parse_json(value) else {
                return Some(invalid());
            };
            let mut values = Vec::new();
            super::collect_strings(&doc, &mut values);
            for s in values {
                if super::contains_canary_token_with_policy(req.policy, s) {
                    return Some(InvariantResult::deny(
                        "CWE-200",
                        "canary_trip",
                        100,
                        Action::Divert,
                    ));
                }
                if super::matches_traversal_or_null_byte(s)
                    || super::matches_sensitive_file(s)
                    || super::matches_universal_cmdi(s)
                    || super::matches_sqli(s)
                {
                    return Some(invalid());
                }
                if markup::matches(s, false) {
                    return Some(xss());
                }
            }
            return None;
        }
        _ => {}
    }
    markup::matches(value, kind == Some(Prose)).then(xss)
}

pub(super) fn inspect(req: &InvariantInput<'_>) -> Option<InvariantResult> {
    // Exemptions are exact. Never apply a code-field exception from a
    // parent route, another transport, or a nested field with the same name.
    let rules = req.policy.payload_fields.get(req.path);
    let lookup =
        |prefix: &str, k: &str| rules.and_then(|m| m.get(&format!("{prefix}.{k}")).copied());
    for (name, value) in req.query_params {
        if let Some(hit) = field(value, lookup("query", name), req) {
            return Some(hit);
        }
    }
    if let (Some(_), Some(JsonValue::Object(entries))) = (rules, req.body_json) {
        for (k, v) in entries {
            if let Some(kind) = lookup("body", k) {
                let Some(s) = v.as_str() else {
                    return Some(invalid());
                };
                if let Some(hit) = field(s, Some(kind), req) {
                    return Some(hit);
                }
            } else if nested_markup(v) {
                return Some(xss());
            }
        }
    } else if req.body_strings.iter().any(|s| markup::matches(s, false)) {
        return Some(xss());
    }
    None
}

fn nested_markup(v: &JsonValue) -> bool {
    match v {
        JsonValue::Array(items) => items.iter().any(nested_markup),
        JsonValue::Object(fields) => fields.iter().any(|(_, v)| nested_markup(v)),
        JsonValue::String(s) => markup::matches(s, false),
        _ => false,
    }
}
