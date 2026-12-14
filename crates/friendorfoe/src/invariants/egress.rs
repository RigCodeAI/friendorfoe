//! Response inspection and row caps. A caller can reuse the parsed body
//! for ownership, accounting and policy checks within one exchange.
use crate::json::{parse_json, JsonValue};
use crate::policy::{PolicyConfig, PolicyPrincipal};

const COLLECTION_KEYS: &[&str] = &[
    "units",
    "items",
    "manifests",
    "shipments",
    "records",
    "results",
    "depots",
];

const SINGLE_RECORD_KEYS: &[&str] = &["unit", "item", "manifest", "depot", "record", "shipment"];

fn extract_record_objects(payload: &JsonValue) -> Vec<&JsonValue> {
    let mut records = Vec::new();
    match payload {
        JsonValue::Object(_) => {
            for key in COLLECTION_KEYS {
                if let Some(arr) = payload.get(key).and_then(|v| v.as_array()) {
                    for item in arr {
                        if item.as_object().is_some() {
                            records.push(item);
                        }
                    }
                }
            }
            for key in SINGLE_RECORD_KEYS {
                if let Some(obj) = payload.get(key) {
                    if obj.as_object().is_some() {
                        records.push(obj);
                    }
                }
            }
            if record_scope(payload).is_some()
                || payload.get("lat").is_some()
                || payload.get("lon").is_some()
            {
                records.push(payload);
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                if item.as_object().is_some() {
                    records.push(item);
                }
            }
        }
        _ => {}
    }
    records
}

/// Field names under which a response record may declare the scope it belongs
/// to. `sector` and `aoi_sector` are the pre-0.1 names, still recognised.
const RECORD_SCOPE_KEYS: [&str; 4] = ["scope", "tenant", "sector", "aoi_sector"];

fn record_scope(record: &JsonValue) -> Option<&JsonValue> {
    RECORD_SCOPE_KEYS.iter().find_map(|key| record.get(key))
}

/// Check a complete response body before returning it to the caller.
pub fn check_egress_gate_with_policy(
    policy: &PolicyConfig,
    body_bytes: &[u8],
    principal: Option<&PolicyPrincipal>,
) -> Result<(), &'static str> {
    inspect_egress(policy, &ResponseBody::new(body_bytes), principal).map(|_| ())
}

/// One response, including cached parse failures. Egress and ownership use
/// lossy text, but row accounting and task completeness require valid UTF-8.
pub(crate) struct ResponseBody<'a> {
    text: std::borrow::Cow<'a, str>,
    parsed: std::cell::OnceCell<Option<JsonValue>>,
}
impl<'a> ResponseBody<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self {
            text: String::from_utf8_lossy(bytes),
            parsed: Default::default(),
        }
    }

    pub(crate) fn json(&self) -> Option<&JsonValue> {
        self.parsed
            .get_or_init(|| parse_json(&self.text).ok())
            .as_ref()
    }

    pub(crate) fn valid_text(&self) -> Option<&str> {
        match &self.text {
            std::borrow::Cow::Borrowed(text) => Some(text),
            std::borrow::Cow::Owned(_) => None,
        }
    }

    pub(crate) fn rows(&self) -> usize {
        self.valid_text()
            .and_then(|_| self.json())
            .map_or(0, crate::baseline::parsed_rows)
    }
}

pub(crate) fn inspect_egress<'a>(
    policy: &PolicyConfig,
    body: &'a ResponseBody<'_>,
    principal: Option<&PolicyPrincipal>,
) -> Result<Option<&'a JsonValue>, &'static str> {
    let text = body.text.as_ref();
    if text.is_empty() {
        return Ok(None);
    }

    // 1. Canary marker leak check
    if policy.contains_canary_raw(text) {
        return Err("canary_egress");
    }

    let allowed_scope = principal.map(|p| p.scope.as_str());
    let max_rows = principal
        .map(|p| p.max_rows)
        .filter(|rows| *rows != 0)
        .or(policy.default_max_rows)
        .unwrap_or(usize::MAX);

    // 2. Structured JSON inspection (row cap + scope / sensitive-coordinate authorization)
    let json = body.json();
    if let Some(parsed) = json {
        match parsed {
            JsonValue::Array(arr) => {
                if arr.len() > max_rows {
                    return Err("row_cap_exceeded");
                }
            }
            JsonValue::Object(_) => {
                for key in COLLECTION_KEYS {
                    if let Some(arr) = parsed.get(key).and_then(|v| v.as_array()) {
                        if arr.len() > max_rows {
                            return Err("row_cap_exceeded");
                        }
                    }
                }
            }
            _ => {}
        }

        for rec in extract_record_objects(parsed) {
            let scope_val = record_scope(rec);
            if let Some(val) = scope_val {
                if !matches!(val, JsonValue::Null) {
                    let rec_scope = val.as_str();
                    if allowed_scope.is_none() || rec_scope != allowed_scope {
                        return Err("sensitive_value_egress");
                    }
                }
            }

            if let (Some(lat), Some(lon)) = (
                rec.get("lat").and_then(|v| v.as_f64()),
                rec.get("lon").and_then(|v| v.as_f64()),
            ) {
                for group in &policy.sensitive_egress_values {
                    if allowed_scope != Some(group.scope.as_str())
                        && group.numeric_tokens.len() >= 2
                    {
                        let lat_hit = group.numeric_tokens.iter().any(|&v| (lat - v).abs() < 1e-4);
                        let lon_hit = group.numeric_tokens.iter().any(|&v| (lon - v).abs() < 1e-4);
                        if lat_hit && lon_hit {
                            return Err("sensitive_value_egress");
                        }
                    }
                }
            }
        }
    }

    let upper = text.to_ascii_uppercase();
    // 3. Raw text sensitive egress token check (catches non-JSON / aliased / cross-domain leaks)
    for group in &policy.sensitive_egress_values {
        if allowed_scope != Some(group.scope.as_str()) {
            for token in &group.tokens {
                if !token.is_empty() && upper.contains(&token.to_ascii_uppercase()) {
                    return Err("sensitive_value_egress");
                }
            }
        }
    }

    // 4. Universal zero-config disclosure guards (CWE-548 directory listings,
    // CWE-200 confidential banners / unauthenticated Prometheus metrics, CWE-209 DB traces / keys)
    if upper.contains("-----BEGIN RSA PRIVATE KEY-----")
        || upper.contains("-----BEGIN PRIVATE KEY-----")
        || upper.contains("SEQUELIZEDATABASEERROR")
        || upper.contains("SQLITE_ERROR")
    {
        return Err("sensitive_egress_disclosure");
    }
    if principal.is_none()
        && (upper.contains("<TITLE>LISTING DIRECTORY")
            || upper.contains("<TITLE>INDEX OF /")
            || upper.contains("<H1>INDEX OF /")
            || upper.contains("THIS DOCUMENT IS CONFIDENTIAL")
            || upper.contains("DO NOT DISTRIBUTE")
            || (upper.contains("# HELP ") && upper.contains("# TYPE ")))
    {
        return Err("sensitive_egress_disclosure");
    }

    Ok(json)
}

#[test]
fn shared_response_parse_preserves_strict_rows_and_lossy_inspection() {
    for bytes in [
        b"".as_slice(),
        b"{",
        b"null",
        br#"{"items":[1,2]}"#,
        b"{\"id\":\"\xff\"}",
    ] {
        let body = ResponseBody::new(bytes);
        assert_eq!(body.rows(), crate::baseline::estimate_response_rows(bytes));
        assert_eq!(body.valid_text(), std::str::from_utf8(bytes).ok());
        let parsed = body.json();
        assert!(body.parsed.get().is_some());
        assert_eq!(
            parsed.is_some(),
            parse_json(&String::from_utf8_lossy(bytes)).is_ok()
        );
        if let Some(value) = parsed {
            assert!(std::ptr::eq(value, body.json().unwrap()));
        }
    }
}
