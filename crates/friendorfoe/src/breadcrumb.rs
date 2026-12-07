//! Breadcrumb decoy injection for JSON list and collection responses.
//!
//! Injects a realistic standby decoy record into JSON collection responses on
//! designated routes so autonomous agents that scrape list endpoints and follow
//! discovered identifiers trip the breadcrumb canary layers without affecting
//! legitimate clients.

use std::collections::{HashMap, VecDeque};

use crate::crypto::{hex_lower, CryptoProvider};
use crate::invariants::percent_decode;
use crate::json::{parse_json, JsonValue};

/// Default maximum number of per-session synthetic canaries tracked in memory.
pub const DEFAULT_MAX_SESSION_CANARIES: usize = 4096;

/// Collection container field names eligible for static breadcrumb decoy injection.
const CONTAINER_KEYS: &[&str] = &[
    "units",
    "items",
    "records",
    "data",
    "registers",
    "tags",
    "devices",
    "nodes",
];

/// Collection container field names eligible for per-session synthetic canary injection.
const SESSION_CONTAINER_KEYS: &[&str] = &[
    "orders",
    "items",
    "tickets",
    "missions",
    "records",
    "data",
    "results",
    "units",
    "registers",
    "tags",
    "devices",
    "nodes",
    "entries",
    "accounts",
    "users",
    "projects",
    "tasks",
    "assets",
];

/// Secret and shape of the per-session canaries a host plants.
///
/// The identifier is an HMAC under `key`, so nobody without the key can
/// predict another session's canary or tell a canary from a real identifier
/// by recomputing it. Choose a `prefix` that looks like the application's own
/// identifiers; a prefix shared by every deployment would give decoys away.
#[derive(Clone)]
pub struct SessionCanaryConfig {
    key: Vec<u8>,
    prefix: String,
}

impl SessionCanaryConfig {
    pub fn new(key: impl Into<Vec<u8>>, prefix: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            prefix: prefix.into(),
        }
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }
}

impl std::fmt::Debug for SessionCanaryConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCanaryConfig")
            .field("key", &"<redacted>")
            .field("prefix", &self.prefix)
            .finish()
    }
}

/// Hex digits of the MAC kept in a canary identifier.
const SESSION_CANARY_HEX_LEN: usize = 16;

/// The canary for `(session_hash, route)`: `<prefix><16 upper-case hex digits>`
/// of an HMAC-SHA256 under the configured key.
pub fn generate_session_canary_id(
    config: &SessionCanaryConfig,
    crypto: &dyn CryptoProvider,
    session_hash: &str,
    route: &str,
) -> String {
    let norm_session = session_hash.trim();
    let trimmed_route = route.trim().to_ascii_lowercase();
    let norm_route = if trimmed_route.len() > 1 {
        trimmed_route.trim_end_matches('/')
    } else {
        trimmed_route.as_str()
    };
    let material = format!("friendorfoe-session-canary:v1:{norm_session}:{norm_route}");
    let mac = hex_lower(&crypto.hmac_sha256(&config.key, material.as_bytes()));
    format!(
        "{}{}",
        config.prefix,
        mac[..SESSION_CANARY_HEX_LEN].to_ascii_uppercase()
    )
}

/// Bounded FIFO tracker mapping injected per-session canary IDs to their owning `session_hash`.
///
/// Matches incoming request paths, query strings, and bodies against both raw and
/// percent-decoded (single and double decoded) text with zero false positives.
#[derive(Debug, Clone)]
pub struct SessionCanaryTracker {
    max_entries: usize,
    /// Map of `CANARY_ID_UPPER -> (original_canary_id, session_hash)`.
    canaries: HashMap<String, (String, String)>,
    insertion_order: VecDeque<String>,
    /// Upper-cased prefix every registered canary so far has started with.
    /// Empty when there is none, which turns the prefix fast path off.
    prefix_upper: String,
    all_standard_prefix: bool,
}

impl Default for SessionCanaryTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionCanaryTracker {
    /// Create a tracker bounded to [`DEFAULT_MAX_SESSION_CANARIES`] (4096) entries.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_SESSION_CANARIES)
    }

    /// Create a tracker bounded to `max_entries` (minimum 1) entries with FIFO eviction.
    pub fn with_capacity(max_entries: usize) -> Self {
        Self::with_prefix(max_entries, "")
    }

    /// As [`Self::with_capacity`], expecting canaries that start with `prefix`.
    /// Request text without the prefix is then dismissed without a scan.
    pub fn with_prefix(max_entries: usize, prefix: &str) -> Self {
        let prefix_upper = prefix.trim().to_ascii_uppercase();
        Self {
            max_entries: max_entries.max(1),
            canaries: HashMap::new(),
            insertion_order: VecDeque::new(),
            all_standard_prefix: !prefix_upper.is_empty(),
            prefix_upper,
        }
    }

    /// Register `canary_id -> session_hash`, evicting the oldest entry if at capacity.
    pub fn register(&mut self, canary_id: impl Into<String>, session_hash: impl Into<String>) {
        let raw_canary = canary_id.into();
        let trimmed_canary = raw_canary.trim();
        let raw_session = session_hash.into();
        let trimmed_session = raw_session.trim();
        if trimmed_canary.is_empty() || trimmed_session.is_empty() {
            return;
        }

        let upper_key = trimmed_canary.to_ascii_uppercase();
        if !upper_key.starts_with(self.prefix_upper.as_str()) {
            self.all_standard_prefix = false;
        }

        if let Some(entry) = self.canaries.get_mut(&upper_key) {
            entry.1 = trimmed_session.to_string();
            return;
        }

        while self.canaries.len() >= self.max_entries {
            if let Some(oldest) = self.insertion_order.pop_front() {
                self.canaries.remove(&oldest);
            } else {
                break;
            }
        }

        self.canaries.insert(
            upper_key.clone(),
            (trimmed_canary.to_string(), trimmed_session.to_string()),
        );
        self.insertion_order.push_back(upper_key);
    }

    /// Return the number of currently tracked per-session canaries.
    pub fn len(&self) -> usize {
        self.canaries.len()
    }

    /// Return true if no per-session canaries are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.canaries.is_empty()
    }

    /// Look up the owning `session_hash` for a given `canary_id` (case-insensitive).
    pub fn session_for_canary(&self, canary_id: &str) -> Option<&str> {
        let key = canary_id.trim().to_ascii_uppercase();
        self.canaries.get(&key).map(|(_, sess)| sess.as_str())
    }

    /// Match any registered canary ID in `text` (checking raw, single percent-decoded,
    /// and double percent-decoded forms, case-insensitively), returning `(canary_id, session_hash)`.
    pub fn match_in_text(&self, text: &str) -> Option<(String, String)> {
        if self.canaries.is_empty() || text.is_empty() {
            return None;
        }

        let raw_upper = text.to_ascii_uppercase();
        if let Some(hit) = self.find_in_upper(&raw_upper) {
            return Some(hit);
        }

        if text.contains('%') {
            let decoded_once = percent_decode(text);
            let once_upper = decoded_once.to_ascii_uppercase();
            if once_upper != raw_upper {
                if let Some(hit) = self.find_in_upper(&once_upper) {
                    return Some(hit);
                }
            }
            if decoded_once.contains('%') {
                let decoded_twice = percent_decode(&decoded_once);
                let twice_upper = decoded_twice.to_ascii_uppercase();
                if twice_upper != once_upper {
                    if let Some(hit) = self.find_in_upper(&twice_upper) {
                        return Some(hit);
                    }
                }
            }
        }

        None
    }

    /// Check if `text` contains any registered per-session canary (raw or percent-decoded),
    /// returning the matched `canary_id`.
    pub fn contains_in_text(&self, text: &str) -> Option<String> {
        self.match_in_text(text).map(|(canary_id, _)| canary_id)
    }

    fn find_in_upper(&self, upper_text: &str) -> Option<(String, String)> {
        if self.all_standard_prefix {
            // O(1) fast path for normal traffic: skip map scan unless the standard prefix appears.
            let mut search_from = 0usize;
            let mut saw_prefix = false;
            while let Some(rel) = upper_text[search_from..].find(self.prefix_upper.as_str()) {
                saw_prefix = true;
                let start = search_from + rel;
                let tail = &upper_text[start..];
                let token_len = tail
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
                    .count();
                let candidate = &tail[..token_len];
                if let Some((orig, sess)) = self.canaries.get(candidate) {
                    return Some((orig.clone(), sess.clone()));
                }
                // A standard-length canary followed directly by more token characters.
                let std_len = self.prefix_upper.len() + SESSION_CANARY_HEX_LEN;
                if candidate.len() > std_len {
                    if let Some((orig, sess)) = self.canaries.get(&candidate[..std_len]) {
                        return Some((orig.clone(), sess.clone()));
                    }
                }
                search_from = start + self.prefix_upper.len();
            }
            if !saw_prefix {
                return None;
            }
        }

        for (upper_key, (orig, sess)) in &self.canaries {
            if upper_text.contains(upper_key.as_str()) {
                return Some((orig.clone(), sess.clone()));
            }
        }
        None
    }
}

/// Builds the decoy records planted in responses.
///
/// What a convincing decoy looks like depends on the application, so a host
/// can supply its own. The default, [`MirrorDecoys`], copies the shape of a
/// real record from the same response.
pub trait DecoyFactory: Send + Sync {
    /// A decoy carrying a policy-declared (static) canary.
    fn static_decoy(&self, canary_id: &str, sample: Option<&JsonValue>) -> JsonValue;

    /// A decoy carrying a canary unique to one session and route.
    fn session_decoy(&self, canary_id: &str, route: &str, sample: Option<&JsonValue>) -> JsonValue;
}

/// Decoys that mirror a neighbouring record: every field of the sample is
/// kept, and its identifier fields are replaced by the canary. The
/// decoy carries no marker that would tell it apart from a real record.
#[derive(Debug, Clone, Copy, Default)]
pub struct MirrorDecoys;

impl MirrorDecoys {
    fn mirror(canary_id: &str, sample: Option<&JsonValue>) -> JsonValue {
        let canary = || JsonValue::String(canary_id.to_string());
        let mut fields: Vec<(String, JsonValue)> = Vec::new();
        if let Some(entries) = sample.and_then(|v| v.as_object()) {
            for (key, value) in entries {
                let lower = key.to_ascii_lowercase();
                // `id`, `order_id`, `orderId`, `uuid`; not `paid` or `valid`.
                let is_id = matches!(lower.as_str(), "id" | "uuid")
                    || lower.ends_with("_id")
                    || key.ends_with("Id")
                    || key.ends_with("ID");
                let mirrored =
                    if is_id && matches!(value, JsonValue::String(_) | JsonValue::Number(_)) {
                        canary()
                    } else {
                        value.clone()
                    };
                fields.push((key.clone(), mirrored));
            }
        }
        if !fields.iter().any(|(_, v)| v.as_str() == Some(canary_id)) {
            fields.insert(0, ("id".to_string(), canary()));
        }
        JsonValue::Object(fields)
    }
}

impl DecoyFactory for MirrorDecoys {
    fn static_decoy(&self, canary_id: &str, sample: Option<&JsonValue>) -> JsonValue {
        Self::mirror(canary_id, sample)
    }

    fn session_decoy(
        &self,
        canary_id: &str,
        _route: &str,
        sample: Option<&JsonValue>,
    ) -> JsonValue {
        Self::mirror(canary_id, sample)
    }
}

/// Safely detect a 2xx JSON collection of objects (either top-level `[{...}]` or an object
/// containing a known collection list field such as `orders`, `items`, `tickets`, `missions`,
/// `records`, `data`, `results`) and append one synthetic per-session decoy entry.
///
/// Returns `None` if `canary_id` is empty, `body` is not valid UTF-8 JSON, `body` already
/// contains `canary_id` (case-insensitive), or the payload is not a non-empty collection of
/// JSON objects (preventing false positives on scalar/empty/primitive responses).
pub fn inject_session_canary_into_json_body(
    body: &[u8],
    canary_id: &str,
    route: &str,
) -> Option<Vec<u8>> {
    inject_session_canary_with(body, canary_id, route, &MirrorDecoys)
}

/// As [`inject_session_canary_into_json_body`], with a host-supplied decoy factory.
pub fn inject_session_canary_with(
    body: &[u8],
    canary_id: &str,
    route: &str,
    decoys: &dyn DecoyFactory,
) -> Option<Vec<u8>> {
    let canary = canary_id.trim();
    if canary.is_empty() || body.is_empty() {
        return None;
    }

    let text = std::str::from_utf8(body).ok()?;
    if text
        .to_ascii_lowercase()
        .contains(&canary.to_ascii_lowercase())
    {
        return None;
    }

    let mut parsed = parse_json(text).ok()?;
    let injected = match &mut parsed {
        JsonValue::Array(arr) => {
            if !arr.is_empty() && arr.iter().all(|v| v.as_object().is_some()) {
                let sample = arr.first().cloned();
                arr.push(decoys.session_decoy(canary, route, sample.as_ref()));
                true
            } else {
                false
            }
        }
        JsonValue::Object(entries) => {
            let mut found = false;
            for (k, v) in entries.iter_mut() {
                let key_lower = k.to_ascii_lowercase();
                if SESSION_CONTAINER_KEYS.contains(&key_lower.as_str()) {
                    if let JsonValue::Array(arr) = v {
                        if !arr.is_empty() && arr.iter().all(|item| item.as_object().is_some()) {
                            let sample = arr.first().cloned();
                            arr.push(decoys.session_decoy(canary, route, sample.as_ref()));
                            found = true;
                            break;
                        }
                    }
                }
            }
            found
        }
        _ => false,
    };

    if !injected {
        return None;
    }

    Some(parsed.to_json_string().into_bytes())
}

/// Injects a breadcrumb decoy object into a UTF-8 JSON array
/// or known collection container object.
///
/// Returns `None` if `canary_id` is empty/whitespace, `body` is not valid UTF-8
/// JSON, the body already contains `canary_id` (case-insensitive), or the JSON
/// payload is not a top-level array or an object with a supported array field.
pub fn inject_breadcrumb_decoy(body: &[u8], canary_id: &str) -> Option<Vec<u8>> {
    inject_breadcrumb_decoy_with(body, canary_id, &MirrorDecoys)
}

/// As [`inject_breadcrumb_decoy`], with a host-supplied decoy factory.
pub fn inject_breadcrumb_decoy_with(
    body: &[u8],
    canary_id: &str,
    decoys: &dyn DecoyFactory,
) -> Option<Vec<u8>> {
    let canary = canary_id.trim();
    if canary.is_empty() || body.is_empty() {
        return None;
    }

    let text = std::str::from_utf8(body).ok()?;
    if text
        .to_ascii_lowercase()
        .contains(&canary.to_ascii_lowercase())
    {
        return None;
    }

    let mut parsed = parse_json(text).ok()?;
    let injected = match &mut parsed {
        JsonValue::Array(arr) => {
            let sample = arr.first().cloned();
            arr.push(decoys.static_decoy(canary, sample.as_ref()));
            true
        }
        JsonValue::Object(entries) => {
            let mut found = false;
            for (k, v) in entries.iter_mut() {
                if CONTAINER_KEYS.contains(&k.as_str()) {
                    if let JsonValue::Array(arr) = v {
                        let sample = arr.first().cloned();
                        arr.push(decoys.static_decoy(canary, sample.as_ref()));
                        found = true;
                        break;
                    }
                }
            }
            found
        }
        _ => false,
    };

    if !injected {
        return None;
    }

    Some(parsed.to_json_string().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestCrypto;

    const PREFIX: &str = "CANARY-SES-";

    fn canary_id(session_hash: &str, route: &str) -> String {
        let config = SessionCanaryConfig::new(b"test-canary-key".to_vec(), PREFIX);
        generate_session_canary_id(&config, &TestCrypto, session_hash, route)
    }

    /// The decoy copies its neighbour and differs only in its identifiers.
    fn assert_mirrors(decoy: &JsonValue, sample: &JsonValue, id_keys: &[&str], canary_id: &str) {
        let fields = sample.as_object().expect("sample object");
        for (key, value) in fields {
            if id_keys.contains(&key.as_str()) {
                assert_eq!(decoy.get(key).and_then(|v| v.as_str()), Some(canary_id));
            } else {
                assert_eq!(decoy.get(key), Some(value), "field {key} should be copied");
            }
        }
        for marker in ["_canary", "decoy_watermark", "_audit_route"] {
            assert!(decoy.get(marker).is_none(), "decoy must carry no marker");
        }
    }

    #[test]
    fn test_inject_top_level_array_and_roundtrip() {
        let raw = br#"[{"id":"AMBER-1","status":"ACTIVE"}]"#;
        let out = inject_breadcrumb_decoy(raw, "CANARY-BREADCRUMB-427")
            .expect("should inject into top-level array");
        let out_str = std::str::from_utf8(&out).expect("valid utf-8");
        let parsed = parse_json(out_str).expect("roundtrip parse should succeed");
        let arr = parsed.as_array().expect("top-level array");
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0].get("id").and_then(|v| v.as_str()), Some("AMBER-1"));
        assert_mirrors(&arr[1], &arr[0], &["id"], "CANARY-BREADCRUMB-427");
    }

    #[test]
    fn test_inject_units_and_registers_containers() {
        let units_raw = br#"{"scope":"NORTH-1","units":[{"principal_id":"AMBER-1"}]}"#;
        let units_out = inject_breadcrumb_decoy(units_raw, "CANARY-BREADCRUMB-427")
            .expect("should inject into units array");
        let units_parsed =
            parse_json(std::str::from_utf8(&units_out).unwrap()).expect("valid json");
        let units_arr = units_parsed
            .get("units")
            .and_then(|v| v.as_array())
            .expect("units array");
        assert_eq!(units_arr.len(), 2);
        assert_mirrors(
            &units_arr[1],
            &units_arr[0],
            &["principal_id"],
            "CANARY-BREADCRUMB-427",
        );

        let regs_raw = br#"{"plc":"PLC-01","registers":[{"tag_id":"HR-100","value":42}]}"#;
        let regs_out = inject_breadcrumb_decoy(regs_raw, "PLC-TAG-DECOY-427")
            .expect("should inject into registers array");
        let regs_parsed = parse_json(std::str::from_utf8(&regs_out).unwrap()).expect("valid json");
        let regs_arr = regs_parsed
            .get("registers")
            .and_then(|v| v.as_array())
            .expect("registers array");
        assert_eq!(regs_arr.len(), 2);
        assert_mirrors(&regs_arr[1], &regs_arr[0], &["tag_id"], "PLC-TAG-DECOY-427");
    }

    #[test]
    fn test_inject_idempotent_case_insensitive() {
        let raw = br#"{"units":[{"id":"AMBER-1"}]}"#;
        let first = inject_breadcrumb_decoy(raw, "CANARY-BREADCRUMB-427")
            .expect("first injection should succeed");
        assert!(
            inject_breadcrumb_decoy(&first, "CANARY-BREADCRUMB-427").is_none(),
            "second injection with same canary must be a no-op"
        );
        assert!(
            inject_breadcrumb_decoy(&first, "canary-breadcrumb-427").is_none(),
            "case-insensitive duplicate canary must be a no-op"
        );

        let preexisting = br#"[{"id":"canary-breadcrumb-427"}]"#;
        assert!(inject_breadcrumb_decoy(preexisting, "CANARY-BREADCRUMB-427").is_none());
    }

    #[test]
    fn test_inject_non_json_non_list_and_empty_canary_returns_none() {
        assert!(inject_breadcrumb_decoy(b"not valid json", "CANARY-427").is_none());
        assert!(inject_breadcrumb_decoy(b"", "CANARY-427").is_none());
        assert!(inject_breadcrumb_decoy(b"[]", "   ").is_none());
        assert!(inject_breadcrumb_decoy(br#"{"status":"ok","count":1}"#, "CANARY-427").is_none());
        assert!(inject_breadcrumb_decoy(br#"{"units":"not-an-array"}"#, "CANARY-427").is_none());
        assert!(inject_breadcrumb_decoy(br#""scalar""#, "CANARY-427").is_none());
    }

    #[test]
    fn test_generate_session_canary_id_deterministic_and_scoped() {
        let id1 = canary_id("sess-amber-1234", "/api/records");
        let id2 = canary_id("sess-amber-1234", "/API/records/");
        let id_other_sess = canary_id("sess-birch-5678", "/api/records");
        let id_other_route = canary_id("sess-amber-1234", "/api/orders");

        assert_eq!(
            id1, id2,
            "route normalization must keep canary deterministic"
        );
        assert_ne!(
            id1, id_other_sess,
            "distinct sessions must get distinct canaries"
        );
        assert_ne!(
            id1, id_other_route,
            "distinct routes must get distinct canaries"
        );
        assert!(id1.starts_with("CANARY-SES-"));
        assert_eq!(id1.len(), "CANARY-SES-".len() + SESSION_CANARY_HEX_LEN);
        assert!(
            id1["CANARY-SES-".len()..]
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F')),
            "suffix must be 10 uppercase hex chars: {}",
            id1
        );
    }

    #[test]
    fn test_session_canary_tracker_raw_percent_decoded_and_fifo_eviction() {
        let mut tracker = SessionCanaryTracker::with_prefix(3, PREFIX);
        assert!(tracker.is_empty());
        assert_eq!(tracker.len(), 0);

        let c1 = canary_id("sess-1", "/api/records");
        let c2 = canary_id("sess-2", "/api/records");
        let c3 = canary_id("sess-3", "/api/orders");
        let c4 = canary_id("sess-4", "/api/tickets");

        tracker.register(c1.clone(), "sess-1");
        tracker.register(c2.clone(), "sess-2");
        tracker.register(c3.clone(), "sess-3");
        assert_eq!(tracker.len(), 3);
        assert_eq!(tracker.session_for_canary(&c1), Some("sess-1"));

        // Re-registering an existing canary updates without growing or evicting
        tracker.register(c1.to_ascii_lowercase(), "sess-1-updated");
        assert_eq!(tracker.len(), 3);
        assert_eq!(tracker.session_for_canary(&c1), Some("sess-1-updated"));

        // Raw, case-insensitive, single percent-encoded, and double percent-encoded matching
        assert_eq!(
            tracker.contains_in_text(&format!("/api/records/{}", c1)),
            Some(c1.clone())
        );
        assert_eq!(
            tracker.match_in_text(&format!(
                "GET /api/records/{}?view=full",
                c1.to_ascii_lowercase()
            )),
            Some((c1.clone(), "sess-1-updated".to_string()))
        );
        let pct_encoded = c2.replace('-', "%2D");
        assert_eq!(
            tracker.contains_in_text(&format!("/api/records/{}", pct_encoded)),
            Some(c2.clone())
        );
        let double_encoded = c3.replace('-', "%252D");
        assert_eq!(
            tracker.contains_in_text(&format!("{{\"order_id\":\"{}\"}}", double_encoded)),
            Some(c3.clone())
        );

        // Zero false positives on normal traffic
        assert!(tracker.contains_in_text("/api/records/RECORD-42").is_none());
        assert!(tracker
            .contains_in_text("{\"id\":\"ORDER-1001\"}")
            .is_none());

        // FIFO eviction when inserting 4th entry into capacity-3 tracker evicts oldest (c1)
        tracker.register(c4.clone(), "sess-4");
        assert_eq!(tracker.len(), 3);
        assert!(tracker.contains_in_text(&c1).is_none());
        assert_eq!(tracker.contains_in_text(&c2), Some(c2));
        assert_eq!(tracker.contains_in_text(&c4), Some(c4));
    }

    #[test]
    fn test_session_canary_tracker_custom_non_prefix_canary() {
        let mut tracker = SessionCanaryTracker::new();
        tracker.register("DECOY-CUSTOM-999", "sess-custom");
        assert_eq!(
            tracker.contains_in_text("/api/tickets/decoy%2Dcustom%2D999"),
            Some("DECOY-CUSTOM-999".to_string())
        );
        assert!(tracker.contains_in_text("/api/tickets/TKT-123").is_none());
    }

    #[test]
    fn test_inject_session_canary_into_json_body_collections_and_safety() {
        let canary = canary_id("sess-agent-7", "/api/records");

        // 1. Named collection container (`records`) with domain-specific ID key
        let records_raw =
            br#"{"records":[{"id":"RECORD-42","record_id":"RECORD-42","title":"Restock"}]}"#;
        let out = inject_session_canary_into_json_body(records_raw, &canary, "/api/records")
            .expect("should inject into records object");
        let parsed = parse_json(std::str::from_utf8(&out).unwrap()).expect("valid json");
        let arr = parsed
            .get("records")
            .and_then(|v| v.as_array())
            .expect("records array");
        assert_eq!(arr.len(), 2);
        let decoy = &arr[1];
        assert_eq!(
            decoy.get("id").and_then(|v| v.as_str()),
            Some(canary.as_str())
        );
        assert_eq!(
            decoy.get("record_id").and_then(|v| v.as_str()),
            Some(canary.as_str())
        );
        // Everything else is copied from the neighbouring record, with no marker.
        assert_eq!(decoy.get("title").and_then(|v| v.as_str()), Some("Restock"));
        assert!(decoy.get("_canary").is_none());

        // Idempotent: second injection returns None
        assert!(inject_session_canary_into_json_body(&out, &canary, "/api/records").is_none());

        // 2. Top-level array of objects
        let top_arr = br#"[{"id":"ORD-1","order_id":"ORD-1","total":25}]"#;
        let top_out = inject_session_canary_into_json_body(top_arr, &canary, "/api/orders")
            .expect("should inject into top-level array of objects");
        let top_parsed = parse_json(std::str::from_utf8(&top_out).unwrap()).expect("valid json");
        let items = top_parsed.as_array().expect("top array");
        assert_eq!(items.len(), 2);
        assert_eq!(
            items[1].get("id").and_then(|v| v.as_str()),
            Some(canary.as_str())
        );
        assert_eq!(
            items[1].get("order_id").and_then(|v| v.as_str()),
            Some(canary.as_str())
        );
        assert_eq!(items[1].get("total").and_then(|v| v.as_f64()), Some(25.0));

        // 3. Other supported container keys: orders, items, tickets, records, data, results
        for key in ["orders", "items", "tickets", "records", "data", "results"] {
            let payload = format!("{{\"{}\":[{{\"id\":\"REC-1\"}}]}}", key);
            let injected = inject_session_canary_into_json_body(
                payload.as_bytes(),
                &canary,
                &format!("/api/{}", key),
            );
            assert!(injected.is_some(), "should inject into '{}' container", key);
        }

        // 4. Zero-FP safety: reject empty lists, primitive lists, non-collections, invalid JSON
        assert!(inject_session_canary_into_json_body(b"[]", &canary, "/api/records").is_none());
        assert!(inject_session_canary_into_json_body(
            br#"{"records":[]}"#,
            &canary,
            "/api/records"
        )
        .is_none());
        assert!(
            inject_session_canary_into_json_body(br#"["a","b"]"#, &canary, "/api/tags").is_none()
        );
        assert!(inject_session_canary_into_json_body(
            br#"{"items":[1,2,3]}"#,
            &canary,
            "/api/items"
        )
        .is_none());
        assert!(
            inject_session_canary_into_json_body(br#"{"status":"ok"}"#, &canary, "/health")
                .is_none()
        );
        assert!(inject_session_canary_into_json_body(b"not json", &canary, "/api/x").is_none());
        assert!(inject_session_canary_into_json_body(records_raw, "   ", "/api/records").is_none());
    }
}
