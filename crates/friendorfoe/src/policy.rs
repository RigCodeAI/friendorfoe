//! Declarative, application-agnostic policy: parsing and integrity verification.
//!
//! Parses a signed policy bundle, verifies its canonical SHA-256 digest (and,
//! when the host supplies keys, its HMAC-SHA256 and Ed25519 signatures), and
//! provides principals, resource scopes, canary markers, command routes and
//! sensitive egress groups to the detection layers.

mod parse;
mod schema;
mod serialize;
#[cfg(test)]
mod tests;

use parse::string_list;
pub use serialize::canonical_json_string;
use serialize::json_strings;

use std::collections::HashMap;

pub use crate::consumption::ResponseBudget;
use crate::crypto::CryptoProvider;
use crate::json::JsonValue;
use crate::sha256::sha256_hex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyPrincipal {
    pub principal_id: String,
    pub scope: String,
    /// Explicit per-response row cap. Zero means inherit the policy default.
    pub max_rows: usize,
    pub role: String,
    pub principal_type: String,
}

impl Default for PolicyPrincipal {
    fn default() -> Self {
        Self {
            principal_id: String::new(),
            scope: String::new(),
            max_rows: 0,
            role: String::new(),
            principal_type: "human".to_string(),
        }
    }
}

impl PolicyPrincipal {
    /// Effective normalized actor class (`"human"`, `"telemetry"`, `"agent"`).
    pub fn actor_class(&self) -> &str {
        let trimmed = self.principal_type.trim();
        if trimmed.is_empty() {
            "human"
        } else {
            trimmed
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SensitiveEgressGroup {
    pub scope: String,
    pub tokens: Vec<String>,
    pub numeric_tokens: Vec<f64>,
}

impl SensitiveEgressGroup {
    pub fn new(scope: impl Into<String>, tokens: Vec<String>) -> Self {
        let numeric_tokens = tokens
            .iter()
            .filter_map(|t| t.trim().parse::<f64>().ok().filter(|n| n.is_finite()))
            .collect();
        Self {
            scope: scope.into(),
            tokens,
            numeric_tokens,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TwinRouteSpec {
    pub method: String,
    pub path: String,
    pub response_template: JsonValue,
}

/// Longest `workflow_lookback_seconds` a policy may ask for: one day.
pub const MAX_WORKFLOW_LOOKBACK_SECONDS: u64 = 86_400;

/// Largest value a score or score threshold in a policy may take.
const MAX_SCORE_SETTING: u64 = 1_000_000;

/// Longest `step_up_ttl_seconds` a policy may ask for: one day.
pub const MAX_STEP_UP_TTL_SECONDS: u64 = 86_400;

/// Longest `step_up_proof_max_age_seconds` a policy may ask for: ten minutes.
/// A step-up proof stands for a person who is at the device now, so it is
/// never allowed to live long.
pub const MAX_STEP_UP_PROOF_MAX_AGE_SECONDS: u64 = 600;
/// Upper bound on `max_distinct_not_found`: the scorer remembers at most this
/// many distinct paths per session.
pub const MAX_DISTINCT_NOT_FOUND: u64 = 128;
/// Upper bound on `not_found_window_seconds`.
pub const MAX_NOT_FOUND_WINDOW_SECONDS: u64 = 3600;

/// Largest distinct-resource budget a policy may set. It sits under the number
/// of resources remembered per principal, so a full record is always over budget.
pub const MAX_LONG_HORIZON_RESOURCES: usize = 4000;

/// Optional shared budget on the known resources of a scope. The minimum
/// contribution counts resources read by just one principal in the window.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CoordinatedReads {
    pub window_seconds: u64,
    pub min_principals: usize,
    pub min_resources_per_principal: usize,
    pub max_distinct_resources: usize,
    /// Verified roles allowed to partition work. Their reads do not count.
    pub exempt_roles: Vec<String>,
}

impl CoordinatedReads {
    fn parse(value: &JsonValue) -> Result<Self, String> {
        let number = |key: &str, min: usize, max: usize| {
            value
                .get(key)
                .and_then(JsonValue::as_f64)
                .filter(|n| n.fract() == 0.0 && *n >= min as f64 && *n <= max as f64)
                .map(|n| n as usize)
                .ok_or_else(|| {
                    format!("coordinated_reads.{key} must be an integer in {min}..={max}")
                })
        };
        let cap = crate::coordination::MAX_PAIRS;
        let mut exempt_roles = Vec::new();
        if let Some(roles) = value.get("exempt_roles") {
            for role in roles
                .as_array()
                .ok_or("coordinated_reads.exempt_roles must be an array")?
            {
                let name = role
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("coordinated_reads.exempt_roles requires nonempty strings")?;
                exempt_roles.push(name.to_ascii_lowercase());
            }
        }
        let rule = Self {
            window_seconds: number("window_seconds", 1, 3600)? as u64,
            min_principals: number("min_principals", 2, cap)?,
            min_resources_per_principal: number("min_resources_per_principal", 1, cap)?,
            max_distinct_resources: number("max_distinct_resources", 1, cap - 1)?,
            exempt_roles,
        };
        if rule.min_principals * rule.min_resources_per_principal > cap {
            return Err("coordinated_reads minimum participation exceeds tracker capacity".into());
        }
        Ok(rule)
    }

    fn to_json(&self) -> JsonValue {
        let mut entries = vec![
            (
                "window_seconds".into(),
                JsonValue::Number(self.window_seconds as f64),
            ),
            (
                "min_principals".into(),
                JsonValue::Number(self.min_principals as f64),
            ),
            (
                "min_resources_per_principal".into(),
                JsonValue::Number(self.min_resources_per_principal as f64),
            ),
            (
                "max_distinct_resources".into(),
                JsonValue::Number(self.max_distinct_resources as f64),
            ),
        ];
        if !self.exempt_roles.is_empty() {
            entries.push(("exempt_roles".into(), json_strings(&self.exempt_roles)));
        }
        JsonValue::Object(entries)
    }
}

/// Budgets for what one authenticated principal may do over a long window, and
/// the rule an off-path review applies to the same record.
///
/// The envelope's other limits look at `window_seconds` (30 by default), which
/// a caller defeats by slowing down. These look at minutes to days. A budget of
/// 0 is off, and the whole block is off until some budget or the review is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LongHorizon {
    /// Length of the window, 60 seconds to 7 days.
    pub window_seconds: u64,
    /// Different resources the principal may request in the window.
    pub max_distinct_resources: usize,
    /// Successful requests the principal may make in the window.
    pub max_requests: usize,
    /// Rows the principal may be sent in the window.
    pub max_response_rows: usize,
    /// Score a broken budget adds. The default diverts on its own.
    pub score: i32,
    /// The review judges a principal only after this many requests. 0 is off.
    pub review_min_requests: usize,
    /// The review flags a principal when at least this share of its requests
    /// reached for a resource it had not touched in the window.
    pub review_min_novelty_percent: u8,
    /// Score a review finding adds.
    pub review_score: i32,
}

impl Default for LongHorizon {
    fn default() -> Self {
        Self {
            window_seconds: 3600,
            max_distinct_resources: 0,
            max_requests: 0,
            max_response_rows: 0,
            score: 60,
            review_min_requests: 0,
            review_min_novelty_percent: 90,
            review_score: 60,
        }
    }
}

impl LongHorizon {
    /// True when any budget or the review is switched on.
    pub fn is_enabled(&self) -> bool {
        self.max_distinct_resources > 0
            || self.max_requests > 0
            || self.max_response_rows > 0
            || self.review_min_requests > 0
    }

    fn from_json(val: &JsonValue) -> Self {
        let defaults = Self::default();
        let uint =
            |key: &str, default: u64| val.get(key).and_then(|v| v.as_u64()).unwrap_or(default);
        let score = |key: &str, default: i32| uint(key, default as u64).clamp(1, 100) as i32;
        Self {
            window_seconds: uint("window_seconds", defaults.window_seconds).clamp(60, 604_800),
            max_distinct_resources: (uint("max_distinct_resources", 0) as usize)
                .min(MAX_LONG_HORIZON_RESOURCES),
            max_requests: uint("max_requests", 0) as usize,
            max_response_rows: uint("max_response_rows", 0) as usize,
            score: score("score", defaults.score),
            review_min_requests: uint("review_min_requests", 0) as usize,
            review_min_novelty_percent: uint(
                "review_min_novelty_percent",
                u64::from(defaults.review_min_novelty_percent),
            )
            .clamp(1, 100) as u8,
            review_score: score("review_score", defaults.review_score),
        }
    }

    fn to_json(self) -> JsonValue {
        let number = |key: &str, n: u64| (key.to_string(), JsonValue::Number(n as f64));
        JsonValue::Object(vec![
            number("max_distinct_resources", self.max_distinct_resources as u64),
            number("max_requests", self.max_requests as u64),
            number("max_response_rows", self.max_response_rows as u64),
            number(
                "review_min_novelty_percent",
                u64::from(self.review_min_novelty_percent),
            ),
            number("review_min_requests", self.review_min_requests as u64),
            number("review_score", self.review_score as u64),
            number("score", self.score as u64),
            number("window_seconds", self.window_seconds),
        ])
    }
}

/// What a bearer token must carry before the policy accepts it.
///
/// Everything is off by default, which leaves tokens as they were: optional,
/// and valid with no expiry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenRules {
    /// Refuse a token that has no `exp` claim.
    pub require_expiry: bool,
    /// Refuse a token that is still valid further ahead than this many
    /// seconds. 0 is off. Setting it also refuses a token with no `exp`.
    pub max_lifetime_seconds: u64,
    /// Actor classes (`"agent"`, ...) that must present a token carrying
    /// capability limits, even when a certificate already identifies them.
    pub required_for_actor_classes: Vec<String>,
}

impl TokenRules {
    /// True when `claims` meets the expiry rules at `now_unix_s`.
    pub fn accepts(&self, claims: &crate::jwt::JwtClaims, now_unix_s: u64) -> bool {
        match claims.exp {
            None => !self.require_expiry && self.max_lifetime_seconds == 0,
            Some(exp) => {
                self.max_lifetime_seconds == 0
                    || exp <= now_unix_s.saturating_add(self.max_lifetime_seconds)
            }
        }
    }

    /// True when a caller of `actor_class` must present a capability token.
    pub fn required_for(&self, actor_class: &str) -> bool {
        let class = actor_class.trim();
        self.required_for_actor_classes
            .iter()
            .any(|c| c.eq_ignore_ascii_case(class))
    }

    fn from_json(root: &JsonValue) -> Self {
        let Some(val) = root.get("token_rules").filter(|v| v.as_object().is_some()) else {
            return Self::default();
        };
        let mut required_for_actor_classes = string_list(val, "required_for_actor_classes", |s| {
            let class = s.trim().to_ascii_lowercase();
            (!class.is_empty()).then_some(class)
        });
        required_for_actor_classes.sort();
        required_for_actor_classes.dedup();
        Self {
            require_expiry: val
                .get("require_expiry")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            max_lifetime_seconds: val
                .get("max_lifetime_seconds")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            required_for_actor_classes,
        }
    }

    fn to_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            (
                "max_lifetime_seconds".to_string(),
                JsonValue::Number(self.max_lifetime_seconds as f64),
            ),
            (
                "require_expiry".to_string(),
                JsonValue::Bool(self.require_expiry),
            ),
            (
                "required_for_actor_classes".to_string(),
                json_strings(&self.required_for_actor_classes),
            ),
        ])
    }
}

/// Request-side evaluation on selected routes. Histories still contain
/// only successful steps. A recent discovery GET defers reads to egress.
#[derive(Debug, Clone)]
pub struct ProspectiveScoring {
    raw: JsonValue,
    pub(crate) routes: Vec<String>,
    pub(crate) defer_reads_after: Vec<String>,
    pub(crate) direct_read_burst_count: Option<usize>,
}

impl ProspectiveScoring {
    fn parse(root: &JsonValue) -> Result<Option<Self>, String> {
        let Some(raw) = root.get("prospective_scoring") else {
            return Ok(None);
        };
        if root
            .as_object()
            .unwrap_or_default()
            .iter()
            .filter(|(k, _)| k == "prospective_scoring")
            .count()
            != 1
        {
            return Err("duplicate prospective_scoring".into());
        }
        let mut seen = std::collections::HashSet::new();
        for (key, _) in raw
            .as_object()
            .ok_or("expected prospective_scoring object")?
        {
            if !matches!(
                key.as_str(),
                "routes" | "defer_reads_after" | "direct_read_burst_count"
            ) || !seen.insert(key)
            {
                return Err(format!(
                    "invalid or duplicate prospective_scoring field {key}"
                ));
            }
        }
        let paths = |key: &str| -> Result<Vec<String>, String> {
            let mut out = Vec::new();
            let Some(value) = raw.get(key) else {
                return Ok(out);
            };
            for item in value
                .as_array()
                .filter(|v| !v.is_empty() && v.len() <= 32)
                .ok_or("expected 1..32 prospective paths")?
            {
                let path = item.as_str().ok_or("expected path")?.to_ascii_lowercase();
                if path.len() > 256
                    || !path.starts_with('/')
                    || path.contains(['?', '#', '%'])
                    || path.chars().any(char::is_whitespace)
                    || PolicyConfig::canonicalize_route_path(&path) != path
                    || out.contains(&path)
                    || path.split('/').any(|s| {
                        s == ".." || (s.contains(['{', '}']) && (key != "routes" || s != "{id}"))
                    })
                {
                    return Err(format!("invalid or duplicate prospective path in {key}"));
                }
                out.push(path);
            }
            Ok(out)
        };
        let direct_read_burst_count = raw
            .get("direct_read_burst_count")
            .map(|v| {
                v.as_f64()
                    .filter(|n| n.fract() == 0. && (3.0..=256.0).contains(n))
                    .map(|n| n as usize)
                    .ok_or("invalid direct_read_burst_count")
            })
            .transpose()?;
        let routes = paths("routes")?;
        if routes.is_empty() {
            return Err("prospective_scoring requires routes".into());
        }
        Ok(Some(Self {
            raw: raw.clone(),
            routes,
            defer_reads_after: paths("defer_reads_after")?,
            direct_read_burst_count,
        }))
    }
}

/// Valid-credential behavioral envelope for detecting
/// "every step looks legitimate" agent attacks on 200 OK traffic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BehavioralEnvelope {
    pub enabled: bool,
    pub window_seconds: u64,
    pub max_distinct_resources: usize,
    pub max_distinct_routes: usize,
    /// Count only the strongest active timing signal and strongest active
    /// fanout signal. Other evidence stays additive. Off by default.
    pub group_correlated_signals: bool,
    /// Distinct successful GET paths allowed under one dynamic template
    /// within both the envelope and route-sweep windows. Ignores query
    /// variations. Zero disables this signal.
    pub max_distinct_reads_per_template: usize,
    pub min_machine_cadence_ms: u64,
    pub cadence_burst_count: usize,
    pub max_write_ratio_percent: u8,
    pub min_requests_for_write_ratio: usize,
    pub workflow_prerequisites: HashMap<String, Vec<String>>,
    pub role_workflow_prerequisites: HashMap<String, HashMap<String, Vec<String>>>,
    /// How long ago, in seconds, a workflow prerequisite may have been visited
    /// and still count. `0` means `window_seconds`. Set it longer than the
    /// window so a person who reads, thinks, then acts is not flagged.
    ///
    /// Prerequisites are checked against the policy-wide `behavioral_envelope`,
    /// so the engine reads this from there; a value on a role envelope is ignored.
    pub workflow_lookback_seconds: u64,
    pub llm_chain_min_ms: u64,
    pub llm_chain_max_ms: u64,
    pub llm_chain_min_routes: usize,
    /// The most requests the human client sends in one burst, such as a page
    /// load. A longer run scores `oversized_request_burst`. `0` turns it off.
    pub max_burst_requests: usize,
    /// Largest gap between two requests of the same burst.
    pub burst_gap_ms: u64,
    /// A write sent sooner than this after the request before it counts as
    /// fast. `0` turns `write_without_dwell` off.
    pub min_write_dwell_ms: u64,
    /// How many fast writes in the window it takes to score.
    pub fast_write_count: usize,
    /// Principal roles whose credentials are only ever used from the browser
    /// console (trimmed, lowercase). A request from one of them that the
    /// ingress classed as `non_browser` (see [`IdentityHeaders::client_class`])
    /// scores `non_console_client`. Empty turns the signal off.
    ///
    /// When the envelope that scores a request is a role envelope with an
    /// empty list, the engine uses the policy-wide `behavioral_envelope`'s
    /// list, so the roles need naming only once.
    pub console_only_roles: Vec<String>,
    /// Score of the `non_console_client` signal.
    pub non_console_client_score: i32,
    /// Session score at or above which a write is held for a presence check
    /// ([`crate::engine::Disposition::StepUp`]) instead of being forwarded.
    /// `0` turns step-up off. Set it below the shunt threshold: a session that
    /// reaches that is diverted, not challenged.
    pub step_up_threshold: i32,
    /// How long a verified step-up proof lets the session's low-impact writes
    /// through, in seconds, counted from the proof's `iat`. At most
    /// [`MAX_STEP_UP_TTL_SECONDS`].
    ///
    /// It never covers a high-impact write (one to a `command_routes` route):
    /// each of those needs a proof of its own, bound to that one action, so
    /// a person's approval of one action cannot be spent on another by an
    /// agent that shares the session.
    pub step_up_ttl_seconds: u64,
    /// Longest a step-up proof may live, in seconds: its `exp` may be at most
    /// this far past its `iat`, and at most this far past now. Also how long
    /// an issued challenge stays answerable. Default 120, at most
    /// [`MAX_STEP_UP_PROOF_MAX_AGE_SECONDS`]; written to the bundle only when
    /// it differs from the default.
    pub step_up_proof_max_age_seconds: u64,
    /// The `acr` values (authentication context class references) a step-up
    /// proof may carry, compared exactly. Empty accepts any proof, with or
    /// without an `acr`. Name here the value the login service issues only
    /// after user *verification* (a PIN or biometric), to refuse a proof that
    /// follows a bare touch. Written to the bundle only when non-empty.
    pub step_up_acr_values: Vec<String>,
    /// Routes whose writes always need a person's approval, whatever the
    /// session's score. Empty turns this off.
    ///
    /// A caller holding a valid credential who follows the allowed workflow
    /// gives the scorer nothing to object to, so a score threshold cannot
    /// protect an action that must not happen without the person. A write to
    /// one of these routes is held for a step-up bound to that exact action,
    /// as a `command_routes` write is, and each needs its own proof. It works
    /// with `step_up_threshold` at 0. Authorized agents are exempt, as they
    /// are from every step-up, and a caller that cannot be prompted is
    /// refused. Nobody can pass until a proof header and key are configured.
    pub approval_routes: Vec<String>,
    /// How many distinct paths may answer `404` to one session inside
    /// `not_found_window_seconds` before it is shunted for guessing
    /// identifiers (`unknown_id_guessing`). 0, the default, turns this off.
    ///
    /// The older `route_sweep` signal exempts verified principals, so that a
    /// unit on a lossy link is not penalised for its retries. A stolen
    /// credential is a verified principal too, and walks unknown identifiers
    /// unseen. This counts distinct paths, which a retry does not add to, and
    /// applies to every caller, authorized agents included. It is read from
    /// the policy-wide envelope only.
    pub max_distinct_not_found: usize,
    /// The window for `max_distinct_not_found`, 1 to 3600 seconds.
    pub not_found_window_seconds: u64,
    pub breadcrumb_canaries: Vec<String>,
    pub breadcrumb_canaries_upper: Vec<String>,
    pub breadcrumb_inject_routes: Vec<String>,
    /// Long-window budgets and review rule. Off unless the policy sets one.
    pub long_horizon: LongHorizon,
}

impl Default for BehavioralEnvelope {
    fn default() -> Self {
        Self {
            enabled: false,
            window_seconds: 30,
            max_distinct_resources: 4,
            max_distinct_routes: 6,
            group_correlated_signals: false,
            max_distinct_reads_per_template: 0,
            min_machine_cadence_ms: 250,
            cadence_burst_count: 8,
            max_write_ratio_percent: 70,
            min_requests_for_write_ratio: 6,
            workflow_prerequisites: HashMap::new(),
            role_workflow_prerequisites: HashMap::new(),
            workflow_lookback_seconds: 0,
            llm_chain_min_ms: 400,
            llm_chain_max_ms: 3500,
            llm_chain_min_routes: 4,
            max_burst_requests: 0,
            burst_gap_ms: 100,
            min_write_dwell_ms: 0,
            fast_write_count: 1,
            console_only_roles: Vec::new(),
            non_console_client_score: 35,
            step_up_threshold: 0,
            step_up_ttl_seconds: 300,
            step_up_proof_max_age_seconds: 120,
            step_up_acr_values: Vec::new(),
            approval_routes: Vec::new(),
            max_distinct_not_found: 0,
            not_found_window_seconds: 300,
            breadcrumb_canaries: Vec::new(),
            breadcrumb_canaries_upper: Vec::new(),
            breadcrumb_inject_routes: Vec::new(),
            long_horizon: LongHorizon::default(),
        }
    }
}

impl BehavioralEnvelope {
    /// True when a write to `norm_path` always needs a person's approval:
    /// see [`BehavioralEnvelope::approval_routes`].
    pub fn requires_approval(&self, norm_path: &str) -> bool {
        if self.approval_routes.is_empty() {
            return false;
        }
        let canon = PolicyConfig::canonicalize_route_path(norm_path).to_ascii_lowercase();
        self.approval_routes.contains(&canon)
    }
}

pub type BehavioralEnvelopeConfig = BehavioralEnvelope;

/// Which request headers carry caller identity in this deployment.
///
/// `cert` headers are set by the ingress after it has verified a client
/// certificate; the first one present names the principal. `session` headers
/// are client-controlled and only help tell unauthenticated callers apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityHeaders {
    pub cert: Vec<String>,
    pub session: Vec<String>,
    /// Headers in which the ingress reports what kind of client is calling,
    /// as it judged from the TLS and HTTP fingerprints: `browser` or
    /// `non_browser`, in any case. The first one present and non-blank
    /// decides; any other value, or none, is [`ClientClass::Unknown`].
    ///
    /// Trusted exactly like the `cert` headers: the ingress must set the
    /// header on every request and strip any copy the client sent, or a
    /// client can claim to be a browser. Empty by default, which leaves every
    /// caller unknown; written to the bundle only when non-empty.
    pub client_class: Vec<String>,
    /// Headers in which a retried request carries its step-up proof: the
    /// signed, short-lived token the login service issues after a
    /// user-verification ceremony (see [`crate::jwt::verify_step_up_proof`]).
    /// The first one present and non-blank is the proof.
    ///
    /// Unlike the other identity headers this one may come straight from the
    /// client: the engine trusts the token's signature, never the header.
    /// Empty by default, which means no step-up can be satisfied; written to
    /// the bundle only when non-empty.
    pub step_up_proof: Vec<String>,
}

impl Default for IdentityHeaders {
    fn default() -> Self {
        Self {
            cert: vec!["X-Client-Cert".to_string(), "X-Principal-Cert".to_string()],
            session: vec!["Cookie".to_string(), "X-Session-ID".to_string()],
            client_class: Vec::new(),
            step_up_proof: Vec::new(),
        }
    }
}

/// What kind of client sent a request, as the ingress classified it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClientClass {
    /// The ingress did not say, or said something unrecognised.
    #[default]
    Unknown,
    Browser,
    NonBrowser,
}

impl ClientClass {
    /// Read a header value: `browser` or `non_browser`, in any case, ignoring
    /// surrounding whitespace. Anything else is [`ClientClass::Unknown`].
    pub fn from_header_value(value: &str) -> Self {
        let value = value.trim();
        if value.eq_ignore_ascii_case("browser") {
            ClientClass::Browser
        } else if value.eq_ignore_ascii_case("non_browser") {
            ClientClass::NonBrowser
        } else {
            ClientClass::Unknown
        }
    }
}

impl IdentityHeaders {
    /// The value of the first certificate header present and non-blank.
    pub fn cert_value<'a>(&self, headers: &'a [(String, String)]) -> Option<&'a str> {
        self.cert
            .iter()
            .filter_map(|name| header_ci(headers, name))
            .map(str::trim)
            .find(|value| !value.is_empty())
    }

    /// The client class the ingress reported: the value of the first
    /// `client_class` header present and non-blank.
    pub fn client_class_of(&self, headers: &[(String, String)]) -> ClientClass {
        self.client_class
            .iter()
            .filter_map(|name| header_ci(headers, name))
            .find(|value| !value.trim().is_empty())
            .map_or(ClientClass::Unknown, ClientClass::from_header_value)
    }

    /// The step-up proof token the request carries: the trimmed value of the
    /// first `step_up_proof` header present and non-blank.
    pub fn step_up_proof_of<'a>(&self, headers: &'a [(String, String)]) -> Option<&'a str> {
        self.step_up_proof
            .iter()
            .filter_map(|name| header_ci(headers, name))
            .map(str::trim)
            .find(|value| !value.is_empty())
    }

    /// The values of the session headers, in declared order, blank when absent.
    pub fn session_values<'a>(&self, headers: &'a [(String, String)]) -> Vec<&'a str> {
        self.session
            .iter()
            .map(|name| header_ci(headers, name).unwrap_or(""))
            .collect()
    }
}

#[derive(Debug, Clone)]
pub struct PolicyConfig {
    pub policy_name: String,
    pub version: String,
    pub scope_route_prefix: String,
    pub scope_route_suffix: String,
    /// Further suffixes checked exactly as `scope_route_suffix` is, under the
    /// same prefix, so one scope rule can cover every per-resource route
    /// (`/position` and `/status`, say). Empty by default, and written to the
    /// bundle only when set.
    pub scope_route_suffixes: Vec<String>,
    /// `route -> [field]`: on that exact route, a query parameter or
    /// top-level JSON body field with one of these names holds a resource
    /// id, checked against `resource_scopes` as a scoped path id is, on any
    /// method. Empty by default.
    pub scope_resource_fields: HashMap<String, Vec<String>>,
    /// `route -> [field]`: as `scope_resource_fields`, but the field holds a
    /// scope name itself, which must be the caller's own. Empty by default.
    pub scope_value_fields: HashMap<String, Vec<String>>,
    /// Exact route to dot-separated JSON paths holding resource IDs. Arrays
    /// are traversed at every level. Only string leaves are checked.
    pub scope_resource_paths: HashMap<String, Vec<String>>,
    /// Like `scope_resource_paths`, for scope names instead of resource IDs.
    pub scope_value_paths: HashMap<String, Vec<String>>,
    /// Cap for anonymous responses and principals without an explicit
    /// `max_rows`. Absent by default. Set to 3 for the 0.5.0 fallback.
    pub default_max_rows: Option<usize>,
    pub principals: HashMap<String, PolicyPrincipal>,
    pub resource_scopes: HashMap<String, String>,
    /// Shared budget for partitioned GETs on the scoped resource routes.
    pub coordinated_reads: Option<CoordinatedReads>,
    /// Keep the strongest active score per evidence category across layers.
    pub independent_evidence: bool,
    /// Named rolling limits on responses delivered to verified principals.
    pub response_budgets: Vec<ResponseBudget>,
    /// Optional task grants for a task-only ingress.
    pub task_authorization: Option<crate::task::TaskPolicy>,
    /// Require a trusted, single-use action grant for each write.
    pub action_authorization: Option<crate::action::ActionPolicy>,
    /// Optional role-specific catalog navigation rules.
    pub catalog_workflows: Option<crate::catalog::CatalogWorkflows>,
    /// Ordered reads of overlapping records by several principals.
    pub campaign: Option<crate::campaign::Campaign>,
    /// Optional screening of proposed steps before forwarding.
    pub prospective_scoring: Option<ProspectiveScoring>,
    /// Opt-in online per-principal workload profiles.
    pub adaptive_baselines: Option<crate::adaptive::AdaptiveBaselines>,
    pub(crate) canary_markers: Vec<String>,
    pub(crate) canary_markers_upper: Vec<String>,
    pub sensitive_egress_values: Vec<SensitiveEgressGroup>,
    pub command_routes: Vec<String>,
    pub restricted_prefixes: Vec<String>,
    pub immutable_fields: Vec<String>,
    pub allowed_body_fields: HashMap<String, Vec<String>>,
    pub ownership_routes: Vec<String>,
    pub serialized_routes: Vec<String>,
    pub behavioral_envelope: Option<BehavioralEnvelope>,
    pub role_envelopes: HashMap<String, BehavioralEnvelope>,
    pub role_allowed_transitions: HashMap<String, HashMap<String, Vec<String>>>,
    pub raw_text_fields: HashMap<String, Vec<String>>,
    pub per_session_canaries: bool,
    /// What a bearer token must carry. Written to the bundle as `token_rules`
    /// only when some rule is set.
    pub token_rules: TokenRules,
    pub twin_routes: Vec<TwinRouteSpec>,
    /// Headers that carry caller identity. Written to the bundle as
    /// `identity_headers` only when it differs from the default.
    pub identity_headers: IdentityHeaders,
    pub(crate) sha256: String,
    pub(crate) hmac_sig: String,
    pub(crate) ed25519_sig: String,
    pub(crate) ed25519_verified: bool,
}

impl PolicyConfig {
    /// Canary markers. Any appearance in a request or response is a tripwire.
    pub fn canary_markers(&self) -> &[String] {
        &self.canary_markers
    }

    /// Replace the canary markers. The case-folded copies used for matching
    /// are rebuilt with them, so the two can never drift apart.
    pub fn set_canary_markers<I, S>(&mut self, markers: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.canary_markers = markers.into_iter().map(Into::into).collect();
        self.canary_markers_upper = self
            .canary_markers
            .iter()
            .map(|m| m.to_ascii_uppercase())
            .collect();
    }

    /// SHA-256 of the policy's canonical unsigned form, as loaded or as of the
    /// last [`refresh_digest`](Self::refresh_digest).
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// The bundle's `hmac_sig`, empty if it carried none.
    pub fn hmac_sig(&self) -> &str {
        &self.hmac_sig
    }

    /// The bundle's `ed25519_sig`, empty if it carried none.
    pub fn ed25519_sig(&self) -> &str {
        &self.ed25519_sig
    }

    /// True only when the bundle's Ed25519 signature was verified at load.
    /// It cannot be set from outside: it is a record of what the loader checked.
    pub fn ed25519_verified(&self) -> bool {
        self.ed25519_verified
    }

    /// Recompute the digest after editing a policy in code. The signatures
    /// covered the old contents, so they are dropped and the policy is no
    /// longer reported as verified.
    pub fn refresh_digest(&mut self) {
        self.hmac_sig.clear();
        self.ed25519_sig.clear();
        self.ed25519_verified = false;
        self.sha256 = sha256_hex(self.canonical_unsigned_json().as_bytes());
    }

    /// A policy that declares nothing: no principals, scopes, canaries or routes.
    ///
    /// Every policy-driven layer is inert under it, which makes it the neutral
    /// starting point for hosts that build a policy in code rather than loading
    /// a signed bundle.
    pub fn empty() -> Self {
        let mut cfg = Self {
            policy_name: "empty".to_string(),
            version: "0.0.0".to_string(),
            scope_route_prefix: String::new(),
            scope_route_suffix: String::new(),
            scope_route_suffixes: Vec::new(),
            scope_resource_fields: HashMap::new(),
            scope_value_fields: HashMap::new(),
            scope_resource_paths: HashMap::new(),
            scope_value_paths: HashMap::new(),
            default_max_rows: None,
            principals: HashMap::new(),
            resource_scopes: HashMap::new(),
            coordinated_reads: None,
            independent_evidence: false,
            response_budgets: Vec::new(),
            task_authorization: None,
            action_authorization: None,
            catalog_workflows: None,
            adaptive_baselines: None,
            campaign: None,
            prospective_scoring: None,
            canary_markers: Vec::new(),
            canary_markers_upper: Vec::new(),
            sensitive_egress_values: Vec::new(),
            command_routes: Vec::new(),
            restricted_prefixes: Vec::new(),
            immutable_fields: Vec::new(),
            allowed_body_fields: HashMap::new(),
            ownership_routes: Vec::new(),
            serialized_routes: Vec::new(),
            behavioral_envelope: None,
            role_envelopes: HashMap::new(),
            role_allowed_transitions: HashMap::new(),
            raw_text_fields: HashMap::new(),
            per_session_canaries: false,
            token_rules: TokenRules::default(),
            twin_routes: Vec::new(),
            identity_headers: IdentityHeaders::default(),
            sha256: String::new(),
            hmac_sig: String::new(),
            ed25519_sig: String::new(),
            ed25519_verified: false,
        };
        cfg.sha256 = sha256_hex(cfg.canonical_unsigned_json().as_bytes());
        cfg
    }

    /// Authenticate a principal via the policy's certificate headers first
    /// (100% backward compatible), falling back to RFC 7519 HS256 JWT in `Authorization: Bearer`
    /// when `jwt_secret` is configured.
    pub fn authenticate_principal_with_jwt_secret(
        &self,
        headers: &[(String, String)],
        jwt_secret: Option<&[u8]>,
        now_unix_s: u64,
        crypto: &dyn CryptoProvider,
    ) -> Option<PolicyPrincipal> {
        self.authenticate_with_claims(headers, jwt_secret, now_unix_s, crypto)
            .map(|(principal, _)| principal)
    }

    /// Authenticate via cert header or HS256 JWT, returning both the resolved `PolicyPrincipal`
    /// and optional verified `JwtClaims` (present when authenticated via Bearer JWT).
    pub fn authenticate_with_claims(
        &self,
        headers: &[(String, String)],
        jwt_secret: Option<&[u8]>,
        now_unix_s: u64,
        crypto: &dyn CryptoProvider,
    ) -> Option<(PolicyPrincipal, Option<crate::jwt::JwtClaims>)> {
        // Only the first certificate header present is consulted.
        let first_cert = self
            .identity_headers
            .cert
            .iter()
            .find_map(|name| header_ci(headers, name))
            .map(str::trim);
        if let Some(principal) = first_cert.and_then(|cert| self.principals.get(cert)) {
            // A certificate normally settles identity by itself. Where the
            // policy says this actor class must also carry a capability token,
            // a token issued to the same principal rides along; one issued to
            // anybody else is ignored, and the engine refuses the request.
            let claims = (self.task_authorization.is_some()
                || self.token_rules.required_for(principal.actor_class()))
            .then(|| Self::extract_jwt_claims(headers, jwt_secret, now_unix_s, crypto))
            .flatten()
            .filter(|c| c.sub == principal.principal_id)
            .filter(|c| self.token_rules.accepts(c, now_unix_s));
            return Some((principal.clone(), claims));
        }

        let claims = Self::extract_jwt_claims(headers, jwt_secret, now_unix_s, crypto)?;
        if claims.sub.is_empty() || claims.principal_scope.is_empty() {
            return None;
        }
        if !self.token_rules.accepts(&claims, now_unix_s) {
            return None;
        }
        let principal = PolicyPrincipal {
            principal_id: claims.sub.clone(),
            scope: claims.principal_scope.clone(),
            max_rows: claims.max_rows,
            role: claims.role.clone().unwrap_or_default(),
            principal_type: claims.actor_class().unwrap_or("human").to_string(),
        };
        Some((principal, Some(claims)))
    }

    /// Verify and extract HS256 `JwtClaims` from `Authorization: Bearer <token>` if present.
    /// `now_unix_s` is the time the token's `exp`/`nbf` are judged against.
    pub fn extract_jwt_claims(
        headers: &[(String, String)],
        jwt_secret: Option<&[u8]>,
        now_unix_s: u64,
        crypto: &dyn CryptoProvider,
    ) -> Option<crate::jwt::JwtClaims> {
        let secret = jwt_secret.filter(|s| !s.is_empty())?;
        let token = extract_bearer_token(headers)?;
        crate::jwt::verify_hs256_jwt(token, secret, now_unix_s, crypto).ok()
    }

    /// Look up the authorized scope/scope for a resource identifier.
    pub fn resource_scope(&self, resource_id: &str) -> Option<&str> {
        self.resource_scopes.get(resource_id).map(|s| s.as_str())
    }

    /// The field names on `norm_path` that hold a resource id and those that
    /// hold a scope name: see [`PolicyConfig::scope_resource_fields`]. The
    /// route is matched exactly once canonicalised, ignoring case.
    pub fn scoped_fields_for(&self, norm_path: &str) -> (&[String], &[String]) {
        if self.scope_resource_fields.is_empty() && self.scope_value_fields.is_empty() {
            return (&[], &[]);
        }
        let canon = Self::canonicalize_route_path(norm_path).to_ascii_lowercase();
        self.scoped_fields_on_route(&canon)
    }

    pub(crate) fn scoped_fields_on_route(&self, route: &str) -> (&[String], &[String]) {
        (
            self.scope_resource_fields
                .get(route)
                .map_or(&[], Vec::as_slice),
            self.scope_value_fields
                .get(route)
                .map_or(&[], Vec::as_slice),
        )
    }

    /// Canonicalize a URL path for parser-differential-free matching:
    /// collapses repeated slashes (`//` -> `/`), drops `.` segments (`/./`),
    /// strips per-segment matrix parameters (`;foo`), and trims trailing `/`.
    pub fn canonicalize_route_path(norm_path: &str) -> String {
        let mut path = String::new();
        for seg in norm_path.split('/') {
            let clean = seg.split_once(';').map_or(seg, |(part, _)| part);
            if !clean.is_empty() && clean != "." {
                path.push('/');
                path.push_str(clean);
            }
        }
        if path.is_empty() {
            path.push('/');
        }
        path
    }

    /// Extract `{resource_id}` from `<scope_route_prefix>{resource_id}<scope_route_suffix>`
    /// using canonicalized, case-insensitive prefix/suffix matching (prevents `/api/users/1`,
    /// `/API/USERS/1`, `/api/Users//1`, `/api/./Users/1`, `/api/Users;foo/1` differentials).
    pub fn extract_scoped_resource(&self, norm_path: &str) -> Option<String> {
        self.scoped_action(norm_path).map(|(id, _)| id)
    }

    pub(crate) fn scoped_action(&self, norm_path: &str) -> Option<(String, &str)> {
        if self.scope_route_prefix.is_empty() {
            return None;
        }
        let canon = Self::canonicalize_route_path(norm_path);
        let canon_lower = canon.to_ascii_lowercase();

        let pref_canon = Self::canonicalize_route_path(&self.scope_route_prefix);
        let pref_lower = if pref_canon == "/" {
            "/".to_string()
        } else {
            format!("{}/", pref_canon.to_ascii_lowercase())
        };
        if !canon_lower.starts_with(&pref_lower) {
            return None;
        }
        let rest_orig = &canon[pref_lower.len()..];
        let rest_lower = &canon_lower[pref_lower.len()..];

        std::iter::once(&self.scope_route_suffix)
            .chain(&self.scope_route_suffixes)
            .find_map(|suffix| {
                let resource_id = if suffix.is_empty() {
                    rest_orig
                } else {
                    let suf_canon = Self::canonicalize_route_path(suffix);
                    let suf_lower = suf_canon.to_ascii_lowercase();
                    if !rest_lower.ends_with(&suf_lower) || rest_orig.len() <= suf_lower.len() {
                        return None;
                    }
                    &rest_orig[..rest_orig.len() - suf_lower.len()]
                };
                (!resource_id.is_empty() && !resource_id.contains('/'))
                    .then(|| (resource_id.to_string(), suffix.as_str()))
            })
    }

    /// Return true if `norm_path` matches any configured command-execution route
    /// (canonicalized, case-insensitive).
    pub fn is_command_route(&self, norm_path: &str) -> bool {
        let canon_lower = Self::canonicalize_route_path(norm_path).to_ascii_lowercase();
        self.command_routes
            .iter()
            .any(|r| Self::canonicalize_route_path(r).to_ascii_lowercase() == canon_lower)
    }

    /// Return true if `norm_path` hits any policy-restricted sensitive path prefix
    /// (canonicalized exact segment or descendant path, case-insensitive).
    pub fn is_restricted_prefix(&self, norm_path: &str) -> bool {
        if self.restricted_prefixes.is_empty() {
            return false;
        }
        let lower = Self::canonicalize_route_path(norm_path).to_ascii_lowercase();
        self.restricted_prefixes.iter().any(|prefix| {
            let p = Self::canonicalize_route_path(prefix).to_ascii_lowercase();
            lower == p
                || lower
                    .strip_prefix(p.as_str())
                    .map(|rest| rest.starts_with('/'))
                    .unwrap_or(false)
        })
    }

    /// Return the configured allowlist of top-level body fields for `norm_path`, if any.
    /// Matches exact canonical route or parent prefix (e.g. `/api/orders` matches `/api/orders/42`).
    pub fn allowed_body_fields_for(&self, norm_path: &str) -> Option<&[String]> {
        if self.allowed_body_fields.is_empty() {
            return None;
        }
        let canon = Self::canonicalize_route_path(norm_path).to_ascii_lowercase();
        if let Some(v) = self.allowed_body_fields.get(&canon) {
            return Some(v.as_slice());
        }
        for (route_pref, fields) in &self.allowed_body_fields {
            if canon.starts_with(&format!("{}/", route_pref)) {
                return Some(fields.as_slice());
            }
        }
        None
    }

    /// If `norm_path` matches `<ownership_route>` (collection) or `<ownership_route>/<id>` (item),
    /// return `(canonical_prefix, Option<resource_id>)`.
    pub fn match_ownership_route(&self, norm_path: &str) -> Option<(String, Option<String>)> {
        if self.ownership_routes.is_empty() {
            return None;
        }
        let canon = Self::canonicalize_route_path(norm_path);
        let canon_lower = canon.to_ascii_lowercase();
        for pref in &self.ownership_routes {
            if canon_lower == *pref {
                return Some((pref.clone(), None));
            }
            let with_slash = format!("{}/", pref);
            if canon_lower.starts_with(&with_slash) {
                let rest = &canon[with_slash.len()..];
                if !rest.is_empty() && !rest.contains('/') {
                    return Some((pref.clone(), Some(rest.to_string())));
                }
            }
        }
        None
    }

    /// Return true if `norm_path` matches any configured race-condition `serialized_routes`.
    pub fn is_serialized_route(&self, norm_path: &str) -> bool {
        if self.serialized_routes.is_empty() {
            return false;
        }
        let canon = Self::canonicalize_route_path(norm_path).to_ascii_lowercase();
        self.serialized_routes
            .iter()
            .any(|r| canon == *r || canon.starts_with(&format!("{}/", r)))
    }

    /// Check whether `text` contains any policy canary marker (case-insensitive).
    pub fn contains_canary_raw(&self, text: &str) -> bool {
        if self.canary_markers_upper.is_empty() {
            return false;
        }
        let upper = text.to_ascii_uppercase();
        self.canary_markers_upper
            .iter()
            .any(|marker| upper.contains(marker.as_str()))
    }

    /// Check whether `text` hits any in-path breadcrumb decoy canary configured in `behavioral_envelope`.
    pub fn contains_breadcrumb_canary(&self, text: &str) -> bool {
        let Some(ref env) = self.behavioral_envelope else {
            return false;
        };
        if !env.enabled || env.breadcrumb_canaries_upper.is_empty() {
            return false;
        }
        let upper = text.to_ascii_uppercase();
        env.breadcrumb_canaries_upper
            .iter()
            .any(|marker| upper.contains(marker.as_str()))
    }

    /// Look up workflow prerequisite routes for `norm_path` from `behavioral_envelope`.
    pub fn workflow_prerequisites_for(&self, norm_path: &str) -> Option<&[String]> {
        let env = self.behavioral_envelope.as_ref()?;
        if !env.enabled || env.workflow_prerequisites.is_empty() {
            return None;
        }
        let canon = Self::canonicalize_route_path(norm_path).to_ascii_lowercase();
        if let Some(v) = env.workflow_prerequisites.get(&canon) {
            return Some(v.as_slice());
        }
        for (target_pref, prereqs) in &env.workflow_prerequisites {
            if canon.starts_with(&format!("{}/", target_pref)) {
                return Some(prereqs.as_slice());
            }
        }
        None
    }

    /// Look up role- or scope-scoped workflow prerequisite routes for `norm_path`,
    /// falling back to global `workflow_prerequisites_for(norm_path)`.
    pub fn workflow_prerequisites_for_principal(
        &self,
        norm_path: &str,
        principal: Option<&PolicyPrincipal>,
    ) -> Option<&[String]> {
        let env = self.behavioral_envelope.as_ref()?;
        if !env.enabled {
            return None;
        }
        let canon = Self::canonicalize_route_path(norm_path).to_ascii_lowercase();
        if let Some(p) = principal {
            if !env.role_workflow_prerequisites.is_empty() {
                let lookup_in = |key: &str| -> Option<&[String]> {
                    let map = env.role_workflow_prerequisites.get(key)?;
                    if let Some(v) = map.get(&canon) {
                        return Some(v.as_slice());
                    }
                    for (target_pref, prereqs) in map {
                        if canon.starts_with(&format!("{}/", target_pref)) {
                            return Some(prereqs.as_slice());
                        }
                    }
                    None
                };

                let role_key = p.role.trim().to_ascii_lowercase();
                if !role_key.is_empty() {
                    if let Some(prereqs) = lookup_in(&role_key) {
                        return Some(prereqs);
                    }
                }
                let scope_key = p.scope.trim().to_ascii_lowercase();
                if !scope_key.is_empty() {
                    if let Some(prereqs) = lookup_in(&scope_key) {
                        return Some(prereqs);
                    }
                }
            }
        }
        self.workflow_prerequisites_for(norm_path)
    }

    /// Return true if passive decoy breadcrumb injection is enabled for `norm_path`.
    pub fn should_inject_breadcrumb(&self, norm_path: &str) -> bool {
        let Some(ref env) = self.behavioral_envelope else {
            return false;
        };
        if !env.enabled
            || env.breadcrumb_canaries.is_empty()
            || env.breadcrumb_inject_routes.is_empty()
        {
            return false;
        }
        let canon = Self::canonicalize_route_path(norm_path).to_ascii_lowercase();
        env.breadcrumb_inject_routes.iter().any(|route| {
            let r = Self::canonicalize_route_path(route).to_ascii_lowercase();
            canon == r || (r != "/" && canon.starts_with(&format!("{}/", r)))
        })
    }

    /// Return the primary configured breadcrumb canary token when `behavioral_envelope` is enabled.
    pub fn primary_breadcrumb_canary(&self) -> Option<&str> {
        let env = self.behavioral_envelope.as_ref()?;
        if !env.enabled {
            return None;
        }
        env.breadcrumb_canaries.first().map(|s| s.as_str())
    }

    /// Look up an optional per-role or per-actor-class `BehavioralEnvelope` override
    /// from `self.role_envelopes` (case-insensitive).
    pub fn envelope_for_role(&self, role_or_type: &str) -> Option<&BehavioralEnvelope> {
        if self.role_envelopes.is_empty() {
            return None;
        }
        let key = role_or_type.trim().to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
        self.role_envelopes.get(&key)
    }

    /// Resolve the effective `BehavioralEnvelope` for `(role, actor_class)`:
    /// checks `role_envelopes[role]`, then `role_envelopes[actor_class]`, then global `behavioral_envelope`.
    pub fn effective_envelope(&self, role: &str, actor_class: &str) -> Option<&BehavioralEnvelope> {
        self.envelope_for_role(role)
            .or_else(|| self.envelope_for_role(actor_class))
            .or(self.behavioral_envelope.as_ref())
    }

    /// Look up allowed next routes for `(role, from_route)` from `self.role_allowed_transitions`.
    /// Matches exact canonicalized `from_route` first, then longest matching canonical parent prefix.
    pub fn allowed_transitions_for(&self, role: &str, from_route: &str) -> Option<&[String]> {
        if self.role_allowed_transitions.is_empty() {
            return None;
        }
        let role_key = role.trim().to_ascii_lowercase();
        if role_key.is_empty() {
            return None;
        }
        let role_map = self.role_allowed_transitions.get(&role_key)?;
        let canon_from = Self::canonicalize_route_path(from_route).to_ascii_lowercase();
        if let Some(nexts) = role_map.get(&canon_from) {
            return Some(nexts.as_slice());
        }
        let mut best: Option<(usize, &[String])> = None;
        for (route_pref, nexts) in role_map {
            if route_pref != "/"
                && canon_from.starts_with(&format!("{}/", route_pref))
                && best.map(|(len, _)| route_pref.len() > len).unwrap_or(true)
            {
                best = Some((route_pref.len(), nexts.as_slice()));
            }
        }
        best.map(|(_, s)| s)
    }

    /// Look up declarative `raw_text_fields` exempted from SQLi/CMDi syntax checks on `norm_path`.
    /// Matches exact canonicalized route first, then longest matching canonical parent prefix.
    pub fn raw_text_fields_for(&self, norm_path: &str) -> Option<&[String]> {
        if self.raw_text_fields.is_empty() {
            return None;
        }
        let canon = Self::canonicalize_route_path(norm_path).to_ascii_lowercase();
        if let Some(fields) = self.raw_text_fields.get(&canon) {
            return Some(fields.as_slice());
        }
        let mut best: Option<(usize, &[String])> = None;
        for (route_pref, fields) in &self.raw_text_fields {
            if route_pref != "/"
                && canon.starts_with(&format!("{}/", route_pref))
                && best.map(|(len, _)| route_pref.len() > len).unwrap_or(true)
            {
                best = Some((route_pref.len(), fields.as_slice()));
            }
        }
        best.map(|(_, s)| s)
    }
}

fn header_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn extract_bearer_token(headers: &[(String, String)]) -> Option<&str> {
    let raw = header_ci(headers, "Authorization")?.trim();
    if raw.len() <= 6 || !raw[..6].eq_ignore_ascii_case("bearer") {
        return None;
    }
    let rest = &raw[6..];
    if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}
