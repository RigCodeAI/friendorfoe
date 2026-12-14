//! Declarative, application-agnostic policy: parsing and integrity verification.
//!
//! Parses a signed policy bundle, verifies its canonical SHA-256 digest (and,
//! when the host supplies keys, its HMAC-SHA256 and Ed25519 signatures), and
//! provides principals, resource scopes, canary markers, command routes and
//! sensitive egress groups to the detection layers.

use std::collections::HashMap;
use std::fmt::Write as _;

pub use crate::consumption::ResponseBudget;
use crate::crypto::{ct_eq, decode_hex_fixed, hex_lower, CryptoProvider};
use crate::error::PolicyError;
use crate::json::{parse_json, JsonValue};
use crate::sha256::sha256_hex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyPrincipal {
    pub principal_id: String,
    pub scope: String,
    pub max_rows: usize,
    pub role: String,
    pub principal_type: String,
}

impl Default for PolicyPrincipal {
    fn default() -> Self {
        Self {
            principal_id: String::new(),
            scope: String::new(),
            max_rows: 3,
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
            principals: HashMap::new(),
            resource_scopes: HashMap::new(),
            coordinated_reads: None,
            independent_evidence: false,
            response_budgets: Vec::new(),
            task_authorization: None,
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

    /// Parse and cryptographically verify a policy bundle JSON string.
    ///
    /// Always verifies the canonical SHA-256 digest over all unsigned fields; if
    /// `secret` is `Some`, also verifies `hmac_sig` using constant-time HMAC-SHA256.
    pub fn from_json_str_with_secret(
        raw: &str,
        secret: Option<&str>,
        crypto: &dyn CryptoProvider,
    ) -> Result<Self, PolicyError> {
        Self::from_json_str_with_keys(raw, secret, None, crypto)
    }

    /// Parse and cryptographically verify a policy bundle JSON string with optional
    /// HMAC-SHA256 secret and/or RFC 8032 Ed25519 32-byte hex public key.
    pub fn from_json_str_with_keys(
        raw: &str,
        secret: Option<&str>,
        ed25519_pubkey_hex: Option<&str>,
        crypto: &dyn CryptoProvider,
    ) -> Result<Self, PolicyError> {
        let root = parse_json(raw).map_err(PolicyError::InvalidJson)?;
        let attestation = verify_bundle(&root, secret, ed25519_pubkey_hex, crypto)?;
        Self::from_verified_root(&root, attestation).map_err(PolicyError::Invalid)
    }

    /// Build the policy from a bundle whose integrity has already been checked.
    /// Shape errors are plain messages; the caller wraps them in `PolicyError::Invalid`.
    fn from_verified_root(root: &JsonValue, attestation: Attestation) -> Result<Self, String> {
        let policy_name = root
            .get("policy_name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "policy missing non-empty 'policy_name'".to_string())?
            .to_string();
        let canary_markers = string_list(root, "canary_markers", |s| {
            (!s.is_empty()).then(|| s.to_string())
        });
        let canary_markers_upper = canary_markers
            .iter()
            .map(|m| m.to_ascii_uppercase())
            .collect();
        let canonical_route = |s: &str| {
            let canon = Self::canonicalize_route_path(s).to_ascii_lowercase();
            (canon != "/").then_some(canon)
        };

        let coordinated_reads = root
            .get("coordinated_reads")
            .map(CoordinatedReads::parse)
            .transpose()?;
        if coordinated_reads.is_some()
            && (str_field(root, "scope_route_prefix", "").trim().is_empty()
                || root
                    .get("resource_scopes")
                    .and_then(JsonValue::as_object)
                    .is_none_or(|m| m.is_empty()))
        {
            return Err("coordinated_reads requires scope_route_prefix and resource_scopes".into());
        }
        let mut flags = root
            .as_object()
            .unwrap_or_default()
            .iter()
            .filter(|(k, _)| k == "independent_evidence");
        let independent_evidence = match flags.next() {
            None => false,
            Some((_, value)) if flags.next().is_none() => value
                .as_bool()
                .ok_or("independent_evidence must be boolean")?,
            _ => return Err("duplicate independent_evidence".into()),
        };
        Ok(Self {
            independent_evidence,
            coordinated_reads,
            response_budgets: ResponseBudget::parse_all(root)?,
            task_authorization: crate::task::TaskPolicy::parse(root)?,
            catalog_workflows: crate::catalog::CatalogWorkflows::parse(root)?,
            campaign: crate::campaign::Campaign::parse(root)?,
            prospective_scoring: ProspectiveScoring::parse(root)?,
            adaptive_baselines: crate::adaptive::AdaptiveBaselines::parse(root)?,
            policy_name,
            version: str_field(root, "version", "1.0.0"),
            scope_route_prefix: str_field(root, "scope_route_prefix", ""),
            scope_route_suffix: str_field(root, "scope_route_suffix", ""),
            scope_route_suffixes: string_list(root, "scope_route_suffixes", |s| {
                let suffix = s.trim();
                (!suffix.is_empty()).then(|| suffix.to_string())
            }),
            principals: parse_principals(root)?,
            scope_resource_fields: route_field_map(root, "scope_resource_fields", false),
            scope_value_fields: route_field_map(root, "scope_value_fields", false),
            scope_resource_paths: scope_paths(root, "scope_resource_paths")?,
            scope_value_paths: scope_paths(root, "scope_value_paths")?,
            resource_scopes: parse_resource_scopes(root)?,
            canary_markers,
            canary_markers_upper,
            sensitive_egress_values: parse_sensitive_egress(root)?,
            command_routes: string_list(root, "command_routes", |s| {
                let trimmed = s.trim_end_matches('/');
                (!trimmed.is_empty()).then(|| trimmed.to_string())
            }),
            restricted_prefixes: string_list(root, "restricted_prefixes", |s| {
                let trimmed = s.trim_end_matches('/');
                (!trimmed.is_empty()).then(|| trimmed.to_ascii_lowercase())
            }),
            immutable_fields: string_list(root, "immutable_fields", |s| {
                let trimmed = s.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_ascii_lowercase())
            }),
            allowed_body_fields: route_field_map(root, "allowed_body_fields", true),
            ownership_routes: string_list(root, "ownership_routes", canonical_route),
            serialized_routes: string_list(root, "serialized_routes", canonical_route),
            behavioral_envelope: root
                .get("behavioral_envelope")
                .and_then(Self::parse_behavioral_envelope),
            role_envelopes: parse_role_envelopes(root),
            role_allowed_transitions: parse_role_transitions(root),
            raw_text_fields: route_field_map(root, "raw_text_fields", false),
            per_session_canaries: root
                .get("per_session_canaries")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            token_rules: TokenRules::from_json(root),
            twin_routes: parse_twin_routes(root),
            identity_headers: parse_identity_headers(root),
            sha256: attestation.sha256,
            hmac_sig: attestation.hmac_sig,
            ed25519_sig: attestation.ed25519_sig,
            ed25519_verified: attestation.ed25519_verified,
        })
    }

    fn parse_behavioral_envelope(be_val: &JsonValue) -> Option<BehavioralEnvelope> {
        be_val.as_object()?;
        let uint =
            |key: &str, default: u64| be_val.get(key).and_then(|v| v.as_u64()).unwrap_or(default);
        let score = |key: &str, default: u64| uint(key, default).min(MAX_SCORE_SETTING) as i32;
        let canonical_route = |s: &str| {
            let canon = Self::canonicalize_route_path(s).to_ascii_lowercase();
            (canon != "/").then_some(canon)
        };

        let workflow_prerequisites = be_val
            .get("workflow_prerequisites")
            .and_then(|v| v.as_object())
            .map(parse_prerequisite_map)
            .unwrap_or_default();

        let mut role_workflow_prerequisites = HashMap::new();
        if let Some(rwf_obj) = be_val
            .get("role_workflow_prerequisites")
            .and_then(|v| v.as_object())
        {
            for (role_k, routes_v) in rwf_obj {
                let role_key = role_k.trim().to_ascii_lowercase();
                if role_key.is_empty() {
                    continue;
                }
                if let Some(routes_obj) = routes_v.as_object() {
                    let route_map = parse_prerequisite_map(routes_obj);
                    if !route_map.is_empty() {
                        role_workflow_prerequisites.insert(role_key, route_map);
                    }
                }
            }
        }

        let breadcrumb_canaries = string_list(be_val, "breadcrumb_canaries", |s| {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        });
        let breadcrumb_canaries_upper = breadcrumb_canaries
            .iter()
            .map(|c| c.to_ascii_uppercase())
            .collect();

        Some(BehavioralEnvelope {
            enabled: be_val
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
            window_seconds: uint("window_seconds", 30).clamp(5, 3600),
            max_distinct_resources: uint("max_distinct_resources", 4) as usize,
            max_distinct_routes: uint("max_distinct_routes", 6) as usize,
            group_correlated_signals: be_val
                .get("group_correlated_signals")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            max_distinct_reads_per_template: uint("max_distinct_reads_per_template", 0) as usize,
            min_machine_cadence_ms: uint("min_machine_cadence_ms", 250),
            cadence_burst_count: uint("cadence_burst_count", 8) as usize,
            max_write_ratio_percent: uint("max_write_ratio_percent", 70).min(100) as u8,
            min_requests_for_write_ratio: uint("min_requests_for_write_ratio", 6) as usize,
            workflow_prerequisites,
            role_workflow_prerequisites,
            workflow_lookback_seconds: uint("workflow_lookback_seconds", 0)
                .min(MAX_WORKFLOW_LOOKBACK_SECONDS),
            llm_chain_min_ms: uint("llm_chain_min_ms", 400),
            llm_chain_max_ms: uint("llm_chain_max_ms", 3500),
            llm_chain_min_routes: uint("llm_chain_min_routes", 4) as usize,
            max_burst_requests: uint("max_burst_requests", 0) as usize,
            burst_gap_ms: uint("burst_gap_ms", 100),
            min_write_dwell_ms: uint("min_write_dwell_ms", 0),
            fast_write_count: uint("fast_write_count", 1).max(1) as usize,
            console_only_roles: string_list(be_val, "console_only_roles", |s| {
                let role = s.trim().to_ascii_lowercase();
                (!role.is_empty()).then_some(role)
            }),
            non_console_client_score: score("non_console_client_score", 35),
            step_up_threshold: score("step_up_threshold", 0),
            step_up_ttl_seconds: uint("step_up_ttl_seconds", 300).min(MAX_STEP_UP_TTL_SECONDS),
            step_up_proof_max_age_seconds: uint("step_up_proof_max_age_seconds", 120)
                .clamp(1, MAX_STEP_UP_PROOF_MAX_AGE_SECONDS),
            step_up_acr_values: string_list(be_val, "step_up_acr_values", |s| {
                let acr = s.trim();
                (!acr.is_empty()).then(|| acr.to_string())
            }),
            approval_routes: string_list(be_val, "approval_routes", |s| {
                let route = PolicyConfig::canonicalize_route_path(s.trim()).to_ascii_lowercase();
                (!route.is_empty() && route != "/").then_some(route)
            }),
            max_distinct_not_found: uint("max_distinct_not_found", 0).min(MAX_DISTINCT_NOT_FOUND)
                as usize,
            not_found_window_seconds: uint("not_found_window_seconds", 300)
                .clamp(1, MAX_NOT_FOUND_WINDOW_SECONDS),
            breadcrumb_canaries,
            breadcrumb_canaries_upper,
            breadcrumb_inject_routes: string_list(
                be_val,
                "breadcrumb_inject_routes",
                canonical_route,
            ),
            long_horizon: be_val
                .get("long_horizon")
                .filter(|v| v.as_object().is_some())
                .map(LongHorizon::from_json)
                .unwrap_or_default(),
        })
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
            max_rows: claims.max_rows.max(1),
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
        let mut parts: Vec<&str> = Vec::new();
        for seg in norm_path.split('/') {
            let clean = seg.split(';').next().unwrap_or("");
            if clean.is_empty() || clean == "." {
                continue;
            }
            parts.push(clean);
        }
        if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        }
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

    fn behavioral_envelope_to_json(env: &BehavioralEnvelope) -> JsonValue {
        let mut wf_entries: Vec<(String, JsonValue)> = env
            .workflow_prerequisites
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    JsonValue::Array(v.iter().map(|s| JsonValue::String(s.clone())).collect()),
                )
            })
            .collect();
        wf_entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut rwf_entries: Vec<(String, JsonValue)> = env
            .role_workflow_prerequisites
            .iter()
            .map(|(role_k, routes)| {
                let mut r_entries: Vec<(String, JsonValue)> = routes
                    .iter()
                    .map(|(rk, rv)| {
                        (
                            rk.clone(),
                            JsonValue::Array(
                                rv.iter().map(|s| JsonValue::String(s.clone())).collect(),
                            ),
                        )
                    })
                    .collect();
                r_entries.sort_by(|a, b| a.0.cmp(&b.0));
                (role_k.clone(), JsonValue::Object(r_entries))
            })
            .collect();
        rwf_entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut fields = vec![
            (
                "breadcrumb_canaries".to_string(),
                JsonValue::Array(
                    env.breadcrumb_canaries
                        .iter()
                        .map(|s| JsonValue::String(s.clone()))
                        .collect(),
                ),
            ),
            (
                "breadcrumb_inject_routes".to_string(),
                JsonValue::Array(
                    env.breadcrumb_inject_routes
                        .iter()
                        .map(|s| JsonValue::String(s.clone()))
                        .collect(),
                ),
            ),
            (
                "cadence_burst_count".to_string(),
                JsonValue::Number(env.cadence_burst_count as f64),
            ),
            ("enabled".to_string(), JsonValue::Bool(env.enabled)),
            (
                "llm_chain_max_ms".to_string(),
                JsonValue::Number(env.llm_chain_max_ms as f64),
            ),
            (
                "llm_chain_min_ms".to_string(),
                JsonValue::Number(env.llm_chain_min_ms as f64),
            ),
            (
                "llm_chain_min_routes".to_string(),
                JsonValue::Number(env.llm_chain_min_routes as f64),
            ),
            (
                "max_distinct_resources".to_string(),
                JsonValue::Number(env.max_distinct_resources as f64),
            ),
            (
                "max_distinct_routes".to_string(),
                JsonValue::Number(env.max_distinct_routes as f64),
            ),
            (
                "max_write_ratio_percent".to_string(),
                JsonValue::Number(env.max_write_ratio_percent as f64),
            ),
            (
                "min_machine_cadence_ms".to_string(),
                JsonValue::Number(env.min_machine_cadence_ms as f64),
            ),
            (
                "min_requests_for_write_ratio".to_string(),
                JsonValue::Number(env.min_requests_for_write_ratio as f64),
            ),
            (
                "role_workflow_prerequisites".to_string(),
                JsonValue::Object(rwf_entries),
            ),
            (
                "window_seconds".to_string(),
                JsonValue::Number(env.window_seconds as f64),
            ),
            (
                "workflow_prerequisites".to_string(),
                JsonValue::Object(wf_entries),
            ),
        ];
        // The burst, dwell, workflow-lookback, client-class and step-up settings
        // are written only when they differ from their defaults, so policies
        // signed before they existed keep their digest.
        let defaults = BehavioralEnvelope::default();
        let optional = [
            ("burst_gap_ms", env.burst_gap_ms, defaults.burst_gap_ms),
            (
                "max_distinct_reads_per_template",
                env.max_distinct_reads_per_template as u64,
                0,
            ),
            (
                "fast_write_count",
                env.fast_write_count as u64,
                defaults.fast_write_count as u64,
            ),
            (
                "max_burst_requests",
                env.max_burst_requests as u64,
                defaults.max_burst_requests as u64,
            ),
            (
                "min_write_dwell_ms",
                env.min_write_dwell_ms,
                defaults.min_write_dwell_ms,
            ),
            (
                "workflow_lookback_seconds",
                env.workflow_lookback_seconds,
                defaults.workflow_lookback_seconds,
            ),
            (
                "non_console_client_score",
                env.non_console_client_score.max(0) as u64,
                defaults.non_console_client_score as u64,
            ),
            (
                "step_up_threshold",
                env.step_up_threshold.max(0) as u64,
                defaults.step_up_threshold as u64,
            ),
            (
                "step_up_ttl_seconds",
                env.step_up_ttl_seconds,
                defaults.step_up_ttl_seconds,
            ),
            (
                "step_up_proof_max_age_seconds",
                env.step_up_proof_max_age_seconds,
                defaults.step_up_proof_max_age_seconds,
            ),
            (
                "max_distinct_not_found",
                env.max_distinct_not_found as u64,
                defaults.max_distinct_not_found as u64,
            ),
            (
                "not_found_window_seconds",
                env.not_found_window_seconds,
                defaults.not_found_window_seconds,
            ),
        ];
        for (key, value, default) in optional {
            if value != default {
                fields.push((key.to_string(), JsonValue::Number(value as f64)));
            }
        }
        if env.group_correlated_signals {
            fields.push((
                "group_correlated_signals".to_string(),
                JsonValue::Bool(true),
            ));
        }
        if !env.console_only_roles.is_empty() {
            fields.push((
                "console_only_roles".to_string(),
                json_strings(&env.console_only_roles),
            ));
        }
        if !env.step_up_acr_values.is_empty() {
            fields.push((
                "step_up_acr_values".to_string(),
                json_strings(&env.step_up_acr_values),
            ));
        }
        if !env.approval_routes.is_empty() {
            fields.push((
                "approval_routes".to_string(),
                json_strings(&env.approval_routes),
            ));
        }
        fields.sort_by(|a, b| a.0.cmp(&b.0));
        // Written only when set, and in key order, so envelopes without it
        // keep their digest.
        if env.long_horizon.is_enabled() {
            let at = fields
                .iter()
                .position(|(key, _)| key.as_str() > "long_horizon")
                .unwrap_or(fields.len());
            fields.insert(at, ("long_horizon".to_string(), env.long_horizon.to_json()));
        }
        JsonValue::Object(fields)
    }

    /// Reconstruct canonical unsigned JSON string (sorted keys, compact separators), the form the digest and signatures cover.
    /// Optional empty/default fields are omitted so existing signed policies keep identical SHA-256 digests.
    pub fn canonical_unsigned_json(&self) -> String {
        let field = |k: &str, v: JsonValue| (k.to_string(), v);
        let string = |s: &str| JsonValue::String(s.to_string());

        let mut root_fields = vec![
            field("canary_markers", json_strings(&self.canary_markers)),
            field("command_routes", json_strings(&self.command_routes)),
            field("policy_name", string(&self.policy_name)),
            field(
                "principals",
                sorted_object(
                    self.principals
                        .iter()
                        .map(|(cert, p)| (cert.clone(), principal_to_json(p))),
                ),
            ),
            field(
                "resource_scopes",
                sorted_object(
                    self.resource_scopes
                        .iter()
                        .map(|(k, v)| (k.clone(), string(v))),
                ),
            ),
            field("scope_route_prefix", string(&self.scope_route_prefix)),
            field("scope_route_suffix", string(&self.scope_route_suffix)),
            field(
                "sensitive_egress_values",
                JsonValue::Array(
                    self.sensitive_egress_values
                        .iter()
                        .map(|g| {
                            JsonValue::Object(vec![
                                field("scope", string(&g.scope)),
                                field("tokens", json_strings(&g.tokens)),
                            ])
                        })
                        .collect(),
                ),
            ),
            field(
                "twin_routes",
                JsonValue::Array(
                    self.twin_routes
                        .iter()
                        .map(|r| {
                            JsonValue::Object(vec![
                                field("method", string(&r.method)),
                                field("path", string(&r.path)),
                                field("response_template", r.response_template.clone()),
                            ])
                        })
                        .collect(),
                ),
            ),
            field("version", string(&self.version)),
        ];

        // Optional sections are omitted when empty, so a policy that does not use
        // them keeps the digest it had before they existed.
        let string_lists = [
            ("restricted_prefixes", &self.restricted_prefixes),
            ("immutable_fields", &self.immutable_fields),
            ("scope_route_suffixes", &self.scope_route_suffixes),
        ];
        for (key, list) in string_lists {
            if !list.is_empty() {
                root_fields.push(field(key, json_strings(list)));
            }
        }
        if !self.allowed_body_fields.is_empty() {
            root_fields.push(field(
                "allowed_body_fields",
                string_list_map(&self.allowed_body_fields),
            ));
        }
        for (key, list) in [
            ("ownership_routes", &self.ownership_routes),
            ("serialized_routes", &self.serialized_routes),
        ] {
            if !list.is_empty() {
                root_fields.push(field(key, json_strings(list)));
            }
        }
        if let Some(ref env) = self.behavioral_envelope {
            root_fields.push(field(
                "behavioral_envelope",
                Self::behavioral_envelope_to_json(env),
            ));
        }
        if !self.role_envelopes.is_empty() {
            root_fields.push(field(
                "role_envelopes",
                sorted_object(
                    self.role_envelopes
                        .iter()
                        .map(|(k, env)| (k.clone(), Self::behavioral_envelope_to_json(env))),
                ),
            ));
        }
        if !self.role_allowed_transitions.is_empty() {
            root_fields.push(field(
                "role_allowed_transitions",
                sorted_object(
                    self.role_allowed_transitions
                        .iter()
                        .map(|(role, graph)| (role.clone(), string_list_map(graph))),
                ),
            ));
        }
        for (key, map) in [
            ("raw_text_fields", &self.raw_text_fields),
            ("scope_resource_fields", &self.scope_resource_fields),
            ("scope_value_fields", &self.scope_value_fields),
            ("scope_resource_paths", &self.scope_resource_paths),
            ("scope_value_paths", &self.scope_value_paths),
        ] {
            if !map.is_empty() {
                root_fields.push(field(key, string_list_map(map)));
            }
        }
        if self.per_session_canaries {
            root_fields.push(field("per_session_canaries", JsonValue::Bool(true)));
        }
        if self.identity_headers != IdentityHeaders::default() {
            let mut headers = vec![
                field("cert", json_strings(&self.identity_headers.cert)),
                field("session", json_strings(&self.identity_headers.session)),
            ];
            // Omitted when empty, so a policy signed before it existed keeps
            // its digest.
            if !self.identity_headers.client_class.is_empty() {
                headers.insert(
                    1,
                    field(
                        "client_class",
                        json_strings(&self.identity_headers.client_class),
                    ),
                );
            }
            if !self.identity_headers.step_up_proof.is_empty() {
                headers.push(field(
                    "step_up_proof",
                    json_strings(&self.identity_headers.step_up_proof),
                ));
            }
            root_fields.push(field("identity_headers", JsonValue::Object(headers)));
        }
        if self.independent_evidence {
            root_fields.push(field("independent_evidence", JsonValue::Bool(true)));
        }
        if let Some(rule) = &self.prospective_scoring {
            root_fields.push(field("prospective_scoring", rule.raw.clone()));
        }
        if let Some(rule) = &self.campaign {
            root_fields.push(field("campaign", rule.to_json()));
        }
        if let Some(adaptive) = &self.adaptive_baselines {
            root_fields.push(field("adaptive_baselines", adaptive.to_json()));
        }
        if let Some(catalogs) = &self.catalog_workflows {
            root_fields.push(field("catalog_workflows", catalogs.to_json()));
        }
        if let Some(tasks) = &self.task_authorization {
            root_fields.push(field("task_authorization", tasks.to_json()));
        }
        if !self.response_budgets.is_empty() {
            root_fields.push(field(
                "response_budgets",
                JsonValue::Array(
                    self.response_budgets
                        .iter()
                        .map(ResponseBudget::to_json)
                        .collect(),
                ),
            ));
        }
        if let Some(rule) = &self.coordinated_reads {
            root_fields.push(field("coordinated_reads", rule.to_json()));
        }
        if self.token_rules != TokenRules::default() {
            root_fields.push(field("token_rules", self.token_rules.to_json()));
        }

        canonical_json_string(&JsonValue::Object(root_fields))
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

/// Verify an RFC 8032 Ed25519 signature given a hex 32-byte public key and 64-byte signature.
fn verify_ed25519_hex(
    crypto: &dyn CryptoProvider,
    pubkey_hex: &str,
    msg: &[u8],
    sig_hex: &str,
) -> Result<(), PolicyError> {
    let pubkey =
        decode_hex_fixed::<32>(pubkey_hex).map_err(PolicyError::InvalidEd25519PublicKey)?;
    let sig = decode_hex_fixed::<64>(sig_hex).map_err(PolicyError::InvalidEd25519Signature)?;
    if crypto.verify_ed25519(&pubkey, msg, &sig) {
        Ok(())
    } else {
        Err(PolicyError::Ed25519Mismatch)
    }
}

/// Deterministic canonical JSON serializer matching Python's
/// `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
pub fn canonical_json_string(val: &JsonValue) -> String {
    let mut out = String::new();
    write_canonical_json(&mut out, val);
    out
}

fn write_canonical_json(out: &mut String, val: &JsonValue) {
    match val {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Number(n) => {
            if !n.is_finite() {
                out.push_str("null");
            } else if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 {
                let _ = write!(out, "{}", *n as i64);
            } else {
                let _ = write!(out, "{}", n);
            }
        }
        JsonValue::String(s) => write_ascii_json_string(out, s),
        JsonValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(out, item);
            }
            out.push(']');
        }
        JsonValue::Object(entries) => {
            let mut sorted: Vec<&(String, JsonValue)> = entries.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            out.push('{');
            for (idx, (k, v)) in sorted.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_ascii_json_string(out, k);
                out.push(':');
                write_canonical_json(out, v);
            }
            out.push('}');
        }
    }
}

fn write_ascii_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if (c as u32) <= 0x7f => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    let _ = write!(out, "\\u{:04x}", unit);
                }
            }
        }
    }
    out.push('"');
}

/// What integrity checking established about a bundle.
struct Attestation {
    sha256: String,
    hmac_sig: String,
    ed25519_sig: String,
    ed25519_verified: bool,
}

/// A signature or digest field as declared in the bundle: trimmed, lowercase, empty if absent.
fn declared_hex(root: &JsonValue, key: &str) -> String {
    root.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default()
}

/// Check the bundle's digest, then its HMAC and Ed25519 signature when keys are supplied.
fn verify_bundle(
    root: &JsonValue,
    secret: Option<&str>,
    ed25519_pubkey_hex: Option<&str>,
    crypto: &dyn CryptoProvider,
) -> Result<Attestation, PolicyError> {
    let entries = root
        .as_object()
        .ok_or_else(|| PolicyError::Invalid("policy root must be a JSON object".to_string()))?;

    // The canonical form covers every key except the digest and the signatures.
    let unsigned_entries: Vec<(String, JsonValue)> = entries
        .iter()
        .filter(|(k, _)| k != "sha256" && k != "hmac_sig" && k != "ed25519_sig")
        .cloned()
        .collect();
    let canonical = canonical_json_string(&JsonValue::Object(unsigned_entries));
    let computed_sha256 = sha256_hex(canonical.as_bytes());

    let declared_sha256 = declared_hex(root, "sha256");
    if declared_sha256.len() != 64 || !ct_eq(declared_sha256.as_bytes(), computed_sha256.as_bytes())
    {
        return Err(PolicyError::DigestMismatch {
            computed: computed_sha256,
            declared: declared_sha256,
        });
    }

    let hmac_sig = declared_hex(root, "hmac_sig");
    if let Some(sec) = secret {
        let expected = hex_lower(&crypto.hmac_sha256(sec.as_bytes(), canonical.as_bytes()));
        if hmac_sig.len() != 64 || !ct_eq(hmac_sig.as_bytes(), expected.as_bytes()) {
            return Err(PolicyError::HmacMismatch);
        }
    }

    let ed25519_sig = declared_hex(root, "ed25519_sig");
    let ed25519_verified = match ed25519_pubkey_hex {
        Some(pubkey_hex) => {
            if ed25519_sig.is_empty() {
                return Err(PolicyError::MissingEd25519Signature);
            }
            verify_ed25519_hex(crypto, pubkey_hex, canonical.as_bytes(), &ed25519_sig)?;
            true
        }
        None => false,
    };

    Ok(Attestation {
        sha256: computed_sha256,
        hmac_sig,
        ed25519_sig,
        ed25519_verified,
    })
}

fn str_field(root: &JsonValue, key: &str, default: &str) -> String {
    root.get(key)
        .and_then(|v| v.as_str())
        .unwrap_or(default)
        .to_string()
}

/// The string items of the array at `key`, each passed through `keep`; non-strings are skipped.
fn string_list(root: &JsonValue, key: &str, keep: impl Fn(&str) -> Option<String>) -> Vec<String> {
    root.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .filter_map(&keep)
                .collect()
        })
        .unwrap_or_default()
}

/// Trimmed, lowercased, non-empty field names from a JSON array.
fn field_names(arr: &[JsonValue]) -> Vec<String> {
    arr.iter()
        .filter_map(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

/// A `route -> [field]` object. Routes are canonicalised; an entry with no
/// usable fields is kept only when `keep_empty` is set.
fn route_field_map(root: &JsonValue, key: &str, keep_empty: bool) -> HashMap<String, Vec<String>> {
    let mut out = HashMap::new();
    if let Some(obj) = root.get(key).and_then(|v| v.as_object()) {
        for (route_k, fields_v) in obj {
            let canon_route = PolicyConfig::canonicalize_route_path(route_k).to_ascii_lowercase();
            if let Some(arr) = fields_v.as_array() {
                let fields = field_names(arr);
                if keep_empty || !fields.is_empty() {
                    out.insert(canon_route, fields);
                }
            }
        }
    }
    out
}

/// Reject malformed selectors at load time instead of silently dropping a rule.
fn scope_paths(root: &JsonValue, key: &str) -> Result<HashMap<String, Vec<String>>, String> {
    let mut out = HashMap::new();
    let Some(value) = root.get(key) else {
        return Ok(out);
    };
    let routes = value
        .as_object()
        .ok_or_else(|| format!("{key} must be a route map"))?;
    for (route, values) in routes {
        if !route.starts_with('/') {
            return Err(format!("{key} route must start with /"));
        }
        let canonical = PolicyConfig::canonicalize_route_path(route).to_ascii_lowercase();
        let paths = values
            .as_array()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{key} for {route} must be a nonempty array"))?;
        let mut selectors = Vec::with_capacity(paths.len());
        for path in paths {
            let path = path
                .as_str()
                .filter(|p| {
                    p.split('.').all(|part| {
                        !part.is_empty() && part.trim() == part && !part.contains(['[', ']', '*'])
                    })
                })
                .ok_or_else(|| format!("invalid {key} path for {route}"))?;
            selectors.push(path.to_ascii_lowercase());
        }
        if out.insert(canonical, selectors).is_some() {
            return Err(format!("duplicate {key} route {route}"));
        }
    }
    Ok(out)
}

fn parse_principals(root: &JsonValue) -> Result<HashMap<String, PolicyPrincipal>, String> {
    let mut principals = HashMap::new();
    if let Some(p_obj) = root.get("principals").and_then(|v| v.as_object()) {
        for (cert_id, spec) in p_obj {
            // `unit_id` and `sector` are the pre-0.1 names, still accepted.
            let principal_id = spec
                .get("principal_id")
                .or_else(|| spec.get("unit_id"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("principal '{}' missing 'principal_id'", cert_id))?
                .to_string();
            let scope = spec
                .get("scope")
                .or_else(|| spec.get("sector"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("principal '{}' missing 'scope'", cert_id))?
                .to_string();
            let max_rows = spec.get("max_rows").and_then(|v| v.as_u64()).unwrap_or(3) as usize;
            let role = spec
                .get("role")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let principal_type = spec
                .get("principal_type")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "human".to_string());
            principals.insert(
                cert_id.clone(),
                PolicyPrincipal {
                    principal_id,
                    scope,
                    max_rows: max_rows.max(1),
                    role,
                    principal_type,
                },
            );
        }
    }
    Ok(principals)
}

fn parse_resource_scopes(root: &JsonValue) -> Result<HashMap<String, String>, String> {
    let mut resource_scopes = HashMap::new();
    if let Some(rs_obj) = root.get("resource_scopes").and_then(|v| v.as_object()) {
        for (res_id, sec_val) in rs_obj {
            let sec = sec_val
                .as_str()
                .ok_or_else(|| format!("resource_scopes['{}'] must be a string", res_id))?;
            resource_scopes.insert(res_id.clone(), sec.to_string());
        }
    }
    Ok(resource_scopes)
}

fn parse_identity_headers(root: &JsonValue) -> IdentityHeaders {
    let Some(spec) = root.get("identity_headers") else {
        return IdentityHeaders::default();
    };
    let names = |key: &str| {
        string_list(spec, key, |s| {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        })
    };
    IdentityHeaders {
        cert: names("cert"),
        session: names("session"),
        client_class: names("client_class"),
        step_up_proof: names("step_up_proof"),
    }
}

fn parse_sensitive_egress(root: &JsonValue) -> Result<Vec<SensitiveEgressGroup>, String> {
    let mut groups = Vec::new();
    if let Some(arr) = root
        .get("sensitive_egress_values")
        .and_then(|v| v.as_array())
    {
        for item in arr {
            let scope = item
                .get("scope")
                .or_else(|| item.get("sector"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| "sensitive_egress_values entry missing 'scope'".to_string())?;
            let tokens = string_list(item, "tokens", |s| (!s.is_empty()).then(|| s.to_string()));
            groups.push(SensitiveEgressGroup::new(scope, tokens));
        }
    }
    Ok(groups)
}

fn parse_role_envelopes(root: &JsonValue) -> HashMap<String, BehavioralEnvelope> {
    let mut role_envelopes = HashMap::new();
    if let Some(re_obj) = root.get("role_envelopes").and_then(|v| v.as_object()) {
        for (role_k, env_v) in re_obj {
            let role_key = role_k.trim().to_ascii_lowercase();
            if role_key.is_empty() {
                continue;
            }
            if let Some(env) = PolicyConfig::parse_behavioral_envelope(env_v) {
                role_envelopes.insert(role_key, env);
            }
        }
    }
    role_envelopes
}

/// One role's `from route -> [allowed next routes]` graph, with every route canonicalised.
fn parse_transition_graph(graph_obj: &[(String, JsonValue)]) -> HashMap<String, Vec<String>> {
    let canon = |s: &str| PolicyConfig::canonicalize_route_path(s).to_ascii_lowercase();
    let mut transitions = HashMap::new();
    for (from_k, nexts_v) in graph_obj {
        let from_trimmed = from_k.trim();
        if from_trimmed.is_empty() {
            continue;
        }
        if let Some(arr) = nexts_v.as_array() {
            let nexts: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(canon)
                .collect();
            transitions.insert(canon(from_trimmed), nexts);
        }
    }
    transitions
}

fn parse_role_transitions(root: &JsonValue) -> HashMap<String, HashMap<String, Vec<String>>> {
    let mut out = HashMap::new();
    if let Some(rat_obj) = root
        .get("role_allowed_transitions")
        .and_then(|v| v.as_object())
    {
        for (role_k, graph_v) in rat_obj {
            let role_key = role_k.trim().to_ascii_lowercase();
            if role_key.is_empty() {
                continue;
            }
            if let Some(graph_obj) = graph_v.as_object() {
                let transitions = parse_transition_graph(graph_obj);
                if !transitions.is_empty() {
                    out.insert(role_key, transitions);
                }
            }
        }
    }
    out
}

fn parse_twin_routes(root: &JsonValue) -> Vec<TwinRouteSpec> {
    let mut twin_routes = Vec::new();
    if let Some(arr) = root.get("twin_routes").and_then(|v| v.as_array()) {
        for item in arr {
            twin_routes.push(TwinRouteSpec {
                method: item
                    .get("method")
                    .and_then(|v| v.as_str())
                    .unwrap_or("GET")
                    .to_ascii_uppercase(),
                path: str_field(item, "path", "/"),
                response_template: item
                    .get("response_template")
                    .cloned()
                    .unwrap_or_else(|| JsonValue::Object(Vec::new())),
            });
        }
    }
    twin_routes
}

fn json_strings(items: &[String]) -> JsonValue {
    JsonValue::Array(items.iter().map(|s| JsonValue::String(s.clone())).collect())
}

/// A JSON object with its keys in sorted order.
fn sorted_object(entries: impl Iterator<Item = (String, JsonValue)>) -> JsonValue {
    let mut entries: Vec<(String, JsonValue)> = entries.collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    JsonValue::Object(entries)
}

fn string_list_map(map: &HashMap<String, Vec<String>>) -> JsonValue {
    sorted_object(map.iter().map(|(k, v)| (k.clone(), json_strings(v))))
}

/// A principal's canonical form. `role` and a non-human `principal_type` are
/// written only when set, so older policies keep their digest.
fn principal_to_json(p: &PolicyPrincipal) -> JsonValue {
    let mut fields = vec![
        ("max_rows".to_string(), JsonValue::Number(p.max_rows as f64)),
        ("scope".to_string(), JsonValue::String(p.scope.clone())),
        (
            "principal_id".to_string(),
            JsonValue::String(p.principal_id.clone()),
        ),
    ];
    if !p.role.is_empty() {
        fields.push(("role".to_string(), JsonValue::String(p.role.clone())));
    }
    let pt = p.principal_type.trim();
    if !pt.is_empty() && !pt.eq_ignore_ascii_case("human") {
        fields.push((
            "principal_type".to_string(),
            JsonValue::String(pt.to_ascii_lowercase()),
        ));
    }
    JsonValue::Object(fields)
}

/// A `target route -> [prerequisite routes]` object, with every route
/// canonicalised. Targets left with no usable prerequisite are dropped.
fn parse_prerequisite_map(obj: &[(String, JsonValue)]) -> HashMap<String, Vec<String>> {
    let canon = |s: &str| PolicyConfig::canonicalize_route_path(s).to_ascii_lowercase();
    let mut out = HashMap::new();
    for (route_k, prereqs_v) in obj {
        if let Some(arr) = prereqs_v.as_array() {
            let prereqs: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str())
                .map(canon)
                .filter(|s| s != "/")
                .collect();
            if !prereqs.is_empty() {
                out.insert(canon(route_k), prereqs);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestCrypto;
    use std::fs;

    fn load_fixture(path: &str, secret: Option<&str>) -> Result<PolicyConfig, String> {
        let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {}", path, e))?;
        PolicyConfig::from_json_str_with_secret(&raw, secret, &TestCrypto)
            .map_err(|e| e.to_string())
    }

    #[test]
    fn test_load_signed_fleet_and_logistics_policies_and_reject_tamper() {
        let fleet_path = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/fleet_policy.json");
        let log_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/fixtures/logistics_policy.json"
        );

        let fleet = load_fixture(fleet_path, Some("fixture-policy-hmac-secret-v1"))
            .expect("signed fleet_policy.json must verify");
        assert_eq!(fleet.policy_name, "fleet-tracking-v1");
        assert_eq!(fleet.principals.len(), 5);
        assert_eq!(fleet.scope_route_prefix, "/api/v1/units/");
        assert_eq!(fleet.scope_route_suffix, "/position");

        let log = load_fixture(log_path, Some("fixture-policy-hmac-secret-v1"))
            .expect("signed logistics_policy.json must verify");
        assert_eq!(log.policy_name, "logistics-depot-v1");
        assert_eq!(log.scope_route_prefix, "/api/v2/depots/");
        assert_eq!(log.scope_route_suffix, "/manifest");
        assert_eq!(log.principals.len(), 3);
        assert_eq!(log.resource_scope("DEPOT-W01"), Some("LOG-WEST"));
        assert_eq!(log.resource_scope("DEPOT-E01"), Some("LOG-EAST"));
        assert!(log.is_command_route("/api/v2/diagnostics/traceroute"));
        assert!(!log.is_command_route("/api/v1/diag/ping"));

        // 1-byte tamper in payload MUST fail SHA-256 verification
        let raw_log = fs::read_to_string(log_path).expect("read logistics_policy.json");
        let tampered = raw_log.replacen("HAULER-W1", "HAULER-W2", 1);
        assert_ne!(raw_log, tampered);
        let err = PolicyConfig::from_json_str_with_secret(&tampered, None, &TestCrypto)
            .expect_err("tampered policy must be rejected");
        assert!(
            matches!(err, PolicyError::DigestMismatch { .. }),
            "unexpected error: {}",
            err
        );
        assert!(err.to_string().contains("sha256 verification failed"));

        // Wrong HMAC secret MUST fail HMAC verification even with valid SHA-256
        let hmac_err =
            PolicyConfig::from_json_str_with_secret(&raw_log, Some("wrong-secret"), &TestCrypto)
                .expect_err("wrong secret must fail HMAC");
        assert_eq!(hmac_err, PolicyError::HmacMismatch);
        assert!(hmac_err
            .to_string()
            .contains("hmac_sig verification failed"));
    }

    #[test]
    fn test_authenticate_principal_cert_and_jwt_fallback() {
        let policy = crate::testing::sample_policy();
        let secret = b"policy-unit-jwt-secret";
        let now_s = crate::testing::unix_now();

        // Cert header takes precedence and works even without JWT secret
        let cert_hdrs = vec![("X-Client-Cert".to_string(), "CERT-AMBER-1".to_string())];
        let p_cert = policy
            .authenticate_principal_with_jwt_secret(&cert_hdrs, None, now_s, &TestCrypto)
            .expect("cert principal");
        assert_eq!(p_cert.principal_id, "AMBER-1");
        assert_eq!(p_cert.scope, "NORTH-1");

        // Valid JWT authenticates via Authorization: Bearer
        let tok = crate::jwt::sign_hs256_jwt(
            &format!(
                r#"{{"sub":"UNIT-JWT-1","principal_scope":"NORTH-1","max_rows":4,"exp":{}}}"#,
                now_s + 3600
            ),
            secret,
            &TestCrypto,
        );
        let jwt_hdrs = vec![("Authorization".to_string(), format!("Bearer {}", tok))];
        let p_jwt = policy
            .authenticate_principal_with_jwt_secret(&jwt_hdrs, Some(secret), now_s, &TestCrypto)
            .expect("jwt principal");
        assert_eq!(p_jwt.principal_id, "UNIT-JWT-1");
        assert_eq!(p_jwt.scope, "NORTH-1");
        assert_eq!(p_jwt.max_rows, 4);

        // Without secret configured, Bearer JWT does not authenticate
        assert!(policy
            .authenticate_principal_with_jwt_secret(&jwt_hdrs, None, now_s, &TestCrypto)
            .is_none());

        // Missing scope in JWT claims must return None
        let no_scope_tok =
            crate::jwt::sign_hs256_jwt(r#"{"sub":"UNIT-JWT-1"}"#, secret, &TestCrypto);
        let no_scope_hdrs = vec![(
            "Authorization".to_string(),
            format!("Bearer {}", no_scope_tok),
        )];
        assert!(policy
            .authenticate_principal_with_jwt_secret(
                &no_scope_hdrs,
                Some(secret),
                now_s,
                &TestCrypto
            )
            .is_none());
    }

    /// Provider whose Ed25519 answer is fixed, to exercise the policy-side plumbing.
    struct FixedSignatureAnswer(bool);

    impl CryptoProvider for FixedSignatureAnswer {
        fn hmac_sha256(&self, key: &[u8], msg: &[u8]) -> [u8; 32] {
            TestCrypto.hmac_sha256(key, msg)
        }

        fn verify_ed25519(&self, _pk: &[u8; 32], _msg: &[u8], _sig: &[u8; 64]) -> bool {
            self.0
        }
    }

    #[test]
    fn test_ed25519_policy_signature_is_delegated_to_the_provider() {
        let fleet_path = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/fleet_policy.json");
        let raw_fleet = fs::read_to_string(fleet_path).expect("read fleet_policy.json");
        let pubkey_hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let sig_hex = "ab".repeat(64);

        // Requiring Ed25519 on a policy with no `ed25519_sig` fails before the provider is asked
        let missing = PolicyConfig::from_json_str_with_keys(
            &raw_fleet,
            None,
            Some(pubkey_hex),
            &FixedSignatureAnswer(true),
        )
        .expect_err("missing ed25519_sig must fail");
        assert_eq!(missing, PolicyError::MissingEd25519Signature);

        let prefix = raw_fleet
            .trim_end()
            .strip_suffix('}')
            .expect("policy ends with }");
        let signed = format!("{},\n  \"ed25519_sig\": \"{}\"\n}}\n", prefix, sig_hex);

        let accepted = PolicyConfig::from_json_str_with_keys(
            &signed,
            None,
            Some(pubkey_hex),
            &FixedSignatureAnswer(true),
        )
        .expect("provider accepted the signature");
        assert!(accepted.ed25519_verified);
        assert_eq!(accepted.ed25519_sig, sig_hex);

        let rejected = PolicyConfig::from_json_str_with_keys(
            &signed,
            None,
            Some(pubkey_hex),
            &FixedSignatureAnswer(false),
        )
        .expect_err("provider rejected the signature");
        assert_eq!(rejected, PolicyError::Ed25519Mismatch);
        assert!(rejected
            .to_string()
            .contains("ed25519_sig verification failed"));

        // Malformed key material is rejected without consulting the provider
        let bad_key = PolicyConfig::from_json_str_with_keys(
            &signed,
            None,
            Some("not-hex"),
            &FixedSignatureAnswer(true),
        )
        .expect_err("malformed public key must fail");
        assert!(matches!(bad_key, PolicyError::InvalidEd25519PublicKey(_)));
        assert!(bad_key
            .to_string()
            .contains("ed25519_sig verification failed"));

        // Without a public key the signature is carried but not verified
        let unchecked = PolicyConfig::from_json_str_with_keys(
            &signed,
            None,
            None,
            &FixedSignatureAnswer(false),
        )
        .expect("no public key means no Ed25519 check");
        assert!(!unchecked.ed25519_verified);
    }

    #[test]
    fn test_ot_role_prereqs_and_breadcrumb_helpers() {
        let unsigned_json = r#"{
            "policy_name": "ot-plant-test",
            "version": "1.0.0",
            "principals": {
                "CERT-OP-1": {"principal_id": "OP-1", "scope": "SCADA-A", "max_rows": 3, "role": "Operator"},
                "CERT-SEC-1": {"principal_id": "SEC-1", "scope": "SCADA-A", "max_rows": 3},
                "CERT-GEN-1": {"principal_id": "GEN-1", "scope": "OTHER", "max_rows": 3}
            },
            "behavioral_envelope": {
                "enabled": true,
                "workflow_prerequisites": {
                    "/api/v1/plc/actuate": ["/api/v1/plc/status"]
                },
                "role_workflow_prerequisites": {
                    "Operator": {
                        "/API/V1/PLC/Actuate/": ["/api/v1/plc/preflight", "/api/v1/plc/safety"]
                    },
                    "scada-a": {
                        "/api/v1/plc/actuate": ["/api/v1/plc/scope-check"]
                    }
                },
                "llm_chain_min_ms": 500,
                "llm_chain_max_ms": 4200,
                "llm_chain_min_routes": 5,
                "breadcrumb_canaries": ["PLC-DECOY-901", "PLC-DECOY-902"],
                "breadcrumb_inject_routes": ["/API/V1/Telemetry/", "/api/v1/units"]
            }
        }"#;

        let parsed = parse_json(unsigned_json).expect("valid json");
        let canon = canonical_json_string(&parsed);
        let digest = sha256_hex(canon.as_bytes());
        let signed = format!(
            "{},\"sha256\":\"{}\"}}",
            unsigned_json.trim_end().trim_end_matches('}'),
            digest
        );

        let cfg = PolicyConfig::from_json_str_with_keys(&signed, None, None, &TestCrypto)
            .expect("OT policy must verify");

        let op = cfg.principals.get("CERT-OP-1").expect("op principal");
        assert_eq!(op.role, "Operator");
        let sec = cfg.principals.get("CERT-SEC-1").expect("sec principal");
        assert_eq!(sec.role, "");
        let gen = cfg.principals.get("CERT-GEN-1").expect("gen principal");
        assert_eq!(gen.role, "");

        let env = cfg.behavioral_envelope.as_ref().expect("envelope present");
        assert_eq!(env.llm_chain_min_ms, 500);
        assert_eq!(env.llm_chain_max_ms, 4200);
        assert_eq!(env.llm_chain_min_routes, 5);
        assert_eq!(
            env.breadcrumb_inject_routes,
            vec!["/api/v1/telemetry".to_string(), "/api/v1/units".to_string()]
        );

        // Role-specific match (exact and parent prefix) takes precedence over scope and global
        assert_eq!(
            cfg.workflow_prerequisites_for_principal("/api/v1/plc/actuate", Some(op)),
            Some(
                [
                    "/api/v1/plc/preflight".to_string(),
                    "/api/v1/plc/safety".to_string()
                ]
                .as_slice()
            )
        );
        assert_eq!(
            cfg.workflow_prerequisites_for_principal("/api/v1/plc/actuate/valve-4", Some(op)),
            Some(
                [
                    "/api/v1/plc/preflight".to_string(),
                    "/api/v1/plc/safety".to_string()
                ]
                .as_slice()
            )
        );

        // Scope match when role is empty
        assert_eq!(
            cfg.workflow_prerequisites_for_principal("/api/v1/plc/actuate/valve-4", Some(sec)),
            Some(["/api/v1/plc/scope-check".to_string()].as_slice())
        );

        // Global fallback when neither role nor scope matches, or principal is None
        assert_eq!(
            cfg.workflow_prerequisites_for_principal("/api/v1/plc/actuate", Some(gen)),
            Some(["/api/v1/plc/status".to_string()].as_slice())
        );
        assert_eq!(
            cfg.workflow_prerequisites_for_principal("/api/v1/plc/actuate", None),
            Some(["/api/v1/plc/status".to_string()].as_slice())
        );

        // Breadcrumb helpers
        assert!(cfg.should_inject_breadcrumb("/api/v1/telemetry"));
        assert!(cfg.should_inject_breadcrumb("/API/v1/telemetry/AMBER-1"));
        assert!(cfg.should_inject_breadcrumb("/api/v1/units/42/position"));
        assert!(!cfg.should_inject_breadcrumb("/api/v1/telemetry2"));
        assert!(!cfg.should_inject_breadcrumb("/health"));
        assert_eq!(cfg.primary_breadcrumb_canary(), Some("PLC-DECOY-901"));
    }

    #[test]
    fn test_agent_discrimination_schema_extensions_and_backward_compat() {
        let unsigned_json = r#"{
            "policy_name": "agent-discrimination-test",
            "version": "1.0.0",
            "principals": {
                "CERT-HUMAN-1": {"principal_id": "H-1", "scope": "OPS", "max_rows": 3, "role": "analyst"},
                "CERT-AGENT-1": {"principal_id": "A-1", "scope": "OPS", "max_rows": 10, "role": "support-agent", "principal_type": "Agent"},
                "CERT-TEL-1": {"principal_id": "T-1", "scope": "OPS", "max_rows": 5, "principal_type": "telemetry"}
            },
            "behavioral_envelope": {
                "enabled": true,
                "max_distinct_resources": 4,
                "max_distinct_routes": 6
            },
            "role_envelopes": {
                "Support-Agent": {
                    "enabled": true,
                    "max_distinct_resources": 20,
                    "max_distinct_routes": 12
                },
                "agent": {
                    "enabled": true,
                    "max_distinct_resources": 15,
                    "max_distinct_routes": 10
                }
            },
            "role_allowed_transitions": {
                "Support-Agent": {
                    "/API/Records/": ["/api/records", "/api/tickets"],
                    "/api/tickets": ["/api/records"]
                }
            },
            "raw_text_fields": {
                "/API/Tickets/": ["Markdown", "comment"]
            },
            "per_session_canaries": true
        }"#;

        let parsed = parse_json(unsigned_json).expect("valid json");
        let canon = canonical_json_string(&parsed);
        let digest = sha256_hex(canon.as_bytes());
        let signed = format!(
            "{},\"sha256\":\"{}\"}}",
            unsigned_json.trim_end().trim_end_matches('}'),
            digest
        );

        let cfg = PolicyConfig::from_json_str_with_keys(&signed, None, None, &TestCrypto)
            .expect("extended policy must verify");

        // principal_type defaults & normalization
        assert_eq!(cfg.principals["CERT-HUMAN-1"].actor_class(), "human");
        assert_eq!(cfg.principals["CERT-AGENT-1"].actor_class(), "agent");
        assert_eq!(cfg.principals["CERT-TEL-1"].actor_class(), "telemetry");

        // role_envelopes & effective_envelope fallback chain
        assert_eq!(
            cfg.envelope_for_role("SUPPORT-AGENT")
                .map(|e| e.max_distinct_resources),
            Some(20)
        );
        assert_eq!(
            cfg.envelope_for_role("agent")
                .map(|e| e.max_distinct_resources),
            Some(15)
        );
        assert!(cfg.envelope_for_role("human").is_none());
        assert_eq!(
            cfg.effective_envelope("support-agent", "agent")
                .map(|e| e.max_distinct_resources),
            Some(20)
        );
        assert_eq!(
            cfg.effective_envelope("unknown-role", "agent")
                .map(|e| e.max_distinct_resources),
            Some(15)
        );
        assert_eq!(
            cfg.effective_envelope("analyst", "human")
                .map(|e| e.max_distinct_resources),
            Some(4)
        );

        // role_allowed_transitions (exact + parent prefix)
        assert_eq!(
            cfg.allowed_transitions_for("support-agent", "/api/records"),
            Some(["/api/records".to_string(), "/api/tickets".to_string()].as_slice())
        );
        assert_eq!(
            cfg.allowed_transitions_for("SUPPORT-AGENT", "/api/records/RECORD-42"),
            Some(["/api/records".to_string(), "/api/tickets".to_string()].as_slice())
        );
        assert!(cfg
            .allowed_transitions_for("support-agent", "/api/admin")
            .is_none());
        assert!(cfg
            .allowed_transitions_for("human", "/api/records")
            .is_none());

        // raw_text_fields (exact + parent prefix)
        assert_eq!(
            cfg.raw_text_fields_for("/api/tickets"),
            Some(["markdown".to_string(), "comment".to_string()].as_slice())
        );
        assert_eq!(
            cfg.raw_text_fields_for("/API/tickets/123"),
            Some(["markdown".to_string(), "comment".to_string()].as_slice())
        );
        assert!(cfg.raw_text_fields_for("/api/orders").is_none());

        // per_session_canaries
        assert!(cfg.per_session_canaries);

        // authenticate_with_claims populates role, principal_type, and capability JwtClaims
        let secret = b"agent-policy-jwt-secret";
        let now_s = crate::testing::unix_now();
        let tok = crate::jwt::sign_hs256_jwt(
            &format!(
                r#"{{"sub":"AGENT-JWT-1","principal_scope":"OPS","role":"support-agent","act":"agent","scopes":["GET:/api/records/*"],"resource_ids":["RECORD-42"],"max_calls":10,"jti":"jti-1","exp":{}}}"#,
                now_s + 3600
            ),
            secret,
            &TestCrypto,
        );
        let hdrs = vec![("Authorization".to_string(), format!("Bearer {}", tok))];
        let (p, claims) = cfg
            .authenticate_with_claims(&hdrs, Some(secret), now_s, &TestCrypto)
            .expect("jwt auth with claims");
        assert_eq!(p.principal_id, "AGENT-JWT-1");
        assert_eq!(p.role, "support-agent");
        assert_eq!(p.actor_class(), "agent");
        let c = claims.expect("jwt claims returned");
        assert!(c.has_capability_constraints());
        assert!(c.matches_scope("GET", "/api/records/RECORD-42"));
        assert!(c.allows_resource("RECORD-42"));
        assert_eq!(c.max_calls, Some(10));
        assert_eq!(c.effective_jti(), "jti-1");

        // Backward compatibility: sample omits all new optional/default fields from canonical JSON
        let sample = crate::testing::sample_policy();
        let default_canon = sample.canonical_unsigned_json();
        assert!(!default_canon.contains("principal_type"));
        assert!(!default_canon.contains("role_envelopes"));
        assert!(!default_canon.contains("role_allowed_transitions"));
        assert!(!default_canon.contains("raw_text_fields"));
        assert!(!default_canon.contains("per_session_canaries"));
    }

    /// Build an unsigned bundle with a correct digest around `body` (a JSON object).
    fn bundle_with_digest(body: &str) -> String {
        let root = parse_json(body).expect("test bundle is JSON");
        let digest = sha256_hex(canonical_json_string(&root).as_bytes());
        let open = body.trim_end().strip_suffix('}').expect("object");
        format!("{open},\"sha256\":\"{digest}\"}}")
    }

    #[test]
    fn pre_release_field_names_still_load() {
        let legacy = bundle_with_digest(
            r#"{"policy_name":"legacy","principals":{"CERT-1":{"unit_id":"U-1","sector":"NORTH"}},
                "sensitive_egress_values":[{"sector":"NORTH","tokens":["alpha"]}]}"#,
        );
        let policy = PolicyConfig::from_json_str_with_keys(&legacy, None, None, &TestCrypto)
            .expect("legacy names load");
        let principal = &policy.principals["CERT-1"];
        assert_eq!(principal.principal_id, "U-1");
        assert_eq!(principal.scope, "NORTH");
        assert_eq!(policy.sensitive_egress_values[0].scope, "NORTH");
        // Re-serialized under the current names.
        let canonical = policy.canonical_unsigned_json();
        assert!(canonical.contains("\"principal_id\":\"U-1\"") && !canonical.contains("unit_id"));
    }

    #[test]
    fn identity_headers_are_declared_by_the_policy() {
        let default_policy = PolicyConfig::empty();
        assert_eq!(default_policy.identity_headers, IdentityHeaders::default());
        assert!(!default_policy
            .canonical_unsigned_json()
            .contains("identity_headers"));

        let custom = bundle_with_digest(
            r#"{"policy_name":"edge","principals":{"CERT-1":{"principal_id":"U-1","scope":"NORTH"}},
                "identity_headers":{"cert":["X-Edge-Cert"],"session":["X-Device"]}}"#,
        );
        let policy = PolicyConfig::from_json_str_with_keys(&custom, None, None, &TestCrypto)
            .expect("custom headers load");
        let edge = vec![("x-edge-cert".to_string(), "CERT-1".to_string())];
        let generic = vec![("X-Client-Cert".to_string(), "CERT-1".to_string())];
        assert!(policy
            .authenticate_with_claims(&edge, None, 0, &TestCrypto)
            .is_some());
        assert!(
            policy
                .authenticate_with_claims(&generic, None, 0, &TestCrypto)
                .is_none(),
            "a header the policy does not list must not authenticate"
        );
        assert!(policy
            .canonical_unsigned_json()
            .contains("identity_headers"));
    }

    #[test]
    fn burst_and_dwell_settings_are_off_and_unsigned_by_default() {
        let mut policy = crate::testing::sample_policy();
        policy.behavioral_envelope = Some(BehavioralEnvelope {
            enabled: true,
            ..BehavioralEnvelope::default()
        });
        let before = policy.canonical_unsigned_json();
        for key in [
            "max_burst_requests",
            "burst_gap_ms",
            "min_write_dwell_ms",
            "fast_write_count",
        ] {
            assert!(
                !before.contains(key),
                "{key} must be omitted at its default"
            );
        }

        let envelope = policy.behavioral_envelope.as_mut().expect("envelope");
        envelope.max_burst_requests = 3;
        envelope.min_write_dwell_ms = 1500;
        let after = policy.canonical_unsigned_json();
        assert!(after.contains("\"max_burst_requests\":3"));
        assert!(after.contains("\"min_write_dwell_ms\":1500"));
        assert_ne!(before, after, "a set value must be covered by the digest");
    }

    #[test]
    fn burst_and_dwell_settings_load_from_a_policy() {
        let signed = bundle_with_digest(
            r#"{"policy_name":"burst","principals":{},
                "behavioral_envelope":{"max_burst_requests":3,"burst_gap_ms":150,
                "min_write_dwell_ms":1500,"fast_write_count":2}}"#,
        );
        let policy = PolicyConfig::from_json_str_with_keys(&signed, None, None, &TestCrypto)
            .expect("policy loads");
        let envelope = policy.behavioral_envelope.expect("envelope");
        assert_eq!(envelope.max_burst_requests, 3);
        assert_eq!(envelope.burst_gap_ms, 150);
        assert_eq!(envelope.min_write_dwell_ms, 1500);
        assert_eq!(envelope.fast_write_count, 2);
    }

    #[test]
    fn workflow_lookback_is_off_and_unsigned_by_default() {
        let mut policy = crate::testing::sample_policy();
        policy.behavioral_envelope = Some(BehavioralEnvelope {
            enabled: true,
            ..BehavioralEnvelope::default()
        });
        let before = policy.canonical_unsigned_json();
        assert!(
            !before.contains("workflow_lookback_seconds"),
            "the lookback must be omitted when unset"
        );
        let digest_before = sha256_hex(before.as_bytes());

        let envelope = policy.behavioral_envelope.as_mut().expect("envelope");
        assert_eq!(envelope.workflow_lookback_seconds, 0);
        envelope.workflow_lookback_seconds = 0;
        assert_eq!(
            sha256_hex(policy.canonical_unsigned_json().as_bytes()),
            digest_before,
            "an unset lookback must leave the digest alone"
        );

        let envelope = policy.behavioral_envelope.as_mut().expect("envelope");
        envelope.workflow_lookback_seconds = 600;
        let after = policy.canonical_unsigned_json();
        assert!(after.contains("\"workflow_lookback_seconds\":600"));
        assert_ne!(before, after, "a set value must be covered by the digest");
    }

    #[test]
    fn workflow_lookback_loads_from_a_policy_and_is_capped() {
        let load = |envelope: &str| {
            let signed = bundle_with_digest(&format!(
                r#"{{"policy_name":"lookback","principals":{{}},"behavioral_envelope":{envelope}}}"#
            ));
            PolicyConfig::from_json_str_with_keys(&signed, None, None, &TestCrypto)
                .expect("policy loads")
                .behavioral_envelope
                .expect("envelope")
        };
        assert_eq!(load("{}").workflow_lookback_seconds, 0);
        assert_eq!(
            load(r#"{"workflow_lookback_seconds":600}"#).workflow_lookback_seconds,
            600
        );
        assert_eq!(
            load(r#"{"workflow_lookback_seconds":999999999}"#).workflow_lookback_seconds,
            MAX_WORKFLOW_LOOKBACK_SECONDS
        );
    }

    /// SHA-256 of the canonical JSON of [`crate::testing::sample_policy`] with
    /// an enabled, otherwise default envelope, as computed by the code
    /// before the client-class and step-up settings existed.
    const SAMPLE_POLICY_DEFAULT_ENVELOPE_DIGEST: &str =
        "fa00cd518b5f0479c3699991e4cdbea0a79687aa5e39134666777363a69888a0";

    const NEW_ENVELOPE_KEYS: [&str; 9] = [
        "approval_routes",
        "max_distinct_not_found",
        "not_found_window_seconds",
        "console_only_roles",
        "non_console_client_score",
        "step_up_threshold",
        "step_up_ttl_seconds",
        "step_up_proof_max_age_seconds",
        "step_up_acr_values",
    ];

    #[test]
    fn client_class_and_step_up_settings_are_off_and_unsigned_by_default() {
        let defaults = BehavioralEnvelope::default();
        assert!(defaults.console_only_roles.is_empty());
        assert_eq!(defaults.non_console_client_score, 35);
        assert_eq!(defaults.step_up_threshold, 0);
        assert_eq!(defaults.step_up_ttl_seconds, 300);
        assert_eq!(defaults.step_up_proof_max_age_seconds, 120);
        assert!(defaults.step_up_acr_values.is_empty());
        assert!(defaults.approval_routes.is_empty());
        assert_eq!(defaults.max_distinct_not_found, 0);
        assert_eq!(defaults.not_found_window_seconds, 300);
        assert!(IdentityHeaders::default().client_class.is_empty());
        assert!(IdentityHeaders::default().step_up_proof.is_empty());

        let mut policy = crate::testing::sample_policy();
        policy.behavioral_envelope = Some(BehavioralEnvelope {
            enabled: true,
            ..BehavioralEnvelope::default()
        });
        policy
            .role_envelopes
            .insert("operator".to_string(), BehavioralEnvelope::default());
        let before = policy.canonical_unsigned_json();
        for key in
            NEW_ENVELOPE_KEYS
                .iter()
                .chain(&["client_class", "step_up_proof", "identity_headers"])
        {
            assert!(
                !before.contains(key),
                "{key} must be omitted at its default"
            );
        }
        // The digest of the sample policy with a default envelope and no role
        // envelope, as it was before these settings existed.
        policy.role_envelopes.clear();
        assert_eq!(
            sha256_hex(policy.canonical_unsigned_json().as_bytes()),
            SAMPLE_POLICY_DEFAULT_ENVELOPE_DIGEST
        );

        let envelope = policy.behavioral_envelope.as_mut().expect("envelope");
        envelope.console_only_roles = vec!["dispatcher".to_string()];
        envelope.non_console_client_score = 50;
        envelope.step_up_threshold = 30;
        envelope.step_up_ttl_seconds = 120;
        envelope.step_up_proof_max_age_seconds = 60;
        envelope.step_up_acr_values = vec!["urn:example:uv".to_string()];
        policy.identity_headers.client_class = vec!["X-Client-Class".to_string()];
        policy.identity_headers.step_up_proof = vec!["X-Step-Up-Proof".to_string()];
        let after = policy.canonical_unsigned_json();
        assert!(after.contains("\"step_up_proof_max_age_seconds\":60"));
        assert!(after.contains("\"step_up_acr_values\":[\"urn:example:uv\"]"));
        assert!(after.contains("\"step_up_proof\":[\"X-Step-Up-Proof\"]"));
        assert!(after.contains("\"console_only_roles\":[\"dispatcher\"]"));
        assert!(after.contains("\"non_console_client_score\":50"));
        assert!(after.contains("\"step_up_threshold\":30"));
        assert!(after.contains("\"step_up_ttl_seconds\":120"));
        assert!(after.contains("\"client_class\":[\"X-Client-Class\"]"));
    }

    #[test]
    fn identity_headers_without_a_client_class_serialise_as_before() {
        let mut policy = PolicyConfig::empty();
        policy.identity_headers.cert = vec!["X-Edge-Cert".to_string()];
        policy.identity_headers.session = vec!["X-Device".to_string()];
        assert!(policy.canonical_unsigned_json().contains(
            "\"identity_headers\":{\"cert\":[\"X-Edge-Cert\"],\"session\":[\"X-Device\"]}"
        ));
    }

    #[test]
    fn client_class_and_step_up_settings_load_from_a_policy() {
        let signed = bundle_with_digest(
            r#"{"policy_name":"console","principals":{},
                "identity_headers":{"cert":["X-Client-Cert"],"session":[],
                "client_class":[" X-Client-Class "],
                "step_up_proof":[" X-Step-Up-Proof ",""]},
                "behavioral_envelope":{"console_only_roles":[" Dispatcher ",""],
                "non_console_client_score":50,"step_up_threshold":30,
                "step_up_ttl_seconds":999999999,
                "step_up_proof_max_age_seconds":999999999,
                "step_up_acr_values":[" urn:example:UV ",""]}}"#,
        );
        let policy = PolicyConfig::from_json_str_with_keys(&signed, None, None, &TestCrypto)
            .expect("policy loads");
        assert_eq!(policy.identity_headers.client_class, ["X-Client-Class"]);
        assert_eq!(policy.identity_headers.step_up_proof, ["X-Step-Up-Proof"]);
        let headers = vec![("x-step-up-proof".to_string(), " tok ".to_string())];
        assert_eq!(
            policy.identity_headers.step_up_proof_of(&headers),
            Some("tok")
        );
        assert_eq!(policy.identity_headers.step_up_proof_of(&[]), None);
        let envelope = policy.behavioral_envelope.as_ref().expect("envelope");
        assert_eq!(
            envelope.step_up_proof_max_age_seconds,
            MAX_STEP_UP_PROOF_MAX_AGE_SECONDS
        );
        // Compared exactly, so only trimmed: the case is kept.
        assert_eq!(envelope.step_up_acr_values, ["urn:example:UV"]);
        assert_eq!(envelope.console_only_roles, ["dispatcher"]);
        assert_eq!(envelope.non_console_client_score, 50);
        assert_eq!(envelope.step_up_threshold, 30);
        assert_eq!(envelope.step_up_ttl_seconds, MAX_STEP_UP_TTL_SECONDS);

        // What was loaded is what gets signed again.
        let reloaded = PolicyConfig::from_json_str_with_keys(
            &bundle_with_digest(&policy.canonical_unsigned_json()),
            None,
            None,
            &TestCrypto,
        )
        .expect("canonical form loads");
        assert_eq!(reloaded.identity_headers, policy.identity_headers);
        assert_eq!(reloaded.behavioral_envelope, policy.behavioral_envelope);

        let plain = bundle_with_digest(
            r#"{"policy_name":"plain","principals":{},"behavioral_envelope":{}}"#,
        );
        let policy = PolicyConfig::from_json_str_with_keys(&plain, None, None, &TestCrypto)
            .expect("policy loads");
        let envelope = policy.behavioral_envelope.expect("envelope");
        assert!(envelope.console_only_roles.is_empty());
        assert_eq!(envelope.non_console_client_score, 35);
        assert_eq!(envelope.step_up_threshold, 0);
        assert_eq!(envelope.step_up_ttl_seconds, 300);
        assert_eq!(envelope.step_up_proof_max_age_seconds, 120);
        assert!(envelope.step_up_acr_values.is_empty());
        assert!(policy.identity_headers.client_class.is_empty());
        assert!(policy.identity_headers.step_up_proof.is_empty());
    }

    #[test]
    fn the_client_class_is_read_from_the_declared_header_only() {
        let identity = IdentityHeaders {
            client_class: vec!["X-Client-Class".to_string(), "X-Edge-Class".to_string()],
            ..IdentityHeaders::default()
        };
        let class_of = |headers: &[(&str, &str)]| {
            let headers: Vec<(String, String)> = headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            identity.client_class_of(&headers)
        };
        assert_eq!(
            class_of(&[("x-client-class", "browser")]),
            ClientClass::Browser
        );
        assert_eq!(
            class_of(&[("X-Client-Class", " Browser ")]),
            ClientClass::Browser
        );
        assert_eq!(
            class_of(&[("X-Client-Class", "NON_BROWSER")]),
            ClientClass::NonBrowser
        );
        assert_eq!(
            class_of(&[("X-Client-Class", "curl/8")]),
            ClientClass::Unknown
        );
        assert_eq!(
            class_of(&[("X-Client-Class", "non-browser")]),
            ClientClass::Unknown
        );
        assert_eq!(class_of(&[]), ClientClass::Unknown);
        assert_eq!(class_of(&[("X-Other", "browser")]), ClientClass::Unknown);
        // The first header present and non-blank decides.
        assert_eq!(
            class_of(&[("X-Client-Class", " "), ("X-Edge-Class", "non_browser")]),
            ClientClass::NonBrowser
        );
        assert_eq!(
            class_of(&[("X-Edge-Class", "non_browser"), ("X-Client-Class", "junk")]),
            ClientClass::Unknown
        );
        // With no header declared, a client-sent one means nothing.
        let headers = vec![("X-Client-Class".to_string(), "browser".to_string())];
        assert_eq!(
            IdentityHeaders::default().client_class_of(&headers),
            ClientClass::Unknown
        );
    }

    #[test]
    fn scope_paths_validate_and_normalize_exact_routes() {
        let key = "scope_value_paths";
        let root =
            parse_json(r#"{"scope_value_paths":{"/API//Batch/":["Filters.Sector"]}}"#).unwrap();
        assert_eq!(
            scope_paths(&root, key).unwrap()["/api/batch"],
            ["filters.sector"]
        );
        for invalid in [
            r#"[]"#,
            r#"{"/api":[]}"#,
            r#"{"/api":[false]}"#,
            r#"{"api":["id"]}"#,
            r#"{"/api":["a..id"]}"#,
            r#"{"/api":["a[].id"]}"#,
            r#"{"/api":["a.*"]}"#,
            r#"{"/api":["id"],"/API/":["other"]}"#,
        ] {
            let root = parse_json(&format!(r#"{{"{key}":{invalid}}}"#)).unwrap();
            assert!(scope_paths(&root, key).is_err(), "{invalid}");
        }
        let old = crate::testing::sample_policy().canonical_unsigned_json();
        assert!(!old.contains("scope_resource_paths"));
        assert!(!old.contains("scope_value_paths"));
    }

    #[test]
    fn scoped_field_maps_parse_canonicalise_and_are_unsigned_when_unset() {
        let mut policy = crate::testing::sample_policy();
        let before = policy.canonical_unsigned_json();
        assert!(!before.contains("scope_resource_fields"));
        assert!(!before.contains("scope_value_fields"));
        assert_eq!(policy.scoped_fields_for("/api/assign"), (&[][..], &[][..]));

        policy
            .scope_resource_fields
            .insert("/api/assign".to_string(), vec!["unit_id".to_string()]);
        policy
            .scope_value_fields
            .insert("/api/search".to_string(), vec!["sector".to_string()]);
        let after = policy.canonical_unsigned_json();
        assert!(after.contains(r#""scope_resource_fields":{"/api/assign":["unit_id"]}"#));
        assert!(after.contains(r#""scope_value_fields":{"/api/search":["sector"]}"#));

        let root =
            parse_json(r#"{"scope_resource_fields":{"/API//Assign/":["Unit_Id"]}}"#).unwrap();
        policy.scope_resource_fields = route_field_map(&root, "scope_resource_fields", false);
        let (resources, scopes) = policy.scoped_fields_for("/api/./assign");
        assert_eq!(resources, ["unit_id".to_string()]);
        assert!(scopes.is_empty());
        assert_eq!(
            policy.scoped_fields_for("/api/assign/1"),
            (&[][..], &[][..])
        );
    }

    #[test]
    fn extra_scope_suffixes_cover_more_routes_and_are_unsigned_when_unset() {
        let mut policy = crate::testing::sample_policy();
        let before = policy.canonical_unsigned_json();
        assert!(!before.contains("scope_route_suffixes"));
        assert_eq!(
            policy.extract_scoped_resource("/api/v1/units/BIRCH-1/position"),
            Some("BIRCH-1".to_string())
        );
        assert_eq!(
            policy.extract_scoped_resource("/api/v1/units/BIRCH-1/status"),
            None
        );

        policy.scope_route_suffixes = vec!["/status".to_string()];
        for path in [
            "/api/v1/units/BIRCH-1/position",
            "/api/v1/units/BIRCH-1/status",
            "/API/v1/Units//BIRCH-1/STATUS",
        ] {
            assert_eq!(
                policy.extract_scoped_resource(path),
                Some("BIRCH-1".to_string()),
                "{path}"
            );
        }
        // Another route under the prefix, or a longer path, is still not covered.
        assert_eq!(
            policy.extract_scoped_resource("/api/v1/units/BIRCH-1/history"),
            None
        );
        assert_eq!(
            policy.extract_scoped_resource("/api/v1/units/BIRCH-1/x/status"),
            None
        );
        let after = policy.canonical_unsigned_json();
        assert!(after.contains("\"scope_route_suffixes\":[\"/status\"]"));
        assert_ne!(before, after);
    }
}
