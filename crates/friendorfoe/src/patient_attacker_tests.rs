//! The patient attacker: a stolen, valid credential used slowly, inside every
//! per-request rule, drawing no errors. Each test replays one such session
//! through a whole [`Engine`] on a simulated clock.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::breadcrumb::SessionCanaryConfig;
use crate::clock::Clock;
use crate::engine::{Engine, Mode, RequestView};
use crate::json::{parse_json, JsonValue};
use crate::jwt::sign_hs256_jwt;
use crate::policy::{BehavioralEnvelope, LongHorizon, PolicyConfig, TokenRules};
use crate::shunt::SUSTAINED_ENUMERATION;
use crate::testing::{sample_policy, TestCrypto};

const START: f64 = 1_800_000_000.0;

/// A clock the test moves by hand.
struct ManualClock(AtomicU64);

impl ManualClock {
    fn at(secs: f64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(secs.to_bits())))
    }

    fn set(&self, secs: f64) {
        self.0.store(secs.to_bits(), Ordering::Relaxed);
    }
}

impl Clock for ManualClock {
    fn now_unix_secs(&self) -> f64 {
        f64::from_bits(self.0.load(Ordering::Relaxed))
    }
}

/// What the engine made of one request.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Outcome {
    /// Refused or diverted before the upstream call.
    blocked: Option<String>,
    /// Signals the response-side scoring raised.
    signals: String,
    /// The session is diverted from here on.
    diverted: bool,
    /// Observe mode only: what would have been raised.
    shadow: Vec<String>,
}

impl Outcome {
    fn flagged(&self) -> bool {
        self.blocked.is_some() || self.diverted
    }
}

struct Session {
    engine: Engine,
    clock: Arc<ManualClock>,
    headers: Vec<(String, String)>,
    jwt_secret: Option<Vec<u8>>,
    mode: Mode,
}

impl Session {
    fn new(policy: PolicyConfig, cert: &str) -> Self {
        let clock = ManualClock::at(START);
        Self {
            engine: Engine::with_clock(policy, Arc::new(TestCrypto), clock.clone()),
            clock,
            headers: vec![("X-Client-Cert".to_string(), cert.to_string())],
            jwt_secret: None,
            mode: Mode::Enforce,
        }
    }

    /// A session that authenticates with bearer tokens signed by `secret`.
    fn with_tokens(policy: PolicyConfig, secret: &[u8]) -> Self {
        let mut session = Self::new(policy, "");
        session.headers.clear();
        session.jwt_secret = Some(secret.to_vec());
        session
    }

    /// Present `payload`, signed, as the bearer token from here on.
    fn present_token(&mut self, payload: &str) {
        let secret = self.jwt_secret.clone().expect("token session");
        let token = sign_hs256_jwt(payload, &secret, &TestCrypto);
        self.headers
            .retain(|(name, _)| !name.eq_ignore_ascii_case("Authorization"));
        self.headers
            .push(("Authorization".to_string(), format!("Bearer {token}")));
    }

    /// One successful GET at `at` seconds after the start.
    fn get(&self, at: f64, path: &str, body: &str) -> Outcome {
        self.clock.set(START + at);
        let req = RequestView {
            method: "GET",
            path,
            query_params: &[],
            headers: &self.headers,
            body: b"",
            client_ip: "192.0.2.50",
        };
        let ctx = self
            .engine
            .begin(&req, self.jwt_secret.as_deref(), self.mode);
        let screening = self.engine.screen(&ctx, &req);
        let mut shadow: Vec<String> = screening.shadow.iter().map(|f| f.reason.clone()).collect();
        if let Some(finding) = screening.blocking {
            return Outcome {
                blocked: Some(finding.reason),
                shadow,
                ..Outcome::default()
            };
        }
        let eval = self
            .engine
            .evaluate_response(&ctx, &req, 200, body.as_bytes());
        shadow.extend(eval.shadow.iter().map(|f| f.reason.clone()));
        if let Some(finding) = eval.blocking {
            return Outcome {
                blocked: Some(finding.reason),
                shadow,
                ..Outcome::default()
            };
        }
        let (signals, diverted) = eval
            .envelope
            .map(|e| (e.signals, e.shunted))
            .unwrap_or_default();
        Outcome {
            blocked: None,
            signals,
            diverted,
            shadow,
        }
    }
}

fn record_body(n: usize) -> String {
    format!(r#"{{"record_id":"REC-{n}","owner":"AMBER-1"}}"#)
}

/// The sample policy with the stock envelope switched on.
fn policy_with(envelope: BehavioralEnvelope) -> PolicyConfig {
    let mut policy = sample_policy();
    policy.behavioral_envelope = Some(envelope);
    policy
}

fn stock_envelope() -> BehavioralEnvelope {
    BehavioralEnvelope {
        enabled: true,
        ..BehavioralEnvelope::default()
    }
}

/// Walk `count` different records, one every `gap` seconds. Returns the
/// 1-based request at which the session was first flagged.
fn harvest(session: &Session, count: usize, gap: f64) -> Option<usize> {
    (1..=count).find(|&n| {
        session
            .get(
                n as f64 * gap,
                &format!("/api/v1/records/REC-{n}"),
                &record_body(n),
            )
            .flagged()
    })
}

/// The gap these tests exist for. One new record a minute never puts more than
/// one resource in a 30-second window, so no tempo or fan-out signal can fire.
#[test]
fn a_quiet_harvest_passes_the_short_window_signals() {
    let session = Session::new(policy_with(stock_envelope()), "CERT-AMBER-1");
    assert_eq!(harvest(&session, 500, 60.0), None);
}

fn hourly(rules: LongHorizon) -> BehavioralEnvelope {
    BehavioralEnvelope {
        long_horizon: LongHorizon {
            window_seconds: 3600,
            ..rules
        },
        ..stock_envelope()
    }
}

fn resource_budget(max: usize) -> BehavioralEnvelope {
    hourly(LongHorizon {
        max_distinct_resources: max,
        ..LongHorizon::default()
    })
}

fn review_rule(min_requests: usize) -> BehavioralEnvelope {
    hourly(LongHorizon {
        review_min_requests: min_requests,
        ..LongHorizon::default()
    })
}

/// A dispatcher's shift: the same twenty records, over and over, for eight hours.
fn dispatcher_shift(session: &Session) -> Option<usize> {
    (1..=640).find(|&n| {
        let record = n % 20;
        session
            .get(
                n as f64 * 45.0,
                &format!("/api/v1/records/REC-{record}"),
                &record_body(record),
            )
            .flagged()
    })
}

#[test]
fn a_resource_budget_stops_the_quiet_harvest() {
    let session = Session::new(policy_with(resource_budget(40)), "CERT-AMBER-1");
    // Forty different records in the hour are allowed; the forty-first is not.
    assert_eq!(harvest(&session, 500, 60.0), Some(41));

    // The session stays diverted, and another principal is untouched.
    let next = session.get(42.0 * 60.0, "/api/v1/records/REC-42", &record_body(42));
    assert_eq!(next.blocked.as_deref(), Some("sticky_session_shunt"));

    // A diversion lapses after fifteen minutes. Waiting it out earns nothing:
    // a new record is still refused, while one already read is still served.
    let waited = session.get(60.0 * 60.0, "/api/v1/records/REC-900", &record_body(900));
    assert_eq!(
        waited.blocked.as_deref(),
        Some("long_horizon_resource_budget")
    );
    let reread = session.get(80.0 * 60.0, "/api/v1/records/REC-40", &record_body(40));
    assert_eq!(reread, Outcome::default());
    let other = Session::new(policy_with(resource_budget(40)), "CERT-BIRCH-1");
    assert_eq!(harvest(&other, 40, 60.0), None);
}

#[test]
fn a_dispatcher_working_the_same_records_stays_inside_the_budget() {
    let session = Session::new(policy_with(resource_budget(40)), "CERT-AMBER-1");
    assert_eq!(dispatcher_shift(&session), None);
}

#[test]
fn the_budget_forgets_what_has_left_the_window() {
    let session = Session::new(policy_with(resource_budget(40)), "CERT-AMBER-1");
    // Thirty records an hour, every hour, never has more than forty in any hour.
    assert_eq!(harvest(&session, 240, 120.0), None);
}

#[test]
fn a_fresh_token_does_not_reset_the_budget() {
    let secret = b"patient-attacker-secret";
    let mut session = Session::with_tokens(policy_with(resource_budget(40)), secret);
    let mut first_flag = None;
    for n in 1..=60usize {
        // A new token, and so a new session, for every request.
        session.present_token(&format!(
            r#"{{"sub":"AGENT-7","principal_scope":"NORTH-1","jti":"task-{n}","exp":{}}}"#,
            START as u64 + 86_400
        ));
        let outcome = session.get(
            n as f64 * 60.0,
            &format!("/api/v1/records/REC-{n}"),
            &record_body(n),
        );
        if outcome.flagged() && first_flag.is_none() {
            first_flag = Some(n);
        }
        // Once over budget, every later token is diverted on its first request.
        if n > 41 {
            assert!(
                outcome.flagged(),
                "request {n} with a fresh token got through"
            );
        }
    }
    assert_eq!(first_flag, Some(41));
}

#[test]
fn a_row_budget_stops_a_slow_bulk_read() {
    let envelope = hourly(LongHorizon {
        max_response_rows: 300,
        ..LongHorizon::default()
    });
    let session = Session::new(policy_with(envelope), "CERT-AMBER-1");
    let page: Vec<String> = (0..3)
        .map(|i| format!(r#"{{"record_id":"REC-{i}"}}"#))
        .collect();
    let listing = format!(r#"{{"records":[{}]}}"#, page.join(","));
    // The same listing, three rows at a time (the principal's row cap), every
    // thirty seconds: 300 rows are allowed in the hour, the 101st call is not.
    let first_flag = (1..=120).find(|&n| {
        session
            .get(n as f64 * 30.0, "/api/v1/records", &listing)
            .flagged()
    });
    assert_eq!(first_flag, Some(101));
}

#[test]
fn observing_reports_a_broken_budget_without_acting() {
    let mut session = Session::new(policy_with(resource_budget(40)), "CERT-AMBER-1");
    session.mode = Mode::Observe;
    let mut reported_at = None;
    for n in 1..=60usize {
        let outcome = session.get(
            n as f64 * 60.0,
            &format!("/api/v1/records/REC-{n}"),
            &record_body(n),
        );
        assert!(!outcome.flagged());
        if reported_at.is_none()
            && outcome
                .shadow
                .iter()
                .any(|r| r.contains("long_horizon_resource_budget"))
        {
            reported_at = Some(n);
        }
    }
    assert_eq!(reported_at, Some(41));
}

/// Slower than any hourly budget: the budget cannot see it, the review can.
#[test]
fn the_review_catches_a_harvest_that_stays_under_the_budget() {
    let mut envelope = review_rule(25);
    envelope.long_horizon.max_distinct_resources = 40;
    let session = Session::new(policy_with(envelope), "CERT-AMBER-1");

    // Thirty records an hour is under the budget of forty.
    assert_eq!(harvest(&session, 24, 120.0), None);
    let early = session.engine.review_sessions(Mode::Enforce);
    assert_eq!(early.len(), 1);
    assert!(early[0].findings.is_empty() && !early[0].diverted);

    let outcome = session.get(25.0 * 120.0, "/api/v1/records/REC-25", &record_body(25));
    assert!(!outcome.flagged());
    let reviews = session.engine.review_sessions(Mode::Enforce);
    let review = &reviews[0];
    assert_eq!(review.principal_id, "AMBER-1");
    assert_eq!(review.usage.requests, 25);
    assert_eq!(review.usage.novelty_percent(), 100);
    assert_eq!(review.findings, vec![SUSTAINED_ENUMERATION]);
    assert!(review.diverted);

    let next = session.get(26.0 * 120.0, "/api/v1/records/REC-26", &record_body(26));
    assert_eq!(next.blocked.as_deref(), Some("sticky_session_shunt"));
}

#[test]
fn the_review_leaves_a_dispatcher_alone() {
    let session = Session::new(policy_with(review_rule(25)), "CERT-AMBER-1");
    for hour in 0..8 {
        for n in 1..=80usize {
            let record = n % 20;
            let outcome = session.get(
                hour as f64 * 3600.0 + n as f64 * 45.0,
                &format!("/api/v1/records/REC-{record}"),
                &record_body(record),
            );
            assert!(!outcome.flagged());
        }
        let reviews = session.engine.review_sessions(Mode::Enforce);
        assert!(reviews.iter().all(|r| r.findings.is_empty() && !r.diverted));
    }
}

#[test]
fn an_observing_review_reports_and_frequent_reviews_do_not_stack() {
    let mut envelope = review_rule(25);
    // A review finding worth less than the threshold must not add up to a
    // diversion just because the host reviews often.
    envelope.long_horizon.review_score = 25;
    let session = Session::new(policy_with(envelope), "CERT-AMBER-1");
    assert_eq!(harvest(&session, 30, 120.0), None);

    let observed = session.engine.review_sessions(Mode::Observe);
    assert_eq!(observed[0].findings, vec![SUSTAINED_ENUMERATION]);
    assert_eq!(observed[0].score, 0);
    assert!(!observed[0].diverted);

    for _ in 0..5 {
        let reviews = session.engine.review_sessions(Mode::Enforce);
        assert_eq!(reviews[0].score, 25);
        assert!(!reviews[0].diverted);
    }
}

/// Decoy records: a harvester that works through a listing reads the planted
/// record sooner or later, however slowly it goes.
#[test]
fn a_planted_record_catches_a_harvester_at_any_pace() {
    let mut policy = policy_with(stock_envelope());
    policy.per_session_canaries = true;
    let mut session = Session::new(policy, "CERT-AMBER-1");
    session
        .engine
        .enable_session_canaries(SessionCanaryConfig::new(b"decoy-key".to_vec(), "ORD-"));

    session.clock.set(START);
    let listing =
        br#"{"orders":[{"order_id":"ORD-1","total":25},{"order_id":"ORD-2","total":40}]}"#;
    let req = RequestView {
        method: "GET",
        path: "/api/v1/orders",
        query_params: &[],
        headers: &session.headers,
        body: b"",
        client_ip: "192.0.2.50",
    };
    let ctx = session.engine.begin(&req, None, Mode::Enforce);
    let eval = session.engine.evaluate_response(&ctx, &req, 200, listing);
    let served = String::from_utf8(eval.rewritten_body.expect("a decoy was planted")).unwrap();
    let parsed = parse_json(&served).unwrap();
    let Some(JsonValue::Array(orders)) = parsed.get("orders") else {
        panic!("listing kept its shape");
    };
    let ids: Vec<String> = orders
        .iter()
        .filter_map(|o| o.get("order_id").and_then(|v| v.as_str()))
        .map(str::to_string)
        .collect();
    assert_eq!(ids.len(), 3);

    // One order every ten minutes.
    let caught = ids.iter().enumerate().find_map(|(i, id)| {
        session
            .get(
                (i + 1) as f64 * 600.0,
                &format!("/api/v1/orders/{id}"),
                r#"{"order_id":"x"}"#,
            )
            .blocked
    });
    assert_eq!(caught.as_deref(), Some("per_session_canary_tripwire"));
}

fn token(session: &mut Session, sub: &str, extra: &str) {
    session.present_token(&format!(
        r#"{{"sub":"{sub}","principal_scope":"NORTH-1"{extra}}}"#
    ));
}

#[test]
fn a_policy_can_refuse_tokens_that_never_expire_or_live_too_long() {
    let secret = b"token-rules-secret";
    let mut policy = policy_with(stock_envelope());
    policy.token_rules = TokenRules {
        require_expiry: true,
        max_lifetime_seconds: 900,
        ..TokenRules::default()
    };
    let mut session = Session::with_tokens(policy, secret);
    let now = START as u64;
    let authenticated = |session: &Session| {
        session.clock.set(START);
        let req = RequestView {
            method: "GET",
            path: "/api/v1/records/REC-1",
            query_params: &[],
            headers: &session.headers,
            body: b"",
            client_ip: "192.0.2.50",
        };
        session
            .engine
            .begin(&req, session.jwt_secret.as_deref(), Mode::Enforce)
            .is_verified_friendly()
    };

    token(&mut session, "AGENT-7", "");
    assert!(
        !authenticated(&session),
        "a token with no expiry was accepted"
    );

    token(
        &mut session,
        "AGENT-7",
        &format!(r#","exp":{}"#, now + 86_400),
    );
    assert!(!authenticated(&session), "a day-long token was accepted");

    token(&mut session, "AGENT-7", &format!(r#","exp":{}"#, now + 600));
    assert!(authenticated(&session), "a ten-minute token was refused");

    // With no rules set, tokens behave as before.
    let mut open = Session::with_tokens(policy_with(stock_envelope()), secret);
    token(&mut open, "AGENT-7", "");
    assert!(authenticated(&open));
}

#[test]
fn an_agent_can_be_required_to_carry_a_capability_token() {
    let secret = b"token-rules-secret";
    let mut policy = policy_with(stock_envelope());
    policy.token_rules.required_for_actor_classes = vec!["agent".to_string()];
    policy
        .principals
        .get_mut("CERT-AMBER-1")
        .unwrap()
        .principal_type = "agent".to_string();
    let exp = START as u64 + 600;
    let path = "/api/v1/records/REC-1";

    // An agent's certificate alone is no longer enough.
    let mut agent = Session::new(policy.clone(), "CERT-AMBER-1");
    agent.jwt_secret = Some(secret.to_vec());
    let bare = agent.get(1.0, path, &record_body(1));
    assert_eq!(bare.blocked.as_deref(), Some("capability_token_required"));

    // Nor is a token with no limits in it, or one issued to somebody else.
    token(
        &mut agent,
        "AMBER-1",
        &format!(r#","act":"agent","exp":{exp}"#),
    );
    let unlimited = agent.get(2.0, path, &record_body(1));
    assert_eq!(
        unlimited.blocked.as_deref(),
        Some("capability_token_required")
    );
    token(
        &mut agent,
        "AMBER-2",
        &format!(r#","act":"agent","scopes":["GET:/api/v1/records/*"],"exp":{exp}"#),
    );
    let borrowed = agent.get(3.0, path, &record_body(1));
    assert_eq!(
        borrowed.blocked.as_deref(),
        Some("capability_token_required")
    );

    // Its own scoped token works, and the scope binds.
    token(
        &mut agent,
        "AMBER-1",
        &format!(r#","act":"agent","scopes":["GET:/api/v1/records/*"],"max_calls":50,"exp":{exp}"#),
    );
    assert_eq!(agent.get(4.0, path, &record_body(1)), Outcome::default());
    let outside = agent.get(5.0, "/api/v1/billing/export", "{}");
    assert_eq!(outside.blocked.as_deref(), Some("jwt_scope_violation"));

    // A person on a certificate is not asked for a token.
    let human = Session::new(policy, "CERT-BIRCH-1");
    assert_eq!(human.get(1.0, path, &record_body(1)), Outcome::default());
}

#[test]
fn the_new_rules_survive_a_round_trip_and_leave_other_digests_alone() {
    let plain = policy_with(stock_envelope());
    let plain_json = plain.canonical_unsigned_json();
    assert!(!plain_json.contains("long_horizon") && !plain_json.contains("token_rules"));

    let mut policy = policy_with(hourly(LongHorizon {
        max_distinct_resources: 40,
        max_response_rows: 300,
        review_min_requests: 25,
        review_min_novelty_percent: 85,
        ..LongHorizon::default()
    }));
    policy.token_rules = TokenRules {
        require_expiry: true,
        max_lifetime_seconds: 900,
        required_for_actor_classes: vec!["agent".to_string()],
    };
    let json = policy.canonical_unsigned_json();
    let bundle = format!(
        "{},\"sha256\":\"{}\"}}",
        json.strip_suffix('}').unwrap(),
        crate::sha256::sha256_hex(json.as_bytes())
    );
    let reloaded = PolicyConfig::from_json_str_with_secret(&bundle, None, &TestCrypto)
        .expect("canonical form loads");
    assert_eq!(reloaded.behavioral_envelope, policy.behavioral_envelope);
    assert_eq!(reloaded.token_rules, policy.token_rules);
    assert_eq!(reloaded.canonical_unsigned_json(), json);
}
