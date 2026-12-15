use super::*;
use crate::policy::BehavioralEnvelope;
use std::collections::HashMap;

fn view<'a>(method: &'a str, path: &'a str) -> RequestView<'a> {
    RequestView {
        method,
        path,
        query_params: &[],
        headers: &[],
        body: &[],
        client_ip: "203.0.113.7",
    }
}

fn engine_with(configure: impl FnOnce(&mut PolicyConfig)) -> Engine {
    let mut policy = crate::testing::sample_policy();
    configure(&mut policy);
    Engine::new(policy, Arc::new(crate::testing::TestCrypto))
}

#[test]
fn serialized_route_admits_one_mutation_per_actor_until_lease_drops() {
    let engine = engine_with(|p| {
        p.serialized_routes = vec!["/api/credits/redeem".to_string()];
    });
    let req = view("POST", "/api/credits/redeem");
    let mut ctx = engine.begin(&req, None, Mode::Enforce);

    let first = engine.guard(&mut ctx, &req);
    assert!(first.blocking.is_none());
    assert!(first.lease.is_some());

    let second = engine.guard(&mut ctx, &req);
    let conflict = second
        .blocking
        .expect("concurrent mutation must be refused");
    assert_eq!(conflict.layer, Layer::Race);
    assert_eq!(conflict.disposition, Disposition::Conflict);
    assert!(second.lease.is_none());

    drop(first);
    let third = engine.guard(&mut ctx, &req);
    assert!(third.blocking.is_none());
    assert!(third.lease.is_some());
}

#[test]
fn detached_lease_holds_the_route_until_its_key_is_released() {
    let engine = engine_with(|p| {
        p.serialized_routes = vec!["/api/credits/redeem".to_string()];
    });
    let req = view("POST", "/api/credits/redeem");
    let mut ctx = engine.begin(&req, None, Mode::Enforce);

    let key = engine
        .guard(&mut ctx, &req)
        .lease
        .expect("first mutation takes the lease")
        .detach();
    assert!(engine.guard(&mut ctx, &req).blocking.is_some());

    engine.release_serial_key(&key);
    assert!(engine.guard(&mut ctx, &req).blocking.is_none());
}

#[test]
fn serialized_route_is_not_claimed_when_observing() {
    let engine = engine_with(|p| {
        p.serialized_routes = vec!["/api/credits/redeem".to_string()];
    });
    let req = view("POST", "/api/credits/redeem");
    let mut ctx = engine.begin(&req, None, Mode::Observe);
    let first = engine.guard(&mut ctx, &req);
    let second = engine.guard(&mut ctx, &req);
    assert!(first.lease.is_none() && second.lease.is_none());
    assert!(first.blocking.is_none() && second.blocking.is_none());
}

#[test]
fn foreign_resource_is_denied_when_enforcing_and_only_reported_when_observing() {
    let engine = engine_with(|p| {
        p.ownership_routes = vec!["/api/orders".to_string()];
    });
    let req = view("GET", "/api/orders/42");
    let (prefix, res_id) = engine
        .policy
        .read()
        .unwrap()
        .match_ownership_route(req.path)
        .expect("route is ownership-tracked");
    engine.ownership.lock().unwrap().bind_if_unowned(
        &prefix,
        res_id.as_deref().expect("resource id in path"),
        "alice",
    );

    let mut enforcing = engine.begin(&req, None, Mode::Enforce);
    let guarded = engine.guard(&mut enforcing, &req);
    let finding = guarded.blocking.expect("stranger must be denied");
    assert_eq!(finding.layer, Layer::Ownership);
    assert_eq!(finding.disposition, Disposition::Deny);
    assert_eq!(finding.cwe.as_deref(), Some("CWE-639"));
    assert_eq!(
        finding.detail,
        Detail::Ownership {
            owner: "alice".to_string()
        }
    );
    assert!(guarded.shadow.is_empty());

    let mut observing = engine.begin(&req, None, Mode::Observe);
    let guarded = engine.guard(&mut observing, &req);
    assert!(guarded.blocking.is_none());
    assert_eq!(guarded.shadow.len(), 1);
    assert_eq!(guarded.shadow[0].layer, Layer::Ownership);
    assert_eq!(guarded.shadow[0].shadow_kind(), ShadowVerdictKind::Block);
}

#[test]
fn layer_sets_select_individual_layers() {
    let set = Layers::none().with(Layer::Invariant).with(Layer::Egress);
    assert!(set.contains(Layer::Invariant) && set.contains(Layer::Egress));
    assert!(!set.contains(Layer::StickyShunt));
    assert!(!set.without(Layer::Egress).contains(Layer::Egress));
    assert!(Layers::ALL.contains(Layer::WebSocket));
}

#[test]
fn sticky_shunt_is_skipped_when_its_layer_is_left_out() {
    let engine = engine_with(|_| {});
    let req = view("GET", "/health");
    let ctx = engine.begin(&req, None, Mode::Enforce);
    engine
        .scorer
        .lock()
        .unwrap()
        .force_shunt(&ctx.session_hash, None);

    let all = engine.screen(&ctx, &req);
    assert_eq!(all.blocking.map(|f| f.layer), Some(Layer::StickyShunt));

    let without = engine.screen_layers(&ctx, &req, Layers::ALL.without(Layer::StickyShunt));
    assert!(without.blocking.is_none());
}

#[test]
fn websocket_upgrade_is_refused_for_a_shunted_session() {
    let engine = engine_with(|_| {});
    let req = view("GET", "/health");
    let first = engine.screen_upgrade(&req, None);
    assert!(first.blocking.is_none());
    engine
        .scorer
        .lock()
        .unwrap()
        .force_shunt(&first.session_hash, None);

    let second = engine.screen_upgrade(&req, None);
    let finding = second.blocking.expect("shunted session must be refused");
    assert_eq!(finding.layer, Layer::StickyShunt);
    assert_eq!(finding.disposition, Disposition::Deny);
    assert_eq!(second.session_hash, first.session_hash);
}

/// Clock a test can move by hand.
struct ManualClock(Mutex<f64>);

impl Clock for ManualClock {
    fn now_unix_secs(&self) -> f64 {
        *self.0.lock().unwrap()
    }
}

#[test]
fn sticky_shunt_expires_on_the_injected_clock_not_the_wall_clock() {
    let clock = Arc::new(ManualClock(Mutex::new(1_000.0)));
    let engine = Engine::with_clock(
        crate::testing::sample_policy(),
        Arc::new(crate::testing::TestCrypto),
        clock.clone(),
    );
    let req = view("GET", "/health");
    let session = engine.screen_upgrade(&req, None).session_hash;
    engine.scorer().force_shunt(&session, None);
    let ttl = engine.scorer().shunt_ttl;

    *clock.0.lock().unwrap() += ttl - 1.0;
    assert!(engine.screen_upgrade(&req, None).blocking.is_some());
    assert_eq!(engine.scorer().active_shunt_count(None), 1);

    *clock.0.lock().unwrap() += 2.0;
    assert!(engine.screen_upgrade(&req, None).blocking.is_none());
    assert_eq!(engine.scorer().active_shunt_count(None), 0);
}

#[test]
fn empty_policy_leaves_every_policy_driven_layer_inert() {
    let engine = Engine::new(PolicyConfig::empty(), Arc::new(crate::testing::TestCrypto));
    let req = view("GET", "/api/v1/orders/17");
    let mut ctx = engine.begin(&req, None, Mode::Enforce);
    assert!(ctx.principal.is_none());
    assert!(engine.screen(&ctx, &req).blocking.is_none());
    assert!(engine.guard(&mut ctx, &req).blocking.is_none());
}

#[test]
fn public_types_are_thread_safe() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Engine>();
    assert_send_sync::<RequestContext>();
    assert_send_sync::<Finding>();
    assert_send_sync::<Screening>();
    assert_send_sync::<ResponseEvaluation>();
    assert_send_sync::<PolicyConfig>();
    assert_send_sync::<crate::error::PolicyError>();
    assert_send_sync::<crate::clock::SharedClock>();
    fn assert_send<T: Send>() {}
    assert_send::<Guarding<'static>>();
}

struct RejectTeapots;

impl CustomLayer for RejectTeapots {
    fn id(&self) -> &'static str {
        "teapot"
    }

    fn evaluate(&self, _ctx: &RequestContext, req: &RequestView<'_>) -> Option<CustomVerdict> {
        req.path.contains("teapot").then(|| CustomVerdict {
            disposition: Disposition::Deny,
            reason: "no_teapots".to_string(),
            cwe: None,
            score_delta: 10,
        })
    }
}

#[test]
fn custom_layer_runs_first_and_respects_mode_and_layer_selection() {
    let mut engine = engine_with(|_| {});
    engine.add_layer(Arc::new(RejectTeapots));
    let req = view("GET", "/teapot");

    let enforcing = engine.begin(&req, None, Mode::Enforce);
    let finding = engine
        .screen(&enforcing, &req)
        .blocking
        .expect("custom layer must block");
    assert_eq!(finding.layer, Layer::Custom("teapot"));
    assert_eq!(finding.reason, "no_teapots");
    assert_eq!(finding.score, 10);

    let observing = engine.begin(&req, None, Mode::Observe);
    let screening = engine.screen(&observing, &req);
    assert!(screening.blocking.is_none());
    assert_eq!(screening.shadow[0].layer, Layer::Custom("teapot"));

    let skipped = engine.screen_layers(&enforcing, &req, Layers::ALL.without(Layer::Custom("")));
    assert!(skipped
        .blocking
        .is_none_or(|f| !matches!(f.layer, Layer::Custom(_))));
}

fn list_request<'a>(headers: &'a [(String, String)], path: &'a str) -> RequestView<'a> {
    RequestView {
        method: "GET",
        path,
        query_params: &[],
        headers,
        body: b"",
        client_ip: "192.0.2.50",
    }
}

#[test]
fn session_canaries_need_a_key_and_then_catch_the_replay() {
    let mut policy = crate::testing::sample_policy();
    policy.per_session_canaries = true;
    let headers = vec![("X-Client-Cert".to_string(), "CERT-AMBER-1".to_string())];
    let listing = br#"{"orders":[{"order_id":"ORD-1","total":25}]}"#;

    // Enabled in policy but no key supplied: nothing is planted.
    let keyless = Engine::new(policy.clone(), Arc::new(crate::testing::TestCrypto));
    let req = list_request(&headers, "/api/v1/orders");
    let ctx = keyless.begin(&req, None, Mode::Enforce);
    let eval = keyless.evaluate_response(&ctx, &req, 200, listing);
    assert!(eval.injections.is_empty() && eval.rewritten_body.is_none());

    let mut engine = Engine::new(policy, Arc::new(crate::testing::TestCrypto));
    engine.enable_session_canaries(SessionCanaryConfig::new(b"k".to_vec(), "ORD-"));
    let ctx = engine.begin(&req, None, Mode::Enforce);
    let eval = engine.evaluate_response(&ctx, &req, 200, listing);
    let canary = eval.injections[0].canary_id.clone();
    assert!(canary.starts_with("ORD-"));
    let body = String::from_utf8(eval.rewritten_body.expect("rewritten")).unwrap();
    assert!(body.contains(&canary) && !body.contains("_canary"));
    assert_eq!(engine.tracked_session_canaries(), 1);

    // Following the planted identifier is what gives the caller away.
    let follow_path = format!("/api/v1/orders/{canary}");
    let follow = list_request(&headers, &follow_path);
    let ctx = engine.begin(&follow, None, Mode::Enforce);
    let blocking = engine.screen(&ctx, &follow).blocking.expect("canary hit");
    assert_eq!(blocking.layer, Layer::SessionCanary);
}

fn clocked_engine(configure: impl FnOnce(&mut PolicyConfig)) -> (Engine, Arc<ManualClock>) {
    let mut policy = crate::testing::sample_policy();
    configure(&mut policy);
    let clock = Arc::new(ManualClock(Mutex::new(10_000.0)));
    let engine = Engine::with_clock(policy, Arc::new(crate::testing::TestCrypto), clock.clone());
    (engine, clock)
}

/// Fan-out only, with an actuate route that needs a status read first.
fn parity_envelope() -> BehavioralEnvelope {
    let mut workflow = HashMap::new();
    workflow.insert("/plc/actuate".to_string(), vec!["/plc/status".to_string()]);
    BehavioralEnvelope {
        enabled: true,
        max_distinct_resources: 2,
        max_distinct_routes: 0,
        min_machine_cadence_ms: 0,
        llm_chain_min_ms: 0,
        workflow_prerequisites: workflow,
        ..BehavioralEnvelope::default()
    }
}

/// Replay `(seconds, method, path, status)` steps the way a host does:
/// a blocked request is not forwarded, so its response is never evaluated.
/// Returns, per step, whether the session is (or would be) shunted after it.
fn replay(
    engine: &Engine,
    clock: &ManualClock,
    mode: Mode,
    steps: &[(f64, &str, &str, u16)],
) -> Vec<bool> {
    let start = clock.now_unix_secs();
    let mut flagged = Vec::new();
    for (at, method, path, status) in steps {
        *clock.0.lock().unwrap() = start + at;
        let req = view(method, path);
        let mut ctx = engine.begin(&req, None, mode);
        let screening = engine.screen(&ctx, &req);
        let mut blocked = screening.blocking.is_some();
        if !blocked {
            blocked = engine.guard(&mut ctx, &req).blocking.is_some();
        }
        if !blocked {
            blocked = engine
                .evaluate_response(&ctx, &req, *status, b"{}")
                .blocking
                .is_some();
        }
        assert!(
            mode == Mode::Enforce || !blocked,
            "observing blocks nothing"
        );
        let mut scorer = engine.scorer();
        flagged.push(match mode {
            Mode::Enforce => scorer.is_shunted(&ctx.session_hash, None),
            Mode::Observe => scorer.would_shunt(&ctx.session_hash, None),
        });
    }
    flagged
}

/// Run the same steps through an enforcing and an observing engine and
/// check they flag the session at the same step. Returns the observing
/// engine and the per-step flags.
fn assert_parity(
    configure: impl Fn(&mut PolicyConfig),
    steps: &[(f64, &str, &str, u16)],
) -> (Engine, Vec<bool>) {
    let (enforcing, enforcing_clock) = clocked_engine(&configure);
    let (observing, observing_clock) = clocked_engine(&configure);
    let enforced = replay(&enforcing, &enforcing_clock, Mode::Enforce, steps);
    let observed = replay(&observing, &observing_clock, Mode::Observe, steps);
    assert_eq!(observed, enforced, "observe and enforce must flag alike");

    let session = observing
        .begin(&view("GET", "/"), None, Mode::Observe)
        .session_hash;
    let mut scorer = observing.scorer();
    assert_eq!(scorer.get_score(&session, None), 0);
    assert!(!scorer.is_shunted(&session, None));
    assert_eq!(scorer.active_shunt_count(None), 0);
    drop(scorer);
    (observing, observed)
}

#[test]
fn observing_flags_a_session_that_crosses_on_signals_seconds_apart() {
    // Error-oracle burst (25) from three failing payloads, then a resource
    // fan-out (40) a few seconds later: 65 only when the two are added up.
    let steps = [
        (0.0, "POST", "/login/a", 500),
        (1.0, "POST", "/login/b", 500),
        (2.0, "POST", "/login/c", 500),
        (5.0, "GET", "/orders/1", 200),
        (6.0, "GET", "/orders/2", 200),
        (7.0, "GET", "/orders/3", 200),
        (8.0, "GET", "/orders/3", 200),
    ];
    let (observing, flagged) =
        assert_parity(|p| p.behavioral_envelope = Some(parity_envelope()), &steps);
    assert_eq!(flagged, [false, false, false, false, false, true, true]);

    // From then on the session is reported as one enforcing would divert.
    let req = view("GET", "/orders/3");
    let ctx = observing.begin(&req, None, Mode::Observe);
    let screening = observing.screen(&ctx, &req);
    assert!(screening.blocking.is_none());
    assert_eq!(screening.shadow.len(), 1);
    assert_eq!(screening.shadow[0].layer, Layer::StickyShunt);
    assert_eq!(screening.shadow[0].disposition, Disposition::Divert);
    assert!(ctx.would_block());
}

#[test]
fn observing_reports_the_response_that_takes_a_session_over_the_threshold() {
    // Three sweeps of six 404s: 3 x 20, with no finding of its own when enforcing.
    let paths: Vec<String> = (0..18).map(|i| format!("/admin/{i}")).collect();
    let steps: Vec<(f64, &str, &str, u16)> = paths
        .iter()
        .enumerate()
        .map(|(i, path)| (i as f64 * 0.2, "GET", path.as_str(), 404))
        .collect();
    let (enforcing, enforcing_clock) = clocked_engine(|_| {});
    let (observing, observing_clock) = clocked_engine(|_| {});
    let enforced = replay(&enforcing, &enforcing_clock, Mode::Enforce, &steps);
    assert_eq!(enforced.iter().filter(|f| **f).count(), 1);

    let (last, earlier) = steps.split_last().unwrap();
    let observed = replay(&observing, &observing_clock, Mode::Observe, earlier);
    assert_eq!(observed, enforced[..earlier.len()]);

    *observing_clock.0.lock().unwrap() = 10_000.0 + last.0;
    let req = view(last.1, last.2);
    let ctx = observing.begin(&req, None, Mode::Observe);
    let eval = observing.evaluate_response(&ctx, &req, last.3, b"{}");
    assert!(eval.blocking.is_none() && eval.response_score.is_none());
    assert_eq!(eval.shadow.len(), 1);
    assert_eq!(eval.shadow[0].layer, Layer::Envelope);
    assert_eq!(eval.shadow[0].disposition, Disposition::Divert);
    assert_eq!(eval.shadow[0].reason, "route_sweep");
    assert_eq!(eval.shadow[0].score, 60);
    assert!(observing.scorer().would_shunt(&ctx.session_hash, None));
    assert!(!observing.scorer().is_shunted(&ctx.session_hash, None));
}

#[test]
fn observing_charges_only_the_finding_enforcing_would_have_stopped_on() {
    // One request is refused by a custom layer (10, no shunt) and also
    // breaks a workflow prerequisite (60, shunts). Enforcing stops at the
    // first and never evaluates the second, so the session is not shunted.
    let build = || {
        let (mut engine, clock) = clocked_engine(|p| {
            let mut envelope = parity_envelope();
            envelope.workflow_prerequisites.insert(
                "/teapot/actuate".to_string(),
                vec!["/plc/status".to_string()],
            );
            p.behavioral_envelope = Some(envelope);
        });
        engine.add_layer(Arc::new(RejectTeapots));
        (engine, clock)
    };
    let req = view("POST", "/teapot/actuate");

    let (enforcing, _) = build();
    let ctx = enforcing.begin(&req, None, Mode::Enforce);
    let blocking = enforcing.screen(&ctx, &req).blocking.expect("blocked");
    assert_eq!(blocking.layer, Layer::Custom("teapot"));
    assert_eq!(enforcing.scorer().get_score(&ctx.session_hash, None), 10);
    assert!(!enforcing.scorer().is_shunted(&ctx.session_hash, None));

    let (observing, _) = build();
    let ctx = observing.begin(&req, None, Mode::Observe);
    assert!(!ctx.would_block());
    let screening = observing.screen(&ctx, &req);
    assert!(screening.blocking.is_none());
    let layers: Vec<Layer> = screening.shadow.iter().map(|f| f.layer).collect();
    assert_eq!(layers, [Layer::Custom("teapot"), Layer::Workflow]);
    assert_eq!(screening.shadow[0].score, 10);
    assert_eq!(
        screening.shadow[1].score, 70,
        "what it would lead to, not charged"
    );
    assert!(ctx.would_block());
    assert_eq!(observing.scorer().shadow_score(&ctx.session_hash, None), 10);
    assert!(!observing.scorer().would_shunt(&ctx.session_hash, None));
    assert_eq!(observing.scorer().get_score(&ctx.session_hash, None), 0);

    // Enforcing would not have forwarded it, so its response scores nothing.
    let eval = observing.evaluate_response(&ctx, &req, 200, b"{}");
    assert!(eval.envelope.is_none() && eval.shadow.is_empty());
    let mirrored = observing.evaluate_mirror(&ctx, &req);
    assert!(mirrored.envelope.is_none() && mirrored.shadow.is_empty());
    assert_eq!(observing.scorer().shadow_score(&ctx.session_hash, None), 10);
}

#[test]
fn the_request_that_would_shunt_is_not_also_reported_as_already_shunted() {
    let (observing, _) = clocked_engine(|p| {
        p.behavioral_envelope = Some(parity_envelope());
        p.restricted_prefixes = vec!["/admin".to_string()];
    });
    let req = view("GET", "/admin/users");
    let ctx = observing.begin(&req, None, Mode::Observe);
    let screening = observing.screen(&ctx, &req);
    let layers: Vec<Layer> = screening.shadow.iter().map(|f| f.layer).collect();
    assert_eq!(layers, [Layer::Invariant]);
    assert_eq!(screening.shadow[0].score, 80);
    assert!(observing.scorer().would_shunt(&ctx.session_hash, None));

    let clean = view("GET", "/health");
    let next = observing.begin(&clean, None, Mode::Observe);
    let screening = observing.screen(&next, &clean);
    let layers: Vec<Layer> = screening.shadow.iter().map(|f| f.layer).collect();
    assert_eq!(layers, [Layer::StickyShunt]);
}

#[test]
fn observing_matches_enforcing_on_a_workflow_violation() {
    let steps = [
        (0.0, "GET", "/orders/1", 200),
        (3.0, "POST", "/plc/actuate", 200),
        (4.0, "GET", "/orders/1", 200),
    ];
    let (_, flagged) = assert_parity(|p| p.behavioral_envelope = Some(parity_envelope()), &steps);
    assert_eq!(flagged, [false, true, true]);

    let in_order = [
        (0.0, "GET", "/plc/status", 200),
        (3.0, "POST", "/plc/actuate", 200),
    ];
    let (_, flagged) = assert_parity(
        |p| p.behavioral_envelope = Some(parity_envelope()),
        &in_order,
    );
    assert_eq!(flagged, [false, false]);
}

#[test]
fn workflow_lookback_reaches_past_the_window_in_both_modes() {
    // Read, think for 40 s (longer than the 30 s window), then act.
    let steps = [
        (0.0, "GET", "/plc/status", 200),
        (40.0, "POST", "/plc/actuate", 200),
    ];
    let with_lookback = |lookback: u64| {
        move |p: &mut PolicyConfig| {
            let mut envelope = parity_envelope();
            envelope.workflow_lookback_seconds = lookback;
            p.behavioral_envelope = Some(envelope);
            // A role envelope scores the step; the policy-wide lookback still applies.
            p.role_envelopes.insert(
                "human".to_string(),
                BehavioralEnvelope {
                    enabled: true,
                    min_machine_cadence_ms: 0,
                    llm_chain_min_ms: 0,
                    ..BehavioralEnvelope::default()
                },
            );
        }
    };
    let (_, flagged) = assert_parity(with_lookback(0), &steps);
    assert_eq!(flagged, [false, true], "no lookback: the read has expired");
    let (_, flagged) = assert_parity(with_lookback(600), &steps);
    assert_eq!(flagged, [false, false], "inside the lookback");
    let (_, flagged) = assert_parity(with_lookback(35), &steps);
    assert_eq!(flagged, [false, true], "older than the lookback");
}

const CLASS_HEADER: &str = "X-Client-Class";

fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn view_with<'a>(
    method: &'a str,
    path: &'a str,
    headers: &'a [(String, String)],
) -> RequestView<'a> {
    RequestView {
        headers,
        ..view(method, path)
    }
}

/// AMBER-1 is a console-only dispatcher, AMBER-2 an agent with the same
/// role; the ingress reports the client class in `X-Client-Class`. Only
/// `non_console_client` can fire.
fn console_policy(p: &mut PolicyConfig) {
    p.identity_headers.client_class = vec![CLASS_HEADER.to_string()];
    p.principals.get_mut("CERT-AMBER-1").expect("AMBER-1").role = "dispatcher".to_string();
    let agent = p.principals.get_mut("CERT-AMBER-2").expect("AMBER-2");
    agent.role = "dispatcher".to_string();
    agent.principal_type = "agent".to_string();
    p.behavioral_envelope = Some(BehavioralEnvelope {
        enabled: true,
        max_distinct_resources: 0,
        max_distinct_routes: 0,
        cadence_burst_count: 0,
        min_requests_for_write_ratio: 0,
        llm_chain_min_routes: 0,
        console_only_roles: vec!["dispatcher".to_string()],
        ..BehavioralEnvelope::default()
    });
}

#[test]
fn begin_resolves_the_client_class_from_the_trusted_header() {
    let engine = engine_with(console_policy);
    let class_of = |engine: &Engine, pairs: &[(&str, &str)]| {
        let headers = headers(pairs);
        engine
            .begin(&view_with("GET", "/health", &headers), None, Mode::Enforce)
            .client_class
    };
    assert_eq!(
        class_of(&engine, &[(CLASS_HEADER, "browser")]),
        ClientClass::Browser
    );
    assert_eq!(
        class_of(&engine, &[("x-client-class", "Non_Browser")]),
        ClientClass::NonBrowser
    );
    assert_eq!(
        class_of(&engine, &[(CLASS_HEADER, "python-requests")]),
        ClientClass::Unknown
    );
    assert_eq!(class_of(&engine, &[]), ClientClass::Unknown);

    // A policy that declares no header trusts none.
    let undeclared = engine_with(|_| {});
    assert_eq!(
        class_of(&undeclared, &[(CLASS_HEADER, "non_browser")]),
        ClientClass::Unknown
    );
}

/// Send one successful read and return the envelope signals it fired.
fn read_signals(engine: &Engine, mode: Mode, pairs: &[(&str, &str)]) -> String {
    let headers = headers(pairs);
    let req = view_with("GET", "/health", &headers);
    let ctx = engine.begin(&req, None, mode);
    assert!(engine.screen(&ctx, &req).blocking.is_none());
    engine
        .evaluate_response(&ctx, &req, 200, b"{}")
        .envelope
        .map(|outcome| outcome.signals)
        .unwrap_or_default()
}

#[test]
fn a_console_only_credential_on_a_non_browser_client_scores_once() {
    let dispatcher = [
        ("X-Client-Cert", "CERT-AMBER-1"),
        (CLASS_HEADER, "non_browser"),
    ];

    let engine = engine_with(console_policy);
    assert_eq!(
        read_signals(&engine, Mode::Enforce, &dispatcher),
        "non_console_client"
    );
    assert_eq!(
        read_signals(&engine, Mode::Enforce, &dispatcher),
        "",
        "once per window"
    );
    let session = engine
        .begin(
            &view_with("GET", "/health", &headers(&dispatcher)),
            None,
            Mode::Enforce,
        )
        .session_hash;
    assert_eq!(engine.scorer().get_score(&session, None), 35);

    // Observing charges the shadow ledger and nothing else.
    let engine = engine_with(console_policy);
    assert_eq!(
        read_signals(&engine, Mode::Observe, &dispatcher),
        "non_console_client"
    );
    assert_eq!(read_signals(&engine, Mode::Observe, &dispatcher), "");
    assert_eq!(engine.scorer().get_score(&session, None), 0);
    assert_eq!(engine.scorer().shadow_score(&session, None), 35);
}

#[test]
fn non_console_client_spares_browsers_unknowns_agents_and_other_roles() {
    let cases: [&[(&str, &str)]; 5] = [
        &[("X-Client-Cert", "CERT-AMBER-1"), (CLASS_HEADER, "browser")],
        &[("X-Client-Cert", "CERT-AMBER-1"), (CLASS_HEADER, "junk")],
        &[("X-Client-Cert", "CERT-AMBER-1")],
        // An authorized agent with the same role.
        &[
            ("X-Client-Cert", "CERT-AMBER-2"),
            (CLASS_HEADER, "non_browser"),
        ],
        // A principal whose role is not console-only.
        &[
            ("X-Client-Cert", "CERT-BIRCH-1"),
            (CLASS_HEADER, "non_browser"),
        ],
    ];
    for case in cases {
        let engine = engine_with(console_policy);
        assert_eq!(read_signals(&engine, Mode::Enforce, case), "", "{case:?}");
    }
    // Unauthenticated: no principal, so no role.
    let engine = engine_with(console_policy);
    assert_eq!(
        read_signals(&engine, Mode::Enforce, &[(CLASS_HEADER, "non_browser")]),
        ""
    );
    // No console-only role listed: off.
    let engine = engine_with(|p| {
        console_policy(p);
        p.behavioral_envelope
            .as_mut()
            .expect("envelope")
            .console_only_roles
            .clear();
    });
    let dispatcher = [
        ("X-Client-Cert", "CERT-AMBER-1"),
        (CLASS_HEADER, "non_browser"),
    ];
    assert_eq!(read_signals(&engine, Mode::Enforce, &dispatcher), "");
}

#[test]
fn a_role_envelope_inherits_the_policy_wide_console_only_roles() {
    let engine = engine_with(|p| {
        console_policy(p);
        let mut role_envelope = p.behavioral_envelope.clone().expect("envelope");
        role_envelope.console_only_roles.clear();
        role_envelope.non_console_client_score = 50;
        p.role_envelopes
            .insert("dispatcher".to_string(), role_envelope);
    });
    let dispatcher = [
        ("X-Client-Cert", "CERT-AMBER-1"),
        (CLASS_HEADER, "non_browser"),
    ];
    assert_eq!(
        read_signals(&engine, Mode::Enforce, &dispatcher),
        "non_console_client"
    );
    let session = engine
        .begin(
            &view_with("GET", "/health", &headers(&dispatcher)),
            None,
            Mode::Enforce,
        )
        .session_hash;
    // Scored at the role envelope's own price.
    assert_eq!(engine.scorer().get_score(&session, None), 50);
}

const AMBER: [(&str, &str); 1] = [("X-Client-Cert", "CERT-AMBER-1")];
const AGENT: [(&str, &str); 1] = [("X-Client-Cert", "CERT-AMBER-2")];

const PROOF_HEADER: &str = "X-Step-Up-Proof";
fn step_up_key() -> &'static [u8] {
    static KEY: std::sync::LazyLock<[u8; 32]> = std::sync::LazyLock::new(crate::testing::test_key);
    KEY.as_slice()
}
const PING: &str = "/api/v1/diag/ping";
const TRACE: &str = "/api/v1/diag/trace";

/// Step-up at 30 for five minutes; AMBER-2 is an agent. No envelope
/// signal can fire, so the score is whatever the test records. `PING`
/// and `TRACE` are the high-impact routes; the proof travels in
/// `PROOF_HEADER` and the ingress reports the client in `CLASS_HEADER`.
fn step_up_policy(p: &mut PolicyConfig) {
    p.identity_headers.step_up_proof = vec![PROOF_HEADER.to_string()];
    p.identity_headers.client_class = vec![CLASS_HEADER.to_string()];
    p.command_routes = vec![PING.to_string(), TRACE.to_string()];
    p.principals
        .get_mut("CERT-AMBER-2")
        .expect("AMBER-2")
        .principal_type = "agent".to_string();
    p.behavioral_envelope = Some(BehavioralEnvelope {
        enabled: true,
        max_distinct_resources: 0,
        max_distinct_routes: 0,
        cadence_burst_count: 0,
        min_requests_for_write_ratio: 0,
        llm_chain_min_routes: 0,
        step_up_threshold: 30,
        step_up_ttl_seconds: 300,
        ..BehavioralEnvelope::default()
    });
}

fn session_of(engine: &Engine, pairs: &[(&str, &str)]) -> SessionHash {
    engine
        .begin(
            &view_with("GET", "/health", &headers(pairs)),
            None,
            Mode::Enforce,
        )
        .session_hash
}

/// Screen one request and return the screening with its context.
fn screen_as(
    engine: &Engine,
    mode: Mode,
    method: &str,
    pairs: &[(&str, &str)],
) -> (Screening, RequestContext) {
    let headers = headers(pairs);
    let req = view_with(method, "/api/notes", &headers);
    let ctx = engine.begin(&req, None, mode);
    (engine.screen(&ctx, &req), ctx)
}

#[test]
fn a_write_from_a_suspicious_session_is_held_for_a_presence_check() {
    let engine = engine_with(step_up_policy);
    let session = session_of(&engine, &AMBER);

    // Below the threshold nothing is asked.
    engine
        .scorer()
        .record_signal(&session, "probe", 29, true, None);
    assert!(screen_as(&engine, Mode::Enforce, "POST", &AMBER)
        .0
        .blocking
        .is_none());

    engine
        .scorer()
        .record_signal(&session, "probe", 11, true, None);
    for method in ["POST", "put", "PATCH", "DELETE"] {
        let (screening, _) = screen_as(&engine, Mode::Enforce, method, &AMBER);
        let finding = screening.blocking.expect("a write is held");
        assert_eq!(finding.layer, Layer::StepUp);
        assert_eq!(finding.disposition, Disposition::StepUp);
        assert_eq!(finding.reason, "step_up_required");
        assert_eq!(finding.score, 40);
        assert_eq!(finding.cwe, None);
        assert_eq!(
            finding.detail,
            Detail::StepUp {
                threshold: 30,
                ttl_seconds: 300,
                challenge: None,
                action: format!("{} /api/notes", method.to_ascii_uppercase()),
                acr_values: Vec::new(),
                max_age_seconds: 120,
            }
        );
        assert_eq!(finding.shadow_kind(), ShadowVerdictKind::StepUp);
        assert!(screening.shadow.is_empty());
    }
    for method in ["GET", "HEAD", "OPTIONS", "get"] {
        let (screening, _) = screen_as(&engine, Mode::Enforce, method, &AMBER);
        assert!(screening.blocking.is_none(), "{method} is a read");
    }
    // Asking costs the session nothing and does not shunt it.
    let mut scorer = engine.scorer();
    assert_eq!(scorer.get_score(&session, None), 40);
    assert!(!scorer.is_shunted(&session, None));
}

#[test]
fn step_up_spares_agents_and_is_off_unless_the_policy_sets_it() {
    let engine = engine_with(step_up_policy);
    let agent = session_of(&engine, &AGENT);
    engine
        .scorer()
        .record_signal(&agent, "probe", 40, true, None);
    assert!(screen_as(&engine, Mode::Enforce, "POST", &AGENT)
        .0
        .blocking
        .is_none());

    for threshold_off in [true, false] {
        let engine = engine_with(|p| {
            step_up_policy(p);
            let envelope = p.behavioral_envelope.as_mut().expect("envelope");
            if threshold_off {
                envelope.step_up_threshold = 0;
            } else {
                envelope.enabled = false;
            }
        });
        let session = session_of(&engine, &AMBER);
        engine
            .scorer()
            .record_signal(&session, "probe", 40, true, None);
        for mode in [Mode::Enforce, Mode::Observe] {
            let (screening, ctx) = screen_as(&engine, mode, "POST", &AMBER);
            assert!(screening.blocking.is_none() && screening.shadow.is_empty());
            assert!(!ctx.would_block());
        }
    }

    // A caller can leave the layer out.
    let engine = engine_with(step_up_policy);
    let session = session_of(&engine, &AMBER);
    engine
        .scorer()
        .record_signal(&session, "probe", 40, true, None);
    let headers = headers(&AMBER);
    let req = view_with("POST", "/api/notes", &headers);
    let ctx = engine.begin(&req, None, Mode::Enforce);
    let screening = engine.screen_layers(&ctx, &req, Layers::ALL.without(Layer::StepUp));
    assert!(screening.blocking.is_none());
}

#[test]
fn a_shunted_session_is_diverted_not_challenged() {
    let engine = engine_with(step_up_policy);
    let session = session_of(&engine, &AMBER);
    engine
        .scorer()
        .record_signal(&session, "probe", 70, true, None);
    let (screening, _) = screen_as(&engine, Mode::Enforce, "POST", &AMBER);
    let finding = screening.blocking.expect("diverted");
    assert_eq!(finding.layer, Layer::StickyShunt);
    assert_eq!(finding.disposition, Disposition::Divert);

    // Even with the sticky-shunt layer left out there is no challenge.
    let headers = headers(&AMBER);
    let req = view_with("POST", "/api/notes", &headers);
    let ctx = engine.begin(&req, None, Mode::Enforce);
    let screening = engine.screen_layers(&ctx, &req, Layers::none().with(Layer::StepUp));
    assert!(screening.blocking.is_none());

    // Observing a session enforcing would have shunted: the same.
    let engine = engine_with(step_up_policy);
    engine
        .scorer()
        .record_shadow_signal(&session, "probe", 70, true, None);
    let (screening, _) = screen_as(&engine, Mode::Observe, "POST", &AMBER);
    assert_eq!(screening.shadow.len(), 1);
    assert_eq!(screening.shadow[0].layer, Layer::StickyShunt);
}

/// A clocked engine on `step_up_policy` that verifies proofs signed with
/// `step_up_key()`, and AMBER-1's session in it, already at a score of 40
/// in the ledger `mode` reads.
fn step_up_engine(
    mode: Mode,
    configure: impl FnOnce(&mut PolicyConfig),
) -> (Engine, Arc<ManualClock>, SessionHash) {
    let (engine, clock) = clocked_engine(|p| {
        step_up_policy(p);
        configure(p);
    });
    engine.set_step_up_secret(step_up_key());
    let session = session_of(&engine, &AMBER);
    if mode == Mode::Enforce {
        engine
            .scorer()
            .record_signal(&session, "probe", 40, true, None);
    } else {
        engine
            .scorer()
            .record_shadow_signal(&session, "probe", 40, true, None);
    }
    (engine, clock, session)
}

/// A step-up proof for AMBER-1 issued now and good for a minute, with
/// `extra` claims (each written as `,"name":value`).
fn mint(clock: &ManualClock, extra: &str) -> String {
    let now = clock.now_unix_secs() as u64;
    sign(&format!(
        r#"{{"fof_step_up":true,"sub":"AMBER-1","iat":{now},"exp":{}{extra}}}"#,
        now + 60
    ))
}

fn sign(payload: &str) -> String {
    crate::jwt::sign_hs256_jwt(payload, step_up_key(), &crate::testing::TestCrypto)
}

fn bound_to(clock: &ManualClock, challenge: &str) -> String {
    mint(clock, &format!(r#","fof_challenge":"{challenge}""#))
}

/// Send a write as AMBER-1, with a proof if one is given, and return the
/// finding that held it: the blocking one, or the observed step-up.
fn write(
    engine: &Engine,
    mode: Mode,
    path: &str,
    body: &[u8],
    proof: Option<&str>,
) -> Option<Finding> {
    let mut pairs = AMBER.to_vec();
    pairs.extend(proof.map(|token| (PROOF_HEADER, token)));
    let headers = headers(&pairs);
    let req = RequestView {
        body,
        ..view_with("POST", path, &headers)
    };
    let ctx = engine.begin(&req, None, mode);
    let screening = engine.screen(&ctx, &req);
    let held = screening.blocking.or(screening.shadow.into_iter().next());
    assert_eq!(
        ctx.would_block(),
        mode == Mode::Observe && held.is_some(),
        "observing marks exactly the writes enforcing would hold"
    );
    held
}

/// The challenge id of a step-up finding on a high-impact write.
fn challenge_in(finding: Option<Finding>) -> String {
    let finding = finding.expect("the write is held");
    assert_eq!(finding.layer, Layer::StepUp);
    assert_eq!(finding.disposition, Disposition::StepUp);
    assert_eq!(finding.reason, "step_up_required");
    match finding.detail {
        Detail::StepUp {
            challenge: Some(id),
            ..
        } => id,
        other => panic!("expected a challenge, got {other:?}"),
    }
}

fn is_step_up(finding: &Option<Finding>) -> bool {
    finding
        .as_ref()
        .is_some_and(|f| f.disposition == Disposition::StepUp)
}

#[test]
fn a_valid_proof_lets_low_impact_writes_through_until_the_ttl_lapses() {
    let (engine, clock, session) = step_up_engine(Mode::Enforce, |_| {});
    let notes = |proof: Option<&str>| write(&engine, Mode::Enforce, "/api/notes", b"", proof);
    assert!(is_step_up(&notes(None)));

    let proof = mint(&clock, "");
    assert!(notes(Some(&proof)).is_none(), "the retried write passes");
    assert!(notes(None).is_none(), "and so do later ones");
    assert_eq!(
        engine.scorer().get_score(&session, None),
        40,
        "the score is not lowered"
    );

    // Still scoring just inside the TTL: no new step-up.
    *clock.0.lock().unwrap() += 299.0;
    engine
        .scorer()
        .record_signal(&session, "probe", 40, true, None);
    assert!(notes(None).is_none());
    // The TTL has lapsed: asked again, and the old proof has expired.
    *clock.0.lock().unwrap() += 1.0;
    assert!(is_step_up(&notes(None)));
    assert!(is_step_up(&notes(Some(&proof))));
    // A proof bound to some challenge is still proof of presence.
    let bound = bound_to(&clock, "anything");
    assert!(notes(Some(&bound)).is_none());
}

#[test]
fn a_high_impact_write_is_challenged_and_its_proof_is_good_once() {
    let (engine, clock, session) = step_up_engine(Mode::Enforce, |p| {
        let envelope = p.behavioral_envelope.as_mut().expect("envelope");
        envelope.step_up_acr_values = vec!["urn:example:uv".to_string()];
        envelope.step_up_proof_max_age_seconds = 90;
    });
    let ping = |proof: Option<&str>| write(&engine, Mode::Enforce, PING, b"{\"n\":1}", proof);

    let held = ping(None).expect("held");
    assert_eq!(held.score, 40);
    assert_eq!(held.cwe, None);
    let Detail::StepUp {
        threshold,
        ttl_seconds,
        challenge,
        action,
        acr_values,
        max_age_seconds,
    } = held.detail
    else {
        panic!("a step-up detail");
    };
    assert_eq!((threshold, ttl_seconds, max_age_seconds), (30, 300, 90));
    assert_eq!(action, format!("POST {PING}"));
    assert_eq!(acr_values, ["urn:example:uv"]);
    let id = challenge.expect("a high-impact write gets a challenge");
    assert_eq!(id.len(), 64);

    // Sending the paused action again returns the same challenge.
    assert_eq!(challenge_in(ping(None)), id);
    // An unbound proof, however valid, does not answer it.
    let unbound = mint(&clock, r#","acr":"urn:example:uv""#);
    assert_eq!(challenge_in(ping(Some(&unbound))), id);

    let proof = mint(
        &clock,
        &format!(r#","acr":"urn:example:uv","fof_challenge":"{id}""#),
    );
    assert!(ping(Some(&proof)).is_none(), "the bound proof passes");
    // Shown again it runs nothing: the write is held under a new challenge.
    let second = challenge_in(ping(Some(&proof)));
    assert_ne!(second, id);
    assert_eq!(challenge_in(ping(None)), second);

    // Asking costs the session nothing and does not shunt it.
    let mut scorer = engine.scorer();
    assert_eq!(scorer.get_score(&session, None), 40);
    assert!(!scorer.is_shunted(&session, None));
}

#[test]
fn a_proof_for_one_action_does_not_satisfy_another() {
    let (engine, clock, _) = step_up_engine(Mode::Enforce, |_| {});
    let send = |path: &str, body: &[u8], proof: Option<&str>| {
        write(&engine, Mode::Enforce, path, body, proof)
    };
    let id = challenge_in(send(PING, b"{\"n\":1}", None));
    let proof = bound_to(&clock, &id);

    // Another route, the same route with another body, and the same
    // route with another query are all other actions.
    assert_ne!(challenge_in(send(TRACE, b"{\"n\":1}", Some(&proof))), id);
    assert_ne!(challenge_in(send(PING, b"{\"n\":2}", Some(&proof))), id);
    let mut pairs = AMBER.to_vec();
    pairs.push((PROOF_HEADER, &proof));
    let headers = headers(&pairs);
    let query = [("target".to_string(), "other".to_string())];
    let req = RequestView {
        body: b"{\"n\":1}",
        query_params: &query,
        ..view_with("POST", PING, &headers)
    };
    let ctx = engine.begin(&req, None, Mode::Enforce);
    assert_ne!(challenge_in(engine.screen(&ctx, &req).blocking), id);

    // None of that spent it: the action it was issued for still passes,
    // spelled the way the route matcher reads it.
    assert!(send("/api/v1//diag/PING/", b"{\"n\":1}", Some(&proof)).is_none());
}

#[test]
fn presence_proved_for_one_action_does_not_cover_the_next_high_impact_write() {
    // The hole being closed: the person approves action 1; an agent on
    // the same session then tries a different high-impact write.
    let (engine, clock, _) = step_up_engine(Mode::Enforce, |_| {});
    let send = |path: &str, body: &[u8], proof: Option<&str>| {
        write(&engine, Mode::Enforce, path, body, proof)
    };
    let id = challenge_in(send(PING, b"mine", None));
    let proof = bound_to(&clock, &id);
    assert!(send(PING, b"mine", Some(&proof)).is_none());

    for (path, body) in [
        (TRACE, &b"mine"[..]),
        (PING, b"the agent's"),
        (PING, b"mine"),
    ] {
        assert!(is_step_up(&send(path, body, None)), "{path} is held");
        assert!(
            is_step_up(&send(path, body, Some(&proof))),
            "{path} is held even with the spent proof"
        );
    }
    // The same person's low-impact writes are covered for the TTL.
    assert!(send("/api/notes", b"", None).is_none());

    // And a window opened by an unbound proof covers no high-impact write.
    let (engine, clock, _) = step_up_engine(Mode::Enforce, |_| {});
    let unbound = mint(&clock, "");
    assert!(write(&engine, Mode::Enforce, "/api/notes", b"", Some(&unbound)).is_none());
    assert!(write(&engine, Mode::Enforce, "/api/notes", b"", None).is_none());
    challenge_in(write(&engine, Mode::Enforce, PING, b"", None));
    challenge_in(write(&engine, Mode::Enforce, PING, b"", Some(&unbound)));
}

#[test]
fn a_proof_that_does_not_hold_is_rejected() {
    let acr_policy = |p: &mut PolicyConfig| {
        let envelope = p.behavioral_envelope.as_mut().expect("envelope");
        envelope.step_up_acr_values = vec!["uv".to_string()];
    };
    let (engine, clock, _) = step_up_engine(Mode::Enforce, acr_policy);
    let now = clock.now_unix_secs() as u64;
    let notes = |proof: &str| write(&engine, Mode::Enforce, "/api/notes", b"", Some(proof));
    let good = format!(
        r#"{{"fof_step_up":true,"sub":"AMBER-1","acr":"uv","iat":{now},"exp":{}}}"#,
        now + 60
    );

    let forged = crate::jwt::sign_hs256_jwt(
        &good,
        &crate::testing::test_key(),
        &crate::testing::TestCrypto,
    );
    let rejected = [
        ("wrong signature", forged),
        (
            "expired",
            sign(&format!(
                r#"{{"fof_step_up":true,"sub":"AMBER-1","acr":"uv","iat":{},"exp":{now}}}"#,
                now - 60
            )),
        ),
        (
            "no iat",
            sign(&format!(
                r#"{{"fof_step_up":true,"sub":"AMBER-1","acr":"uv","exp":{}}}"#,
                now + 60
            )),
        ),
        (
            "no exp",
            sign(&format!(
                r#"{{"fof_step_up":true,"sub":"AMBER-1","acr":"uv","iat":{now}}}"#
            )),
        ),
        (
            "lives too long",
            sign(&format!(
                r#"{{"fof_step_up":true,"sub":"AMBER-1","acr":"uv","iat":{now},"exp":{}}}"#,
                now + 121
            )),
        ),
        (
            "valid too far ahead",
            sign(&format!(
                r#"{{"fof_step_up":true,"sub":"AMBER-1","acr":"uv","iat":{},"exp":{}}}"#,
                now + 100,
                now + 200
            )),
        ),
        (
            "someone else",
            sign(&format!(
                r#"{{"fof_step_up":true,"sub":"AMBER-2","acr":"uv","iat":{now},"exp":{}}}"#,
                now + 60
            )),
        ),
        (
            "wrong acr",
            sign(&format!(
                r#"{{"fof_step_up":true,"sub":"AMBER-1","acr":"touch","iat":{now},"exp":{}}}"#,
                now + 60
            )),
        ),
        (
            "no acr",
            sign(&format!(
                r#"{{"fof_step_up":true,"sub":"AMBER-1","iat":{now},"exp":{}}}"#,
                now + 60
            )),
        ),
        (
            "an access token under the same key, with no purpose claim",
            sign(&format!(
                r#"{{"sub":"AMBER-1","acr":"uv","iat":{now},"exp":{}}}"#,
                now + 60
            )),
        ),
        (
            "a purpose claim that is not true",
            sign(&format!(
                r#"{{"fof_step_up":"true","sub":"AMBER-1","acr":"uv","iat":{now},"exp":{}}}"#,
                now + 60
            )),
        ),
        ("not a token", "let-me-in".to_string()),
    ];
    for (why, token) in &rejected {
        assert!(is_step_up(&notes(token)), "{why} must not pass");
    }
    assert!(notes(&sign(&good)).is_none(), "the good one passes");

    // With no key configured nothing verifies, not even a token signed
    // with the empty key.
    let (engine, _) = clocked_engine(|p| {
        step_up_policy(p);
    });
    let session = session_of(&engine, &AMBER);
    engine
        .scorer()
        .record_signal(&session, "probe", 40, true, None);
    let no_acr = format!(
        r#"{{"fof_step_up":true,"sub":"AMBER-1","iat":{now},"exp":{}}}"#,
        now + 60
    );
    for key in [step_up_key(), Default::default()] {
        let token = crate::jwt::sign_hs256_jwt(&no_acr, key, &crate::testing::TestCrypto);
        let held = write(&engine, Mode::Enforce, "/api/notes", b"", Some(&token));
        assert!(is_step_up(&held));
    }
    // Nor does a proof in a header the policy does not name.
    engine.set_step_up_secret(step_up_key());
    engine.policy_mut().identity_headers.step_up_proof.clear();
    let held = write(
        &engine,
        Mode::Enforce,
        "/api/notes",
        b"",
        Some(&sign(&no_acr)),
    );
    assert!(is_step_up(&held));
}

#[test]
fn a_client_that_cannot_prompt_is_refused_instead_of_challenged() {
    let (engine, clock, session) = step_up_engine(Mode::Enforce, |_| {});
    let send = |class: &'static str, path: &str, proof: Option<&str>| {
        let mut pairs = AMBER.to_vec();
        pairs.push((CLASS_HEADER, class));
        pairs.extend(proof.map(|token| (PROOF_HEADER, token)));
        let headers = headers(&pairs);
        let req = view_with("POST", path, &headers);
        let ctx = engine.begin(&req, None, Mode::Enforce);
        engine.screen(&ctx, &req).blocking
    };
    for path in ["/api/notes", PING] {
        let refused = send("non_browser", path, None).expect("refused");
        assert_eq!(refused.layer, Layer::StepUp);
        assert_eq!(refused.disposition, Disposition::Deny);
        assert_eq!(refused.reason, "step_up_unavailable");
        assert_eq!(refused.score, 40);
        assert!(
            matches!(
                refused.detail,
                Detail::StepUp {
                    challenge: None,
                    ..
                }
            ),
            "no challenge is issued to a client that cannot answer one"
        );
    }
    // A browser, and a client the ingress said nothing about, are asked.
    assert!(is_step_up(&send("browser", "/api/notes", None)));
    assert!(is_step_up(&send("", "/api/notes", None)));
    // A refusal costs nothing either.
    assert_eq!(engine.scorer().get_score(&session, None), 40);
    assert!(!engine.scorer().is_shunted(&session, None));

    // A request that already carries a valid proof is not refused.
    let proof = mint(&clock, "");
    assert!(send("non_browser", "/api/notes", Some(&proof)).is_none());
    // That covers its low-impact writes, never a high-impact one.
    assert!(send("non_browser", "/api/notes", None).is_none());
    let refused = send("non_browser", PING, Some(&proof)).expect("refused");
    assert_eq!(refused.reason, "step_up_unavailable");
}

/// An engine whose only step-up rule is an approval route: no score
/// threshold, and nothing has scored.
fn approval_engine(route: &str) -> (Engine, Arc<ManualClock>, SessionHash) {
    let (engine, clock) = clocked_engine(|p| {
        step_up_policy(p);
        let envelope = p.behavioral_envelope.as_mut().expect("envelope");
        envelope.step_up_threshold = 0;
        envelope.approval_routes = vec![route.to_string()];
    });
    engine.set_step_up_secret(step_up_key());
    let session = session_of(&engine, &AMBER);
    (engine, clock, session)
}

#[test]
fn an_approval_route_is_held_at_any_score_and_each_write_needs_its_own_proof() {
    let (engine, clock, session) = approval_engine("/api/notes");
    assert_eq!(engine.scorer().get_score(&session, None), 0);
    let notes =
        |body: &[u8], proof: Option<&str>| write(&engine, Mode::Enforce, "/api/notes", body, proof);

    // A quiet session is held all the same, with a challenge to answer.
    let held = notes(b"{\"n\":1}", None);
    assert_eq!(held.as_ref().map(|f| f.score), Some(0));
    let id = challenge_in(held);
    // Presence alone, or a proof for another action, does not pass.
    assert!(is_step_up(&notes(b"{\"n\":1}", Some(&mint(&clock, "")))));
    assert!(is_step_up(&notes(
        b"{\"n\":2}",
        Some(&bound_to(&clock, &id))
    )));
    // The proof bound to this action passes it once.
    let id = challenge_in(notes(b"{\"n\":1}", None));
    let proof = bound_to(&clock, &id);
    assert!(notes(b"{\"n\":1}", Some(&proof)).is_none());
    assert!(is_step_up(&notes(b"{\"n\":1}", Some(&proof))), "good once");
    assert!(is_step_up(&notes(b"{\"n\":1}", None)), "no grace window");
    // Nothing was charged for being asked.
    assert_eq!(engine.scorer().get_score(&session, None), 0);

    // Other routes and reads are untouched with the threshold off.
    assert!(write(&engine, Mode::Enforce, "/api/other", b"", None).is_none());
    let headers = headers(&AMBER);
    let read = view_with("GET", "/api/notes", &headers);
    let ctx = engine.begin(&read, None, Mode::Enforce);
    assert!(engine.screen(&ctx, &read).blocking.is_none());
}

#[test]
fn a_proof_that_names_an_action_passes_only_the_request_the_person_saw() {
    let (engine, clock, _session) = approval_engine("/api/notes");
    let notes =
        |body: &[u8], proof: Option<&str>| write(&engine, Mode::Enforce, "/api/notes", body, proof);
    let shown = b"{\"mission\":\"M-1\"}";
    let other = b"{\"mission\":\"M-2\"}";
    let seen = step_up_action_digest("post", "/api/notes", "", shown);
    // The digest is a fixed, documented format a login service can compute.
    let inner = format!(
        "POST\n/api/notes\n{}\n{}",
        sha256_hex(b""),
        sha256_hex(shown)
    );
    assert_eq!(seen, sha256_hex(inner.as_bytes()));

    // A console hands the login service the challenge of another request
    // while showing the person this one: the proof does not fit.
    let swapped = challenge_in(notes(other, None));
    let claims = |id: &str| format!(r#","fof_challenge":"{id}","fof_action":"{seen}""#);
    assert!(is_step_up(&notes(
        other,
        Some(&mint(&clock, &claims(&swapped)))
    )));
    // On the request the person saw, it passes.
    let id = challenge_in(notes(shown, None));
    assert!(notes(shown, Some(&mint(&clock, &claims(&id)))).is_none());
}

#[test]
fn an_approval_route_spares_agents_refuses_unpromptable_clients_and_is_observed() {
    let (engine, _clock, _session) = approval_engine("/api/notes");
    let send = |pairs: &[(&str, &str)]| {
        let headers = headers(pairs);
        let req = view_with("POST", "/api/notes", &headers);
        let ctx = engine.begin(&req, None, Mode::Enforce);
        engine.screen(&ctx, &req).blocking
    };
    // An authorized agent has nobody to ask: exempt, as from any step-up.
    assert!(send(&AGENT).is_none());
    // A caller that cannot be prompted is refused outright.
    let mut pairs = AMBER.to_vec();
    pairs.push((CLASS_HEADER, "non_browser"));
    let refused = send(&pairs).expect("refused");
    assert_eq!(refused.disposition, Disposition::Deny);
    assert_eq!(refused.reason, "step_up_unavailable");

    // Observing reports the hold enforcing would make.
    let (engine, _clock, _session) = approval_engine("/api/notes");
    let seen = write(&engine, Mode::Observe, "/api/notes", b"", None);
    assert!(is_step_up(&seen));
}

#[test]
fn an_upgrade_is_refused_while_a_step_up_is_due() {
    let (engine, clock, session) = step_up_engine(Mode::Enforce, |_| {});
    let upgrade = |pairs: &[(&str, &str)]| {
        let headers = headers(pairs);
        engine
            .screen_upgrade(&view_with("GET", "/ws/feed", &headers), None)
            .blocking
    };
    let refused = upgrade(&AMBER).expect("refused");
    assert_eq!(refused.layer, Layer::StepUp);
    assert_eq!(refused.disposition, Disposition::Deny);
    assert_eq!(refused.reason, "step_up_unavailable");
    assert_eq!(engine.scorer().get_score(&session, None), 40);

    // An agent has nobody to ask, and a quiet session nothing to answer.
    let agent = session_of(&engine, &AGENT);
    engine
        .scorer()
        .record_signal(&agent, "probe", 40, true, None);
    assert!(upgrade(&AGENT).is_none());
    assert!(upgrade(&[("X-Client-Cert", "CERT-BIRCH-1")]).is_none());

    // Once the person has shown a valid proof the upgrade goes through.
    let proof = mint(&clock, "");
    assert!(write(&engine, Mode::Enforce, "/api/notes", b"", Some(&proof)).is_none());
    assert!(upgrade(&AMBER).is_none());
    *clock.0.lock().unwrap() += 300.0;
    engine
        .scorer()
        .record_signal(&session, "probe", 40, true, None);
    assert!(upgrade(&AMBER).is_some());
    // The upgrade request may carry the proof itself.
    let proof = mint(&clock, "");
    let mut pairs = AMBER.to_vec();
    pairs.push((PROOF_HEADER, &proof));
    assert!(upgrade(&pairs).is_none());
}

#[test]
fn observing_verifies_and_consumes_proofs_like_enforcing_and_spares_the_real_ledger() {
    let (enforcing, clock, session) = step_up_engine(Mode::Enforce, |_| {});
    let (observing, observed_clock, _) = step_up_engine(Mode::Observe, |_| {});
    assert_eq!(clock.now_unix_secs(), observed_clock.now_unix_secs());

    // The same steps through both engines hold the same writes.
    let both = |path: &str, body: &[u8], proof: Option<&str>| {
        let enforced = write(&enforcing, Mode::Enforce, path, body, proof);
        let observed = write(&observing, Mode::Observe, path, body, proof);
        assert_eq!(enforced, observed, "{path}");
        enforced
    };
    // Challenge ids are derived alike, so one proof answers both.
    let id = challenge_in(both(PING, b"go", None));
    assert_eq!(challenge_in(both(PING, b"go", None)), id);
    let proof = bound_to(&clock, &id);
    assert!(is_step_up(&both(TRACE, b"go", Some(&proof))));
    assert!(both(PING, b"go", Some(&proof)).is_none());
    assert_ne!(challenge_in(both(PING, b"go", Some(&proof))), id);
    assert!(both("/api/notes", b"", None).is_none(), "grace opened");
    assert!(is_step_up(&both(PING, b"again", None)));

    // A forwarded write is scored as usual; a held one is not.
    let headers = headers(&[AMBER[0], (PROOF_HEADER, &proof)]);
    let req = view_with("POST", "/api/notes", &headers);
    let ctx = observing.begin(&req, None, Mode::Observe);
    assert!(observing.screen(&ctx, &req).shadow.is_empty());
    assert!(!ctx.would_block());

    let mut scorer = observing.scorer();
    assert_eq!(scorer.get_score(&session, None), 0, "real score untouched");
    assert!(!scorer.is_shunted(&session, None));
    assert!(
        !scorer.has_user_presence(&session, 300, None),
        "the proof was recorded beside the shadow ledger only"
    );
    assert_eq!(scorer.shadow_score(&session, None), 40);
    assert!(!scorer.would_shunt(&session, None));
    drop(scorer);
    // So an enforced write on the observing engine is not covered by it.
    observing
        .scorer()
        .record_signal(&session, "probe", 40, true, None);
    assert!(is_step_up(&write(
        &observing,
        Mode::Enforce,
        "/api/notes",
        b"",
        None
    )));
}

#[test]
fn observing_reports_the_step_up_enforcing_would_make_and_charges_nothing() {
    let enforcing = engine_with(step_up_policy);
    let observing = engine_with(step_up_policy);
    let session = session_of(&enforcing, &AMBER);
    enforcing
        .scorer()
        .record_signal(&session, "probe", 40, true, None);
    observing
        .scorer()
        .record_shadow_signal(&session, "probe", 40, true, None);

    let (enforced, _) = screen_as(&enforcing, Mode::Enforce, "POST", &AMBER);
    let enforced = enforced.blocking.expect("held when enforcing");

    let headers = headers(&AMBER);
    let req = view_with("POST", "/api/notes", &headers);
    let mut ctx = observing.begin(&req, None, Mode::Observe);
    let screening = observing.screen(&ctx, &req);
    assert!(screening.blocking.is_none(), "observing blocks nothing");
    assert_eq!(
        screening.shadow,
        [enforced],
        "the same finding, only reported"
    );
    assert!(ctx.would_block(), "enforcing would not have forwarded it");

    // Like the held write under enforcement, its response earns nothing:
    // no envelope step, no response score, no charge from a later guard.
    assert!(observing.guard(&mut ctx, &req).blocking.is_none());
    let eval = observing.evaluate_response(&ctx, &req, 500, b"{}");
    assert!(eval.envelope.is_none() && eval.shadow.is_empty());
    {
        let mut scorer = observing.scorer();
        assert_eq!(
            scorer.shadow_score(&session, None),
            40,
            "a step-up carries no charge"
        );
        assert!(!scorer.would_shunt(&session, None));
        assert_eq!(
            scorer.get_score(&session, None),
            0,
            "the real ledger is untouched"
        );
        assert!(!scorer.is_shunted(&session, None));
    }
    // Counted as a step-up, not as an alert on a friendly principal.
    let baseline = observing.baseline();
    assert_eq!(baseline.shadow_would_step_up, 1);
    assert_eq!(baseline.shadow_friendly_alerts, 0);
    assert_eq!(baseline.shadow_would_block, 0);
    drop(baseline);

    // A read from the same session is not held and is scored as usual.
    let (screening, ctx) = screen_as(&observing, Mode::Observe, "GET", &AMBER);
    assert!(screening.shadow.is_empty() && !ctx.would_block());

    // The real score alone does not make observing ask: it previews
    // enforcement from the shadow ledger, which includes the real score.
    let observing = engine_with(step_up_policy);
    observing
        .scorer()
        .record_signal(&session, "probe", 40, true, None);
    let (screening, _) = screen_as(&observing, Mode::Observe, "POST", &AMBER);
    assert_eq!(screening.shadow.len(), 1);
    assert_eq!(screening.shadow[0].disposition, Disposition::StepUp);
}

#[test]
fn an_observed_step_up_never_follows_a_finding_that_would_block() {
    // A write that trips the static canary and would also step up:
    // enforcing stops at the canary, so observing reports only that.
    let observing = engine_with(step_up_policy);
    let session = session_of(&observing, &AMBER);
    observing
        .scorer()
        .record_shadow_signal(&session, "probe", 40, true, None);
    let headers = headers(&AMBER);
    let canary = observing.policy().canary_markers()[0].clone();
    let path = format!("/api/notes/{canary}");
    let req = view_with("POST", &path, &headers);
    let ctx = observing.begin(&req, None, Mode::Observe);
    let screening = observing.screen(&ctx, &req);
    assert!(!screening.shadow.is_empty());
    assert!(screening
        .shadow
        .iter()
        .all(|f| f.disposition != Disposition::StepUp));
}

#[test]
fn the_envelope_turns_on_unknown_id_guessing_for_a_signed_in_caller() {
    let run = |limit: usize| {
        let (engine, _clock) = clocked_engine(|p| {
            step_up_policy(p);
            let envelope = p.behavioral_envelope.as_mut().expect("envelope");
            envelope.step_up_threshold = 0;
            envelope.max_distinct_not_found = limit;
        });
        let session = session_of(&engine, &AMBER);
        let headers = headers(&AMBER);
        for id in 1..=4 {
            let path = format!("/api/v1/missions/M-{id}");
            let req = view_with("GET", &path, &headers);
            let ctx = engine.begin(&req, None, Mode::Enforce);
            assert!(engine.screen(&ctx, &req).blocking.is_none());
            let eval = engine.evaluate_response(&ctx, &req, 404, b"{}");
            assert!(eval.blocking.is_none());
        }
        let shunted = engine.scorer().is_shunted(&session, None);
        shunted
    };
    assert!(!run(0), "off unless the policy sets a limit");
    assert!(!run(4), "four distinct misses are within a limit of four");
    assert!(run(3), "the fourth distinct miss is over a limit of three");
}

#[test]
fn empty_identity_mirror_and_upgrade_do_not_train_a_shared_session() {
    let e = engine_with(|p| {
        p.behavioral_envelope = Some(BehavioralEnvelope {
            enabled: true,
            max_distinct_resources: 1,
            approval_routes: vec!["/confirm".into()],
            ..Default::default()
        });
    });
    for path in ["/first", "/second", "/third"] {
        let req = RequestView {
            client_ip: "",
            ..view("GET", path)
        };
        let ctx = e.begin(&req, None, Mode::Observe);
        assert!(ctx.ephemeral_session);
        assert!(e.evaluate_mirror(&ctx, &req).envelope.is_none());
        assert_ne!(ctx.session_hash, e.screen_upgrade(&req, None).session_hash);
    }
    assert!(e.baseline().inferred_workflow_prerequisites().is_empty());
    let req = RequestView {
        client_ip: "",
        ..view("POST", "/confirm")
    };
    let ctx = e.begin(&req, None, Mode::Enforce);
    assert_eq!(
        e.screen(&ctx, &req).blocking.unwrap().reason,
        "step_up_unavailable"
    );
    let headers = [("X-Session-ID".into(), "present".into())];
    let keyed = RequestView {
        headers: &headers,
        ..req
    };
    let a = e.begin(&keyed, None, Mode::Enforce);
    assert!(!a.ephemeral_session);
    assert_eq!(
        a.session_hash,
        e.begin(&keyed, None, Mode::Enforce).session_hash
    );
}

#[test]
fn payload_media_types_preserve_request_evidence() {
    for (media, bytes, expected) in [
        ("Text/HTML; charset=UTF-8", "<script>demo()</script>", true),
        ("text/plain", "<svg onload=demo()>", true),
        ("image/svg+xml", "<svg onload=demo()>", true),
        ("application/octet-stream", "<script>demo()</script>", false),
        (
            "text/plain",
            "Documentation: &lt;script&gt;demo()&lt;/script&gt;",
            false,
        ),
        (
            "application/problem+json",
            r#"{"items":[{"name":"<img onerror=demo()>"}]}"#,
            true,
        ),
        (
            "application/x-www-form-urlencoded; charset=UTF-8",
            "a=hello&a=%3Csvg+onload%3Ddemo%28%29%3E",
            true,
        ),
    ] {
        let e = engine_with(|_| {});
        let mut req = view("POST", "/notes");
        let headers = [("cONTent-Type".into(), media.into())];
        req.headers = &headers;
        req.body = bytes.as_bytes();
        let ctx = e.begin(&req, None, Mode::Enforce);
        if media.starts_with("text") {
            assert!(ctx.body_json.is_none());
        }
        let hit = e.screen(&ctx, &req).blocking;
        assert_eq!(hit.is_some(), expected, "{media}");
        if let Some(hit) = hit {
            assert_eq!(hit.reason, "cross_site_scripting");
        }
    }
}
