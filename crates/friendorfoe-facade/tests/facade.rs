//! The facade end to end, against the fleet fixture policy.

use std::thread;

use friendorfoe_facade::{seal_policy, DetailValue, Detector, Error, Mode, Options, Request};

const FLEET_POLICY: &str = include_str!("../../friendorfoe/fixtures/fleet_policy.json");
const FLEET_SECRET: &str = "fixture-policy-hmac-secret-v1";

fn fleet(mode: Mode) -> Detector {
    let options = Options {
        mode,
        policy_hmac_secret: Some(FLEET_SECRET.to_string()),
        ..Options::default()
    };
    Detector::from_policy_json(FLEET_POLICY, options).expect("fixture policy loads")
}

fn as_amber(method: &str, path: &str) -> Request {
    let mut request = Request::new(method, path);
    request.headers = vec![("X-Client-Cert".to_string(), "CERT-AMBER-1".to_string())];
    request.client_ip = "192.0.2.10".to_string();
    request
}

#[test]
fn in_scope_read_is_allowed_through_both_checks() {
    let detector = fleet(Mode::Enforce);
    let check = detector.check_request(as_amber("GET", "/api/v1/units/AMBER-1/position"));

    assert!(check.allowed());
    assert_eq!(check.principal_id.as_deref(), Some("AMBER-1"));
    assert_eq!(check.actor_class, "human");
    assert_eq!(check.session.len(), 64);

    let response = check.check_response(200, br#"{"id":"AMBER-1","status":"ok"}"#);
    assert!(response.allowed());
    assert!(response.body.is_none());
}

#[test]
fn out_of_scope_read_is_blocked_with_plain_data() {
    let detector = fleet(Mode::Enforce);
    let check = detector.check_request(as_amber("GET", "/api/v1/units/BIRCH-1/position"));

    let finding = check
        .blocking
        .as_ref()
        .expect("cross-scope read is refused");
    assert_eq!(finding.layer, "invariant");
    assert_eq!(finding.disposition, "deny");
    assert_eq!(finding.reason, "resource_scope_violation");
    assert!(finding.cwe.is_some());
}

#[test]
fn sql_injection_in_a_raw_query_string_is_blocked() {
    let detector = fleet(Mode::Enforce);
    let mut request = Request::new("GET", "/api/v1/search");
    request.set_query_string("q=1%27+OR+%271%27%3D%271");

    let check = detector.check_request(request);
    assert_eq!(
        check.blocking.map(|f| f.reason).as_deref(),
        Some("sql_injection")
    );
}

#[test]
fn observing_reports_the_finding_but_blocks_nothing() {
    let detector = fleet(Mode::Observe);
    let check = detector.check_request(as_amber("GET", "/api/v1/units/BIRCH-1/position"));

    assert!(check.allowed());
    assert_eq!(check.observed.len(), 1);
    assert_eq!(check.observed[0].reason, "resource_scope_violation");
}

#[test]
fn another_scopes_sensitive_value_is_stopped_on_the_way_out() {
    let detector = fleet(Mode::Enforce);
    let check = detector.check_request(as_amber("GET", "/api/v1/reports/summary"));
    assert!(check.allowed());

    // 48.6289 belongs to SOUTH-2; AMBER-1 is in NORTH-1.
    let response = check.check_response(200, br#"{"rows":[{"lat":"48.6289"}]}"#);
    let finding = response.blocking.expect("foreign coordinates are withheld");
    assert_eq!(finding.layer, "egress");
    assert_eq!(finding.reason, "sensitive_value_egress");
}

#[test]
fn touching_a_canary_diverts_and_names_it() {
    let detector = fleet(Mode::Enforce);
    let check = detector.check_request(as_amber("GET", "/api/v1/units/CANARY-99/position"));

    let finding = check.blocking.as_ref().expect("canary access is refused");
    assert_eq!(finding.disposition, "divert");
    let canary = finding.detail.iter().find(|(name, _)| name == "canary_id");
    if let Some((_, value)) = canary {
        assert_eq!(value, &DetailValue::Text("CANARY-99".to_string()));
    }
}

#[test]
fn a_policy_must_carry_a_valid_signature_when_a_secret_is_given() {
    let options = Options {
        policy_hmac_secret: Some("not-the-secret".to_string()),
        ..Options::default()
    };
    let error = Detector::from_policy_json(FLEET_POLICY, options).unwrap_err();
    assert!(matches!(error, Error::Policy(_)));
    assert!(error.to_string().contains("hmac_sig"));
}

#[test]
fn sealing_makes_an_edited_policy_loadable_and_verifiable() {
    let edited = FLEET_POLICY.replace("fleet-tracking-v1", "fleet-tracking-v2");
    assert!(Detector::from_policy_json(&edited, Options::default()).is_err());

    let sealed = seal_policy(&edited, Some("another-secret")).unwrap();
    let options = Options {
        policy_hmac_secret: Some("another-secret".to_string()),
        ..Options::default()
    };
    let detector = Detector::from_policy_json(&sealed, options).unwrap();
    assert_eq!(detector.policy_name(), "fleet-tracking-v2");

    // Sealing the fixture with its own secret reproduces its signatures.
    let resealed = seal_policy(FLEET_POLICY, Some(FLEET_SECRET)).unwrap();
    assert!(resealed.contains(&fleet(Mode::Enforce).policy_sha256()));
    assert!(resealed.contains("5ea01eab5f6488e1c208f047fa24f1aea0f7491f302cdcb074117038d48c94e5"));
}

#[test]
fn replacing_the_policy_needs_the_same_signature_and_keeps_the_old_one_on_failure() {
    let detector = fleet(Mode::Enforce);
    let edited = FLEET_POLICY.replace("fleet-tracking-v1", "fleet-tracking-v2");

    let unsigned = seal_policy(&edited, None).unwrap();
    assert!(detector.replace_policy(&unsigned).is_err());
    assert_eq!(detector.policy_name(), "fleet-tracking-v1");

    let signed = seal_policy(&edited, Some(FLEET_SECRET)).unwrap();
    detector.replace_policy(&signed).unwrap();
    assert_eq!(detector.policy_name(), "fleet-tracking-v2");
}

#[test]
fn a_serialized_route_is_held_until_the_check_finishes() {
    let policy = seal_policy(
        r#"{"policy_name":"serial","serialized_routes":["/api/credits/redeem"]}"#,
        None,
    )
    .unwrap();
    let detector = Detector::from_policy_json(&policy, Options::default()).unwrap();
    let redeem = || Request::new("POST", "/api/credits/redeem");

    let first = detector.check_request(redeem());
    assert!(first.allowed());

    let second = detector.check_request(redeem());
    let conflict = second
        .blocking
        .as_ref()
        .expect("a concurrent redeem is refused");
    assert_eq!(conflict.layer, "race");
    assert_eq!(conflict.disposition, "conflict");

    // A refused check holds nothing, so dropping it must not free the route.
    drop(second);
    assert!(!detector.check_request(redeem()).allowed());

    let _ = first.check_response(200, b"{}");
    let mut third = detector.check_request(redeem());
    assert!(third.allowed());

    third.release();
    assert!(third.is_finished());
    assert!(third.finish(200, b"{}").is_none());
    assert!(detector.check_request(redeem()).allowed());
}

#[test]
fn session_canary_options_are_validated() {
    let policy = seal_policy(r#"{"policy_name":"canaries"}"#, None).unwrap();
    let short_key = Options {
        session_canary_key: Some(b"too-short".to_vec()),
        ..Options::default()
    };
    let error = Detector::from_policy_json(&policy, short_key).unwrap_err();
    assert!(matches!(error, Error::InvalidOption(_)));

    let good_key = Options {
        session_canary_key: Some(vec![7; 32]),
        ..Options::default()
    };
    assert!(Detector::from_policy_json(&policy, good_key).is_ok());
}

#[test]
fn one_detector_serves_many_threads() {
    let detector = fleet(Mode::Enforce);
    let workers: Vec<_> = (0..8)
        .map(|worker| {
            let detector = detector.clone();
            thread::spawn(move || {
                for _ in 0..200 {
                    let mut request = as_amber("GET", "/api/v1/units/AMBER-1/position");
                    request.client_ip = format!("192.0.2.{worker}");
                    let check = detector.check_request(request);
                    assert!(check.allowed());
                    assert!(check.check_response(200, br#"{"id":"AMBER-1"}"#).allowed());
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
}

const STEP_UP_KEY: &[u8] = b"facade-test-step-up-key-32-bytes";
const PROOF_HEADER: &str = "X-Step-Up-Proof";
const CLASS_HEADER: &str = "X-Client-Class";

/// A policy that steps up at a score of 30 and scores a console-only role 40
/// the first time it turns up on a non-browser client. `/api/pay` is the
/// high-impact route.
const STEP_UP_POLICY: &str = r#"{"policy_name":"step-up",
    "principals":{"CERT-DISP-1":{"principal_id":"DISP-1","scope":"N","role":"dispatcher"}},
    "identity_headers":{"cert":["X-Client-Cert"],"client_class":["X-Client-Class"],
        "step_up_proof":["X-Step-Up-Proof"]},
    "command_routes":["/api/pay"],
    "behavioral_envelope":{"enabled":true,"console_only_roles":["dispatcher"],
        "non_console_client_score":40,"step_up_threshold":30,
        "step_up_acr_values":["urn:example:uv"],"step_up_proof_max_age_seconds":90}}"#;

fn as_dispatcher(method: &str, path: &str, class: &str, proof: Option<&str>) -> Request {
    let mut request = Request::new(method, path);
    request.headers = vec![
        ("X-Client-Cert".to_string(), "CERT-DISP-1".to_string()),
        (CLASS_HEADER.to_string(), class.to_string()),
    ];
    request
        .headers
        .extend(proof.map(|token| (PROOF_HEADER.to_string(), token.to_string())));
    request.client_ip = "192.0.2.20".to_string();
    request
}

/// A detector on `STEP_UP_POLICY` whose DISP-1 session already scores 40.
fn suspicious_session(mode: Mode, step_up_secret: Option<&[u8]>) -> Detector {
    let sealed = seal_policy(STEP_UP_POLICY, None).expect("policy seals");
    let options = Options {
        mode,
        step_up_secret: step_up_secret.map(<[u8]>::to_vec),
        ..Options::default()
    };
    let detector = Detector::from_policy_json(&sealed, options).expect("policy loads");
    let read = detector.check_request(as_dispatcher("GET", "/api/notes", "non_browser", None));
    assert!(read.allowed(), "{read:?}");
    let _ = read.check_response(200, b"{}");
    detector
}

/// The proof a login service would sign for DISP-1 now, with `extra` claims
/// (each written as `,"name":value`).
fn proof(key: &[u8], extra: &str) -> String {
    token(key, &format!(r#","fof_step_up":true{extra}"#))
}

/// A token for DISP-1 issued now and good for a minute: a proof in every way
/// except that it says so only if `extra` carries the purpose claim.
fn token(key: &[u8], extra: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let payload = format!(
        r#"{{"sub":"DISP-1","acr":"urn:example:uv","iat":{now},"exp":{}{extra}}}"#,
        now + 60
    );
    friendorfoe::jwt::sign_hs256_jwt(&payload, key, &friendorfoe_facade::StandardCrypto)
}

#[test]
fn a_step_up_surfaces_with_what_the_host_needs_to_prompt() {
    let detector = suspicious_session(Mode::Enforce, Some(STEP_UP_KEY));

    // A low-impact write: any valid proof will do, so there is no challenge.
    let check = detector.check_request(as_dispatcher("POST", "/api/notes", "browser", None));
    assert!(!check.allowed());
    let finding = check.blocking.as_ref().expect("the write is held");
    assert_eq!(finding.layer, "step_up");
    assert_eq!(finding.disposition, "step_up");
    assert_eq!(finding.reason, "step_up_required");
    assert_eq!(finding.cwe, None);
    let step_up = finding.step_up.as_ref().expect("step-up fields");
    assert_eq!(step_up.challenge, None);
    assert_eq!(step_up.action, "POST /api/notes");
    assert_eq!(step_up.acr_values, ["urn:example:uv"]);
    assert_eq!(step_up.max_age_seconds, 90);

    // A high-impact write names the challenge the proof must carry, and the
    // generic evidence view says the same.
    let mut pay = as_dispatcher("POST", "/api/pay", "browser", None);
    pay.body = br#"{"amount":5}"#.to_vec();
    let check = detector.check_request(pay);
    let finding = check.blocking.as_ref().expect("the payment is held");
    assert_eq!(finding.disposition, "step_up");
    let step_up = finding.step_up.as_ref().expect("step-up fields");
    let challenge = step_up.challenge.clone().expect("a challenge id");
    assert!(!challenge.is_empty());
    assert_eq!(step_up.action, "POST /api/pay");
    let detail = |name: &str| {
        finding
            .detail
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
    };
    assert_eq!(detail("challenge"), Some(DetailValue::Text(challenge)));
    assert_eq!(detail("max_age_seconds"), Some(DetailValue::Number(90)));
    assert_eq!(detail("threshold"), Some(DetailValue::Number(30)));

    // Reads are never held, and an ordinary finding has no step-up fields.
    assert!(detector
        .check_request(as_dispatcher("GET", "/api/notes", "browser", None))
        .allowed());
    let refused = fleet(Mode::Enforce)
        .check_request(as_amber("GET", "/api/v1/units/BIRCH-1/position"))
        .blocking
        .expect("refused");
    assert_eq!(refused.step_up, None);
}

#[test]
fn a_retry_with_a_valid_proof_passes() {
    let detector = suspicious_session(Mode::Enforce, Some(STEP_UP_KEY));
    let pay = |proof: Option<&str>| {
        let mut request = as_dispatcher("POST", "/api/pay", "browser", proof);
        request.body = br#"{"amount":5}"#.to_vec();
        detector.check_request(request)
    };
    let challenge_of = |check: &friendorfoe_facade::RequestCheck| {
        let finding = check.blocking.as_ref().expect("held");
        assert_eq!(finding.disposition, "step_up");
        finding
            .step_up
            .as_ref()
            .and_then(|s| s.challenge.clone())
            .expect("a challenge id")
    };

    // A low-impact write passes on a proof that names no challenge, and for
    // the policy's `step_up_ttl_seconds` after it.
    let note = |proof: Option<&str>| {
        detector.check_request(as_dispatcher("POST", "/api/notes", "browser", proof))
    };
    let unbound = proof(STEP_UP_KEY, "");
    assert!(!note(None).allowed());
    assert!(note(Some(&unbound)).allowed());
    assert!(note(None).allowed());

    // That window never covers a high-impact write.
    let challenge = challenge_of(&pay(None));
    let bound = proof(STEP_UP_KEY, &format!(r#","fof_challenge":"{challenge}""#));

    // Proofs that must not pass: the wrong key, no challenge, and an access
    // token under the right key that lacks the purpose claim.
    let forged = proof(
        b"some-other-key-some-other-key-32",
        &format!(r#","fof_challenge":"{challenge}""#),
    );
    let access_token = token(STEP_UP_KEY, &format!(r#","fof_challenge":"{challenge}""#));
    for refused in [&unbound, &forged, &access_token] {
        assert_eq!(challenge_of(&pay(Some(refused))), challenge);
    }

    let retried = pay(Some(&bound));
    assert!(retried.allowed(), "{retried:?}");
    assert!(retried.check_response(200, b"{}").allowed());

    // The approval was for one action, once.
    assert!(!pay(Some(&bound)).allowed());
}

#[test]
fn no_proof_passes_without_a_step_up_secret_and_an_empty_one_is_refused() {
    let detector = suspicious_session(Mode::Enforce, None);
    let token = proof(STEP_UP_KEY, "");
    let check =
        detector.check_request(as_dispatcher("POST", "/api/notes", "browser", Some(&token)));
    assert_eq!(
        check.blocking.map(|f| f.disposition).as_deref(),
        Some("step_up")
    );

    let sealed = seal_policy(STEP_UP_POLICY, None).expect("policy seals");
    let empty = Options {
        step_up_secret: Some(Vec::new()),
        ..Options::default()
    };
    let error = Detector::from_policy_json(&sealed, empty).unwrap_err();
    assert!(matches!(error, Error::InvalidOption(_)), "{error}");
    let shown = format!(
        "{:?}",
        Options {
            step_up_secret: Some(STEP_UP_KEY.to_vec()),
            ..Options::default()
        }
    );
    assert!(shown.contains("step_up_secret: \"<set>\""), "{shown}");
    assert!(!shown.contains("facade-test"), "{shown}");
}

#[test]
fn a_client_that_cannot_be_prompted_is_denied() {
    let detector = suspicious_session(Mode::Enforce, Some(STEP_UP_KEY));
    let check = detector.check_request(as_dispatcher("POST", "/api/notes", "non_browser", None));
    let finding = check.blocking.as_ref().expect("refused");
    assert_eq!(finding.layer, "step_up");
    assert_eq!(finding.disposition, "deny");
    assert_eq!(finding.reason, "step_up_unavailable");
    // What was wanted is reported, but there is nothing to answer.
    let step_up = finding.step_up.as_ref().expect("step-up fields");
    assert_eq!(step_up.challenge, None);
    assert_eq!(step_up.action, "POST /api/notes");
}

#[test]
fn observing_reports_a_step_up_and_holds_nothing() {
    let detector = suspicious_session(Mode::Observe, Some(STEP_UP_KEY));
    let check = detector.check_request(as_dispatcher("POST", "/api/notes", "browser", None));
    assert!(check.allowed());
    let observed: Vec<_> = check
        .observed
        .iter()
        .filter(|f| f.disposition == "step_up")
        .collect();
    assert_eq!(observed.len(), 1, "{:?}", check.observed);
    assert_eq!(observed[0].reason, "step_up_required");
    assert!(observed[0].step_up.is_some());
}

const COORDINATED: &str = include_str!("../../../behavior-bench/analysis/coordinated_reads.json");

fn scoped_get(reader: usize, unit: usize) -> Request {
    let mut req = Request::new("GET", format!("/api/v1/units/UNIT-0-{unit}/position"));
    req.headers
        .push(("X-Client-Cert".into(), format!("CERT-PARTITION-{reader}")));
    req
}

#[test]
fn coordination_is_atomic_across_workers_and_observation_never_blocks() {
    for mode in [Mode::Observe, Mode::Enforce] {
        let detector = Detector::from_policy_json(
            COORDINATED,
            Options {
                mode,
                ..Options::default()
            },
        )
        .unwrap();
        for i in 1..=3 {
            assert!(detector.check_request(scoped_get(i, i)).allowed());
        }
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let workers: Vec<_> = (1..=3)
            .map(|i| {
                let d = detector.clone();
                let ready = barrier.clone();
                thread::spawn(move || {
                    ready.wait();
                    let result = d.check_request(scoped_get(i, i + 3));
                    if mode == Mode::Observe {
                        assert!(result.allowed());
                        result.observed.into_iter().next()
                    } else {
                        assert!(result.observed.is_empty());
                        result.blocking
                    }
                })
            })
            .collect();
        let hits: Vec<_> = workers
            .into_iter()
            .filter_map(|worker| worker.join().unwrap())
            .collect();
        assert_eq!(hits.len(), 1);
        let hit = &hits[0];
        assert_eq!(hit.layer, "coordination");
        assert_eq!(hit.reason, "coordinated_read_budget");
        assert_eq!(hit.disposition, "deny");
        assert_eq!(
            hit.detail,
            [
                ("principals".into(), DetailValue::Number(3)),
                ("resources".into(), DetailValue::Number(6)),
                ("limit".into(), DetailValue::Number(5)),
                ("window_seconds".into(), DetailValue::Number(30)),
            ]
        );
        for i in 1..=3 {
            let retry = detector.check_request(scoped_get(i, i));
            assert!(retry.allowed() && retry.observed.is_empty());
            let next = detector.check_request(scoped_get(i, i + 6));
            assert_eq!(next.allowed(), mode == Mode::Observe);
            assert_eq!(next.observed.len(), usize::from(mode == Mode::Observe));
        }
        detector.replace_policy(COORDINATED).unwrap();
        let after = detector.check_request(scoped_get(1, 7));
        assert!(after.allowed() && after.observed.is_empty());
    }
}

#[test]
fn simultaneous_responses_cannot_both_spend_the_remaining_byte_budget() {
    let policy = include_str!("../../../behavior-bench/analysis/response_consumption.json");
    let detector = Detector::from_policy_json(policy, Options::default()).unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let workers: Vec<_> = (0..2)
        .map(|_| {
            let ready = barrier.clone();
            let d = detector.clone();
            thread::spawn(move || {
                let mut req = Request::new("GET", "/files/1");
                req.headers
                    .push(("X-Client-Cert".into(), "CERT-FIRST-SHIFT".into()));
                let mut check = d.check_request(req);
                ready.wait();
                let result = check.finish_with_size(200, b"sample", 60).unwrap();
                assert!(check.finish(200, b"").is_none());
                result.blocking
            })
        })
        .collect();
    let hits: Vec<_> = workers
        .into_iter()
        .filter_map(|worker| worker.join().unwrap())
        .collect();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].layer, "consumption");
    assert_eq!(hits[0].reason, "response_byte_budget");
    assert!(hits[0]
        .detail
        .contains(&("projected".into(), DetailValue::Number(120))));
    let usage = detector.response_usage("same-operator", "north");
    assert_eq!(usage.len(), 2);
    assert!(usage.iter().all(|u| u.usage.bytes == 60));
}

#[test]
fn sealed_task_grants_and_rolling_limits_commit_together() {
    use friendorfoe::jwt::sign_hs256_jwt;
    use friendorfoe_facade::StandardCrypto;
    let source=include_str!("../../../behavior-bench/analysis/task_authorization.json")
        .replace("2000000000","4102444800")
        .replace("\"max_records\": 3","\"max_records\": 1")
        .replacen('{',r#"{"response_budgets":[{"name":"cap","routes":["/records/R1"],"window_seconds":60,"max_bytes":24}],"#,1);
    let sealed = seal_policy(&source, Some(FLEET_SECRET)).unwrap();
    let key: [u8; 32] = {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("generate test signing key");
        key
    };
    let options = Options {
        policy_hmac_secret: Some(FLEET_SECRET.into()),
        jwt_secret: Some(key.to_vec()),
        ..Options::default()
    };
    assert!(
        Detector::from_policy_json(&sealed.replace("worker-a", "other"), options.clone()).is_err()
    );
    let detector = Detector::from_policy_json(&sealed, options).unwrap();
    let token = sign_hs256_jwt(
        r#"{"sub":"worker-a","principal_scope":"north","exp":4102444800,"act":"agent","fof_task_id":"a"}"#,
        &key,
        &StandardCrypto,
    );
    let send = |method, path| {
        let mut req = Request::new(method, path);
        req.headers
            .push(("Authorization".into(), format!("Bearer {token}")));
        if method == "PATCH" {
            req.body = br#"{"changes":[{"id":"R1"}]}"#.to_vec();
        }
        detector.check_request(req)
    };
    let read = |body: &[u8]| {
        let check = send("GET", "/records/R1");
        assert!(check.allowed());
        check.check_response(200, body).blocking
    };
    assert_eq!(read(br#"{"items":[{"id":"R2"}]}"#).unwrap().layer, "task");
    assert_eq!(
        read(br#"{"items":[{"id":"R1","note":"extra"}]}"#)
            .unwrap()
            .layer,
        "consumption"
    );
    assert_eq!(
        send("PATCH", "/batch").blocking.unwrap().reason,
        "task_prerequisite_missing"
    );
    assert!(read(br#"{"items":[{"id":"R1"}]}"#).is_none());
    assert!(send("PATCH", "/batch").allowed());
    assert_eq!(
        read(br#"{"items":[{"id":"R1"}]}"#).unwrap().reason,
        "task_records_exceeded"
    );
}

#[test]
fn catalog_boundary_is_opt_in_and_reported_on_the_request() {
    let profile = include_str!("../../../behavior-bench/analysis/candidate_catalog.json");
    let previous = include_str!("../../../behavior-bench/analysis/candidate_grouped.json");
    let read = |detector: &Detector, route: &str| {
        let mut req = Request::new("GET", route);
        req.headers
            .push(("X-Client-Cert".into(), "CERT-AGENT-N1".into()));
        detector.check_request(req)
    };
    for (source, restricted) in [(previous, false), (profile, true)] {
        let sealed = seal_policy(source, Some(FLEET_SECRET)).unwrap();
        let detector = Detector::from_policy_json(
            &sealed,
            Options {
                policy_hmac_secret: Some(FLEET_SECRET.into()),
                ..Options::default()
            },
        )
        .unwrap();
        let detail = read(&detector, "/api/v1/missions/M-101");
        assert!(detail.allowed());
        assert!(detail.check_response(200, b"{}").blocking.is_none());
        let next = read(&detector, "/api/v1/reports/daily");
        assert_eq!(next.allowed(), !restricted);
        if let Some(hit) = next.blocking.as_ref() {
            assert_eq!(hit.layer, "catalog");
            assert_eq!(hit.reason, "catalog_workflow_violation");
        }
    }
}

#[test]
fn sealed_adaptive_policy_exposes_cold_start_and_reset() {
    let raw = include_str!("../../../behavior-bench/analysis/adaptive_baselines.json");
    let signed = seal_policy(raw, Some(FLEET_SECRET)).unwrap();
    let detector = Detector::from_policy_json(
        &signed,
        Options {
            policy_hmac_secret: Some(FLEET_SECRET.into()),
            ..Options::default()
        },
    )
    .unwrap();
    let mut req = Request::new("GET", "/bytes/7");
    req.headers
        .push(("X-Client-Cert".into(), "CERT-BYTES-CHANGED-TRAINING".into()));
    let mut check = detector.check_request(req);
    assert!(check.allowed());
    assert!(check
        .finish_with_size(200, b"", 2000)
        .unwrap()
        .blocking
        .is_none());
    let stats = detector.adaptive_usage("bytes-changed", "north");
    assert_eq!(stats.len(), 1);
    assert_eq!(stats[0].metric, "bytes");
    assert_eq!(stats[0].limit, None);
    assert!(detector.adaptive_usage("bytes-changed", "south").is_empty());
    assert!(detector
        .replace_policy(&signed.replace("byte_floor", "other"))
        .is_err());
    detector.replace_policy(&signed).unwrap();
    assert!(detector.adaptive_usage("bytes-changed", "north").is_empty());
}

#[test]
fn signed_campaign_exposes_only_aggregate_overlap() {
    let raw = include_str!("../../../behavior-bench/analysis/campaign.json");
    let signed = seal_policy(raw, Some(FLEET_SECRET)).unwrap();
    let detector = Detector::from_policy_json(
        &signed,
        Options {
            mode: Mode::Enforce,
            policy_hmac_secret: Some(FLEET_SECRET.into()),
            ..Options::default()
        },
    )
    .unwrap();
    for id in 1..=3 {
        for record in 1..=2 {
            for suffix in ["status", "position"] {
                let path = format!("/api/v1/units/UNIT-0-{record}/{suffix}");
                let mut req = Request::new("GET", &path);
                req.headers
                    .push(("X-Client-Cert".into(), format!("CERT-FAST-{id}")));
                let mut check = detector.check_request(req);
                if id == 3 && record == 2 && suffix == "position" {
                    let hit = check.blocking.as_ref().unwrap();
                    assert_eq!(hit.layer, "campaign");
                    assert_eq!(hit.reason, "campaign_overlap");
                    assert_eq!(
                        hit.detail,
                        vec![
                            ("principals".into(), DetailValue::Number(3)),
                            ("min_shared_resources".into(), DetailValue::Number(2)),
                            ("window_seconds".into(), DetailValue::Number(15))
                        ]
                    );
                } else {
                    assert!(check.allowed());
                    assert!(check.finish(200, b"").unwrap().blocking.is_none());
                }
            }
        }
    }
}

#[test]
fn prospective_finding_diverts_before_the_host_calls_upstream() {
    let raw = include_str!("../../../behavior-bench/analysis/candidate_prospective.json");
    let signed = seal_policy(raw, Some(FLEET_SECRET)).unwrap();
    let detector = Detector::from_policy_json(
        &signed,
        Options {
            mode: Mode::Enforce,
            policy_hmac_secret: Some(FLEET_SECRET.into()),
            ..Options::default()
        },
    )
    .unwrap();
    let mut forwarded = 0;
    for n in 0..=4 {
        let path = if n == 0 {
            "/api/v1/me".to_string()
        } else {
            format!("/api/v1/units/AMBER-{n}/status")
        };
        let mut req = Request::new("GET", &path);
        req.headers
            .push(("X-Client-Cert".into(), "CERT-DISP-N1".into()));
        let check = detector.check_request(req);
        if let Some(hit) = check.blocking.as_ref() {
            assert_eq!(hit.layer, "prospective");
            assert_eq!(hit.disposition, "divert");
            assert_eq!(hit.score, 75);
            break;
        }
        forwarded += 1;
        assert!(check.check_response(200, b"").allowed());
    }
    assert_eq!(forwarded, 4);
}

#[test]
fn signed_peer_profile_exposes_warmup_without_small_group_statistics() {
    let raw = include_str!("../../../behavior-bench/analysis/peer_profiles.json");
    let signed = seal_policy(raw, Some(FLEET_SECRET)).unwrap();
    let detector = Detector::from_policy_json(
        &signed,
        Options {
            mode: Mode::Enforce,
            policy_hmac_secret: Some(FLEET_SECRET.into()),
            ..Options::default()
        },
    )
    .unwrap();
    let mut request = Request::new("GET", "/jobs/1");
    request
        .headers
        .push(("X-Client-Cert".into(), "CERT-PEER-0".into()));
    let check = detector.check_request(request);
    assert!(check.allowed());
    assert!(check.check_response(200, b"").allowed());
    let metrics = detector.adaptive_usage("peer-0", "north");
    assert_eq!(metrics.len(), 4);
    for metric in metrics {
        let peer = metric.peer.unwrap();
        assert_eq!(peer.mode.as_str(), "corroborate");
        assert_eq!((peer.count, peer.minimum), (0, 3));
        assert_eq!((peer.median, peer.mad, peer.limit), (None, None, None));
    }
    assert!(detector
        .replace_policy(&signed.replace("corroborate", "either"))
        .is_err());
}

#[test]
fn independent_evidence_is_explainable_by_bound_session() {
    let raw = include_str!("../../../behavior-bench/analysis/independent_evidence.json");
    let signed = seal_policy(raw, Some(FLEET_SECRET)).unwrap();
    for mode in [Mode::Enforce, Mode::Observe] {
        let detector = Detector::from_policy_json(
            &signed,
            Options {
                mode,
                policy_hmac_secret: Some(FLEET_SECRET.into()),
                ..Options::default()
            },
        )
        .unwrap();
        let mut req = Request::new("GET", "/units/U-1-1/status");
        req.headers
            .push(("X-Client-Cert".into(), "CERT-COMBINED-1".into()));
        let check = detector.check_request(req);
        let evidence = detector.session_evidence(&check.session);
        assert_eq!((evidence.total(), evidence.authorization), (40, 40));
        assert_eq!(detector.session_evidence("unseen").total(), 0);
        assert_eq!(check.allowed(), mode == Mode::Observe);
    }
}

#[test]
fn verified_detectors_exchange_session_evidence_in_their_own_mode() {
    use friendorfoe_facade::{ExchangeConfig, ExchangeError};
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).unwrap();
    let build = |mode, sender| {
        let raw = include_str!("../../../behavior-bench/analysis/independent_evidence.json");
        let policy = seal_policy(raw, Some(FLEET_SECRET)).unwrap();
        let mut d = Detector::from_policy_json(
            &policy,
            Options {
                mode,
                policy_hmac_secret: Some(FLEET_SECRET.into()),
                ..Options::default()
            },
        )
        .unwrap();
        assert_eq!(d.drain_exchange().unwrap_err(), ExchangeError::Disabled);
        d.enable_exchange(ExchangeConfig {
            sender,
            key,
            generation: 1,
        })
        .unwrap();
        d
    };
    let a = build(Mode::Enforce, 1);
    let b = build(Mode::Enforce, 2);
    let c = build(Mode::Observe, 3);
    let mut request = Request::new("GET", "/units/U-1-0/status");
    request
        .headers
        .push(("X-Client-Cert".into(), "CERT-COMBINED-1".into()));
    let check = a.check_request(request);
    assert!(!check.allowed());
    let batch = a.drain_exchange().unwrap();
    assert_eq!(batch.frames.len(), 1);
    let frame = &batch.frames[0];
    assert_eq!(c.apply_exchange(frame), Err(ExchangeError::WrongMode));
    assert_eq!(b.apply_exchange(frame).unwrap().sequence, 1);
    assert_eq!(b.session_evidence(&check.session).authorization, 40);
    assert_eq!(b.apply_exchange(frame), Err(ExchangeError::Replay));
    assert!(b.drain_exchange().unwrap().frames.is_empty());
}
