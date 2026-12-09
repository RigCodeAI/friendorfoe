//! A write held for a step-up, message by message, without a network.

mod common;

use common::*;
use envoy_types::pb::envoy::service::ext_proc::v3::ProcessingResponse;
use friendorfoe_envoy::processor::{Behaviour, Exchange, STEP_UP_CHALLENGE_HEADER};
use friendorfoe_envoy::report::Reporter;
use friendorfoe_facade::{Detector, Mode, Options};

const UV: &str = r#"["urn:example:uv"]"#;
const PAYMENT: &[u8] = br#"{"amount":5}"#;

/// Send a write as DISP-1 from a client of `class`, with a proof if one is
/// given, and return the sidecar's reply to its last part.
fn write(
    detector: &Detector,
    reporter: &Reporter,
    path: &str,
    class: &str,
    proof: Option<&str>,
) -> ProcessingResponse {
    write_body(detector, reporter, path, class, proof, PAYMENT)
}

fn write_body(
    detector: &Detector,
    reporter: &Reporter,
    path: &str,
    class: &str,
    proof: Option<&str>,
    body: &[u8],
) -> ProcessingResponse {
    let behaviour = Behaviour::default();
    let mut exchange = Exchange::new(detector, &behaviour, reporter);
    let mut headers = vec![DISPATCHER, (CLASS_HEADER, class)];
    headers.extend(proof.map(|token| (PROOF_HEADER, token)));
    let first = exchange
        .handle(request_headers("POST", path, &headers, false))
        .expect("answered");
    assert!(continues(&first), "the decision waits for the body");
    exchange.handle(request_body(body, true)).expect("answered")
}

fn body_of(reply: &ProcessingResponse) -> String {
    String::from_utf8(refusal(reply).expect("a refusal").body.clone()).expect("utf-8")
}

#[test]
fn a_held_write_is_answered_with_an_rfc_9470_challenge() {
    let detector = suspicious_session(Mode::Enforce, UV, Some(STEP_UP_KEY));
    let (reporter, captured) = Reporter::memory();

    let reply = write(&detector, &reporter, "/api/pay", "browser", None);
    assert_eq!(refusal_status(&reply), Some(401));
    assert_eq!(
        refusal_header(&reply, "www-authenticate").as_deref(),
        Some(
            "Bearer error=\"insufficient_user_authentication\", \
             error_description=\"A recent verification of the person is required for this action\", \
             max_age=\"90\", acr_values=\"urn:example:uv\""
        )
    );
    assert_eq!(
        refusal_header(&reply, "cache-control").as_deref(),
        Some("no-store")
    );
    assert_eq!(
        refusal_header(&reply, "content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(refusal_header(&reply, "x-friendorfoe-reason"), None);

    let challenge = refusal_header(&reply, STEP_UP_CHALLENGE_HEADER).expect("a challenge id");
    assert!(!challenge.is_empty());
    assert_eq!(
        body_of(&reply),
        format!(
            r#"{{"error":"step_up_required","challenge":"{challenge}","action":"POST /api/pay","max_age":90,"acr_values":["urn:example:uv"]}}"#
        )
    );

    let report = captured.text();
    assert!(report.contains(
        r#""phase":"request","enforced":true,"layer":"step_up","disposition":"step_up","reason":"step_up_required""#
    ));
    assert!(report.contains(r#""action":"POST /api/pay""#));
}

#[test]
fn a_low_impact_write_has_no_challenge_and_no_acr_list_unless_the_policy_names_one() {
    let detector = suspicious_session(Mode::Enforce, "[]", Some(STEP_UP_KEY));
    let (reporter, _) = Reporter::memory();

    let reply = write(&detector, &reporter, "/api/notes", "browser", None);
    assert_eq!(refusal_status(&reply), Some(401));
    assert_eq!(
        refusal_header(&reply, "www-authenticate").as_deref(),
        Some(
            "Bearer error=\"insufficient_user_authentication\", \
             error_description=\"A recent verification of the person is required for this action\", \
             max_age=\"90\""
        )
    );
    assert_eq!(refusal_header(&reply, STEP_UP_CHALLENGE_HEADER), None);
    assert_eq!(
        body_of(&reply),
        r#"{"error":"step_up_required","challenge":null,"action":"POST /api/notes","max_age":90,"acr_values":[]}"#
    );
}

#[test]
fn policy_strings_cannot_add_header_syntax() {
    // The policy loader trims these and keeps them otherwise as written.
    let hostile = r#"["uv\", error=\"none", "urn:example:uv", "two words",
        "a\r\nset-cookie: owned=1", "caf\u00e9", "ctl\u0001", "https://idp.example/acr/2"]"#;
    let detector = suspicious_session(Mode::Enforce, hostile, Some(STEP_UP_KEY));
    let (reporter, _) = Reporter::memory();

    let reply = write(&detector, &reporter, "/api/pay", "browser", None);
    assert_eq!(refusal_status(&reply), Some(401));
    // Only the values that are clean tokens are listed.
    assert_eq!(
        refusal_header(&reply, "www-authenticate").as_deref(),
        Some(
            "Bearer error=\"insufficient_user_authentication\", \
             error_description=\"A recent verification of the person is required for this action\", \
             max_age=\"90\", acr_values=\"urn:example:uv https://idp.example/acr/2\""
        )
    );
    let headers = &refusal(&reply)
        .unwrap()
        .headers
        .as_ref()
        .unwrap()
        .set_headers;
    assert!(headers.len() >= 4);
    for option in headers {
        let header = option.header.as_ref().unwrap();
        assert!(
            header.raw_value.iter().all(|b| (0x20..0x7f).contains(b)),
            "{} carries a control or non-ASCII byte",
            header.key
        );
        assert_ne!(header.key, "set-cookie");
    }
    // The body lists them all, escaped, on one line.
    let body = body_of(&reply);
    assert!(!body.contains('\r') && !body.contains('\n'), "{body}");
    assert!(body.contains(r#""uv\", error=\"none""#), "{body}");
    assert!(body.contains(r#""a\r\nset-cookie: owned=1""#), "{body}");
    assert!(body.contains(r#""ctl\u0001""#), "{body}");
}

#[test]
fn a_retry_with_the_proof_is_forwarded() {
    let detector = suspicious_session(Mode::Enforce, UV, Some(STEP_UP_KEY));
    let (reporter, captured) = Reporter::memory();
    let pay = |proof: Option<&str>| write(&detector, &reporter, "/api/pay", "browser", proof);

    let challenge = refusal_header(&pay(None), STEP_UP_CHALLENGE_HEADER).expect("a challenge id");

    // None of these is the proof asked for: one names no challenge, one is
    // signed with another key, and one is an access token under the right
    // key, without the purpose claim.
    let naming = format!(r#","fof_challenge":"{challenge}""#);
    let refused = [
        step_up_proof(None),
        signed_token(
            b"some-other-key-some-other-key-32",
            &format!(r#","fof_step_up":true{naming}"#),
        ),
        signed_token(STEP_UP_KEY, &naming),
    ];
    for token in &refused {
        let reply = pay(Some(token));
        assert_eq!(refusal_status(&reply), Some(401));
        assert_eq!(
            refusal_header(&reply, STEP_UP_CHALLENGE_HEADER).as_deref(),
            Some(challenge.as_str())
        );
    }

    let proof = step_up_proof(Some(&challenge));
    let before = captured.text().lines().count();
    assert!(continues(&pay(Some(&proof))));
    assert_eq!(captured.text().lines().count(), before, "nothing to report");

    // The approval was for one action, once.
    assert_eq!(refusal_status(&pay(Some(&proof))), Some(401));

    // A low-impact write passes on a proof that names no challenge.
    let note = |proof: Option<&str>| write(&detector, &reporter, "/api/notes", "browser", proof);
    assert!(continues(&note(Some(&step_up_proof(None)))));
}

#[test]
fn approval_routes_hold_each_dispatch_write_even_at_zero_score() {
    let policy = r#"{"policy_name":"dispatch-approval",
        "principals":{"CERT-DISP-1":{"principal_id":"DISP-1","scope":"N","role":"dispatcher"}},
        "identity_headers":{"cert":["X-Client-Cert"],"client_class":["X-Client-Class"],
            "step_up_proof":["X-Step-Up-Proof"]},
        "behavioral_envelope":{"enabled":true,"step_up_threshold":0,
            "approval_routes":["/api/v1/dispatch/assign","/api/v1/dispatch/confirm"]}}"#;
    let detector = detector_for(
        policy,
        Options {
            step_up_secret: Some(STEP_UP_KEY.to_vec()),
            ..Options::default()
        },
    );
    let (reporter, _) = Reporter::memory();
    let assign = |body: &[u8], proof: Option<&str>| {
        write_body(
            &detector,
            &reporter,
            "/api/v1/dispatch/assign",
            "browser",
            proof,
            body,
        )
    };
    let first = br#"{"mission_id":"M-105","unit_id":"BIRCH-1"}"#;
    let changed = br#"{"mission_id":"M-105","unit_id":"BIRCH-2"}"#;

    // Immediate responses end the Envoy exchange before the origin receives
    // the write. The proof is tied to the exact pending request body; the
    // console and login service still need to show it to a real person.
    let held = assign(first, None);
    assert_eq!(refusal_status(&held), Some(401));
    assert!(body_of(&held).contains("POST /api/v1/dispatch/assign"));
    let challenge = refusal_header(&held, STEP_UP_CHALLENGE_HEADER).expect("action challenge");
    let proof = step_up_proof(Some(&challenge));
    assert_eq!(refusal_status(&assign(changed, Some(&proof))), Some(401));
    assert!(continues(&assign(first, Some(&proof))));
    assert_eq!(refusal_status(&assign(first, Some(&proof))), Some(401));

    // Confirm is a separate action; assignment approval does not cover it.
    let confirm = |proof: Option<&str>| {
        write_body(
            &detector,
            &reporter,
            "/api/v1/dispatch/confirm",
            "browser",
            proof,
            first,
        )
    };
    let held = confirm(Some(&proof));
    assert_eq!(refusal_status(&held), Some(401));
    let confirm_challenge =
        refusal_header(&held, STEP_UP_CHALLENGE_HEADER).expect("confirm challenge");
    assert_ne!(confirm_challenge, challenge);
    assert!(continues(&confirm(Some(&step_up_proof(Some(
        &confirm_challenge
    ))))));

    // A caller unable to prompt receives a refusal instead of a challenge.
    let unpromptable = write_body(
        &detector,
        &reporter,
        "/api/v1/dispatch/assign",
        "non_browser",
        None,
        first,
    );
    assert_eq!(refusal_status(&unpromptable), Some(403));
}

#[test]
fn without_the_secret_no_proof_is_accepted() {
    let detector = suspicious_session(Mode::Enforce, UV, None);
    let (reporter, _) = Reporter::memory();
    let reply = write(
        &detector,
        &reporter,
        "/api/notes",
        "browser",
        Some(&step_up_proof(None)),
    );
    assert_eq!(refusal_status(&reply), Some(401));
}

#[test]
fn a_client_that_cannot_be_prompted_gets_a_clear_403() {
    let detector = suspicious_session(Mode::Enforce, UV, Some(STEP_UP_KEY));
    let (reporter, captured) = Reporter::memory();

    let reply = write(&detector, &reporter, "/api/pay", "non_browser", None);
    assert_eq!(refusal_status(&reply), Some(403));
    assert_eq!(refusal_header(&reply, "www-authenticate"), None);
    assert_eq!(refusal_header(&reply, STEP_UP_CHALLENGE_HEADER), None);
    assert_eq!(
        refusal_header(&reply, "cache-control").as_deref(),
        Some("no-store")
    );
    let body = body_of(&reply);
    assert!(body.starts_with(r#"{"error":"step_up_unavailable","error_description":""#));
    assert!(body.contains("cannot be prompted"), "{body}");

    let report = captured.text();
    assert!(report.contains(
        r#""enforced":true,"layer":"step_up","disposition":"deny","reason":"step_up_unavailable""#
    ));
}

#[test]
fn observing_forwards_the_write_and_reports_the_step_up() {
    let detector = suspicious_session(Mode::Observe, UV, Some(STEP_UP_KEY));
    let (reporter, captured) = Reporter::memory();

    let reply = write(&detector, &reporter, "/api/pay", "browser", None);
    assert!(continues(&reply));

    let report = captured.text();
    let line = report
        .lines()
        .find(|line| line.contains(r#""reason":"step_up_required""#))
        .expect("the step-up is reported");
    assert!(line.contains(r#""enforced":false,"layer":"step_up","disposition":"step_up""#));
    assert!(line.contains(r#""action":"POST /api/pay""#));
    assert!(line.contains(r#""challenge":""#));
    assert!(!report.contains(std::str::from_utf8(STEP_UP_KEY).unwrap()));
}
