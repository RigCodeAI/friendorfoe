//! Builders for the messages Envoy sends, and readers for the replies.
#![allow(dead_code)]

use envoy_types::pb::envoy::config::core::v3::{HeaderMap, HeaderValue};
use envoy_types::pb::envoy::service::ext_proc::v3::{
    body_mutation::Mutation, processing_request::Request as Part,
    processing_response::Response as Reply, HttpBody, HttpHeaders, ImmediateResponse,
    ProcessingRequest, ProcessingResponse,
};
use friendorfoe_facade::{seal_policy, Detector, Mode, Options};

pub const FLEET_POLICY: &str =
    include_str!("../../../../crates/friendorfoe/fixtures/fleet_policy.json");
pub const FLEET_SECRET: &str = "fixture-policy-hmac-secret-v1";

/// Identifies the caller as the fixture's AMBER-1 unit, in scope NORTH-1.
pub const AMBER: (&str, &str) = ("x-client-cert", "CERT-AMBER-1");

pub fn fleet(mode: Mode) -> Detector {
    let options = Options {
        mode,
        policy_hmac_secret: Some(FLEET_SECRET.to_string()),
        ..Options::default()
    };
    Detector::from_policy_json(FLEET_POLICY, options).expect("fixture policy loads")
}

/// A detector for a small policy written inline.
pub fn detector_for(policy: &str, options: Options) -> Detector {
    let sealed = seal_policy(policy, None).expect("policy seals");
    Detector::from_policy_json(&sealed, options).expect("policy loads")
}

fn part(part: Part) -> ProcessingRequest {
    let mut message = ProcessingRequest::default();
    message.request = Some(part);
    message
}

fn header_block(pairs: &[(&str, &str)], end_of_stream: bool) -> HttpHeaders {
    let mut map = HeaderMap::default();
    map.headers = pairs
        .iter()
        .map(|(key, value)| {
            let mut header = HeaderValue::default();
            header.key = (*key).to_string();
            // Current Envoy sends values as bytes.
            header.raw_value = value.as_bytes().to_vec();
            header
        })
        .collect();
    let mut headers = HttpHeaders::default();
    headers.headers = Some(map);
    headers.end_of_stream = end_of_stream;
    headers
}

/// Request headers. `end_of_stream` is true for a request without a body.
pub fn request_headers(
    method: &str,
    target: &str,
    extra: &[(&str, &str)],
    end_of_stream: bool,
) -> ProcessingRequest {
    let mut pairs = vec![
        (":method", method),
        (":path", target),
        (":scheme", "http"),
        (":authority", "fleet.example"),
    ];
    pairs.extend_from_slice(extra);
    part(Part::RequestHeaders(header_block(&pairs, end_of_stream)))
}

pub fn request_body(body: &[u8], end_of_stream: bool) -> ProcessingRequest {
    let mut chunk = HttpBody::default();
    chunk.body = body.to_vec();
    chunk.end_of_stream = end_of_stream;
    part(Part::RequestBody(chunk))
}

pub fn response_headers(status: u16, end_of_stream: bool) -> ProcessingRequest {
    let status = status.to_string();
    let pairs = [
        (":status", status.as_str()),
        ("content-type", "application/json"),
    ];
    part(Part::ResponseHeaders(header_block(&pairs, end_of_stream)))
}

pub fn response_body(body: &[u8], end_of_stream: bool) -> ProcessingRequest {
    let mut chunk = HttpBody::default();
    chunk.body = body.to_vec();
    chunk.end_of_stream = end_of_stream;
    part(Part::ResponseBody(chunk))
}

/// The refusal in a reply, if it is one.
pub fn refusal(reply: &ProcessingResponse) -> Option<&ImmediateResponse> {
    match reply.response.as_ref()? {
        Reply::ImmediateResponse(response) => Some(response),
        _ => None,
    }
}

pub fn refusal_status(reply: &ProcessingResponse) -> Option<i32> {
    refusal(reply)?.status.as_ref().map(|status| status.code)
}

/// The header a refusal sets, if it sets it.
pub fn refusal_header(reply: &ProcessingResponse, name: &str) -> Option<String> {
    refusal(reply)?
        .headers
        .as_ref()?
        .set_headers
        .iter()
        .filter_map(|option| option.header.as_ref())
        .find(|header| header.key == name)
        .map(|header| String::from_utf8_lossy(&header.raw_value).into_owned())
}

/// The body a reply substitutes for the upstream's, if it does.
pub fn replacement(reply: &ProcessingResponse) -> Option<&[u8]> {
    let Reply::ResponseBody(body) = reply.response.as_ref()? else {
        return None;
    };
    match body
        .response
        .as_ref()?
        .body_mutation
        .as_ref()?
        .mutation
        .as_ref()?
    {
        Mutation::Body(bytes) => Some(bytes),
        _ => None,
    }
}

/// True when the reply lets the part through untouched.
pub fn continues(reply: &ProcessingResponse) -> bool {
    refusal(reply).is_none() && replacement(reply).is_none()
}

/// The value of a header a reply sets on the response it lets through.
pub fn response_header_set(reply: &ProcessingResponse, name: &str) -> Option<String> {
    let Reply::ResponseBody(body) = reply.response.as_ref()? else {
        return None;
    };
    body.response
        .as_ref()?
        .header_mutation
        .as_ref()?
        .set_headers
        .iter()
        .filter_map(|option| option.header.as_ref())
        .find(|header| header.key == name)
        .map(|header| String::from_utf8_lossy(&header.raw_value).into_owned())
}

pub const STEP_UP_KEY: &[u8] = b"envoy-test-step-up-key-32-bytes!";
pub const PROOF_HEADER: &str = "x-step-up-proof";
pub const CLASS_HEADER: &str = "x-client-class";

/// Identifies the caller as DISP-1, a dispatcher, in `STEP_UP_POLICY`.
pub const DISPATCHER: (&str, &str) = ("x-client-cert", "CERT-DISP-1");

/// A policy that steps up at a score of 30 and scores a console-only role 40
/// the first time it turns up on a non-browser client. `/api/pay` is the
/// high-impact route. `ACR_VALUES` stands for the envelope's
/// `step_up_acr_values` list.
pub const STEP_UP_POLICY: &str = r#"{"policy_name":"step-up",
    "principals":{"CERT-DISP-1":{"principal_id":"DISP-1","scope":"N","role":"dispatcher"}},
    "identity_headers":{"cert":["X-Client-Cert"],"client_class":["X-Client-Class"],
        "step_up_proof":["X-Step-Up-Proof"]},
    "command_routes":["/api/pay"],
    "behavioral_envelope":{"enabled":true,"console_only_roles":["dispatcher"],
        "non_console_client_score":40,"step_up_threshold":30,
        "step_up_acr_values":ACR_VALUES,"step_up_proof_max_age_seconds":90}}"#;

/// A detector on `STEP_UP_POLICY`, with `acr_values` as its JSON list of
/// accepted `acr` values, in which DISP-1's session already scores 40.
pub fn suspicious_session(mode: Mode, acr_values: &str, step_up_secret: Option<&[u8]>) -> Detector {
    let detector = detector_for(
        &STEP_UP_POLICY.replace("ACR_VALUES", acr_values),
        Options {
            mode,
            step_up_secret: step_up_secret.map(<[u8]>::to_vec),
            ..Options::default()
        },
    );
    let mut request = friendorfoe_facade::Request::new("GET", "/api/notes");
    request.headers = vec![
        (DISPATCHER.0.to_string(), DISPATCHER.1.to_string()),
        (CLASS_HEADER.to_string(), "non_browser".to_string()),
    ];
    let read = detector.check_request(request);
    assert!(read.allowed(), "{read:?}");
    let _ = read.check_response(200, b"{}");
    detector
}

/// A token for DISP-1 signed with `key`, issued now and good for a minute,
/// with `extra` claims (each written as `,"name":value`). It is a step-up
/// proof only if `extra` carries the purpose claim: see [`step_up_proof`].
pub fn signed_token(key: &[u8], extra: &str) -> String {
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

/// The proof a login service would sign for DISP-1 with `STEP_UP_KEY`,
/// naming `challenge` when there is one.
pub fn step_up_proof(challenge: Option<&str>) -> String {
    let challenge = challenge
        .map(|id| format!(r#","fof_challenge":"{id}""#))
        .unwrap_or_default();
    signed_token(STEP_UP_KEY, &format!(r#","fof_step_up":true{challenge}"#))
}
