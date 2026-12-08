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
