//! One HTTP exchange, as Envoy narrates it.
//!
//! Envoy opens a stream per request and sends its parts in order: request
//! headers, request body, response headers, response body. [`Exchange`] asks
//! the detector at the two points where it has enough to decide, and answers
//! each part with "continue", a replacement body, or an immediate response
//! that ends the exchange.
//!
//! Each body is judged on the first body message Envoy sends. With Envoy
//! buffering (`BUFFERED` or `BUFFERED_PARTIAL`) that message is the whole
//! body, or as much of it as Envoy will hold, and nothing has been forwarded
//! yet, so a refusal still works. With `STREAMED` it is only the first chunk.
//!
//! Nothing here is asynchronous or touches the network, so the whole protocol
//! can be tested by feeding it messages.

use envoy_types::pb::envoy::config::core::v3::{
    header_value_option::HeaderAppendAction, HeaderMap, HeaderValue, HeaderValueOption,
};
use envoy_types::pb::envoy::r#type::v3::HttpStatus;
use envoy_types::pb::envoy::service::ext_proc::v3::{
    body_mutation::Mutation, processing_request::Request as Part,
    processing_response::Response as Reply, BodyMutation, BodyResponse, CommonResponse,
    HeaderMutation, HeadersResponse, HttpBody, HttpHeaders, ImmediateResponse, ProcessingRequest,
    ProcessingResponse, TrailersResponse,
};
use friendorfoe_facade::{Detector, Finding, Request, RequestCheck, StepUp};

use crate::report::{quoted, Phase, Reporter, Subject};

/// Response header carrying the challenge id of a step-up, when the held
/// write has one. The proof must name it in its `fof_challenge` claim. The
/// same id is in the response body.
pub const STEP_UP_CHALLENGE_HEADER: &str = "x-step-up-challenge";

/// The `error` of the `WWW-Authenticate` challenge a step-up is answered
/// with, from RFC 9470 (OAuth 2.0 Step Up Authentication Challenge).
pub const STEP_UP_AUTH_ERROR: &str = "insufficient_user_authentication";

const STEP_UP_AUTH_DESCRIPTION: &str =
    "A recent verification of the person is required for this action";

const STEP_UP_UNAVAILABLE_BODY: &[u8] = br#"{"error":"step_up_unavailable","error_description":"This action needs the person to verify themselves first, and this client cannot be prompted. Retry it from the console."}"#;

/// How the sidecar turns findings into HTTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Behaviour {
    /// Largest request or response body inspected, in bytes. A longer body is
    /// inspected up to this length and passed through unchanged.
    pub max_body_bytes: usize,
    /// Request header carrying the client address Envoy observed. When it is
    /// absent the last hop of `x-forwarded-for` is used.
    pub client_ip_header: String,
    /// Name the reason for a refusal in an `x-friendorfoe-reason` response
    /// header. Useful while testing; it tells an attacker what tripped.
    pub expose_reason: bool,
}

impl Default for Behaviour {
    fn default() -> Self {
        Self {
            max_body_bytes: 1024 * 1024,
            client_ip_header: "x-envoy-external-address".to_string(),
            expose_reason: false,
        }
    }
}

/// Where an exchange has got to.
enum Stage {
    /// Waiting for the request headers.
    Start,
    /// Headers seen and a body announced.
    AwaitingBody(Request),
    /// The request was checked and allowed. The check is held so that a
    /// serialized route stays claimed until the response is seen.
    Forwarded {
        check: Box<RequestCheck>,
        subject: Subject,
        status: Option<u16>,
    },
    /// Refused, answered, or abandoned. Everything else is waved through.
    Done,
}

/// What the response check decided.
enum Verdict {
    Pass,
    Refuse(Reply),
    Replace(Vec<u8>),
}

/// The state of one HTTP exchange.
pub struct Exchange<'a> {
    detector: &'a Detector,
    behaviour: &'a Behaviour,
    reporter: &'a Reporter,
    stage: Stage,
}

impl<'a> Exchange<'a> {
    pub fn new(detector: &'a Detector, behaviour: &'a Behaviour, reporter: &'a Reporter) -> Self {
        Self {
            detector,
            behaviour,
            reporter,
            stage: Stage::Start,
        }
    }

    /// Handle one message from Envoy. `None` means the message needs no reply.
    pub fn handle(&mut self, message: ProcessingRequest) -> Option<ProcessingResponse> {
        let reply = match message.request? {
            Part::RequestHeaders(headers) => self.request_headers(&headers),
            Part::RequestBody(body) => self.request_body(body),
            Part::RequestTrailers(_) => self
                .check_pending_request()
                .unwrap_or_else(|| Reply::RequestTrailers(TrailersResponse::default())),
            Part::ResponseHeaders(headers) => self.response_headers(&headers),
            Part::ResponseBody(body) => self.response_body(&body),
            Part::ResponseTrailers(_) => Reply::ResponseTrailers(TrailersResponse::default()),
            // A part this version does not know about.
            _ => return None,
        };
        let mut response = ProcessingResponse::default();
        response.response = Some(reply);
        Some(response)
    }

    /// The stream ended. If a response began but its body was never shown,
    /// the detector still learns from the status; it is too late to act.
    pub fn close(&mut self) {
        let Stage::Forwarded {
            mut check,
            subject,
            status: Some(status),
        } = std::mem::replace(&mut self.stage, Stage::Done)
        else {
            return;
        };
        if let Some(result) = check.finish(status, &[]) {
            for finding in result.observed.iter().chain(&result.blocking) {
                self.reporter
                    .finding(Phase::Response, &subject, finding, false);
            }
        }
    }

    fn request_headers(&mut self, headers: &HttpHeaders) -> Reply {
        let request = request_from(headers, &self.behaviour.client_ip_header);
        if headers.end_of_stream {
            return self
                .check_request(request)
                .unwrap_or_else(|| Reply::RequestHeaders(HeadersResponse::default()));
        }
        // The decision waits for the body. If Envoy is not configured to send
        // one, it is made when the next part of the exchange arrives.
        self.stage = Stage::AwaitingBody(request);
        Reply::RequestHeaders(HeadersResponse::default())
    }

    fn request_body(&mut self, mut part: HttpBody) -> Reply {
        if !matches!(self.stage, Stage::AwaitingBody(_)) {
            // Later chunks of a body already judged.
            return Reply::RequestBody(BodyResponse::default());
        }
        let Stage::AwaitingBody(mut request) = std::mem::replace(&mut self.stage, Stage::Done)
        else {
            return Reply::RequestBody(BodyResponse::default());
        };
        part.body.truncate(self.behaviour.max_body_bytes);
        request.body = part.body;
        self.check_request(request)
            .unwrap_or_else(|| Reply::RequestBody(BodyResponse::default()))
    }

    /// Judge a request whose body Envoy never sent.
    fn check_pending_request(&mut self) -> Option<Reply> {
        if !matches!(self.stage, Stage::AwaitingBody(_)) {
            return None;
        }
        let Stage::AwaitingBody(request) = std::mem::replace(&mut self.stage, Stage::Done) else {
            return None;
        };
        self.check_request(request)
    }

    /// Run the request-side layers. Returns the refusal, if there is one.
    fn check_request(&mut self, request: Request) -> Option<Reply> {
        let mut subject = Subject {
            method: request.method.clone(),
            path: request.path.clone(),
            client_ip: request.client_ip.clone(),
            ..Subject::default()
        };
        let check = self.detector.check_request(request);
        subject.principal_id.clone_from(&check.principal_id);
        subject.actor_class.clone_from(&check.actor_class);
        subject.session.clone_from(&check.session);

        for finding in &check.observed {
            self.reporter
                .finding(Phase::Request, &subject, finding, false);
        }
        if let Some(finding) = &check.blocking {
            self.reporter
                .finding(Phase::Request, &subject, finding, true);
            self.stage = Stage::Done;
            return Some(refusal(finding, self.behaviour));
        }
        self.stage = Stage::Forwarded {
            check: Box::new(check),
            subject,
            status: None,
        };
        None
    }

    fn response_headers(&mut self, headers: &HttpHeaders) -> Reply {
        if let Some(refusal) = self.check_pending_request() {
            return refusal;
        }
        let Stage::Forwarded { status, .. } = &mut self.stage else {
            return Reply::ResponseHeaders(HeadersResponse::default());
        };
        *status = Some(
            header(headers, ":status")
                .and_then(|value| value.parse().ok())
                .unwrap_or(0),
        );
        if headers.end_of_stream {
            // No body follows, so there is nothing a decoy could be added to.
            if let Verdict::Refuse(reply) = self.check_response(&[], false, 0) {
                return reply;
            }
        }
        Reply::ResponseHeaders(HeadersResponse::default())
    }

    fn response_body(&mut self, part: &HttpBody) -> Reply {
        let cap = self.behaviour.max_body_bytes;
        let whole = part.end_of_stream && part.body.len() <= cap;
        let seen = &part.body[..part.body.len().min(cap)];
        match self.check_response(seen, whole, part.body.len() as u64) {
            Verdict::Pass => Reply::ResponseBody(BodyResponse::default()),
            Verdict::Refuse(reply) => reply,
            Verdict::Replace(body) => {
                // Envoy refuses a body whose length disagrees with the
                // upstream's content-length, so the header goes with it.
                let mut headers = HeaderMutation::default();
                headers.set_headers = vec![set_header("content-length", &body.len().to_string())];
                let mut mutation = BodyMutation::default();
                mutation.mutation = Some(Mutation::Body(body));
                let mut common = CommonResponse::default();
                common.header_mutation = Some(headers);
                common.body_mutation = Some(mutation);
                let mut response = BodyResponse::default();
                response.response = Some(common);
                Reply::ResponseBody(response)
            }
        }
    }

    /// Run the response-side layers on `body`. A body can only be replaced
    /// when it was seen `whole`.
    fn check_response(&mut self, body: &[u8], whole: bool, received_bytes: u64) -> Verdict {
        let awaiting_response = matches!(
            self.stage,
            Stage::Forwarded {
                status: Some(_),
                ..
            }
        );
        if !awaiting_response {
            return Verdict::Pass;
        }
        let Stage::Forwarded {
            mut check,
            subject,
            status: Some(status),
        } = std::mem::replace(&mut self.stage, Stage::Done)
        else {
            return Verdict::Pass;
        };
        let Some(result) = check.finish_with_size(status, body, received_bytes) else {
            return Verdict::Pass;
        };
        for finding in &result.observed {
            self.reporter
                .finding(Phase::Response, &subject, finding, false);
        }
        if let Some(finding) = &result.blocking {
            self.reporter
                .finding(Phase::Response, &subject, finding, true);
            return Verdict::Refuse(refusal(finding, self.behaviour));
        }
        match result.body {
            Some(replacement) if whole => Verdict::Replace(replacement),
            _ => Verdict::Pass,
        }
    }
}

/// A header's value. Envoy fills `raw_value` or `value` depending on version.
fn value_of(header: &HeaderValue) -> String {
    if header.raw_value.is_empty() {
        header.value.clone()
    } else {
        String::from_utf8_lossy(&header.raw_value).into_owned()
    }
}

fn header(headers: &HttpHeaders, name: &str) -> Option<String> {
    headers
        .headers
        .as_ref()?
        .headers
        .iter()
        .find(|h| h.key.eq_ignore_ascii_case(name))
        .map(value_of)
}

/// Build the detector's view of a request from Envoy's header block.
fn request_from(headers: &HttpHeaders, client_ip_header: &str) -> Request {
    let empty = HeaderMap::default();
    let block = headers.headers.as_ref().unwrap_or(&empty);

    let mut method = String::new();
    let mut target = String::new();
    let mut plain = Vec::with_capacity(block.headers.len());
    for entry in &block.headers {
        let value = value_of(entry);
        match entry.key.as_str() {
            ":method" => method = value,
            ":path" => target = value,
            // The authority is what an HTTP/1.1 client would call Host.
            ":authority" => plain.push(("host".to_string(), value)),
            key if key.starts_with(':') => {}
            key => plain.push((key.to_string(), value)),
        }
    }

    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target.as_str(), None),
    };
    let mut request = Request::new(method, path);
    if let Some(query) = query {
        request.set_query_string(query);
    }
    request.client_ip = find(&plain, client_ip_header)
        .map(|value| value.trim().to_string())
        .or_else(|| {
            // Envoy appends the peer it saw, so the last hop is the one it vouches for.
            find(&plain, "x-forwarded-for")
                .and_then(|value| value.rsplit(',').next())
                .map(|hop| hop.trim().to_string())
        })
        .unwrap_or_default();
    request.headers = plain;
    request
}

fn find<'h>(headers: &'h [(String, String)], name: &str) -> Option<&'h str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// True when `value` can sit inside a quoted header parameter, or stand as a
/// header value, exactly as it is: printable ASCII with no quote, backslash
/// or space. Anything else (CR, LF, other control characters, non-ASCII)
/// could end the parameter or the header early, and a space would split one
/// `acr` value into two.
fn is_header_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
}

/// The `WWW-Authenticate` value for a step-up, per RFC 9470.
///
/// The `acr` values come from the policy. One that is not a clean token is
/// left out, never repaired: a changed value would name a different
/// authentication context. The response body still carries every value,
/// JSON-escaped, and a proof with the wrong `acr` is refused either way.
fn step_up_challenge(step_up: &StepUp) -> String {
    let mut value = format!(
        "Bearer error=\"{STEP_UP_AUTH_ERROR}\", error_description=\"{STEP_UP_AUTH_DESCRIPTION}\", max_age=\"{}\"",
        step_up.max_age_seconds
    );
    let acr_values: Vec<&str> = step_up
        .acr_values
        .iter()
        .map(String::as_str)
        .filter(|acr| is_header_token(acr))
        .collect();
    if !acr_values.is_empty() {
        value.push_str(&format!(", acr_values=\"{}\"", acr_values.join(" ")));
    }
    value
}

/// The body of a step-up response: what the console shows the person and
/// what it needs to retry.
fn step_up_body(step_up: &StepUp) -> Vec<u8> {
    let challenge = step_up
        .challenge
        .as_deref()
        .map_or_else(|| "null".to_string(), quoted);
    let acr_values: Vec<String> = step_up.acr_values.iter().map(|acr| quoted(acr)).collect();
    format!(
        "{{\"error\":\"step_up_required\",\"challenge\":{challenge},\"action\":{},\"max_age\":{},\"acr_values\":[{}]}}",
        quoted(&step_up.action),
        step_up.max_age_seconds,
        acr_values.join(",")
    )
    .into_bytes()
}

fn refusal(finding: &Finding, behaviour: &Behaviour) -> Reply {
    let mut set_headers = vec![set_header("content-type", "application/json")];
    let (code, body): (i32, Vec<u8>) = match (finding.disposition.as_str(), &finding.step_up) {
        ("step_up", Some(step_up)) => {
            set_headers.push(set_header("www-authenticate", &step_up_challenge(step_up)));
            set_headers.push(set_header("cache-control", "no-store"));
            if let Some(id) = step_up
                .challenge
                .as_deref()
                .filter(|id| is_header_token(id))
            {
                set_headers.push(set_header(STEP_UP_CHALLENGE_HEADER, id));
            }
            (401, step_up_body(step_up))
        }
        ("conflict", _) => (409, br#"{"error":"conflict"}"#.to_vec()),
        // A step-up was due, but the ingress says nobody can be asked.
        ("deny", _) if finding.reason == "step_up_unavailable" => {
            set_headers.push(set_header("cache-control", "no-store"));
            (403, STEP_UP_UNAVAILABLE_BODY.to_vec())
        }
        // Everything else, a disposition this version does not know
        // included, is refused.
        _ => (403, br#"{"error":"forbidden"}"#.to_vec()),
    };
    let mut status = HttpStatus::default();
    status.code = code;

    if behaviour.expose_reason {
        set_headers.push(set_header("x-friendorfoe-reason", &finding.reason));
    }
    let mut headers = HeaderMutation::default();
    headers.set_headers = set_headers;

    let mut response = ImmediateResponse::default();
    response.status = Some(status);
    response.headers = Some(headers);
    response.body = body;
    response.details = "friendorfoe".to_string();
    Reply::ImmediateResponse(response)
}

fn set_header(name: &str, value: &str) -> HeaderValueOption {
    let mut header = HeaderValue::default();
    header.key = name.to_string();
    header.raw_value = value.as_bytes().to_vec();
    let mut option = HeaderValueOption::default();
    option.header = Some(header);
    option.set_append_action(HeaderAppendAction::OverwriteIfExistsOrAdd);
    option
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held(step_up: StepUp) -> Finding {
        Finding {
            layer: "step_up".to_string(),
            disposition: "step_up".to_string(),
            reason: "step_up_required".to_string(),
            cwe: None,
            score: 0,
            detail: Vec::new(),
            step_up: Some(step_up),
        }
    }

    fn immediate(reply: Reply) -> ImmediateResponse {
        match reply {
            Reply::ImmediateResponse(response) => response,
            _ => panic!("expected an immediate response"),
        }
    }

    fn header_of(response: &ImmediateResponse, name: &str) -> Option<String> {
        response
            .headers
            .as_ref()?
            .set_headers
            .iter()
            .filter_map(|option| option.header.as_ref())
            .find(|header| header.key == name)
            .map(|header| String::from_utf8_lossy(&header.raw_value).into_owned())
    }

    #[test]
    fn only_clean_tokens_reach_a_header() {
        for clean in [
            "uv",
            "urn:example:uv",
            "https://idp.example/acr/2",
            "a1-b2_c3",
        ] {
            assert!(is_header_token(clean), "{clean}");
        }
        for unsafe_value in [
            "",
            "two words",
            "quo\"te",
            "back\\slash",
            "line\r\nx-injected: 1",
            "nul\0",
            "tab\t",
            "del\u{7f}",
            "n\u{e9}",
            "\u{2028}",
        ] {
            assert!(!is_header_token(unsafe_value), "{unsafe_value:?}");
        }
    }

    #[test]
    fn nothing_from_a_finding_can_add_header_syntax() {
        let response = immediate(refusal(
            &held(StepUp {
                challenge: Some("abc\r\nset-cookie: owned=1".to_string()),
                action: "POST /api/notes\"},\r\n{\"x".to_string(),
                acr_values: vec![
                    "uv\", error=\"none".to_string(),
                    "urn:example:uv".to_string(),
                    "a\r\nwww-authenticate: Basic".to_string(),
                ],
                max_age_seconds: 120,
            }),
            &Behaviour::default(),
        ));
        assert_eq!(response.status.as_ref().map(|s| s.code), Some(401));
        assert_eq!(
            header_of(&response, "www-authenticate").as_deref(),
            Some(
                "Bearer error=\"insufficient_user_authentication\", \
                 error_description=\"A recent verification of the person is required for this action\", \
                 max_age=\"120\", acr_values=\"urn:example:uv\""
            )
        );
        // An id that is not a clean token gets no header at all.
        assert_eq!(header_of(&response, STEP_UP_CHALLENGE_HEADER), None);
        for option in &response.headers.as_ref().unwrap().set_headers {
            let header = option.header.as_ref().unwrap();
            assert!(
                header.raw_value.iter().all(|b| (0x20..0x7f).contains(b)),
                "{}",
                header.key
            );
        }
        // The body keeps everything, escaped, on one line.
        let body = String::from_utf8(response.body).unwrap();
        assert!(!body.contains('\r') && !body.contains('\n'), "{body}");
        assert!(
            body.contains(r#""challenge":"abc\r\nset-cookie: owned=1""#),
            "{body}"
        );
        assert!(
            body.contains(r#""action":"POST /api/notes\"},\r\n{\"x""#),
            "{body}"
        );
    }

    #[test]
    fn a_step_up_without_its_fields_is_refused_like_anything_unknown() {
        let mut finding = held(StepUp {
            challenge: None,
            action: String::new(),
            acr_values: Vec::new(),
            max_age_seconds: 0,
        });
        finding.step_up = None;
        let response = immediate(refusal(&finding, &Behaviour::default()));
        assert_eq!(response.status.as_ref().map(|s| s.code), Some(403));
        assert_eq!(response.body, br#"{"error":"forbidden"}"#);

        finding.disposition = "something_new".to_string();
        let response = immediate(refusal(&finding, &Behaviour::default()));
        assert_eq!(response.status.as_ref().map(|s| s.code), Some(403));
    }
}
