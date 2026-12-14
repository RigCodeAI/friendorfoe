//! A bounded, non-streaming HTTP app. Run one detector per application.
use axum::{
    body::{to_bytes, Body},
    extract::{ConnectInfo, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::get,
    Router,
};
use friendorfoe_facade::{seal_policy, Detector, Finding, Mode, Options, Request as Input};
use std::net::SocketAddr;

const LIMIT: usize = 1024 * 1024;
const POLICY: &str = r#"{"policy_name":"inventory","canary_markers":["SAMPLE-DECOY"]}"#;

fn report(stage: &str, findings: &[Finding]) {
    for finding in findings {
        eprintln!("{stage} observe {}", finding.reason);
    }
}

// This app has no login service. Refuse holds rather than pretending to approve.
fn refusal(finding: &Finding) -> StatusCode {
    eprintln!("enforce {}", finding.reason);
    if finding.disposition == "conflict" {
        StatusCode::CONFLICT
    } else {
        StatusCode::FORBIDDEN
    }
}

async fn inspect(
    State(detector): State<Detector>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let (mut parts, body) = req.into_parts();
    // Direct connections only. Never let a caller assert a certificate.
    for name in ["x-client-cert", "x-principal-cert", "x-client-class"] {
        parts.headers.remove(name);
    }
    if parts.headers.contains_key(header::CONTENT_ENCODING) {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let mut input = Input::new(parts.method.as_str(), parts.uri.path());
    input.set_query_string(parts.uri.query().unwrap_or_default());
    input.client_ip = peer.ip().to_string();
    for (name, value) in &parts.headers {
        let value = value.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
        input.headers.push((name.to_string(), value.to_owned()));
    }
    let bytes = to_bytes(body, LIMIT)
        .await
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    input.body = bytes.to_vec();
    let check = detector.check_request(input);
    report("request", &check.observed);
    if let Some(hit) = &check.blocking {
        return Err(refusal(hit));
    }

    // Dropping the check on cancellation also releases a serialized route.
    let upstream = next
        .run(Request::from_parts(parts, Body::from(bytes)))
        .await;
    let (mut parts, body) = upstream.into_parts();
    if parts.headers.contains_key(header::CONTENT_ENCODING) {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let bytes = to_bytes(body, LIMIT)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let result = check.check_response(parts.status.as_u16(), &bytes);
    report("response", &result.observed);
    if let Some(hit) = &result.blocking {
        return Err(refusal(hit));
    }
    let body = if let Some(replacement) = result.body {
        for name in [
            "content-length",
            "etag",
            "last-modified",
            "content-md5",
            "digest",
            "content-digest",
        ] {
            parts.headers.remove(name);
        }
        parts.headers.insert(
            header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("private, no-store"),
        );
        Body::from(replacement)
    } else {
        Body::from(bytes)
    };
    Ok(Response::from_parts(parts, body))
}

fn app(mode: Mode) -> Result<Router, friendorfoe_facade::Error> {
    let sealed = seal_policy(POLICY, None)?;
    let detector = Detector::from_policy_json(
        &sealed,
        Options {
            mode,
            ..Default::default()
        },
    )?;
    Ok(Router::new()
        .route(
            "/items",
            get(|| async { "inventory" }).post(|data: String| async move { data }),
        )
        .route("/private", get(|| async { "SAMPLE-DECOY" }))
        .layer(middleware::from_fn_with_state(detector, inspect)))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mode = match std::env::var("FRIENDORFOE_MODE").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("observe") => Mode::Observe,
        Ok("enforce") => Mode::Enforce,
        _ => return Err("FRIENDORFOE_MODE must be observe or enforce".into()),
    };
    let router = app(mode)?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    eprintln!("Listening on {} in {mode:?} mode", listener.local_addr()?);
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt;

    async fn send(app: &Router, path: &str, ip: u8, data: Option<&str>) -> (StatusCode, String) {
        let peer = SocketAddr::from(([192, 0, 2, ip], 1234));
        let req = Request::builder()
            .uri(path)
            .extension(ConnectInfo(peer))
            .method(if data.is_some() { "POST" } else { "GET" })
            .header("x-client-cert", "ignored")
            .body(Body::from(data.unwrap_or_default().to_owned()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), LIMIT).await.unwrap();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn observed_traffic_flows_and_enforcement_is_scoped() {
        let observe = app(Mode::Observe).unwrap();
        let enforce = app(Mode::Enforce).unwrap();
        let marker = "/items?q=SAMPLE-DECOY";
        assert_eq!(send(&observe, marker, 1, None).await.0, StatusCode::OK);
        assert_eq!(send(&observe, "/private", 1, None).await.1, "SAMPLE-DECOY");
        assert_eq!(
            send(&enforce, marker, 1, None).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(&enforce, "/items", 1, None).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(&enforce, "/items", 2, Some("untouched")).await.1,
            "untouched"
        );
        let blocked = send(&enforce, "/private", 3, None).await;
        assert_eq!(blocked.0, StatusCode::FORBIDDEN);
        assert!(!blocked.1.contains("SAMPLE-DECOY"));
    }

    #[tokio::test]
    async fn oversized_request_is_never_forwarded() {
        let router = app(Mode::Observe).unwrap();
        assert_eq!(
            send(&router, "/items", 1, Some(&"x".repeat(LIMIT + 1)))
                .await
                .0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }
}
