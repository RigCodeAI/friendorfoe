//! The sidecar as Envoy sees it: a gRPC server on a socket.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use envoy_types::pb::envoy::service::ext_proc::v3::{
    external_processor_client::ExternalProcessorClient, ProcessingRequest, ProcessingResponse,
};
use friendorfoe_envoy::processor::Behaviour;
use friendorfoe_envoy::report::{Captured, Reporter};
use friendorfoe_envoy::service::{serve, Shared};
use friendorfoe_facade::{Detector, Mode, Options};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;
use tonic::Streaming;
use tonic_health::pb::{health_client::HealthClient, HealthCheckRequest};

/// A running sidecar. Dropping it shuts the server down.
struct Sidecar {
    channel: Channel,
    report: Captured,
    _stop: oneshot::Sender<()>,
}

async fn start(detector: Detector) -> Sidecar {
    let (reporter, report) = Reporter::memory();
    let shared = Arc::new(Shared {
        detector,
        behaviour: Behaviour::default(),
        reporter,
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(serve(listener, shared, async {
        let _ = stopped.await;
    }));
    let channel = Channel::from_shared(format!("http://{address}"))
        .unwrap()
        .connect()
        .await
        .expect("sidecar accepts connections");
    Sidecar {
        channel,
        report,
        _stop: stop,
    }
}

/// One HTTP exchange from Envoy's side of the stream.
struct Stream {
    send: mpsc::Sender<ProcessingRequest>,
    replies: Streaming<ProcessingResponse>,
}

impl Stream {
    async fn open(sidecar: &Sidecar) -> Self {
        let (send, outbound) = mpsc::channel(4);
        let replies = ExternalProcessorClient::new(sidecar.channel.clone())
            .process(ReceiverStream::new(outbound))
            .await
            .expect("stream opens")
            .into_inner();
        Self { send, replies }
    }

    async fn exchange(&mut self, message: ProcessingRequest) -> ProcessingResponse {
        self.send.send(message).await.unwrap();
        self.replies
            .message()
            .await
            .expect("stream is healthy")
            .expect("a reply arrives")
    }
}

#[tokio::test]
async fn a_whole_exchange_crosses_the_wire() {
    let sidecar = start(fleet(Mode::Enforce)).await;
    let mut stream = Stream::open(&sidecar).await;

    let headers = request_headers("GET", "/api/v1/reports/summary", &[AMBER], true);
    assert!(continues(&stream.exchange(headers).await));
    assert!(continues(
        &stream.exchange(response_headers(200, false)).await
    ));
    let leak = response_body(br#"{"rows":[{"lat":"48.6289"}]}"#, true);
    assert_eq!(refusal_status(&stream.exchange(leak).await), Some(403));
    assert!(sidecar.report.text().contains("sensitive_value_egress"));
}

#[tokio::test]
async fn many_exchanges_run_side_by_side() {
    let sidecar = Arc::new(start(fleet(Mode::Enforce)).await);
    let mut callers = Vec::new();
    for caller in 0..16 {
        let sidecar = Arc::clone(&sidecar);
        callers.push(tokio::spawn(async move {
            let mut stream = Stream::open(&sidecar).await;
            // Each caller is its own session: one that misbehaves is
            // remembered, and must not taint the others.
            let address = format!("192.0.2.{caller}");
            let address = ("x-envoy-external-address", address.as_str());
            let message = if caller % 2 == 0 {
                let path = "/api/v1/units/AMBER-1/position";
                request_headers("GET", path, &[AMBER, address], true)
            } else {
                let target = "/api/v1/search?q=1%27+OR+%271%27%3D%271";
                request_headers("GET", target, &[address], true)
            };
            let reply = stream.exchange(message).await;
            (caller, refusal_status(&reply))
        }));
    }
    for caller in callers {
        let (caller, status) = caller.await.unwrap();
        let expected = if caller % 2 == 0 { None } else { Some(403) };
        assert_eq!(status, expected, "caller {caller}");
    }
}

#[tokio::test]
async fn a_stream_envoy_abandons_frees_its_serialized_route() {
    let detector = detector_for(
        r#"{"policy_name":"serial","serialized_routes":["/api/credits/redeem"]}"#,
        Options::default(),
    );
    let sidecar = start(detector).await;
    let redeem = || request_headers("POST", "/api/credits/redeem", &[], true);

    let mut first = Stream::open(&sidecar).await;
    assert!(continues(&first.exchange(redeem()).await));
    let mut second = Stream::open(&sidecar).await;
    assert_eq!(refusal_status(&second.exchange(redeem()).await), Some(409));

    // The client hangs up before the upstream answers.
    drop(first);
    let mut freed = false;
    for _ in 0..100 {
        let mut retry = Stream::open(&sidecar).await;
        if continues(&retry.exchange(redeem()).await) {
            freed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(freed, "the route stayed held after its stream closed");
}

#[tokio::test]
async fn the_health_service_reports_serving() {
    let sidecar = start(fleet(Mode::Observe)).await;
    let mut health = HealthClient::new(sidecar.channel.clone());
    for service in ["", "envoy.service.ext_proc.v3.ExternalProcessor"] {
        let status = health
            .check(HealthCheckRequest {
                service: service.to_string(),
            })
            .await
            .unwrap_or_else(|e| panic!("health check for {service:?} failed: {e}"))
            .into_inner()
            .status;
        assert_eq!(status, 1, "{service:?} is SERVING");
    }
}
