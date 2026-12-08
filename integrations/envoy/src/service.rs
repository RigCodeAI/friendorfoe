//! The gRPC service Envoy connects to.

use std::future::Future;
use std::sync::Arc;

use envoy_types::pb::envoy::service::ext_proc::v3::{
    external_processor_server::{ExternalProcessor, ExternalProcessorServer},
    ProcessingRequest, ProcessingResponse,
};
use friendorfoe_facade::Detector;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::{Request, Response, Status, Streaming};

use crate::processor::{Behaviour, Exchange};
use crate::report::Reporter;

/// Largest message accepted from Envoy. A buffered body arrives in one
/// message, so this bounds the body Envoy may be configured to buffer.
const MAX_MESSAGE_BYTES: usize = 32 * 1024 * 1024;

/// What every request stream shares.
pub struct Shared {
    pub detector: Detector,
    pub behaviour: Behaviour,
    pub reporter: Reporter,
}

/// The external processor: one [`Exchange`] per stream.
pub struct Processor {
    shared: Arc<Shared>,
}

impl Processor {
    pub fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }
}

#[tonic::async_trait]
impl ExternalProcessor for Processor {
    type ProcessStream = ReceiverStream<Result<ProcessingResponse, Status>>;

    async fn process(
        &self,
        request: Request<Streaming<ProcessingRequest>>,
    ) -> Result<Response<Self::ProcessStream>, Status> {
        let mut inbound = request.into_inner();
        let shared = Arc::clone(&self.shared);
        let (replies, outbound) = mpsc::channel(4);

        tokio::spawn(async move {
            let mut exchange = Exchange::new(&shared.detector, &shared.behaviour, &shared.reporter);
            // An error here is Envoy going away; either way the exchange is over.
            while let Ok(Some(message)) = inbound.message().await {
                if let Some(reply) = exchange.handle(message) {
                    if replies.send(Ok(reply)).await.is_err() {
                        break;
                    }
                }
            }
            exchange.close();
        });

        Ok(Response::new(ReceiverStream::new(outbound)))
    }
}

/// Serve the processor and a gRPC health service on `listener` until
/// `shutdown` completes.
pub async fn serve(
    listener: TcpListener,
    shared: Arc<Shared>,
    shutdown: impl Future<Output = ()>,
) -> Result<(), tonic::transport::Error> {
    let (health, health_service) = tonic_health::server::health_reporter();
    health
        .set_serving::<ExternalProcessorServer<Processor>>()
        .await;

    let processor = ExternalProcessorServer::new(Processor::new(shared))
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES);

    tonic::transport::Server::builder()
        .add_service(health_service)
        .add_service(processor)
        .serve_with_incoming_shutdown(TcpListenerStream::new(listener), shutdown)
        .await
}
