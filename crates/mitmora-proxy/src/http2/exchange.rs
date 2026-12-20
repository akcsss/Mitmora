//! One request stream of an HTTP/2 client connection, which is one flow.
//!
//! Same hook order as HTTP/1 (see [`crate::http1`]): `request_headers` → request body →
//! `request` → (unless an addon answered) server → `response_headers` → response body →
//! `response`. Bodies above `stream_large_bodies` are relayed while they arrive and the
//! `request`/`response` hook runs once they are through.

use std::sync::Arc;

use bytes::Bytes;
use h2::server::SendResponse;
use h2::{Reason, RecvStream};
use mitmora_model::{ClientConn, FlowError, HttpFlow, Response, ServerConn};
use mitmora_proto::http1::make_error_response;
use mitmora_proto::http2::{request_from_h2, response_to_h2};

use super::announced;
use super::body::{H2Body, H2Sink};
use super::servers::{ResponseBody, Sent, Servers};
use crate::body::{BodyLimits, LiveResponse, PendingBody, Received, RelayError, receive};
use crate::clock::now;
use crate::http1::{Destination, Failure, SERVER_NAME};
use crate::network::{self, ResponseSink};
use crate::server::Context;

fn delivery_failure(e: std::io::Error) -> Failure {
    Failure::silent(
        network::delivery_error(&e).unwrap_or_else(|| "Client disconnected.".to_owned()),
    )
}

/// What the streams of one client connection share.
pub(super) struct Connection {
    pub(super) context: Arc<Context>,
    pub(super) client: ClientConn,
    pub(super) destination: Destination,
    /// The host requests get in reverse mode.
    pub(super) host_header: Option<Bytes>,
    pub(super) servers: Servers,
}

/// Serves one request stream.
pub(super) async fn serve_stream(
    connection: Arc<Connection>,
    request: http::Request<RecvStream>,
    respond: SendResponse<Bytes>,
) {
    let started = now();
    let (parts, body) = request.into_parts();
    let mut request = match request_from_h2(&parts) {
        Ok(request) => request,
        Err(error) => {
            tracing::debug!(%error, "rejected HTTP/2 request");
            let mut respond = respond;
            respond.send_reset(Reason::PROTOCOL_ERROR);
            return;
        }
    };
    // Inside a tunnel the destination is fixed (mitmproxy's transparent mode after CONNECT).
    let destination = &connection.destination;
    (request.host, request.port) = destination.address.clone();
    request.scheme = Bytes::from_static(if destination.server_name.is_some() {
        b"https"
    } else {
        b"http"
    });
    if let Some(host) = &connection.host_header {
        crate::http1::set_host_header(&mut request, host.clone());
    }
    request.timestamp_start = Some(started);
    let server = ServerConn::new(Some(destination.address.clone()));
    let mut flow = HttpFlow::new(connection.client.clone(), server, request, started);
    let mut stream = Stream {
        connection: Arc::clone(&connection),
        respond,
        request_body: H2Body::new(body),
        responded: false,
    };
    if let Err(failure) = stream.exchange(&mut flow).await {
        stream.fail(&mut flow, failure).await;
    }
}

struct Stream {
    connection: Arc<Connection>,
    respond: SendResponse<Bytes>,
    request_body: H2Body,
    /// Whether the response head went out; after that, errors can only reset the stream.
    responded: bool,
}

impl Stream {
    async fn exchange(&mut self, flow: &mut HttpFlow) -> Result<(), Failure> {
        let connection = Arc::clone(&self.connection);
        let (context, addons) = (&connection.context, &connection.context.addons);
        if flow.request.is_method("CONNECT") {
            return Err(Failure::respond(
                501,
                "CONNECT over HTTP/2 is not supported.",
            ));
        }
        addons.request_headers(flow).await;
        Failure::unless_killed(flow)?;
        network::before_forward(flow.network).await?;
        let limits = BodyLimits::new(&context.options);
        let streamed = if flow.response.is_some() {
            // An addon/rule already answered during `request_headers` (e.g. `block_list` or
            // `map_local`); never stream or open an upstream request.
            addons.request(flow).await;
            Failure::unless_killed(flow)?;
            false
        } else {
            match self.receive_request(flow, limits).await? {
                Some(sent) => self.receive_response(flow, sent, limits).await?,
                // An addon answered; a request already sent is abandoned with its server stream.
                None => false,
            }
        };
        flow.live = false;
        addons.response(flow).await;
        Failure::unless_killed(flow)?;
        if !streamed {
            let Some(response) = flow.response.as_ref() else {
                return Err(Failure::respond(502, "An addon removed the response."));
            };
            self.send_response(response, flow.network).await?;
        }
        Ok(())
    }

    /// Reads the request body, runs the `request` hook and sends the request upstream unless
    /// an addon answered it (then `None`). A streamed request is sent while it arrives, before
    /// the hook.
    async fn receive_request(
        &mut self,
        flow: &mut HttpFlow,
        limits: BodyLimits,
    ) -> Result<Option<Sent>, Failure> {
        let connection = Arc::clone(&self.connection);
        let length = announced(&flow.request.headers);
        let received = receive(&mut self.request_body, length, flow.request.stream, limits)
            .await
            .map_err(Failure::from_client_read)?;
        let sent = match received {
            Received::Complete { body, trailers } => {
                flow.request.body = body.into();
                flow.request.trailers = trailers;
                flow.request.timestamp_end = Some(now());
                None
            }
            Received::Streaming(pending) => Some(self.stream_request(flow, pending, limits).await?),
        };
        connection.context.addons.request(flow).await;
        Failure::unless_killed(flow)?;
        if flow.response.is_some() {
            return Ok(None);
        }
        match sent {
            Some(sent) => Ok(Some(sent)),
            None => {
                let server = connection
                    .servers
                    .connect(&connection.context, flow)
                    .await?;
                server.send(&flow.request).await.map(Some)
            }
        }
    }

    async fn stream_request(
        &mut self,
        flow: &mut HttpFlow,
        pending: PendingBody,
        limits: BodyLimits,
    ) -> Result<Sent, Failure> {
        flow.request.stream = true;
        let connection = Arc::clone(&self.connection);
        let server = connection
            .servers
            .connect(&connection.context, flow)
            .await?;
        let (sent, relayed) = server
            .send_streamed(&flow.request, pending, &mut self.request_body, limits)
            .await?;
        flow.request.body = relayed.body;
        flow.request.trailers = relayed.trailers;
        flow.request.timestamp_end = Some(now());
        Ok(sent)
    }

    /// Receives the response into `flow`, streaming its body to the client if it is large.
    /// Returns whether it was streamed.
    async fn receive_response(
        &mut self,
        flow: &mut HttpFlow,
        sent: Sent,
        limits: BodyLimits,
    ) -> Result<bool, Failure> {
        let (mut response, mut body) = sent.response().await?;
        response.timestamp_start = Some(now());
        flow.response = Some(response);
        self.connection.context.addons.response_headers(flow).await;
        Failure::unless_killed(flow)?;
        let connection = Arc::clone(&self.connection);
        let preview = LiveResponse::new(flow, &connection.context.addons);
        let Some(response) = flow.response.as_mut() else {
            return Err(Failure::respond(502, "An addon removed the response."));
        };
        let length = body.announced_length(response);
        let received = receive(
            &mut body,
            length,
            response.stream || preview.is_some(),
            limits,
        )
        .await
        .map_err(|error| {
            Failure::respond(502, format!("Cannot read HTTP response body: {error}"))
        })?;
        let streamed = match received {
            Received::Complete { body, trailers } => {
                response.body = body.into();
                response.trailers = trailers;
                false
            }
            Received::Streaming(pending) => {
                response.stream = true;
                let relayed = self.stream_response(
                    response,
                    pending,
                    &mut body,
                    limits,
                    preview.as_ref(),
                    flow.network,
                );
                let relayed = relayed.await?;
                response.body = relayed.body;
                response.trailers = relayed.trailers;
                true
            }
        };
        response.timestamp_end = Some(now());
        Ok(streamed)
    }

    async fn stream_response(
        &mut self,
        response: &Response,
        pending: PendingBody,
        body: &mut ResponseBody,
        limits: BodyLimits,
        preview: Option<&LiveResponse<'_>>,
        effects: mitmora_model::NetworkEffects,
    ) -> Result<crate::body::Relayed, Failure> {
        let stream = self.send_head(response, false)?;
        let relayed = pending
            .relay_response(
                body,
                &mut ResponseSink::new(H2Sink::new(stream), effects),
                limits,
                preview,
            )
            .await;
        relayed.map_err(|error| match error {
            RelayError::Read(error) => {
                Failure::silent(format!("Server connection failed: {error}"))
            }
            RelayError::Write(e) => delivery_failure(e),
        })
    }

    /// Sends a complete response.
    async fn send_response(
        &mut self,
        response: &Response,
        effects: mitmora_model::NetworkEffects,
    ) -> Result<(), Failure> {
        let body = response.body.to_bytes();
        let end = body.is_empty() && response.trailers.is_none();
        let stream = self.send_head(response, end)?;
        if end {
            return Ok(());
        }
        ResponseSink::new(H2Sink::new(stream), effects)
            .complete(body, response.trailers.as_ref())
            .await
            .map_err(delivery_failure)
    }

    fn send_head(
        &mut self,
        response: &Response,
        end_of_stream: bool,
    ) -> Result<h2::SendStream<Bytes>, Failure> {
        let head =
            response_to_h2(response).map_err(|error| Failure::respond(502, error.to_string()))?;
        let stream = self
            .respond
            .send_response(head, end_of_stream)
            .map_err(|_| Failure::silent("Client disconnected."))?;
        self.responded = true;
        Ok(stream)
    }

    /// Records the failure on the flow, runs the `error` hook and answers the client: with an
    /// error response if none was started, by resetting the stream otherwise.
    async fn fail(&mut self, flow: &mut HttpFlow, failure: Failure) {
        tracing::debug!(url = %flow.request.url(), error = %failure.message, "flow failed");
        flow.error = Some(FlowError {
            msg: failure.message.clone(),
            timestamp: now(),
        });
        flow.live = false;
        self.connection.context.addons.error(flow).await;
        match failure.status {
            Some(status) if !self.responded => {
                let response = make_error_response(status, &failure.message, SERVER_NAME);
                if self
                    .send_response(&response, Default::default())
                    .await
                    .is_err()
                {
                    tracing::debug!("cannot send error response");
                }
            }
            _ => self.respond.send_reset(Reason::INTERNAL_ERROR),
        }
    }
}
