//! The upstream side of a request: connecting, sending the request (buffered or streamed) and
//! receiving the response (buffered or streamed to the client).

use mitmora_model::{HttpFlow, Response};
use mitmora_proto::http1::{
    BodyDecoder, becomes_tunnel, encode_response_head, expected_body_size, parse_response_head,
};

use super::request::Failure;
use super::transfer::{Http1Body, Http1Sink, announced_length};
use super::upstream::Upstream;
use super::{Delivery, Destination, Session, reusable};
use crate::body::{
    BodyLimits, LiveResponse, PendingBody, ReadError, Received, RelayError, is_replaced, receive,
};
use crate::clock::now;
use crate::network::ResponseSink;

/// Why a round trip to the upstream server failed.
pub(super) enum RoundTripError {
    /// The (reused) connection was closed before any response byte arrived; retrying on a fresh
    /// connection is safe.
    Stale(String),
    /// Any other failure.
    Failed(Failure),
}

impl From<Failure> for RoundTripError {
    fn from(failure: Failure) -> Self {
        Self::Failed(failure)
    }
}

impl From<RoundTripError> for Failure {
    fn from(error: RoundTripError) -> Self {
        match error {
            RoundTripError::Stale(message) => Failure::respond(502, message),
            RoundTripError::Failed(failure) => failure,
        }
    }
}

fn bad_gateway(message: String) -> RoundTripError {
    RoundTripError::Failed(Failure::respond(502, message))
}

impl Session {
    /// Sends the buffered request upstream and receives the response into `flow`. A reused
    /// connection that turns out to be closed is replaced once.
    pub(super) async fn forward(&mut self, flow: &mut HttpFlow) -> Result<Delivery, Failure> {
        let reused = self.connect_upstream(flow).await?;
        match self.round_trip(flow).await {
            // RFC 9110 §9.2.2: a proxy must not automatically retry a non-idempotent request,
            // since the lost connection may have carried it to the server already.
            Err(RoundTripError::Stale(message))
                if reused && is_idempotent(&flow.request.method) =>
            {
                tracing::debug!(%message, "reused server connection was closed, reconnecting");
                self.upstream = None;
                self.connect_upstream(flow).await?;
                self.round_trip(flow).await.map_err(Failure::from)
            }
            result => result.map_err(Failure::from),
        }
    }

    /// Sends the request head upstream and relays the body, read with the client's framing
    /// `decoder`, while the client sends it.
    pub(super) async fn stream_request(
        &mut self,
        flow: &mut HttpFlow,
        pending: PendingBody,
        decoder: &mut BodyDecoder,
    ) -> Result<(), Failure> {
        let limits = BodyLimits::new(&self.context.options);
        flow.request.stream = true;
        // The client's framing (`size`, `decoder`) reads the body; the head sent upstream,
        // possibly rewritten by addons, frames what the server gets.
        let outbound = expected_body_size(&flow.request, None)
            .map_err(|error| Failure::respond(502, format!("Cannot frame request: {error}")))?;
        self.connect_upstream(flow).await?;
        let upstream = connected(&mut self.upstream).map_err(Failure::from)?;
        let server_failed =
            |error| Failure::respond(502, format!("Server connection failed: {error}"));
        upstream
            .send_head(&flow.request)
            .await
            .map_err(server_failed)?;
        let mut source = Http1Body {
            conn: &mut self.client,
            decoder,
            streaming: true,
        };
        let mut sink = Http1Sink {
            conn: &mut upstream.conn,
            size: outbound,
        };
        let relayed = pending.relay(&mut source, &mut sink, limits).await;
        flow.request.body = relayed.body;
        flow.request.trailers = relayed.trailers;
        flow.request.timestamp_end = Some(now());
        match relayed.interrupted {
            None => Ok(()),
            Some(RelayError::Read(error)) => Err(Failure::from_client_read(error)),
            Some(RelayError::Write(error)) => Err(server_failed(error)),
        }
    }

    /// Makes sure an upstream connection to the request's destination exists; returns whether
    /// it was reused.
    async fn connect_upstream(&mut self, flow: &mut HttpFlow) -> Result<bool, Failure> {
        if self.virtual_target.is_some() {
            return Err(super::virtual_host_only());
        }
        let destination = Destination::for_request(&flow.request, self.tunnel.as_ref())?;
        // Servers close connections that stay unused. Noticing it before sending keeps requests
        // that must not be sent twice from failing.
        if let Some(upstream) = &mut self.upstream
            && !upstream.conn.is_idle().await
        {
            tracing::debug!("the server closed its connection, reconnecting");
            self.upstream = None;
        }
        if let Some(upstream) = &self.upstream
            && destination.is_served_by(upstream)
        {
            flow.server_conn = upstream.info.clone();
            return Ok(true);
        }
        let bad_gateway = |message| Failure::respond(502, message);
        let tcp = match self.upstream.take() {
            // The tunnel's connection, opened before TLS with the target server was started.
            Some(upstream)
                if !upstream.target_tls
                    && upstream.forwarding.is_none()
                    && upstream.info.address.as_ref() == Some(&destination.address) =>
            {
                upstream
            }
            _ => {
                let opening = async {
                    let (route, address) = (&self.route, &destination.address);
                    match destination.server_name {
                        None => route.plain_http(&self.context, address).await,
                        Some(_) => route.tunnel(&self.context, address).await,
                    }
                };
                self.client
                    .while_open(opening)
                    .await
                    .ok_or_else(Failure::client_gone)?
                    .map_err(bad_gateway)?
            }
        };
        let upstream = match destination.server_name {
            None => tcp,
            Some(server_name) => {
                let config = self.context.upstream_tls.offering(false);
                self.client
                    .while_open(tcp.start_tls(config, server_name))
                    .await
                    .ok_or_else(Failure::client_gone)?
                    .map_err(bad_gateway)?
            }
        };
        flow.server_conn = upstream.info.clone();
        self.upstream = Some(upstream);
        Ok(false)
    }

    async fn round_trip(&mut self, flow: &mut HttpFlow) -> Result<Delivery, RoundTripError> {
        let upstream = connected(&mut self.upstream)?;
        self.client
            .while_open(upstream.send_request(&flow.request))
            .await
            .ok_or_else(Failure::client_gone)?
            .map_err(|error| RoundTripError::Stale(format!("Server connection failed: {error}")))?;
        self.receive_response(flow).await
    }

    /// Reads the response head, runs `response_headers` and receives the body: buffered into
    /// the flow, or streamed to the client. Ends as soon as the client leaves.
    pub(super) async fn receive_response(
        &mut self,
        flow: &mut HttpFlow,
    ) -> Result<Delivery, RoundTripError> {
        let mut response = self.read_final_head().await?;
        // Lock inbound body framing to the wire headers the server actually sent, before any
        // `response_headers` addon/rule can rewrite `Content-Length` or `Transfer-Encoding`.
        let inbound = expected_body_size(&flow.request, Some(&response))
            .map_err(|error| bad_gateway(format!("Cannot parse HTTP response: {error}")))?;
        response.timestamp_start = Some(now());
        flow.response = Some(response);
        self.context.addons.response_headers(flow).await;
        Failure::unless_killed(flow)?;
        let preview = LiveResponse::new(flow, &self.context.addons);
        let Some(response) = flow.response.as_mut() else {
            return Err(bad_gateway("An addon removed the response.".to_owned()));
        };
        if becomes_tunnel(&flow.request, response) {
            return Ok(Delivery::Tunnel);
        }
        if is_replaced(response, inbound) {
            // The server's body stays unread, so its connection cannot be used again.
            self.upstream = None;
            response.timestamp_end = Some(now());
            return Ok(Delivery::Buffered);
        }
        let limits = BodyLimits::new(&self.context.options);
        let upstream = connected(&mut self.upstream)?;
        let mut decoder = BodyDecoder::new(inbound);
        let mut source = Http1Body {
            conn: &mut upstream.conn,
            decoder: &mut decoder,
            streaming: false,
        };
        let receiving = receive(
            &mut source,
            announced_length(inbound),
            response.stream || preview.is_some(),
            limits,
        );
        let received = self
            .client
            .while_open(receiving)
            .await
            .ok_or_else(Failure::client_gone)?
            .map_err(|error| match error {
                ReadError::TooLarge => {
                    bad_gateway("Response body exceeds the body_size_limit option.".to_owned())
                }
                other => bad_gateway(format!("Cannot read HTTP response body: {other}")),
            })?;
        let delivery = match received {
            Received::Complete { body, trailers } => {
                response.body = body.into();
                response.trailers = trailers;
                Delivery::Buffered
            }
            Received::Streaming(pending) => {
                response.stream = true;
                // The client gets the framing of the head it is sent, which addons may have
                // rewritten, not the server's.
                let outbound = expected_body_size(&flow.request, Some(response))
                    .map_err(|error| bad_gateway(format!("Cannot frame response: {error}")))?;
                let mut head = Vec::new();
                encode_response_head(response, &mut head);
                self.client
                    .write(&head)
                    .await
                    .map_err(|error| Failure::from_delivery(&error))?;
                let client = Http1Sink {
                    conn: &mut self.client,
                    size: outbound,
                };
                source.streaming = true;
                let relayed = pending
                    .relay_response(
                        &mut source,
                        &mut ResponseSink::new(client, flow.network),
                        limits,
                        preview.as_ref(),
                    )
                    .await;
                response.body = relayed.body;
                response.trailers = relayed.trailers;
                if let Some(error) = relayed.interrupted {
                    return Err(Failure::from_response_relay(error).into());
                }
                Delivery::Streamed {
                    keep_alive: reusable(&flow.request, response, outbound),
                }
            }
        };
        response.timestamp_end = Some(now());
        if !reusable(&flow.request, response, inbound) {
            self.upstream = None;
        }
        Ok(delivery)
    }

    /// Reads the final response head, forwarding interim (1xx other than 101) responses to the
    /// client as RFC 9110 §15.2 requires of proxies.
    async fn read_final_head(&mut self) -> Result<Response, RoundTripError> {
        let upstream = connected(&mut self.upstream)?;
        // Once an interim response reached the client the request has been processed: a later
        // close is a failure, never a stale connection to retry.
        let mut interim_forwarded = false;
        loop {
            let head = match self
                .client
                .while_open(upstream.conn.read_head())
                .await
                .ok_or_else(Failure::client_gone)?
            {
                Ok(Some(head)) => head,
                Ok(None) if interim_forwarded => {
                    return Err(bad_gateway("Server closed connection.".to_owned()));
                }
                Ok(None) => {
                    return Err(RoundTripError::Stale(
                        "Server closed connection.".to_owned(),
                    ));
                }
                Err(ReadError::Io(error)) if upstream.conn.buf.is_empty() && !interim_forwarded => {
                    return Err(RoundTripError::Stale(format!(
                        "Server connection failed: {error}"
                    )));
                }
                Err(error) => {
                    return Err(bad_gateway(format!("Cannot parse HTTP response: {error}")));
                }
            };
            let response = parse_response_head(&head)
                .map_err(|error| bad_gateway(format!("Cannot parse HTTP response: {error}")))?;
            if !(100..200).contains(&response.status_code) || response.status_code == 101 {
                return Ok(response);
            }
            let forwarded = async {
                self.client.write(&head).await?;
                self.client.flush().await
            };
            forwarded.await.map_err(|_| Failure::client_gone())?;
            interim_forwarded = true;
        }
    }
}

/// Whether `method` is idempotent (RFC 9110 §9.2.2), so a request lost on a stale reused
/// connection may be sent again. Unknown methods are treated as non-idempotent.
pub(super) fn is_idempotent(method: &[u8]) -> bool {
    matches!(
        method,
        b"GET" | b"HEAD" | b"OPTIONS" | b"TRACE" | b"PUT" | b"DELETE"
    )
}

/// The upstream connection, which exists once `connect_upstream` succeeded.
fn connected(upstream: &mut Option<Upstream>) -> Result<&mut Upstream, RoundTripError> {
    upstream
        .as_mut()
        .ok_or_else(|| bad_gateway("No server connection.".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::is_idempotent;

    #[test]
    fn only_idempotent_methods_may_be_retried_on_stale_connections() {
        for method in ["GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"] {
            assert!(is_idempotent(method.as_bytes()), "{method}");
        }
        for method in ["POST", "PATCH", "CONNECT", "get", "PROPFIND", ""] {
            assert!(!is_idempotent(method.as_bytes()), "{method}");
        }
    }
}
