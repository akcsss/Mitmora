//! The server side of an HTTP/2 client connection.
//!
//! Behaviour ported from mitmproxy `proxy/layers/http/__init__.py` (`HttpLayer.get_connection`,
//! `register_connection`) and `_http1.py` (`Http1Client`), v12.2.3, MIT. The first request
//! opens a connection offering `h2` and `http/1.1` (or takes the one `upstream_cert` opened).
//! If the server picks `h2`, every stream of the client connection shares that connection;
//! otherwise each request gets a new HTTP/1.1 connection, used once, so no request waits for
//! another. A request an addon sent elsewhere (map remote) gets its own HTTP/1.1 connection,
//! used once.
//!
//! A server that closes its HTTP/2 connection (GOAWAY) still answers the streams it accepted;
//! new requests go to a new connection meanwhile.

use std::io;

use bytes::Bytes;
use h2::Reason;
use h2::client::{ResponseFuture, SendRequest};
use mitmora_model::{HttpFlow, Request, Response, ServerConn};
use mitmora_proto::http1::{BodyDecoder, BodySize, expected_body_size, parse_response_head};
use mitmora_proto::http2::{ALPN_H2, downgrade_request, request_to_h2, response_from_h2};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::body::{H2Body, H2Sink, stream_error};
use super::{announced, client_builder};
use crate::body::{BodyLimits, BodySink, BodySource, PendingBody, Piece, ReadError, Relayed};
use crate::http1::{Destination, Failure, Http1Body, Http1Sink, Upstream};
use crate::route::Route;
use crate::server::Context;
use crate::stream::Prefixed;

/// Server connections for the streams of one client connection.
pub(super) struct Servers {
    destination: Destination,
    route: Route,
    state: Mutex<State>,
}

struct State {
    protocol: Protocol,
    /// Connections the server is closing, kept for the streams still open on them.
    retired: Vec<AbortOnDrop>,
    /// When the last attempt to connect failed, and why.
    failure: Option<(Instant, Failure)>,
}

/// What the server speaks, with the connection for it.
enum Protocol {
    /// No server connection yet, except the one opened for `upstream_cert`.
    Unknown(Option<Upstream>),
    /// The server speaks HTTP/2; `driver` runs the connection.
    Http2 {
        sender: SendRequest<Bytes>,
        info: ServerConn,
        driver: AbortOnDrop,
    },
    /// The server speaks HTTP/1.
    Http1,
}

/// A connection ready for one request.
pub(super) enum Server {
    Http2(SendRequest<Bytes>),
    Http1(Box<Upstream>),
}

/// A request sent to the server, waiting for the response.
pub(super) enum Sent {
    Http2(ResponseFuture),
    Http1(Box<Upstream>),
}

/// Why a request did not get a response.
pub(super) enum SendError {
    /// The server did not process the request, so it can be sent again on a new connection
    /// (RFC 9113 §8.7).
    Unprocessed(Failure),
    /// Any other failure.
    Failed(Failure),
}

impl From<Failure> for SendError {
    fn from(failure: Failure) -> Self {
        Self::Failed(failure)
    }
}

impl From<SendError> for Failure {
    fn from(error: SendError) -> Self {
        match error {
            SendError::Unprocessed(failure) | SendError::Failed(failure) => failure,
        }
    }
}

impl From<io::Error> for SendError {
    fn from(error: io::Error) -> Self {
        let failure = server_failed(&error);
        // Streams the server had accepted before a GOAWAY do not fail with it.
        let unprocessed = error
            .get_ref()
            .and_then(|error| error.downcast_ref::<h2::Error>())
            .is_some_and(|error| {
                error.is_remote()
                    && (error.is_go_away() || error.reason() == Some(Reason::REFUSED_STREAM))
            });
        if unprocessed {
            Self::Unprocessed(failure)
        } else {
            Self::Failed(failure)
        }
    }
}

/// The body of a response, still to be read from the server.
pub(super) struct ResponseBody {
    source: BodyFrom,
    /// The framing the server announced; for HTTP/2 only the length counts.
    size: BodySize,
}

enum BodyFrom {
    Http2(H2Body),
    Http1 {
        upstream: Box<Upstream>,
        decoder: BodyDecoder,
    },
}

impl Servers {
    pub(super) fn new(
        destination: Destination,
        route: Route,
        preconnected: Option<Upstream>,
    ) -> Self {
        Self {
            destination,
            route,
            state: Mutex::new(State {
                protocol: Protocol::Unknown(preconnected),
                retired: Vec::new(),
                failure: None,
            }),
        }
    }

    /// A connection for the request of `flow`, recorded as its server connection.
    pub(super) async fn connect(
        &self,
        context: &Context,
        flow: &mut HttpFlow,
    ) -> Result<Server, Failure> {
        let destination = Destination::for_request(&flow.request, Some(&self.destination))?;
        if destination != self.destination {
            let upstream = open(context, &self.route, &destination, None, false).await?;
            flow.server_conn = upstream.info.clone();
            return Ok(Server::Http1(Box::new(upstream)));
        }
        let asked = Instant::now();
        // Other streams wait until the protocol of the server is known.
        let mut state = self.state.lock().await;
        if let Some((at, failure)) = &state.failure
            && *at > asked
        {
            // The attempt this stream was waiting for; trying again could take as long.
            return Err(failure.clone());
        }
        match &state.protocol {
            // Fails once the connection is closed or closing.
            Protocol::Http2 { sender, info, .. } => {
                if let Ok(sender) = sender.clone().ready().await {
                    flow.server_conn = info.clone();
                    return Ok(Server::Http2(sender));
                }
            }
            Protocol::Http1 => {
                drop(state);
                let upstream = open(context, &self.route, &self.destination, None, false).await?;
                flow.server_conn = upstream.info.clone();
                return Ok(Server::Http1(Box::new(upstream)));
            }
            Protocol::Unknown(_) => {}
        }
        let connected = self.reconnect(context, &mut state, flow).await;
        if let Err(failure) = &connected {
            state.failure = Some((Instant::now(), failure.clone()));
        }
        connected
    }

    /// Opens a connection and finds out what the server speaks.
    async fn reconnect(
        &self,
        context: &Context,
        state: &mut State,
        flow: &mut HttpFlow,
    ) -> Result<Server, Failure> {
        let preconnected = match std::mem::replace(&mut state.protocol, Protocol::Unknown(None)) {
            Protocol::Unknown(upstream) => upstream,
            Protocol::Http2 { driver, .. } => {
                state.retired.retain(|driver| !driver.0.is_finished());
                state.retired.push(driver);
                None
            }
            Protocol::Http1 => None,
        };
        let upstream = open(
            context,
            &self.route,
            &self.destination,
            preconnected,
            context.options.http2,
        )
        .await?;
        flow.server_conn = upstream.info.clone();
        let alpn = upstream
            .info
            .tls
            .as_ref()
            .and_then(|tls| tls.alpn.as_deref());
        if alpn != Some(ALPN_H2) {
            state.protocol = Protocol::Http1;
            return Ok(Server::Http1(Box::new(upstream)));
        }
        let (stream, pending) = upstream.conn.into_parts();
        let (sender, connection) = client_builder()
            .handshake(Prefixed::new(pending, stream))
            .await
            .map_err(|error| server_failed(&stream_error(error)))?;
        let driver = tokio::spawn(async move {
            if let Err(error) = connection.await {
                tracing::debug!(%error, "HTTP/2 server connection failed");
            }
        });
        state.protocol = Protocol::Http2 {
            sender: sender.clone(),
            info: upstream.info,
            driver: AbortOnDrop(driver),
        };
        Ok(Server::Http2(sender))
    }
}

/// A connection to `destination`: `preconnected` (with TLS started if it is still plain TCP)
/// or a new one.
async fn open(
    context: &Context,
    route: &Route,
    destination: &Destination,
    preconnected: Option<Upstream>,
    offer_h2: bool,
) -> Result<Upstream, Failure> {
    let bad_gateway = |message| Failure::respond(502, message);
    let upstream = match (preconnected, &destination.server_name) {
        (Some(upstream), _) => upstream,
        (None, None) => route
            .plain_http(context, &destination.address)
            .await
            .map_err(bad_gateway)?,
        (None, Some(_)) => route
            .tunnel(context, &destination.address)
            .await
            .map_err(bad_gateway)?,
    };
    match &destination.server_name {
        None => Ok(upstream),
        Some(_) if upstream.target_tls => Ok(upstream),
        Some(name) => upstream
            .start_tls(context.upstream_tls.offering(offer_h2), name.clone())
            .await
            .map_err(bad_gateway),
    }
}

impl Server {
    /// Sends a complete request.
    pub(super) async fn send(self, request: &Request) -> Result<Sent, SendError> {
        match self {
            Self::Http2(sender) => {
                let body = request.body.to_bytes();
                let end = body.is_empty() && request.trailers.is_none();
                let (response, stream) = send_head(sender, request, end).await?;
                if !end {
                    let mut sink = H2Sink::new(stream);
                    let sent = async {
                        if !body.is_empty() {
                            sink.send_data(body).await?;
                        }
                        sink.finish(request.trailers.as_ref()).await
                    };
                    sent.await?;
                }
                Ok(Sent::Http2(response))
            }
            Self::Http1(mut upstream) => {
                let request = downgrade_request(request, Some(request.body.size()));
                upstream.send_request(&request).await?;
                Ok(Sent::Http1(upstream))
            }
        }
    }

    /// Sends the request head and relays the body while the client sends it. The body is
    /// returned as far as it was passed on, also if that ended early.
    pub(super) async fn send_streamed(
        self,
        request: &Request,
        pending: PendingBody,
        source: &mut impl BodySource,
        limits: BodyLimits,
    ) -> Result<(Sent, Relayed), Failure> {
        match self {
            Self::Http2(sender) => {
                let (response, stream) = send_head(sender, request, false).await?;
                let mut sink = H2Sink::new(stream);
                let relayed = pending.relay(source, &mut sink, limits).await;
                Ok((Sent::Http2(response), relayed))
            }
            Self::Http1(mut upstream) => {
                let request = downgrade_request(request, announced(&request.headers));
                let size = expected_body_size(&request, None).unwrap_or(BodySize::Chunked);
                let sent = async {
                    upstream.send_head(&request).await?;
                    upstream.conn.flush().await
                };
                sent.await.map_err(|error| server_failed(&error))?;
                let mut sink = Http1Sink {
                    conn: &mut upstream.conn,
                    size,
                };
                let relayed = pending.relay(source, &mut sink, limits).await;
                Ok((Sent::Http1(upstream), relayed))
            }
        }
    }
}

async fn send_head(
    sender: SendRequest<Bytes>,
    request: &Request,
    end_of_stream: bool,
) -> Result<(ResponseFuture, h2::SendStream<Bytes>), SendError> {
    let outbound = crate::http1::sanitize_outbound_request(request, None);
    let head =
        request_to_h2(&outbound).map_err(|error| Failure::respond(502, error.to_string()))?;
    // Whatever stops the request from getting its stream, the server has not seen it.
    let unsent = |error| SendError::Unprocessed(server_failed(&stream_error(error)));
    let mut sender = sender.ready().await.map_err(unsent)?;
    sender.send_request(head, end_of_stream).map_err(unsent)
}

impl Sent {
    /// Waits for the final head of the response to `request`. Interim (1xx) responses are not
    /// passed on.
    pub(super) async fn response(
        self,
        request: &Request,
    ) -> Result<(Response, ResponseBody), SendError> {
        let framing = |response: &Response| {
            expected_body_size(request, Some(response)).map_err(|error| {
                Failure::respond(502, format!("Cannot parse HTTP response: {error}"))
            })
        };
        match self {
            Self::Http2(response) => {
                let (parts, body) = response.await.map_err(stream_error)?.into_parts();
                let response = response_from_h2(&parts);
                let body = ResponseBody {
                    size: framing(&response)?,
                    source: BodyFrom::Http2(H2Body::new(body)),
                };
                Ok((response, body))
            }
            Self::Http1(mut upstream) => {
                let response = read_final_head(&mut upstream).await?;
                let size = framing(&response)?;
                let decoder = BodyDecoder::new(size);
                let source = BodyFrom::Http1 { upstream, decoder };
                Ok((response, ResponseBody { source, size }))
            }
        }
    }
}

async fn read_final_head(upstream: &mut Upstream) -> Result<Response, Failure> {
    let unparsable = |error: &dyn std::fmt::Display| {
        Failure::respond(502, format!("Cannot parse HTTP response: {error}"))
    };
    loop {
        let head = match upstream.conn.read_head().await {
            Ok(Some(head)) => head,
            Ok(None) => return Err(Failure::respond(502, "Server closed connection.")),
            Err(ReadError::Io(error)) => return Err(server_failed(&error)),
            Err(error) => return Err(unparsable(&error)),
        };
        let response = parse_response_head(&head).map_err(|error| unparsable(&error))?;
        match response.status_code {
            101 => {
                let message = "Server switched protocols, which HTTP/2 cannot carry.";
                return Err(Failure::respond(502, message));
            }
            100..=199 => {}
            _ => return Ok(response),
        }
    }
}

impl ResponseBody {
    /// The framing the server announced. Responses to HEAD, 204 and 304 have no body, whatever
    /// length they name.
    pub(super) fn size(&self) -> BodySize {
        self.size
    }
}

impl BodySource for ResponseBody {
    async fn next_piece(&mut self) -> Result<Piece, ReadError> {
        match &mut self.source {
            BodyFrom::Http2(body) => body.next_piece().await,
            BodyFrom::Http1 { upstream, decoder } => {
                let mut body = Http1Body {
                    conn: &mut upstream.conn,
                    decoder,
                    streaming: false,
                };
                body.next_piece().await
            }
        }
    }
}

pub(super) fn server_failed(error: &io::Error) -> Failure {
    Failure::respond(502, format!("Server connection failed: {error}"))
}

/// Stops the task when dropped, so a server connection ends with its client connection.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}
