//! HTTP/2 between client and proxy, one flow per request stream (FR-PROTO-003).
//!
//! Behaviour ported from mitmproxy `proxy/layers/http/_http2.py` (`Http2Server`,
//! `Http2Client`) and `proxy/layers/http/__init__.py` (`HttpLayer`), v12.2.3, MIT.
//!
//! An intercepted TLS connection that negotiated `h2` is served here: the client connection
//! runs an `h2` server and every request stream is a flow served in its own task
//! ([`exchange`]). Upstream, the streams share one HTTP/2 connection when the server
//! negotiates `h2`, and each request gets its own HTTP/1.1 connection otherwise
//! ([`servers`]). Bodies go through [`crate::body`], so `body_size_limit` and
//! `stream_large_bodies` work as for HTTP/1.
//!
//! Not supported yet: cleartext HTTP/2 (prior knowledge or `h2c` upgrade), extended CONNECT
//! (WebSocket over HTTP/2; it is not offered, so clients open HTTP/1.1 connections for
//! WebSockets), server push (disabled towards servers) and passing on interim 1xx responses.

mod body;
mod exchange;
mod servers;

use std::sync::Arc;

use bytes::Bytes;

use mitmora_model::{ClientConn, Headers};
use tokio::task::JoinSet;

use self::exchange::{Connection, serve_stream};
use self::servers::Servers;
use crate::closing::Closing;
use crate::http1::{Destination, Upstream};
use crate::route::Route;
use crate::server::Context;
use crate::stream::BoxStream;

/// Flow-control window of a stream: how much the peer may send before the proxy has passed
/// it on. h2's default of 64 KiB slows down large transfers.
const STREAM_WINDOW: u32 = 1 << 20;
/// Flow-control window of a whole connection.
const CONNECTION_WINDOW: u32 = 4 << 20;
/// Concurrent streams a client may open (mitmproxy leaves h2's default of 100 in place too).
const MAX_CONCURRENT_STREAMS: u32 = 100;

/// Serves the HTTP/2 client connection `stream` until it closes. Requests go to
/// `destination` along `route`, with `host_header` as their host in reverse mode, starting with
/// the `preconnected` server connection if there is one.
pub(crate) async fn serve(
    context: Arc<Context>,
    stream: BoxStream,
    client: ClientConn,
    (destination, route, host_header): (Destination, Route, Option<Bytes>),
    preconnected: Option<Upstream>,
    closing: Closing,
) {
    let handshake = h2::server::Builder::new()
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_concurrent_streams(MAX_CONCURRENT_STREAMS)
        .handshake(stream)
        .await;
    let mut h2_connection = match handshake {
        Ok(connection) => connection,
        Err(error) => {
            tracing::debug!(client = %client.peername, %error, "HTTP/2 handshake failed");
            return;
        }
    };
    let connection = Arc::new(Connection {
        context,
        client,
        servers: Servers::new(destination.clone(), route, preconnected),
        destination,
        host_header,
        closing,
    });
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            accepted = h2_connection.accept() => match accepted {
                Some(Ok((request, respond))) => {
                    streams.spawn(serve_stream(Arc::clone(&connection), request, respond));
                }
                Some(Err(error)) => {
                    tracing::debug!(%error, "HTTP/2 client connection failed");
                    break;
                }
                None => break,
            },
            Some(_) = streams.join_next(), if !streams.is_empty() => {}
        }
    }
    // Without the connection, unfinished streams fail and record their flows as errors, also
    // those that wait for the server.
    drop(h2_connection);
    while streams.join_next().await.is_some() {}
}

/// The client side of a server connection.
fn client_builder() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .enable_push(false);
    builder
}

/// The body length a message announces with `Content-Length`.
fn announced(headers: &Headers) -> Option<u64> {
    headers.get_str("content-length")?.trim().parse().ok()
}
