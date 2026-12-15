//! The WebSocket layer: after an upgrade, relays messages between client and server,
//! recording each one in `flow.websocket` and letting addons modify or drop it.
//!
//! Both sides are terminated: frames are decoded (undoing fragmentation and
//! `permessage-deflate`) and re-encoded, so a modified message is valid on the wire.
//! Pings and pongs are forwarded unchanged. A close frame, a protocol violation or a
//! dropped connection on either side ends both connections.
//!
//! Unlike mitmproxy, a flow keeps only the first 1 MiB of messages unless
//! `store_streamed_bodies` is set; later messages still go through the hooks and are counted.
//!
//! Behaviour ported from mitmproxy `proxy/layers/websocket.py` (v12.2.3, MIT).

use std::io;

use mitmora_model::{HttpFlow, WebSocketMessage};
use mitmora_proto::Error as ProtoError;
use mitmora_proto::websocket::{
    Deflate, Event, Frame, Opcode, Peer, Reader, Writer, close_code, close_frame, encode_frame,
};
use rustls::crypto::SecureRandom;
use tokio::io::AsyncWriteExt;

use super::wire::Conn;
use crate::clock::now;
use crate::hooks::AddonChain;
use crate::options::Options;
use crate::stream::BoxStream;

/// Default per-message size limit (16 MiB) when `body_size_limit` is unset.
const DEFAULT_MAX_WS_MESSAGE: usize = 16 * 1024 * 1024;

/// Relays WebSocket traffic until either side closes; `flow.websocket` must be set.
pub(super) async fn relay(
    client: &mut Conn<BoxStream>,
    server: &mut Conn<BoxStream>,
    flow: &mut HttpFlow,
    addons: &AddonChain,
    options: &Options,
) {
    let max_message = options
        .body_size_limit
        .map_or(DEFAULT_MAX_WS_MESSAGE, |limit| {
            usize::try_from(limit).unwrap_or(DEFAULT_MAX_WS_MESSAGE)
        });
    let deflate = flow
        .response
        .as_ref()
        .and_then(|response| response.headers.get_str("sec-websocket-extensions"))
        .and_then(Deflate::from_response_header);
    let mut relay = Relay {
        client: Endpoint::new(client, Peer::Client, deflate, max_message),
        server: Endpoint::new(server, Peer::Server, deflate, max_message),
        random: rustls::crypto::aws_lc_rs::default_provider().secure_random,
        keep: options.kept_connection_content(),
    };
    addons.websocket_start(flow).await;
    let closed = relay.run(flow, addons).await;
    relay.close(&closed).await;
    if let Some(websocket) = flow.websocket.as_mut() {
        websocket.timestamp_end = Some(now());
        websocket.closed_by_client = Some(closed.by_client);
        websocket.close_code = Some(closed.code);
        websocket.close_reason = Some(closed.reason);
    }
    // Unlike mitmproxy, before the hook, so recorders see the finished flow.
    flow.live = false;
    addons.websocket_end(flow).await;
}

/// How the connection ended.
#[derive(Debug)]
struct Closed {
    by_client: bool,
    code: u16,
    reason: String,
}

impl Closed {
    /// The connection to one side ended without a close frame.
    fn abnormal(by_client: bool) -> Self {
        Self {
            by_client,
            code: close_code::ABNORMAL_CLOSURE,
            reason: String::new(),
        }
    }
}

/// One side of the relay.
struct Endpoint<'a> {
    conn: &'a mut Conn<BoxStream>,
    reader: Reader,
    writer: Writer,
    /// Whether the connection can still take a close frame.
    open: bool,
}

impl<'a> Endpoint<'a> {
    fn new(
        conn: &'a mut Conn<BoxStream>,
        peer: Peer,
        deflate: Option<Deflate>,
        max_message: usize,
    ) -> Self {
        Self {
            conn,
            reader: Reader::new(peer, deflate, max_message),
            writer: Writer::new(peer, deflate),
            open: true,
        }
    }

    async fn send(&mut self, frames: &[Frame], random: &dyn SecureRandom) -> io::Result<()> {
        let mut out = Vec::new();
        for frame in frames {
            let mask = match self.writer.masks() {
                true => Some(masking_key(random)?),
                false => None,
            };
            encode_frame(frame, mask, &mut out);
        }
        self.conn.write(&out).await?;
        self.conn.flush().await
    }
}

struct Relay<'a> {
    client: Endpoint<'a>,
    server: Endpoint<'a>,
    random: &'static dyn SecureRandom,
    /// How many bytes of messages the flow keeps; `None` keeps everything.
    keep: Option<usize>,
}

impl<'a> Relay<'a> {
    async fn run(&mut self, flow: &mut HttpFlow, addons: &AddonChain) -> Closed {
        // Frames may have arrived together with the handshake.
        for from_client in [true, false] {
            if let Some(closed) = self.process(from_client, flow, addons).await {
                return closed;
            }
        }
        loop {
            let (from_client, read) = tokio::select! {
                read = self.client.conn.fill() => (true, read),
                read = self.server.conn.fill() => (false, read),
            };
            if !matches!(read, Ok(true)) {
                self.endpoints(from_client).0.open = false;
                return Closed::abnormal(from_client);
            }
            if let Some(closed) = self.process(from_client, flow, addons).await {
                return closed;
            }
        }
    }

    /// The sending and the receiving side for one direction.
    fn endpoints(&mut self, from_client: bool) -> (&mut Endpoint<'a>, &mut Endpoint<'a>) {
        match from_client {
            true => (&mut self.client, &mut self.server),
            false => (&mut self.server, &mut self.client),
        }
    }

    /// Handles every complete event buffered from one side.
    async fn process(
        &mut self,
        from_client: bool,
        flow: &mut HttpFlow,
        addons: &AddonChain,
    ) -> Option<Closed> {
        let random = self.random;
        loop {
            let (source, _) = self.endpoints(from_client);
            let event = match source.reader.next_event(&mut source.conn.buf) {
                Ok(Some(event)) => event,
                Ok(None) => return None,
                Err(error) => return Some(violation(from_client, error)),
            };
            let frames = match event {
                Event::Message {
                    kind,
                    content,
                    fragments,
                } => {
                    let message = WebSocketMessage::new(kind, from_client, content, now());
                    let forwarded = self.record(message, &fragments, flow, addons).await;
                    let Some(frames) = forwarded else {
                        continue;
                    };
                    frames
                }
                Event::Ping(payload) => {
                    tracing::debug!(from_client, "relaying WebSocket ping");
                    vec![Frame::new(Opcode::Ping, payload)]
                }
                Event::Pong(payload) => vec![Frame::new(Opcode::Pong, payload)],
                Event::Close { code, reason } => {
                    return Some(Closed {
                        by_client: from_client,
                        code,
                        reason,
                    });
                }
            };
            let (_, destination) = self.endpoints(from_client);
            if let Err(error) = destination.send(&frames, random).await {
                tracing::debug!(%error, "cannot relay WebSocket frames");
                destination.open = false;
                return Some(Closed::abnormal(!from_client));
            }
        }
    }

    /// Adds a message to the flow, runs `websocket_message` and returns the frames to forward,
    /// or `None` when an addon dropped the message.
    async fn record(
        &mut self,
        message: WebSocketMessage,
        fragments: &[usize],
        flow: &mut HttpFlow,
        addons: &AddonChain,
    ) -> Option<Vec<Frame>> {
        let from_client = message.from_client;
        let messages = &mut flow.websocket.get_or_insert_default().messages;
        let index = messages.len();
        messages.push(message);
        addons.websocket_message(flow).await;
        let messages = &mut flow.websocket.get_or_insert_default().messages;
        let frames = messages
            .get(index)
            .filter(|message| !message.dropped)
            .map(|message| {
                let (_, destination) = self.endpoints(from_client);
                destination
                    .writer
                    .message(message.kind, &message.content, fragments)
            });
        /// Maximum kept WebSocket messages per flow when `store_streamed_bodies` is off,
        /// preventing unbounded metadata growth from tiny/empty frames.
        const MAX_KEPT_MESSAGES: usize = 10_000;
        if let Some(limit) = self.keep {
            messages.limit_last_bounded(index, limit, MAX_KEPT_MESSAGES);
        }
        frames
    }

    /// Sends the close frame to every side that can still take it, then closes both
    /// connections without waiting for the answers, as mitmproxy does.
    async fn close(&mut self, closed: &Closed) {
        let frame = [close_frame(closed.code, &closed.reason)];
        for endpoint in [&mut self.client, &mut self.server] {
            if endpoint.open {
                let _ = endpoint.send(&frame, self.random).await;
            }
            let _ = endpoint.conn.stream.shutdown().await;
        }
    }
}

/// A protocol violation by one side closes the connection with the matching code.
fn violation(from_client: bool, error: ProtoError) -> Closed {
    let (code, reason) = match error {
        ProtoError::WebSocket { code, message } => (code, message.to_owned()),
        other => (close_code::PROTOCOL_ERROR, other.to_string()),
    };
    Closed {
        by_client: from_client,
        code,
        reason,
    }
}

fn masking_key(random: &dyn SecureRandom) -> io::Result<[u8; 4]> {
    let mut key = [0; 4];
    random
        .fill(&mut key)
        .map_err(|_| io::Error::other("no randomness for a WebSocket masking key"))?;
    Ok(key)
}
