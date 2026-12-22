//! The WebSocket layer: after an upgrade, relays messages between client and server,
//! recording each one in `flow.websocket` and letting addons modify or drop it.
//!
//! Both sides are terminated: frames are decoded (undoing fragmentation and
//! `permessage-deflate`) and re-encoded, so a modified message is valid on the wire.
//! Pings and pongs are forwarded unchanged. A close frame, a protocol violation or a
//! dropped connection on either side ends both connections.
//!
//! Unlike mitmproxy, the two directions are relayed concurrently, so a peer that does not read
//! while it writes cannot stall the other direction; they only take turns while hooks run. And a
//! flow keeps only the first 1 MiB of messages unless `store_streamed_bodies` is set; later
//! messages still go through the hooks and are counted.
//!
//! Behaviour ported from mitmproxy `proxy/layers/websocket.py` (v12.2.3, MIT).

use std::io;
use std::time::Duration;

use bytes::BytesMut;
use mitmora_model::{HttpFlow, WebSocketMessage};
use mitmora_proto::Error as ProtoError;
use mitmora_proto::websocket::{
    Deflate, Event, Frame, Opcode, Peer, Reader, Writer, close_code, close_frame, encode_frame,
};
use rustls::crypto::SecureRandom;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{Mutex, Notify};

use super::wire::Conn;
use crate::clock::now;
use crate::hooks::AddonChain;
use crate::options::Options;
use crate::stream::BoxStream;

/// Default per-message size limit (16 MiB) when `body_size_limit` is unset.
const DEFAULT_MAX_WS_MESSAGE: usize = 16 * 1024 * 1024;
const READ_CHUNK: usize = 16 * 1024;
/// How long passing on the last message or the close frame may take when the connection closes.
const FINISH_TIMEOUT: Duration = Duration::from_secs(1);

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
    addons.websocket_start(flow).await;
    let (mut from_client, mut to_client) = split(client, Peer::Client, deflate, max_message);
    let (mut from_server, mut to_server) = split(server, Peer::Server, deflate, max_message);
    let relay = Relay {
        addons,
        flow: Mutex::new(&mut *flow),
        random: rustls::crypto::aws_lc_rs::default_provider().secure_random,
        keep: options.kept_connection_content(),
        closing: Notify::new(),
    };
    let closed = relay
        .run(
            (&mut from_client, &mut to_server),
            (&mut from_server, &mut to_client),
        )
        .await;
    // Both sides get the close frame, then the connections close without waiting for the
    // answers, as in mitmproxy.
    let frame = [close_frame(closed.code, &closed.reason)];
    for destination in [&mut to_client, &mut to_server] {
        let closing = async {
            if destination.open {
                destination.send(&frame, relay.random).await?;
            }
            destination.stream.shutdown().await
        };
        let _ = tokio::time::timeout(FINISH_TIMEOUT, closing).await;
    }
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

/// The receiving half of the connection to one peer.
struct Source<'a> {
    stream: ReadHalf<&'a mut BoxStream>,
    /// Holds frames that arrived together with the handshake at first.
    buf: &'a mut BytesMut,
    reader: Reader,
    from_client: bool,
}

impl Source<'_> {
    /// Reads more bytes into the buffer; `false` once the peer is gone.
    async fn fill(&mut self) -> bool {
        self.buf.reserve(READ_CHUNK);
        matches!(self.stream.read_buf(self.buf).await, Ok(read) if read > 0)
    }
}

/// The sending half of the connection to one peer.
struct Destination<'a> {
    stream: WriteHalf<&'a mut BoxStream>,
    writer: Writer,
    /// Whether the peer can still take a frame: the connection works and no frame was cut off.
    open: bool,
}

impl Destination<'_> {
    async fn send(&mut self, frames: &[Frame], random: &dyn SecureRandom) -> io::Result<()> {
        let mut out = Vec::new();
        for frame in frames {
            let mask = match self.writer.masks() {
                true => Some(masking_key(random)?),
                false => None,
            };
            encode_frame(frame, mask, &mut out);
        }
        // Stays closed if this fails or is given up half-way.
        self.open = false;
        self.stream.write_all(&out).await?;
        self.stream.flush().await?;
        self.open = true;
        Ok(())
    }
}

fn split<'a>(
    conn: &'a mut Conn<BoxStream>,
    peer: Peer,
    deflate: Option<Deflate>,
    max_message: usize,
) -> (Source<'a>, Destination<'a>) {
    let (read, write) = tokio::io::split(&mut conn.stream);
    let source = Source {
        stream: read,
        buf: &mut conn.buf,
        reader: Reader::new(peer, deflate, max_message),
        from_client: peer == Peer::Client,
    };
    let destination = Destination {
        stream: write,
        writer: Writer::new(peer, deflate),
        open: true,
    };
    (source, destination)
}

/// What both directions share.
struct Relay<'a> {
    addons: &'a AddonChain,
    flow: Mutex<&'a mut HttpFlow>,
    random: &'static dyn SecureRandom,
    /// How many bytes of messages the flow keeps; `None` keeps everything.
    keep: Option<usize>,
    /// Tells the other direction that the connection is closing.
    closing: Notify,
}

type Direction<'d, 's> = (&'d mut Source<'s>, &'d mut Destination<'s>);

impl Relay<'_> {
    /// Relays both directions until one of them closes the connection.
    async fn run(&self, upload: Direction<'_, '_>, download: Direction<'_, '_>) -> Closed {
        let mut upload = std::pin::pin!(self.pump(upload));
        let mut download = std::pin::pin!(self.pump(download));
        tokio::select! {
            closed = &mut upload => {
                self.finish(download).await;
                closed
            }
            closed = &mut download => {
                self.finish(upload).await;
                closed
            }
        }
    }

    /// Lets the other direction pass on the message it is at. A peer that does not read would
    /// keep that from ever ending.
    async fn finish(&self, other: impl Future<Output = Closed>) {
        self.closing.notify_one();
        let _ = tokio::time::timeout(FINISH_TIMEOUT, other).await;
    }

    /// Relays one direction until it closes the connection or the other one did.
    async fn pump(&self, (source, destination): Direction<'_, '_>) -> Closed {
        let from_client = source.from_client;
        loop {
            // Frames may have arrived together with the handshake.
            if let Some(closed) = self.process(source, destination).await {
                return closed;
            }
            let open = tokio::select! {
                () = self.closing.notified() => false,
                open = source.fill() => open,
            };
            if !open {
                return Closed::abnormal(from_client);
            }
        }
    }

    /// Handles every complete event buffered from one side.
    async fn process(
        &self,
        source: &mut Source<'_>,
        destination: &mut Destination<'_>,
    ) -> Option<Closed> {
        let from_client = source.from_client;
        loop {
            let event = match source.reader.next_event(source.buf) {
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
                    let Some(message) = self.record(message).await else {
                        continue;
                    };
                    destination
                        .writer
                        .message(message.kind, &message.content, &fragments)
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
            if let Err(error) = destination.send(&frames, self.random).await {
                tracing::debug!(%error, "cannot relay WebSocket frames");
                return Some(Closed::abnormal(!from_client));
            }
        }
    }

    /// Adds a message to the flow, runs `websocket_message` and returns the message to forward,
    /// or `None` when an addon dropped it.
    async fn record(&self, message: WebSocketMessage) -> Option<WebSocketMessage> {
        let mut flow = self.flow.lock().await;
        let messages = &mut flow.websocket.get_or_insert_default().messages;
        let index = messages.len();
        messages.push(message);
        self.addons.websocket_message(&mut flow).await;
        let messages = &mut flow.websocket.get_or_insert_default().messages;
        let message = messages
            .get(index)
            .filter(|message| !message.dropped)
            .cloned();
        if let Some(limit) = self.keep {
            messages.limit_last(index, limit);
        }
        message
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
