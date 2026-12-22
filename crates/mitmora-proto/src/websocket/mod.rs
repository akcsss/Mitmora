//! WebSocket framing for a proxy that terminates both sides (RFC 6455 and RFC 7692).
//!
//! A [`Reader`] turns one peer's bytes into whole messages and control frames, undoing
//! fragmentation and `permessage-deflate`; a [`Writer`] produces the frames for the other
//! peer. Messages keep their fragment sizes so unmodified messages are re-sent with the
//! original chunking, as mitmproxy's `Fragmentizer` does.
//!
//! Behaviour ported from mitmproxy `proxy/layers/websocket.py` (v12.2.3, MIT) and the
//! wsproto checks it relies on.

mod deflate;
mod frame;

use bytes::{Bytes, BytesMut};
use mitmora_model::{MessageKind, Request, Response};

pub use deflate::{Deflate, DeflateParams, EXTENSION_NAME};
use deflate::{Deflater, Inflater};
pub use frame::{Frame, Opcode, decode_frame, encode_frame};

use crate::Error;

/// Close codes (RFC 6455 section 7.4.1) used by the proxy.
pub mod close_code {
    /// The purpose of the connection was fulfilled.
    pub const NORMAL_CLOSURE: u16 = 1000;
    /// A peer violated the protocol.
    pub const PROTOCOL_ERROR: u16 = 1002;
    /// The close frame carried no code; never sent on the wire.
    pub const NO_STATUS_RCVD: u16 = 1005;
    /// The connection ended without a close frame; never sent on the wire.
    pub const ABNORMAL_CLOSURE: u16 = 1006;
    /// A message's data does not match its type (invalid UTF-8 or compressed data).
    pub const INVALID_PAYLOAD: u16 = 1007;
    /// A message is too big to process.
    pub const MESSAGE_TOO_BIG: u16 = 1009;
}

/// Payload size of the frames a modified message is split into, as in mitmproxy (a bit less
/// than 4 KiB to leave room for headers).
pub const FRAGMENT_SIZE: usize = 4000;

/// How many fragments a message may have whatever their size.
const FREE_FRAGMENTS: usize = 1024;
/// Average size of the fragments a message may have beyond [`FREE_FRAGMENTS`].
const MIN_FRAGMENT_SIZE: usize = 64;

/// Whether `response` accepts a WebSocket upgrade of `request` (RFC 6455 version 13), as
/// mitmproxy decides it.
pub fn is_upgrade(request: &Request, response: &Response) -> bool {
    response.status_code == 101
        && response
            .headers
            .get("upgrade")
            .is_some_and(|value| value.eq_ignore_ascii_case(b"websocket"))
        && request.headers.get("sec-websocket-version") == Some(&b"13"[..])
}

/// Which endpoint a [`Reader`] reads from or a [`Writer`] writes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Peer {
    /// The client, whose frames are masked.
    Client,
    /// The server, whose frames are not masked.
    Server,
}

/// Something one peer sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A complete data message.
    Message {
        /// Text or binary.
        kind: MessageKind,
        /// The reassembled, decompressed content.
        content: Bytes,
        /// The content size carried by each frame.
        fragments: Vec<usize>,
    },
    /// A ping and its payload.
    Ping(Bytes),
    /// A pong and its payload.
    Pong(Bytes),
    /// A close frame.
    Close {
        /// The close code ([`close_code::NO_STATUS_RCVD`] if the frame carried none).
        code: u16,
        /// The close reason.
        reason: String,
    },
}

/// Reads one peer's frames.
#[derive(Debug)]
pub struct Reader {
    masked: bool,
    inflater: Option<Inflater>,
    max_message: usize,
    partial: Option<Partial>,
}

/// A message whose final frame has not arrived yet.
#[derive(Debug)]
struct Partial {
    kind: MessageKind,
    compressed: bool,
    content: Vec<u8>,
    fragments: Vec<usize>,
}

impl Reader {
    /// A reader for frames from `peer`, with `permessage-deflate` if it was negotiated.
    /// Messages above `max_message` bytes (after decompression) are rejected.
    pub fn new(peer: Peer, deflate: Option<Deflate>, max_message: usize) -> Self {
        Self {
            masked: peer == Peer::Client,
            inflater: deflate.map(|_| Inflater::default()),
            max_message,
            partial: None,
        }
    }

    /// Removes the next complete event from `buf`, or returns `None` if more bytes are needed.
    ///
    /// An error carries the close code to report to the peer; the connection cannot continue.
    pub fn next_event(&mut self, buf: &mut BytesMut) -> Result<Option<Event>, Error> {
        while let Some(frame) = decode_frame(buf, self.masked, self.max_message)? {
            if let Some(event) = self.on_frame(frame)? {
                return Ok(Some(event));
            }
        }
        Ok(None)
    }

    fn on_frame(&mut self, frame: Frame) -> Result<Option<Event>, Error> {
        let kind = match frame.opcode {
            Opcode::Ping | Opcode::Pong | Opcode::Close if frame.compressed => {
                return Err(protocol_error("control frames cannot be compressed"));
            }
            Opcode::Ping => return Ok(Some(Event::Ping(frame.payload))),
            Opcode::Pong => return Ok(Some(Event::Pong(frame.payload))),
            Opcode::Close => return close_event(&frame.payload).map(Some),
            Opcode::Text => Some(MessageKind::Text),
            Opcode::Binary => Some(MessageKind::Binary),
            Opcode::Continuation => None,
        };
        let partial = match (kind, &mut self.partial) {
            (Some(_), Some(_)) => return Err(protocol_error("expected a continuation frame")),
            (None, None) => return Err(protocol_error("unexpected continuation frame")),
            (None, Some(_)) if frame.compressed => {
                return Err(protocol_error("continuation frames cannot set RSV1"));
            }
            (Some(_), None) if frame.compressed && self.inflater.is_none() => {
                return Err(protocol_error("RSV1 set without permessage-deflate"));
            }
            (Some(kind), partial @ None) => partial.insert(Partial {
                kind,
                compressed: frame.compressed,
                content: Vec::new(),
                fragments: Vec::new(),
            }),
            (None, Some(partial)) => partial,
        };
        // Bounds the bookkeeping for tiny or empty fragments, in proportion to the content so
        // that a message of ordinary fragments can reach the size limit.
        if partial.fragments.len() >= FREE_FRAGMENTS + partial.content.len() / MIN_FRAGMENT_SIZE {
            return Err(protocol_error("too many fragments in WebSocket message"));
        }
        let before = partial.content.len();
        match &mut self.inflater {
            Some(inflater) if partial.compressed => {
                inflater.inflate(
                    &frame.payload,
                    frame.fin,
                    &mut partial.content,
                    self.max_message,
                )?;
            }
            _ if before.saturating_add(frame.payload.len()) > self.max_message => {
                return Err(too_big());
            }
            _ => partial.content.extend_from_slice(&frame.payload),
        }
        partial.fragments.push(partial.content.len() - before);
        if !frame.fin {
            return Ok(None);
        }
        let Some(Partial {
            kind,
            content,
            fragments,
            ..
        }) = self.partial.take()
        else {
            return Ok(None);
        };
        if kind == MessageKind::Text && std::str::from_utf8(&content).is_err() {
            return Err(Error::WebSocket {
                code: close_code::INVALID_PAYLOAD,
                message: "text message is not valid UTF-8",
            });
        }
        Ok(Some(Event::Message {
            kind,
            content: content.into(),
            fragments,
        }))
    }
}

/// Produces frames for one peer.
#[derive(Debug)]
pub struct Writer {
    masked: bool,
    deflater: Option<Deflater>,
}

impl Writer {
    /// A writer for frames to `peer`, compressing if `permessage-deflate` was negotiated.
    pub fn new(peer: Peer, deflate: Option<Deflate>) -> Self {
        // Towards the server the proxy sends as the client, and vice versa.
        let params = deflate.map(|deflate| match peer {
            Peer::Server => deflate.client,
            Peer::Client => deflate.server,
        });
        Self {
            masked: peer == Peer::Server,
            deflater: params.and_then(Deflater::new),
        }
    }

    /// Whether frames to this peer must be masked.
    pub fn masks(&self) -> bool {
        self.masked
    }

    /// The frames for a data message: with the original `fragments` if the content size
    /// still matches them, in [`FRAGMENT_SIZE`] chunks otherwise. Invalid UTF-8 in a text
    /// message (left by an addon) is replaced.
    pub fn message(
        &mut self,
        kind: MessageKind,
        content: &[u8],
        fragments: &[usize],
    ) -> Vec<Frame> {
        let text;
        let (opcode, content) = match kind {
            MessageKind::Text => {
                text = String::from_utf8_lossy(content);
                (Opcode::Text, text.as_bytes())
            }
            MessageKind::Binary => (Opcode::Binary, content),
        };
        let sizes = fragment_sizes(content.len(), fragments);
        let last = sizes.len() - 1;
        let mut rest = content;
        let mut frames = Vec::with_capacity(sizes.len());
        for (index, size) in sizes.into_iter().enumerate() {
            let (part, tail) = rest.split_at(size);
            rest = tail;
            let fin = index == last;
            let (payload, compressed) = match &mut self.deflater {
                Some(deflater) => (deflater.deflate(part, fin).into(), index == 0),
                None => (Bytes::copy_from_slice(part), false),
            };
            let opcode = if index == 0 {
                opcode
            } else {
                Opcode::Continuation
            };
            frames.push(Frame {
                fin,
                compressed,
                opcode,
                payload,
            });
        }
        frames
    }
}

/// A close frame. Codes that must not be sent (1005, 1006, 1015) become an empty payload;
/// the reason is cut to fit a control frame.
pub fn close_frame(code: u16, reason: &str) -> Frame {
    if matches!(
        code,
        close_code::NO_STATUS_RCVD | close_code::ABNORMAL_CLOSURE | 1015
    ) {
        return Frame::new(Opcode::Close, Bytes::new());
    }
    let mut end = reason.len().min(123);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    let mut payload = code.to_be_bytes().to_vec();
    payload.extend_from_slice(&reason.as_bytes()[..end]);
    Frame::new(Opcode::Close, payload)
}

/// The frame sizes for `len` bytes: the original ones if they still add up, otherwise
/// [`FRAGMENT_SIZE`] chunks. Always at least one frame.
fn fragment_sizes(len: usize, original: &[usize]) -> Vec<usize> {
    if !original.is_empty() && original.iter().sum::<usize>() == len {
        return original.to_vec();
    }
    let full = len.saturating_sub(1) / FRAGMENT_SIZE;
    let mut sizes = vec![FRAGMENT_SIZE; full];
    sizes.push(len - full * FRAGMENT_SIZE);
    sizes
}

fn close_event(payload: &[u8]) -> Result<Event, Error> {
    let (code, reason) = match payload {
        [] => (close_code::NO_STATUS_RCVD, &[][..]),
        [high, low, reason @ ..] => (u16::from_be_bytes([*high, *low]), reason),
        [_] => return Err(protocol_error("close frame payload is one byte")),
    };
    let valid = matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
        || code == close_code::NO_STATUS_RCVD && payload.is_empty();
    if !valid {
        return Err(protocol_error("invalid close code"));
    }
    let reason = std::str::from_utf8(reason).map_err(|_| Error::WebSocket {
        code: close_code::INVALID_PAYLOAD,
        message: "close reason is not valid UTF-8",
    })?;
    Ok(Event::Close {
        code,
        reason: reason.to_owned(),
    })
}

fn protocol_error(message: &'static str) -> Error {
    Error::WebSocket {
        code: close_code::PROTOCOL_ERROR,
        message,
    }
}

fn too_big() -> Error {
    Error::WebSocket {
        code: close_code::MESSAGE_TOO_BIG,
        message: "message is too large",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http1::{parse_request_head, parse_response_head};

    /// Encodes frames as `peer` would send them.
    fn wire(peer: Peer, frames: &[Frame]) -> BytesMut {
        let mut out = Vec::new();
        let mask = (peer == Peer::Client).then_some([9, 8, 7, 6]);
        for frame in frames {
            encode_frame(frame, mask, &mut out);
        }
        BytesMut::from(&out[..])
    }

    fn events(reader: &mut Reader, mut buf: BytesMut) -> Result<Vec<Event>, Error> {
        let mut events = Vec::new();
        while let Some(event) = reader.next_event(&mut buf)? {
            events.push(event);
        }
        Ok(events)
    }

    fn fragment(opcode: Opcode, fin: bool, payload: &'static str) -> Frame {
        Frame {
            fin,
            compressed: false,
            opcode,
            payload: payload.into(),
        }
    }

    #[test]
    fn fragmented_messages_are_reassembled_around_control_frames() {
        let frames = [
            fragment(Opcode::Text, false, "Hel"),
            Frame::new(Opcode::Ping, "p"),
            fragment(Opcode::Continuation, true, "lo"),
            close_frame(close_code::NORMAL_CLOSURE, "bye"),
        ];
        let mut reader = Reader::new(Peer::Client, None, 1024);
        let events = events(&mut reader, wire(Peer::Client, &frames)).unwrap();
        assert_eq!(
            events,
            [
                Event::Ping("p".into()),
                Event::Message {
                    kind: MessageKind::Text,
                    content: "Hello".into(),
                    fragments: vec![3, 2]
                },
                Event::Close {
                    code: 1000,
                    reason: "bye".into()
                },
            ]
        );
    }

    #[test]
    fn fragments_are_limited_by_their_size_and_not_only_their_number() {
        let read = |count: usize, size: usize| {
            let mut reader = Reader::new(Peer::Server, None, 16 << 20);
            let frames: Vec<_> = (0..count)
                .map(|index| Frame {
                    fin: index + 1 == count,
                    compressed: false,
                    opcode: match index {
                        0 => Opcode::Binary,
                        _ => Opcode::Continuation,
                    },
                    payload: vec![0; size].into(),
                })
                .collect();
            events(&mut reader, wire(Peer::Server, &frames))
        };
        let events = read(4190, FRAGMENT_SIZE).unwrap();
        assert!(
            matches!(&events[..], [Event::Message { content, .. }] if content.len() == 16_760_000)
        );
        assert!(read(1024, 0).is_ok());
        assert!(read(1025, 0).is_err(), "empty fragments stay limited");
    }

    #[test]
    fn compressed_messages_roundtrip_with_their_fragmentation() {
        let deflate = Some(Deflate::default());
        let mut writer = Writer::new(Peer::Server, deflate);
        let mut reader = Reader::new(Peer::Client, deflate, 1 << 20);
        assert!(writer.masks());
        for content in [&b"first message"[..], b"", &[42; 9000]] {
            let frames = writer.message(MessageKind::Binary, content, &[]);
            assert!(frames[0].compressed);
            let events = events(&mut reader, wire(Peer::Client, &frames)).unwrap();
            let [
                Event::Message {
                    content: received,
                    fragments,
                    ..
                },
            ] = &events[..]
            else {
                panic!("{events:?}");
            };
            assert_eq!(&received[..], content);
            assert_eq!(fragments.iter().sum::<usize>(), content.len());
        }
    }

    #[test]
    fn writers_keep_original_fragments_unless_the_size_changed() {
        let mut writer = Writer::new(Peer::Client, None);
        assert!(!writer.masks());
        let frames = writer.message(MessageKind::Text, b"abcde", &[2, 3]);
        let payloads: Vec<_> = frames.iter().map(|frame| &frame.payload[..]).collect();
        assert_eq!(payloads, [&b"ab"[..], b"cde"]);
        assert_eq!(
            (frames[0].opcode, frames[1].opcode),
            (Opcode::Text, Opcode::Continuation)
        );
        assert_eq!(fragment_sizes(8001, &[2, 3]), [4000, 4000, 1]);
        assert_eq!(fragment_sizes(0, &[]), [0]);
        let replaced = writer.message(MessageKind::Text, b"\xff", &[]);
        assert_eq!(&replaced[0].payload[..], "\u{fffd}".as_bytes());
    }

    #[test]
    fn protocol_violations_report_a_close_code() {
        let cases = [
            (
                vec![fragment(Opcode::Continuation, true, "x")],
                close_code::PROTOCOL_ERROR,
            ),
            (
                vec![
                    fragment(Opcode::Text, false, "a"),
                    fragment(Opcode::Text, true, "b"),
                ],
                close_code::PROTOCOL_ERROR,
            ),
            (
                vec![Frame {
                    compressed: true,
                    ..Frame::new(Opcode::Binary, "x")
                }],
                close_code::PROTOCOL_ERROR,
            ),
            (
                vec![Frame::new(Opcode::Text, &b"\xff"[..])],
                close_code::INVALID_PAYLOAD,
            ),
            (
                vec![Frame::new(Opcode::Close, &[0x03, 0xED][..])],
                close_code::PROTOCOL_ERROR,
            ),
            (
                vec![Frame::new(Opcode::Binary, vec![0; 20])],
                close_code::MESSAGE_TOO_BIG,
            ),
        ];
        for (frames, code) in cases {
            let mut reader = Reader::new(Peer::Server, None, 16);
            let error = events(&mut reader, wire(Peer::Server, &frames)).unwrap_err();
            assert!(
                matches!(error, Error::WebSocket { code: got, .. } if got == code),
                "{error}"
            );
        }
    }

    #[test]
    fn upgrades_need_101_websocket_and_version_13() {
        let head = b"GET / HTTP/1.1\r\nSec-WebSocket-Version: 13\r\n\r\n";
        let mut request = parse_request_head(head).unwrap();
        let head = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\n\r\n";
        let response = parse_response_head(head).unwrap();
        assert!(is_upgrade(&request, &response));
        request.headers.set("Sec-WebSocket-Version", "8");
        assert!(!is_upgrade(&request, &response));
    }

    #[test]
    fn close_frames_never_carry_local_only_codes() {
        assert!(
            close_frame(close_code::ABNORMAL_CLOSURE, "gone")
                .payload
                .is_empty()
        );
        let long = "\u{e9}".repeat(100);
        let frame = close_frame(close_code::NORMAL_CLOSURE, &long);
        assert_eq!(frame.payload.len(), 2 + 122);
        let event = close_event(&[]).unwrap();
        assert_eq!(
            event,
            Event::Close {
                code: close_code::NO_STATUS_RCVD,
                reason: String::new()
            }
        );
    }
}
