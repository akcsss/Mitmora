//! Schema-less Protobuf, gRPC and gRPC-Web content views.
//!
//! Behaviour ported from mitmproxy_rs `mitmproxy-contentviews/src/protobuf/` (v0.12.9, MIT).

use std::io::Read;

use flate2::read::{DeflateDecoder, GzDecoder};

use crate::lines::Lines;
use crate::raw::hex_inline;
use crate::{ContentView, Error, Line, Metadata, Span, TokenKind, View};

/// Maximum nesting depth when decoding length-delimited submessages (NFR-SEC-003).
const MAX_DEPTH: usize = 16;

/// Most bytes the compressed frames of one gRPC body are decompressed to, all together (16 MiB).
const MAX_GRPC_DECOMPRESSED: u64 = 16 << 20;

/// Renders raw Protocol Buffers wire data without a `.proto` schema.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProtobufView;

impl ContentView for ProtobufView {
    fn id(&self) -> &'static str {
        "protobuf"
    }

    fn name(&self) -> &'static str {
        "Protobuf"
    }

    fn priority(&self, data: &[u8], meta: &Metadata<'_>) -> f32 {
        if data.is_empty() {
            return 0.0;
        }
        match meta.media_type().as_deref() {
            Some(
                "application/x-protobuf"
                | "application/protobuf"
                | "application/vnd.google.protobuf",
            ) => 1.0,
            _ => 0.0,
        }
    }

    fn render(&self, data: &[u8], _meta: &Metadata<'_>) -> Result<View, Error> {
        let mut lines = Lines::default();
        render_message(data, 0, &mut lines)?;
        Ok(View::new("Protobuf", lines.into_vec()))
    }
}

/// Renders gRPC and gRPC-Web framed payloads (FR-PROTO-010).
#[derive(Debug, Default, Clone, Copy)]
pub struct GrpcView;

impl ContentView for GrpcView {
    fn id(&self) -> &'static str {
        "grpc"
    }

    fn name(&self) -> &'static str {
        "gRPC"
    }

    fn priority(&self, data: &[u8], meta: &Metadata<'_>) -> f32 {
        if data.is_empty() {
            return 0.0;
        }
        match meta.media_type().as_deref() {
            Some(
                "application/grpc"
                | "application/grpc+proto"
                | "application/prpc"
                | "application/grpc-web"
                | "application/grpc-web+proto"
                | "application/grpc-web-text"
                | "application/grpc-web-text+proto",
            ) => 1.0,
            _ => 0.0,
        }
    }

    fn render(&self, data: &[u8], meta: &Metadata<'_>) -> Result<View, Error> {
        let is_web_text = meta
            .media_type()
            .is_some_and(|m| m.starts_with("application/grpc-web-text"));
        let decoded_buf;
        let mut rest = if is_web_text {
            decoded_buf = decode_base64(data)?;
            decoded_buf.as_slice()
        } else {
            data
        };

        let encoding = meta.grpc_encoding.unwrap_or("identity");
        let mut lines = Lines::default();
        let mut budget = MAX_GRPC_DECOMPRESSED;
        let mut frame_index = 0usize;

        while !rest.is_empty() && !lines.is_full() {
            if rest.len() < 5 {
                return Err(Error::Decode("truncated gRPC frame header".into()));
            }
            let flags = rest[0];
            let len = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]) as usize;
            let payload = rest
                .get(5..5 + len)
                .ok_or_else(|| Error::Decode("truncated gRPC frame body".into()))?;
            rest = &rest[5 + len..];

            if frame_index > 0 {
                lines.push(Line::new(vec![Span::new(TokenKind::Punctuation, "---")]));
            }
            frame_index += 1;

            // Bit 7 (0x80) marks a gRPC-Web trailer frame.
            let is_trailer = (flags & 0x80) != 0;
            let is_compressed = (flags & 0x01) != 0;
            if (flags & !0x81) != 0 {
                return Err(Error::Decode(format!(
                    "invalid gRPC frame flags: 0x{flags:02x}"
                )));
            }

            let decompressed;
            let frame_bytes = if is_compressed {
                decompressed = decompress_grpc(payload, encoding, budget + 1)?;
                let size = decompressed.len() as u64;
                if size > budget {
                    let limit = MAX_GRPC_DECOMPRESSED >> 20;
                    lines.push(Line::new(vec![Span::new(
                        TokenKind::Comment,
                        format!(
                            "… message {frame_index} and later ones are not shown: the messages \
                             decompress to more than {limit} MiB"
                        ),
                    )]));
                    break;
                }
                budget -= size;
                decompressed.as_slice()
            } else {
                payload
            };

            if is_trailer {
                lines.push(Line::new(vec![Span::new(
                    TokenKind::Header,
                    format!("gRPC-Web Trailers (frame {frame_index})"),
                )]));
                for line in String::from_utf8_lossy(frame_bytes).lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        lines.push(Line::new(vec![
                            Span::new(TokenKind::Key, k.trim()),
                            Span::new(TokenKind::Punctuation, ": "),
                            Span::new(TokenKind::String, v.trim()),
                        ]));
                    } else if !line.is_empty() {
                        lines.push(Line::plain(line));
                    }
                }
            } else {
                let header = if is_compressed {
                    format!(
                        "Message {frame_index} ({encoding}, {} bytes)",
                        frame_bytes.len()
                    )
                } else {
                    format!("Message {frame_index} ({} bytes)", frame_bytes.len())
                };
                lines.push(Line::new(vec![Span::new(TokenKind::Header, header)]));
                if frame_bytes.is_empty() {
                    lines.push(Line::new(vec![Span::new(TokenKind::Comment, "<empty>")]));
                } else {
                    render_message(frame_bytes, 0, &mut lines)?;
                }
            }
        }

        let label = if meta
            .media_type()
            .is_some_and(|m| m.starts_with("application/grpc-web"))
        {
            "gRPC-Web"
        } else {
            "gRPC"
        };
        Ok(View::new(label, lines.into_vec()))
    }
}

/// Decompresses at most `limit` bytes of a frame.
fn decompress_grpc(data: &[u8], encoding: &str, limit: u64) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let read = match encoding.to_ascii_lowercase().as_str() {
        "gzip" => GzDecoder::new(data).take(limit).read_to_end(&mut out),
        "deflate" => DeflateDecoder::new(data).take(limit).read_to_end(&mut out),
        "identity" | "" => data.take(limit).read_to_end(&mut out),
        other => {
            return Err(Error::Decode(format!(
                "unsupported gRPC compression: {other}"
            )));
        }
    };
    read.map_err(|err| Error::Decode(format!("gRPC {encoding} decode failed: {err}")))?;
    Ok(out)
}

/// A field in wire format.
struct Field<'a> {
    number: u64,
    value: Value<'a>,
}

enum Value<'a> {
    Varint(u64),
    Fixed64([u8; 8]),
    /// A string, bytes or a message.
    Delimited(&'a [u8]),
    Fixed32([u8; 4]),
}

/// Reads the fields of a message, up to the first error.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn read(&mut self) -> Result<Field<'a>, Error> {
        let data = &mut self.0;
        let tag = read_varint(data)?;
        let number = tag >> 3;
        if number == 0 {
            return Err(Error::Decode("protobuf field number 0 is invalid".into()));
        }
        let value = match tag & 0x07 {
            0 => Value::Varint(read_varint(data)?),
            1 => Value::Fixed64(take_array(data)?),
            2 => {
                let len = usize::try_from(read_varint(data)?)
                    .map_err(|_| Error::Decode("protobuf length overflow".into()))?;
                Value::Delimited(take_bytes(data, len)?)
            }
            5 => Value::Fixed32(take_array(data)?),
            other => {
                return Err(Error::Decode(format!(
                    "unsupported protobuf wire type {other}"
                )));
            }
        };
        Ok(Field { number, value })
    }
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<Field<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let field = self.read();
        if field.is_err() {
            self.0 = &[];
        }
        Some(field)
    }
}

/// What a length-delimited field most likely holds; the wire format does not tell.
enum Content<'a> {
    Text(&'a str),
    Message,
    Bytes,
}

impl<'a> Content<'a> {
    fn of(data: &'a [u8]) -> Self {
        let text = std::str::from_utf8(data).ok().filter(|text| {
            !text
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        });
        // Messages give themselves away by control characters, except one that starts with a
        // string as field 1: its tag is a line feed. Text can start with one as well, but then
        // hardly ever reads as fields to its very end.
        let maybe_message = text.is_none_or(|text| text.starts_with('\n'));
        if maybe_message && !data.is_empty() && Fields(data).all(|field| field.is_ok()) {
            return Self::Message;
        }
        text.map_or(Self::Bytes, Self::Text)
    }
}

/// Lays out the fields of a message, one per line, until the view is full.
fn render_message(data: &[u8], depth: usize, lines: &mut Lines) -> Result<(), Error> {
    for field in Fields(data) {
        if lines.is_full() {
            break;
        }
        let Field { number, value } = field?;
        let mut spans = Vec::with_capacity(5);
        if depth > 0 {
            spans.push(Span::new(TokenKind::Plain, "  ".repeat(depth)));
        }
        spans.push(Span::new(TokenKind::Key, number.to_string()));
        spans.push(Span::new(TokenKind::Punctuation, ": "));
        match value {
            Value::Varint(value) => {
                spans.push(Span::new(TokenKind::Number, value.to_string()));
                let sint = zigzag_decode(value);
                if sint != value as i64 {
                    spans.push(Span::new(TokenKind::Comment, format!("  # sint: {sint}")));
                }
            }
            Value::Fixed64(bytes) => {
                let (raw, float) = (u64::from_le_bytes(bytes), f64::from_le_bytes(bytes));
                spans.push(Span::new(TokenKind::Number, format!("0x{raw:016x}")));
                if float.is_finite() {
                    let note = format!("  # fixed64={raw}, double={float}");
                    spans.push(Span::new(TokenKind::Comment, note));
                }
            }
            Value::Fixed32(bytes) => {
                let (raw, float) = (u32::from_le_bytes(bytes), f32::from_le_bytes(bytes));
                spans.push(Span::new(TokenKind::Number, format!("0x{raw:08x}")));
                if float.is_finite() {
                    let note = format!("  # fixed32={raw}, float={float}");
                    spans.push(Span::new(TokenKind::Comment, note));
                }
            }
            Value::Delimited(data) => match Content::of(data) {
                Content::Text(text) => {
                    let quoted =
                        serde_json::to_string(text).unwrap_or_else(|_| format!("\"{text}\""));
                    spans.push(Span::new(TokenKind::String, quoted));
                }
                Content::Message if depth < MAX_DEPTH => {
                    spans.push(Span::new(TokenKind::Punctuation, "{"));
                    lines.push(Line::new(spans));
                    render_message(data, depth + 1, lines)?;
                    spans = Vec::with_capacity(2);
                    if depth > 0 {
                        spans.push(Span::new(TokenKind::Plain, "  ".repeat(depth)));
                    }
                    spans.push(Span::new(TokenKind::Punctuation, "}"));
                }
                Content::Message | Content::Bytes => {
                    spans.push(Span::new(TokenKind::Hex, hex_inline(data)));
                }
            },
        }
        lines.push(Line::new(spans));
    }
    Ok(())
}

fn read_varint(data: &mut &[u8]) -> Result<u64, Error> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let (&byte, rest) = data
            .split_first()
            .ok_or_else(|| Error::Decode("unexpected EOF in protobuf varint".into()))?;
        *data = rest;
        result |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(Error::Decode("protobuf varint too long".into()))
}

fn take_bytes<'a>(data: &mut &'a [u8], len: usize) -> Result<&'a [u8], Error> {
    if data.len() < len {
        return Err(Error::Decode("unexpected EOF in protobuf field".into()));
    }
    let (head, tail) = data.split_at(len);
    *data = tail;
    Ok(head)
}

fn take_array<const N: usize>(data: &mut &[u8]) -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    bytes.copy_from_slice(take_bytes(data, N)?);
    Ok(bytes)
}

fn zigzag_decode(value: u64) -> i64 {
    ((value >> 1) as i64) ^ (-((value & 1) as i64))
}

/// Standard base64 decoder (ignores ASCII whitespace) for `grpc-web-text`.
fn decode_base64(input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = [0u8; 4];
    let mut count = 0usize;
    let mut pad = 0usize;

    for &b in input {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            buf[count] = 0;
            count += 1;
            pad += 1;
        } else {
            if pad > 0 {
                return Err(Error::Decode("invalid base64 padding".into()));
            }
            let val = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return Err(Error::Decode("invalid base64 character".into())),
            };
            buf[count] = val;
            count += 1;
        }
        if count == 4 {
            out.push((buf[0] << 2) | (buf[1] >> 4));
            if pad < 2 {
                out.push((buf[1] << 4) | (buf[2] >> 2));
            }
            if pad < 1 {
                out.push((buf[2] << 6) | buf[3]);
            }
            count = 0;
            pad = 0;
        }
    }
    if count != 0 {
        return Err(Error::Decode("truncated base64 input".into()));
    }
    Ok(out)
}
