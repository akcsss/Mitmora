//! Schema-less Protobuf, gRPC and gRPC-Web content views.
//!
//! Behaviour ported from mitmproxy_rs `mitmproxy-contentviews/src/protobuf/` (v0.12.9, MIT).

use std::io::Read;

use flate2::read::{DeflateDecoder, GzDecoder};

use crate::{ContentView, Error, Line, Metadata, Span, TokenKind, View};

/// Maximum nesting depth when decoding length-delimited submessages (NFR-SEC-003).
const MAX_DEPTH: usize = 16;

/// Maximum decompressed size for a single gRPC frame (16 MiB).
const MAX_GRPC_FRAME_DECOMPRESSED: u64 = 16 << 20;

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
        let mut lines = Vec::new();
        decode_message(data, 0, &mut lines)?;
        Ok(View::new("Protobuf", lines))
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
        let mut lines = Vec::new();
        let mut frame_index = 0usize;

        while !rest.is_empty() {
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
                decompressed = decompress_grpc(payload, encoding)?;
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
                    decode_message(frame_bytes, 0, &mut lines)?;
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
        Ok(View::new(label, lines))
    }
}

fn decompress_grpc(data: &[u8], encoding: &str) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    match encoding.to_ascii_lowercase().as_str() {
        "gzip" => {
            GzDecoder::new(data)
                .take(MAX_GRPC_FRAME_DECOMPRESSED + 1)
                .read_to_end(&mut out)
                .map_err(|err| Error::Decode(format!("gRPC gzip decode failed: {err}")))?;
        }
        "deflate" => {
            DeflateDecoder::new(data)
                .take(MAX_GRPC_FRAME_DECOMPRESSED + 1)
                .read_to_end(&mut out)
                .map_err(|err| Error::Decode(format!("gRPC deflate decode failed: {err}")))?;
        }
        "identity" | "" => out.extend_from_slice(data),
        other => {
            return Err(Error::Decode(format!(
                "unsupported gRPC compression: {other}"
            )));
        }
    }
    if out.len() as u64 > MAX_GRPC_FRAME_DECOMPRESSED {
        return Err(Error::Decode(
            "decompressed gRPC frame exceeds limit".into(),
        ));
    }
    Ok(out)
}

fn decode_message(mut data: &[u8], depth: usize, lines: &mut Vec<Line>) -> Result<(), Error> {
    if depth > MAX_DEPTH {
        return Err(Error::Decode(
            "protobuf nesting exceeds maximum depth".into(),
        ));
    }
    let indent = "  ".repeat(depth);
    while !data.is_empty() {
        let tag = read_varint(&mut data)?;
        let field_number = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if field_number == 0 {
            return Err(Error::Decode("protobuf field number 0 is invalid".into()));
        }
        match wire_type {
            0 => {
                let value = read_varint(&mut data)?;
                let sint = zigzag_decode(value);
                let mut spans = Vec::new();
                if !indent.is_empty() {
                    spans.push(Span::new(TokenKind::Plain, &indent));
                }
                spans.push(Span::new(TokenKind::Key, field_number.to_string()));
                spans.push(Span::new(TokenKind::Punctuation, ": "));
                spans.push(Span::new(TokenKind::Number, value.to_string()));
                if sint != value as i64 {
                    spans.push(Span::new(TokenKind::Comment, format!("  # sint: {sint}")));
                }
                lines.push(Line::new(spans));
            }
            1 => {
                let bytes = take_bytes(&mut data, 8)?;
                let raw = u64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]);
                let float = f64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]);
                let mut spans = Vec::new();
                if !indent.is_empty() {
                    spans.push(Span::new(TokenKind::Plain, &indent));
                }
                spans.push(Span::new(TokenKind::Key, field_number.to_string()));
                spans.push(Span::new(TokenKind::Punctuation, ": "));
                spans.push(Span::new(TokenKind::Number, format!("0x{raw:016x}")));
                if float.is_finite() {
                    spans.push(Span::new(
                        TokenKind::Comment,
                        format!("  # fixed64={raw}, double={float}"),
                    ));
                }
                lines.push(Line::new(spans));
            }
            2 => {
                let len = usize::try_from(read_varint(&mut data)?)
                    .map_err(|_| Error::Decode("protobuf length overflow".into()))?;
                let slice = take_bytes(&mut data, len)?;
                if let Ok(text) = std::str::from_utf8(slice)
                    && !text
                        .chars()
                        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                {
                    let mut spans = Vec::new();
                    if !indent.is_empty() {
                        spans.push(Span::new(TokenKind::Plain, &indent));
                    }
                    spans.push(Span::new(TokenKind::Key, field_number.to_string()));
                    spans.push(Span::new(TokenKind::Punctuation, ": "));
                    let escaped =
                        serde_json::to_string(text).unwrap_or_else(|_| format!("\"{text}\""));
                    spans.push(Span::new(TokenKind::String, escaped));
                    lines.push(Line::new(spans));
                    continue;
                }
                if !slice.is_empty() && depth < MAX_DEPTH {
                    let mut nested = Vec::new();
                    if decode_message(slice, depth + 1, &mut nested).is_ok() && !nested.is_empty() {
                        let mut spans = Vec::new();
                        if !indent.is_empty() {
                            spans.push(Span::new(TokenKind::Plain, &indent));
                        }
                        spans.push(Span::new(TokenKind::Key, field_number.to_string()));
                        spans.push(Span::new(TokenKind::Punctuation, ": {"));
                        lines.push(Line::new(spans));
                        lines.extend(nested);
                        let mut close = Vec::new();
                        if !indent.is_empty() {
                            close.push(Span::new(TokenKind::Plain, &indent));
                        }
                        close.push(Span::new(TokenKind::Punctuation, "}"));
                        lines.push(Line::new(close));
                        continue;
                    }
                }
                let mut spans = Vec::new();
                if !indent.is_empty() {
                    spans.push(Span::new(TokenKind::Plain, &indent));
                }
                spans.push(Span::new(TokenKind::Key, field_number.to_string()));
                spans.push(Span::new(TokenKind::Punctuation, ": "));
                spans.push(Span::new(TokenKind::Hex, format_hex_inline(slice)));
                lines.push(Line::new(spans));
            }
            5 => {
                let bytes = take_bytes(&mut data, 4)?;
                let raw = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                let float = f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                let mut spans = Vec::new();
                if !indent.is_empty() {
                    spans.push(Span::new(TokenKind::Plain, &indent));
                }
                spans.push(Span::new(TokenKind::Key, field_number.to_string()));
                spans.push(Span::new(TokenKind::Punctuation, ": "));
                spans.push(Span::new(TokenKind::Number, format!("0x{raw:08x}")));
                if float.is_finite() {
                    spans.push(Span::new(
                        TokenKind::Comment,
                        format!("  # fixed32={raw}, float={float}"),
                    ));
                }
                lines.push(Line::new(spans));
            }
            other => {
                return Err(Error::Decode(format!(
                    "unsupported protobuf wire type {other}"
                )));
            }
        }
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

fn zigzag_decode(value: u64) -> i64 {
    ((value >> 1) as i64) ^ (-((value & 1) as i64))
}

fn format_hex_inline(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2 + 2);
    out.push_str("0x");
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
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
