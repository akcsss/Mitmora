//! Pure-Rust MessagePack content view.

use crate::{ContentView, Error, Line, Metadata, Span, TokenKind, View};

/// Maximum nesting depth for MessagePack arrays and maps (NFR-SEC-003).
const MAX_DEPTH: usize = 32;

/// Renders MessagePack payloads into indented, highlighted lines.
#[derive(Debug, Default, Clone, Copy)]
pub struct MsgPackView;

impl ContentView for MsgPackView {
    fn id(&self) -> &'static str {
        "msgpack"
    }

    fn name(&self) -> &'static str {
        "MsgPack"
    }

    fn priority(&self, data: &[u8], meta: &Metadata<'_>) -> f32 {
        if data.is_empty() {
            return 0.0;
        }
        match meta.media_type().as_deref() {
            Some("application/msgpack" | "application/x-msgpack") => 1.0,
            _ => 0.0,
        }
    }

    fn render(&self, data: &[u8], _meta: &Metadata<'_>) -> Result<View, Error> {
        let mut cursor = data;
        let value = decode_value(&mut cursor, 0)?;
        if !cursor.is_empty() {
            return Err(Error::Decode(format!(
                "trailing {} byte(s) after MessagePack value",
                cursor.len()
            )));
        }
        let mut lines = Vec::new();
        let mut current = Vec::new();
        format_value(&value, 0, &mut current, &mut lines);
        if !current.is_empty() {
            lines.push(Line::new(current));
        }
        Ok(View::new("MsgPack", lines))
    }
}

enum MsgPackValue {
    Nil,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    Str(String),
    Bin(Vec<u8>),
    Ext(i8, Vec<u8>),
    Array(Vec<MsgPackValue>),
    Map(Vec<(MsgPackValue, MsgPackValue)>),
}

fn take<'a>(data: &mut &'a [u8], len: usize) -> Result<&'a [u8], Error> {
    if data.len() < len {
        return Err(Error::Decode(
            "unexpected EOF in MessagePack payload".into(),
        ));
    }
    let (head, tail) = data.split_at(len);
    *data = tail;
    Ok(head)
}

fn take_u8(data: &mut &[u8]) -> Result<u8, Error> {
    Ok(take(data, 1)?[0])
}

fn take_u16(data: &mut &[u8]) -> Result<u16, Error> {
    let b = take(data, 2)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn take_u32(data: &mut &[u8]) -> Result<u32, Error> {
    let b = take(data, 4)?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn take_u64(data: &mut &[u8]) -> Result<u64, Error> {
    let b = take(data, 8)?;
    Ok(u64::from_be_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn decode_value(data: &mut &[u8], depth: usize) -> Result<MsgPackValue, Error> {
    if depth > MAX_DEPTH {
        return Err(Error::Decode("MessagePack nesting exceeds limit".into()));
    }
    let marker = take_u8(data)?;
    match marker {
        0x00..=0x7f => Ok(MsgPackValue::Uint(u64::from(marker))),
        0xe0..=0xff => Ok(MsgPackValue::Int(i64::from(marker as i8))),
        0x80..=0x8f => decode_map(data, usize::from(marker & 0x0f), depth),
        0x90..=0x9f => decode_array(data, usize::from(marker & 0x0f), depth),
        0xa0..=0xbf => decode_str(data, usize::from(marker & 0x1f)),
        0xc0 => Ok(MsgPackValue::Nil),
        0xc2 => Ok(MsgPackValue::Bool(false)),
        0xc3 => Ok(MsgPackValue::Bool(true)),
        0xc4 => {
            let len = usize::from(take_u8(data)?);
            Ok(MsgPackValue::Bin(take(data, len)?.to_vec()))
        }
        0xc5 => {
            let len = usize::from(take_u16(data)?);
            Ok(MsgPackValue::Bin(take(data, len)?.to_vec()))
        }
        0xc6 => {
            let len = take_u32(data)? as usize;
            Ok(MsgPackValue::Bin(take(data, len)?.to_vec()))
        }
        0xc7 => {
            let len = usize::from(take_u8(data)?);
            decode_ext(data, len)
        }
        0xc8 => {
            let len = usize::from(take_u16(data)?);
            decode_ext(data, len)
        }
        0xc9 => {
            let len = take_u32(data)? as usize;
            decode_ext(data, len)
        }
        0xca => Ok(MsgPackValue::Float(f64::from(f32::from_bits(take_u32(
            data,
        )?)))),
        0xcb => Ok(MsgPackValue::Float(f64::from_bits(take_u64(data)?))),
        0xcc => Ok(MsgPackValue::Uint(u64::from(take_u8(data)?))),
        0xcd => Ok(MsgPackValue::Uint(u64::from(take_u16(data)?))),
        0xce => Ok(MsgPackValue::Uint(u64::from(take_u32(data)?))),
        0xcf => Ok(MsgPackValue::Uint(take_u64(data)?)),
        0xd0 => Ok(MsgPackValue::Int(i64::from(take_u8(data)? as i8))),
        0xd1 => Ok(MsgPackValue::Int(i64::from(take_u16(data)? as i16))),
        0xd2 => Ok(MsgPackValue::Int(i64::from(take_u32(data)? as i32))),
        0xd3 => Ok(MsgPackValue::Int(take_u64(data)? as i64)),
        0xd4 => decode_ext(data, 1),
        0xd5 => decode_ext(data, 2),
        0xd6 => decode_ext(data, 4),
        0xd7 => decode_ext(data, 8),
        0xd8 => decode_ext(data, 16),
        0xd9 => {
            let len = usize::from(take_u8(data)?);
            decode_str(data, len)
        }
        0xda => {
            let len = usize::from(take_u16(data)?);
            decode_str(data, len)
        }
        0xdb => {
            let len = take_u32(data)? as usize;
            decode_str(data, len)
        }
        0xdc => {
            let len = usize::from(take_u16(data)?);
            decode_array(data, len, depth)
        }
        0xdd => {
            let len = take_u32(data)? as usize;
            decode_array(data, len, depth)
        }
        0xde => {
            let len = usize::from(take_u16(data)?);
            decode_map(data, len, depth)
        }
        0xdf => {
            let len = take_u32(data)? as usize;
            decode_map(data, len, depth)
        }
        0xc1 => Err(Error::Decode("invalid MessagePack marker 0xc1".into())),
    }
}

fn decode_str(data: &mut &[u8], len: usize) -> Result<MsgPackValue, Error> {
    let bytes = take(data, len)?;
    let s = String::from_utf8_lossy(bytes).into_owned();
    Ok(MsgPackValue::Str(s))
}

fn decode_ext(data: &mut &[u8], len: usize) -> Result<MsgPackValue, Error> {
    let kind = take_u8(data)? as i8;
    let payload = take(data, len)?.to_vec();
    Ok(MsgPackValue::Ext(kind, payload))
}

fn decode_array(data: &mut &[u8], len: usize, depth: usize) -> Result<MsgPackValue, Error> {
    if len > data.len() {
        return Err(Error::Decode(
            "MessagePack array exceeds remaining bytes".into(),
        ));
    }
    let mut items = Vec::with_capacity(len.min(1024));
    for _ in 0..len {
        items.push(decode_value(data, depth + 1)?);
    }
    Ok(MsgPackValue::Array(items))
}

fn decode_map(data: &mut &[u8], len: usize, depth: usize) -> Result<MsgPackValue, Error> {
    if len.saturating_mul(2) > data.len() {
        return Err(Error::Decode(
            "MessagePack map exceeds remaining bytes".into(),
        ));
    }
    let mut entries = Vec::with_capacity(len.min(1024));
    for _ in 0..len {
        let k = decode_value(data, depth + 1)?;
        let v = decode_value(data, depth + 1)?;
        entries.push((k, v));
    }
    Ok(MsgPackValue::Map(entries))
}

fn push_indent(spans: &mut Vec<Span>, depth: usize) {
    if depth > 0 {
        spans.push(Span::new(TokenKind::Plain, "  ".repeat(depth)));
    }
}

fn format_key(value: &MsgPackValue) -> String {
    match value {
        MsgPackValue::Str(s) => serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\"")),
        MsgPackValue::Int(n) => n.to_string(),
        MsgPackValue::Uint(n) => n.to_string(),
        MsgPackValue::Bool(b) => b.to_string(),
        MsgPackValue::Nil => "null".into(),
        MsgPackValue::Float(f) => f.to_string(),
        MsgPackValue::Bin(b) => format!("<bin:{} bytes>", b.len()),
        MsgPackValue::Ext(t, b) => format!("<ext({t}):{} bytes>", b.len()),
        MsgPackValue::Array(a) => format!("<array:{}>", a.len()),
        MsgPackValue::Map(m) => format!("<map:{}>", m.len()),
    }
}

fn format_value(
    value: &MsgPackValue,
    depth: usize,
    current: &mut Vec<Span>,
    lines: &mut Vec<Line>,
) {
    match value {
        MsgPackValue::Nil => current.push(Span::new(TokenKind::Null, "null")),
        MsgPackValue::Bool(b) => current.push(Span::new(
            TokenKind::Bool,
            if *b { "true" } else { "false" },
        )),
        MsgPackValue::Int(n) => current.push(Span::new(TokenKind::Number, n.to_string())),
        MsgPackValue::Uint(n) => current.push(Span::new(TokenKind::Number, n.to_string())),
        MsgPackValue::Float(f) => current.push(Span::new(TokenKind::Number, f.to_string())),
        MsgPackValue::Str(s) => {
            let encoded = serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""));
            current.push(Span::new(TokenKind::String, encoded));
        }
        MsgPackValue::Bin(b) => {
            let mut hex = String::with_capacity(b.len() * 2 + 2);
            hex.push_str("0x");
            for &byte in b {
                use std::fmt::Write as _;
                let _ = write!(hex, "{byte:02x}");
            }
            current.push(Span::new(TokenKind::Hex, hex));
        }
        MsgPackValue::Ext(kind, b) => {
            current.push(Span::new(
                TokenKind::Comment,
                format!("ext(type={kind}, len={})", b.len()),
            ));
        }
        MsgPackValue::Array(items) => {
            if items.is_empty() {
                current.push(Span::new(TokenKind::Punctuation, "[]"));
                return;
            }
            current.push(Span::new(TokenKind::Punctuation, "["));
            lines.push(Line::new(std::mem::take(current)));
            for (index, item) in items.iter().enumerate() {
                push_indent(current, depth + 1);
                format_value(item, depth + 1, current, lines);
                if index + 1 < items.len() {
                    current.push(Span::new(TokenKind::Punctuation, ","));
                }
                lines.push(Line::new(std::mem::take(current)));
            }
            push_indent(current, depth);
            current.push(Span::new(TokenKind::Punctuation, "]"));
        }
        MsgPackValue::Map(entries) => {
            if entries.is_empty() {
                current.push(Span::new(TokenKind::Punctuation, "{}"));
                return;
            }
            current.push(Span::new(TokenKind::Punctuation, "{"));
            lines.push(Line::new(std::mem::take(current)));
            let len = entries.len();
            for (index, (k, v)) in entries.iter().enumerate() {
                push_indent(current, depth + 1);
                current.push(Span::new(TokenKind::Key, format_key(k)));
                current.push(Span::new(TokenKind::Punctuation, ": "));
                format_value(v, depth + 1, current, lines);
                if index + 1 < len {
                    current.push(Span::new(TokenKind::Punctuation, ","));
                }
                lines.push(Line::new(std::mem::take(current)));
            }
            push_indent(current, depth);
            current.push(Span::new(TokenKind::Punctuation, "}"));
        }
    }
}
