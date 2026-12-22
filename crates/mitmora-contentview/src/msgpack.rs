//! Pure-Rust MessagePack content view.

use crate::lines::Lines;
use crate::raw::hex_inline;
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
        let mut renderer = Renderer {
            reader: Reader(data),
            lines: Lines::default(),
            line: Vec::new(),
        };
        renderer.value(0)?;
        renderer.end_line();
        let rest = renderer.reader.0;
        if !renderer.lines.is_full() && !rest.is_empty() {
            return Err(Error::Decode(format!(
                "trailing {} byte(s) after MessagePack value",
                rest.len()
            )));
        }
        Ok(View::new("MsgPack", renderer.lines.into_vec()))
    }
}

/// A value, or the start of an array or map.
enum Token<'a> {
    Nil,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    Str(&'a [u8]),
    Bin(&'a [u8]),
    Ext(i8, usize),
    /// Followed by this many values.
    Array(usize),
    /// Followed by this many keys, each with its value.
    Map(usize),
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self
            .0
            .split_at_checked(len)
            .ok_or_else(|| Error::Decode("unexpected EOF in MessagePack payload".into()))?;
        self.0 = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut bytes = [0; N];
        bytes.copy_from_slice(self.take(N)?);
        Ok(bytes)
    }

    /// Reads an unsigned big-endian integer of `N` bytes.
    fn uint<const N: usize>(&mut self) -> Result<u64, Error> {
        let bytes = self.array::<N>()?;
        Ok(bytes
            .iter()
            .fold(0, |value, &byte| value << 8 | u64::from(byte)))
    }

    /// Reads a length of `N` bytes.
    fn len<const N: usize>(&mut self) -> Result<usize, Error> {
        usize::try_from(self.uint::<N>()?)
            .map_err(|_| Error::Decode("MessagePack length overflow".into()))
    }

    fn token(&mut self) -> Result<Token<'a>, Error> {
        let marker = self.array::<1>()?[0];
        Ok(match marker {
            0x00..=0x7f => Token::Uint(u64::from(marker)),
            0xe0..=0xff => Token::Int(i64::from(marker as i8)),
            0x80..=0x8f => self.map(usize::from(marker & 0x0f))?,
            0x90..=0x9f => self.list(usize::from(marker & 0x0f))?,
            0xa0..=0xbf => Token::Str(self.take(usize::from(marker & 0x1f))?),
            0xc0 => Token::Nil,
            0xc1 => return Err(Error::Decode("invalid MessagePack marker 0xc1".into())),
            0xc2 => Token::Bool(false),
            0xc3 => Token::Bool(true),
            0xc4 => {
                let len = self.len::<1>()?;
                Token::Bin(self.take(len)?)
            }
            0xc5 => {
                let len = self.len::<2>()?;
                Token::Bin(self.take(len)?)
            }
            0xc6 => {
                let len = self.len::<4>()?;
                Token::Bin(self.take(len)?)
            }
            0xc7 => {
                let len = self.len::<1>()?;
                self.ext(len)?
            }
            0xc8 => {
                let len = self.len::<2>()?;
                self.ext(len)?
            }
            0xc9 => {
                let len = self.len::<4>()?;
                self.ext(len)?
            }
            0xca => Token::Float(f64::from(f32::from_be_bytes(self.array()?))),
            0xcb => Token::Float(f64::from_be_bytes(self.array()?)),
            0xcc => Token::Uint(self.uint::<1>()?),
            0xcd => Token::Uint(self.uint::<2>()?),
            0xce => Token::Uint(self.uint::<4>()?),
            0xcf => Token::Uint(self.uint::<8>()?),
            0xd0 => Token::Int(i64::from(i8::from_be_bytes(self.array()?))),
            0xd1 => Token::Int(i64::from(i16::from_be_bytes(self.array()?))),
            0xd2 => Token::Int(i64::from(i32::from_be_bytes(self.array()?))),
            0xd3 => Token::Int(i64::from_be_bytes(self.array()?)),
            0xd4..=0xd8 => self.ext(1 << (marker - 0xd4))?,
            0xd9 => {
                let len = self.len::<1>()?;
                Token::Str(self.take(len)?)
            }
            0xda => {
                let len = self.len::<2>()?;
                Token::Str(self.take(len)?)
            }
            0xdb => {
                let len = self.len::<4>()?;
                Token::Str(self.take(len)?)
            }
            0xdc => {
                let len = self.len::<2>()?;
                self.list(len)?
            }
            0xdd => {
                let len = self.len::<4>()?;
                self.list(len)?
            }
            0xde => {
                let len = self.len::<2>()?;
                self.map(len)?
            }
            0xdf => {
                let len = self.len::<4>()?;
                self.map(len)?
            }
        })
    }

    fn ext(&mut self, len: usize) -> Result<Token<'a>, Error> {
        let kind = i8::from_be_bytes(self.array()?);
        self.take(len)?;
        Ok(Token::Ext(kind, len))
    }

    fn list(&self, len: usize) -> Result<Token<'a>, Error> {
        if len > self.0.len() {
            return Err(Error::Decode(
                "MessagePack array exceeds remaining bytes".into(),
            ));
        }
        Ok(Token::Array(len))
    }

    fn map(&self, len: usize) -> Result<Token<'a>, Error> {
        if len.saturating_mul(2) > self.0.len() {
            return Err(Error::Decode(
                "MessagePack map exceeds remaining bytes".into(),
            ));
        }
        Ok(Token::Map(len))
    }

    /// Passes over the contents of an array or map used as a key.
    fn skip(&mut self, mut values: usize) -> Result<(), Error> {
        while values > 0 {
            values -= 1;
            values += match self.token()? {
                Token::Array(len) => len,
                Token::Map(len) => 2 * len,
                _ => 0,
            };
        }
        Ok(())
    }
}

/// Lays out a value while reading it.
struct Renderer<'a> {
    reader: Reader<'a>,
    lines: Lines,
    /// The spans of the current line.
    line: Vec<Span>,
}

impl Renderer<'_> {
    fn end_line(&mut self) {
        self.lines.push(Line::new(std::mem::take(&mut self.line)));
    }

    fn push(&mut self, kind: TokenKind, text: impl Into<String>) {
        self.line.push(Span::new(kind, text));
    }

    fn indent(&mut self, depth: usize) {
        if depth > 0 {
            self.push(TokenKind::Plain, "  ".repeat(depth));
        }
    }

    fn value(&mut self, depth: usize) -> Result<(), Error> {
        if depth > MAX_DEPTH {
            return Err(Error::Decode("MessagePack nesting exceeds limit".into()));
        }
        match self.reader.token()? {
            Token::Nil => self.push(TokenKind::Null, "null"),
            Token::Bool(b) => self.push(TokenKind::Bool, b.to_string()),
            Token::Int(n) => self.push(TokenKind::Number, n.to_string()),
            Token::Uint(n) => self.push(TokenKind::Number, n.to_string()),
            Token::Float(n) => self.push(TokenKind::Number, n.to_string()),
            Token::Str(s) => self.push(TokenKind::String, quoted(s)),
            Token::Bin(bytes) => self.push(TokenKind::Hex, hex_inline(bytes)),
            Token::Ext(kind, len) => {
                self.push(TokenKind::Comment, format!("ext(type={kind}, len={len})"))
            }
            Token::Array(len) => return self.container(["[", "]"], len, depth, Self::value),
            Token::Map(len) => return self.container(["{", "}"], len, depth, Self::entry),
        }
        Ok(())
    }

    fn entry(&mut self, depth: usize) -> Result<(), Error> {
        let key = match self.reader.token()? {
            Token::Nil => "null".into(),
            Token::Bool(b) => b.to_string(),
            Token::Int(n) => n.to_string(),
            Token::Uint(n) => n.to_string(),
            Token::Float(n) => n.to_string(),
            Token::Str(s) => quoted(s),
            Token::Bin(bytes) => format!("<bin:{} bytes>", bytes.len()),
            Token::Ext(kind, len) => format!("<ext({kind}):{len} bytes>"),
            Token::Array(len) => {
                self.reader.skip(len)?;
                format!("<array:{len}>")
            }
            Token::Map(len) => {
                self.reader.skip(2 * len)?;
                format!("<map:{len}>")
            }
        };
        self.push(TokenKind::Key, key);
        self.push(TokenKind::Punctuation, ": ");
        self.value(depth)
    }

    /// Lays out an array or map, one item per line. Leaves off, still open, once the view is
    /// full.
    fn container(
        &mut self,
        [open, close]: [&'static str; 2],
        len: usize,
        depth: usize,
        item: fn(&mut Self, usize) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.push(TokenKind::Punctuation, open);
        if len == 0 {
            self.push(TokenKind::Punctuation, close);
            return Ok(());
        }
        self.end_line();
        for index in 0..len {
            if self.lines.is_full() {
                return Ok(());
            }
            self.indent(depth + 1);
            item(self, depth + 1)?;
            if index + 1 < len {
                self.push(TokenKind::Punctuation, ",");
            }
            self.end_line();
        }
        self.indent(depth);
        self.push(TokenKind::Punctuation, close);
        Ok(())
    }
}

/// A string as a JSON literal, replacing invalid UTF-8.
fn quoted(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    serde_json::to_string(&text).unwrap_or_else(|_| format!("\"{text}\""))
}
