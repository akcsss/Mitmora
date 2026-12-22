//! JSON content view.
//!
//! Behaviour ported from mitmproxy `contentviews/_view_json.py` (v12.2.3, MIT). Like
//! mitmproxy, members keep the order of the payload and numbers are shown as written, so a
//! 30-digit id is not rounded through a float.

use serde::de::IgnoredAny;

use crate::lines::Lines;
use crate::{ContentView, Error, Line, Metadata, SourceRow, Span, TokenKind, View};

/// Pretty-prints JSON payloads with token highlighting.
#[derive(Debug, Default, Clone, Copy)]
pub struct JsonView;

impl ContentView for JsonView {
    fn id(&self) -> &'static str {
        "json"
    }

    fn name(&self) -> &'static str {
        "JSON"
    }

    fn priority(&self, data: &[u8], meta: &Metadata<'_>) -> f32 {
        if data.is_empty() {
            return 0.0;
        }
        if let Some(media) = meta.media_type()
            && (media == "application/json"
                || media == "application/json-rpc"
                || (media.starts_with("application/") && media.ends_with("json")))
        {
            return 1.0;
        }
        let trimmed = trim_ascii_start(data);
        if matches!(trimmed.first(), Some(b'{' | b'['))
            && serde_json::from_slice::<IgnoredAny>(data).is_ok()
        {
            return 0.6;
        }
        0.0
    }

    fn render(&self, data: &[u8], _meta: &Metadata<'_>) -> Result<View, Error> {
        // serde_json checks the syntax (and nesting depth); the text is then laid out in order.
        serde_json::from_slice::<IgnoredAny>(data)
            .map_err(|err| Error::Decode(format!("invalid JSON: {err}")))?;
        let text = std::str::from_utf8(data)
            .map_err(|err| Error::Decode(format!("invalid JSON: {err}")))?;
        let mut renderer = Renderer {
            text,
            pos: 0,
            depth: 0,
            rows: Vec::new(),
            lines: Lines::default(),
            line: Vec::new(),
        };
        renderer.begin_row();
        renderer
            .value()
            .ok_or_else(|| Error::Decode("invalid JSON".into()))?;
        renderer.end_line();
        Ok(View {
            description: "JSON".into(),
            lines: renderer.lines.into_vec(),
            source_rows: renderer.rows,
        })
    }
}

fn trim_ascii_start(mut data: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = data.split_first() {
        if first.is_ascii_whitespace() {
            data = rest;
        } else {
            break;
        }
    }
    data
}

/// Lays out JSON already validated by serde_json, with members in payload order and numbers as
/// written. Its methods return `None` only if the two disagree.
struct Renderer<'a> {
    text: &'a str,
    pos: usize,
    depth: usize,
    /// One row per line, the current one included.
    rows: Vec<SourceRow>,
    lines: Lines,
    /// The spans of the current line.
    line: Vec<Span>,
}

impl<'a> Renderer<'a> {
    /// Starts the line of the next token.
    fn begin_row(&mut self) {
        self.skip_ws();
        self.start_line(self.pos);
    }

    fn start_line(&mut self, offset: usize) {
        self.rows.push(SourceRow { offset, end: None });
        if self.depth > 0 {
            self.push(TokenKind::Plain, "  ".repeat(self.depth));
        }
    }

    fn end_line(&mut self) {
        self.lines.push(Line::new(std::mem::take(&mut self.line)));
    }

    fn push(&mut self, kind: TokenKind, text: impl Into<String>) {
        self.line.push(Span::new(kind, text));
    }

    fn skip_ws(&mut self) {
        let rest = &self.text.as_bytes()[self.pos..];
        self.pos += rest.iter().take_while(|b| b.is_ascii_whitespace()).count();
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.text.as_bytes().get(self.pos).copied()
    }

    fn eat(&mut self, byte: u8) -> bool {
        let found = self.peek() == Some(byte);
        self.pos += usize::from(found);
        found
    }

    fn value(&mut self) -> Option<()> {
        match self.peek()? {
            b'{' => self.container(["{", "}"], Self::member),
            b'[' => self.container(["[", "]"], Self::value),
            b'"' => {
                let literal = self.string()?;
                self.push(TokenKind::String, display_string(literal));
                Some(())
            }
            b't' => self.word("true", TokenKind::Bool),
            b'f' => self.word("false", TokenKind::Bool),
            b'n' => self.word("null", TokenKind::Null),
            _ => self.number(),
        }
    }

    fn member(&mut self) -> Option<()> {
        let key = self.string()?;
        self.push(TokenKind::Key, display_string(key));
        if !self.eat(b':') {
            return None;
        }
        self.push(TokenKind::Punctuation, ": ");
        self.value()
    }

    /// Lays out an array or object, one item per line. Leaves off, still open, once the view is
    /// full.
    fn container(
        &mut self,
        [open, close]: [&'static str; 2],
        item: fn(&mut Self) -> Option<()>,
    ) -> Option<()> {
        let end = close.as_bytes()[0];
        self.pos += 1;
        if self.eat(end) {
            self.push(TokenKind::Punctuation, format!("{open}{close}"));
            return Some(());
        }
        self.push(TokenKind::Punctuation, open);
        let start = self.rows.len() - 1;
        self.depth += 1;
        loop {
            self.end_line();
            if self.lines.is_full() {
                return Some(());
            }
            self.begin_row();
            item(self)?;
            if self.lines.is_full() {
                return Some(());
            }
            if self.eat(end) {
                break;
            }
            if !self.eat(b',') {
                return None;
            }
            self.push(TokenKind::Punctuation, ",");
        }
        self.end_line();
        self.depth -= 1;
        self.rows[start].end = Some(self.rows.len());
        self.start_line(self.pos - 1);
        self.push(TokenKind::Punctuation, close);
        Some(())
    }

    fn word(&mut self, word: &'static str, kind: TokenKind) -> Option<()> {
        if !self.text[self.pos..].starts_with(word) {
            return None;
        }
        self.pos += word.len();
        self.push(kind, word);
        Some(())
    }

    fn number(&mut self) -> Option<()> {
        let rest = &self.text[self.pos..];
        let len = rest
            .bytes()
            .take_while(|b| b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E'))
            .count();
        if len == 0 {
            return None;
        }
        self.pos += len;
        self.push(TokenKind::Number, &rest[..len]);
        Some(())
    }

    /// Reads a string literal, quotes included.
    fn string(&mut self) -> Option<&'a str> {
        let start = self.pos;
        let bytes = self.text.as_bytes();
        let mut index = start + 1;
        while index < bytes.len() {
            match bytes[index] {
                b'\\' => index += 2,
                b'"' => {
                    self.pos = index + 1;
                    return Some(&self.text[start..=index]);
                }
                _ => index += 1,
            }
        }
        None
    }
}

/// A string literal re-encoded the way mitmproxy shows it (escapes such as `\u00e9`
/// decoded, the rest JSON-escaped).
fn display_string(literal: &str) -> String {
    serde_json::from_str::<String>(literal)
        .ok()
        .and_then(|text| serde_json::to_string(&text).ok())
        .unwrap_or_else(|| literal.to_owned())
}
