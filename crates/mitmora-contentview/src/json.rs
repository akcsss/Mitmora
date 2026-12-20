//! JSON content view.
//!
//! Behaviour ported from mitmproxy `contentviews/_view_json.py` (v12.2.3, MIT). Like
//! mitmproxy, members keep the order of the payload and numbers are shown as written, so a
//! 30-digit id is not rounded through a float.

use serde::de::IgnoredAny;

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
        // serde_json checks the syntax (and nesting depth); the tree is then read in order.
        serde_json::from_slice::<IgnoredAny>(data)
            .map_err(|err| Error::Decode(format!("invalid JSON: {err}")))?;
        let text = std::str::from_utf8(data)
            .map_err(|err| Error::Decode(format!("invalid JSON: {err}")))?;
        let mut parser = Parser {
            text,
            pos: 0,
            rows: Vec::new(),
        };
        parser.begin_row();
        let value = parser
            .value()
            .ok_or_else(|| Error::Decode("invalid JSON".into()))?;
        let mut lines = Vec::new();
        let mut current = Vec::new();
        format_value(&value, 0, &mut current, &mut lines);
        if !current.is_empty() {
            lines.push(Line::new(current));
        }
        debug_assert_eq!(parser.rows.len(), lines.len());
        Ok(View {
            description: "JSON".into(),
            lines,
            source_rows: parser.rows,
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

fn push_indent(spans: &mut Vec<Span>, depth: usize) {
    if depth > 0 {
        spans.push(Span::new(TokenKind::Plain, "  ".repeat(depth)));
    }
}

/// A JSON value with members in payload order and numbers as written.
enum Node<'a> {
    Null,
    Bool(bool),
    Number(&'a str),
    /// The string literal as written, quotes included.
    String(&'a str),
    Array(Vec<Node<'a>>),
    Object(Vec<(&'a str, Node<'a>)>),
}

/// Reads JSON already validated by serde_json; `None` only if the two disagree.
struct Parser<'a> {
    text: &'a str,
    pos: usize,
    rows: Vec<SourceRow>,
}

impl<'a> Parser<'a> {
    fn begin_row(&mut self) {
        self.skip_ws();
        self.rows.push(SourceRow {
            offset: self.pos,
            end: None,
        });
    }

    fn close_row(&mut self, start: usize) {
        self.rows[start].end = Some(self.rows.len());
        self.rows.push(SourceRow {
            offset: self.pos - 1,
            end: None,
        });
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
        if self.peek() == Some(byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn value(&mut self) -> Option<Node<'a>> {
        match self.peek()? {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => self.string().map(Node::String),
            b't' => self.word("true").map(|()| Node::Bool(true)),
            b'f' => self.word("false").map(|()| Node::Bool(false)),
            b'n' => self.word("null").map(|()| Node::Null),
            _ => self.number().map(Node::Number),
        }
    }

    fn word(&mut self, word: &str) -> Option<()> {
        self.text[self.pos..]
            .starts_with(word)
            .then(|| self.pos += word.len())
    }

    fn number(&mut self) -> Option<&'a str> {
        let start = self.pos;
        let rest = &self.text.as_bytes()[start..];
        let len = rest
            .iter()
            .take_while(|b| b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E'))
            .count();
        (len > 0).then(|| {
            self.pos += len;
            &self.text[start..start + len]
        })
    }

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

    fn array(&mut self) -> Option<Node<'a>> {
        self.pos += 1;
        let mut items = Vec::new();
        if self.eat(b']') {
            return Some(Node::Array(items));
        }
        let start = self.rows.len() - 1;
        loop {
            self.begin_row();
            items.push(self.value()?);
            if self.eat(b']') {
                self.close_row(start);
                return Some(Node::Array(items));
            }
            if !self.eat(b',') {
                return None;
            }
        }
    }

    fn object(&mut self) -> Option<Node<'a>> {
        self.pos += 1;
        let mut members = Vec::new();
        if self.eat(b'}') {
            return Some(Node::Object(members));
        }
        let start = self.rows.len() - 1;
        loop {
            self.begin_row();
            let key = self.string()?;
            if !self.eat(b':') {
                return None;
            }
            members.push((key, self.value()?));
            if self.eat(b'}') {
                self.close_row(start);
                return Some(Node::Object(members));
            }
            if !self.eat(b',') {
                return None;
            }
        }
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

fn format_value(value: &Node<'_>, depth: usize, current: &mut Vec<Span>, lines: &mut Vec<Line>) {
    match value {
        Node::Null => current.push(Span::new(TokenKind::Null, "null")),
        Node::Bool(b) => current.push(Span::new(
            TokenKind::Bool,
            if *b { "true" } else { "false" },
        )),
        Node::Number(n) => current.push(Span::new(TokenKind::Number, *n)),
        Node::String(s) => current.push(Span::new(TokenKind::String, display_string(s))),
        Node::Array(items) => {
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
        Node::Object(map) => {
            if map.is_empty() {
                current.push(Span::new(TokenKind::Punctuation, "{}"));
                return;
            }
            current.push(Span::new(TokenKind::Punctuation, "{"));
            lines.push(Line::new(std::mem::take(current)));
            let len = map.len();
            for (index, (key, val)) in map.iter().enumerate() {
                push_indent(current, depth + 1);
                current.push(Span::new(TokenKind::Key, display_string(key)));
                current.push(Span::new(TokenKind::Punctuation, ": "));
                format_value(val, depth + 1, current, lines);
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
