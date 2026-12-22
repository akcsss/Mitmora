//! JavaScript and CSS lightweight beautifiers and syntax highlighters.

use crate::lines::Lines;
use crate::{ContentView, Error, Line, MAX_RENDER_LINES, Metadata, Span, TokenKind, View};

/// Beautifies and highlights JavaScript bodies.
#[derive(Debug, Default, Clone, Copy)]
pub struct JavaScriptView;

impl ContentView for JavaScriptView {
    fn id(&self) -> &'static str {
        "javascript"
    }

    fn name(&self) -> &'static str {
        "JavaScript"
    }

    fn priority(&self, data: &[u8], meta: &Metadata<'_>) -> f32 {
        if data.is_empty() {
            return 0.0;
        }
        match meta.media_type().as_deref() {
            Some(
                "application/javascript"
                | "application/x-javascript"
                | "text/javascript"
                | "application/ecmascript"
                | "text/ecmascript",
            ) => 1.0,
            _ => 0.0,
        }
    }

    fn render(&self, data: &[u8], _meta: &Metadata<'_>) -> Result<View, Error> {
        let text = std::str::from_utf8(data)
            .map_err(|_| Error::Decode("JavaScript body is not valid UTF-8".into()))?;
        let formatted = beautify_braces(text);
        let lines: Lines = formatted.lines().map(highlight_js_line).collect();
        Ok(View::new("JavaScript", lines.into_vec()))
    }
}

/// Beautifies and highlights CSS bodies.
#[derive(Debug, Default, Clone, Copy)]
pub struct CssView;

impl ContentView for CssView {
    fn id(&self) -> &'static str {
        "css"
    }

    fn name(&self) -> &'static str {
        "CSS"
    }

    fn priority(&self, data: &[u8], meta: &Metadata<'_>) -> f32 {
        if !data.is_empty() && meta.media_type().as_deref() == Some("text/css") {
            1.0
        } else {
            0.0
        }
    }

    fn render(&self, data: &[u8], _meta: &Metadata<'_>) -> Result<View, Error> {
        let text = std::str::from_utf8(data)
            .map_err(|_| Error::Decode("CSS body is not valid UTF-8".into()))?;
        let formatted = beautify_braces(text);
        let lines: Lines = formatted.lines().map(highlight_css_line).collect();
        Ok(View::new("CSS", lines.into_vec()))
    }
}

/// Text being laid out line by line.
#[derive(Default)]
struct Layout {
    out: String,
    depth: usize,
    /// Whether the current line has content already.
    in_line: bool,
    lines: usize,
}

impl Layout {
    /// Appends to the current line, which starts with the indentation.
    fn push(&mut self, ch: char) {
        if !self.in_line {
            for _ in 0..self.depth {
                self.out.push_str("  ");
            }
            self.in_line = true;
        }
        self.out.push(ch);
    }

    /// Ends the current line; an empty one is dropped.
    fn end_line(&mut self) {
        if self.in_line {
            self.out.push('\n');
            self.in_line = false;
            self.lines += 1;
        }
    }
}

/// Simple brace-based beautifier that preserves string literals and comments. Stops at the
/// number of lines a view shows.
fn beautify_braces(source: &str) -> String {
    let mut layout = Layout::default();
    let mut chars = source.chars().peekable();
    let mut string_quote: Option<char> = None;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut paren_depth = 0usize;

    while layout.lines <= MAX_RENDER_LINES
        && let Some(ch) = chars.next()
    {
        if in_line_comment {
            if ch == '\n' {
                in_line_comment = false;
                layout.end_line();
            } else {
                layout.out.push(ch);
            }
            continue;
        }
        if in_block_comment {
            layout.out.push(ch);
            if ch == '*' && chars.next_if_eq(&'/').is_some() {
                layout.out.push('/');
                in_block_comment = false;
            }
            continue;
        }
        if let Some(q) = string_quote {
            layout.out.push(ch);
            if ch == '\\' {
                layout.out.extend(chars.next());
            } else if ch == q {
                string_quote = None;
            }
            continue;
        }

        match ch {
            '\r' => {}
            '\n' => layout.end_line(),
            ' ' | '\t' if !layout.in_line => {}
            '/' if matches!(chars.peek(), Some('/' | '*')) => {
                layout.push(ch);
                let kind = chars.next();
                layout.out.extend(kind);
                in_line_comment = kind == Some('/');
                in_block_comment = !in_line_comment;
            }
            '"' | '\'' | '`' => {
                string_quote = Some(ch);
                layout.push(ch);
            }
            '(' => {
                paren_depth += 1;
                layout.push(ch);
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                layout.push(ch);
            }
            '{' => {
                layout.push(ch);
                layout.end_line();
                layout.depth = (layout.depth + 1).min(32);
            }
            '}' => {
                layout.end_line();
                layout.depth = layout.depth.saturating_sub(1);
                layout.push(ch);
                if !matches!(chars.peek(), Some(';' | ',' | ')' | '}')) {
                    layout.end_line();
                }
            }
            ';' if paren_depth == 0 => {
                layout.push(ch);
                layout.end_line();
            }
            other => layout.push(other),
        }
    }

    layout.out
}

const JS_KEYWORDS: &[&str] = &[
    "async",
    "await",
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "default",
    "delete",
    "do",
    "else",
    "export",
    "extends",
    "false",
    "finally",
    "for",
    "from",
    "function",
    "if",
    "import",
    "in",
    "instanceof",
    "let",
    "new",
    "null",
    "return",
    "static",
    "super",
    "switch",
    "this",
    "throw",
    "true",
    "try",
    "typeof",
    "undefined",
    "var",
    "void",
    "while",
    "yield",
];

fn highlight_js_line(line: &str) -> Line {
    let mut spans = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let rest = &line[i..];
        if rest.starts_with("//") {
            spans.push(Span::new(TokenKind::Comment, rest));
            break;
        }
        if let Some(after) = rest.strip_prefix("/*") {
            let end = after.find("*/").map_or(rest.len(), |p| p + 4);
            spans.push(Span::new(TokenKind::Comment, &rest[..end]));
            i += end;
            continue;
        }
        let b = bytes[i];
        if matches!(b, b'"' | b'\'' | b'`') {
            let mut end = i + 1;
            while end < bytes.len() {
                if bytes[end] == b'\\' {
                    end = (end + 2).min(bytes.len());
                } else if bytes[end] == b {
                    end += 1;
                    break;
                } else {
                    end += 1;
                }
            }
            spans.push(Span::new(TokenKind::String, &line[i..end]));
            i = end;
            continue;
        }
        if b.is_ascii_digit() {
            let mut end = i + 1;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'.' || bytes[end] == b'_')
            {
                end += 1;
            }
            spans.push(Span::new(TokenKind::Number, &line[i..end]));
            i = end;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let mut end = i + 1;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'$')
            {
                end += 1;
            }
            let word = &line[i..end];
            let kind = if JS_KEYWORDS.contains(&word) {
                TokenKind::Keyword
            } else {
                TokenKind::Plain
            };
            spans.push(Span::new(kind, word));
            i = end;
            continue;
        }
        let ch_len = rest.chars().next().map_or(1, char::len_utf8);
        let kind = if matches!(
            b,
            b'{' | b'}' | b'(' | b')' | b'[' | b']' | b';' | b',' | b':'
        ) {
            TokenKind::Punctuation
        } else {
            TokenKind::Plain
        };
        spans.push(Span::new(kind, &line[i..i + ch_len]));
        i += ch_len;
    }

    Line::new(spans)
}

fn highlight_css_line(line: &str) -> Line {
    let trimmed = line.trim_start();
    let indent_len = line.len() - trimmed.len();
    let mut spans = Vec::new();
    if indent_len > 0 {
        spans.push(Span::new(TokenKind::Plain, &line[..indent_len]));
    }
    if trimmed.starts_with("/*") {
        spans.push(Span::new(TokenKind::Comment, trimmed));
        return Line::new(spans);
    }
    if trimmed.ends_with('{') || trimmed == "}" {
        let (selector, brace) = trimmed.split_at(trimmed.len() - 1);
        if !selector.is_empty() {
            spans.push(Span::new(TokenKind::Tag, selector));
        }
        spans.push(Span::new(TokenKind::Punctuation, brace));
        return Line::new(spans);
    }
    if let Some((prop, rest)) = trimmed.split_once(':') {
        spans.push(Span::new(TokenKind::Key, prop));
        spans.push(Span::new(TokenKind::Punctuation, ":"));
        if let Some(val) = rest.strip_suffix(';') {
            spans.push(Span::new(TokenKind::String, val));
            spans.push(Span::new(TokenKind::Punctuation, ";"));
        } else {
            spans.push(Span::new(TokenKind::String, rest));
        }
        return Line::new(spans);
    }
    spans.push(Span::new(TokenKind::Plain, trimmed));
    Line::new(spans)
}
