//! XML and HTML lightweight formatter and syntax highlighter.

use crate::lines::Lines;
use crate::{ContentView, Error, Line, Metadata, Span, TokenKind, View};

/// Pretty-prints and highlights XML and HTML bodies.
#[derive(Debug, Default, Clone, Copy)]
pub struct XmlHtmlView;

impl ContentView for XmlHtmlView {
    fn id(&self) -> &'static str {
        "xml_html"
    }

    fn name(&self) -> &'static str {
        "XML/HTML"
    }

    fn priority(&self, data: &[u8], meta: &Metadata<'_>) -> f32 {
        if data.is_empty() {
            return 0.0;
        }
        if let Some(media) = meta.media_type()
            && (media == "text/html"
                || media == "application/xhtml+xml"
                || media == "text/xml"
                || media == "application/xml"
                || media.ends_with("+xml"))
        {
            return 1.0;
        }
        let trimmed = trim_start(data);
        if trimmed.starts_with(b"<?xml")
            || trimmed.starts_with(b"<!DOCTYPE")
            || trimmed.starts_with(b"<!doctype")
            || trimmed.starts_with(b"<html")
            || trimmed.starts_with(b"<HTML")
        {
            return 0.6;
        }
        0.0
    }

    fn render(&self, data: &[u8], _meta: &Metadata<'_>) -> Result<View, Error> {
        let text = std::str::from_utf8(data)
            .map_err(|_| Error::Decode("XML/HTML body is not valid UTF-8".into()))?;
        let mut lines = Lines::default();
        let mut depth = 0usize;
        let bytes = text.as_bytes();
        let mut i = 0;

        while i < bytes.len() && !lines.is_full() {
            if bytes[i] == b'<' {
                if text[i..].starts_with("<!--") {
                    let end = text[i + 4..]
                        .find("-->")
                        .map_or(bytes.len(), |pos| i + 4 + pos + 3);
                    let comment = &text[i..end];
                    for line in comment.lines() {
                        lines.push(indented(depth, vec![Span::new(TokenKind::Comment, line)]));
                    }
                    i = end;
                } else {
                    let end = find_tag_end(text, i);
                    let tag = &text[i..end];
                    let is_closing = tag.starts_with("</");
                    let is_special = tag.starts_with("<?") || tag.starts_with("<!");
                    let is_self_closing = tag.ends_with("/>") || is_void_html_tag(tag);
                    if is_closing {
                        depth = depth.saturating_sub(1);
                    }
                    lines.push(indented(depth, highlight_tag(tag)));
                    if !is_closing && !is_special && !is_self_closing {
                        depth = (depth + 1).min(64);
                    }
                    i = end;
                }
            } else {
                let end = text[i..].find('<').map_or(bytes.len(), |pos| i + pos);
                let chunk = text[i..end].trim();
                if !chunk.is_empty() {
                    for line in chunk.lines() {
                        let trimmed = line.trim();
                        if !trimmed.is_empty() {
                            lines.push(indented(depth, vec![Span::new(TokenKind::Plain, trimmed)]));
                        }
                    }
                }
                i = end;
            }
        }

        Ok(View::new("XML/HTML", lines.into_vec()))
    }
}

fn trim_start(mut data: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = data.split_first() {
        if b.is_ascii_whitespace() {
            data = rest;
        } else {
            break;
        }
    }
    data
}

fn find_tag_end(text: &str, start: usize) -> usize {
    let bytes = text.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) if b == q => quote = None,
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return i + 1,
            _ => {}
        }
        i += 1;
    }
    bytes.len()
}

fn is_void_html_tag(tag: &str) -> bool {
    let inner = tag
        .trim_start_matches('<')
        .trim_end_matches('>')
        .split_ascii_whitespace()
        .next()
        .unwrap_or("");
    matches!(
        inner.to_ascii_lowercase().as_str(),
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn indented(depth: usize, mut spans: Vec<Span>) -> Line {
    if depth > 0 {
        spans.insert(0, Span::new(TokenKind::Plain, "  ".repeat(depth)));
    }
    Line::new(spans)
}

fn highlight_tag(tag: &str) -> Vec<Span> {
    if tag.starts_with("<!") || tag.starts_with("<?") {
        return vec![Span::new(TokenKind::Comment, tag)];
    }
    let mut spans = Vec::new();
    let (prefix, rest) = if let Some(r) = tag.strip_prefix("</") {
        ("</", r)
    } else if let Some(r) = tag.strip_prefix('<') {
        ("<", r)
    } else {
        return vec![Span::new(TokenKind::Plain, tag)];
    };
    let (body, suffix) = if let Some(b) = rest.strip_suffix("/>") {
        (b, "/>")
    } else if let Some(b) = rest.strip_suffix('>') {
        (b, ">")
    } else {
        (rest, "")
    };
    spans.push(Span::new(TokenKind::Punctuation, prefix));

    let name_end = body
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(body.len());
    spans.push(Span::new(TokenKind::Tag, &body[..name_end]));

    let mut attrs = &body[name_end..];
    while !attrs.is_empty() {
        let ws_end = attrs
            .find(|c: char| !c.is_ascii_whitespace())
            .unwrap_or(attrs.len());
        if ws_end > 0 {
            spans.push(Span::new(TokenKind::Plain, &attrs[..ws_end]));
            attrs = &attrs[ws_end..];
            if attrs.is_empty() {
                break;
            }
        }
        let attr_end = attrs
            .find(|c: char| c == '=' || c.is_ascii_whitespace())
            .unwrap_or(attrs.len());
        if attr_end > 0 {
            spans.push(Span::new(TokenKind::Attr, &attrs[..attr_end]));
            attrs = &attrs[attr_end..];
        }
        if let Some(after_eq) = attrs.strip_prefix('=') {
            spans.push(Span::new(TokenKind::Punctuation, "="));
            attrs = after_eq;
            if let Some(first) = attrs.chars().next() {
                if first == '"' || first == '\'' {
                    let end = attrs[1..].find(first).map_or(attrs.len(), |pos| pos + 2);
                    spans.push(Span::new(TokenKind::String, &attrs[..end]));
                    attrs = &attrs[end..];
                } else {
                    let end = attrs
                        .find(|c: char| c.is_ascii_whitespace())
                        .unwrap_or(attrs.len());
                    spans.push(Span::new(TokenKind::String, &attrs[..end]));
                    attrs = &attrs[end..];
                }
            }
        } else if attr_end == 0 {
            let ch = attrs.chars().next().map_or(1, char::len_utf8);
            spans.push(Span::new(TokenKind::Plain, &attrs[..ch]));
            attrs = &attrs[ch..];
        }
    }

    if !suffix.is_empty() {
        spans.push(Span::new(TokenKind::Punctuation, suffix));
    }
    spans
}
