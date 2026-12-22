//! URL-encoded and multipart form content views.
//!
//! Behaviour ported from mitmproxy `contentviews/_view_urlencoded.py` and `_view_multipart.py`
//! (v12.2.3, MIT).

use mitmora_model::urlencoded;

use crate::lines::Lines;
use crate::{ContentView, Error, Line, Metadata, Span, TokenKind, View};

/// Renders `application/x-www-form-urlencoded` bodies as decoded `key = value` pairs.
#[derive(Debug, Default, Clone, Copy)]
pub struct UrlEncodedView;

impl ContentView for UrlEncodedView {
    fn id(&self) -> &'static str {
        "urlencoded"
    }

    fn name(&self) -> &'static str {
        "URL-encoded"
    }

    fn priority(&self, data: &[u8], meta: &Metadata<'_>) -> f32 {
        if !data.is_empty()
            && meta.media_type().as_deref() == Some("application/x-www-form-urlencoded")
        {
            1.0
        } else {
            0.0
        }
    }

    fn render(&self, data: &[u8], _meta: &Metadata<'_>) -> Result<View, Error> {
        let text = std::str::from_utf8(data)
            .map_err(|_| Error::Decode("URL-encoded form is not valid UTF-8".into()))?;
        let lines: Lines = urlencoded::parse_pairs(text)
            .into_iter()
            .map(|(key, value)| {
                Line::new(vec![
                    Span::new(TokenKind::Key, key),
                    Span::new(TokenKind::Punctuation, ": "),
                    Span::new(TokenKind::String, value),
                ])
            })
            .collect();
        Ok(View::new("URL-encoded form", lines.into_vec()))
    }
}

/// Renders `multipart/*` bodies into per-part headers and content summaries.
#[derive(Debug, Default, Clone, Copy)]
pub struct MultipartView;

impl ContentView for MultipartView {
    fn id(&self) -> &'static str {
        "multipart"
    }

    fn name(&self) -> &'static str {
        "Multipart Form"
    }

    fn priority(&self, data: &[u8], meta: &Metadata<'_>) -> f32 {
        if !data.is_empty()
            && meta
                .media_type()
                .is_some_and(|media| media.starts_with("multipart/"))
        {
            1.0
        } else {
            0.0
        }
    }

    fn render(&self, data: &[u8], meta: &Metadata<'_>) -> Result<View, Error> {
        let boundary = meta
            .param("boundary")
            .ok_or_else(|| Error::Decode("multipart Content-Type has no boundary".into()))?;
        // RFC 2046 §5.1.1 caps a boundary at 70 characters. A longer one comes from a broken
        // or hostile peer; the body is then shown raw instead.
        if boundary.is_empty() || boundary.len() > MAX_BOUNDARY_LEN {
            return Err(Error::Decode(format!(
                "multipart boundary must be 1-{MAX_BOUNDARY_LEN} characters"
            )));
        }
        let delimiter = format!("--{boundary}");
        let delim = delimiter.as_bytes();
        let parts = multipart_ranges(data, delim);
        if parts.is_empty() {
            return Err(Error::Decode(
                "multipart body contains no boundary parts".into(),
            ));
        }

        let mut lines = Lines::default();
        for (index, part) in parts.iter().enumerate() {
            if lines.is_full() {
                break;
            }
            if index > 0 {
                lines.push(Line::plain(""));
            }
            let (headers, body) = split_part_headers(&data[part.clone()]);
            let name = extract_disposition_field(&headers, "name");
            let filename = extract_disposition_field(&headers, "filename");
            let title = match (name, filename) {
                (Some(n), Some(f)) => format!("Part {} (name={n}, filename={f})", index + 1),
                (Some(n), None) => format!("Part {} (name={n})", index + 1),
                _ => format!("Part {}", index + 1),
            };
            lines.push(Line::new(vec![Span::new(TokenKind::Header, title)]));
            for (k, v) in &headers {
                lines.push(Line::new(vec![
                    Span::new(TokenKind::Plain, "  "),
                    Span::new(TokenKind::Key, k),
                    Span::new(TokenKind::Punctuation, ": "),
                    Span::new(TokenKind::Plain, v),
                ]));
            }
            if body.is_empty() {
                lines.push(Line::new(vec![
                    Span::new(TokenKind::Plain, "  "),
                    Span::new(TokenKind::Comment, "<empty>"),
                ]));
            } else if crate::raw::is_mostly_text(body) {
                let text = String::from_utf8_lossy(body);
                for line in text.lines() {
                    lines.push(Line::new(vec![
                        Span::new(TokenKind::Plain, "  "),
                        Span::new(TokenKind::String, line),
                    ]));
                }
            } else {
                lines.push(Line::new(vec![
                    Span::new(TokenKind::Plain, "  "),
                    Span::new(
                        TokenKind::Comment,
                        format!("<binary data: {} bytes>", body.len()),
                    ),
                ]));
            }
        }
        Ok(View::new("Multipart form", lines.into_vec()))
    }
}

/// The longest boundary RFC 2046 allows.
const MAX_BOUNDARY_LEN: usize = 70;

/// Header byte ranges for the editor, excluding the blank line and all file data.
pub fn multipart_header_ranges(data: &[u8], content_type: &str) -> Vec<std::ops::Range<usize>> {
    let Some(boundary) = Metadata::with_content_type(content_type)
        .param("boundary")
        .filter(|b| !b.is_empty() && b.len() <= MAX_BOUNDARY_LEN)
    else {
        return Vec::new();
    };
    multipart_ranges(data, format!("--{boundary}").as_bytes())
        .into_iter()
        .filter_map(|span| {
            let bytes = &data[span.clone()];
            let n = header_end(bytes)?.0;
            Some(span.start..span.start + n)
        })
        .collect()
}

fn multipart_ranges(data: &[u8], delim: &[u8]) -> Vec<std::ops::Range<usize>> {
    let mut parts = Vec::new();
    let mut start = None;
    for pos in memchr::memmem::find_iter(data, delim) {
        // A matching substring inside a file must not expose file bytes as editable headers.
        if pos != 0 && data[pos - 1] != b'\n' {
            continue;
        }
        let after = pos + delim.len();
        let tail = &data[after..];
        let close = tail.starts_with(b"--");
        let ending = if close { &tail[2..] } else { tail };
        let line = if ending.starts_with(b"\r\n") {
            2
        } else if ending.starts_with(b"\n") {
            1
        } else if close && ending.is_empty() {
            0
        } else {
            continue;
        };
        if let Some(begin) = start {
            let mut end = pos;
            if end > begin && data[end - 1] == b'\n' {
                end -= 1;
            }
            if end > begin && data[end - 1] == b'\r' {
                end -= 1;
            }
            parts.push(begin..end);
        }
        if close {
            break;
        }
        start = Some(after + line);
    }
    parts
}

fn header_end(part: &[u8]) -> Option<(usize, usize)> {
    match (
        find_subslice(part, b"\r\n\r\n"),
        find_subslice(part, b"\n\n"),
    ) {
        (Some(a), Some(b)) if b < a => Some((b, 2)),
        (Some(n), _) => Some((n, 4)),
        (_, Some(n)) => Some((n, 2)),
        _ => None,
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(haystack, needle)
}

fn split_part_headers(part: &[u8]) -> (Vec<(String, String)>, &[u8]) {
    let Some((pos, sep)) = header_end(part) else {
        return (Vec::new(), part);
    };
    let (head_bytes, body) = (&part[..pos], &part[pos + sep..]);
    let head_str = String::from_utf8_lossy(head_bytes);
    let headers = head_str
        .lines()
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_owned(), v.trim().to_owned()))
        })
        .collect();
    (headers, body)
}

fn extract_disposition_field(headers: &[(String, String)], field: &str) -> Option<String> {
    let disp = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-disposition"))
        .map(|(_, v)| v.as_str())?;
    for segment in disp.split(';') {
        let segment = segment.trim();
        if let Some((k, v)) = segment.split_once('=')
            && k.trim().eq_ignore_ascii_case(field)
        {
            return Some(v.trim().trim_matches('"').to_owned());
        }
    }
    None
}
