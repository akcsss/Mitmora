//! URL-encoded and multipart form content views.
//!
//! Behaviour ported from mitmproxy `contentviews/_view_urlencoded.py` and `_view_multipart.py`
//! (v12.2.3, MIT).

use mitmora_model::urlencoded;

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
        let lines = urlencoded::parse_pairs(text)
            .into_iter()
            .map(|(key, value)| {
                Line::new(vec![
                    Span::new(TokenKind::Key, key),
                    Span::new(TokenKind::Punctuation, ": "),
                    Span::new(TokenKind::String, value),
                ])
            })
            .collect();
        Ok(View::new("URL-encoded form", lines))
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
        let parts = split_multipart(data, delim);
        if parts.is_empty() {
            return Err(Error::Decode(
                "multipart body contains no boundary parts".into(),
            ));
        }

        let mut lines = Vec::new();
        for (index, part) in parts.iter().enumerate() {
            if index > 0 {
                lines.push(Line::plain(""));
            }
            let (headers, body) = split_part_headers(part);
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
        Ok(View::new("Multipart form", lines))
    }
}

/// The longest boundary RFC 2046 allows.
const MAX_BOUNDARY_LEN: usize = 70;

fn split_multipart<'a>(data: &'a [u8], delim: &[u8]) -> Vec<&'a [u8]> {
    // One linear-time searcher for the whole body (a naive window scan is O(n·m)).
    let positions: Vec<usize> = memchr::memmem::find_iter(data, delim).collect();
    let mut parts = Vec::new();
    for pair in positions.windows(2) {
        let mut start = pair[0] + delim.len();
        if data[start..].starts_with(b"--") {
            break;
        }
        if data[start..].starts_with(b"\r\n") {
            start += 2;
        } else if data[start..].starts_with(b"\n") {
            start += 1;
        }
        let mut end = pair[1];
        if end >= start + 2 && &data[end - 2..end] == b"\r\n" {
            end -= 2;
        } else if end > start && data[end - 1] == b'\n' {
            end -= 1;
        }
        if start <= end {
            parts.push(&data[start..end]);
        }
    }
    parts
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(haystack, needle)
}

fn split_part_headers(part: &[u8]) -> (Vec<(String, String)>, &[u8]) {
    let (head_bytes, body) = if let Some(pos) = find_subslice(part, b"\r\n\r\n") {
        (&part[..pos], &part[pos + 4..])
    } else if let Some(pos) = find_subslice(part, b"\n\n") {
        (&part[..pos], &part[pos + 2..])
    } else {
        return (Vec::new(), part);
    };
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
