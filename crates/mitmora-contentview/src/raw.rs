//! Raw text and hexadecimal dump content views.

use crate::lines::Lines;
use crate::{ContentView, Error, Line, Metadata, Span, TokenKind, View};

/// Renders the body as UTF-8 text (lossy for invalid byte sequences).
#[derive(Debug, Default, Clone, Copy)]
pub struct RawView;

impl ContentView for RawView {
    fn id(&self) -> &'static str {
        "raw"
    }

    fn name(&self) -> &'static str {
        "Raw"
    }

    fn priority(&self, data: &[u8], meta: &Metadata<'_>) -> f32 {
        if data.is_empty() {
            return 0.1;
        }
        if let Some(media) = meta.media_type()
            && (media.starts_with("text/") || media.ends_with("+xml") || media.ends_with("+json"))
        {
            return 0.2;
        }
        if is_mostly_text(data) { 0.15 } else { 0.01 }
    }

    fn render(&self, data: &[u8], _meta: &Metadata<'_>) -> Result<View, Error> {
        let text = String::from_utf8_lossy(data);
        let lines: Lines = text
            .split('\n')
            .filter(|_| !text.is_empty())
            .map(|line| Line::plain(line.strip_suffix('\r').unwrap_or(line)))
            .collect();
        Ok(View::new("Raw", lines.into_vec()))
    }
}

/// Renders the body as a classic 16-bytes-per-line hex + ASCII dump.
#[derive(Debug, Default, Clone, Copy)]
pub struct HexView;

impl ContentView for HexView {
    fn id(&self) -> &'static str {
        "hex"
    }

    fn name(&self) -> &'static str {
        "Hex Dump"
    }

    fn priority(&self, data: &[u8], _meta: &Metadata<'_>) -> f32 {
        if data.is_empty() {
            return 0.0;
        }
        if is_mostly_text(data) { 0.02 } else { 0.1 }
    }

    fn render(&self, data: &[u8], _meta: &Metadata<'_>) -> Result<View, Error> {
        let lines: Lines = data.chunks(16).enumerate().map(hex_line).collect();
        Ok(View::new("Hex Dump", lines.into_vec()))
    }
}

fn hex_line((row, chunk): (usize, &[u8])) -> Line {
    use std::fmt::Write as _;

    let offset = format!("{:08x}  ", row * 16);
    let mut hex = String::with_capacity(49);
    for i in 0..16 {
        if i == 8 {
            hex.push(' ');
        }
        if let Some(byte) = chunk.get(i) {
            let _ = write!(hex, "{byte:02x} ");
        } else {
            hex.push_str("   ");
        }
    }
    let mut ascii = String::with_capacity(chunk.len() + 3);
    ascii.push_str(" |");
    for &byte in chunk {
        if (0x20..=0x7e).contains(&byte) {
            ascii.push(byte as char);
        } else {
            ascii.push('.');
        }
    }
    ascii.push('|');
    Line::new(vec![
        Span::new(TokenKind::Offset, offset),
        Span::new(TokenKind::Hex, hex),
        Span::new(TokenKind::Plain, ascii),
    ])
}

/// `bytes` as one hexadecimal number.
pub(crate) fn hex_inline(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(bytes.len() * 2 + 2);
    out.push_str("0x");
    for &byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Returns whether a sample of `data` looks like UTF-8 text without control bytes.
pub(crate) fn is_mostly_text(data: &[u8]) -> bool {
    let sample = &data[..data.len().min(512)];
    if sample.contains(&0) {
        return false;
    }
    if std::str::from_utf8(sample).is_ok() {
        let control = sample
            .iter()
            .filter(|&&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r'))
            .count();
        return control * 10 <= sample.len();
    }
    // A truncated multibyte UTF-8 sequence at the end of the 512-byte slice is still valid text.
    match std::str::from_utf8(sample) {
        Ok(_) => true,
        Err(err) => err.error_len().is_none() && err.valid_up_to() + 4 >= sample.len(),
    }
}
