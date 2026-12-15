//! Image metadata content view (PNG, JPEG, GIF, WebP, BMP, ICO, SVG).

use crate::{ContentView, Error, Line, Metadata, Span, TokenKind, View};

/// Extracts dimensions and format metadata from common image headers without decoding pixels.
#[derive(Debug, Default, Clone, Copy)]
pub struct ImageView;

impl ContentView for ImageView {
    fn id(&self) -> &'static str {
        "image"
    }

    fn name(&self) -> &'static str {
        "Image"
    }

    fn priority(&self, data: &[u8], meta: &Metadata<'_>) -> f32 {
        if data.is_empty() {
            return 0.0;
        }
        if let Some(media) = meta.media_type()
            && media.starts_with("image/")
        {
            return 1.0;
        }
        if sniff_image(data).is_some() {
            0.5
        } else {
            0.0
        }
    }

    fn render(&self, data: &[u8], meta: &Metadata<'_>) -> Result<View, Error> {
        let info = sniff_image(data)
            .or_else(|| {
                meta.media_type()
                    .filter(|m| m.starts_with("image/"))
                    .map(|m| ImageInfo {
                        format: m.to_owned(),
                        width: None,
                        height: None,
                        detail: None,
                    })
            })
            .ok_or_else(|| Error::Decode("unrecognized image format".into()))?;

        let mut lines = vec![kv("Format", &info.format)];
        if let (Some(w), Some(h)) = (info.width, info.height) {
            lines.push(kv("Dimensions", &format!("{w} x {h} px")));
        }
        if let Some(detail) = &info.detail {
            lines.push(kv("Details", detail));
        }
        lines.push(kv("Size", &format!("{} bytes", data.len())));
        Ok(View::new(format!("Image ({})", info.format), lines))
    }
}

struct ImageInfo {
    format: String,
    width: Option<u32>,
    height: Option<u32>,
    detail: Option<String>,
}

fn kv(key: &str, value: &str) -> Line {
    Line::new(vec![
        Span::new(TokenKind::Key, key),
        Span::new(TokenKind::Punctuation, ": "),
        Span::new(TokenKind::String, value),
    ])
}

fn sniff_image(data: &[u8]) -> Option<ImageInfo> {
    if data.len() >= 24 && &data[0..8] == b"\x89PNG\r\n\x1a\n" && &data[12..16] == b"IHDR" {
        let width = u32::from_be_bytes([data[16], data[17], data[18], data[19]]);
        let height = u32::from_be_bytes([data[20], data[21], data[22], data[23]]);
        let bit_depth = data.get(24).copied();
        let color_type = data.get(25).copied();
        let detail = match (bit_depth, color_type) {
            (Some(bits), Some(ct)) => Some(format!("{bits}-bit, color type {ct}")),
            _ => None,
        };
        return Some(ImageInfo {
            format: "PNG".into(),
            width: Some(width),
            height: Some(height),
            detail,
        });
    }
    if data.len() >= 10 && (&data[0..6] == b"GIF87a" || &data[0..6] == b"GIF89a") {
        let width = u16::from_le_bytes([data[6], data[7]]) as u32;
        let height = u16::from_le_bytes([data[8], data[9]]) as u32;
        return Some(ImageInfo {
            format: String::from_utf8_lossy(&data[0..6]).into_owned(),
            width: Some(width),
            height: Some(height),
            detail: None,
        });
    }
    if data.len() >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff {
        let (width, height) = jpeg_dimensions(data).unzip();
        return Some(ImageInfo {
            format: "JPEG".into(),
            width,
            height,
            detail: None,
        });
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        let (width, height) = webp_dimensions(data).unzip();
        return Some(ImageInfo {
            format: "WebP".into(),
            width,
            height,
            detail: None,
        });
    }
    if data.len() >= 26 && &data[0..2] == b"BM" {
        let width = i32::from_le_bytes([data[18], data[19], data[20], data[21]]).unsigned_abs();
        let height = i32::from_le_bytes([data[22], data[23], data[24], data[25]]).unsigned_abs();
        return Some(ImageInfo {
            format: "BMP".into(),
            width: Some(width),
            height: Some(height),
            detail: None,
        });
    }
    if data.len() >= 6 && &data[0..4] == b"\x00\x00\x01\x00" {
        let count = u16::from_le_bytes([data[4], data[5]]);
        return Some(ImageInfo {
            format: "ICO".into(),
            width: None,
            height: None,
            detail: Some(format!("{count} icon(s)")),
        });
    }
    if let Ok(text) = std::str::from_utf8(&data[..data.len().min(256)])
        && text.contains("<svg")
    {
        return Some(ImageInfo {
            format: "SVG".into(),
            width: None,
            height: None,
            detail: Some("vector image".into()),
        });
    }
    None
}

fn jpeg_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    let mut i = 2;
    while i + 4 <= data.len() {
        if data[i] != 0xff {
            i += 1;
            continue;
        }
        while i < data.len() && data[i] == 0xff {
            i += 1;
        }
        if i >= data.len() {
            break;
        }
        let marker = data[i];
        i += 1;
        if marker == 0xd9 || marker == 0xda {
            break;
        }
        if matches!(marker, 0xd0..=0xd8 | 0x01) {
            continue;
        }
        if i + 2 > data.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([data[i], data[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > data.len() {
            break;
        }
        if matches!(
            marker,
            0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf
        ) && seg_len >= 7
        {
            let height = u16::from_be_bytes([data[i + 3], data[i + 4]]) as u32;
            let width = u16::from_be_bytes([data[i + 5], data[i + 6]]) as u32;
            return Some((width, height));
        }
        i += seg_len;
    }
    None
}

fn webp_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() < 30 {
        return None;
    }
    match &data[12..16] {
        b"VP8 " if data[23..26] == [0x9d, 0x01, 0x2a] => {
            let w = (u16::from_le_bytes([data[26], data[27]]) & 0x3fff) as u32;
            let h = (u16::from_le_bytes([data[28], data[29]]) & 0x3fff) as u32;
            Some((w, h))
        }
        b"VP8L" if data[20] == 0x2f => {
            let bits = u32::from_le_bytes([data[21], data[22], data[23], data[24]]);
            let w = (bits & 0x3fff) + 1;
            let h = ((bits >> 14) & 0x3fff) + 1;
            Some((w, h))
        }
        b"VP8X" => {
            let w = 1 + u32::from_le_bytes([data[24], data[25], data[26], 0]);
            let h = 1 + u32::from_le_bytes([data[27], data[28], data[29], 0]);
            Some((w, h))
        }
        _ => None,
    }
}
