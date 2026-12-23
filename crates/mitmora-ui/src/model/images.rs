//! Saving and copying captured images, one at a time or a selection into a folder.

use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use egui::ColorImage;
use image::ImageReader;
use mitmora_model::urlencoded::percent_decode;
use mitmora_model::{Flow, FlowId, Headers, HttpFlow};
use mitmora_runtime::{FlowService, HttpPart, Runtime};

use super::payload::{SaveData, extension, safe_file_name};
use super::{AppViewModel, FlowScope};

/// What became of images saved into a folder.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct SavedImages {
    pub(super) folder: String,
    pub(super) saved: usize,
    pub(super) failed: usize,
}

/// Whether a body with these headers is an image.
pub(crate) fn is_image(headers: &Headers) -> bool {
    let content_type = headers.get_str("content-type").unwrap_or_default();
    content_type
        .trim_start()
        .get(..6)
        .is_some_and(|start| start.eq_ignore_ascii_case("image/"))
}

/// Decodes an image, scaled down to fit `max_side` pixels, with its original size.
pub(crate) fn decode_image(bytes: &[u8], max_side: u32) -> Option<(ColorImage, u32, u32)> {
    // Refuse decompression bombs before allocating a pixel buffer, even for a thumbnail.
    const MAX_PIXELS: u64 = 16 * 1024 * 1024;
    let reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .ok()?;
    let format = reader.format()?;
    let (w, h) = reader.into_dimensions().ok()?;
    if w == 0 || h == 0 || u64::from(w) * u64::from(h) > MAX_PIXELS {
        return None;
    }
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    let mut limits = image::Limits::default();
    limits.max_alloc = Some(128 << 20);
    reader.limits(limits);
    let image = reader.decode().ok()?;
    let pixels = if w.max(h) > max_side {
        image.thumbnail(max_side, max_side)
    } else {
        image
    }
    .into_rgba8();
    let size = [pixels.width() as usize, pixels.height() as usize];
    Some((ColorImage::from_rgba_unmultiplied(size, &pixels), w, h))
}

/// The file name of a response image: the one in its URL, with a fitting extension.
fn image_name(http: &HttpFlow) -> String {
    let path = String::from_utf8_lossy(&http.request.path);
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let name = percent_decode(path.trim_end_matches('/').rsplit('/').next().unwrap_or(""));
    let name = safe_file_name(&name).unwrap_or_else(|| "image".to_owned());
    let known = name.rsplit_once('.').is_some_and(|(stem, ext)| {
        const EXTENSIONS: [&str; 10] = [
            "png", "jpg", "jpeg", "gif", "webp", "bmp", "svg", "ico", "avif", "apng",
        ];
        !stem.is_empty()
            && EXTENSIONS
                .iter()
                .any(|known| ext.eq_ignore_ascii_case(known))
    });
    if known {
        return name;
    }
    let headers = http.response.as_ref().map(|response| &response.headers);
    let extension = headers.map_or("bin", |headers| extension(headers, HttpPart::Decoded));
    format!("{name}.{extension}")
}

/// `name` in `folder`, numbered if there is such a file already.
fn free_path(folder: &Path, name: &str) -> PathBuf {
    let (stem, extension) = name.rsplit_once('.').unwrap_or((name, "bin"));
    let mut path = folder.join(name);
    let mut number = 2;
    while path.exists() {
        path = folder.join(format!("{stem} ({number}).{extension}"));
        number += 1;
    }
    path
}

/// Writes the images into `folder` without replacing any file. Those that were not kept in
/// full or cannot be written are only counted.
pub(super) fn save_images(runtime: &Runtime, flows: Vec<Arc<Flow>>, folder: &Path) -> SavedImages {
    let mut result = SavedImages {
        folder: folder.display().to_string(),
        ..SavedImages::default()
    };
    for flow in flows {
        let path = match flow.as_ref() {
            Flow::Http(http)
                if http
                    .response
                    .as_ref()
                    .is_some_and(|response| !response.body.is_truncated()) =>
            {
                free_path(folder, &image_name(http))
            }
            _ => {
                result.failed += 1;
                continue;
            }
        };
        match response_body(flow).write(runtime, &path) {
            Ok(_) => result.saved += 1,
            Err(error) => {
                tracing::warn!(code = %error.code, "cannot save an image");
                result.failed += 1;
            }
        }
    }
    result
}

fn response_body(flow: Arc<Flow>) -> SaveData {
    SaveData::Http {
        flow,
        response: true,
        part: HttpPart::Decoded,
    }
}

impl AppViewModel {
    /// Whether files can be saved right now.
    pub(crate) fn can_save_files(&self) -> bool {
        self.files.dialogs_available && !self.files.busy()
    }

    /// Asks where to save the response image of a flow, under the name in its URL.
    pub fn save_image(&mut self, id: FlowId) {
        let Some(flow) = self.runtime().get(id) else {
            return;
        };
        let Flow::Http(http) = flow.as_ref() else {
            return;
        };
        let name = image_name(http);
        self.save_data(name, response_body(flow));
    }

    /// Saves the selected images: one like [`Self::save_image`], several into a folder.
    pub fn save_selected_images(&mut self) {
        let ids: Vec<_> = self.scope_rows(FlowScope::Selected).map(|r| r.id).collect();
        match ids[..] {
            [] => {}
            [id] => self.save_image(id),
            _ => {
                let flows = ids.iter().filter_map(|id| self.runtime().get(*id));
                let flows = flows.collect();
                self.save_into_folder(flows);
            }
        }
    }

    /// Copies the response image of a flow to the clipboard.
    pub fn copy_image(&mut self, id: FlowId) {
        if let Some(flow) = self.runtime().get(id)
            && let Flow::Http(http) = flow.as_ref()
            && let Some(response) = &http.response
        {
            self.copy_http_body(&response.headers, &response.body);
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use mitmora_model::{Body, ClientConn, Request, Response, ServerConn};

    use super::*;

    fn name(path: &str, content_type: &str) -> String {
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
        let request = Request {
            host: "mitmora.test".into(),
            port: 80,
            method: Bytes::from_static(b"GET"),
            scheme: Bytes::from_static(b"http"),
            authority: Bytes::new(),
            path: Bytes::from(path.to_owned()),
            http_version: Bytes::from_static(b"HTTP/1.1"),
            headers: Headers::new(),
            body: Body::Empty,
            trailers: None,
            stream: false,
            timestamp_start: None,
            timestamp_end: None,
        };
        let client = ClientConn::new(address, address, 1.0);
        let mut http = HttpFlow::new(client, ServerConn::new(None), request, 1.0);
        let mut headers = Headers::new();
        headers.append("Content-Type", content_type.to_owned());
        http.response = Some(Response::new(200, headers, Body::Empty));
        image_name(&http)
    }

    #[test]
    fn images_are_named_after_their_url_and_type() {
        for (path, content_type, expected) in [
            (
                "/img/search.5cc0c8e2.png?v=2",
                "image/png",
                "search.5cc0c8e2.png",
            ),
            ("/a/%E5%9B%BE%E7%89%87.JPG", "image/jpeg", "图片.JPG"),
            ("/avatar/1024", "image/webp; q=1", "1024.webp"),
            ("/photo.do", "image/jpeg", "photo.do.jpg"),
            ("/logo", "image/svg+xml", "logo.svg"),
            ("/", "image/gif", "image.gif"),
            ("/a/..%2F..%5Cevil.png", "image/png", "evil.png"),
            ("/a/nul.png", "image/png", "_nul.png"),
        ] {
            assert_eq!(name(path, content_type), expected, "{path}");
        }
    }

    #[test]
    fn webp_decodes_to_pixels_and_corrupt_data_does_not() -> image::ImageResult<()> {
        let image = image::RgbaImage::from_pixel(240, 40, image::Rgba([7, 32, 59, 255]));
        let mut bytes = Cursor::new(Vec::new());
        image.write_to(&mut bytes, image::ImageFormat::WebP)?;
        let thumb = decode_image(bytes.get_ref(), 144);
        assert_eq!(
            thumb.map(|(im, w, h)| (im.size, w, h)),
            Some(([144, 24], 240, 40))
        );
        assert!(decode_image(b"RIFFbad", 144).is_none());
        Ok(())
    }
}
