//! Bounded, viewport-driven pixel previews. No network or filesystem URLs are accepted.

use std::collections::VecDeque;
use std::io::Cursor;
use std::sync::{Arc, Weak};

use egui::{ColorImage, Context, Id, TextureHandle, Ui, vec2};
use image::ImageReader;
use mitmora_model::{Flow, FlowId};
use mitmora_runtime::{FlowService, Runtime};

use crate::extensions::DetailTabId;
use crate::model::AppViewModel;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Size {
    Thumbnail,
    Detail,
}

#[derive(Clone)]
struct Entry {
    flow: Weak<Flow>,
    response: bool,
    size: Size,
    image: Preview,
}

#[derive(Clone)]
enum Preview {
    Loading,
    Unavailable,
    Ready(TextureHandle, u32, u32),
}

#[derive(Default, Clone)]
struct Cache {
    entries: VecDeque<Entry>,
    running: usize,
}

fn decode(bytes: &[u8], size: Size) -> Option<(ColorImage, u32, u32)> {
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
    let max = if size == Size::Thumbnail { 144 } else { 1600 };
    let pixels = if w.max(h) > max {
        image.thumbnail(max, max)
    } else {
        image
    }
    .into_rgba8();
    let size = [pixels.width() as usize, pixels.height() as usize];
    Some((ColorImage::from_rgba_unmultiplied(size, &pixels), w, h))
}

fn load(
    runtime: &Runtime,
    flow: &Flow,
    response: bool,
    size: Size,
) -> Option<(ColorImage, u32, u32)> {
    let Flow::Http(http) = flow else { return None };
    let (headers, body) = if response {
        let resp = http.response.as_ref()?;
        (&resp.headers, &resp.body)
    } else {
        (&http.request.headers, &http.request.body)
    };
    if body.is_truncated() || body.size() > 32 << 20 {
        return None;
    }
    decode(&runtime.decode_body(headers, body).ok()?, size)
}

/// Releases the decode slot and wakes the UI even if the worker panics or is cancelled.
struct RunningGuard {
    ctx: Context,
    key: Id,
    source: Weak<Flow>,
    response: bool,
    size: Size,
    finished: bool,
}

impl RunningGuard {
    fn complete(mut self, result: Preview) {
        self.finished = true;
        self.ctx.data_mut(|data| {
            let cache = data.get_temp_mut_or_default::<Cache>(self.key);
            cache.running = cache.running.saturating_sub(1);
            if let Some(entry) = cache.entries.iter_mut().find(|e| {
                e.flow.ptr_eq(&self.source) && e.response == self.response && e.size == self.size
            }) {
                entry.image = result;
            }
        });
        self.ctx.request_repaint();
    }
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.ctx.data_mut(|data| {
            let cache = data.get_temp_mut_or_default::<Cache>(self.key);
            cache.running = cache.running.saturating_sub(1);
            if let Some(entry) = cache.entries.iter_mut().find(|e| {
                e.flow.ptr_eq(&self.source) && e.response == self.response && e.size == self.size
            }) {
                entry.image = Preview::Unavailable;
            }
        });
        self.ctx.request_repaint();
    }
}

fn preview(ctx: &Context, vm: &AppViewModel, id: FlowId, response: bool, size: Size) -> Preview {
    let Some(flow) = vm.runtime().get(id) else {
        return Preview::Unavailable;
    };
    let key = Id::new("capture-image-cache");
    let source = Arc::downgrade(&flow);
    let matches = |entry: &Entry| {
        entry.flow.ptr_eq(&source) && entry.response == response && entry.size == size
    };
    let existing = ctx.data_mut(|data| {
        let cache = data.get_temp_mut_or_default::<Cache>(key);
        if let Some(entry) = cache.entries.iter().find(|entry| matches(entry)) {
            return Some(entry.image.clone());
        }
        if cache.running >= 2 {
            return Some(Preview::Loading);
        }
        cache.entries.retain(|entry| entry.flow.strong_count() > 0);
        let cap = if size == Size::Thumbnail { 128 } else { 2 };
        if cache
            .entries
            .iter()
            .filter(|entry| entry.size == size)
            .count()
            >= cap
            && let Some(index) = cache
                .entries
                .iter()
                .position(|entry| entry.size == size && !matches!(entry.image, Preview::Loading))
        {
            cache.entries.remove(index);
        }
        cache.running += 1;
        cache.entries.push_back(Entry {
            flow: source.clone(),
            response,
            size,
            image: Preview::Loading,
        });
        None
    });
    if let Some(result) = existing {
        return result;
    }
    let runtime = Arc::clone(vm.runtime());
    let guard = RunningGuard {
        ctx: ctx.clone(),
        key,
        source: source.clone(),
        response,
        size,
        finished: false,
    };
    let job = move || {
        let result = match load(&runtime, &flow, response, size) {
            Some((rgba, w, h)) => Preview::Ready(
                guard
                    .ctx
                    .load_texture("capture", rgba, egui::TextureOptions::LINEAR),
                w,
                h,
            ),
            None => Preview::Unavailable,
        };
        guard.complete(result);
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn_blocking(job);
        Preview::Loading
    } else {
        job();
        ctx.data_mut(|data| {
            data.get_temp_mut_or_default::<Cache>(key)
                .entries
                .iter()
                .find(|entry| matches(entry))
                .map_or(Preview::Unavailable, |entry| entry.image.clone())
        })
    }
}

/// Returns whether the image was handled. Unsupported formats keep their metadata view.
pub(super) fn detail(ui: &mut Ui, vm: &AppViewModel, response: bool) -> bool {
    let Some(id) = vm.selected_flow else {
        return false;
    };
    match preview(ui.ctx(), vm, id, response, Size::Detail) {
        Preview::Loading => {
            ui.spinner();
        }
        Preview::Unavailable => return false,
        Preview::Ready(texture, w, h) => {
            ui.monospace(format!("{w} × {h} px"));
            ui.add(
                egui::Image::new(&texture)
                    .max_size(ui.available_size())
                    .shrink_to_fit(),
            );
        }
    }
    true
}

/// Only rows currently shown by the filtered list participate in the gallery.
pub(super) fn gallery(ui: &mut Ui, vm: &mut AppViewModel) -> bool {
    ui.horizontal(|ui| {
        ui.selectable_value(&mut vm.image_gallery, false, vm.i18n.t("images-list"));
        ui.selectable_value(&mut vm.image_gallery, true, vm.i18n.t("images-gallery"));
    });
    if !vm.image_gallery {
        return false;
    }
    let columns = ((ui.available_width() / 124.0) as usize).max(1);
    let mut chosen = None;
    egui::ScrollArea::vertical()
        .id_salt("images-grid")
        .show_rows(
            ui,
            112.0,
            vm.visible.len().div_ceil(columns),
            |ui, range| {
                for row in range {
                    let start = row * columns;
                    ui.horizontal(|ui| {
                        for idx in &vm.visible[start..(start + columns).min(vm.visible.len())] {
                            let item = &vm.rows[*idx];
                            let button = match preview(ui.ctx(), vm, item.id, true, Size::Thumbnail)
                            {
                                Preview::Ready(tex, _, _) => egui::Button::image(
                                    egui::Image::new(&tex).max_size(vec2(104.0, 100.0)),
                                ),
                                Preview::Loading => egui::Button::new("…"),
                                Preview::Unavailable => egui::Button::new(&item.content_type),
                            };
                            let r = ui.add_sized(
                                vec2(114.0, 108.0),
                                button.selected(vm.selected_flow == Some(item.id)),
                            );
                            if r.on_hover_text(format!(
                                "#{} {}{}",
                                item.index, item.host, item.path
                            ))
                            .clicked()
                            {
                                chosen = Some(item.id);
                            }
                        }
                    });
                }
            },
        );
    if let Some(id) = chosen {
        vm.image_gallery = false;
        vm.detail_tab = DetailTabId::Response;
        vm.show_response_headers = false;
        vm.detail_cache.resp_view_id = "auto".into();
        vm.reveal_flow(id);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webp_decodes_to_pixels_and_corrupt_data_stays_available_as_metadata()
    -> image::ImageResult<()> {
        let image = image::RgbaImage::from_pixel(240, 40, image::Rgba([7, 32, 59, 255]));
        let mut bytes = Cursor::new(Vec::new());
        image.write_to(&mut bytes, image::ImageFormat::WebP)?;
        let thumb = decode(bytes.get_ref(), Size::Thumbnail);
        assert_eq!(
            thumb.map(|(im, w, h)| (im.size, w, h)),
            Some(([144, 24], 240, 40))
        );
        assert!(decode(b"RIFFbad", Size::Detail).is_none());
        Ok(())
    }
}
