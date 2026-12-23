//! Bounded, viewport-driven pixel previews. No network or filesystem URLs are accepted.

use std::collections::VecDeque;
use std::sync::{Arc, Weak};

use egui::{
    Align, Align2, ColorImage, Context, CornerRadius, Id, Layout, Rect, Sense, Stroke, StrokeKind,
    TextureHandle, Ui, Vec2, WidgetInfo, WidgetType, vec2,
};
use egui_phosphor::regular as icons;
use mitmora_model::{Flow, FlowId};
use mitmora_runtime::{FlowService, Runtime};

use crate::extensions::DetailTabId;
use crate::model::images::decode_image;
use crate::model::{AppViewModel, ClickModifiers, FlowRow, FlowScope};
use crate::theme::DesignTokens;
use crate::views::widgets::{primary_button, subtle_button};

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
    let max_side = if size == Size::Thumbnail { 144 } else { 1600 };
    decode_image(&runtime.decode_body(headers, body), max_side)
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

/// Side length of a gallery tile, the room around its image and the gap between tiles.
const TILE: f32 = 120.0;
const TILE_PADDING: f32 = 10.0;
const TILE_GAP: f32 = 8.0;

/// What the user asked for in the gallery.
enum GalleryAction {
    Open(ClickModifiers),
    /// Click on the check box, which leaves the details alone.
    Check(ClickModifiers),
    Save,
    SaveSelected,
    Copy,
    CopyUrl,
    ShowInList,
}

/// Shows the images of the filtered list as tiles. Returns `false` if the list is to be shown.
pub(super) fn gallery(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) -> bool {
    gallery_header(ui, vm, tokens);
    // The list says why there is nothing.
    if !vm.image_gallery || vm.visible.is_empty() {
        return false;
    }
    ui.add_space(4.0);
    let mut chosen = None;
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing = vec2(TILE_GAP, TILE_GAP);
        let columns = ((ui.available_width() + TILE_GAP) / (TILE + TILE_GAP)) as usize;
        let columns = columns.max(1);
        egui::ScrollArea::vertical()
            .id_salt("images-grid")
            .auto_shrink([false, false])
            .show_rows(ui, TILE, vm.visible.len().div_ceil(columns), |ui, range| {
                for start in range.map(|row| row * columns) {
                    ui.horizontal(|ui| {
                        for idx in &vm.visible[start..(start + columns).min(vm.visible.len())] {
                            let row = &vm.rows[*idx];
                            if let Some(action) = tile(ui, vm, row, tokens) {
                                chosen = Some((row.id, action));
                            }
                        }
                    });
                }
            });
    });
    if let Some((id, action)) = chosen {
        apply(ui.ctx(), vm, id, action);
    }
    true
}

/// The switch between list and gallery, and what to do with the selected images.
fn gallery_header(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    ui.horizontal(|ui| {
        let list = vm.i18n.t("images-list");
        if ui
            .selectable_value(&mut vm.image_gallery, false, list)
            .clicked()
        {
            vm.scroll_to_flow = vm.selected_flow;
        }
        ui.selectable_value(&mut vm.image_gallery, true, vm.i18n.t("images-gallery"));
        if !vm.image_gallery || vm.visible.is_empty() {
            return;
        }
        let selected = vm.scope_rows(FlowScope::Selected).count();
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            // One that is just looked at has its actions in the details.
            if picking(vm) {
                let save = match selected {
                    1 => vm.i18n.t("images-save-as"),
                    _ => vm
                        .i18n
                        .t_with("images-save-selected", &[("count", selected as i64)]),
                };
                let save = format!("{} {save}", icons::DOWNLOAD_SIMPLE);
                let save =
                    ui.add_enabled_ui(vm.can_save_files(), |ui| primary_button(ui, &save, tokens));
                if save.inner.clicked() {
                    vm.save_selected_images();
                }
                if subtle_button(ui, &vm.i18n.t("images-select-none"), false, tokens).clicked() {
                    vm.selection.clear();
                }
            }
            if selected < vm.visible.len()
                && subtle_button(ui, &vm.i18n.t("images-select-all"), false, tokens).clicked()
            {
                vm.select_all_visible();
            }
        });
    });
}

fn tile(
    ui: &mut Ui,
    vm: &AppViewModel,
    row: &FlowRow,
    tokens: &DesignTokens,
) -> Option<GalleryAction> {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(TILE), Sense::click());
    let selected = vm.selection.contains(row.id);
    let label = format!("#{} {}{}", row.index, row.host, row.path);
    response.widget_info(|| WidgetInfo::selected(WidgetType::Button, true, selected, &label));
    // Also while the pointer is on the check box.
    let hovered = ui.rect_contains_pointer(rect);
    let (fill, stroke) = if selected {
        (tokens.bg_selected, Stroke::new(1.5_f32, tokens.accent))
    } else if hovered {
        (tokens.bg_hover, Stroke::new(1.0_f32, tokens.border))
    } else {
        (tokens.bg_canvas, Stroke::new(1.0_f32, tokens.border))
    };
    let radius = CornerRadius::same(tokens.radius_md as u8);
    let painter = ui.painter();
    painter.rect(rect, radius, fill, stroke, StrokeKind::Inside);
    let text = |text: &str| {
        let font = egui::FontId::proportional(12.0);
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            text,
            font,
            tokens.text_muted,
        );
    };
    match preview(ui.ctx(), vm, row.id, true, Size::Thumbnail) {
        Preview::Ready(texture, ..) => {
            let room = Vec2::splat(TILE - 2.0 * TILE_PADDING);
            let size = texture.size_vec2();
            let size = size * (room / size).min_elem().min(1.0);
            egui::Image::new(&texture).paint_at(ui, Rect::from_center_size(rect.center(), size));
        }
        Preview::Loading => text("…"),
        Preview::Unavailable => text(&row.content_type),
    }

    let modifiers = ui.input(|input| ClickModifiers {
        toggle: input.modifiers.command,
        range: input.modifiers.shift,
    });
    let mut action = response.clicked().then_some(GalleryAction::Open(modifiers));
    if selected || hovered || picking(vm) {
        let corner = Rect::from_min_size(rect.min + vec2(6.0, 6.0), Vec2::splat(22.0));
        if check_mark(ui, corner, selected, &label, tokens).clicked() {
            action = Some(GalleryAction::Check(ClickModifiers {
                toggle: true,
                ..modifiers
            }));
        }
    }
    let response = response.on_hover_text(&label);
    response.context_menu(|ui| {
        action = tile_menu(ui, vm, row).or(action.take());
    });
    action
}

/// Whether images are being picked, rather than one just looked at.
fn picking(vm: &AppViewModel) -> bool {
    let viewed = vm.selected_flow.is_some_and(|id| vm.selection.contains(id));
    vm.selection.len() > usize::from(viewed)
}

/// A round check box that stays visible on any image.
fn check_mark(
    ui: &Ui,
    rect: Rect,
    checked: bool,
    label: &str,
    tokens: &DesignTokens,
) -> egui::Response {
    let response = ui
        .interact(rect, ui.id().with(("check", label)), Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    response.widget_info(|| WidgetInfo::selected(WidgetType::Checkbox, true, checked, label));
    let (fill, border) = match (checked, response.hovered()) {
        (true, _) => (tokens.accent, tokens.accent),
        (false, true) => (tokens.bg_surface, tokens.accent),
        (false, false) => (tokens.bg_surface, tokens.text_muted.gamma_multiply(0.6)),
    };
    let painter = ui.painter();
    painter.circle(rect.center(), 9.0, fill, Stroke::new(1.5_f32, border));
    if checked {
        let font = egui::FontId::proportional(12.0);
        let center = Align2::CENTER_CENTER;
        painter.text(rect.center(), center, icons::CHECK, font, tokens.on_accent);
    }
    response
}

fn tile_menu(ui: &mut Ui, vm: &AppViewModel, row: &FlowRow) -> Option<GalleryAction> {
    let mut action = None;
    let can_save = vm.can_save_files();
    let mut item = |ui: &mut Ui, enabled: bool, text: String, chosen: GalleryAction| {
        if ui.add_enabled(enabled, egui::Button::new(text)).clicked() {
            action = Some(chosen);
            ui.close();
        }
    };
    let t = |key: &str| vm.i18n.t(key);
    let selected = vm.scope_rows(FlowScope::Selected).count();
    if selected > 1 && vm.selection.contains(row.id) {
        let count = [("count", selected as i64)];
        let text = vm.i18n.t_with("images-save-selected", &count);
        item(ui, can_save, text, GalleryAction::SaveSelected);
        ui.separator();
    }
    item(ui, can_save, t("images-save-as"), GalleryAction::Save);
    item(ui, true, t("images-copy"), GalleryAction::Copy);
    item(ui, true, t("images-copy-url"), GalleryAction::CopyUrl);
    ui.separator();
    item(
        ui,
        true,
        t("images-show-in-list"),
        GalleryAction::ShowInList,
    );
    action
}

fn apply(ctx: &Context, vm: &mut AppViewModel, id: FlowId, action: GalleryAction) {
    let open = |vm: &mut AppViewModel| {
        vm.detail_tab = DetailTabId::Response;
        vm.response_part = None;
        vm.detail_cache.resp_view_id = "auto".into();
    };
    match action {
        GalleryAction::Open(modifiers) => {
            open(vm);
            vm.click_flow(id, modifiers);
        }
        GalleryAction::Check(modifiers) => {
            let order = vm.visible_ids();
            vm.selection.click(id, modifiers, &order);
        }
        GalleryAction::Save => vm.save_image(id),
        GalleryAction::SaveSelected => vm.save_selected_images(),
        GalleryAction::Copy => vm.copy_image(id),
        GalleryAction::CopyUrl => {
            if let Some(Flow::Http(http)) = vm.runtime().get(id).as_deref() {
                ctx.copy_text(http.request.pretty_url());
                vm.notify(vm.i18n.t("mcp-copied"));
            }
        }
        GalleryAction::ShowInList => {
            vm.image_gallery = false;
            open(vm);
            vm.reveal_flow(id);
        }
    }
}
