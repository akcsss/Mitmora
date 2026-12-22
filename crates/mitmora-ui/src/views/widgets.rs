//! Reusable UI primitives shared by every view.
//!
//! Layout helpers here place children into explicitly computed rectangles
//! (`Ui::new_child` / `Ui::scope_builder` with a fixed `max_rect` and an explicit
//! layout). They never inherit the caller's layout direction, so a card or row can never
//! end up laid out horizontally and overflow to the right, whatever the parent is.

use egui::{
    Align, Color32, CornerRadius, Frame, Layout, Margin, Pos2, Rect, Response, RichText, Sense,
    Stroke, Ui, UiBuilder, WidgetInfo, WidgetType, pos2, vec2,
};

use crate::theme::DesignTokens;

/// Height shared by every toolbar control so baselines line up.
pub(crate) const CONTROL_HEIGHT: f32 = 28.0;

/// Upper bound used as "unbounded" height for measuring child columns.
const MEASURE_HEIGHT: f32 = 100_000.0;

/// Lays `add_contents` out top-down in a column of at most `max_width`, horizontally
/// centered in the available space with at least `gutter` on both sides.
pub(crate) fn centered_column<R>(
    ui: &mut Ui,
    max_width: f32,
    gutter: f32,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> R {
    let full = ui.available_rect_before_wrap();
    let width = max_width.min(full.width() - gutter * 2.0).max(120.0);
    let left = full.left() + ((full.width() - width) * 0.5).max(0.0);
    let rect = Rect::from_min_size(pos2(left, full.top()), vec2(width, full.height()));
    ui.scope_builder(
        UiBuilder::new()
            .max_rect(rect)
            .layout(Layout::top_down(Align::Min)),
        |ui| {
            ui.set_width(width);
            add_contents(ui)
        },
    )
    .inner
}

/// Renders a full-width card that always lays out its children top-down.
pub(crate) fn section_card<R>(
    ui: &mut Ui,
    tokens: &DesignTokens,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> R {
    let padding = tokens.spacing_lg as i8;
    Frame::new()
        .fill(tokens.bg_surface)
        .stroke(Stroke::new(1.0_f32, tokens.border))
        .corner_radius(CornerRadius::same(tokens.radius_lg as u8))
        .inner_margin(Margin::symmetric(padding, padding - 4))
        .show(ui, |ui| {
            let inner = ui.available_width();
            ui.with_layout(Layout::top_down(Align::Min), |ui| {
                ui.set_width(inner);
                add_contents(ui)
            })
            .inner
        })
        .inner
}

/// Card heading with an optional muted one-line description below it.
pub(crate) fn card_header(ui: &mut Ui, title: &str, subtitle: Option<&str>, tokens: &DesignTokens) {
    ui.label(
        RichText::new(title)
            .size(tokens.font_body + 1.0)
            .strong()
            .color(tokens.text_primary),
    );
    if let Some(subtitle) = subtitle {
        ui.add_space(2.0);
        ui.label(RichText::new(subtitle).size(12.5).color(tokens.text_muted));
    }
    ui.add_space(tokens.spacing_sm);
}

/// Page heading (large title + muted description) used by full-page views.
pub(crate) fn page_header(ui: &mut Ui, title: &str, subtitle: &str, tokens: &DesignTokens) {
    page_title(ui, title, tokens);
    if !subtitle.is_empty() {
        ui.add_space(4.0);
        ui.label(RichText::new(subtitle).size(13.0).color(tokens.text_muted));
    }
    ui.add_space(tokens.spacing_lg);
}

pub(crate) fn page_title(ui: &mut Ui, title: &str, tokens: &DesignTokens) {
    ui.label(
        RichText::new(title)
            .size(21.0)
            .strong()
            .color(tokens.text_primary),
    );
}

/// Thin full-width divider between rows inside a card.
pub(crate) fn row_divider(ui: &mut Ui, tokens: &DesignTokens) {
    ui.add_space(tokens.spacing_md - 2.0);
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.0), Sense::hover());
    ui.painter().hline(
        rect.x_range(),
        rect.center().y,
        Stroke::new(1.0_f32, tokens.border),
    );
    ui.add_space(tokens.spacing_md - 2.0);
}

/// Strictly non-overlapping two-column row.
///
/// The left column wraps inside `total - right_width - gap`; the right column is
/// right-aligned and vertically centered against the left column's height.
pub(crate) fn two_col_row<R>(
    ui: &mut Ui,
    right_width: f32,
    left: impl FnOnce(&mut Ui),
    right: impl FnOnce(&mut Ui) -> R,
) -> R {
    let gap = 16.0;
    let total = ui.available_width().max(160.0);
    let right_width = right_width.min(total * 0.45);
    let left_width = (total - right_width - gap).max(80.0);
    split_row(
        ui,
        left_width,
        gap,
        30.0,
        Layout::right_to_left(Align::Center),
        left,
        right,
    )
    .1
}

/// Places `left` and `right` side by side in two explicit rectangles and advances the
/// cursor by the taller of the two. Neither column can ever overlap the other.
pub(crate) fn split_row<L, R>(
    ui: &mut Ui,
    left_width: f32,
    gap: f32,
    min_height: f32,
    right_layout: Layout,
    left: impl FnOnce(&mut Ui) -> L,
    right: impl FnOnce(&mut Ui) -> R,
) -> (L, R) {
    let full = ui.available_rect_before_wrap();
    let origin = full.min;
    let left_rect = Rect::from_min_size(origin, vec2(left_width, MEASURE_HEIGHT));
    let mut left_ui = ui.new_child(
        UiBuilder::new()
            .max_rect(left_rect)
            .layout(Layout::top_down(Align::Min)),
    );
    left_ui.set_max_width(left_width);
    let left_out = left(&mut left_ui);
    let left_height = left_ui.min_rect().height().max(min_height);

    let right_rect = Rect::from_min_max(
        pos2(origin.x + left_width + gap, origin.y),
        pos2(
            full.right().max(origin.x + left_width + gap),
            origin.y + left_height,
        ),
    );
    let mut right_ui = ui.new_child(UiBuilder::new().max_rect(right_rect).layout(right_layout));
    let right_out = right(&mut right_ui);
    let height = left_height.max(right_ui.min_rect().height());

    ui.advance_cursor_after_rect(Rect::from_min_size(origin, vec2(full.width(), height)));
    (left_out, right_out)
}

/// Setting/label block: strong title, optional monospace key tag and muted description.
pub(crate) fn title_block(
    ui: &mut Ui,
    title: &str,
    key_tag: Option<&str>,
    desc: &str,
    tokens: &DesignTokens,
) {
    // One wrapped text job keeps the title line tight (no interact-height row padding).
    let mut job = egui::text::LayoutJob::default();
    job.append(
        title,
        0.0,
        egui::TextFormat::simple(
            egui::FontId::proportional(tokens.font_body),
            tokens.text_primary,
        ),
    );
    if let Some(tag) = key_tag {
        let mut format = egui::TextFormat::simple(egui::FontId::monospace(11.0), tokens.text_muted);
        format.valign = Align::Center;
        job.append(tag, 8.0, format);
    }
    ui.add(egui::Label::new(job).wrap());
    if !desc.is_empty() {
        ui.add_space(2.0);
        ui.label(RichText::new(desc).color(tokens.text_muted).size(12.5));
    }
}

/// Renders a pill toggle switch; exposes itself to accessibility as a checkbox named `label`.
pub(crate) fn toggle_switch(
    ui: &mut Ui,
    on: &mut bool,
    label: &str,
    tokens: &DesignTokens,
) -> Response {
    let (rect, mut response) = ui.allocate_exact_size(vec2(36.0, 20.0), Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    let enabled = ui.is_enabled();
    let checked = *on;
    response.widget_info(|| WidgetInfo::selected(WidgetType::Checkbox, enabled, checked, label));
    if ui.is_rect_visible(rect) {
        let how_on = ui.ctx().animate_bool_responsive(response.id, *on);
        let radius = rect.height() * 0.5;
        let mut track = lerp_color(tokens.track_off, tokens.accent, how_on);
        if !enabled {
            track = track.gamma_multiply(0.5);
        }
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(radius as u8), track);
        let knob_x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), how_on);
        let center = Pos2::new(knob_x, rect.center().y);
        painter.circle_filled(center + vec2(0.0, 0.5), radius - 2.0, tokens.shadow(30));
        painter.circle_filled(center, radius - 2.5, tokens.on_accent);
    }
    response
}

/// Renders a soft rounded pill badge (HTTP methods, status codes, tags).
///
/// Painted at its exact text size, so it never stretches to the height of the row it sits in.
pub(crate) fn pill_badge(ui: &mut Ui, text: &str, fg: Color32, bg: Color32) {
    let font = egui::FontId::proportional(11.5);
    let galley = ui.painter().layout_no_wrap(text.to_owned(), font, fg);
    let padding = vec2(7.0, 2.0);
    let size = galley.size() + padding * 2.0;
    let (rect, response) = ui.allocate_exact_size(size, Sense::hover());
    response.widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, text));
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(5), bg);
        painter.galley(rect.min + padding, galley, fg);
    }
}

/// Read-only monospace value chip, truncated to the available width with the full value on
/// hover, painted at its exact size so it never stretches to the row height.
pub(crate) fn value_chip(ui: &mut Ui, text: &str, muted: bool, tokens: &DesignTokens) {
    let color = if muted {
        tokens.text_muted
    } else {
        tokens.text_primary
    };
    let padding = vec2(9.0, 4.0);
    let max_text = (ui.available_width() - padding.x * 2.0).max(24.0);
    let mut job = egui::text::LayoutJob::simple_singleline(
        text.to_owned(),
        egui::FontId::monospace(12.0),
        color,
    );
    job.wrap = egui::text::TextWrapping::truncate_at_width(max_text);
    let galley = ui.painter().layout_job(job);
    let truncated = galley.elided;
    let size = galley.size() + padding * 2.0;
    let (rect, response) = ui.allocate_exact_size(size, Sense::hover());
    response.widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, text));
    if truncated {
        response.on_hover_text(text);
    }
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        painter.rect_filled(
            rect,
            CornerRadius::same(tokens.radius_sm as u8),
            tokens.bg_elevated,
        );
        painter.galley(rect.min + padding, galley, color);
    }
}

/// Full-width left-aligned navigation row for settings categories.
pub(crate) fn sidebar_nav_item(
    ui: &mut Ui,
    icon: &str,
    label: &str,
    selected: bool,
    tokens: &DesignTokens,
) -> Response {
    let desired = vec2(ui.available_width(), 32.0);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click());
    response.widget_info(|| WidgetInfo::selected(WidgetType::Button, true, selected, label));
    if ui.is_rect_visible(rect) {
        let fill = if selected {
            tokens.bg_selected
        } else if response.hovered() {
            tokens.bg_hover
        } else {
            Color32::TRANSPARENT
        };
        ui.painter()
            .rect_filled(rect, CornerRadius::same(tokens.radius_sm as u8), fill);
        let (icon_fg, text_fg) = if selected {
            (tokens.accent, tokens.text_primary)
        } else {
            (tokens.text_muted, tokens.text_primary)
        };
        let content = Rect::from_min_max(
            pos2(rect.left() + 10.0, rect.top()),
            pos2(rect.right() - 8.0, rect.bottom()),
        );
        let mut child = ui.new_child(
            UiBuilder::new()
                .max_rect(content)
                .layout(Layout::left_to_right(Align::Center)),
        );
        child.spacing_mut().item_spacing.x = 10.0;
        child.label(RichText::new(icon).color(icon_fg).size(15.0));
        let mut text = RichText::new(label).color(text_fg).size(13.0);
        if selected {
            text = text.strong();
        }
        child.add(egui::Label::new(text).selectable(false).truncate());
    }
    response
}

/// Clickable capture status pill with an inline status dot.
pub(crate) fn capture_pill_button(
    ui: &mut Ui,
    capturing: bool,
    label: &str,
    tokens: &DesignTokens,
) -> Response {
    let (fg, bg) = if capturing {
        (tokens.status_2xx, tokens.soft_tint(tokens.status_2xx))
    } else {
        (tokens.text_muted, tokens.bg_elevated)
    };
    let galley = ui.painter().layout_no_wrap(
        label.to_owned(),
        egui::FontId::proportional(tokens.font_body),
        if capturing { fg } else { tokens.text_primary },
    );
    let width = 12.0 + 8.0 + 8.0 + galley.size().x + 14.0;
    let (rect, response) = ui.allocate_exact_size(vec2(width, CONTROL_HEIGHT), Sense::click());
    response.widget_info(|| WidgetInfo::selected(WidgetType::Button, true, capturing, label));
    if ui.is_rect_visible(rect) {
        let fill = if response.hovered() {
            tokens.bg_hover
        } else {
            bg
        };
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same((CONTROL_HEIGHT / 2.0) as u8), fill);
        let dot = Pos2::new(rect.left() + 16.0, rect.center().y);
        if capturing {
            painter.circle_filled(dot, 6.0, fg.gamma_multiply(0.25));
        }
        painter.circle_filled(dot, 3.5, fg);
        let text_pos = Pos2::new(rect.left() + 28.0, rect.center().y - galley.size().y * 0.5);
        painter.galley(text_pos, galley, fg);
    }
    response
}

/// Borderless underline tab button.
pub(crate) fn underline_tab(
    ui: &mut Ui,
    selected: bool,
    label: &str,
    tokens: &DesignTokens,
) -> Response {
    let text = if selected {
        RichText::new(label).color(tokens.text_primary).strong()
    } else {
        RichText::new(label).color(tokens.text_muted)
    };
    let resp = ui.add(
        egui::Button::new(text)
            .frame(false)
            .min_size(vec2(0.0, 30.0)),
    );
    if selected {
        let rect = resp.rect;
        ui.painter().rect_filled(
            Rect::from_min_max(
                pos2(rect.left(), rect.bottom() - 2.0),
                pos2(rect.right(), rect.bottom()),
            ),
            CornerRadius::same(1),
            tokens.accent,
        );
    }
    resp
}

/// Paints an 8px status indicator dot.
pub(crate) fn status_dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(8.0, 8.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 3.5, color);
}

/// High-contrast primary action button with brand accent fill.
pub(crate) fn primary_button(ui: &mut Ui, label: &str, tokens: &DesignTokens) -> Response {
    ui.add(
        egui::Button::new(RichText::new(label).color(tokens.on_accent).strong())
            .fill(tokens.accent)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(tokens.radius_sm as u8))
            .min_size(vec2(0.0, CONTROL_HEIGHT)),
    )
}

/// Confirms an action that cannot be undone.
pub(crate) fn danger_button(ui: &mut Ui, label: &str, tokens: &DesignTokens) -> Response {
    ui.add(
        egui::Button::new(RichText::new(label).color(tokens.error_fg).strong())
            .fill(tokens.error_bg)
            .stroke(Stroke::new(1.0_f32, tokens.error_fg.gamma_multiply(0.35)))
            .corner_radius(CornerRadius::same(tokens.radius_sm as u8))
            .min_size(vec2(0.0, CONTROL_HEIGHT)),
    )
}

/// Quiet secondary button; `active` renders the selected/toggled state.
pub(crate) fn subtle_button(
    ui: &mut Ui,
    label: &str,
    active: bool,
    tokens: &DesignTokens,
) -> Response {
    let (fill, fg, stroke) = if active {
        (
            tokens.bg_selected,
            tokens.accent,
            Stroke::new(1.0_f32, tokens.accent.gamma_multiply(0.35)),
        )
    } else {
        (
            tokens.bg_surface,
            tokens.text_primary,
            Stroke::new(1.0_f32, tokens.border),
        )
    };
    ui.add(
        egui::Button::new(RichText::new(label).color(fg))
            .fill(fill)
            .stroke(stroke)
            .corner_radius(CornerRadius::same(tokens.radius_sm as u8))
            .min_size(vec2(0.0, CONTROL_HEIGHT)),
    )
}

/// One "label / monospace value / copy" row used for the proxy and certificate addresses.
/// Returns `true` when the copy button was clicked.
pub(crate) fn copy_field_row(
    ui: &mut Ui,
    label: &str,
    value: &str,
    copy_label: &str,
    tokens: &DesignTokens,
) -> bool {
    two_col_row(
        ui,
        110.0,
        |ui| {
            ui.label(RichText::new(label).color(tokens.text_muted).size(12.0));
            ui.add_space(2.0);
            ui.add(
                egui::Label::new(
                    RichText::new(value)
                        .color(tokens.text_primary)
                        .monospace()
                        .size(13.0),
                )
                .truncate(),
            );
        },
        |ui| subtle_button(ui, copy_label, false, tokens).clicked(),
    )
}

/// Banner with a tinted fill that spans the full available width.
pub(crate) fn banner<R>(
    ui: &mut Ui,
    fill: Color32,
    tokens: &DesignTokens,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> R {
    Frame::new()
        .fill(fill)
        .corner_radius(CornerRadius::same(tokens.radius_md as u8))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            let inner = ui.available_width();
            ui.with_layout(Layout::top_down(Align::Min), |ui| {
                ui.set_width(inner);
                add_contents(ui)
            })
            .inner
        })
        .inner
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    Color32::from_rgb(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()))
}
