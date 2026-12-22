//! Shared chrome of every modal dialog: card, backdrop, title bar and action row.
//!
//! `egui::Modal` falls back to the menu frame, whose margin suits context menus but leaves
//! dialog text touching the border. Dialogs are therefore opened through [`dialog`] only;
//! `clippy.toml` rejects `egui::Modal::new` anywhere else.

use egui::{
    Align, Button, Context, CornerRadius, Frame, Id, Label, Layout, Margin, Modal, ModalResponse,
    RichText, Stroke, Ui, WidgetInfo, WidgetType, vec2,
};
use egui_phosphor::regular as icons;

use crate::theme::DesignTokens;
use crate::views::widgets::{CONTROL_HEIGHT, two_col_row};

/// Minimum distance between a dialog and the window edges.
const WINDOW_GUTTER: f32 = 24.0;
/// Narrowest content column a dialog shrinks to.
const MIN_WIDTH: f32 = 240.0;

/// Shows a centered dialog whose content column is `max_width` wide, or narrower when the
/// window has no room for it.
pub(crate) fn dialog<R>(
    ctx: &Context,
    id: &str,
    max_width: f32,
    tokens: &DesignTokens,
    add_contents: impl FnOnce(&mut Ui) -> R,
) -> ModalResponse<R> {
    let room = ctx.content_rect().width() - 2.0 * (WINDOW_GUTTER + tokens.spacing_lg);
    let width = max_width.min(room).max(MIN_WIDTH);
    let frame = Frame::new()
        .fill(tokens.bg_surface)
        .stroke(Stroke::new(1.0_f32, tokens.border))
        .corner_radius(CornerRadius::same(tokens.radius_lg as u8 + 2))
        .inner_margin(Margin::same(tokens.spacing_lg as i8));
    #[expect(
        clippy::disallowed_methods,
        reason = "the one place that frames a modal for every dialog"
    )]
    let modal = Modal::new(Id::new(id));
    modal
        .frame(frame)
        .backdrop_color(tokens.shadow(110))
        .show(ctx, |ui| {
            ui.set_width(width);
            // Areas otherwise stop growing at egui's default size, whatever the window offers.
            ui.set_max_height(body_height(ctx, 0.0, tokens));
            add_contents(ui)
        })
}

/// Height left for a dialog's scrollable part once its padding and `chrome` (title, controls
/// and actions around it) are placed.
pub(crate) fn body_height(ctx: &Context, chrome: f32, tokens: &DesignTokens) -> f32 {
    let height = ctx.content_rect().height();
    (height - 2.0 * (WINDOW_GUTTER + tokens.spacing_lg) - chrome).max(100.0)
}

/// Dialog title. Sized above body text because the bundled fonts have no bold weight.
pub(crate) fn title(ui: &mut Ui, text: &str, tokens: &DesignTokens) {
    ui.label(title_text(text, tokens));
    ui.add_space(tokens.spacing_sm);
}

/// Title styling, for dialogs whose title shares a line with other controls.
pub(crate) fn title_text(text: &str, tokens: &DesignTokens) -> RichText {
    RichText::new(text)
        .size(tokens.font_body + 3.0)
        .strong()
        .color(tokens.text_primary)
}

/// Title row of a dialog without a cancel action: `status` follows the title and a close
/// button sits at the right edge. Returns `true` when it was clicked.
pub(crate) fn title_bar(
    ui: &mut Ui,
    text: &str,
    close_label: &str,
    tokens: &DesignTokens,
    status: impl FnOnce(&mut Ui),
) -> bool {
    let closed = two_col_row(
        ui,
        CONTROL_HEIGHT,
        |ui| {
            ui.horizontal(|ui| {
                ui.add(Label::new(title_text(text, tokens)).truncate());
                status(ui);
            });
        },
        |ui| {
            let button = ui
                .add(
                    Button::new(RichText::new(icons::X).size(14.0).color(tokens.text_muted))
                        .frame_when_inactive(false)
                        .min_size(vec2(CONTROL_HEIGHT, CONTROL_HEIGHT)),
                )
                .on_hover_text(close_label);
            button.widget_info(|| WidgetInfo::labeled(WidgetType::Button, true, close_label));
            button.clicked()
        },
    );
    ui.add_space(tokens.spacing_sm);
    closed
}

/// Secondary explanatory text.
pub(crate) fn note(ui: &mut Ui, text: impl Into<String>, tokens: &DesignTokens) {
    ui.label(RichText::new(text).color(tokens.text_muted));
}

/// Bottom row of a dialog. Widgets are placed from the right edge, so add the primary action
/// first and cancel after it.
pub(crate) fn actions<R>(
    ui: &mut Ui,
    tokens: &DesignTokens,
    add_actions: impl FnOnce(&mut Ui) -> R,
) -> R {
    ui.add_space(tokens.spacing_md);
    let row = vec2(ui.available_width(), CONTROL_HEIGHT);
    ui.allocate_ui_with_layout(row, Layout::right_to_left(Align::Center), |ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        add_actions(ui)
    })
    .inner
}
