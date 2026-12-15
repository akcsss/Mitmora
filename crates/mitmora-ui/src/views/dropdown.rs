//! A bounded popup for option lists that can change between frames.

use egui::{
    Popup, PopupCloseBehavior, Response, ScrollArea, TextWrapMode, Ui, WidgetInfo, WidgetText,
    WidgetType, vec2,
};
use egui_phosphor::regular as icons;

/// Sizes the scrolling viewport from the available space every frame. This allows a short
/// list to grow when it is reopened or options arrive while the popup is visible.
pub(crate) fn drop_down(
    ui: &mut Ui,
    id_salt: &str,
    selected_text: impl Into<WidgetText>,
    width: f32,
    rows: impl FnOnce(&mut Ui),
) -> Response {
    let selected_text = selected_text.into();
    let label = selected_text.text().to_owned();
    let button = ui.add(
        egui::Button::new(selected_text)
            .right_text(icons::CARET_DOWN)
            .min_size(vec2(width, 0.0))
            .truncate(),
    );
    button.widget_info(|| WidgetInfo::labeled(WidgetType::ComboBox, ui.is_enabled(), &label));
    let anchor = button.rect;
    let window = ui.ctx().content_rect();
    let room = (window.bottom() - anchor.bottom()).max(anchor.top() - window.top());
    let chrome = ui.spacing().menu_margin.sum().y + 2.0 * ui.visuals().window_stroke.width;
    let height = ui.spacing().combo_height.min(room - chrome).max(0.0);
    Popup::menu(&button)
        .id(ui.make_persistent_id(id_salt).with("popup"))
        .width(anchor.width())
        .close_behavior(PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            ui.set_min_width(ui.available_width());
            ui.style_mut().wrap_mode = Some(TextWrapMode::Truncate);
            ScrollArea::vertical()
                .max_height(height)
                .min_scrolled_height(height)
                .show(ui, rows);
        });
    button
}
