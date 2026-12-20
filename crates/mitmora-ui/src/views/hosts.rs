//! Host sidebar of the Flows page: one row per host with flow and error counts, a search
//! box, recent/name sorting and pinning. Clicking filters the table to that host; Ctrl+click
//! adds or removes hosts. Only visible rows are laid out (FR-VIEW-002).

use egui::{
    Align, Color32, CornerRadius, Layout, Margin, Rect, RichText, ScrollArea, Sense, TextEdit, Ui,
    UiBuilder, WidgetInfo, WidgetType, pos2, vec2,
};
use egui_phosphor::regular as icons;

use crate::model::{AppViewModel, HostSort};
use crate::theme::DesignTokens;
use crate::views::widgets::CONTROL_HEIGHT;

/// Height of one host row.
const ROW_HEIGHT: f32 = 26.0;

/// Renders the host sidebar.
pub(crate) fn show_host_list(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    super::recording::sources(ui, vm);
    ui.add_space(6.0);
    show_header(ui, vm, tokens);
    ui.add_space(6.0);
    let mut search = vm.hosts.search().to_owned();
    let resp = ui.add(
        TextEdit::singleline(&mut search)
            .desired_width(f32::INFINITY)
            .min_size(vec2(0.0, CONTROL_HEIGHT - 4.0))
            .margin(Margin::symmetric(8, 4))
            .hint_text(format!(
                "{} {}",
                icons::MAGNIFYING_GLASS,
                vm.i18n.t("hosts-search")
            )),
    );
    if resp.changed() {
        vm.hosts.set_search(search);
    }
    ui.add_space(6.0);

    let all_label = vm.i18n.t("hosts-all");
    let total = vm.rows.len();
    let all_selected = vm.hosts.selected_count() == 0;
    if host_row(ui, &all_label, total, 0, all_selected, false, tokens).clicked() {
        vm.show_all_hosts();
    }

    vm.hosts.prepare_order();
    let hosts = vm.hosts.order();
    let mut clicked: Option<(String, bool)> = None;
    let mut pin: Option<String> = None;
    ScrollArea::vertical()
        .id_salt("host_list")
        .auto_shrink([false, false])
        .show_rows(ui, ROW_HEIGHT, hosts.len(), |ui, range| {
            for host in &hosts[range] {
                let Some(stats) = vm.hosts.stats(host) else {
                    continue;
                };
                let selected = vm.hosts.is_selected(host);
                let pinned = vm.hosts.is_pinned(host);
                let resp = host_row(
                    ui,
                    host,
                    stats.flows,
                    stats.errors,
                    selected,
                    pinned,
                    tokens,
                );
                if resp.clicked() {
                    let toggle = ui.input(|i| i.modifiers.command);
                    clicked = Some((host.clone(), toggle));
                }
                resp.context_menu(|ui| {
                    let key = if pinned { "hosts-unpin" } else { "hosts-pin" };
                    if ui.button(vm.i18n.t(key)).clicked() {
                        pin = Some(host.clone());
                        ui.close();
                    }
                    if ui.button(vm.i18n.t("hosts-copy")).clicked() {
                        ui.ctx().copy_text(host.clone());
                        ui.close();
                    }
                });
            }
        });
    if let Some(host) = pin {
        vm.hosts.toggle_pin(&host);
    }
    if let Some((host, toggle)) = clicked {
        vm.click_host(&host, toggle);
    }
}

fn show_header(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(vm.i18n.t("hosts-title"))
                .strong()
                .size(12.5)
                .color(tokens.text_primary),
        );
        ui.label(
            RichText::new(vm.hosts.host_count().to_string())
                .size(11.5)
                .color(tokens.text_muted),
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let (next, key) = match vm.hosts.sort() {
                HostSort::Recent => (HostSort::Name, "hosts-sort-recent"),
                HostSort::Name => (HostSort::Recent, "hosts-sort-name"),
            };
            let label = format!("{} {}", icons::SORT_DESCENDING, vm.i18n.t(key));
            let button =
                egui::Button::new(RichText::new(label).size(11.5).color(tokens.text_muted))
                    .frame(false);
            if ui
                .add(button)
                .on_hover_text(vm.i18n.t("hosts-sort-tip"))
                .clicked()
            {
                vm.hosts.set_sort(next);
            }
        });
    });
}

/// One clickable host row: optional pin, truncated host, error and flow counts.
fn host_row(
    ui: &mut Ui,
    label: &str,
    flows: usize,
    errors: usize,
    selected: bool,
    pinned: bool,
    tokens: &DesignTokens,
) -> egui::Response {
    let (rect, response) =
        ui.allocate_exact_size(vec2(ui.available_width(), ROW_HEIGHT), Sense::click());
    response.widget_info(|| WidgetInfo::selected(WidgetType::Button, true, selected, label));
    if !ui.is_rect_visible(rect) {
        return response;
    }
    let fill = if selected {
        tokens.bg_selected
    } else if response.hovered() {
        tokens.bg_hover
    } else {
        Color32::TRANSPARENT
    };
    ui.painter()
        .rect_filled(rect, CornerRadius::same(tokens.radius_sm as u8), fill);
    let content = Rect::from_min_max(
        pos2(rect.left() + 8.0, rect.top()),
        pos2(rect.right() - 6.0, rect.bottom()),
    );
    let mut child = ui.new_child(
        UiBuilder::new()
            .max_rect(content)
            .layout(Layout::right_to_left(Align::Center)),
    );
    child.spacing_mut().item_spacing.x = 6.0;
    child.label(
        RichText::new(flows.to_string())
            .monospace()
            .size(11.5)
            .color(tokens.text_muted),
    );
    if errors > 0 {
        child.label(
            RichText::new(format!("{} {errors}", icons::WARNING_CIRCLE))
                .size(11.5)
                .color(tokens.error_fg),
        );
    }
    child.with_layout(Layout::left_to_right(Align::Center), |ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        if pinned {
            ui.label(
                RichText::new(icons::PUSH_PIN)
                    .size(12.0)
                    .color(tokens.accent),
            );
        }
        let mut text = RichText::new(label).size(12.5).color(tokens.text_primary);
        if selected {
            text = text.strong();
        }
        ui.add(egui::Label::new(text).selectable(false).truncate());
    });
    response
}
