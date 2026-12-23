//! Virtual-scrolled flow table with method/status pill badges and a polished empty-state
//! onboarding card when no flows have been captured yet.

use egui::{CornerRadius, RichText, Sense, Ui};
use egui_extras::{Column, TableBuilder};
use egui_phosphor::regular as icons;
use mitmora_model::FlowId;

use crate::extensions::FlowColumnId;
use crate::model::{
    AppViewModel, ClickModifiers, FlowRow, SortDirection, format_clock, format_duration,
    format_size,
};
use crate::theme::DesignTokens;
use crate::views::flow_menu::{RowAction, apply_row_action, row_context_menu};
use crate::views::system;
use crate::views::widgets::{
    centered_column, copy_field_row, pill_badge, row_divider, section_card, subtle_button,
};

/// Minimum width the URL column keeps before lower-priority columns are hidden.
const URL_MIN_WIDTH: f32 = 180.0;
const PLUGIN_COLUMN_WIDTH: f32 = 134.0;

/// Columns hidden first (left to right) when the table is too narrow to show them all.
const DROP_PRIORITY: [FlowColumnId; 9] = [
    FlowColumnId::Process,
    FlowColumnId::ContentType,
    FlowColumnId::Time,
    FlowColumnId::Duration,
    FlowColumnId::Size,
    FlowColumnId::Source,
    FlowColumnId::Index,
    FlowColumnId::Method,
    FlowColumnId::Status,
];

/// Width needed to lay out `columns`, the URL column at its minimum.
fn required_width(columns: &[FlowColumnId], spacing: f32) -> f32 {
    columns
        .iter()
        .map(|col| match col {
            FlowColumnId::Url => URL_MIN_WIDTH,
            other => other.default_width(),
        })
        .sum::<f32>()
        + spacing * columns.len() as f32
}

/// Drops low-priority columns until the remaining ones fit `available` without the table
/// spilling underneath the inspector panel.
pub(crate) fn fit_columns(
    visible: &[FlowColumnId],
    available: f32,
    spacing: f32,
) -> Vec<FlowColumnId> {
    let mut columns = visible.to_vec();
    for drop in DROP_PRIORITY {
        if required_width(&columns, spacing) <= available {
            break;
        }
        if columns.len() > 1 {
            columns.retain(|col| *col != drop);
        }
    }
    columns
}

pub(crate) fn show_column_choices(ui: &mut Ui, vm: &mut AppViewModel) {
    for &column in FlowColumnId::ALL {
        let mut visible = vm.visible_columns.contains(&column);
        let can_toggle = !visible || vm.visible_columns.len() > 1;
        let checkbox = egui::Checkbox::new(&mut visible, vm.i18n.t(column.label_key()));
        if ui.add_enabled(can_toggle, checkbox).changed() {
            if visible {
                vm.visible_columns.insert(column);
            } else {
                vm.visible_columns.remove(&column);
            }
        }
    }
}

/// Renders either the onboarding empty state or the virtual-scrolled flow table.
pub(crate) fn show_flow_table(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    crate::views::plugin_columns::filter_bar(ui, vm, tokens);
    if vm.rows.is_empty() {
        show_empty_state(ui, vm, tokens);
        return;
    }
    if vm.visible.is_empty() {
        if vm.plugin_tasks.columns.filter_pending() {
            return;
        }
        ui.add_space((ui.available_height() * 0.35).max(24.0));
        ui.vertical_centered(|ui| {
            ui.label(
                RichText::new(icons::FUNNEL_SIMPLE)
                    .color(tokens.text_muted)
                    .size(22.0),
            );
            ui.add_space(6.0);
            ui.label(RichText::new(vm.i18n.t("flows-no-match")).color(tokens.text_muted));
            if vm.hosts.selected_count() > 0 {
                ui.add_space(10.0);
                if subtle_button(ui, &vm.i18n.t("flows-show-all-hosts"), false, tokens).clicked() {
                    vm.show_all_hosts();
                }
            }
        });
        return;
    }

    let visible: Vec<FlowColumnId> = FlowColumnId::ALL
        .iter()
        .copied()
        .filter(|col| vm.visible_columns.contains(col))
        .collect();
    let spacing = ui.spacing().item_spacing.x;
    let available = ui.available_width();
    let mut active_columns = fit_columns(&visible, available, spacing);
    let mut plugin_columns = Vec::new();
    let mut table_width = available;
    for column in &vm.plugin_contributions.columns {
        if vm.plugin_tasks.columns.hidden.contains(&column.key) {
            continue;
        }
        let remaining = table_width - PLUGIN_COLUMN_WIDTH - spacing;
        let fitted = fit_columns(&visible, remaining, spacing);
        if required_width(&fitted, spacing) > remaining {
            break;
        }
        table_width = remaining;
        active_columns = fitted;
        plugin_columns.push((column.key.clone(), column.title.clone()));
    }

    let mut sort_clicked: Option<FlowColumnId> = None;
    let mut clicked: Option<(FlowId, ClickModifiers)> = None;
    let mut context_action: Option<(FlowId, RowAction)> = None;
    let mut filter = None;
    let mut drawn = Vec::new();

    let mut builder = TableBuilder::new(ui)
        .id_salt((
            "flow_table",
            &active_columns,
            plugin_columns
                .iter()
                .map(|(key, _)| key)
                .collect::<Vec<_>>(),
        ))
        .striped(true)
        .resizable(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .sense(Sense::click());

    if let Some(id) = vm.scroll_to_flow.take()
        && let Some(row) = vm.visible.iter().position(|&index| vm.rows[index].id == id)
    {
        builder = builder.scroll_to_row(row, Some(egui::Align::Center));
    }
    for &col in &active_columns {
        builder = builder.column(match col {
            FlowColumnId::Url => Column::remainder().at_least(URL_MIN_WIDTH).clip(true),
            other => Column::initial(other.default_width())
                .at_least(36.0)
                .clip(true),
        });
    }
    for _ in &plugin_columns {
        builder = builder.column(
            Column::initial(PLUGIN_COLUMN_WIDTH)
                .at_least(60.0)
                .clip(true),
        );
    }

    let sort_col = vm.sort_column;
    let sort_dir = vm.sort_direction;
    let selected_id = vm.selected_flow;
    let selection_len = vm.selection.len();
    let row_count = vm.visible.len();
    let held_label = vm.i18n.t("badge-held");
    let error_label = vm.i18n.t("badge-error");

    builder
        .header(28.0, |mut header| {
            for &col in &active_columns {
                header.col(|ui| {
                    let mut title = vm.i18n.t(col.label_key());
                    if col == sort_col {
                        title.push(' ');
                        title.push_str(match sort_dir {
                            SortDirection::Asc => icons::CARET_UP,
                            SortDirection::Desc => icons::CARET_DOWN,
                        });
                    }
                    let btn = ui.add(
                        egui::Button::new(
                            RichText::new(title)
                                .color(if col == sort_col {
                                    tokens.text_primary
                                } else {
                                    tokens.text_muted
                                })
                                .strong()
                                .size(12.0),
                        )
                        .frame(false)
                        .truncate(),
                    );
                    if btn.clicked() {
                        sort_clicked = Some(col);
                    }
                    btn.context_menu(|ui| show_column_choices(ui, vm));
                });
            }
            for (key, title) in &plugin_columns {
                header.col(|ui| {
                    ui.menu_button(title, |ui| {
                        if let Some(query) = crate::views::plugin_columns::input(ui, vm, key) {
                            filter = Some((key.clone(), query));
                        }
                    });
                });
            }
        })
        .body(|body| {
            body.rows(28.0, row_count, |mut row_ui| {
                let visible_idx = row_ui.index();
                let Some(&row_idx) = vm.visible.get(visible_idx) else {
                    return;
                };
                let Some(row) = vm.rows.get(row_idx) else {
                    return;
                };
                let id = row.id;
                if !plugin_columns.is_empty() {
                    drawn.push(id);
                }
                let in_selection = vm.selection.contains(id);
                row_ui.set_selected(in_selection || selected_id == Some(id));

                for &col in &active_columns {
                    row_ui.col(|ui| match col {
                        FlowColumnId::Index => index_cell(ui, row, tokens),
                        FlowColumnId::Method => {
                            let (fg, bg) = tokens.method_pill_colors(&row.method);
                            pill_badge(ui, &row.method, fg, bg);
                        }
                        FlowColumnId::Url => url_cell(ui, row, &vm.i18n, tokens),
                        FlowColumnId::Status => {
                            let (label, fg) = if row.intercepted {
                                (held_label.clone(), tokens.warning_fg)
                            } else if row.has_error {
                                (error_label.clone(), tokens.status_5xx)
                            } else {
                                (
                                    row.status
                                        .map_or_else(|| "···".to_owned(), |s| s.to_string()),
                                    tokens.status_color(row.status),
                                )
                            };
                            pill_badge(ui, &label, fg, tokens.soft_tint(fg));
                        }
                        FlowColumnId::Process => process_cell(ui, row, tokens),
                        FlowColumnId::Source => {
                            if let Some(ip) = row.source {
                                ui.add(egui::Label::new(vm.sources.label(ip)).truncate())
                                    .on_hover_text(ip.to_string());
                            }
                        }
                        FlowColumnId::ContentType => {
                            ui.label(
                                RichText::new(&row.content_type)
                                    .color(tokens.text_muted)
                                    .size(12.0),
                            );
                        }
                        FlowColumnId::Size => {
                            ui.label(
                                RichText::new(format_size(row.size))
                                    .color(tokens.text_muted)
                                    .monospace()
                                    .size(12.0),
                            );
                        }
                        FlowColumnId::Duration => {
                            ui.label(
                                RichText::new(format_duration(row.duration_ms))
                                    .color(tokens.text_muted)
                                    .monospace()
                                    .size(12.0),
                            );
                        }
                        FlowColumnId::Time => {
                            ui.label(
                                RichText::new(format_clock(row.timestamp_created))
                                    .color(tokens.text_muted)
                                    .monospace()
                                    .size(12.0),
                            );
                        }
                    });
                }
                for (key, _) in &plugin_columns {
                    row_ui.col(|ui| {
                        if let Some(value) = vm.plugin_tasks.columns.value(key, id) {
                            ui.add(egui::Label::new(value).truncate())
                                .on_hover_text(value);
                        }
                    });
                }

                let resp = row_ui.response();
                if resp.clicked() {
                    let modifiers = resp.ctx.input(|i| ClickModifiers {
                        toggle: i.modifiers.command,
                        range: i.modifiers.shift,
                    });
                    clicked = Some((id, modifiers));
                }
                if resp.secondary_clicked() && !in_selection {
                    clicked = Some((id, ClickModifiers::default()));
                }
                let bulk = (in_selection && selection_len > 1).then_some(selection_len);
                resp.context_menu(|ui| {
                    if let Some(action) = row_context_menu(ui, vm, bulk) {
                        context_action = Some((id, action));
                        ui.close();
                    }
                });
            });
        });

    for (key, _) in &plugin_columns {
        vm.request_plugin_column(key, drawn.iter().copied());
    }
    if let Some((key, query)) = filter {
        vm.set_plugin_column_filter(key, query);
    }
    if let Some(col) = sort_clicked {
        vm.toggle_sort(col);
    }
    if let Some((id, modifiers)) = clicked {
        vm.click_flow(id, modifiers);
    }
    if let Some((id, action)) = context_action {
        apply_row_action(ui, vm, id, action);
    }
}

/// The row number, led by the "held" icon or the user's marker.
/// The client process name, with its PID on hover (the tooltip is only built then); the PID
/// alone when the capture reported no name.
fn process_cell(ui: &mut Ui, row: &FlowRow, tokens: &DesignTokens) {
    let text = match (row.process.is_empty(), row.pid) {
        (false, _) => RichText::new(&row.process),
        (true, Some(pid)) => RichText::new(format!("PID {pid}")),
        (true, None) => return,
    };
    let label = ui.add(egui::Label::new(text.color(tokens.text_muted).size(12.0)).truncate());
    if let (false, Some(pid)) = (row.process.is_empty(), row.pid) {
        label.on_hover_ui(|ui| {
            ui.label(format!("{} · PID {pid}", row.process));
        });
    }
}

fn index_cell(ui: &mut Ui, row: &FlowRow, tokens: &DesignTokens) {
    ui.spacing_mut().item_spacing.x = 4.0;
    if row.intercepted {
        ui.label(RichText::new(icons::PAUSE_CIRCLE).color(tokens.warning_fg));
    } else if !row.mark.is_empty() {
        ui.label(RichText::new(&row.mark).size(12.0));
    }
    ui.label(
        RichText::new(row.index.to_string())
            .color(tokens.text_muted)
            .monospace()
            .size(12.0),
    );
}

/// Host in full colour followed by the muted path (and localized message count for transport
/// or WebSocket flows), cut with an ellipsis.
fn url_cell(ui: &mut Ui, row: &FlowRow, i18n: &crate::i18n::I18n, tokens: &DesignTokens) {
    let font = egui::FontId::proportional(13.0);
    let mut job = egui::text::LayoutJob::default();
    let format = |color| egui::TextFormat::simple(font.clone(), color);
    if row.websocket_active {
        job.append("● ", 0.0, format(tokens.status_2xx));
    }
    job.append(&row.host, 0.0, format(tokens.text_primary));
    job.append(&row.path, 0.0, format(tokens.text_muted));
    let suffix = row.message_count.map(|count| {
        format!(
            " · {}",
            i18n.t_with("flow-msg-count", &[("count", count as i64)])
        )
    });
    if let Some(ref suffix) = suffix {
        job.append(suffix, 0.0, format(tokens.text_muted));
    }
    let hover = match suffix {
        Some(suffix) => format!("{}{}{}", row.host, row.path, suffix),
        None => format!("{}{}", row.host, row.path),
    };
    ui.add(egui::Label::new(job).truncate())
        .on_hover_text(hover);
}

/// Onboarding empty state: shows only what a real user needs to get traffic flowing —
/// the proxy address and the certificate installation page, both one click to copy.
fn show_empty_state(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let proxy_addr = vm.primary_proxy_addr();
    let copy_label = format!("{} {}", icons::COPY, vm.i18n.t("copy-btn"));

    let top = ((ui.available_height() - 320.0) * 0.4).max(24.0);
    ui.add_space(top);
    centered_column(ui, 460.0, 24.0, |ui| {
        ui.vertical_centered(|ui| {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(52.0, 52.0), Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(
                rect,
                CornerRadius::same(tokens.radius_lg as u8 + 4),
                tokens.soft_tint(tokens.accent),
            );
            painter.text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                icons::BROADCAST,
                egui::FontId::proportional(26.0),
                tokens.accent,
            );
            ui.add_space(14.0);
            ui.label(
                RichText::new(vm.i18n.t("empty-title"))
                    .size(17.0)
                    .strong()
                    .color(tokens.text_primary),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new(vm.i18n.t("empty-subtitle"))
                    .color(tokens.text_muted)
                    .size(13.0),
            );
        });
        ui.add_space(20.0);
        let cert_action = section_card(ui, tokens, |ui| {
            if copy_field_row(
                ui,
                &vm.i18n.t("empty-proxy-addr"),
                &proxy_addr,
                &copy_label,
                tokens,
            ) {
                ui.ctx().copy_text(proxy_addr.clone());
                vm.notify(vm.i18n.t("mcp-copied"));
            }
            let action = system::cert_download_row(ui, vm, "empty-cert-url", tokens);
            row_divider(ui, tokens);
            action.or(system::cert_trust_row(ui, vm, tokens))
        });
        if let Some(action) = cert_action {
            system::apply_action(&ui.ctx().clone(), vm, action);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_table_keeps_every_column() {
        let all = FlowColumnId::ALL.to_vec();
        assert_eq!(fit_columns(&all, 2000.0, 8.0), all);
    }

    #[test]
    fn narrow_table_drops_low_priority_columns_first() {
        let all = FlowColumnId::ALL.to_vec();
        let fitted = fit_columns(&all, 500.0, 8.0);
        assert!(!fitted.contains(&FlowColumnId::ContentType));
        assert!(!fitted.contains(&FlowColumnId::Time));
        for core in [
            FlowColumnId::Url,
            FlowColumnId::Method,
            FlowColumnId::Status,
        ] {
            assert!(fitted.contains(&core));
        }
        assert!(required_width(&fitted, 8.0) <= 560.0);
    }

    #[test]
    fn very_narrow_table_prioritizes_the_url() {
        let all = FlowColumnId::ALL.to_vec();
        let fitted = fit_columns(&all, 200.0, 8.0);
        assert_eq!(fitted, [FlowColumnId::Url]);
    }
}
