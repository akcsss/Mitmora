//! The local capture process picker: checked targets as removable chips, a search field and
//! the running applications, each expandable to its processes (FR-MODE-009).

use egui::{Frame, Margin, RichText, ScrollArea, TextEdit, Ui, vec2};
use egui_phosphor::regular as icons;

use crate::model::{AppViewModel, ProcessGroup, ProcessTarget};
use crate::theme::DesignTokens;
use crate::views::widgets::subtle_button;

/// Height of the application list viewport.
const LIST_HEIGHT: f32 = 260.0;
/// Indent of a process row under its application.
const PID_INDENT: f32 = 46.0;

/// What the picker asked for this frame.
enum PickerAction {
    Refresh,
    Expand(String),
    App(ProcessGroup),
    Pid(u32),
    Remove(usize),
    Clear,
    AddCustom,
}

/// Draws the picker; `enabled` is false while capture runs (the selection is then fixed).
pub(crate) fn show_process_picker(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    enabled: bool,
    tokens: &DesignTokens,
) {
    let listing = vm.capture.listing_processes();
    let mut action = (!vm.capture.processes_listed() && !listing).then_some(PickerAction::Refresh);
    ui.add_enabled_ui(enabled, |ui| {
        if let Some(next) = selected_chips(ui, vm, tokens) {
            action = Some(next);
        }
        ui.add_space(tokens.spacing_sm);
        if let Some(next) = search_row(ui, vm, listing, tokens) {
            action = Some(next);
        }
        ui.add_space(tokens.spacing_sm);
        Frame::new()
            .stroke(egui::Stroke::new(1.0_f32, tokens.border))
            .corner_radius(tokens.radius_md as u8)
            .inner_margin(Margin::symmetric(6, 6))
            .show(ui, |ui| {
                ScrollArea::vertical()
                    .id_salt("capture_process_list")
                    .max_height(LIST_HEIGHT)
                    .min_scrolled_height(LIST_HEIGHT)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if let Some(next) = process_list(ui, vm, listing, tokens) {
                            action = Some(next);
                        }
                    });
            });
    });
    let picker = &mut vm.capture.picker;
    match action {
        Some(PickerAction::Refresh) => vm.refresh_capture_processes(),
        Some(PickerAction::Expand(name)) => picker.toggle_expanded(&name),
        Some(PickerAction::App(group)) => picker.toggle_app(&group),
        Some(PickerAction::Pid(pid)) => picker.toggle_pid(pid),
        Some(PickerAction::Remove(index)) => picker.remove(index),
        Some(PickerAction::Clear) => picker.clear(),
        Some(PickerAction::AddCustom) => picker.add_custom(&vm.capture.processes),
        None => {}
    }
}

/// Checked targets as chips with a remove button, or a hint when nothing is checked.
fn selected_chips(ui: &mut Ui, vm: &AppViewModel, tokens: &DesignTokens) -> Option<PickerAction> {
    let selected = &vm.capture.picker.selected;
    if selected.is_empty() {
        let hint = vm.i18n.t("capture-local-select-hint");
        ui.label(RichText::new(hint).color(tokens.text_muted).size(12.5));
        return None;
    }
    let mut action = None;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
        let count = vm.i18n.t_with(
            "capture-local-selected",
            &[("count", selected.len() as i64)],
        );
        ui.label(RichText::new(count).color(tokens.text_primary).strong());
        for (index, target) in selected.iter().enumerate() {
            let text = match target {
                ProcessTarget::App(name) => format!("{} {name}", icons::APP_WINDOW),
                ProcessTarget::Pid(pid) => format!("PID {pid}"),
            };
            let chip = egui::Button::new(RichText::new(format!("{text}  {}", icons::X)).size(12.5))
                .fill(tokens.soft_tint(tokens.accent))
                .corner_radius(10.0);
            let remove = vm.i18n.t("capture-local-remove");
            if ui.add(chip).on_hover_text(remove).clicked() {
                action = Some(PickerAction::Remove(index));
            }
        }
        if subtle_button(ui, &vm.i18n.t("capture-local-clear"), false, tokens).clicked() {
            action = Some(PickerAction::Clear);
        }
    });
    action
}

fn search_row(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    listing: bool,
    tokens: &DesignTokens,
) -> Option<PickerAction> {
    let refresh = format!(
        "{} {}",
        icons::ARROWS_CLOCKWISE,
        vm.i18n.t("capture-local-refresh")
    );
    let hint = format!(
        "{} {}",
        icons::MAGNIFYING_GLASS,
        vm.i18n.t("capture-local-search")
    );
    let mut action = None;
    ui.horizontal(|ui| {
        let width = (ui.available_width() - 96.0).max(120.0);
        let edit = ui.add(
            TextEdit::singleline(&mut vm.capture.picker.query)
                .margin(Margin::symmetric(8, 5))
                .hint_text(hint)
                .desired_width(width),
        );
        if edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            action = Some(PickerAction::AddCustom);
        }
        let clicked = ui
            .add_enabled_ui(!listing, |ui| subtle_button(ui, &refresh, false, tokens))
            .inner
            .clicked();
        if clicked {
            action = Some(PickerAction::Refresh);
        }
    });
    action
}

fn process_list(
    ui: &mut Ui,
    vm: &AppViewModel,
    listing: bool,
    tokens: &DesignTokens,
) -> Option<PickerAction> {
    let picker = &vm.capture.picker;
    let groups = picker.groups(&vm.capture.processes);
    let mut action = None;
    if let Some(name) = picker.custom_name(&vm.capture.processes) {
        let text = format!(
            "{} {}",
            icons::PLUS,
            vm.i18n.t_text("capture-local-add-name", &[("name", &name)])
        );
        if ui
            .selectable_label(false, RichText::new(text).color(tokens.accent))
            .clicked()
        {
            action = Some(PickerAction::AddCustom);
        }
    }
    if groups.is_empty() {
        let key = if listing {
            "capture-local-loading"
        } else {
            "capture-local-none"
        };
        ui.label(RichText::new(vm.i18n.t(key)).color(tokens.text_muted));
    }
    for group in groups {
        if let Some(next) = group_rows(ui, vm, &group, tokens) {
            action = Some(next);
        }
    }
    action
}

/// One application row (expand caret, checkbox, name, process count) and, when expanded,
/// its process rows.
fn group_rows(
    ui: &mut Ui,
    vm: &AppViewModel,
    group: &ProcessGroup,
    tokens: &DesignTokens,
) -> Option<PickerAction> {
    let picker = &vm.capture.picker;
    let app_checked = picker.app_selected(&group.name);
    let mut action = None;
    ui.horizontal(|ui| {
        let caret = if group.expanded {
            icons::CARET_DOWN
        } else {
            icons::CARET_RIGHT
        };
        let expand = ui.add(
            egui::Button::new(caret)
                .frame(false)
                .min_size(vec2(18.0, 18.0)),
        );
        let mut checked = app_checked;
        if ui.checkbox(&mut checked, "").changed() {
            action = Some(PickerAction::App(group.clone()));
        }
        let name =
            ui.selectable_label(false, RichText::new(&group.name).color(tokens.text_primary));
        let count = vm.i18n.t_with(
            "capture-local-process-count",
            &[("count", group.pids.len() as i64)],
        );
        ui.label(RichText::new(count).color(tokens.text_muted).size(12.0));
        if expand.clicked() || name.clicked() {
            action = Some(PickerAction::Expand(group.name.clone()));
        }
    });
    if !group.expanded {
        return action;
    }
    for &pid in &group.pids {
        ui.horizontal(|ui| {
            ui.add_space(PID_INDENT);
            // An application checked as a whole already covers each of its processes.
            let mut checked = app_checked || picker.pid_selected(pid);
            let row = ui.add_enabled_ui(!app_checked, |ui| {
                ui.checkbox(
                    &mut checked,
                    RichText::new(format!("PID {pid}")).monospace(),
                )
            });
            if row.inner.changed() {
                action = Some(PickerAction::Pid(pid));
            }
        });
    }
    action
}
