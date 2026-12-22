//! Import and export share a detached, per-rule selection.

use egui::{RichText, ScrollArea, Ui};

use crate::{
    model::{
        AppViewModel,
        groups::{RuleEditor, transfer::Direction},
    },
    theme::DesignTokens,
    views::{
        dialog,
        widgets::{primary_button, subtle_button},
    },
};

use super::action;

pub(super) fn show(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    edit: &mut RuleEditor,
    height: f32,
    tokens: &DesignTokens,
) {
    let Some(mut transfer) = edit.transfer.take() else {
        return;
    };
    let import = transfer.direction == Direction::Import;
    let (title, hint) = if import {
        ("groups-import", "groups-append-hint")
    } else {
        ("groups-export", "groups-export-hint")
    };
    dialog::title(ui, &vm.i18n.t(title), tokens);
    dialog::note(ui, vm.i18n.t(hint), tokens);
    ui.add_space(tokens.spacing_sm);
    ScrollArea::vertical()
        .max_height(height)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            for item in &mut transfer.items {
                let mut all = item.checked.iter().all(|&checked| checked);
                let group = &item.group;
                if ui
                    .checkbox(&mut all, RichText::new(&group.name).strong())
                    .changed()
                {
                    item.checked.fill(all);
                }
                for (rule, checked) in group.rules.iter().zip(&mut item.checked) {
                    ui.horizontal(|ui| {
                        ui.add_space(16.0);
                        ui.checkbox(checked, &rule.name);
                        ui.weak(action::title(vm, &rule.action));
                        if rule.action.uses_file().unwrap_or(false) {
                            ui.colored_label(tokens.warning_fg, vm.i18n.t("groups-file"));
                        }
                        if let mitmora_runtime::GroupAction::Standard { value, .. } = &rule.action {
                            ui.add(egui::Label::new(RichText::new(value).monospace()).truncate())
                                .on_hover_text(value);
                        }
                    });
                }
            }
        });
    if let Some(error) = &edit.error {
        ui.colored_label(tokens.error_fg, error);
    }
    let mut done = false;
    dialog::actions(ui, tokens, |ui| {
        let count = transfer.count();
        let key = if import {
            "groups-append"
        } else {
            "groups-write"
        };
        let button = vm.i18n.t_with(key, &[("count", count as i64)]);
        ui.add_enabled_ui(count > 0 && !vm.files.busy(), |ui| {
            if primary_button(ui, &button, tokens).clicked() {
                edit.error = None;
                if import {
                    edit.append(&transfer);
                    done = true;
                } else {
                    match transfer.serialize() {
                        Ok(text) => {
                            vm.request_save_text("mitmora-rules.json".into(), text);
                            done = true;
                        }
                        Err(error) => edit.error = Some(error.localize(&vm.i18n)),
                    }
                }
            }
        });
        if subtle_button(ui, &vm.i18n.t("plugin-cancel"), false, tokens).clicked() {
            done = true;
        }
    });
    if !done {
        edit.transfer = Some(transfer);
    }
}
