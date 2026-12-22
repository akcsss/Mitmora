//! One editor for rule groups, on-flow previews and selective migration.

mod action;
mod preview;
mod transfer;

use std::sync::Arc;

use egui_phosphor::regular as icons;

use egui::{Align, Button, Context, RichText, ScrollArea, TextEdit, Ui};
use mitmora_model::RuleSource;

use crate::{
    model::{
        AppViewModel,
        files::LoadTarget,
        groups::{RuleEditor, transfer::Transfer},
    },
    theme::DesignTokens,
    views::{
        dialog,
        widgets::{primary_button, subtle_button},
    },
};

/// Height of the title row, dividers and actions around the lists.
const CHROME_HEIGHT: f32 = 110.0;

pub(crate) fn show(ctx: &Context, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let Some(mut edit) = vm.group_editor.take() else {
        return;
    };
    let mut close = false;
    let height = dialog::body_height(ctx, CHROME_HEIGHT, tokens).min(560.0);
    let picking = edit.transfer.is_some();
    let dialog = dialog::dialog(ctx, "rule-groups", 880.0, tokens, |ui| {
        if picking {
            transfer::show(ui, vm, &mut edit, height, tokens);
            return;
        }
        ui.add_enabled_ui(!edit.applying(), |ui| {
            toolbar(ui, vm, &mut edit, tokens);
            ui.separator();
            if ui.available_width() < 530.0 {
                list(ui, vm, &mut edit, height * 0.32);
                inspector(ui, vm, &mut edit, height * 0.68, tokens);
            } else {
                let width = ui.available_width();
                ui.allocate_ui_with_layout(
                    egui::vec2(width, height),
                    egui::Layout::left_to_right(Align::Min),
                    |ui| {
                        ui.vertical(|ui| {
                            ui.set_width(width * 0.32);
                            list(ui, vm, &mut edit, height);
                        });
                        ui.separator();
                        ui.vertical(|ui| {
                            ui.set_width(ui.available_width());
                            inspector(ui, vm, &mut edit, height, tokens);
                        });
                    },
                );
            }
            ui.separator();
            if let Some(error) = &edit.error {
                ui.add(egui::Label::new(RichText::new(error).color(tokens.error_fg)).truncate())
                    .on_hover_text(error);
            }
            dialog::actions(ui, tokens, |ui| {
                if primary_button(ui, &vm.i18n.t("settings-apply"), tokens).clicked() {
                    edit.apply(vm.runtime());
                }
                if subtle_button(ui, &vm.i18n.t("plugin-cancel"), false, tokens).clicked() {
                    close = true;
                }
                if edit.applying() {
                    ui.spinner();
                }
            });
        });
    });
    if dialog.should_close() && picking {
        edit.transfer = None;
    } else if dialog.should_close() {
        close = true;
    }
    if !close || edit.applying() {
        vm.group_editor = Some(edit);
    }
}

fn toolbar(ui: &mut Ui, vm: &mut AppViewModel, edit: &mut RuleEditor, tokens: &DesignTokens) {
    ui.horizontal_wrapped(|ui| {
        // Shares the title's line: the editor below needs the height in small windows.
        ui.label(dialog::title_text(&vm.i18n.t("groups-title"), tokens));
        ui.add_space(tokens.spacing_md);
        let button = |ui: &mut Ui, vm: &AppViewModel, key: &str| {
            subtle_button(ui, &vm.i18n.t(key), false, tokens).clicked()
        };
        if button(ui, vm, "groups-add") {
            edit.add_group(&vm.i18n.t("groups-default"));
        }
        if ui
            .add_enabled_ui(!edit.groups.is_empty(), |ui| {
                button(ui, vm, "groups-add-rule")
            })
            .inner
        {
            edit.add_rule(&vm.i18n.t("groups-default-rule"));
        }
        ui.add_enabled_ui(!vm.files.busy(), |ui| {
            if vm.files.dialogs_available {
                if button(ui, vm, "groups-import") {
                    vm.load_file(LoadTarget::Rules(Arc::downgrade(&edit.token)));
                }
                let any = edit.groups.iter().any(|g| !g.rules.is_empty());
                if ui
                    .add_enabled_ui(any, |ui| button(ui, vm, "groups-export"))
                    .inner
                {
                    edit.transfer = Some(Transfer::export(edit.groups.clone()));
                }
            }
            let defs = vm.rules.definitions();
            if defs
                .iter()
                .any(|d| matches!(d.key.source, RuleSource::Setting(_)))
                && button(ui, vm, "groups-copy")
            {
                edit.transfer = Some(Transfer::from_settings(vm.i18n.t("groups-settings"), defs));
            }
        });
    });
}

fn list(ui: &mut Ui, vm: &AppViewModel, edit: &mut RuleEditor, height: f32) {
    ScrollArea::vertical()
        .id_salt("group-list")
        .max_height(height)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let mut select = None;
            for (index, group) in edit.groups.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    ui.checkbox(&mut group.enabled, "")
                        .on_hover_text(vm.i18n.t("rule-enabled"));
                    let caret = if edit.group == index && !edit.collapsed {
                        icons::CARET_DOWN
                    } else {
                        icons::CARET_RIGHT
                    };
                    let title = format!("{caret} {} ({})", group.name, group.rules.len());
                    let selected = edit.group == index && edit.member.is_none();
                    let response = ui.add(
                        Button::selectable(selected, RichText::new(title).strong()).truncate(),
                    );
                    if selected && edit.reveal {
                        response.scroll_to_me(Some(Align::Center));
                    }
                    if response.clicked() {
                        select = Some((index, None));
                    }
                });
                if index != edit.group || edit.collapsed {
                    continue;
                }
                for i in 0..group.rules.len() {
                    ui.horizontal(|ui| {
                        ui.add_space(14.0);
                        let mut enabled = group.rules[i].enabled;
                        if ui
                            .checkbox(&mut enabled, "")
                            .on_hover_text(vm.i18n.t("rule-enabled"))
                            .changed()
                        {
                            group.set_enabled(i, enabled);
                        }
                        let item = &group.rules[i];
                        let selected = edit.member == Some(i);
                        let response = ui
                            .add(Button::selectable(selected, &item.name).truncate())
                            .on_hover_text(action::title(vm, &item.action));
                        if selected && edit.reveal {
                            response.scroll_to_me(Some(Align::Center));
                        }
                        if response.clicked() {
                            select = Some((index, Some(i)));
                        }
                    });
                }
                ui.separator();
            }
            edit.reveal = false;
            if let Some((group, member)) = select {
                let collapse = group == edit.group && member.is_none() && !edit.collapsed;
                edit.select(group, member);
                edit.collapsed = collapse;
            }
        });
}

fn inspector(
    ui: &mut Ui,
    vm: &AppViewModel,
    edit: &mut RuleEditor,
    height: f32,
    tokens: &DesignTokens,
) {
    ScrollArea::vertical()
        .id_salt(("group-inspector", edit.group, edit.member))
        .max_height(height)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if edit.groups.is_empty() {
                ui.weak(vm.i18n.t("groups-empty"));
                return;
            }
            let (position, len) = match edit.member {
                Some(index) => (index, edit.groups[edit.group].rules.len()),
                None => (edit.group, edit.groups.len()),
            };
            ui.horizontal_wrapped(|ui| {
                let key = if edit.member.is_some() {
                    "groups-rule-name"
                } else {
                    "groups-group-name"
                };
                ui.strong(vm.i18n.t(key));
                if ui
                    .add_enabled(position > 0, Button::new(vm.i18n.t("groups-top")))
                    .clicked()
                {
                    edit.move_to(0);
                }
                if ui
                    .add_enabled(position > 0, Button::new(icons::ARROW_UP))
                    .on_hover_text(vm.i18n.t("plugin-move-up"))
                    .clicked()
                {
                    edit.move_to(position - 1);
                }
                if ui
                    .add_enabled(position + 1 < len, Button::new(icons::ARROW_DOWN))
                    .on_hover_text(vm.i18n.t("plugin-move-down"))
                    .clicked()
                {
                    edit.move_to(position + 1);
                }
                if ui.button(vm.i18n.t("detail-delete")).clicked() {
                    edit.remove();
                }
            });
            let Some(group) = edit.groups.get_mut(edit.group) else {
                return;
            };
            if let Some(i) = edit.member {
                let rule = &mut group.rules[i];
                ui.add(TextEdit::singleline(&mut rule.name).desired_width(f32::INFINITY));
                action::show(ui, vm, &mut rule.action);
                ui.separator();
                preview::show(ui, vm, edit, tokens);
            } else {
                ui.add(TextEdit::singleline(&mut group.name).desired_width(f32::INFINITY));
                let mut exclusive = group.exclusive;
                if ui
                    .checkbox(&mut exclusive, vm.i18n.t("groups-exclusive"))
                    .changed()
                {
                    group.set_exclusive(exclusive);
                }
            }
        });
}
