//! Traffic column controls shared by the table header and the toolbar.

use egui::{RichText, TextEdit, Ui};
use egui_phosphor::regular as icons;

use crate::model::AppViewModel;
use crate::theme::DesignTokens;

pub(crate) fn menu(ui: &mut Ui, vm: &mut AppViewModel) {
    if vm.plugin_contributions.columns.is_empty() {
        return;
    }
    ui.separator();
    ui.menu_button(vm.i18n.t("plugin-columns"), |ui| {
        let mut filter = None;
        let mut visibility = None;
        for (index, column) in vm.plugin_contributions.columns.iter().enumerate() {
            let key = &column.key;
            let mut visible = !vm.plugin_tasks.columns.hidden.contains(key);
            ui.push_id(index, |ui| {
                if ui.checkbox(&mut visible, &column.title).changed() {
                    visibility = Some((key.clone(), visible));
                }
                ui.menu_button(vm.i18n.t("plugin-column-filter"), |ui| {
                    if let Some(query) = input(ui, vm, key) {
                        filter = Some((key.clone(), query));
                    }
                });
            });
        }
        if let Some((key, visible)) = visibility {
            if visible {
                vm.plugin_tasks.columns.hidden.remove(&key);
            } else {
                vm.plugin_tasks.columns.hidden.insert(key);
            }
        }
        if let Some((key, query)) = filter {
            vm.set_plugin_column_filter(key, query);
        }
    });
}

pub(crate) fn filter_bar(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let Some((key, query)) = &vm.plugin_tasks.columns.filter else {
        return;
    };
    let Some(column) = vm
        .plugin_contributions
        .columns
        .iter()
        .find(|column| &column.key == key)
    else {
        return;
    };
    let remove = ui
        .horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "{}  {} · {}",
                    icons::FUNNEL_SIMPLE,
                    column.title,
                    query
                ))
                .color(tokens.text_muted),
            )
            .on_hover_text(query);
            if vm.plugin_tasks.columns.filter_pending() {
                ui.spinner();
            }
            ui.small_button(icons::X)
                .on_hover_text(vm.i18n.t("plugin-column-clear"))
                .clicked()
        })
        .inner;
    if remove {
        vm.set_plugin_column_filter(String::new(), String::new());
    }
}

pub(crate) fn input(ui: &mut Ui, vm: &AppViewModel, key: &str) -> Option<String> {
    let id = ui.make_persistent_id(("column_filter_value", key));
    let initial = vm
        .plugin_tasks
        .columns
        .filter
        .as_ref()
        .filter(|(active, _)| active == key)
        .map_or("", |(_, query)| query);
    let mut query = ui
        .data_mut(|data| data.get_temp::<String>(id))
        .unwrap_or_else(|| initial.to_owned());
    let edit = ui.add(
        TextEdit::singleline(&mut query)
            .desired_width(180.0)
            .char_limit(256)
            .hint_text(vm.i18n.t("plugin-column-filter")),
    );
    let apply = ui.button(vm.i18n.t("plugin-column-apply")).clicked()
        || edit.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
    if apply {
        ui.data_mut(|data| data.remove::<String>(id));
        ui.close();
        Some(query)
    } else {
        ui.data_mut(|data| data.insert_temp(id, query));
        None
    }
}
