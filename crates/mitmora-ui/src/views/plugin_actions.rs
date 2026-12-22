//! Shared plugin action entries for menus and the global search.

use egui::{Context, Ui};

use crate::model::AppViewModel;
use crate::theme::DesignTokens;
use crate::views::dialog;

pub(crate) fn menu(ui: &mut Ui, vm: &mut AppViewModel) {
    if vm.plugin_contributions.actions.is_empty() {
        return;
    }
    ui.separator();
    let flows = vm.plugin_selection();
    if ui.button(vm.i18n.t("plugin-action-search")).clicked() {
        vm.plugin_tasks.palette = Some(String::new());
        ui.close();
    }
    let mut chosen = None;
    for (index, action) in vm.plugin_contributions.actions.iter().enumerate() {
        if action.in_main_toolbar && entry(ui, action, !flows.is_empty()) {
            chosen = Some(index);
        }
    }
    if let Some(index) = chosen {
        vm.run_plugin_action(index, flows);
        ui.close();
    }
}

pub(crate) fn palette(ctx: &Context, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let Some(mut query) = vm.plugin_tasks.palette.take() else {
        return;
    };
    let flows = vm.plugin_selection();
    let hint = vm.i18n.t("plugin-action-search");
    let mut chosen = None;
    let modal = dialog::dialog(ctx, "plugin_action_palette", 400.0, tokens, |ui| {
        let edit = ui.add(
            egui::TextEdit::singleline(&mut query)
                .hint_text(hint)
                .desired_width(f32::INFINITY),
        );
        ui.add_space(tokens.spacing_sm);
        let focus_id = edit.id.with("opened");
        let opened = ui.data_mut(|data| data.get_temp::<bool>(focus_id).unwrap_or(false));
        if !opened {
            edit.request_focus();
            ui.data_mut(|data| data.insert_temp(focus_id, true));
        }
        let accept = ui.input(|input| input.key_pressed(egui::Key::Enter));
        let query = query.trim().to_lowercase();
        egui::ScrollArea::vertical()
            .max_height(360.0)
            .show(ui, |ui| {
                let mut found = false;
                for (index, action) in vm.plugin_contributions.actions.iter().enumerate() {
                    if !action.label.to_lowercase().contains(&query)
                        && !action.id.to_lowercase().contains(&query)
                        && !action.plugin.as_str().contains(&query)
                    {
                        continue;
                    }
                    found = true;
                    let enabled = !action.requires_selection || !flows.is_empty();
                    if entry(ui, action, !flows.is_empty()) || accept && enabled && chosen.is_none()
                    {
                        chosen = Some(index);
                    }
                }
                if !found {
                    ui.weak(vm.i18n.t("plugin-action-no-results"));
                }
            });
        focus_id
    });
    let closed = chosen.is_some() || modal.should_close();
    if closed {
        ctx.data_mut(|data| data.remove::<bool>(modal.inner));
    }
    if let Some(index) = chosen {
        vm.run_plugin_action(index, flows);
    } else if !closed {
        // Preserve what the user typed, including spacing and capitalization.
        vm.plugin_tasks.palette = Some(query);
    }
}

fn entry(ui: &mut Ui, action: &crate::model::PluginActionItem, has_selection: bool) -> bool {
    let button = ui.add_enabled(
        !action.requires_selection || has_selection,
        egui::Button::new(&action.label).wrap(),
    );
    let button = if let Some(description) = &action.description {
        button.on_hover_text(description)
    } else {
        button
    };
    button.clicked()
}
