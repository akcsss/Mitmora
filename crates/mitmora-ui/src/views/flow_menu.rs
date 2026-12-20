//! Context menu of a flow table row: single-flow actions, or bulk HAR export and delete
//! when the row is part of a multi-selection.

use egui::Ui;
use mitmora_model::FlowId;
use mitmora_runtime::ExportFormat;

use crate::extensions::UiActionId;
use crate::model::{AppViewModel, FlowScope};
use crate::views::plugin_detail;

/// What a row's context menu asked for.
#[derive(Debug, Clone, Copy)]
pub(crate) enum RowAction {
    /// A single-flow action on the clicked row.
    Flow(UiActionId),
    /// Review the selected rows and choose a capture or command format.
    ExportSelected,
    /// Review a sequential queue of replay copies.
    ReplaySelected,
    /// Delete the selected rows.
    DeleteSelected,
    /// Run a plugin action (index into the plugin contributions) on the row or selection.
    Plugin(usize),
    /// Run a plugin code generator (index into `code_generators`) on the row.
    CodeGenerator(usize),
}

/// Context menu of a row; `bulk` is the selection size when the row is part of a
/// multi-selection, which offers actions on the whole selection instead.
pub(crate) fn row_context_menu(
    ui: &mut Ui,
    vm: &AppViewModel,
    bulk: Option<usize>,
) -> Option<RowAction> {
    let mut action = None;
    let export_enabled = vm.files.dialogs_available && !vm.files.busy();
    if ui.button(vm.i18n.t("queue-title")).clicked() {
        action = Some(RowAction::ReplaySelected);
    }
    if let Some(count) = bulk {
        let count = count as i64;
        let export = vm.export_menu_label(FlowScope::Selected);
        if ui
            .add_enabled(export_enabled, egui::Button::new(export))
            .clicked()
        {
            action = Some(RowAction::ExportSelected);
        }
        ui.separator();
        let delete = vm.i18n.t_with("flows-delete-selected", &[("count", count)]);
        if ui.button(delete).clicked() {
            action = Some(RowAction::DeleteSelected);
        }
        if let Some(index) = plugin_detail::context_menu_items(ui, vm) {
            action = Some(RowAction::Plugin(index));
        }
        return action;
    }
    let items = [
        ("detail-replay", UiActionId::ReplayFlow),
        ("detail-duplicate", UiActionId::DuplicateFlow),
        ("detail-revert", UiActionId::RevertFlow),
        ("detail-compare", UiActionId::PinForDiff),
    ];
    for (key, id) in items {
        if ui.button(vm.i18n.t(key)).clicked() {
            action = Some(RowAction::Flow(id));
        }
    }
    ui.separator();
    ui.menu_button(vm.i18n.t("detail-copy-as"), |ui| {
        for &fmt in ExportFormat::ALL {
            if ui.button(fmt.id()).clicked() {
                action = Some(RowAction::Flow(UiActionId::CopyAs(fmt)));
                ui.close();
            }
        }
        if !vm.plugin_contributions.code_generators.is_empty() {
            ui.separator();
            for (idx, generator) in vm.plugin_contributions.code_generators.iter().enumerate() {
                if ui.button(&generator.name).clicked() {
                    action = Some(RowAction::CodeGenerator(idx));
                    ui.close();
                }
            }
        }
    });
    let export = vm.i18n.t("har-export-one");
    if ui
        .add_enabled(export_enabled, egui::Button::new(export))
        .clicked()
    {
        action = Some(RowAction::ExportSelected);
    }
    ui.separator();
    if ui.button(vm.i18n.t("detail-delete")).clicked() {
        action = Some(RowAction::Flow(UiActionId::DeleteFlow));
    }
    if let Some(index) = plugin_detail::context_menu_items(ui, vm) {
        action = Some(RowAction::Plugin(index));
    }
    action
}

pub(crate) fn apply_row_action(ui: &Ui, vm: &mut AppViewModel, id: FlowId, action: RowAction) {
    match action {
        RowAction::Flow(action) => {
            vm.select_flow(Some(id));
            vm.dispatch_action(action);
            // Taken, so only the export this action made is copied, and only once.
            if let Some(exported) = vm.last_exported.take() {
                ui.ctx().copy_text(exported);
            }
        }
        RowAction::ReplaySelected => {
            if !vm.selection.contains(id) {
                vm.select_flow(Some(id));
            }
            vm.review_replay(FlowScope::Selected);
        }
        RowAction::ExportSelected => {
            if !vm.selection.contains(id) {
                vm.select_flow(Some(id));
            }
            vm.request_export(FlowScope::Selected);
        }
        RowAction::DeleteSelected => vm.delete_selected(),
        RowAction::Plugin(index) => {
            // The whole selection when the row is part of it, else just the row.
            let flows = if vm.selection.contains(id) && vm.selection.len() > 1 {
                vm.selection.ordered(vm.visible_ids())
            } else {
                vec![id]
            };
            vm.run_plugin_action(index, flows);
        }
        RowAction::CodeGenerator(index) => {
            vm.select_flow(Some(id));
            vm.copy_flow_with_plugin_generator(id, index);
        }
    }
}
