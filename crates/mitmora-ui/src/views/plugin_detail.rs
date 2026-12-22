//! Plugin contributions on the Flows page: detail tabs drawn from declarative UI trees, action
//! buttons in the detail toolbar and entries in the flow context menu (FR-PLUG-005).

use egui::{RichText, Ui};
use egui_phosphor::regular as icons;
use mitmora_model::FlowId;

use crate::model::AppViewModel;
use crate::theme::DesignTokens;
use crate::views::detail::muted;
use crate::views::plugin_ui::render_plugin_interaction;
use crate::views::widgets::subtle_button;

/// Draws plugin tab `tab` for the selected flow: its tree, a loading line, or the error.
pub(crate) fn show_plugin_tab(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    tab: usize,
    tokens: &DesignTokens,
) {
    let copy_tip = vm.i18n.t("copy-btn");
    let Some(view) = vm.plugin_tab_view(tab) else {
        muted(ui, &vm.i18n.t("plugin-tab-loading"), tokens);
        return;
    };
    match &view.result {
        Ok(node) => {
            let mut clicked = None;
            ui.push_id((view.flow, tab), |ui| {
                render_plugin_interaction(ui, node, tokens, &copy_tip, |event| {
                    clicked = Some(event);
                });
            });
            if let Some(action) = clicked {
                vm.plugin_tab_form(tab, action.action, action.values);
            }
        }
        Err(error) => {
            let text = format!("{} {error}", icons::WARNING_CIRCLE);
            ui.add(
                egui::Label::new(RichText::new(text).color(tokens.error_fg))
                    .wrap()
                    .selectable(true),
            );
        }
    }
}

/// Buttons for the plugin actions placed in the detail toolbar.
pub(crate) fn detail_action_buttons(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    flow: FlowId,
    tokens: &DesignTokens,
) {
    let mut run = None;
    for (index, action) in vm.plugin_contributions.actions.iter().enumerate() {
        if !action.in_detail_toolbar {
            continue;
        }
        let label = format!("{} {}", icons::PUZZLE_PIECE, action.label);
        let button = subtle_button(ui, &label, false, tokens);
        let button = match &action.description {
            Some(description) => button.on_hover_text(description),
            None => button,
        };
        if button.clicked() {
            run = Some(index);
        }
    }
    if let Some(index) = run {
        vm.run_plugin_action(index, vec![flow]);
    }
}

/// Plugin entries of the flow context menu; returns the action to run, if one was clicked.
pub(crate) fn context_menu_items(ui: &mut Ui, vm: &AppViewModel) -> Option<usize> {
    let mut run = None;
    let mut first = true;
    for (index, action) in vm.plugin_contributions.actions.iter().enumerate() {
        if !action.in_context_menu {
            continue;
        }
        if first {
            ui.separator();
            first = false;
        }
        let label = format!("{} {}", icons::PUZZLE_PIECE, action.label);
        let button = ui.button(label);
        let button = match &action.description {
            Some(description) => button.on_hover_text(description),
            None => button,
        };
        if button.clicked() {
            run = Some(index);
        }
    }
    run
}
