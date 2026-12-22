//! Workspace for a tool contributed by an enabled plugin.

use egui::{Label, RichText, ScrollArea, Ui};

use crate::model::AppViewModel;
use crate::theme::DesignTokens;
use crate::views::plugin_ui::render_plugin_interaction;
use crate::views::widgets::{centered_column, page_header, section_card, subtle_button};

pub(crate) fn show(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let Some(tool) = vm.active_plugin_tool() else {
        return;
    };
    let (key, title) = (tool.key.clone(), tool.title.clone());
    ScrollArea::vertical()
        .id_salt(&key)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.add_space(28.0);
            centered_column(ui, 960.0, 28.0, |ui| {
                page_header(ui, &title, "", tokens);
                let loading = vm.i18n.t("plugin-tab-loading");
                let retry = vm.i18n.t("update-retry");
                let copy_tip = vm.i18n.t("copy-btn");
                let mut action = None;
                let mut reload = false;
                section_card(ui, tokens, |ui| match vm.plugin_tool_view() {
                    Some(Ok(node)) => {
                        ui.push_id(&key, |ui| {
                            render_plugin_interaction(ui, node, tokens, &copy_tip, |event| {
                                action = Some(event)
                            });
                        });
                    }
                    Some(Err(error)) => {
                        ui.add(Label::new(RichText::new(error).color(tokens.error_fg)).wrap());
                        reload = subtle_button(ui, &retry, false, tokens).clicked();
                    }
                    None => {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(RichText::new(loading).color(tokens.text_muted));
                        });
                    }
                });
                if let Some(action) = action {
                    vm.plugin_tool_button(action.action, action.values);
                    ui.ctx().request_repaint();
                }
                if reload {
                    vm.retry_plugin_tool();
                    ui.ctx().request_repaint();
                }
                ui.add_space(28.0);
            });
        });
}
