//! The Repository tab of the Plugins page: plugins offered by the official and custom
//! repositories with install/update buttons, and the list of repository sources
//! (FR-PLUG-010, FR-PLUG-014).

use egui::{Margin, RichText, TextEdit, Ui};
use egui_phosphor::regular as icons;
use mitmora_runtime::CatalogPlugin;

use crate::model::{AppViewModel, CatalogAction};
use crate::theme::DesignTokens;
use crate::views::widgets::{
    card_header, pill_badge, primary_button, row_divider, section_card, split_row, subtle_button,
    two_col_row,
};

/// Width reserved for a row's action button.
const ACTION_WIDTH: f32 = 96.0;

/// Renders the catalog card and the repository sources card.
pub(crate) fn show_repository_tab(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    show_catalog_card(ui, vm, tokens);
    ui.add_space(tokens.spacing_md);
    show_sources_card(ui, vm, tokens);
}

/// What the catalog card asked for this frame.
enum CatalogClick {
    Refresh,
    Download {
        repository: String,
        id: mitmora_runtime::PluginId,
    },
}

fn show_catalog_card(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let busy = vm.plugin_page.is_busy();
    let mut click = None;
    section_card(ui, tokens, |ui| {
        let refresh = two_col_row(
            ui,
            ACTION_WIDTH,
            |ui| {
                card_header(
                    ui,
                    &vm.i18n.t("plugin-catalog-title"),
                    Some(&vm.i18n.t("plugin-catalog-desc")),
                    tokens,
                );
            },
            |ui| {
                ui.add_enabled_ui(!busy, |ui| {
                    let label = format!(
                        "{} {}",
                        icons::ARROWS_CLOCKWISE,
                        vm.i18n.t("plugin-catalog-refresh")
                    );
                    subtle_button(ui, &label, false, tokens).clicked()
                })
                .inner
            },
        );
        if refresh {
            click = Some(CatalogClick::Refresh);
        }
        let Some(catalog) = &vm.plugin_page.catalog else {
            return;
        };
        for failure in &catalog.failures {
            ui.add_space(4.0);
            let text = format!(
                "{} {}: {} ({})",
                icons::WARNING_CIRCLE,
                vm.i18n.t("plugin-catalog-failed"),
                failure.repository,
                failure.error
            );
            let text = RichText::new(text).size(12.5).color(tokens.error_fg);
            ui.add(egui::Label::new(text).wrap().selectable(true));
        }
        if catalog.plugins.is_empty() && catalog.failures.is_empty() {
            ui.add_space(tokens.spacing_sm);
            ui.label(RichText::new(vm.i18n.t("plugin-catalog-empty")).color(tokens.text_muted));
        }
        for (index, entry) in catalog.plugins.iter().enumerate() {
            if index > 0 {
                row_divider(ui, tokens);
            } else {
                ui.add_space(tokens.spacing_sm);
            }
            if catalog_row(ui, vm, entry, busy, tokens) {
                click = Some(CatalogClick::Download {
                    repository: entry.repository.clone(),
                    id: entry.plugin.id.clone(),
                });
            }
        }
    });
    match click {
        Some(CatalogClick::Refresh) => vm.refresh_plugin_catalog(),
        Some(CatalogClick::Download { repository, id }) => {
            vm.download_catalog_plugin(&repository, &id);
        }
        None => {}
    }
}

/// One listed plugin; returns whether its install/update button was clicked.
fn catalog_row(
    ui: &mut Ui,
    vm: &AppViewModel,
    entry: &CatalogPlugin,
    busy: bool,
    tokens: &DesignTokens,
) -> bool {
    let action = vm.catalog_action(entry);
    let plugin = &entry.plugin;
    two_col_row(
        ui,
        ACTION_WIDTH,
        |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(&plugin.name)
                        .strong()
                        .color(tokens.text_primary),
                );
                if entry.official {
                    let badge = vm.i18n.t("plugin-repo-official");
                    pill_badge(ui, &badge, tokens.accent, tokens.soft_tint(tokens.accent));
                }
            });
            let tag = format!("{} · v{}", plugin.id, plugin.version);
            ui.label(
                RichText::new(tag)
                    .monospace()
                    .size(11.5)
                    .color(tokens.text_muted),
            );
            if let Some(description) = plugin.description.as_deref().filter(|d| !d.is_empty()) {
                ui.add(
                    egui::Label::new(
                        RichText::new(description)
                            .size(12.5)
                            .color(tokens.text_primary),
                    )
                    .wrap(),
                );
            }
        },
        |ui| action_button(ui, vm, action, busy, tokens),
    )
}

fn action_button(
    ui: &mut Ui,
    vm: &AppViewModel,
    action: CatalogAction,
    busy: bool,
    tokens: &DesignTokens,
) -> bool {
    let (key, icon) = match action {
        CatalogAction::Install => ("plugin-action-install", icons::DOWNLOAD_SIMPLE),
        CatalogAction::Update => ("plugin-action-update", icons::ARROW_CIRCLE_UP),
        CatalogAction::Installed => ("plugin-action-installed", icons::CHECK),
        CatalogAction::Incompatible => ("plugin-action-incompatible", icons::PROHIBIT),
    };
    let label = format!("{icon} {}", vm.i18n.t(key));
    let actionable = matches!(action, CatalogAction::Install | CatalogAction::Update);
    ui.add_enabled_ui(actionable && !busy, |ui| {
        if actionable {
            primary_button(ui, &label, tokens).clicked()
        } else {
            subtle_button(ui, &label, false, tokens).clicked()
        }
    })
    .inner
}

/// What the sources card asked for this frame.
enum SourceAction {
    Add,
    Remove(usize),
}

fn show_sources_card(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let mut action = None;
    section_card(ui, tokens, |ui| {
        card_header(
            ui,
            &vm.i18n.t("plugin-repo-title"),
            Some(&vm.i18n.t("plugin-repo-desc")),
            tokens,
        );
        if let Some(url) = &vm.plugin_page.official_repository {
            ui.horizontal(|ui| {
                let badge = vm.i18n.t("plugin-repo-official");
                pill_badge(ui, &badge, tokens.accent, tokens.soft_tint(tokens.accent));
                ui.add(egui::Label::new(RichText::new(url).monospace().size(12.5)).truncate());
            });
            ui.add_space(6.0);
        }
        let remove = vm.i18n.t("plugin-repo-remove");
        for (index, url) in vm.plugin_page.repositories.iter().enumerate() {
            let clicked = two_col_row(
                ui,
                80.0,
                |ui| {
                    ui.add(egui::Label::new(RichText::new(url).monospace().size(12.5)).truncate());
                },
                |ui| subtle_button(ui, &remove, false, tokens).clicked(),
            );
            if clicked {
                action = Some(SourceAction::Remove(index));
            }
            ui.add_space(4.0);
        }
        if vm.plugin_page.repositories.is_empty() {
            ui.label(RichText::new(vm.i18n.t("plugin-repo-empty")).color(tokens.text_muted));
            ui.add_space(tokens.spacing_sm);
        }
        if repository_input(ui, vm, tokens) {
            action = Some(SourceAction::Add);
        }
    });
    match action {
        Some(SourceAction::Add) => vm.add_plugin_repository(),
        Some(SourceAction::Remove(index)) => vm.remove_plugin_repository(index),
        None => {}
    }
}

/// URL field with an "add" button; returns `true` when the user submits it.
fn repository_input(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) -> bool {
    let button_width = 84.0;
    let left_width = (ui.available_width() - button_width - 12.0).max(80.0);
    let hint = vm.i18n.t("plugin-repo-input");
    let add = format!("{} {}", icons::PLUS, vm.i18n.t("plugin-repo-add"));
    let page = &mut vm.plugin_page;
    let (submitted, clicked) = split_row(
        ui,
        left_width,
        12.0,
        28.0,
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            let edit = ui.add(
                TextEdit::singleline(&mut page.repository_input)
                    .margin(Margin::symmetric(8, 5))
                    .hint_text(hint)
                    .desired_width(f32::INFINITY),
            );
            if edit.changed() {
                page.repository_error = None;
            }
            edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
        },
        |ui| subtle_button(ui, &add, false, tokens).clicked(),
    );
    if let Some(key) = vm.plugin_page.repository_error {
        ui.add_space(4.0);
        ui.label(
            RichText::new(vm.i18n.t(key))
                .size(12.5)
                .color(tokens.error_fg),
        );
    }
    let entered = !vm.plugin_page.repository_input.trim().is_empty();
    (submitted || clicked) && entered
}
