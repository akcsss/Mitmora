//! The Plugins page: an "Installed" tab (see [`crate::views::plugin_list`]) and a "Repository"
//! tab (see [`crate::views::plugin_repository`]), with "Install from file" and "Reload" in the
//! tab bar and the permission review shown above either tab (FR-PLUG-010, FR-PLUG-013,
//! FR-PLUG-014).

use std::time::Duration;

use egui::{Align, CornerRadius, Layout, RichText, Stroke, Ui, vec2};
use egui_phosphor::regular as icons;
use mitmora_runtime::{FlowAccess, PermissionDelta, Permissions};

use crate::i18n::I18n;
use crate::model::{AppViewModel, PendingInstall, PluginTab, PluginTask, format_size};
use crate::theme::DesignTokens;
use crate::views::plugin_list::{
    localized_plugin_desc_by_id, localized_plugin_name_by_id, permission_lines, show_installed_card,
};
use crate::views::plugin_repository::show_repository_tab;
use crate::views::widgets::{
    CONTROL_HEIGHT, banner, primary_button, split_row, subtle_button, title_block, underline_tab,
};

/// Renders the tab bar, feedback, the pending permission review and the selected tab.
pub(crate) fn show_plugin_cards(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    if vm.plugin_page.is_busy() {
        // Background task results arrive without a bus event; keep polling while busy.
        ui.ctx().request_repaint_after(Duration::from_millis(120));
    } else if !vm.plugin_page.expanded.is_empty() {
        // Expanded plugin logs are live.
        ui.ctx().request_repaint_after(Duration::from_secs(1));
    }
    show_tab_bar(ui, vm, tokens);
    ui.add_space(tokens.spacing_md);
    if let Some(task) = vm.plugin_page.busy_task() {
        busy_line(ui, task, &vm.i18n, tokens);
        ui.add_space(tokens.spacing_sm);
    }
    show_notice(ui, vm, tokens);
    show_pending_install(ui, vm, tokens);
    match vm.plugin_page.tab {
        PluginTab::Installed => show_installed_card(ui, vm, tokens),
        PluginTab::Repository => show_repository_tab(ui, vm, tokens),
    }
    ui.add_space(tokens.spacing_md);
}

/// What the tab bar asked for this frame.
enum BarAction {
    Tab(PluginTab),
    Install { folder: bool, dev_mode: bool },
    Reload,
}

fn show_tab_bar(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let busy = vm.plugin_page.is_busy();
    let installed = format!(
        "{} · {}",
        vm.i18n.t("plugin-tab-installed"),
        vm.plugins.len()
    );
    let tabs = [
        (PluginTab::Installed, installed),
        (PluginTab::Repository, vm.i18n.t("plugin-tab-repository")),
    ];
    let mut action = None;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 18.0;
        for (tab, label) in &tabs {
            if underline_tab(ui, vm.plugin_page.tab == *tab, label, tokens).clicked() {
                action = Some(BarAction::Tab(*tab));
            }
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            ui.add_enabled_ui(!busy, |ui| {
                let reload = format!(
                    "{} {}",
                    icons::ARROWS_CLOCKWISE,
                    vm.i18n.t("plugin-reload-all")
                );
                if subtle_button(ui, &reload, false, tokens).clicked() {
                    action = Some(BarAction::Reload);
                }
                if let Some(next) = install_menu(ui, vm, tokens) {
                    action = Some(next);
                }
            });
        });
    });
    match action {
        Some(BarAction::Tab(tab)) => vm.set_plugin_tab(tab),
        Some(BarAction::Install { folder, dev_mode }) => {
            vm.request_plugin_install(folder, dev_mode);
        }
        Some(BarAction::Reload) => vm.start_plugin_task(PluginTask::Reload),
        None => {}
    }
}

/// "Install from file" menu: a package, a folder, or a folder loaded for development.
fn install_menu(ui: &mut Ui, vm: &AppViewModel, tokens: &DesignTokens) -> Option<BarAction> {
    let label = format!(
        "{} {} {}",
        icons::DOWNLOAD_SIMPLE,
        vm.i18n.t("plugin-install-from-file"),
        icons::CARET_DOWN
    );
    let button = egui::Button::new(RichText::new(label).color(tokens.text_primary))
        .fill(tokens.bg_surface)
        .stroke(Stroke::new(1.0_f32, tokens.border))
        .corner_radius(CornerRadius::same(tokens.radius_sm as u8))
        .min_size(vec2(0.0, CONTROL_HEIGHT));
    let enabled = vm.files.dialogs_available;
    let mut action = None;
    egui::containers::menu::MenuButton::from_button(button).ui(ui, |ui| {
        let items = [
            ("plugin-install-archive", false, false),
            ("plugin-install-folder", true, false),
            ("plugin-load-dev-folder", true, true),
        ];
        for (key, folder, dev_mode) in items {
            if ui
                .add_enabled(enabled, egui::Button::new(vm.i18n.t(key)))
                .clicked()
            {
                action = Some(BarAction::Install { folder, dev_mode });
                ui.close();
            }
        }
        ui.label(
            RichText::new(vm.i18n.t("plugin-drop-hint"))
                .size(11.5)
                .color(tokens.text_muted),
        );
    });
    action
}

fn show_notice(ui: &mut Ui, vm: &AppViewModel, tokens: &DesignTokens) {
    let Some(notice) = &vm.plugin_page.notice else {
        return;
    };
    let (icon, fg, fill) = if notice.is_error {
        (icons::WARNING_CIRCLE, tokens.error_fg, tokens.error_bg)
    } else {
        (
            icons::CHECK_CIRCLE,
            tokens.status_2xx,
            tokens.soft_tint(tokens.status_2xx),
        )
    };
    banner(ui, fill, tokens, |ui| {
        let text = RichText::new(format!("{icon} {}", notice.text)).color(fg);
        ui.add(egui::Label::new(text).wrap().selectable(true));
        if let Some(detail) = &notice.detail {
            ui.add_space(2.0);
            ui.add(
                egui::Label::new(
                    RichText::new(detail)
                        .monospace()
                        .size(12.0)
                        .color(tokens.text_muted),
                )
                .wrap(),
            );
        }
    });
    ui.add_space(tokens.spacing_md);
}

/// Confirmation of a previewed package.
enum InstallAction {
    Confirm,
    Cancel,
}

fn show_pending_install(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let Some(pending) = &vm.plugin_page.pending_install else {
        return;
    };
    let busy = vm.plugin_page.is_busy();
    let action = preview_panel(ui, pending, &vm.i18n, busy, tokens);
    ui.add_space(tokens.spacing_md);
    match action {
        Some(InstallAction::Confirm) => vm.confirm_pending_install(),
        Some(InstallAction::Cancel) => vm.plugin_page.pending_install = None,
        None => {}
    }
}

fn busy_line(ui: &mut Ui, task: &PluginTask, i18n: &I18n, tokens: &DesignTokens) {
    let key = match task {
        PluginTask::Browse => "plugin-browsing",
        PluginTask::Download { .. } => "plugin-downloading",
        _ => "plugin-busy",
    };
    ui.horizontal(|ui| {
        ui.add(egui::Spinner::new().size(14.0).color(tokens.accent));
        ui.label(RichText::new(i18n.t(key)).color(tokens.text_muted));
    });
}

/// Permission and scope review shown before installing a package (FR-PLUG-010).
fn preview_panel(
    ui: &mut Ui,
    pending: &PendingInstall,
    i18n: &I18n,
    busy: bool,
    tokens: &DesignTokens,
) -> Option<InstallAction> {
    let preview = &pending.preview;
    let desc = &preview.descriptor;
    let mut action = None;
    banner(ui, tokens.bg_elevated, tokens, |ui| {
        ui.label(
            RichText::new(i18n.t("plugin-preview-title"))
                .size(12.0)
                .color(tokens.text_muted),
        );
        ui.add_space(4.0);
        let tag = format!("{} · v{}", desc.id(), desc.version());
        let name = localized_plugin_name_by_id(desc.id().as_str(), desc.name(), i18n);
        let description = localized_plugin_desc_by_id(
            desc.id().as_str(),
            desc.description().unwrap_or_default(),
            i18n,
        );
        title_block(ui, &name, Some(&tag), &description, tokens);
        if !pending.permission_deltas.is_empty() {
            ui.add_space(tokens.spacing_sm);
            permission_delta_banner(ui, &pending.permission_deltas, i18n, tokens);
        }
        ui.add_space(tokens.spacing_sm);
        permission_list(ui, &preview.permissions, i18n, tokens);
        ui.add_space(tokens.spacing_sm);
        let none = i18n.t("plugin-none");
        let filters = if preview.match_filters.is_empty() {
            none.clone()
        } else {
            preview.match_filters.join("\n")
        };
        let deps: Vec<String> = preview
            .dependencies
            .iter()
            .map(|dep| {
                let optional = if dep.optional {
                    format!(" ({})", i18n.t("plugin-dependency-optional"))
                } else {
                    String::new()
                };
                format!("{} {}{optional}", dep.id, dep.version)
            })
            .collect();
        let deps = if deps.is_empty() {
            none
        } else {
            deps.join("\n")
        };
        let size = format!(
            "{} · {}",
            preview.file_count,
            format_size(preview.total_bytes)
        );
        detail_pair(ui, &i18n.t("plugin-match-filters"), &filters, tokens);
        detail_pair(ui, &i18n.t("plugin-dependencies"), &deps, tokens);
        detail_pair(ui, &i18n.t("plugin-package-content"), &size, tokens);
        ui.add_space(tokens.spacing_md);
        ui.horizontal(|ui| {
            ui.add_enabled_ui(!busy, |ui| {
                let confirm = format!("{} {}", icons::CHECK, i18n.t("plugin-confirm-install"));
                if primary_button(ui, &confirm, tokens).clicked() {
                    action = Some(InstallAction::Confirm);
                }
            });
            if subtle_button(ui, &i18n.t("plugin-cancel"), false, tokens).clicked() {
                action = Some(InstallAction::Cancel);
            }
        });
    });
    action
}

/// Highlighted warning banner listing every privilege increase over an installed version.
fn permission_delta_banner(
    ui: &mut Ui,
    deltas: &[PermissionDelta],
    i18n: &I18n,
    tokens: &DesignTokens,
) {
    banner(ui, tokens.warning_bg, tokens, |ui| {
        ui.label(
            RichText::new(format!(
                "{} {}",
                icons::WARNING,
                i18n.t("plugin-upgrade-perm-warning")
            ))
            .strong()
            .color(tokens.warning_fg),
        );
        ui.add_space(4.0);
        for delta in deltas {
            let line = format_permission_delta(delta, i18n);
            ui.add(
                egui::Label::new(
                    RichText::new(format!("• {line}"))
                        .size(12.5)
                        .color(tokens.warning_fg),
                )
                .wrap(),
            );
        }
    });
}

fn format_permission_delta(delta: &PermissionDelta, i18n: &I18n) -> String {
    match delta {
        PermissionDelta::Flows { to, .. } => match to {
            FlowAccess::None => i18n.t("plugin-perm-none"),
            FlowAccess::Read => i18n.t("plugin-perm-flows-read"),
            FlowAccess::Annotate => i18n.t("plugin-perm-flows-annotate"),
            FlowAccess::Write => i18n.t("plugin-perm-flows-write"),
        },
        PermissionDelta::Storage => i18n.t("plugin-perm-storage"),
        PermissionDelta::FetchHost(host) => format!("{}: {host}", i18n.t("plugin-perm-fetch")),
        PermissionDelta::FetchUserHosts => i18n.t("plugin-perm-fetch-user-hosts"),
        PermissionDelta::Clipboard => i18n.t("plugin-perm-clipboard"),
        PermissionDelta::Notifications => i18n.t("plugin-perm-notifications"),
    }
}

/// Bulleted permission list; shared by the install preview and plugin details.
pub(crate) fn permission_list(
    ui: &mut Ui,
    permissions: &Permissions,
    i18n: &I18n,
    tokens: &DesignTokens,
) {
    ui.label(RichText::new(i18n.t("plugin-permissions")).strong());
    ui.add_space(2.0);
    for (icon, text) in permission_lines(permissions, i18n) {
        ui.add(
            egui::Label::new(
                RichText::new(format!("{icon}  {text}"))
                    .size(12.5)
                    .color(tokens.text_primary),
            )
            .wrap(),
        );
    }
}

/// Muted label on the left, wrapped monospace value on the right.
pub(crate) fn detail_pair(ui: &mut Ui, label: &str, value: &str, tokens: &DesignTokens) {
    let width = (ui.available_width() * 0.3).clamp(72.0, 140.0);
    split_row(
        ui,
        width,
        12.0,
        20.0,
        egui::Layout::top_down(egui::Align::Min),
        |ui| {
            ui.label(RichText::new(label).size(12.5).color(tokens.text_muted));
        },
        |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(value)
                        .monospace()
                        .size(12.0)
                        .color(tokens.text_primary),
                )
                .wrap(),
            );
        },
    );
    ui.add_space(2.0);
}
