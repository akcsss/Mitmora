//! Single-column capture and plugin pages, and the About settings cards.

use egui::{Color32, OpenUrl, RichText, ScrollArea, Ui};
use egui_phosphor::regular as icons;
use mitmora_runtime::{ApplicationUpdate, PROJECT_URL};

use crate::icon::paint_brand_mark;
use crate::model::{APP_VERSION, ActivePage, AppViewModel, UpdateState};
use crate::theme::DesignTokens;
use crate::views::widgets::{
    card_header, centered_column, page_header, page_title, primary_button, row_divider,
    section_card, subtle_button, title_block, toggle_switch, two_col_row,
};
use crate::views::{capture, plugins, release_notes};

/// Maximum width of the page column.
const COLUMN_WIDTH: f32 = 760.0;
/// Maximum width of the capture page, whose network cards sit side by side.
const CAPTURE_COLUMN_WIDTH: f32 = 980.0;
/// Width reserved for the update button.
const UPDATE_BUTTON_WIDTH: f32 = 160.0;

/// Renders the active workspace page (no-op for pages with their own layout).
pub(crate) fn show_workspace_page(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    // Each card explains itself, so the page heading carries no repeated description.
    let (id, title) = match vm.active_page {
        ActivePage::Capture => ("capture", "settings-capture"),
        ActivePage::Plugins => ("plugins", "settings-plugins"),
        ActivePage::Flows | ActivePage::Settings | ActivePage::PluginTool => return,
    };
    ScrollArea::vertical()
        .id_salt(id)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.add_space(24.0);
            let width = if vm.active_page == ActivePage::Capture {
                CAPTURE_COLUMN_WIDTH
            } else {
                COLUMN_WIDTH
            };
            centered_column(ui, width, 28.0, |ui| {
                match vm.active_page {
                    ActivePage::Capture => {
                        let open = two_col_row(
                            ui,
                            180.0,
                            |ui| {
                                page_title(ui, &vm.i18n.t(title), tokens);
                            },
                            |ui| {
                                subtle_button(ui, &vm.i18n.t("diagnostics-title"), false, tokens)
                                    .clicked()
                            },
                        );
                        if open {
                            vm.capture.diagnostics = Some(Default::default());
                        }
                        ui.add_space(tokens.spacing_lg);
                        capture::show_capture_cards(ui, vm, tokens);
                    }
                    ActivePage::Plugins => {
                        page_header(ui, &vm.i18n.t(title), "", tokens);
                        plugins::show_plugin_cards(ui, vm, tokens);
                    }
                    ActivePage::Flows | ActivePage::Settings | ActivePage::PluginTool => {}
                }
                ui.add_space(28.0);
            });
        });
}

/// What the user clicked on the About page.
enum AboutAction {
    OpenProject,
    Check,
    Install,
    OpenRelease(String),
}

pub(crate) fn show_about(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let identity = section_card(ui, tokens, |ui| identity_row(ui, vm, tokens));
    ui.add_space(tokens.spacing_md);
    let update = section_card(ui, tokens, |ui| {
        card_header(ui, &vm.i18n.t("about-updates"), None, tokens);
        let action = update_row(ui, vm, tokens);
        if let UpdateState::Finished(ApplicationUpdate::Available {
            notes: Some(notes), ..
        }) = &vm.about.state
            && let Some(notes) = release_notes::read(ui.ctx(), notes)
        {
            row_divider(ui, tokens);
            ui.add_space(4.0);
            release_notes::show(ui, &notes, tokens);
        }
        row_divider(ui, tokens);
        auto_check_row(ui, vm, tokens);
        action
    });
    match identity.or(update) {
        Some(AboutAction::OpenProject) => ui.ctx().open_url(OpenUrl::new_tab(PROJECT_URL)),
        Some(AboutAction::OpenRelease(url)) => ui.ctx().open_url(OpenUrl::new_tab(url)),
        Some(AboutAction::Check) => {
            vm.check_for_update();
            ui.ctx().request_repaint();
        }
        Some(AboutAction::Install) => vm.about.request_install(),
        None => {}
    }
}

/// "Check for updates on start-up" switch; takes effect from the next launch.
fn auto_check_row(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let title = vm.i18n.t("update-auto-check");
    let desc = vm.i18n.t("update-auto-check-desc");
    let mut on = vm.about.check_on_start;
    let changed = two_col_row(
        ui,
        52.0,
        |ui| title_block(ui, &title, None, &desc, tokens),
        |ui| toggle_switch(ui, &mut on, &title, tokens).changed(),
    );
    if changed {
        vm.about.check_on_start = on;
    }
}

fn identity_row(ui: &mut Ui, vm: &AppViewModel, tokens: &DesignTokens) -> Option<AboutAction> {
    two_col_row(
        ui,
        96.0,
        |ui| {
            ui.horizontal(|ui| {
                paint_brand_mark(ui, 40.0, tokens.accent);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("Mitmora")
                            .size(18.0)
                            .strong()
                            .color(tokens.text_primary),
                    );
                    let version = vm.i18n.t_text("about-version", &[("version", APP_VERSION)]);
                    ui.label(RichText::new(version).color(tokens.text_muted));
                });
            });
        },
        |ui| {
            let label = format!("{} GitHub", icons::GITHUB_LOGO);
            subtle_button(ui, &label, false, tokens)
                .clicked()
                .then_some(AboutAction::OpenProject)
        },
    )
}

fn update_row(ui: &mut Ui, vm: &AppViewModel, tokens: &DesignTokens) -> Option<AboutAction> {
    let about = &vm.about;
    two_col_row(
        ui,
        UPDATE_BUTTON_WIDTH,
        |ui| {
            if about.installing() || about.state == UpdateState::Checking {
                let message = if about.installing() {
                    "update-downloading"
                } else {
                    "update-checking"
                };
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new(vm.i18n.t(message)).color(tokens.text_muted));
                });
            } else if let Some((text, color)) = status_line(vm, tokens) {
                ui.add(egui::Label::new(RichText::new(text).color(color)).wrap());
            }
        },
        |ui| {
            if let Some(url) = about.release_url() {
                if about.can_install() {
                    return ui
                        .add_enabled_ui(!about.installing(), |ui| {
                            primary_button(ui, &vm.i18n.t("update-install"), tokens).clicked()
                        })
                        .inner
                        .then_some(AboutAction::Install);
                }
                return primary_button(ui, &vm.i18n.t("update-open-release"), tokens)
                    .clicked()
                    .then(|| AboutAction::OpenRelease(url.to_owned()));
            }
            let key = match about.state {
                UpdateState::Failed(_) => "update-retry",
                _ => "update-check",
            };
            ui.add_enabled_ui(!about.pending(), |ui| {
                subtle_button(ui, &vm.i18n.t(key), false, tokens).clicked()
            })
            .inner
            .then_some(AboutAction::Check)
        },
    )
}

/// Icon-prefixed status text and its color, `None` before the first check.
fn status_line(vm: &AppViewModel, tokens: &DesignTokens) -> Option<(String, Color32)> {
    let t = |key| vm.i18n.t(key);
    if let Some(key) = vm.about.ready_message() {
        return Some((t(key), tokens.status_2xx));
    }
    if let Some(key) = vm.about.install_error() {
        return Some((t(key), tokens.error_fg));
    }
    Some(match &vm.about.state {
        UpdateState::Idle | UpdateState::Checking => return None,
        UpdateState::Finished(ApplicationUpdate::UpToDate) => (
            format!("{} {}", icons::CHECK_CIRCLE, t("update-current")),
            tokens.status_2xx,
        ),
        UpdateState::Finished(ApplicationUpdate::NoRelease) => {
            (t("update-no-release"), tokens.text_muted)
        }
        UpdateState::Finished(ApplicationUpdate::Available { version, .. }) => {
            let text = vm.i18n.t_text("update-available", &[("version", version)]);
            (format!("{} {text}", icons::ARROW_CIRCLE_UP), tokens.accent)
        }
        UpdateState::Failed(key) => (
            format!("{} {}", icons::WARNING_CIRCLE, t(key)),
            tokens.error_fg,
        ),
    })
}
