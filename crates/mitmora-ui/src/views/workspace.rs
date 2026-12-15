//! Single-column capture and plugin pages, and the About settings cards.

use egui::{
    Color32, FontId, Label, OpenUrl, RichText, ScrollArea, TextFormat, Ui, text::LayoutJob,
};
use egui_phosphor::regular as icons;
use mitmora_runtime::{ApplicationUpdate, PROJECT_URL};
use pulldown_cmark::{Event, Parser, Tag, TagEnd};

use crate::icon::paint_brand_mark;
use crate::model::{APP_VERSION, ActivePage, AppViewModel, UpdateState};
use crate::theme::DesignTokens;
use crate::views::widgets::{
    card_header, centered_column, page_header, primary_button, row_divider, section_card,
    subtle_button, two_col_row,
};
use crate::views::{capture, plugins};

/// Maximum width of the page column.
const COLUMN_WIDTH: f32 = 760.0;
/// Width reserved for the update button.
const UPDATE_BUTTON_WIDTH: f32 = 160.0;

/// Renders the active workspace page (no-op for pages with their own layout).
pub(crate) fn show_workspace_page(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let (id, title, description) = match vm.active_page {
        ActivePage::Capture => ("capture", "settings-capture", "settings-capture-desc"),
        ActivePage::Plugins => ("plugins", "settings-plugins", "settings-plugins-desc"),
        ActivePage::Flows | ActivePage::Settings | ActivePage::PluginTool => return,
    };
    ScrollArea::vertical()
        .id_salt(id)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.add_space(28.0);
            centered_column(ui, COLUMN_WIDTH, 28.0, |ui| {
                page_header(ui, &vm.i18n.t(title), &vm.i18n.t(description), tokens);
                match vm.active_page {
                    ActivePage::Capture => capture::show_capture_cards(ui, vm, tokens),
                    ActivePage::Plugins => plugins::show_plugin_cards(ui, vm, tokens),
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
        {
            let notes = release_notes(notes, tokens);
            if !notes.text.trim().is_empty() {
                row_divider(ui, tokens);
                ui.add(Label::new(notes).wrap().selectable(true));
            }
        }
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

/// Displays the text of the published Markdown, without interactive links, images or HTML.
fn release_notes(notes: &str, tokens: &DesignTokens) -> LayoutJob {
    let body = TextFormat::simple(FontId::proportional(tokens.font_body), tokens.text_primary);
    let heading = TextFormat::simple(
        FontId::proportional(tokens.font_body + 2.0),
        tokens.text_primary,
    );
    let code = TextFormat::simple(FontId::monospace(tokens.font_body), tokens.text_primary);
    let mut detail = LayoutJob::default();
    let mut in_heading = false;
    for event in Parser::new(notes) {
        match event {
            Event::Start(Tag::Heading { .. }) => in_heading = true,
            Event::Start(Tag::Item) => detail.append("• ", 0.0, body.clone()),
            Event::End(TagEnd::Heading(_)) => {
                in_heading = false;
                detail.append("\n", 0.0, body.clone());
            }
            Event::End(TagEnd::Item | TagEnd::Paragraph | TagEnd::CodeBlock)
            | Event::HardBreak
            | Event::Rule => {
                if !detail.text.ends_with('\n') {
                    detail.append("\n", 0.0, body.clone());
                }
            }
            Event::End(TagEnd::List(_)) if !detail.text.is_empty() => {
                detail.append("\n", 0.0, body.clone());
            }
            Event::SoftBreak => detail.append(" ", 0.0, body.clone()),
            Event::Text(text) => {
                let format = if in_heading { &heading } else { &body };
                detail.append(&text, 0.0, format.clone());
            }
            Event::Code(text) => detail.append(&text, 0.0, code.clone()),
            _ => {}
        }
    }
    detail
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
