//! MCP server cards shown inside the Settings page ("MCP server" category): status,
//! configuration and — while running — the client configuration snippet, stacked top-down.

use egui::{CornerRadius, Frame, Margin, RichText, ScrollArea, TextEdit, Ui};
use egui_phosphor::regular as icons;

use crate::model::{AppViewModel, SettingsCategory};
use crate::theme::DesignTokens;
use crate::views::widgets::{
    banner, card_header, primary_button, row_divider, section_card, status_dot, subtle_button,
    title_block, toggle_switch, two_col_row,
};

/// Localization keys whose text makes the MCP cards match a settings search query.
const SEARCH_KEYS: [&str; 5] = [
    "mcp-title",
    "mcp-subtitle",
    "mcp-port",
    "mcp-read-only",
    "mcp-require-token",
];

/// Whether the MCP cards match the (already lowercased, trimmed) settings search `query`.
pub(crate) fn matches_search(vm: &AppViewModel, query: &str) -> bool {
    query.is_empty()
        || "mcp model context protocol".contains(query)
        || SEARCH_KEYS
            .iter()
            .any(|key| vm.i18n.t(key).to_lowercase().contains(query))
}

/// Renders the MCP cards into the current settings column, each followed by the standard
/// inter-card gap.
pub(crate) fn show_mcp_cards(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    show_status_card(ui, vm, tokens);
    ui.add_space(tokens.spacing_md);
    show_config_card(ui, vm, tokens);
    ui.add_space(tokens.spacing_md);
    if vm.mcp_status.running {
        show_client_config_card(ui, vm, tokens);
        ui.add_space(tokens.spacing_md);
    }
}

fn show_status_card(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let running = vm.mcp_status.running;
    section_card(ui, tokens, |ui| {
        // The MCP category page is already titled "MCP server"; only the combined view needs it.
        if vm.settings_category != SettingsCategory::Mcp {
            card_header(ui, &vm.i18n.t("mcp-title"), None, tokens);
        }
        let clicked = two_col_row(
            ui,
            130.0,
            |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    status_dot(
                        ui,
                        if running {
                            tokens.status_2xx
                        } else {
                            tokens.text_muted
                        },
                    );
                    let key = if running {
                        "mcp-running"
                    } else {
                        "mcp-stopped"
                    };
                    ui.label(RichText::new(vm.i18n.t(key)).strong().size(15.0));
                });
                ui.add_space(4.0);
                if running {
                    ui.add(
                        egui::Label::new(
                            RichText::new(&vm.mcp_status.endpoint_url)
                                .color(tokens.accent)
                                .monospace()
                                .size(12.5),
                        )
                        .truncate()
                        .selectable(true),
                    );
                } else {
                    ui.label(
                        RichText::new(vm.i18n.t("mcp-stopped-desc"))
                            .color(tokens.text_muted)
                            .size(12.5),
                    );
                }
            },
            |ui| {
                if running {
                    let label = format!("{} {}", icons::STOP, vm.i18n.t("mcp-stop"));
                    subtle_button(ui, &label, false, tokens).clicked()
                } else {
                    let label = format!("{} {}", icons::PLAY, vm.i18n.t("mcp-start"));
                    primary_button(ui, &label, tokens).clicked()
                }
            },
        );
        if clicked {
            vm.toggle_mcp();
        }
        if let Some(err) = vm.mcp_status.last_error.clone() {
            ui.add_space(tokens.spacing_md);
            banner(ui, tokens.error_bg, tokens, |ui| {
                let err = RichText::new(err).color(tokens.error_fg).size(12.5);
                ui.add(egui::Label::new(err).wrap().selectable(true));
            });
        }
    });
}

fn show_config_card(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let running = vm.mcp_status.running;
    section_card(ui, tokens, |ui| {
        let hint = running.then(|| vm.i18n.t("mcp-config-locked"));
        card_header(
            ui,
            &vm.i18n.t("mcp-config-section"),
            hint.as_deref(),
            tokens,
        );
        ui.add_space(4.0);
        ui.add_enabled_ui(!running, |ui| {
            let port_title = vm.i18n.t("mcp-port");
            let port_desc = vm.i18n.t("mcp-port-desc");
            two_col_row(
                ui,
                110.0,
                |ui| title_block(ui, &port_title, None, &port_desc, tokens),
                |ui| {
                    let resp = ui.add(
                        TextEdit::singleline(&mut vm.mcp_port_input)
                            .desired_width(88.0)
                            .horizontal_align(egui::Align::Center)
                            .margin(Margin::symmetric(8, 5)),
                    );
                    if resp.changed() {
                        vm.mcp_status.last_error = None;
                    }
                },
            );
            row_divider(ui, tokens);
            toggle_row(
                ui,
                &vm.i18n.t("mcp-read-only"),
                &vm.i18n.t("mcp-read-only-desc"),
                &mut vm.mcp_read_only_input,
                tokens,
            );
            row_divider(ui, tokens);
            toggle_row(
                ui,
                &vm.i18n.t("mcp-require-token"),
                &vm.i18n.t("mcp-require-token-desc"),
                &mut vm.mcp_require_token_input,
                tokens,
            );
        });
        if !vm.mcp_require_token_input {
            ui.add_space(tokens.spacing_md);
            banner(ui, tokens.warning_bg, tokens, |ui| {
                ui.label(
                    RichText::new(format!(
                        "{} {}",
                        icons::WARNING,
                        vm.i18n.t("mcp-no-token-warn")
                    ))
                    .color(tokens.warning_fg)
                    .size(12.5),
                );
            });
        }
    });
}

fn show_client_config_card(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    section_card(ui, tokens, |ui| {
        let title = vm.i18n.t("mcp-config-title");
        let desc = vm.i18n.t("mcp-config-desc");
        let copy_label = format!("{} {}", icons::COPY, vm.i18n.t("mcp-copy-config"));
        let copied = two_col_row(
            ui,
            160.0,
            |ui| title_block(ui, &title, None, &desc, tokens),
            |ui| subtle_button(ui, &copy_label, true, tokens).clicked(),
        );
        if copied {
            ui.ctx().copy_text(vm.mcp_status.client_config_json.clone());
            vm.notify(vm.i18n.t("mcp-copied"));
        }
        ui.add_space(tokens.spacing_md);
        code_block(ui, &vm.mcp_status.client_config_json, tokens);
    });
}

/// Read-only monospace code block that scrolls horizontally instead of widening its parent.
pub(crate) fn code_block(ui: &mut Ui, text: &str, tokens: &DesignTokens) {
    let width = ui.available_width();
    Frame::new()
        .fill(tokens.bg_canvas)
        .stroke(egui::Stroke::new(1.0_f32, tokens.border))
        .corner_radius(CornerRadius::same(tokens.radius_md as u8))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(width - 26.0);
            ScrollArea::horizontal()
                .id_salt("mcp_config_code")
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(text)
                                .monospace()
                                .size(12.5)
                                .color(tokens.text_primary),
                        )
                        .wrap_mode(egui::TextWrapMode::Extend),
                    );
                });
        });
}

fn toggle_row(ui: &mut Ui, title: &str, desc: &str, value: &mut bool, tokens: &DesignTokens) {
    two_col_row(
        ui,
        52.0,
        |ui| title_block(ui, title, None, desc, tokens),
        |ui| toggle_switch(ui, value, title, tokens),
    );
}
