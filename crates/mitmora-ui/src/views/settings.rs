//! Settings page: a left category navigation panel plus a scrollable, centered column of
//! cards on the right. Every option row is a strict two-column row (title/description on
//! the left, right-aligned switch or value chip on the right) so text can never overlap.

use egui::{Margin, RichText, ScrollArea, TextEdit, Ui};
use egui_phosphor::regular as icons;
use mitmora_runtime::{ModeState, OptionGroup, OptionMeta, OptionValue};

use crate::model::{AppViewModel, SettingsCategory};
use crate::theme::DesignTokens;
use crate::views::widgets::{
    card_header, centered_column, page_header, pill_badge, primary_button, row_divider,
    section_card, sidebar_nav_item, status_dot, subtle_button, title_block, toggle_switch,
    two_col_row, value_chip,
};
use crate::views::{appearance, mcp, system, workspace};

/// Maximum width of the settings card column.
const COLUMN_WIDTH: f32 = 760.0;

/// Category navigation entries: category, icon, title key and page description key.
const CATEGORIES: [(SettingsCategory, &str, &str, &str); 10] = [
    (
        SettingsCategory::All,
        icons::SQUARES_FOUR,
        "settings-cat-all",
        "settings-subtitle",
    ),
    (
        SettingsCategory::System,
        icons::DESKTOP,
        "settings-system",
        "settings-system-desc",
    ),
    (
        SettingsCategory::Proxy,
        icons::GLOBE_SIMPLE,
        "settings-group-proxy",
        "settings-group-proxy-desc",
    ),
    (
        SettingsCategory::Tls,
        icons::SHIELD_CHECK,
        "settings-group-tls",
        "settings-group-tls-desc",
    ),
    (
        SettingsCategory::Protocol,
        icons::STACK,
        "settings-group-protocol",
        "settings-group-protocol-desc",
    ),
    (
        SettingsCategory::Interception,
        icons::HAND_PALM,
        "settings-group-interception",
        "settings-group-interception-desc",
    ),
    (
        SettingsCategory::Hosts,
        icons::FUNNEL_SIMPLE,
        "settings-group-hosts",
        "settings-group-hosts-desc",
    ),
    (
        SettingsCategory::Appearance,
        icons::PALETTE,
        "settings-appearance",
        "settings-appearance-desc",
    ),
    (
        SettingsCategory::Mcp,
        icons::PLUGS_CONNECTED,
        "mcp-title",
        "mcp-subtitle",
    ),
    (SettingsCategory::About, icons::INFO, "settings-about", ""),
];

/// Option groups rendered as cards, in display order.
const GROUPS: [(OptionGroup, SettingsCategory, &str); 6] = [
    (
        OptionGroup::Proxy,
        SettingsCategory::Proxy,
        "settings-group-proxy",
    ),
    (
        OptionGroup::Tls,
        SettingsCategory::Tls,
        "settings-group-tls",
    ),
    (
        OptionGroup::Protocol,
        SettingsCategory::Protocol,
        "settings-group-protocol",
    ),
    (
        OptionGroup::Interception,
        SettingsCategory::Interception,
        "settings-group-interception",
    ),
    (
        OptionGroup::Rules,
        SettingsCategory::Interception,
        "settings-group-rules",
    ),
    (
        OptionGroup::Hosts,
        SettingsCategory::Hosts,
        "settings-group-hosts",
    ),
];

/// Left category navigation (rendered inside its own side panel).
pub(crate) fn show_settings_nav(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    ui.add_space(6.0);
    ui.label(
        RichText::new(vm.i18n.t("settings-title"))
            .size(16.0)
            .strong()
            .color(tokens.text_primary),
    );
    ui.add_space(tokens.spacing_md);
    ui.add(
        TextEdit::singleline(&mut vm.settings_search)
            .margin(Margin::symmetric(8, 5))
            .hint_text(format!(
                "{} {}",
                icons::MAGNIFYING_GLASS,
                vm.i18n.t("settings-search")
            ))
            .desired_width(f32::INFINITY),
    );
    ui.add_space(tokens.spacing_md);
    ui.spacing_mut().item_spacing.y = 2.0;
    for (cat, icon, key, _) in CATEGORIES {
        if !vm.settings_category_available(cat) {
            continue;
        }
        let selected = vm.settings_category == cat;
        if sidebar_nav_item(ui, icon, &vm.i18n.t(key), selected, tokens).clicked() {
            vm.set_settings_category(cat);
        }
    }
}

/// Right scrollable settings content.
pub(crate) fn show_settings_content(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let mut pending_bool: Option<(String, bool)> = None;
    ScrollArea::vertical()
        .id_salt((
            "settings_scroll",
            vm.settings_category == SettingsCategory::About,
        ))
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.add_space(28.0);
            centered_column(ui, COLUMN_WIDTH, 28.0, |ui| {
                let cat = vm.settings_category;
                let (title_key, desc_key) = CATEGORIES
                    .iter()
                    .find(|entry| entry.0 == cat)
                    .map_or(("settings-cat-all", "settings-subtitle"), |entry| {
                        (entry.2, entry.3)
                    });
                let description = if cat == SettingsCategory::Mcp {
                    vm.i18n.t(desc_key)
                } else {
                    String::new()
                };
                page_header(ui, &vm.i18n.t(title_key), &description, tokens);

                if cat == SettingsCategory::About {
                    workspace::show_about(ui, vm, tokens);
                    ui.add_space(32.0);
                    return;
                }

                let query = vm.settings_search.trim().to_lowercase();
                let mut shown = 0usize;
                let overview = query.is_empty()
                    && matches!(
                        cat,
                        SettingsCategory::All | SettingsCategory::Tls | SettingsCategory::Proxy
                    );
                if overview {
                    show_overview_card(ui, vm, tokens);
                    ui.add_space(tokens.spacing_md);
                    shown += 1;
                }
                if matches!(cat, SettingsCategory::All | SettingsCategory::System)
                    && system::matches_search(vm, &query)
                {
                    system::show_system_cards(ui, vm, tokens, !overview);
                    shown += 1;
                }
                for (group, group_cat, title_key) in GROUPS {
                    if !vm.settings_category_available(group_cat)
                        || (cat != SettingsCategory::All && cat != group_cat)
                    {
                        continue;
                    }
                    let matching = matching_options(vm, group, &query);
                    if matching.is_empty() {
                        continue;
                    }
                    if let Some(change) = show_group_card(ui, vm, title_key, &matching, tokens) {
                        pending_bool = Some(change);
                    }
                    ui.add_space(tokens.spacing_md);
                    shown += 1;
                }
                if matches!(cat, SettingsCategory::All | SettingsCategory::Appearance)
                    && query.is_empty()
                {
                    appearance::show_appearance_cards(ui, vm, tokens);
                    shown += 1;
                }
                if vm.mcp_available
                    && matches!(cat, SettingsCategory::All | SettingsCategory::Mcp)
                    && mcp::matches_search(vm, &query)
                {
                    mcp::show_mcp_cards(ui, vm, tokens);
                    shown += 1;
                }
                if shown == 0 {
                    ui.add_space(24.0);
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new(vm.i18n.t("settings-no-results"))
                                .color(tokens.text_muted),
                        );
                    });
                }
                ui.add_space(32.0);
            });
        });

    if let Some((name, val)) = pending_bool {
        vm.set_option_from_ui(&name, vec![val.to_string()]);
    }
}

fn matching_options(vm: &AppViewModel, group: OptionGroup, query: &str) -> Vec<OptionMeta> {
    vm.options
        .iter()
        .filter(|opt| opt.group == group)
        .filter(|opt| {
            query.is_empty()
                || opt.name.to_lowercase().contains(query)
                || vm.option_title(&opt.name).to_lowercase().contains(query)
                || vm
                    .option_description(&opt.name, &opt.description)
                    .to_lowercase()
                    .contains(query)
        })
        .cloned()
        .collect()
}

/// Certificate trust with one-click install, the onboarding address and a compact overview of
/// the running proxy modes.
fn show_overview_card(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let action = section_card(ui, tokens, |ui| {
        let mut action = None;
        if vm.settings_category != SettingsCategory::Proxy {
            card_header(
                ui,
                &vm.i18n.t("cert-onboarding"),
                Some(&vm.i18n.t("cert-onboarding-desc")),
                tokens,
            );
            ui.add_space(4.0);
            action = system::cert_trust_row(ui, vm, tokens).or(system::cert_download_row(
                ui,
                vm,
                "empty-cert-url",
                tokens,
            ));
            if vm.settings_category == SettingsCategory::Tls {
                return action;
            }
            row_divider(ui, tokens);
        }
        ui.label(RichText::new(vm.i18n.t("settings-modes")).strong());
        ui.add_space(tokens.spacing_sm);
        for mode in &vm.modes {
            let (color, key) = match &mode.state {
                ModeState::Running => (tokens.status_2xx, "mode-running"),
                ModeState::Stopped => (tokens.text_muted, "mode-stopped"),
                ModeState::Failed { .. } => (tokens.status_5xx, "mode-failed"),
            };
            let state = vm.i18n.t(key);
            two_col_row(
                ui,
                120.0,
                |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        status_dot(ui, color);
                        let name = mode
                            .spec
                            .rsplit_once('@')
                            .map_or(mode.spec.as_str(), |(name, _)| name);
                        ui.label(RichText::new(name).monospace().strong());
                        if let Some(addr) = mode.listen_addr {
                            ui.label(
                                RichText::new(vm.client_proxy_addr(addr))
                                    .color(tokens.text_muted)
                                    .monospace(),
                            );
                        }
                    });
                },
                |ui| pill_badge(ui, &state, color, tokens.soft_tint(color)),
            );
        }
        action
    });
    if let Some(action) = action {
        system::apply_action(&ui.ctx().clone(), vm, action);
    }
}

/// Renders one option group card; returns a toggled boolean option, if any.
fn show_group_card(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    title_key: &str,
    options: &[OptionMeta],
    tokens: &DesignTokens,
) -> Option<(String, bool)> {
    let mut change = None;
    section_card(ui, tokens, |ui| {
        if vm.settings_category == SettingsCategory::All || title_key == "settings-group-rules" {
            card_header(ui, &vm.i18n.t(title_key), None, tokens);
        }
        for (idx, opt) in options.iter().enumerate() {
            if idx > 0 {
                row_divider(ui, tokens);
            } else {
                ui.add_space(4.0);
            }
            let title = vm.option_title(&opt.name);
            let desc = vm.option_description(&opt.name, &opt.description);
            if let OptionValue::Bool(current) = &opt.value {
                let mut checked = *current;
                let changed = two_col_row(
                    ui,
                    52.0,
                    |ui| title_block(ui, &title, Some(&opt.name), &desc, tokens),
                    |ui| toggle_switch(ui, &mut checked, &title, tokens).changed(),
                );
                if changed {
                    change = Some((opt.name.clone(), checked));
                }
            } else if opt.name == "listen_host" {
                // The live listener decides LAN access; the switch changes it in place.
                let addr = vm.running_proxy_addr();
                let mut lan = addr.is_some_and(|a| !a.ip().is_loopback());
                let label = vm.i18n.t("capture-allow-lan");
                let enabled = addr.is_some() && !vm.capture.lan_pending();
                let changed = two_col_row(
                    ui,
                    52.0,
                    |ui| title_block(ui, &title, Some(&opt.name), &desc, tokens),
                    |ui| {
                        ui.add_enabled_ui(enabled, |ui| {
                            toggle_switch(ui, &mut lan, &label, tokens).changed()
                        })
                        .inner
                    },
                );
                if changed {
                    vm.set_proxy_lan(lan);
                }
            } else if matches!(opt.name.as_str(), "mode" | "upstream_auth") {
                let (display, muted) = match (&*opt.name, &opt.value) {
                    ("mode", OptionValue::StringList(modes)) if !modes.is_empty() => (
                        modes
                            .iter()
                            .map(|spec| {
                                spec.rsplit_once('@')
                                    .map_or(spec.as_str(), |(head, _)| head)
                            })
                            .collect::<Vec<_>>()
                            .join(", "),
                        false,
                    ),
                    _ => option_display(vm, &opt.value),
                };
                two_col_row(
                    ui,
                    220.0,
                    |ui| title_block(ui, &title, Some(&opt.name), &desc, tokens),
                    |ui| value_chip(ui, &display, muted, tokens),
                );
            } else {
                edit_option(ui, vm, opt, &title, &desc, tokens);
            }
        }
    });
    change
}

/// An editable text, number or list option: the current value as an edit button; clicking it
/// opens an inline editor below the row with Apply and Cancel.
fn edit_option(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    opt: &OptionMeta,
    title: &str,
    desc: &str,
    tokens: &DesignTokens,
) {
    let port = opt.name == "listen_port";
    let list = matches!(opt.value, OptionValue::StringList(_));
    let current = match &opt.value {
        _ if port => vm
            .running_proxy_addr()
            .map(|addr| addr.port())
            .or_else(|| vm.runtime().configured_http_address().map(|(_, port)| port))
            .unwrap_or(8080)
            .to_string(),
        OptionValue::StringList(values) => values.join("\n"),
        value => value.display_text(),
    };
    let editing = vm.option_edits.contains_key(&opt.name);
    let busy = port && vm.capture.lan_pending();
    let open = two_col_row(
        ui,
        235.0,
        |ui| title_block(ui, title, Some(&opt.name), desc, tokens),
        |ui| {
            let (display, muted) = if port {
                (current.clone(), false)
            } else {
                option_display(vm, &opt.value)
            };
            let color = if muted {
                tokens.text_muted
            } else {
                tokens.text_primary
            };
            // The icon stays in the proportional font: the monospace one has no icon glyphs.
            let icon = RichText::new(icons::PENCIL_SIMPLE).color(tokens.text_muted);
            let value = RichText::new(&display).monospace().size(12.0).color(color);
            let button = egui::Button::new((icon, value))
                .truncate()
                .selected(editing)
                .min_size(egui::vec2(0.0, 26.0));
            ui.add_enabled(!busy && !editing, button)
                .on_hover_text(&display)
                .clicked()
        },
    );
    if open {
        vm.option_edits.insert(opt.name.clone(), current);
        return;
    }
    if !editing {
        return;
    }
    let hint = vm.i18n.t("settings-one-per-line");
    let session = matches!(opt.group, OptionGroup::Rules | OptionGroup::Interception)
        .then(|| vm.i18n.t("settings-session"));
    let (apply_label, cancel_label) = (vm.i18n.t("settings-apply"), vm.i18n.t("plugin-cancel"));
    let Some(draft) = vm.option_edits.get_mut(&opt.name) else {
        return;
    };
    ui.add_space(tokens.spacing_sm);
    let (apply, cancel) = ui
        .add_enabled_ui(!busy, |ui| {
            let editor = if list {
                TextEdit::multiline(draft)
                    .desired_rows(3)
                    .hint_text(hint.as_str())
            } else {
                TextEdit::singleline(draft)
            };
            let response = ui.add(
                editor
                    .id_salt(&opt.name)
                    .desired_width(f32::INFINITY)
                    .margin(Margin::symmetric(8, 5)),
            );
            let enter =
                !list && response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let escape = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Escape));
            ui.add_space(tokens.spacing_sm);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let apply = primary_button(ui, &apply_label, tokens).clicked();
                let cancel = subtle_button(ui, &cancel_label, false, tokens).clicked();
                let notes = [list.then_some(hint.as_str()), session.as_deref()];
                let note = notes.into_iter().flatten().collect::<Vec<_>>().join(" · ");
                if !note.is_empty() {
                    ui.label(RichText::new(note).color(tokens.text_muted).size(12.0));
                }
                (apply || enter, cancel || escape)
            })
            .inner
        })
        .inner;
    if cancel {
        vm.option_edits.remove(&opt.name);
        return;
    }
    if !apply {
        return;
    }
    if port {
        match draft.trim().parse::<u16>() {
            Ok(port @ 1..=65535) => vm.set_proxy_port(port),
            _ => vm.notify_error(vm.i18n.t("settings-invalid-port")),
        }
    } else {
        let values = if list {
            draft
                .lines()
                .filter(|line| !line.trim().is_empty())
                .map(|line| {
                    if opt.group == OptionGroup::Hosts {
                        line.trim()
                    } else {
                        line
                    }
                })
                .map(str::to_owned)
                .collect()
        } else {
            vec![draft.trim().to_owned()]
        };
        vm.set_option_from_ui(&opt.name, values);
    }
}

/// Display text for a non-boolean option value; `true` marks a muted "unset" value.
fn option_display(vm: &AppViewModel, value: &OptionValue) -> (String, bool) {
    match value {
        OptionValue::OptionalString(None) => (vm.i18n.t("settings-unset"), true),
        OptionValue::StringList(list) if list.is_empty() => {
            (vm.i18n.t("settings-empty-list"), true)
        }
        other => {
            let text = other.display_text();
            if text.is_empty() {
                (vm.i18n.t("settings-unset"), true)
            } else {
                (text, false)
            }
        }
    }
}
