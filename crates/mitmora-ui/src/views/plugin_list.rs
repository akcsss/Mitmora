//! Installed plugin list: one row per plugin with kind badge, enable switch and priority
//! buttons, plus an expandable section with permissions, dynamic fetch hosts, problems and
//! live logs (FR-PLUG-013).

use egui::{
    Align, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Sense, Stroke, TextEdit, Ui,
};
use egui_phosphor::regular as icons;
use mitmora_runtime::{
    FlowAccess, HostPattern, Permissions, PluginId, PluginKind, PluginLogEntry, PluginLogLevel,
    PluginStatus, PluginSummary,
};

use crate::i18n::I18n;
use crate::model::{AppViewModel, format_clock};
use crate::theme::DesignTokens;
use crate::views::plugins::{detail_pair, permission_list};
use crate::views::widgets::{
    pill_badge, row_divider, section_card, split_row, subtle_button, toggle_switch,
};

/// Width of the right-hand control cluster (up, down, switch).
const CONTROLS_WIDTH: f32 = 112.0;
/// Tallest the log list grows before it scrolls.
const LOG_HEIGHT: f32 = 168.0;

/// What the user asked the list to do this frame.
enum ListAction {
    Toggle(PluginId, bool),
    Move(PluginId, isize),
    Details(PluginId),
    ClearLogs(PluginId),
    Uninstall(PluginId),
    Settings(String),
    AddFetchHost(PluginId),
    RemoveFetchHost(PluginId, usize),
}

/// Card listing every plugin known to the host.
pub(crate) fn show_installed_card(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let mut action = None;
    section_card(ui, tokens, |ui| {
        // The tab already names the list and counts it; only the ordering rule is added here.
        ui.label(
            RichText::new(vm.i18n.t("plugin-list-desc"))
                .size(12.5)
                .color(tokens.text_muted),
        );
        ui.add_space(tokens.spacing_sm);
        let plugins = vm.plugins.clone();
        let last = plugins.len().saturating_sub(1);
        let idle = !vm.plugin_page.is_busy();
        for (idx, plugin) in plugins.iter().enumerate() {
            if idx > 0 {
                row_divider(ui, tokens);
            } else {
                ui.add_space(4.0);
            }
            let expanded = vm.plugin_page.expanded.contains(&plugin.id);
            let place = (idle && idx > 0, idle && idx < last);
            if let Some(next) = plugin_row(ui, plugin, expanded, place, idle, &vm.i18n, tokens) {
                action = Some(next);
            }
            if expanded {
                ui.add_space(tokens.spacing_sm);
                let logs = vm
                    .plugin_page
                    .logs
                    .get(&plugin.id)
                    .cloned()
                    .unwrap_or_default();
                let fetch_hosts = vm
                    .plugin_page
                    .fetch_hosts
                    .get(&plugin.id)
                    .cloned()
                    .unwrap_or_default();
                let arming = vm.plugin_page.confirm_uninstall.as_ref() == Some(&plugin.id);
                let input = vm
                    .plugin_page
                    .fetch_host_inputs
                    .entry(plugin.id.clone())
                    .or_default();
                let host_err = vm.plugin_page.fetch_host_errors.get(&plugin.id).copied();
                let mut clear_err = false;
                let mut ctx = DetailContext {
                    logs: &logs,
                    fetch_hosts: &fetch_hosts,
                    fetch_input: input,
                    fetch_error: host_err,
                    clear_fetch_error: &mut clear_err,
                    arming,
                    i18n: &vm.i18n,
                    tokens,
                };
                if let Some(next) = plugin_details(ui, plugin, &mut ctx) {
                    action = Some(next);
                }
                if clear_err {
                    vm.plugin_page.fetch_host_errors.remove(&plugin.id);
                }
                for page in vm
                    .plugin_contributions
                    .settings_pages
                    .iter()
                    .filter(|page| page.plugin == plugin.id)
                {
                    let label = format!("{} {}", icons::GEAR_SIX, page.title);
                    if subtle_button(ui, &label, false, tokens).clicked() {
                        action = Some(ListAction::Settings(page.key.clone()));
                    }
                }
            }
        }
        if plugins.is_empty() {
            ui.label(RichText::new(vm.i18n.t("plugin-empty")).color(tokens.text_muted));
        }
    });
    match action {
        Some(ListAction::Toggle(id, on)) => vm.set_plugin_enabled_from_ui(&id, on),
        Some(ListAction::Move(id, delta)) => vm.move_plugin(&id, delta),
        Some(ListAction::Details(id)) => vm.toggle_plugin_details(&id),
        Some(ListAction::ClearLogs(id)) => vm.clear_plugin_logs_from_ui(&id),
        Some(ListAction::Uninstall(id)) => vm.request_uninstall(&id),
        Some(ListAction::Settings(key)) => vm.open_plugin_tool(&key),
        Some(ListAction::AddFetchHost(id)) => vm.add_plugin_fetch_host(&id),
        Some(ListAction::RemoveFetchHost(id, index)) => vm.remove_plugin_fetch_host(&id, index),
        None => {}
    }
}

/// Name, badges, id/version and description on the left; priority and switch on the right.
fn plugin_row(
    ui: &mut Ui,
    plugin: &PluginSummary,
    expanded: bool,
    (can_up, can_down): (bool, bool),
    idle: bool,
    i18n: &I18n,
    tokens: &DesignTokens,
) -> Option<ListAction> {
    let display_name = localized_plugin_name_by_id(plugin.id.as_str(), &plugin.name, i18n);
    let left_width = (ui.available_width() - CONTROLS_WIDTH - 16.0).max(120.0);
    let (details, control) = split_row(
        ui,
        left_width,
        16.0,
        30.0,
        Layout::right_to_left(Align::Min),
        |ui| {
            // Text-only rows: keep them as tall as their text, not a full control height.
            ui.spacing_mut().interact_size.y = 20.0;
            let chevron = if expanded {
                icons::CARET_DOWN
            } else {
                icons::CARET_RIGHT
            };
            let clicked = ui
                .horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let caret = ui
                        .add(
                            egui::Label::new(RichText::new(chevron).color(tokens.text_muted))
                                .selectable(false)
                                .sense(Sense::click()),
                        )
                        .on_hover_text(i18n.t("plugin-details"));
                    let name = ui.add(
                        egui::Label::new(
                            RichText::new(&display_name)
                                .strong()
                                .color(tokens.text_primary),
                        )
                        .selectable(false)
                        .sense(Sense::click())
                        .truncate(),
                    );
                    caret.clicked() || name.clicked()
                })
                .inner;
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                badges(ui, plugin, i18n, tokens);
                let tag = format!("{} · v{}", plugin.id, plugin.version);
                ui.add(
                    egui::Label::new(
                        RichText::new(tag)
                            .monospace()
                            .size(11.0)
                            .color(tokens.text_muted),
                    )
                    .truncate(),
                );
            });
            let desc = localized_plugin_desc_by_id(plugin.id.as_str(), &plugin.description, i18n);
            if !desc.is_empty() {
                ui.add_space(2.0);
                ui.add(
                    egui::Label::new(RichText::new(desc).size(12.5).color(tokens.text_muted))
                        .wrap(),
                );
            }
            clicked.then(|| ListAction::Details(plugin.id.clone()))
        },
        |ui| {
            let mut action = None;
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.add_space(2.0);
            let mut on = plugin.enabled;
            let label = format!("{} {}", i18n.t("plugin-enable"), display_name);
            if ui
                .add_enabled_ui(idle, |ui| toggle_switch(ui, &mut on, &label, tokens))
                .inner
                .changed()
            {
                action = Some(ListAction::Toggle(plugin.id.clone(), on));
            }
            ui.add_space(6.0);
            let moves = [
                (icons::ARROW_DOWN, "plugin-move-down", can_down, 1),
                (icons::ARROW_UP, "plugin-move-up", can_up, -1),
            ];
            for (icon, key, enabled, delta) in moves {
                let button = egui::Button::new(RichText::new(icon).color(tokens.text_muted))
                    .frame(false)
                    .min_size(egui::vec2(22.0, 22.0));
                if ui
                    .add_enabled(enabled, button)
                    .on_hover_text(i18n.t(key))
                    .clicked()
                {
                    action = Some(ListAction::Move(plugin.id.clone(), delta));
                }
            }
            action
        },
    );
    details.or(control)
}

fn badges(ui: &mut Ui, plugin: &PluginSummary, i18n: &I18n, tokens: &DesignTokens) {
    let kind_key = match plugin.kind {
        PluginKind::Bundled => "plugin-kind-bundled",
        PluginKind::Script => "plugin-kind-script",
        PluginKind::Resource => "plugin-kind-resource",
    };
    let kind_color = match plugin.kind {
        PluginKind::Bundled => tokens.text_muted,
        PluginKind::Script => tokens.accent,
        PluginKind::Resource => tokens.status_3xx,
    };
    pill_badge(
        ui,
        &i18n.t(kind_key),
        kind_color,
        tokens.soft_tint(kind_color),
    );
    if matches!(plugin.status, PluginStatus::Failed(_)) {
        let fg = tokens.status_5xx;
        pill_badge(
            ui,
            &i18n.t("plugin-status-failed"),
            fg,
            tokens.soft_tint(fg),
        );
    } else if plugin.auto_disabled {
        let fg = tokens.status_4xx;
        pill_badge(
            ui,
            &i18n.t("plugin-status-auto-disabled"),
            fg,
            tokens.soft_tint(fg),
        );
    }
}

/// Everything the detail section needs besides the plugin itself.
struct DetailContext<'a> {
    logs: &'a [PluginLogEntry],
    fetch_hosts: &'a [HostPattern],
    fetch_input: &'a mut String,
    fetch_error: Option<&'static str>,
    clear_fetch_error: &'a mut bool,
    arming: bool,
    i18n: &'a I18n,
    tokens: &'a DesignTokens,
}

/// Permissions, dynamic fetch hosts, location, problems, live logs and uninstall button.
fn plugin_details(
    ui: &mut Ui,
    plugin: &PluginSummary,
    ctx: &mut DetailContext<'_>,
) -> Option<ListAction> {
    let (i18n, tokens) = (ctx.i18n, ctx.tokens);
    let mut action = None;
    Frame::new()
        .fill(tokens.bg_canvas)
        .stroke(Stroke::new(1.0_f32, tokens.border))
        .corner_radius(CornerRadius::same(tokens.radius_md as u8))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            let inner = ui.available_width();
            ui.with_layout(Layout::top_down(Align::Min), |ui| {
                ui.set_width(inner);
                permission_list(ui, &plugin.permissions, i18n, tokens);
                if plugin.bundled {
                    ui.add_space(2.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(i18n.t("plugin-perm-bundled-note"))
                                .size(12.0)
                                .color(tokens.text_muted),
                        )
                        .wrap(),
                    );
                }
                if plugin.permissions.fetch_user_hosts {
                    ui.add_space(tokens.spacing_sm);
                    if let Some(next) = fetch_hosts_panel(ui, &plugin.id, ctx) {
                        action = Some(next);
                    }
                }
                if let Some(dir) = &plugin.root_dir {
                    ui.add_space(tokens.spacing_sm);
                    detail_pair(
                        ui,
                        &i18n.t("plugin-location"),
                        &dir.display().to_string(),
                        tokens,
                    );
                }
                problems(ui, plugin, i18n, tokens);
                ui.add_space(tokens.spacing_md);
                if log_panel(ui, &plugin.id, ctx) {
                    action = Some(ListAction::ClearLogs(plugin.id.clone()));
                }
                if !plugin.bundled {
                    ui.add_space(tokens.spacing_md);
                    if uninstall_button(ui, ctx).clicked() {
                        action = Some(ListAction::Uninstall(plugin.id.clone()));
                    }
                }
            });
        });
    action
}

fn fetch_hosts_panel(
    ui: &mut Ui,
    id: &PluginId,
    ctx: &mut DetailContext<'_>,
) -> Option<ListAction> {
    let (i18n, tokens) = (ctx.i18n, ctx.tokens);
    let mut action = None;
    ui.label(RichText::new(i18n.t("plugin-fetch-hosts-title")).strong());
    ui.label(
        RichText::new(i18n.t("plugin-fetch-hosts-desc"))
            .size(12.0)
            .color(tokens.text_muted),
    );
    ui.add_space(4.0);
    if ctx.fetch_hosts.is_empty() {
        ui.label(
            RichText::new(i18n.t("plugin-fetch-hosts-empty"))
                .size(12.0)
                .color(tokens.text_muted),
        );
    } else {
        let remove = i18n.t("plugin-repo-remove");
        for (idx, host) in ctx.fetch_hosts.iter().enumerate() {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(host.to_string())
                        .monospace()
                        .size(12.0)
                        .color(tokens.text_primary),
                );
                if subtle_button(ui, &remove, false, tokens).clicked() {
                    action = Some(ListAction::RemoveFetchHost(id.clone(), idx));
                }
            });
        }
    }
    ui.add_space(4.0);
    let button_width = 76.0;
    let left_width = (ui.available_width() - button_width - 10.0).max(80.0);
    let hint = i18n.t("plugin-fetch-host-input");
    let add = format!("{} {}", icons::PLUS, i18n.t("plugin-repo-add"));
    let (submitted, clicked) = split_row(
        ui,
        left_width,
        10.0,
        26.0,
        Layout::left_to_right(Align::Center),
        |ui| {
            let edit = ui.add(
                TextEdit::singleline(ctx.fetch_input)
                    .margin(Margin::symmetric(8, 4))
                    .hint_text(hint)
                    .desired_width(f32::INFINITY),
            );
            if edit.changed() {
                *ctx.clear_fetch_error = true;
            }
            edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
        },
        |ui| subtle_button(ui, &add, false, tokens).clicked(),
    );
    if (submitted || clicked) && !ctx.fetch_input.trim().is_empty() {
        action = Some(ListAction::AddFetchHost(id.clone()));
    }
    if let Some(key) = ctx.fetch_error {
        ui.add_space(2.0);
        ui.label(RichText::new(i18n.t(key)).size(12.0).color(tokens.error_fg));
    }
    action
}

fn problems(ui: &mut Ui, plugin: &PluginSummary, i18n: &I18n, tokens: &DesignTokens) {
    let mut lines: Vec<(egui::Color32, String)> = Vec::new();
    if let PluginStatus::Failed(failure) = &plugin.status {
        lines.push((tokens.error_fg, failure.to_string()));
    }
    if plugin.auto_disabled {
        lines.push((tokens.warning_fg, i18n.t("plugin-auto-disabled-desc")));
    }
    lines.extend(
        plugin
            .warnings
            .iter()
            .map(|w| (tokens.warning_fg, w.clone())),
    );
    if lines.is_empty() {
        return;
    }
    ui.add_space(tokens.spacing_sm);
    ui.label(RichText::new(i18n.t("plugin-problems")).strong());
    ui.add_space(2.0);
    for (color, text) in lines {
        ui.add(
            egui::Label::new(
                RichText::new(format!("{}  {text}", icons::WARNING))
                    .size(12.5)
                    .color(color),
            )
            .wrap(),
        );
    }
}

/// Log header with a clear button and a bounded, scrolling list; returns `true` to clear.
fn log_panel(ui: &mut Ui, id: &PluginId, ctx: &DetailContext<'_>) -> bool {
    let (i18n, tokens) = (ctx.i18n, ctx.tokens);
    let left_width = (ui.available_width() - 120.0).max(80.0);
    let (_, clear) = split_row(
        ui,
        left_width,
        12.0,
        28.0,
        Layout::right_to_left(Align::Center),
        |ui| {
            ui.add_space(5.0);
            ui.label(RichText::new(i18n.t("plugin-logs")).strong());
        },
        |ui| {
            ui.add_enabled_ui(!ctx.logs.is_empty(), |ui| {
                let label = format!("{} {}", icons::BROOM, i18n.t("plugin-logs-clear"));
                subtle_button(ui, &label, false, tokens).clicked()
            })
            .inner
        },
    );
    ui.add_space(4.0);
    if ctx.logs.is_empty() {
        ui.label(
            RichText::new(i18n.t("plugin-logs-empty"))
                .size(12.5)
                .color(tokens.text_muted),
        );
        return clear;
    }
    ScrollArea::vertical()
        .id_salt(("plugin_logs", id.as_str()))
        .max_height(LOG_HEIGHT)
        .auto_shrink([false, true])
        .stick_to_bottom(true)
        .show(ui, |ui| {
            for entry in ctx.logs {
                log_line(ui, entry, i18n, tokens);
            }
        });
    clear
}

fn log_line(ui: &mut Ui, entry: &PluginLogEntry, i18n: &I18n, tokens: &DesignTokens) {
    let (key, fg) = match entry.level {
        PluginLogLevel::Info => ("plugin-log-info", tokens.status_3xx),
        PluginLogLevel::Warn => ("plugin-log-warn", tokens.status_4xx),
        PluginLogLevel::Error => ("plugin-log-error", tokens.status_5xx),
    };
    split_row(
        ui,
        132.0,
        8.0,
        20.0,
        Layout::top_down(Align::Min),
        |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                pill_badge(ui, &i18n.t(key), fg, tokens.soft_tint(fg));
                let clock = format_clock(entry.timestamp_ms as f64 / 1000.0);
                ui.label(
                    RichText::new(clock)
                        .monospace()
                        .size(11.0)
                        .color(tokens.text_muted),
                );
            });
        },
        |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(&entry.message)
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

fn uninstall_button(ui: &mut Ui, ctx: &DetailContext<'_>) -> egui::Response {
    let tokens = ctx.tokens;
    let (key, fill) = if ctx.arming {
        ("plugin-uninstall-confirm", tokens.error_bg)
    } else {
        ("plugin-uninstall", tokens.bg_surface)
    };
    let label = format!("{} {}", icons::TRASH, ctx.i18n.t(key));
    ui.add(
        egui::Button::new(RichText::new(label).color(tokens.error_fg))
            .fill(fill)
            .stroke(Stroke::new(1.0_f32, tokens.border))
            .corner_radius(CornerRadius::same(tokens.radius_sm as u8))
            .min_size(egui::vec2(0.0, 28.0)),
    )
}

/// Localized, icon-prefixed lines describing `permissions` (FR-PLUG-008).
pub(crate) fn permission_lines(
    permissions: &Permissions,
    i18n: &I18n,
) -> Vec<(&'static str, String)> {
    let mut lines = Vec::new();
    match permissions.flows {
        FlowAccess::None => {}
        FlowAccess::Read => lines.push((icons::EYE, i18n.t("plugin-perm-flows-read"))),
        FlowAccess::Annotate => lines.push((icons::TAG, i18n.t("plugin-perm-flows-annotate"))),
        FlowAccess::Write => lines.push((icons::PENCIL_SIMPLE, i18n.t("plugin-perm-flows-write"))),
    }
    if permissions.storage {
        lines.push((icons::DATABASE, i18n.t("plugin-perm-storage")));
    }
    if !permissions.fetch.is_empty() {
        let hosts: Vec<String> = permissions.fetch.iter().map(ToString::to_string).collect();
        let text = format!("{}: {}", i18n.t("plugin-perm-fetch"), hosts.join(", "));
        lines.push((icons::GLOBE_SIMPLE, text));
    }
    if permissions.fetch_user_hosts {
        lines.push((icons::GLOBE_SIMPLE, i18n.t("plugin-perm-fetch-user-hosts")));
    }
    if permissions.clipboard {
        lines.push((icons::CLIPBOARD_TEXT, i18n.t("plugin-perm-clipboard")));
    }
    if permissions.notifications {
        lines.push((icons::BELL, i18n.t("plugin-perm-notifications")));
    }
    if lines.is_empty() {
        lines.push((icons::CHECK_CIRCLE, i18n.t("plugin-perm-none")));
    }
    lines
}

/// Resolves a localized display name for bundled, official, or locale-pack-backed plugins.
pub(crate) fn localized_plugin_name_by_id(id: &str, fallback: &str, i18n: &I18n) -> String {
    let builtin_key = match id {
        "mitmora.onboarding" => Some("plugin-builtin-onboarding-name"),
        "mitmora.rules" => Some("plugin-builtin-rules-name"),
        "mitmora.intercept" => Some("plugin-builtin-intercept-name"),
        "mitmora.mcp" => Some("plugin-builtin-mcp-name"),
        "com.mitmora.token-decoder" => Some("plugin-official-token-decoder-name"),
        "com.mitmora.flow-compare" => Some("plugin-official-flow-compare-name"),
        "com.mitmora.graphql" => Some("plugin-official-graphql-name"),
        "com.mitmora.redact-export" => Some("plugin-official-redact-export-name"),
        "com.mitmora.sse-viewer" => Some("plugin-official-sse-viewer-name"),
        _ => None,
    };
    if let Some(key) = builtin_key {
        return i18n.t(key);
    }
    let dynamic_key = format!("plugin-name-{}", id.replace('.', "-"));
    let translated = i18n.t(&dynamic_key);
    if translated != dynamic_key {
        translated
    } else {
        fallback.to_owned()
    }
}

/// Resolves a localized description for bundled, official, or locale-pack-backed plugins.
pub(crate) fn localized_plugin_desc_by_id(id: &str, fallback: &str, i18n: &I18n) -> String {
    let builtin_key = match id {
        "mitmora.onboarding" => Some("plugin-builtin-onboarding-desc"),
        "mitmora.rules" => Some("plugin-builtin-rules-desc"),
        "mitmora.intercept" => Some("plugin-builtin-intercept-desc"),
        "mitmora.mcp" => Some("plugin-builtin-mcp-desc"),
        "com.mitmora.token-decoder" => Some("plugin-official-token-decoder-desc"),
        "com.mitmora.flow-compare" => Some("plugin-official-flow-compare-desc"),
        "com.mitmora.graphql" => Some("plugin-official-graphql-desc"),
        "com.mitmora.redact-export" => Some("plugin-official-redact-export-desc"),
        "com.mitmora.sse-viewer" => Some("plugin-official-sse-viewer-desc"),
        _ => None,
    };
    if let Some(key) = builtin_key {
        return i18n.t(key);
    }
    let dynamic_key = format!("plugin-desc-{}", id.replace('.', "-"));
    let translated = i18n.t(&dynamic_key);
    if translated != dynamic_key {
        translated
    } else {
        fallback.to_owned()
    }
}
