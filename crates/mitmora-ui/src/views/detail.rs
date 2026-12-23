//! Flow detail inspector: summary card, action bar, underline tabs and the per-tab views
//! (overview, headers + syntax-highlighted body, cookies, query, timeline, TLS, WebSocket,
//! diff). Every block fills the panel width; long values wrap and wide bodies scroll
//! horizontally inside their own frame instead of stretching the panel.

use egui::{Align, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Stroke, Ui};
use egui_phosphor::regular as icons;
use mitmora_model::{Flow, HttpFlow, TransportFlow};
use mitmora_runtime::{ExportFormat, FlowService};

use crate::extensions::{DetailTabId, UiActionId};
use crate::model::{AppViewModel, format_duration, format_size};
use crate::theme::DesignTokens;
use crate::views::widgets::{
    banner, pill_badge, primary_button, split_row, subtle_button, underline_tab,
};

/// Renders the detail inspector for the currently selected flow.
pub(crate) fn show_detail(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let Some(flow) = vm.selected_flow_data() else {
        show_empty(ui, vm, tokens);
        return;
    };

    show_header(ui, vm, flow.as_ref(), tokens);
    ui.add_space(8.0);
    if let Flow::Http(http) = flow.as_ref()
        && http.intercepted
    {
        show_intercept_banner(ui, vm, tokens);
        ui.add_space(8.0);
    }
    show_action_bar(ui, vm, &flow, tokens);
    ui.add_space(6.0);
    if let Flow::Http(http) = flow.as_ref() {
        show_tabs(ui, vm, http, tokens);
    }
    ui.add_space(6.0);
    crate::views::search::matches(ui, vm, tokens);

    if let Flow::Http(http) = flow.as_ref()
        && !http.intercepted
        && !vm.editing_selected
        && matches!(vm.detail_tab, DetailTabId::Request | DetailTabId::Response)
    {
        crate::views::detail_tabs::show_http_detail(ui, vm, http, tokens);
        return;
    }

    ScrollArea::vertical()
        .id_salt("detail_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| match flow.as_ref() {
            Flow::Http(http) => crate::views::detail_tabs::show_http_detail(ui, vm, http, tokens),
            Flow::Tcp(tcp) | Flow::Udp(tcp) | Flow::Dns(tcp) => {
                if let Flow::Dns(dns) = flow.as_ref() {
                    show_unknown_name_hint(ui, vm, dns, tokens);
                }
                let title = match flow.as_ref() {
                    Flow::Udp(_) => vm.i18n.t("udp-flow-title"),
                    Flow::Dns(_) => vm.i18n.t("dns-flow-title"),
                    _ => vm.i18n.t("tcp-flow-title"),
                };
                card(ui, &title, tokens, |ui| {
                    if let Some((host, port)) = &tcp.server_conn.address {
                        kv_row(
                            ui,
                            &vm.i18n.t("tls-address"),
                            &format!("{host}:{port}"),
                            tokens,
                        );
                    }
                    let is_dns = matches!(flow.as_ref(), Flow::Dns(_));
                    let messages: Vec<_> = tcp.messages.iter().collect();
                    // Only the visible rows are laid out (and DNS-decoded), so a connection
                    // with tens of thousands of messages stays fast.
                    virtual_lines(
                        ui,
                        "tcp_messages",
                        messages.len(),
                        vm.detail_matches.row_to_reveal.take(),
                        |index| {
                            let msg = messages[index];
                            let dir = if msg.from_client { "→" } else { "←" };
                            let preview = if is_dns {
                                mitmora_runtime::decode_dns(&msg.content)
                                    .map(|packet| packet.text())
                            } else {
                                None
                            };
                            let preview = preview.unwrap_or_else(|| {
                                String::from_utf8_lossy(&msg.content[..msg.content.len().min(256)])
                                    .into_owned()
                            });
                            let text = format!(
                                "{dir} [{}] {}",
                                format_size(msg.content.len() as u64),
                                one_line(&preview)
                            );
                            (text, tokens.text_primary)
                        },
                    );
                });
            }
            _ => {}
        });
}

/// Why a device connected over WireGuard cannot open a name, and where to change that: the
/// tunnel replaced the DNS server of its Wi-Fi, which may be the only one that knows the name.
fn show_unknown_name_hint(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    flow: &TransportFlow,
    tokens: &DesignTokens,
) {
    let server = flow.server_conn.address.as_ref();
    let asked_mitmora = server
        .and_then(|(host, _)| host.parse().ok())
        .is_some_and(mitmora_runtime::is_wireguard_dns);
    let last = flow.messages.last();
    let answer = last.and_then(|message| mitmora_runtime::decode_dns(&message.content));
    let Some(answer) = answer.filter(|answer| asked_mitmora && answer.failed()) else {
        return;
    };
    banner(ui, tokens.warning_bg, tokens, |ui| {
        let name = answer.name.trim_end_matches('.');
        let text = vm.i18n.t_text("dns-unknown-name", &[("name", name)]);
        let text = format!("{} {text}", icons::WARNING);
        let text = RichText::new(text).color(tokens.warning_fg).size(12.5);
        ui.add(egui::Label::new(text).wrap().selectable(true));
        ui.add_space(tokens.spacing_sm);
        if subtle_button(ui, &vm.i18n.t("dns-set-server"), false, tokens).clicked() {
            vm.edit_dns_server();
        }
    });
    ui.add_space(tokens.spacing_sm);
}

fn show_empty(ui: &mut Ui, vm: &AppViewModel, tokens: &DesignTokens) {
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.32).max(40.0));
        ui.label(
            RichText::new(icons::CURSOR_CLICK)
                .color(tokens.text_muted)
                .size(28.0),
        );
        ui.add_space(10.0);
        ui.label(
            RichText::new(vm.i18n.t("detail-empty-title"))
                .color(tokens.text_primary)
                .strong()
                .size(15.0),
        );
        ui.add_space(4.0);
        ui.label(
            RichText::new(vm.i18n.t("detail-empty"))
                .color(tokens.text_muted)
                .size(12.5),
        );
    });
}

/// Interception action banner when the selected flow is paused.
fn show_intercept_banner(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    banner(ui, tokens.warning_bg, tokens, |ui| {
        ui.label(
            RichText::new(format!(
                "{} {}",
                icons::HAND_PALM,
                vm.i18n.t("intercept-banner")
            ))
            .color(tokens.warning_fg)
            .strong(),
        );
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            let draft_ready = vm.draft.flow_id == vm.selected_flow;
            let resume = format!("{} {}", icons::PLAY, vm.i18n.t("intercept-resume"));
            if ui
                .add_enabled_ui(draft_ready, |ui| primary_button(ui, &resume, tokens))
                .inner
                .clicked()
            {
                // Intercepted flows render the editor directly; always send any draft edits
                // relative to the baseline (unchanged drafts produce an empty/no-op patch).
                vm.resume_selected(true);
            }
            let kill = format!("{} {}", icons::X_CIRCLE, vm.i18n.t("intercept-kill"));
            if subtle_button(ui, &kill, false, tokens).clicked() {
                vm.kill_selected();
            }
        });
    });
}

/// Method, status and timing with maximize and close buttons; the full URL below them.
fn show_header(ui: &mut Ui, vm: &mut AppViewModel, flow: &Flow, tokens: &DesignTokens) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            show_window_buttons(ui, vm, tokens);
            if let Flow::Http(http) = flow {
                ui.label(
                    RichText::new(format!(
                        "{} · {}",
                        format_duration(total_millis(http)),
                        format_size(http.response.as_ref().map_or(0, |r| r.body.size()))
                    ))
                    .color(tokens.text_muted)
                    .monospace()
                    .size(11.5),
                );
            }
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| match flow {
                Flow::Http(http) => show_http_summary(ui, http, tokens),
                other => {
                    let key = match other {
                        Flow::Udp(_) => "udp-flow-title",
                        Flow::Dns(_) => "dns-flow-title",
                        _ => "tcp-flow-title",
                    };
                    ui.label(RichText::new(vm.i18n.t(key)).strong());
                }
            });
        });
    });
    if let Flow::Http(http) = flow {
        ui.add_space(4.0);
        show_url(ui, http, tokens);
    }
}

fn show_http_summary(ui: &mut Ui, http: &HttpFlow, tokens: &DesignTokens) {
    let method = http.request.method_str();
    let (fg, bg) = tokens.method_pill_colors(&method);
    pill_badge(ui, &method, fg, bg);
    if let Some(resp) = &http.response {
        let color = tokens.status_color(Some(resp.status_code));
        let text = format!("{} {}", resp.status_code, resp.reason_str());
        pill_badge(ui, text.trim(), color, tokens.soft_tint(color));
    }
}

/// The request URL in full: wrapped and selectable, so it can be read and copied.
fn show_url(ui: &mut Ui, http: &HttpFlow, tokens: &DesignTokens) {
    let url = http.request.pretty_url();
    let text = RichText::new(url.as_str())
        .monospace()
        .size(12.0)
        .color(tokens.text_primary);
    ui.add(egui::Label::new(text).wrap().selectable(true));
}

/// Maximize/restore and close buttons of the detail panel.
fn show_window_buttons(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let icon_button = |ui: &mut Ui, icon: &str, tip: String| {
        ui.add(
            egui::Button::new(RichText::new(icon).size(14.0).color(tokens.text_muted)).frame(false),
        )
        .on_hover_text(tip)
    };
    if icon_button(ui, icons::X, vm.i18n.t("detail-close")).clicked() {
        vm.detail_maximized = false;
        vm.select_flow(None);
    }
    let (icon, key) = if vm.detail_maximized {
        (icons::ARROWS_IN, "detail-restore")
    } else {
        (icons::ARROWS_OUT, "detail-maximize")
    };
    if icon_button(ui, icon, vm.i18n.t(key)).clicked() {
        vm.detail_maximized = !vm.detail_maximized;
    }
}

fn total_millis(http: &HttpFlow) -> Option<u64> {
    match (
        http.request.timestamp_start,
        http.response.as_ref().and_then(|r| r.timestamp_end),
    ) {
        (Some(start), Some(end)) if end >= start => Some(((end - start) * 1000.0) as u64),
        _ => None,
    }
}

fn show_action_bar(ui: &mut Ui, vm: &mut AppViewModel, flow: &Flow, tokens: &DesignTokens) {
    let flow_id = flow.id();
    let intercepted = matches!(flow, Flow::Http(http) if http.intercepted);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
        let replay = format!("{} {}", icons::ARROW_CLOCKWISE, vm.i18n.t("detail-replay"));
        if subtle_button(ui, &replay, false, tokens).clicked() {
            vm.dispatch_action(UiActionId::ReplayFlow);
        }
        let edit = format!(
            "{} {}",
            icons::PENCIL_SIMPLE,
            vm.i18n.t("detail-edit-replay")
        );
        if subtle_button(ui, &edit, vm.editing_selected, tokens).clicked() {
            vm.editing_selected = !vm.editing_selected;
        }
        let duplicate = format!("{} {}", icons::COPY_SIMPLE, vm.i18n.t("detail-duplicate"));
        if subtle_button(ui, &duplicate, false, tokens).clicked() {
            vm.dispatch_action(UiActionId::DuplicateFlow);
        }
        if vm.runtime().is_modified(flow_id) {
            let revert = format!(
                "{} {}",
                icons::ARROW_COUNTER_CLOCKWISE,
                vm.i18n.t("detail-revert")
            );
            if subtle_button(ui, &revert, false, tokens).clicked() {
                vm.dispatch_action(UiActionId::RevertFlow);
            }
        }
        let compare = format!("{} {}", icons::GIT_DIFF, vm.i18n.t("detail-compare"));
        if subtle_button(ui, &compare, vm.diff_left == Some(flow_id), tokens).clicked() {
            vm.dispatch_action(UiActionId::PinForDiff);
        }
        crate::views::plugin_detail::detail_action_buttons(ui, vm, flow_id, tokens);
        ui.menu_button(
            format!(
                "{} {}",
                icons::EXPORT,
                vm.i18n.t(if vm.editing_selected || intercepted {
                    "edit-copy-original"
                } else {
                    "detail-copy-as"
                })
            ),
            |ui| {
                for &fmt in ExportFormat::ALL {
                    if ui.button(fmt.id()).clicked() {
                        vm.dispatch_action(UiActionId::CopyAs(fmt));
                        if let Some(text) = vm.last_exported.take() {
                            ui.ctx().copy_text(text);
                        }
                        ui.close();
                    }
                }
                if !vm.plugin_contributions.code_generators.is_empty() {
                    ui.separator();
                    let generators: Vec<(usize, String)> = vm
                        .plugin_contributions
                        .code_generators
                        .iter()
                        .enumerate()
                        .map(|(i, g)| (i, g.name.clone()))
                        .collect();
                    for (idx, name) in generators {
                        if ui.button(name).clicked() {
                            vm.copy_flow_with_plugin_generator(flow_id, idx);
                            ui.close();
                        }
                    }
                }
            },
        );
    });
}

/// Underline tabs; WebSocket and Diff only appear when they have something to show.
fn show_tabs(ui: &mut Ui, vm: &mut AppViewModel, http: &HttpFlow, tokens: &DesignTokens) {
    // Reserve the baseline shape first so the selected tab's indicator paints above it.
    let baseline = ui.painter().add(egui::Shape::Noop);
    let row = ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(16.0, 0.0);
        for &tab in DetailTabId::ALL {
            // Plugin tabs come before the overview, which closes the row.
            if tab == DetailTabId::Overview {
                plugin_tabs(ui, vm, tokens);
            }
            let relevant = match tab {
                DetailTabId::WebSocket => http.websocket.is_some(),
                DetailTabId::Rules => !http.rule_trace.steps().is_empty(),
                DetailTabId::Diff => vm.diff_left.is_some(),
                _ => true,
            };
            if !relevant && vm.detail_tab != tab {
                continue;
            }
            let selected = vm.detail_tab == tab;
            if underline_tab(ui, selected, &vm.i18n.t(tab.label_key()), tokens).clicked() {
                vm.detail_tab = tab;
                if tab == DetailTabId::Diff {
                    vm.refresh_diff();
                }
            }
        }
    });
    let y = row.response.rect.bottom() - 1.0;
    ui.painter().set(
        baseline,
        egui::Shape::hline(
            ui.max_rect().x_range(),
            y,
            Stroke::new(1.0_f32, tokens.border),
        ),
    );
}

/// The tabs plugins add, labelled with their own titles.
fn plugin_tabs(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let titles: Vec<String> = vm
        .plugin_contributions
        .detail_tabs
        .iter()
        .map(|tab| tab.title.clone())
        .collect();
    for (index, title) in titles.iter().enumerate() {
        let Ok(id) = u16::try_from(index) else {
            break;
        };
        let tab = DetailTabId::Plugin(id);
        if underline_tab(ui, vm.detail_tab == tab, title, tokens).clicked() {
            vm.detail_tab = tab;
        }
    }
}

// ----- small layout helpers -------------------------------------------------------------

fn surface_frame(tokens: &DesignTokens) -> Frame {
    Frame::new()
        .fill(tokens.bg_surface)
        .stroke(Stroke::new(1.0_f32, tokens.border))
        .corner_radius(CornerRadius::same(tokens.radius_md as u8))
        .inner_margin(Margin::symmetric(12, 10))
}

/// Titled full-width card inside the inspector.
pub(crate) fn card(
    ui: &mut Ui,
    title: &str,
    tokens: &DesignTokens,
    add_contents: impl FnOnce(&mut Ui),
) {
    surface_frame(tokens).show(ui, |ui| {
        let width = ui.available_width();
        ui.with_layout(Layout::top_down(Align::Min), |ui| {
            ui.set_width(width);
            ui.label(RichText::new(title).strong().size(12.5));
            ui.add_space(8.0);
            add_contents(ui);
        });
    });
}

pub(crate) fn muted(ui: &mut Ui, text: &str, tokens: &DesignTokens) {
    ui.label(RichText::new(text).color(tokens.text_muted).size(12.5));
}

/// Height of the scrolling list of a connection's messages.
const MESSAGE_LIST_HEIGHT: f32 = 420.0;

/// A scrolling list of `count` single-line monospace rows, built by `row` for the visible
/// rows only.
pub(crate) fn virtual_lines(
    ui: &mut Ui,
    id: &str,
    count: usize,
    jump: Option<usize>,
    mut row: impl FnMut(usize) -> (String, egui::Color32),
) {
    let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
    let mut scroll = ScrollArea::vertical()
        .id_salt(id)
        .max_height(MESSAGE_LIST_HEIGHT)
        .auto_shrink([false, true]);
    if let Some(index) = jump {
        let stride = row_height + ui.spacing().item_spacing.y;
        scroll = scroll.vertical_scroll_offset(index.saturating_sub(1) as f32 * stride);
    }
    scroll.show_rows(ui, row_height, count, |ui, range| {
        for index in range {
            let (text, color) = row(index);
            let label = egui::Label::new(RichText::new(text).monospace().color(color));
            ui.add(label.truncate().selectable(true));
        }
    });
}

/// `text` on one line: line breaks become visible markers.
pub(crate) fn one_line(text: &str) -> String {
    text.replace("\r\n", "⏎").replace(['\n', '\r'], "⏎")
}

pub(crate) fn mono_wrapped(ui: &mut Ui, text: &str, color: egui::Color32) {
    let label = egui::Label::new(RichText::new(text).monospace().size(12.0).color(color));
    ui.add(label.wrap().selectable(true));
}

pub(crate) fn kv_row(ui: &mut Ui, key: &str, value: &str, tokens: &DesignTokens) {
    kv_row_colored(ui, key, value, tokens.text_muted, tokens);
}

/// Key/value row: fixed-width key column, wrapping value column; never overflows.
pub(crate) fn kv_row_colored(
    ui: &mut Ui,
    key: &str,
    value: &str,
    key_color: egui::Color32,
    tokens: &DesignTokens,
) {
    let key_width = (ui.available_width() * 0.36).clamp(72.0, 170.0);
    split_row(
        ui,
        key_width,
        10.0,
        18.0,
        Layout::top_down(Align::Min),
        |ui| {
            ui.add(
                egui::Label::new(RichText::new(key).monospace().size(12.0).color(key_color))
                    .wrap()
                    .selectable(true),
            );
        },
        |ui| mono_wrapped(ui, value, tokens.text_primary),
    );
    ui.add_space(3.0);
}

#[cfg(test)]
mod virtual_lines_tests {
    use super::*;

    #[test]
    fn only_visible_rows_are_built() {
        let ctx = egui::Context::default();
        let mut built = 0;
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                virtual_lines(ui, "test", 100_000, None, |index| {
                    built += 1;
                    (format!("row {index}"), egui::Color32::WHITE)
                });
            });
        });
        assert!(
            built > 0 && built < 200,
            "{built} rows built for a 100 000 row list"
        );
    }

    #[test]
    fn line_breaks_become_markers() {
        assert_eq!(one_line("a\r\nb\nc\rd"), "a⏎b⏎c⏎d");
    }
}
