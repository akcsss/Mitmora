//! Per-tab bodies of the flow detail inspector: overview, request/response (headers +
//! syntax-highlighted body or edit form), cookies, query, timeline, TLS, WebSocket and diff.

use egui::scroll_area::ScrollSource;
use egui::text::LayoutJob;
use egui::{
    Align, CornerRadius, FontId, Frame, Layout, Margin, RichText, ScrollArea, Stroke, TextEdit,
    TextFormat, Ui,
};
use mitmora_model::{Body, Headers, HttpFlow};
use mitmora_runtime::{ContentViewOutput, HttpPart};

use crate::extensions::DetailTabId;
use crate::model::state::format_headers_text;
use crate::model::{AppViewModel, PLUGIN_VIEW_PREFIX, format_duration, format_size};
use crate::theme::DesignTokens;
use crate::views::detail::{card, kv_row, kv_row_colored, muted};
use crate::views::widgets::{split_row, subtle_button};

pub(crate) fn show_http_detail(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    http: &HttpFlow,
    tokens: &DesignTokens,
) {
    match vm.detail_tab {
        DetailTabId::Overview => show_overview(ui, vm, http, tokens),
        DetailTabId::Request => show_message(ui, vm, http, false, tokens),
        DetailTabId::Response => show_message(ui, vm, http, true, tokens),
        DetailTabId::Cookies => show_cookies(ui, vm, http, tokens),
        DetailTabId::Query => show_query(ui, vm, http, tokens),
        DetailTabId::Timeline => show_timeline(ui, vm, http, tokens),
        DetailTabId::Tls => show_tls(ui, vm, http, tokens),
        DetailTabId::WebSocket => super::websocket::show(ui, vm, http, tokens),
        DetailTabId::Rules => crate::views::rules::show_trace(ui, vm, &http.rule_trace, tokens),
        DetailTabId::Diff => show_diff(ui, vm, tokens),
        DetailTabId::Plugin(tab) => {
            crate::views::plugin_detail::show_plugin_tab(ui, vm, usize::from(tab), tokens);
        }
    }
}

fn show_overview(ui: &mut Ui, vm: &mut AppViewModel, http: &HttpFlow, tokens: &DesignTokens) {
    let title = vm.i18n.t("detail-tab-overview");
    card(ui, &title, tokens, |ui| {
        kv_row(ui, &vm.i18n.t("ov-url"), &http.request.pretty_url(), tokens);
        let protocol = format!(
            "{} {}",
            http.request.method_str(),
            String::from_utf8_lossy(&http.request.http_version)
        );
        kv_row(ui, &vm.i18n.t("ov-protocol"), &protocol, tokens);
        let status = if let Some(resp) = &http.response {
            format!("{} {}", resp.status_code, resp.reason_str())
        } else if let Some(err) = &http.error {
            err.msg.clone()
        } else {
            vm.i18n.t("detail-pending")
        };
        kv_row(ui, &vm.i18n.t("ov-status"), status.trim(), tokens);
        if http.is_replay == Some(mitmora_model::Replay::Response) {
            kv_row(
                ui,
                &vm.i18n.t("ov-route"),
                &vm.i18n.t("mock-response"),
                tokens,
            );
        } else if let Some(via) = &http.server_conn.via {
            kv_row(ui, &vm.i18n.t("ov-route"), via, tokens);
        } else if http.server_conn.timestamp_tcp_setup.is_some() {
            kv_row(
                ui,
                &vm.i18n.t("ov-route"),
                &vm.i18n.t("route-direct"),
                tokens,
            );
        }
        let resp_size = http.response.as_ref().map_or(0, |r| r.body.size());
        let size = format!(
            "{} {} · {} {}",
            vm.i18n.t("detail-req-short"),
            format_size(http.request.body.size()),
            vm.i18n.t("detail-resp-short"),
            format_size(resp_size)
        );
        kv_row(ui, &vm.i18n.t("ov-size"), &size, tokens);
    });
    ui.add_space(10.0);

    let notes = vm.i18n.t("detail-notes");
    let mark_label = vm.i18n.t("detail-mark");
    let comment_label = vm.i18n.t("detail-comment");
    let mut changed = false;
    card(ui, &notes, tokens, |ui| {
        ui.label(
            RichText::new(mark_label)
                .color(tokens.text_muted)
                .size(12.0),
        );
        changed |= ui
            .add(TextEdit::singleline(&mut vm.draft.mark).desired_width(f32::INFINITY))
            .lost_focus();
        ui.add_space(6.0);
        ui.label(
            RichText::new(comment_label)
                .color(tokens.text_muted)
                .size(12.0),
        );
        changed |= ui
            .add(
                TextEdit::multiline(&mut vm.draft.comment)
                    .desired_rows(2)
                    .desired_width(f32::INFINITY),
            )
            .lost_focus();
    });
    if changed {
        vm.save_mark_and_comment();
    }
}

fn show_message(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    http: &HttpFlow,
    is_response: bool,
    tokens: &DesignTokens,
) {
    if vm.editing_selected || http.intercepted {
        super::editor::show(ui, vm, is_response, tokens);
        return;
    }
    let (headers, body) = if is_response {
        match &http.response {
            Some(resp) => (&resp.headers, &resp.body),
            None => {
                if let Some(err) = &http.error {
                    ui.label(RichText::new(&err.msg).color(tokens.error_fg).size(12.5));
                } else {
                    muted(ui, &vm.i18n.t("detail-no-response"), tokens);
                }
                return;
            }
        }
    } else {
        (&http.request.headers, &http.request.body)
    };

    let show_headers = ui
        .horizontal(|ui| {
            let show_headers = if is_response {
                &mut vm.show_response_headers
            } else {
                &mut vm.show_request_headers
            };
            ui.selectable_value(show_headers, false, vm.i18n.t("detail-body"));
            let title = format!("{} ({})", vm.i18n.t("detail-headers"), headers.len());
            ui.selectable_value(show_headers, true, title);
            let show_headers = *show_headers;
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.menu_button(egui_phosphor::regular::DOWNLOAD_SIMPLE, |ui| {
                    for (part, label) in [
                        (HttpPart::Stored, "payload-stored"),
                        (HttpPart::Decoded, "payload-decoded"),
                        (HttpPart::Message, "payload-message"),
                        (HttpPart::Exchange, "payload-exchange"),
                    ] {
                        if ui.button(vm.i18n.t(label)).clicked() {
                            vm.save_http_part(is_response, part);
                            ui.close();
                        }
                    }
                })
                .response
                .on_hover_text(vm.i18n.t("payload-save"));
                if show_headers {
                    let copy = ui.add_enabled_ui(!headers.is_empty(), |ui| {
                        subtle_button(ui, &vm.i18n.t("detail-copy-headers"), false, tokens)
                    });
                    if copy.inner.clicked() {
                        ui.ctx().copy_text(format_headers_text(headers));
                    }
                } else {
                    show_body_controls(ui, vm, headers, body, is_response, tokens);
                }
            });
            show_headers
        })
        .inner;
    ui.add_space(4.0);
    let jump = vm.detail_matches.row_to_reveal.take();
    if show_headers {
        ScrollArea::vertical()
            .id_salt(("message_headers", is_response))
            .scroll_source(ScrollSource::SCROLL_BAR | ScrollSource::MOUSE_WHEEL)
            .show(ui, |ui| show_message_headers(ui, vm, headers, jump, tokens));
    } else {
        let stream = if is_response {
            http.response.as_ref().is_some_and(|r| r.stream)
        } else {
            http.request.stream
        };
        if (body.len() as u64) < body.size() {
            ui.colored_label(
                tokens.warning_fg,
                vm.i18n.t_text(
                    "payload-prefix",
                    &[
                        ("kept", &format_size(body.len() as u64)),
                        ("total", &format_size(body.size())),
                    ],
                ),
            );
        }
        if stream
            || headers
                .get_str("content-type")
                .is_some_and(|t| t.starts_with("text/event-stream"))
        {
            let label = if http.error.is_some() {
                "payload-stream-error"
            } else if http.saved_in_progress {
                "payload-stream-snapshot"
            } else if http.live {
                "payload-stream"
            } else {
                "payload-stream-done"
            };
            muted(
                ui,
                &vm.i18n
                    .t_text(label, &[("kept", &format_size(body.len() as u64))]),
                tokens,
            );
        }
        show_body_preview(ui, vm, is_response, jump, tokens);
    }
}

fn show_message_headers(
    ui: &mut Ui,
    vm: &AppViewModel,
    headers: &Headers,
    jump: Option<usize>,
    tokens: &DesignTokens,
) {
    if headers.is_empty() {
        muted(ui, &vm.i18n.t("detail-none"), tokens);
    }
    for (index, (key, value)) in headers.iter().enumerate() {
        let row = ui.scope(|ui| {
            kv_row_colored(
                ui,
                &String::from_utf8_lossy(key),
                &String::from_utf8_lossy(value),
                tokens.tok_key,
                tokens,
            )
        });
        if jump == Some(index) {
            row.response.scroll_to_me(Some(Align::Center));
        }
    }
}

fn show_body_controls(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    headers: &Headers,
    body: &Body,
    is_response: bool,
    tokens: &DesignTokens,
) {
    let current_id = if is_response {
        vm.detail_cache.resp_view_id.clone()
    } else {
        vm.detail_cache.req_view_id.clone()
    };
    let mut chosen = current_id.clone();
    let auto = vm.i18n.t("detail-view-auto");
    let selected_text = if chosen == "auto" {
        auto.clone()
    } else {
        vm.plugin_contributions
            .content_view(&chosen)
            .map_or_else(|| chosen.clone(), |view| view.name.clone())
    };
    egui::ComboBox::from_id_salt(if is_response {
        "resp_view_combo"
    } else {
        "req_view_combo"
    })
    .selected_text(selected_text)
    .show_ui(ui, |ui| {
        ui.selectable_value(&mut chosen, "auto".into(), auto);
        for info in &vm.content_views {
            ui.selectable_value(&mut chosen, info.id.clone(), &info.name);
        }
        for view in &vm.plugin_contributions.content_views {
            let name = format!("{} {}", egui_phosphor::regular::PUZZLE_PIECE, view.name);
            ui.selectable_value(&mut chosen, view.key.clone(), name);
        }
    });
    let copy = ui.add_enabled_ui(!body.is_empty() && !vm.detail_jobs.copy_pending(), |ui| {
        subtle_button(ui, &vm.i18n.t("detail-copy-body"), false, tokens)
    });
    if copy.inner.clicked() {
        vm.copy_http_body(headers, body);
    }
    if chosen != current_id {
        vm.set_content_view(is_response, chosen);
    }
}

const PREVIEW_LINES: usize = 2_000;

fn show_body_preview(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    is_response: bool,
    jump: Option<usize>,
    tokens: &DesignTokens,
) {
    let rendered = if is_response {
        vm.detail_cache.resp_rendered.as_ref()
    } else {
        vm.detail_cache.req_rendered.as_ref()
    };
    let loading = rendered.is_none()
        && vm.selected_flow.is_some_and(|flow| {
            vm.plugin_tasks.rendering_any(is_response, flow) || vm.detail_jobs.rendering(flow)
        });
    match rendered {
        _ if loading => {
            ui.add_space(4.0);
            muted(ui, &vm.i18n.t("plugin-tab-loading"), tokens);
        }
        Some((used_id, view))
            if view.lines.is_empty() && used_id.starts_with(PLUGIN_VIEW_PREFIX) =>
        {
            // A plugin view that failed reports why in its description.
            ui.add_space(4.0);
            muted(ui, &view.description, tokens);
        }
        Some((used_id, _)) if used_id == "image" && super::images::detail(ui, vm, is_response) => {}
        Some((_, view)) if !view.source_rows.is_empty() => {
            let offset = jump.and_then(|_| vm.detail_matches.current().map(|hit| hit.offset));
            super::json_tree::show(
                ui,
                view,
                &mut vm.json_trees[usize::from(is_response)],
                offset,
                is_response,
                &vm.i18n,
                tokens,
            );
        }
        Some((used_id, view)) if !view.lines.is_empty() => {
            if used_id.starts_with(PLUGIN_VIEW_PREFIX) && !view.description.is_empty() {
                muted(ui, &view.description, tokens);
            }
            let raw = used_id == "raw";
            if !raw && view.lines.len() > PREVIEW_LINES {
                muted(
                    ui,
                    &vm.i18n
                        .t_with("detail-preview-limit", &[("count", PREVIEW_LINES as i64)]),
                    tokens,
                );
            }
            let offset = jump.and_then(|_| vm.detail_matches.current().map(|hit| hit.offset));
            code_frame(ui, is_response, used_id, view, jump, offset, tokens);
        }
        _ => {
            ui.add_space(4.0);
            muted(ui, &vm.i18n.t("detail-body-empty"), tokens);
        }
    }
}

fn code_frame(
    ui: &mut Ui,
    is_response: bool,
    used_id: &str,
    view: &ContentViewOutput,
    jump: Option<usize>,
    jump_offset: Option<usize>,
    tokens: &DesignTokens,
) {
    let width = ui.available_width();
    let frame = Frame::new()
        .fill(tokens.bg_canvas)
        .stroke(Stroke::new(1.0_f32, tokens.border))
        .corner_radius(CornerRadius::same(tokens.radius_sm as u8))
        .inner_margin(Margin::same(8));
    frame.show(ui, |ui| {
        ui.set_width((width - frame.total_margin().sum().x).max(0.0));
        let mut scroll = ScrollArea::both()
            .id_salt(if is_response {
                "resp_body_code"
            } else {
                "req_body_code"
            })
            .scroll_source(ScrollSource::SCROLL_BAR | ScrollSource::MOUSE_WHEEL)
            .auto_shrink([false, true]);
        let height = ui.fonts_mut(|fonts| fonts.row_height(&FontId::monospace(tokens.font_mono)));
        if used_id == "raw" {
            // Raw rows map exactly to decoded source lines. Render the viewport only,
            // so a match beyond the formatted preview limit remains reachable.
            ui.spacing_mut().item_spacing.y = 0.0;
            if let Some(index) = jump {
                scroll = scroll.vertical_scroll_offset(index.saturating_sub(2) as f32 * height);
            }
            scroll.show_rows(ui, height, view.lines.len(), |ui, range| {
                show_highlighted_view(ui, view, range, tokens);
            });
        } else {
            let visible_lines = view.lines.len().min(PREVIEW_LINES);
            let target_row = if used_id == "hex" {
                jump_offset.map(|off| off / 16)
            } else {
                jump
            };
            if let Some(row) = target_row
                && visible_lines > 0
            {
                let clamped = row.min(visible_lines.saturating_sub(1));
                scroll = scroll.vertical_scroll_offset(clamped.saturating_sub(2) as f32 * height);
            }
            let range = 0..visible_lines;
            scroll.show(ui, |ui| show_highlighted_view(ui, view, range, tokens));
        }
    });
}

pub(super) fn show_highlighted_view(
    ui: &mut Ui,
    view: &ContentViewOutput,
    range: std::ops::Range<usize>,
    tokens: &DesignTokens,
) {
    let mut job = LayoutJob::default();
    let font = FontId::monospace(tokens.font_mono);
    for (idx, line) in view.lines[range].iter().enumerate() {
        if idx > 0 {
            job.append(
                "\n",
                0.0,
                TextFormat::simple(font.clone(), tokens.text_primary),
            );
        }
        for span in &line.spans {
            job.append(
                &span.text,
                0.0,
                TextFormat::simple(font.clone(), tokens.token_color(span.kind)),
            );
        }
    }
    job.wrap.max_width = f32::INFINITY;
    ui.add(
        egui::Label::new(job)
            .wrap_mode(egui::TextWrapMode::Extend)
            .selectable(true),
    );
}

fn show_cookies(ui: &mut Ui, vm: &AppViewModel, http: &HttpFlow, tokens: &DesignTokens) {
    if http.request.headers.contains("cookie")
        && subtle_button(ui, &vm.i18n.t("cookie-copy"), false, tokens).clicked()
    {
        ui.ctx()
            .copy_text(crate::model::payload::cookie_header(&http.request.headers));
    }
    let req_cookies = http.request.cookies();
    kv_card(ui, vm, &vm.i18n.t("cookies-request"), &req_cookies, tokens);
    if let Some(resp) = &http.response {
        ui.add_space(10.0);
        let resp_cookies: Vec<_> = resp
            .set_cookies()
            .into_iter()
            .map(|cookie| (cookie.name, cookie.value))
            .collect();
        kv_card(
            ui,
            vm,
            &vm.i18n.t("cookies-response"),
            &resp_cookies,
            tokens,
        );
    }
}

fn show_query(ui: &mut Ui, vm: &AppViewModel, http: &HttpFlow, tokens: &DesignTokens) {
    let params = http.request.query();
    kv_card(ui, vm, &vm.i18n.t("detail-tab-query"), &params, tokens);
}

fn kv_card(
    ui: &mut Ui,
    vm: &AppViewModel,
    title: &str,
    items: &[(String, String)],
    tokens: &DesignTokens,
) {
    card(ui, title, tokens, |ui| {
        if items.is_empty() {
            muted(ui, &vm.i18n.t("detail-none"), tokens);
        }
        for (key, value) in items {
            kv_row_colored(ui, key, value, tokens.tok_key, tokens);
        }
    });
}

fn show_timeline(ui: &mut Ui, vm: &AppViewModel, http: &HttpFlow, tokens: &DesignTokens) {
    let ms = |a: Option<f64>, b: Option<f64>| match (a, b) {
        (Some(s), Some(e)) if e >= s => Some(((e - s) * 1000.0) as u64),
        _ => None,
    };
    let server = &http.server_conn;
    let tls_done = server.tls.as_ref().and_then(|t| t.timestamp_tls_setup);
    let response = http.response.as_ref();
    let rows = [
        (
            "timeline-connect",
            ms(server.timestamp_start, server.timestamp_tcp_setup),
        ),
        ("timeline-tls", ms(server.timestamp_tcp_setup, tls_done)),
        (
            "timeline-wait",
            ms(
                http.request.timestamp_end,
                response.and_then(|r| r.timestamp_start),
            ),
        ),
        (
            "timeline-total",
            ms(
                http.request.timestamp_start,
                response.and_then(|r| r.timestamp_end),
            ),
        ),
    ];
    let total = rows[3].1.unwrap_or(0).max(1) as f32;
    let title = vm.i18n.t("detail-tab-timeline");
    card(ui, &title, tokens, |ui| {
        for (key, value) in rows {
            split_row(
                ui,
                (ui.available_width() * 0.4).min(150.0),
                12.0,
                22.0,
                Layout::left_to_right(Align::Center),
                |ui| muted(ui, &vm.i18n.t(key), tokens),
                |ui| {
                    let fraction = value.map_or(0.0, |v| (v as f32 / total).clamp(0.0, 1.0));
                    let bar_w = (ui.available_width() - 70.0).max(20.0);
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(bar_w, 6.0), egui::Sense::hover());
                    ui.painter()
                        .rect_filled(rect, CornerRadius::same(3), tokens.bg_elevated);
                    let mut filled = rect;
                    filled.set_width((rect.width() * fraction).max(2.0));
                    ui.painter()
                        .rect_filled(filled, CornerRadius::same(3), tokens.accent);
                    ui.label(
                        RichText::new(format_duration(value))
                            .monospace()
                            .size(12.0)
                            .color(tokens.text_primary),
                    );
                },
            );
        }
    });
}

fn show_tls(ui: &mut Ui, vm: &AppViewModel, http: &HttpFlow, tokens: &DesignTokens) {
    let t = |key: &str| vm.i18n.t(key);
    let opt = |v: Option<String>| v.unwrap_or_else(|| "—".to_owned());
    card(ui, &t("tls-client"), tokens, |ui| {
        kv_row(
            ui,
            &t("tls-peer"),
            &http.client_conn.peername.to_string(),
            tokens,
        );
        if let Some(tls) = &http.client_conn.tls {
            kv_row(ui, &t("tls-sni"), &opt(tls.sni.clone()), tokens);
            kv_row(ui, &t("tls-version"), &opt(tls.tls_version.clone()), tokens);
            kv_row(ui, &t("tls-cipher"), &opt(tls.cipher.clone()), tokens);
            let alpn = tls
                .alpn
                .as_deref()
                .map(|a| String::from_utf8_lossy(a).into_owned());
            kv_row(ui, &t("tls-alpn"), &opt(alpn), tokens);
            if !tls.cipher_list.is_empty() {
                let ciphers = format!(
                    "({}) {}",
                    tls.cipher_list.len(),
                    tls.cipher_list
                        .iter()
                        .take(6)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                kv_row(ui, &t("tls-client-ciphers"), &ciphers, tokens);
            }
        }
    });
    ui.add_space(10.0);
    card(ui, &t("tls-server"), tokens, |ui| {
        if let Some((host, port)) = &http.server_conn.address {
            kv_row(ui, &t("tls-address"), &format!("{host}:{port}"), tokens);
        }
        if let Some(peer) = http.server_conn.peername {
            kv_row(ui, &t("tls-resolved"), &peer.to_string(), tokens);
        }
        if let Some(tls) = &http.server_conn.tls {
            kv_row(ui, &t("tls-sni"), &opt(tls.sni.clone()), tokens);
            kv_row(ui, &t("tls-version"), &opt(tls.tls_version.clone()), tokens);
            kv_row(ui, &t("tls-cipher"), &opt(tls.cipher.clone()), tokens);
        } else if let Some(err) = &http.error {
            ui.label(RichText::new(&err.msg).color(tokens.error_fg).size(12.5));
        } else {
            muted(ui, &t("tls-plaintext"), tokens);
        }
    });
}

fn show_diff(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let mut clear_baseline = false;
    if let Some(diff) = &vm.diff_result {
        let describe = |id: &str| -> String {
            if let Ok(parsed) = id.parse::<mitmora_model::FlowId>()
                && let Some(row) = vm.rows.iter().find(|r| r.id == parsed)
            {
                return format!("#{} {} {}{}", row.index, row.method, row.host, row.path);
            }
            id.to_owned()
        };
        let title = vm.i18n.t("detail-tab-diff");
        card(ui, &title, tokens, |ui| {
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if subtle_button(ui, &vm.i18n.t("diff-clear"), false, tokens).clicked() {
                        clear_baseline = true;
                    }
                });
            });
            kv_row(
                ui,
                &vm.i18n.t("diff-left"),
                &describe(&diff.left_id),
                tokens,
            );
            kv_row(
                ui,
                &vm.i18n.t("diff-right"),
                &describe(&diff.right_id),
                tokens,
            );
            super::diff::show(ui, vm, diff, tokens);
        });
    } else {
        if vm.diff_left.is_some()
            && subtle_button(ui, &vm.i18n.t("diff-clear"), false, tokens).clicked()
        {
            clear_baseline = true;
        }
        muted(ui, &vm.i18n.t("diff-hint"), tokens);
    }
    if clear_baseline {
        vm.clear_diff_baseline();
    }
}
