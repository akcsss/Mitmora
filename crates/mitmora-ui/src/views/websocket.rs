//! Virtualized WebSocket message list and complete payload viewer.

use std::fmt::Write as _;

use egui::{RichText, ScrollArea, TextEdit, Ui};
use mitmora_model::{HttpFlow, WebSocketMessage};

use crate::model::{AppViewModel, clock::file_stamp, format_size};
use crate::theme::DesignTokens;

pub(super) fn show(ui: &mut Ui, vm: &mut AppViewModel, http: &HttpFlow, tokens: &DesignTokens) {
    let Some(ws) = &http.websocket else {
        super::detail::muted(ui, &vm.i18n.t("ws-none"), tokens);
        return;
    };
    let active = http.live && ws.timestamp_end.is_none();
    let t = &vm.i18n;
    let state = &mut vm.messages;
    ui.horizontal_wrapped(|ui| {
        ui.strong(t.t(if active { "ws-active" } else { "ws-history" }));
        ui.label(t.t_with("flow-msg-count", &[("count", ws.messages.len() as i64)]));
        let omitted = ws.messages.omitted();
        if omitted.messages > 0 {
            ui.colored_label(
                tokens.warning_fg,
                format!(
                    "{} {} · {}",
                    t.t("ws-omitted"),
                    omitted.messages,
                    format_size(omitted.bytes)
                ),
            );
        }
        if let Some(code) = ws.close_code {
            ui.label(format!(
                "{code} {}",
                ws.close_reason.as_deref().unwrap_or_default()
            ));
        }
    });
    let changed = ui
        .horizontal_wrapped(|ui| {
            let mut changed = false;
            for (value, key) in [
                (None, "quick-all"),
                (Some(true), "ws-client"),
                (Some(false), "ws-server"),
            ] {
                changed |= ui
                    .selectable_value(&mut state.direction, value, t.t(key))
                    .changed();
            }
            changed |= ui
                .add(
                    TextEdit::singleline(&mut state.query)
                        .hint_text(t.t("ws-find"))
                        .desired_width(145.0),
                )
                .changed();
            changed
        })
        .inner;
    let jump = vm.detail_matches.row_to_reveal.take();
    state.refresh(ws, changed, jump);
    let height = ui.text_style_height(&egui::TextStyle::Monospace) + 4.0;
    let mut list = ScrollArea::vertical()
        .id_salt(("ws-list", http.id))
        .max_height(188.0);
    if let Some(index) = jump {
        list = list.vertical_scroll_offset(
            index.saturating_sub(1) as f32 * (height + ui.spacing().item_spacing.y),
        );
    }
    let mut clicked = None;
    list.show_rows(ui, height, state.visible.len(), |ui, range| {
        for &index in &state.visible[range] {
            let Some(msg) = ws.messages.get(index) else {
                continue;
            };
            let (dir, color) = if msg.from_client {
                ("→", tokens.accent)
            } else {
                ("←", tokens.status_2xx)
            };
            let label = format!(
                "#{} {dir} {} · {} · {}",
                index + 1,
                msg.kind.name(),
                format_size(msg.content.len() as u64),
                preview(msg)
            );
            let button = egui::Button::selectable(
                state.selected == Some(index),
                RichText::new(label).monospace().color(color),
            )
            .truncate();
            if ui
                .add_sized([ui.available_width(), height], button)
                .clicked()
            {
                clicked = Some(index);
            }
        }
    });
    if clicked.is_some() {
        state.select(ws, clicked);
    }
    let Some(index) = state.selected else { return };
    let Some(msg) = ws.messages.get(index) else {
        return;
    };
    ui.separator();
    let text = crate::model::websocket::readable(msg);
    let save = ui
        .horizontal_wrapped(|ui| {
            ui.strong(format!(
                "#{} · {}",
                index + 1,
                t.t(if msg.from_client {
                    "ws-client"
                } else {
                    "ws-server"
                })
            ));
            if text.is_some() && ui.toggle_value(&mut state.hex, "Hex").changed() {
                state.index(msg);
            }
            ui.button(t.t("ws-save")).clicked()
        })
        .inner;
    let count = if state.hex {
        msg.content.len().div_ceil(16)
    } else {
        state.lines.len()
    };
    let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
    ScrollArea::both()
        .id_salt(("ws-payload", http.id, index, state.hex))
        .max_height(440.0)
        .show_rows(ui, row_height, count, |ui, range| {
            for i in range {
                let line = if state.hex {
                    format!(
                        "{:08x}  {}",
                        i * 16,
                        hex_line(&msg.content[i * 16..((i + 1) * 16).min(msg.content.len())])
                    )
                } else {
                    text.and_then(|s| s.get(state.lines[i].clone()))
                        .unwrap_or_default()
                        .trim_end_matches(['\n', '\r'])
                        .to_owned()
                };
                ui.add(
                    egui::Label::new(RichText::new(line).monospace())
                        .extend()
                        .selectable(true),
                );
            }
        });
    if save {
        let ext = if msg.is_text() { "txt" } else { "bin" };
        vm.save_bytes(
            format!("ws-{}-{}.{ext}", file_stamp(msg.timestamp), index + 1),
            msg.content.clone(),
        );
    }
}

fn preview(msg: &WebSocketMessage) -> String {
    let sample = &msg.content[..msg.content.len().min(128)];
    let text = match std::str::from_utf8(sample) {
        Ok(s) => Some(s),
        Err(err) if err.error_len().is_none() => {
            std::str::from_utf8(&sample[..err.valid_up_to()]).ok()
        }
        Err(_) => None,
    };
    if let Some(s) = text
        && !s
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
    {
        return super::detail::one_line(s);
    }
    hex_line(&sample[..sample.len().min(16)])
}

fn hex_line(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for b in bytes {
        let _ = write!(s, "{b:02x} ");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use mitmora_model::MessageKind;

    #[test]
    fn preview_handles_multibyte_utf8_across_sample_boundary_and_control_bytes() {
        let long_cjk = "中".repeat(60);
        let msg = WebSocketMessage::new(MessageKind::Text, true, long_cjk.into(), 1.0);
        assert_eq!(preview(&msg), "中".repeat(42));

        let control = WebSocketMessage::new(
            MessageKind::Binary,
            false,
            b"hi\x00!".as_slice().into(),
            1.0,
        );
        assert_eq!(preview(&control), "68 69 00 21 ");
    }
}
