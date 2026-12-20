//! Shared request and response changes for pinned comparisons and simulated rules.

use egui::Ui;
use mitmora_runtime::FlowDiff;

use crate::{model::AppViewModel, theme::DesignTokens};

use super::detail::{kv_row, mono_wrapped, virtual_lines};

pub(super) fn show(ui: &mut Ui, vm: &AppViewModel, diff: &FlowDiff, tokens: &DesignTokens) {
    let none = vm.i18n.t("diff-none");
    if let Some((left, right)) = &diff.method {
        kv_row(
            ui,
            &vm.i18n.t("edit-method"),
            &format!("{left} → {right}"),
            tokens,
        );
    }
    if let Some((left, right)) = &diff.url {
        mono_wrapped(ui, &format!("- {left}"), tokens.error_fg);
        mono_wrapped(ui, &format!("+ {right}"), tokens.status_2xx);
    }
    if let Some((left, right)) = diff.status_code {
        let show = |code: Option<u16>| code.map_or_else(|| none.clone(), |c| c.to_string());
        kv_row(
            ui,
            &vm.i18n.t("ov-status"),
            &format!("{} → {}", show(left), show(right)),
            tokens,
        );
    }
    for (header_key, headers, body_key, lines) in [
        (
            "diff-req-headers",
            &diff.request_headers,
            "diff-req-body",
            &diff.request_body_diff,
        ),
        (
            "diff-resp-headers",
            &diff.response_headers,
            "diff-resp-body",
            &diff.response_body_diff,
        ),
    ] {
        if !headers.is_empty() {
            ui.add_space(6.0);
            ui.strong(vm.i18n.t(header_key));
            let values = |v: &[String]| {
                if v.is_empty() {
                    none.clone()
                } else {
                    v.join(", ")
                }
            };
            for h in headers {
                let text = format!("{}: {} → {}", h.name, values(&h.left), values(&h.right));
                mono_wrapped(ui, &text, tokens.text_primary);
            }
        }
        if !lines.is_empty() {
            ui.add_space(6.0);
            ui.strong(vm.i18n.t(body_key));
            virtual_lines(ui, body_key, lines.len(), None, |index| {
                let line = &lines[index];
                let color = if line.starts_with('-') {
                    tokens.error_fg
                } else {
                    tokens.status_2xx
                };
                (line.clone(), color)
            });
        }
    }
}
