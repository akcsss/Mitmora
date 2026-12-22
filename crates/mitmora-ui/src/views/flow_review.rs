//! A single confirmation surface for toolbar, shortcut and context-menu actions.

use egui::{Context, Ui};

use crate::model::review::{ExportTarget, FlowReview, ReviewSummary};
use crate::model::{AppViewModel, format_size};
use crate::theme::DesignTokens;
use crate::views::dialog;
use crate::views::widgets::{danger_button, primary_button, subtle_button};
use mitmora_runtime::BatchFormat;

pub(crate) fn show(ctx: &Context, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let Some(review) = vm.review_summary() else {
        return;
    };
    let response = dialog::dialog(ctx, "flow-review", 420.0, tokens, |ui| {
        let t = &vm.i18n;
        match review {
            ReviewSummary::Clear {
                total,
                hidden,
                intercepted,
            } => {
                let title = t.t_with("flows-clear-title", &[("count", total as i64)]);
                dialog::title(ui, &title, tokens);
                if hidden > 0 {
                    let hidden = t.t_with("flows-clear-hidden", &[("count", hidden as i64)]);
                    dialog::note(ui, hidden, tokens);
                }
                if intercepted > 0 {
                    ui.colored_label(
                        tokens.error_fg,
                        t.t_with("flows-clear-intercepted", &[("count", intercepted as i64)]),
                    );
                }
                dialog::note(ui, t.t("flows-clear-warning"), tokens);
            }
            ReviewSummary::Export(stats) => {
                let plugin_exporters = vm.plugin_contributions.exporters.clone();
                let Some(FlowReview::Export(batch, target)) = &mut vm.flow_review else {
                    return None;
                };
                let count = match target {
                    ExportTarget::Builtin(format) => batch.count(*format),
                    ExportTarget::Plugin(_) => batch.count(BatchFormat::Mitm),
                };
                let title = t.t_with("har-review-title", &[("count", count as i64)]);
                dialog::title(ui, &title, tokens);
                ui.horizontal_wrapped(|ui| {
                    for (choice, name) in [
                        (BatchFormat::Har, "HAR"),
                        (BatchFormat::Mitm, "mitmproxy"),
                        (BatchFormat::Http, "HTTP"),
                        (BatchFormat::Curl, "cURL"),
                    ] {
                        ui.selectable_value(target, ExportTarget::Builtin(choice), name);
                    }
                    for exporter in plugin_exporters {
                        let label = exporter.name.clone();
                        ui.selectable_value(target, ExportTarget::Plugin(exporter), label);
                    }
                });
                ui.add_space(tokens.spacing_sm);
                let estimate = t.t_text(
                    "export-estimate",
                    &[
                        ("request", &format_size(batch.request_bytes)),
                        ("response", &format_size(batch.response_bytes)),
                    ],
                );
                dialog::note(ui, estimate, tokens);
                let summary = match target {
                    ExportTarget::Builtin(BatchFormat::Mitm) | ExportTarget::Plugin(_) => {
                        t.t_with("export-native", &[("count", stats.excluded as i64)])
                    }
                    ExportTarget::Builtin(_) => t.t_with(
                        "har-review-summary",
                        &[
                            ("truncated", stats.truncated as i64),
                            ("incomplete", stats.incomplete as i64),
                            ("excluded", stats.excluded as i64),
                        ],
                    ),
                };
                dialog::note(ui, summary, tokens);
                if stats.truncated > 0 {
                    ui.colored_label(tokens.warning_fg, t.t("har-review-truncated"));
                }
                if stats.incomplete > 0 {
                    dialog::note(ui, t.t("har-review-incomplete"), tokens);
                }
            }
        }
        dialog::actions(ui, tokens, |ui| {
            if confirm_button(ui, vm, review, tokens) {
                Some(true)
            } else if subtle_button(ui, &t.t("plugin-cancel"), false, tokens).clicked() {
                Some(false)
            } else {
                None
            }
        })
    });
    match response.inner {
        Some(true) => vm.confirm_flow_review(),
        Some(false) => vm.cancel_flow_review(),
        None if response.should_close() => vm.cancel_flow_review(),
        None => {}
    }
}

fn confirm_button(
    ui: &mut Ui,
    vm: &AppViewModel,
    review: ReviewSummary,
    tokens: &DesignTokens,
) -> bool {
    match review {
        ReviewSummary::Clear { .. } => {
            danger_button(ui, &vm.i18n.t("flows-confirm-clear"), tokens).clicked()
        }
        ReviewSummary::Export(_) => {
            let can_save = match &vm.flow_review {
                Some(FlowReview::Export(batch, ExportTarget::Builtin(format))) => {
                    batch.count(*format) > 0
                }
                Some(FlowReview::Export(batch, ExportTarget::Plugin(_))) => {
                    batch.count(BatchFormat::Mitm) > 0
                }
                _ => false,
            };
            ui.add_enabled_ui(can_save, |ui| {
                primary_button(ui, &vm.i18n.t("har-review-save"), tokens)
            })
            .inner
            .clicked()
        }
    }
}
