//! Client-side checks on the capture page, separate from desktop certificate trust.

use std::time::Duration;

use egui::{ComboBox, Context, Id, Modal, ScrollArea, Ui};
use mitmora_model::FlowId;
use mitmora_runtime::{
    ConnectionOutcome, ConnectionReport, DeviceReport, FlowService, ONBOARDING_PLUGIN_ID,
};

use crate::model::capture::DeviceSelection;
use crate::model::{ActivePage, AppViewModel};
use crate::theme::DesignTokens;
use crate::views::detail::kv_row;
use crate::views::widgets::{row_divider, subtle_button, two_col_row};

pub(crate) fn show(ctx: &Context, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let Some(mut selection) = vm.capture.diagnostics.take() else {
        return;
    };
    // A pass-through decision does not generate a flow-table event.
    ctx.request_repaint_after(Duration::from_secs(1));
    let reports = vm.runtime().device_reports();
    let mut open = None;
    let modal = Modal::new(Id::new("device-diagnostics")).show(ctx, |ui| {
        ui.set_width((ctx.content_rect().width() - 64.0).clamp(240.0, 470.0));
        let t = &vm.i18n;
        let close = two_col_row(
            ui,
            84.0,
            |ui| {
                ui.heading(t.t("diagnostics-title"));
            },
            |ui| subtle_button(ui, &t.t("toast-close"), false, tokens).clicked(),
        );
        ui.add_space(tokens.spacing_md);
        ScrollArea::vertical()
            .max_height((ctx.content_rect().height() - 128.0).max(100.0))
            .auto_shrink([false, true])
            .show(ui, |ui| {
                let Some(first) = reports.first() else {
                    ui.label(t.t("diagnostics-empty"));
                    test_link(ui, vm, tokens);
                    return;
                };
                let mut source = selection.source.unwrap_or(first.source);
                ui.horizontal_wrapped(|ui| {
                    ui.label(t.t("diagnostics-source"));
                    ComboBox::from_id_salt("source")
                        .selected_text(source.to_string())
                        .show_ui(ui, |ui| {
                            for report in &reports {
                                ui.selectable_value(
                                    &mut source,
                                    report.source,
                                    report.source.to_string(),
                                );
                            }
                        });
                });
                if selection.source != Some(source) {
                    selection.source = Some(source);
                    selection.target = None;
                }
                let Some(report) = reports.iter().find(|report| report.source == source) else {
                    ui.label(t.t("diagnostics-empty"));
                    test_link(ui, vm, tokens);
                    return;
                };
                kv_row(
                    ui,
                    &t.t("diagnostics-proxy"),
                    &t.t("diagnostics-reached"),
                    tokens,
                );
                let probe = report.probe.as_ref().map(|item| &item.outcome);
                status(ui, vm, "diagnostics-probe", probe, tokens);
                if !matches!(probe, Some(ConnectionOutcome::Https)) {
                    test_link(ui, vm, tokens);
                }
                row_divider(ui, tokens);
                open = target(ui, vm, &mut selection, report, tokens);
            });
        close
    });
    if let Some(id) = open {
        vm.set_active_page(ActivePage::Flows);
        vm.reveal_flow(id);
    } else if !modal.inner && !modal.should_close() {
        vm.capture.diagnostics = Some(selection);
    }
}

fn test_link(ui: &mut Ui, vm: &AppViewModel, tokens: &DesignTokens) {
    if vm.runtime().is_plugin_active(ONBOARDING_PLUGIN_ID) {
        ui.label(
            vm.i18n
                .t_text("diagnostics-try", &[("url", &vm.system.onboarding_url)]),
        );
    } else {
        ui.colored_label(tokens.warning_fg, vm.i18n.t("diagnostics-disabled"));
    }
}

fn target(
    ui: &mut Ui,
    vm: &AppViewModel,
    selection: &mut DeviceSelection,
    report: &DeviceReport,
    tokens: &DesignTokens,
) -> Option<FlowId> {
    let t = &vm.i18n;
    if report.targets.is_empty() {
        ui.label(t.t("diagnostics-no-target"));
        return None;
    }
    let mut index = selection
        .target
        .as_ref()
        .and_then(|(host, port)| {
            report
                .targets
                .iter()
                .position(|item| item.host == *host && item.port == *port)
        })
        .unwrap_or(0);
    let address =
        |item: &ConnectionReport| mitmora_model::authority::host_port(b"", &item.host, item.port);
    ui.label(t.t("diagnostics-target"));
    ComboBox::from_id_salt("target")
        .width(ui.available_width())
        .truncate()
        .selected_text(address(&report.targets[index]))
        .show_ui(ui, |ui| {
            ui.set_max_width(ui.available_width());
            for (i, item) in report.targets.iter().enumerate() {
                ui.selectable_value(&mut index, i, address(item));
            }
        });
    let item = &report.targets[index];
    selection.target = Some((item.host.clone(), item.port));
    ui.add_space(tokens.spacing_sm);
    status(
        ui,
        vm,
        "diagnostics-connection",
        Some(&item.outcome),
        tokens,
    );
    let id = item.flow?;
    let stored = vm.runtime().get(id).is_some();
    let state = match vm.listed_flow_visible(id) {
        _ if !stored => "diagnostics-expired",
        Some(true) => "diagnostics-visible",
        Some(false) => "diagnostics-filtered",
        None if vm.capture_paused => "diagnostics-paused",
        None => "diagnostics-unknown",
    };
    kv_row(ui, &t.t("diagnostics-list"), &t.t(state), tokens);
    (stored && ui.link(t.t("diagnostics-open")).clicked()).then_some(id)
}

fn status(
    ui: &mut Ui,
    vm: &AppViewModel,
    label: &str,
    outcome: Option<&ConnectionOutcome>,
    tokens: &DesignTokens,
) {
    use ConnectionOutcome as Outcome;
    let t = &vm.i18n;
    let key = match outcome {
        Some(Outcome::Https) => "diagnostics-https",
        Some(Outcome::Http) => "diagnostics-http",
        Some(Outcome::PassedThrough) => "diagnostics-pass",
        Some(Outcome::Excluded) => "diagnostics-excluded",
        Some(Outcome::ClientTlsFailed(_)) => "diagnostics-client-failed",
        Some(Outcome::UpstreamFailed(_)) => "diagnostics-server-failed",
        Some(Outcome::RequestFailed) => "diagnostics-request-failed",
        None | Some(Outcome::Requested) => "diagnostics-unknown",
    };
    kv_row(ui, &t.t(label), &t.t(key), tokens);
    if let Some(Outcome::ClientTlsFailed(message) | Outcome::UpstreamFailed(message)) = outcome {
        ui.colored_label(tokens.error_fg, message);
    }
}
