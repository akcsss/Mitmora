//! Notices that must be seen: toasts floating over the window for the results of actions, and
//! the toolbar badge of client TLS handshake failures (FR-TLS-006).

use std::time::Instant;

use egui::{Align2, Frame, Margin, RichText, ScrollArea, Ui};
use egui_phosphor::regular as icons;
use mitmora_runtime::TlsFailureRecord;

use crate::model::{AppViewModel, ToastLevel};
use crate::theme::DesignTokens;
use crate::views::widgets::{CONTROL_HEIGHT, subtle_button};

/// Width of a toast.
const TOAST_WIDTH: f32 = 360.0;
/// Gap between the toasts and the window's bottom-right corner (above the status bar, so
/// toasts never obscure the top toolbar or filter tabs).
const TOAST_OFFSET: egui::Vec2 = egui::vec2(-16.0, -40.0);
/// Height of the TLS failure list before it scrolls.
const TLS_LIST_HEIGHT: f32 = 260.0;
/// Width of the TLS failure list.
const TLS_POPUP_WIDTH: f32 = 460.0;

/// Draws the toasts in the top-right corner, newest at the bottom, and schedules the repaint
/// that removes the next one to expire.
pub(crate) fn show_toasts(ctx: &egui::Context, vm: &mut AppViewModel, tokens: &DesignTokens) {
    if let Some(next) = vm.toasts.expire(Instant::now()) {
        ctx.request_repaint_after(next);
    }
    if vm.toasts.items().is_empty() {
        return;
    }
    let close_label = vm.i18n.t("toast-close");
    let mut closed = None;
    egui::Area::new(egui::Id::new("mitmora_toasts"))
        .anchor(Align2::RIGHT_BOTTOM, TOAST_OFFSET)
        .order(egui::Order::Foreground)
        .interactable(true)
        .show(ctx, |ui| {
            ui.set_width(TOAST_WIDTH);
            for toast in vm.toasts.items() {
                let (icon, fg, fill) = match toast.level {
                    ToastLevel::Info => (icons::CHECK_CIRCLE, tokens.status_2xx, tokens.bg_surface),
                    ToastLevel::Notice => (icons::INFO, tokens.accent, tokens.bg_surface),
                    ToastLevel::Error => (icons::WARNING_CIRCLE, tokens.error_fg, tokens.error_bg),
                };
                Frame::new()
                    .fill(fill)
                    .stroke(egui::Stroke::new(1.0_f32, tokens.border))
                    .corner_radius(tokens.radius_md as u8)
                    .inner_margin(Margin::symmetric(12, 10))
                    .shadow(ui.visuals().popup_shadow)
                    .show(ui, |ui| {
                        ui.set_width(TOAST_WIDTH - 24.0);
                        ui.horizontal_top(|ui| {
                            ui.label(RichText::new(icon).color(fg).size(15.0));
                            let close =
                                egui::Button::new(RichText::new(icons::X).size(12.0)).frame(false);
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                                if ui.add(close).on_hover_text(&close_label).clicked() {
                                    closed = Some(toast.id);
                                }
                                let text = RichText::new(&toast.message)
                                    .color(tokens.text_primary)
                                    .size(12.5);
                                ui.with_layout(
                                    egui::Layout::left_to_right(egui::Align::Min),
                                    |ui| {
                                        ui.add(egui::Label::new(text).wrap().selectable(true));
                                    },
                                );
                            });
                        });
                    });
                ui.add_space(6.0);
            }
        });
    if let Some(id) = closed {
        vm.toasts.close(id);
    }
}

/// What the TLS failure list asked for this frame.
enum TlsAction {
    DismissAll,
    Ignore(String, u16),
    Dismiss(String, u16),
}

/// A warning badge with the number of hosts whose client TLS handshake failed; clicking it
/// opens the list with per-host "ignore host" and "dismiss" buttons and "dismiss all". It
/// stays out of the way of the flow list instead of taking a row above it.
pub(crate) fn show_tls_failure_badge(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    if !vm.tls_failures.iter().any(|r| !r.ignored) {
        return;
    }
    let active: Vec<TlsFailureRecord> = vm.active_tls_failures().into_iter().cloned().collect();
    let summary = vm
        .i18n
        .t_with("tls-fail-summary", &[("count", active.len() as i64)]);
    let label = format!("{} {}", icons::WARNING, active.len());
    let button = egui::Button::new(RichText::new(label).color(tokens.warning_fg).strong())
        .fill(tokens.warning_bg)
        .stroke(egui::Stroke::new(
            1.0_f32,
            tokens.warning_fg.gamma_multiply(0.35),
        ))
        .corner_radius(tokens.radius_sm as u8)
        .min_size(egui::vec2(0.0, CONTROL_HEIGHT));
    let badge = ui.add(button).on_hover_text(&summary);
    let mut action = None;
    egui::Popup::menu(&badge)
        .id(egui::Id::new("tls_failure_list"))
        .width(TLS_POPUP_WIDTH)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            ui.set_width(TLS_POPUP_WIDTH);
            ui.horizontal(|ui| {
                ui.label(RichText::new(icons::WARNING_CIRCLE).color(tokens.error_fg));
                ui.label(RichText::new(&summary).strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if subtle_button(ui, &vm.i18n.t("tls-fail-dismiss-all"), false, tokens)
                        .clicked()
                    {
                        action = Some(TlsAction::DismissAll);
                    }
                });
            });
            ui.add_space(4.0);
            ScrollArea::vertical()
                .max_height(TLS_LIST_HEIGHT)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for record in &active {
                        if let Some(next) = failure_row(ui, vm, record, tokens) {
                            action = Some(next);
                        }
                    }
                });
        });
    match action {
        Some(TlsAction::DismissAll) => vm.dismiss_all_tls_failures(),
        Some(TlsAction::Ignore(host, port)) => vm.ignore_tls_failure(&host, port),
        Some(TlsAction::Dismiss(host, port)) => vm.dismiss_tls_failure(&host, port),
        None => {}
    }
}

fn failure_row(
    ui: &mut Ui,
    vm: &AppViewModel,
    record: &TlsFailureRecord,
    tokens: &DesignTokens,
) -> Option<TlsAction> {
    let mut action = None;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        let host = format!("{}:{}", record.host, record.port);
        if let Some(source) = record.source {
            ui.monospace(source.to_string());
        }
        ui.add(
            egui::Label::new(RichText::new(host).color(tokens.error_fg).strong()).selectable(true),
        );
        ui.add(
            egui::Label::new(
                RichText::new(&record.error)
                    .color(tokens.error_fg)
                    .size(12.0),
            )
            .selectable(true),
        );
        let (host, port) = (record.host.clone(), record.port);
        if subtle_button(ui, &vm.i18n.t("tls-fail-ignore"), true, tokens).clicked() {
            action = Some(TlsAction::Ignore(host.clone(), port));
        }
        if subtle_button(ui, &vm.i18n.t("tls-fail-dismiss"), false, tokens).clicked() {
            action = Some(TlsAction::Dismiss(host, port));
        }
    });
    action
}
