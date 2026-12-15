//! Settings → Capture modes: WireGuard (bind address, port, start/stop, client QR) and
//! Windows local process capture (process picker, start/stop) — FR-MODE-007/008/009.
//!
//! Drawing only records a [`CaptureAction`]; [`apply_action`] runs it once drawing is done.
//! The client configuration (with its private key) is shown as a QR code and offered for
//! copying, never rendered as text.

use egui::{Color32, Margin, RichText, Sense, TextEdit, Ui, vec2};
use egui_phosphor::regular as icons;
use mitmora_runtime::{ModeState, ModeStatus};

use crate::model::{AppViewModel, CaptureKind, QrMatrix, WireGuardBind};
use crate::theme::DesignTokens;
use crate::views::dropdown::drop_down;
use crate::views::process_picker::show_process_picker;
use crate::views::system::badge;
use crate::views::widgets::{
    banner, card_header, primary_button, row_divider, section_card, status_dot, subtle_button,
    title_block, two_col_row,
};

/// Side length of the drawn QR code, quiet zone included.
const QR_SIDE: f32 = 196.0;
/// Quiet-zone width in modules required around a QR code for reliable scanning.
const QR_QUIET_MODULES: usize = 4;
// Scanners need dark-on-light modules regardless of the active theme, so the QR code is
// always drawn black on white instead of with theme tokens.
const QR_LIGHT: Color32 = Color32::WHITE;
const QR_DARK: Color32 = Color32::BLACK;

/// A user intent recorded while drawing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CaptureAction {
    /// Start or stop a capture mode.
    Toggle(CaptureKind),
    /// Choose the WireGuard listen address.
    Bind(WireGuardBind),
    /// Copy the WireGuard client configuration.
    CopyConfig,
}

/// Runs a recorded [`CaptureAction`].
pub(crate) fn apply_action(ctx: &egui::Context, vm: &mut AppViewModel, action: CaptureAction) {
    match action {
        CaptureAction::Toggle(kind) => vm.toggle_capture(kind),
        CaptureAction::Bind(bind) => vm.capture.wg_bind = Some(bind),
        CaptureAction::CopyConfig => {
            if let Some(config) = vm.capture.client_config() {
                ctx.copy_text(config.to_owned());
                vm.notify(vm.i18n.t("mcp-copied"));
            }
        }
    }
}

/// Renders the WireGuard and local capture cards into the page column.
pub(crate) fn show_capture_cards(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let wireguard = section_card(ui, tokens, |ui| wireguard_card(ui, vm, tokens));
    ui.add_space(tokens.spacing_md);
    let local = section_card(ui, tokens, |ui| local_card(ui, vm, tokens));
    ui.add_space(tokens.spacing_md);
    if let Some(action) = wireguard.or(local) {
        apply_action(&ui.ctx().clone(), vm, action);
    }
}

fn wireguard_card(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    tokens: &DesignTokens,
) -> Option<CaptureAction> {
    let mut action = None;
    card_header(
        ui,
        &vm.i18n.t("capture-wg-title"),
        Some(&vm.i18n.t("capture-wg-desc")),
        tokens,
    );
    ui.add_space(4.0);
    let editable = !vm.capture_running(CaptureKind::WireGuard) && vm.capture.busy().is_none();
    let bind = vm.wireguard_bind();
    ui.add_enabled_ui(editable, |ui| {
        action = bind_row(ui, vm, bind, tokens);
        row_divider(ui, tokens);
        two_col_row(
            ui,
            120.0,
            |ui| title_block(ui, &vm.i18n.t("capture-wg-port"), None, "", tokens),
            |ui| {
                ui.add(
                    TextEdit::singleline(&mut vm.capture.wg_port)
                        .margin(Margin::symmetric(8, 5))
                        .desired_width(90.0),
                );
            },
        );
    });
    if bind == Some(WireGuardBind::AllInterfaces) {
        ui.add_space(tokens.spacing_sm);
        banner(ui, tokens.warning_bg, tokens, |ui| {
            let text = format!("{} {}", icons::WARNING, vm.i18n.t("capture-wg-all-warning"));
            ui.label(RichText::new(text).color(tokens.warning_fg).size(12.5));
        });
    }
    row_divider(ui, tokens);
    action = status_row(ui, vm, CaptureKind::WireGuard, tokens).or(action);
    if vm.capture_running(CaptureKind::WireGuard) {
        row_divider(ui, tokens);
        action = client_config_row(ui, vm, tokens).or(action);
    }
    notice(ui, vm, CaptureKind::WireGuard, tokens);
    action
}

fn bind_row(
    ui: &mut Ui,
    vm: &AppViewModel,
    bind: Option<WireGuardBind>,
    tokens: &DesignTokens,
) -> Option<CaptureAction> {
    let all = vm.i18n.t("capture-wg-all");
    let label = |choice: WireGuardBind| match choice {
        WireGuardBind::Lan(ip) => ip.to_string(),
        WireGuardBind::AllInterfaces => all.clone(),
    };
    let mut chosen = bind;
    two_col_row(
        ui,
        200.0,
        |ui| title_block(ui, &vm.i18n.t("capture-wg-bind"), None, "", tokens),
        |ui| {
            let selected = bind.map_or_else(|| vm.i18n.t("capture-wg-no-bind"), label);
            drop_down(ui, "capture_wg_bind", selected, 170.0, |ui| {
                let choices = vm
                    .system
                    .lan_addresses
                    .iter()
                    .map(|ip| WireGuardBind::Lan(*ip));
                for choice in choices.chain([WireGuardBind::AllInterfaces]) {
                    if ui
                        .selectable_value(&mut chosen, Some(choice), label(choice))
                        .clicked()
                    {
                        ui.close();
                    }
                }
            });
        },
    );
    chosen
        .filter(|choice| Some(*choice) != bind)
        .map(CaptureAction::Bind)
}

/// "● address · [state] [Start/Stop]" row shared by both cards.
fn status_row(
    ui: &mut Ui,
    vm: &AppViewModel,
    kind: CaptureKind,
    tokens: &DesignTokens,
) -> Option<CaptureAction> {
    let mode = vm.capture_mode(kind);
    let busy = vm.capture.busy();
    let (state, color) = state_badge(vm, mode, busy.filter(|(k, _)| *k == kind), tokens);
    let running = mode.is_some_and(|m| m.state == ModeState::Running);
    let address = mode.filter(|_| running).map(|m| endpoint_text(vm, m));
    let clicked = two_col_row(
        ui,
        220.0,
        |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                status_dot(ui, color);
                let text = address.unwrap_or_else(|| vm.i18n.t("mode-stopped"));
                let text = RichText::new(text).monospace().color(tokens.text_primary);
                ui.add(egui::Label::new(text).selectable(true));
            });
        },
        |ui| {
            let clicked = ui
                .add_enabled_ui(busy.is_none(), |ui| {
                    if running {
                        subtle_button(ui, &vm.i18n.t("capture-stop"), false, tokens)
                    } else {
                        let label = format!("{} {}", icons::PLAY, vm.i18n.t("capture-start"));
                        primary_button(ui, &label, tokens)
                    }
                })
                .inner
                .clicked();
            badge(ui, &(state, color), tokens);
            clicked
        },
    );
    clicked.then_some(CaptureAction::Toggle(kind))
}

fn state_badge(
    vm: &AppViewModel,
    mode: Option<&ModeStatus>,
    busy: Option<(CaptureKind, bool)>,
    tokens: &DesignTokens,
) -> (String, Color32) {
    let (key, color) = match (busy, mode.map(|m| &m.state)) {
        (Some((_, false)), _) => ("capture-starting", tokens.accent),
        (Some((_, true)), _) => ("capture-stopping", tokens.accent),
        (None, Some(ModeState::Running)) => ("mode-running", tokens.status_2xx),
        (None, Some(ModeState::Failed { .. })) => ("mode-failed", tokens.status_5xx),
        (None, _) => ("mode-stopped", tokens.text_muted),
    };
    (vm.i18n.t(key), color)
}

/// Bound address of a running mode; a wildcard bind names all interfaces plus the LAN address.
fn endpoint_text(vm: &AppViewModel, mode: &ModeStatus) -> String {
    let Some(addr) = mode.listen_addr else {
        return mode.spec.clone();
    };
    if !addr.ip().is_unspecified() {
        return addr.to_string();
    }
    let all = vm.i18n.t("capture-wg-all");
    match vm.system.lan_addresses.first() {
        Some(ip) => format!("{all} · {ip}:{}", addr.port()),
        None => format!("{all} · :{}", addr.port()),
    }
}

fn client_config_row(
    ui: &mut Ui,
    vm: &AppViewModel,
    tokens: &DesignTokens,
) -> Option<CaptureAction> {
    let Some(qr) = vm.capture.client_qr() else {
        ui.label(RichText::new(vm.i18n.t("capture-wg-no-config")).color(tokens.text_muted));
        return None;
    };
    ui.add_space(tokens.spacing_sm);
    let mut action = None;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = tokens.spacing_lg;
        paint_qr(ui, qr);
        ui.vertical(|ui| {
            ui.add_space(tokens.spacing_md);
            title_block(
                ui,
                &vm.i18n.t("capture-wg-scan"),
                None,
                &vm.i18n.t("capture-wg-secret"),
                tokens,
            );
            ui.add_space(tokens.spacing_md);
            let label = format!("{} {}", icons::COPY, vm.i18n.t("capture-wg-copy"));
            if subtle_button(ui, &label, false, tokens).clicked() {
                action = Some(CaptureAction::CopyConfig);
            }
        });
    });
    action
}

/// Paints `qr` as a fixed-size square with a white quiet zone.
fn paint_qr(ui: &mut Ui, qr: &QrMatrix) {
    let (rect, _) = ui.allocate_exact_size(vec2(QR_SIDE, QR_SIDE), Sense::hover());
    if !ui.is_rect_visible(rect) || qr.width == 0 {
        return;
    }
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 6.0, QR_LIGHT);
    let modules = qr.width + 2 * QR_QUIET_MODULES;
    let cell = rect.width() / modules as f32;
    let origin = rect.min + vec2(cell, cell) * QR_QUIET_MODULES as f32;
    for (index, dark) in qr.dark.iter().enumerate() {
        if *dark {
            let (row, col) = (index / qr.width, index % qr.width);
            let min = origin + vec2(col as f32 * cell, row as f32 * cell);
            // Slight overlap avoids hairline seams between adjacent modules.
            let module = egui::Rect::from_min_size(min, vec2(cell + 0.5, cell + 0.5));
            painter.rect_filled(module, 0.0, QR_DARK);
        }
    }
}

fn local_card(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) -> Option<CaptureAction> {
    card_header(
        ui,
        &vm.i18n.t("capture-local-title"),
        Some(&vm.i18n.t("capture-local-desc")),
        tokens,
    );
    ui.add_space(4.0);
    if !vm.capture.local_available {
        let state = (vm.i18n.t("capture-local-unavailable"), tokens.text_muted);
        two_col_row(
            ui,
            160.0,
            |ui| title_block(ui, &vm.i18n.t("capture-local-target"), None, "", tokens),
            |ui| badge(ui, &state, tokens),
        );
        return None;
    }
    let editable = !vm.capture_running(CaptureKind::Local) && vm.capture.busy().is_none();
    title_block(
        ui,
        &vm.i18n.t("capture-local-target"),
        None,
        &vm.i18n.t("capture-local-elevation"),
        tokens,
    );
    ui.add_space(tokens.spacing_sm);
    show_process_picker(ui, vm, editable, tokens);
    ui.add_space(tokens.spacing_sm);
    row_divider(ui, tokens);
    let action = status_row(ui, vm, CaptureKind::Local, tokens);
    notice(ui, vm, CaptureKind::Local, tokens);
    action
}

fn notice(ui: &mut Ui, vm: &AppViewModel, kind: CaptureKind, tokens: &DesignTokens) {
    let notice = match kind {
        CaptureKind::WireGuard => &vm.capture.wg_notice,
        CaptureKind::Local => &vm.capture.local_notice,
    };
    // Success is already visible in the state badge; only failures get an inline banner.
    let Some(notice) = notice.as_ref().filter(|n| n.error) else {
        return;
    };
    ui.add_space(tokens.spacing_md);
    banner(ui, tokens.error_bg, tokens, |ui| {
        ui.add(
            egui::Label::new(
                RichText::new(&notice.message)
                    .color(tokens.error_fg)
                    .size(12.5),
            )
            .wrap()
            .selectable(true),
        );
    });
}
