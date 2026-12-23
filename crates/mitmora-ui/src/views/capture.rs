//! Capture page: HTTP proxy LAN access, WireGuard (bind address, port, start/stop, client QR)
//! and Windows local process capture (process picker, start/stop).
//!
//! Drawing only records a [`CaptureAction`]; [`apply_action`] runs it once drawing is done.
//! The client configuration (with its private key) is never rendered as text: it is offered
//! for copying and as a QR code that only appears in a dialog the user opens on purpose.

use egui::{Color32, Id, Margin, RichText, Sense, Stroke, TextEdit, Ui, vec2};
use egui_phosphor::regular as icons;
use mitmora_runtime::{ModeState, ModeStatus};

use crate::model::{AppViewModel, CaptureKind, QrMatrix, WireGuardBind};
use crate::theme::DesignTokens;
use crate::views::dialog;
use crate::views::dropdown::drop_down;
use crate::views::process_picker::show_process_picker;
use crate::views::system::{SystemAction, badge, copy_row};
use crate::views::widgets::{
    banner, primary_button, row_divider, section_card, split_row, status_dot, subtle_button,
    toggle_switch, two_col_row,
};

/// Largest side length of the drawn QR code, quiet zone included.
const QR_SIDE: f32 = 232.0;
/// Smallest QR side that still scans reliably from a phone held to the screen.
const QR_MIN_SIDE: f32 = 150.0;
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
    /// Open (`true`) or close the client QR code dialog.
    ShowQr(bool),
    /// Open the dialog with the DNS server of connected devices.
    EditDns,
}

/// Temp-memory flag: the client QR code dialog is open.
fn qr_open_id() -> Id {
    Id::new("capture_wg_qr_open")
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
        CaptureAction::ShowQr(open) => ctx.data_mut(|d| d.insert_temp(qr_open_id(), open)),
        CaptureAction::EditDns => vm.edit_dns_server(),
    }
}

/// Widths of the WireGuard listen address drop-down and port field.
const BIND_WIDTH: f32 = 150.0;
const PORT_WIDTH: f32 = 64.0;
/// Content width from which the LAN and WireGuard cards sit side by side.
const PAIR_MIN_WIDTH: f32 = 700.0;

/// Renders the network access cards (HTTP proxy LAN access, WireGuard) above the full-width
/// local process card, whose process list fills the remaining window height.
pub(crate) fn show_capture_cards(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let list_bottom = unscrolled_viewport_bottom(ui);
    let wg = if ui.available_width() >= PAIR_MIN_WIDTH {
        paired_cards(
            ui,
            vm,
            tokens,
            |ui, vm| lan_card(ui, vm, tokens),
            |ui, vm| wireguard_card(ui, vm, tokens),
        )
    } else {
        section_card(ui, tokens, |ui| lan_card(ui, vm, tokens));
        ui.add_space(tokens.spacing_md);
        section_card(ui, tokens, |ui| wireguard_card(ui, vm, tokens))
    };
    ui.add_space(tokens.spacing_md);
    if cert_hint(ui, vm, tokens) {
        ui.add_space(tokens.spacing_md);
    }
    let local = section_card(ui, tokens, |ui| local_card(ui, vm, tokens, list_bottom));
    let dialog = qr_dialog(ui.ctx(), vm, tokens);
    if let Some(action) = wg.or(local).or(dialog) {
        apply_action(ui.ctx(), vm, action);
    }
}

/// Where the bottom of the page viewport is, in the page's own (scrolling) coordinates, as if
/// the page were not scrolled. The process list sizes itself to end there, so its height stays
/// the same while the page scrolls instead of growing with every scrolled point.
fn unscrolled_viewport_bottom(ui: &mut Ui) -> f32 {
    let top = ui.max_rect().top();
    let viewport = ui.clip_rect();
    // Scrolling only moves the page up, so the largest gap ever seen between the viewport top
    // and the page top is the unscrolled one (the page is unscrolled on its first frame).
    let id = ui.id().with("capture_page_top_gap");
    let gap = ui
        .data(|d| d.get_temp::<f32>(id))
        .unwrap_or(f32::MIN)
        .max(top - viewport.top());
    ui.data_mut(|d| d.insert_temp(id, gap));
    top - gap + viewport.height()
}

/// Two cards side by side, stretched to the same height (the taller one's last frame height,
/// unless they differ so much that stretching would only add empty space).
fn paired_cards<R>(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    tokens: &DesignTokens,
    left: impl FnOnce(&mut Ui, &mut AppViewModel),
    right: impl FnOnce(&mut Ui, &mut AppViewModel) -> R,
) -> R {
    let id = ui.id().with("capture_pair_height");
    let target: f32 = ui.data(|d| d.get_temp(id)).unwrap_or(0.0);
    let ((left_h, right_h), out) = ui.columns(2, |columns| {
        let [a, b] = columns else {
            unreachable!("two columns requested")
        };
        let left_h = section_card(a, tokens, |ui| {
            left(ui, vm);
            stretch_to(ui, target)
        });
        let (out, right_h) = section_card(b, tokens, |ui| {
            let out = right(ui, vm);
            (out, stretch_to(ui, target))
        });
        ((left_h, right_h), out)
    });
    let next = if (left_h - right_h).abs() <= 96.0 {
        left_h.max(right_h)
    } else {
        0.0
    };
    if (next - target).abs() > 0.5 {
        ui.data_mut(|d| d.insert_temp(id, next));
        ui.ctx().request_repaint();
    }
    out
}

/// Returns the natural content height of `ui`, then grows it to `target`.
fn stretch_to(ui: &mut Ui, target: f32) -> f32 {
    let content = ui.min_rect();
    if target > content.height() {
        let bottom = content.top() + target;
        ui.expand_to_include_rect(egui::Rect::from_x_y_ranges(
            content.x_range(),
            bottom..=bottom,
        ));
    }
    content.height()
}

/// "Allow LAN connections" switch with the address phones should use as their Wi-Fi proxy.
fn lan_card(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let listener = vm.running_proxy_addr();
    let mut enabled = listener.is_some_and(|addr| !addr.ip().is_loopback());
    let address = vm.primary_proxy_addr();
    // Open to the LAN but no LAN address known: the fallback loopback address is useless to a
    // phone, so ask for a network connection instead of offering it.
    let unreachable = enabled
        && address
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|addr| addr.ip().is_loopback());
    let title = vm.i18n.t("capture-allow-lan");
    let desc = vm.i18n.t(match (enabled, unreachable) {
        (true, true) => "capture-lan-no-address",
        (true, false) => "capture-lan-on-desc",
        (false, _) => "capture-lan-off-desc",
    });
    let changed = two_col_row(
        ui,
        52.0,
        |ui| card_title(ui, &title, &desc, tokens),
        |ui| {
            if vm.capture.lan_pending() {
                ui.spinner();
            }
            ui.add_enabled_ui(listener.is_some() && !vm.capture.lan_pending(), |ui| {
                toggle_switch(ui, &mut enabled, &title, tokens).changed()
            })
            .inner
        },
    );
    row_divider(ui, tokens);
    let label = vm.i18n.t("empty-proxy-addr");
    let copy = if unreachable {
        field_value(ui, &label, tokens, |ui| {
            let text = RichText::new(vm.i18n.t("capture-no-lan-address"))
                .color(tokens.warning_fg)
                .size(13.0);
            ui.add(egui::Label::new(text).truncate());
        });
        None
    } else {
        copy_row(ui, vm, &label, &address, tokens)
    };
    if changed {
        vm.set_proxy_lan(enabled);
    }
    if let Some(SystemAction::Copy(text)) = copy {
        ui.ctx().copy_text(text);
        vm.notify(vm.i18n.t("mcp-copied"));
    }
}

/// Where a phone connected over Wi-Fi proxy or WireGuard installs the CA certificate: the
/// home page that shows it is out of sight while capturing from another device. Returns
/// whether it was drawn (hidden while the certificate page plugin is off).
fn cert_hint(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) -> bool {
    if !vm
        .runtime()
        .is_plugin_active(mitmora_runtime::ONBOARDING_PLUGIN_ID)
    {
        return false;
    }
    let url = vm.system.onboarding_url.clone();
    let url = url.as_str();
    let copy = banner(ui, tokens.soft_tint(tokens.accent), tokens, |ui| {
        two_col_row(
            ui,
            90.0,
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let hint =
                        format!("{} {}", icons::SHIELD_CHECK, vm.i18n.t("capture-cert-hint"));
                    ui.label(RichText::new(hint).color(tokens.text_primary).size(12.5));
                    let link = RichText::new(url)
                        .monospace()
                        .size(12.5)
                        .color(tokens.accent);
                    let link = ui
                        .add(egui::Label::new(link).sense(Sense::click()))
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                    if link.hovered() {
                        let stroke = Stroke::new(1.0_f32, tokens.accent);
                        ui.painter()
                            .hline(link.rect.x_range(), link.rect.bottom() - 1.0, stroke);
                    }
                    if link.clicked() {
                        ui.ctx().open_url(egui::OpenUrl::new_tab(url));
                    }
                });
            },
            |ui| {
                let copy = format!("{} {}", icons::COPY, vm.i18n.t("copy-btn"));
                subtle_button(ui, &copy, false, tokens).clicked()
            },
        )
    });
    if copy {
        ui.ctx().copy_text(url.to_owned());
        vm.notify(vm.i18n.t("mcp-copied"));
    }
    true
}

fn wireguard_card(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    tokens: &DesignTokens,
) -> Option<CaptureAction> {
    let mut action = header_row(
        ui,
        vm,
        CaptureKind::WireGuard,
        &vm.i18n.t("capture-wg-title"),
        &vm.i18n.t("capture-wg-desc"),
        tokens,
    );
    row_divider(ui, tokens);
    let running = vm.capture_running(CaptureKind::WireGuard);
    let bind = vm.wireguard_bind();
    // While running, the bound endpoint replaces the (then fixed) address and port fields.
    match vm.capture_mode(CaptureKind::WireGuard).filter(|_| running) {
        Some(mode) => action = endpoint_row(ui, vm, mode, tokens).or(action),
        None => {
            let editable = vm.capture.busy().is_none();
            ui.add_enabled_ui(editable, |ui| {
                // Address and port share one line when they fit, else take one line each.
                let port_label = vm.i18n.t("capture-wg-port");
                let text_width = |text: &str| {
                    let font = egui::TextStyle::Body.resolve(ui.style());
                    ui.painter()
                        .layout_no_wrap(text.to_owned(), font, tokens.text_muted)
                        .size()
                        .x
                };
                let needed = text_width(&vm.i18n.t("capture-wg-bind"))
                    + text_width(&port_label)
                    + BIND_WIDTH
                    + PORT_WIDTH
                    + 60.0;
                let one_line = ui.available_width() >= needed;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if let Some(bind_action) = bind_picker(ui, vm, bind, tokens) {
                        action = Some(bind_action);
                    }
                    if one_line {
                        ui.add_space(tokens.spacing_sm);
                        port_field(ui, &port_label, &mut vm.capture.wg_port, tokens);
                    }
                });
                if !one_line {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        port_field(ui, &port_label, &mut vm.capture.wg_port, tokens);
                    });
                }
            });
        }
    }
    if bind == Some(WireGuardBind::AllInterfaces) {
        ui.add_space(tokens.spacing_sm);
        banner(ui, tokens.warning_bg, tokens, |ui| {
            let text = format!("{} {}", icons::WARNING, vm.i18n.t("capture-wg-all-warning"));
            ui.label(RichText::new(text).color(tokens.warning_fg).size(12.5));
        });
    }
    notice(ui, vm, CaptureKind::WireGuard, tokens);
    action
}

/// "Port [field]" for the WireGuard listen port.
fn port_field(ui: &mut Ui, label: &str, port: &mut String, tokens: &DesignTokens) {
    ui.label(RichText::new(label).color(tokens.text_muted));
    ui.add(
        TextEdit::singleline(port)
            .margin(Margin::symmetric(8, 5))
            .desired_width(PORT_WIDTH),
    );
}

/// "Listen address [drop-down]" for the WireGuard bind, laid out inline.
fn bind_picker(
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
    ui.label(RichText::new(vm.i18n.t("capture-wg-bind")).color(tokens.text_muted));
    let selected = bind.map_or_else(|| vm.i18n.t("capture-wg-no-bind"), label);
    drop_down(ui, "capture_wg_bind", selected, BIND_WIDTH, |ui| {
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
    chosen
        .filter(|choice| Some(*choice) != bind)
        .map(CaptureAction::Bind)
}

/// Card heading (title and a one-line note) with the mode's Start/Stop button on the right.
/// A state badge appears only while the mode is starting, stopping or failed: the Start button
/// already says "stopped", and the Stop button with the live address says "running".
fn header_row(
    ui: &mut Ui,
    vm: &AppViewModel,
    kind: CaptureKind,
    title: &str,
    desc: &str,
    tokens: &DesignTokens,
) -> Option<CaptureAction> {
    let mode = vm.capture_mode(kind);
    let busy = vm.capture.busy();
    let own_busy = busy.filter(|(k, _)| *k == kind);
    let state = state_badge(vm, mode, own_busy, tokens);
    let running = mode.is_some_and(|m| m.state == ModeState::Running);
    let stopped = own_busy.is_none() && mode.is_none_or(|m| m.state == ModeState::Stopped);
    let settled = stopped || own_busy.is_none() && running;
    let clicked = two_col_row(
        ui,
        if settled { 80.0 } else { 180.0 },
        |ui| card_title(ui, title, desc, tokens),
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
            if !settled {
                badge(ui, &state, tokens);
            }
            clicked
        },
    );
    clicked.then_some(CaptureAction::Toggle(kind))
}

/// Card title (slightly larger than a row title) with a muted note below.
fn card_title(ui: &mut Ui, title: &str, desc: &str, tokens: &DesignTokens) {
    ui.label(
        RichText::new(title)
            .size(tokens.font_body + 1.0)
            .strong()
            .color(tokens.text_primary),
    );
    if !desc.is_empty() {
        ui.add_space(2.0);
        ui.label(RichText::new(desc).size(12.5).color(tokens.text_muted));
    }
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

/// Muted field label with a value below it, the layout of the LAN card's address row.
fn field_value(ui: &mut Ui, label: &str, tokens: &DesignTokens, value: impl FnOnce(&mut Ui)) {
    ui.label(RichText::new(label).color(tokens.text_muted).size(12.0));
    ui.add_space(2.0);
    value(ui);
}

/// The live WireGuard endpoint (green dot: running) and the DNS server of connected devices,
/// with the button that opens the client QR code. Lined up with the proxy address row of the LAN
/// card beside it; the DNS server gets a line of its own where the card is too narrow for both.
fn endpoint_row(
    ui: &mut Ui,
    vm: &AppViewModel,
    mode: &ModeStatus,
    tokens: &DesignTokens,
) -> Option<CaptureAction> {
    const DOT_WIDTH: f32 = 14.0;
    const COLUMN_GAP: f32 = 24.0;
    let show = format!("{} {}", icons::QR_CODE, vm.i18n.t("capture-wg-show-qr"));
    let has_config = vm.capture.client_qr().is_some();
    let address = endpoint_text(vm, mode);
    let dns = dns_text(vm, value_height(ui), tokens);
    let width = |ui: &Ui, job| ui.painter().layout_job(job).size().x.ceil();
    let mono = egui::FontId::monospace(13.0);
    let address_job =
        egui::text::LayoutJob::simple_singleline(address.clone(), mono, tokens.text_primary);
    let endpoint_width = width(ui, address_job) + DOT_WIDTH;
    let dns_width = width(ui, dns.clone());
    let button_font = egui::TextStyle::Button.resolve(ui.style());
    let button_job =
        egui::text::LayoutJob::simple_singleline(show.clone(), button_font, tokens.on_accent);
    let button_width = width(ui, button_job) + 2.0 * ui.spacing().button_padding.x + 4.0;
    let columns = endpoint_width + COLUMN_GAP + dns_width;
    let one_row = ui.available_width() >= columns + 16.0 + button_width;

    let mut action = None;
    let show_qr = two_col_row(
        ui,
        button_width,
        |ui| {
            let endpoint = |ui: &mut Ui| endpoint_value(ui, vm, &address, tokens);
            if !one_row {
                return endpoint(ui);
            }
            let layout = egui::Layout::top_down(egui::Align::Min);
            split_row(
                ui,
                endpoint_width,
                COLUMN_GAP,
                0.0,
                layout,
                endpoint,
                |ui| {
                    field_value(ui, &vm.i18n.t("capture-wg-dns"), tokens, |ui| {
                        action = dns_value(ui, vm, dns.clone());
                    });
                },
            );
        },
        |ui| {
            ui.add_enabled_ui(has_config, |ui| primary_button(ui, &show, tokens))
                .inner
                .on_disabled_hover_text(vm.i18n.t("capture-wg-no-config"))
                .clicked()
        },
    );
    if !one_row {
        ui.add_space(tokens.spacing_sm);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            let label = RichText::new(vm.i18n.t("capture-wg-dns")).size(12.0);
            ui.label(label.color(tokens.text_muted));
            action = dns_value(ui, vm, dns);
        });
    }
    action.or(show_qr.then_some(CaptureAction::ShowQr(true)))
}

fn endpoint_value(ui: &mut Ui, vm: &AppViewModel, address: &str, tokens: &DesignTokens) {
    field_value(ui, &vm.i18n.t("capture-wg-endpoint"), tokens, |ui| {
        value_line(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            status_dot(ui, tokens.status_2xx);
            let text = RichText::new(address)
                .monospace()
                .size(13.0)
                .color(tokens.text_primary);
            ui.add(egui::Label::new(text).truncate().selectable(true));
        });
    });
}

/// A line as tall as its text alone (not a full control row), like the LAN address.
fn value_line(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui)) {
    let size = vec2(ui.available_width(), value_height(ui));
    let line = egui::Layout::left_to_right(egui::Align::Center);
    ui.allocate_ui_with_layout(size, line, add_contents);
}

fn value_height(ui: &Ui) -> f32 {
    ui.fonts_mut(|fonts| fonts.row_height(&egui::FontId::monospace(13.0)))
}

/// The DNS server of connected devices, followed by a pencil, on a line as high as `line_height`
/// whatever the fonts.
fn dns_text(vm: &AppViewModel, line_height: f32, tokens: &DesignTokens) -> egui::text::LayoutJob {
    // The icon stays in the proportional font: the monospace one has no icon glyphs.
    let proportional = egui::FontId::proportional(13.0);
    let (server, font) = match vm.dns_server() {
        Some(server) => (server, egui::FontId::monospace(13.0)),
        None => (vm.i18n.t("capture-wg-dns-default"), proportional.clone()),
    };
    let format = |font, color| egui::TextFormat {
        line_height: Some(line_height),
        valign: egui::Align::Center,
        ..egui::TextFormat::simple(font, color)
    };
    let mut job = egui::text::LayoutJob::default();
    job.append(&server, 0.0, format(font, tokens.text_primary));
    let pencil = format(proportional, tokens.text_muted);
    job.append(icons::PENCIL_SIMPLE, 6.0, pencil);
    job
}

/// `text` from [`dns_text`], which opens the dialog on a click.
fn dns_value(ui: &mut Ui, vm: &AppViewModel, text: egui::text::LayoutJob) -> Option<CaptureAction> {
    let label = egui::Label::new(text).truncate().sense(Sense::click());
    let response = ui
        .add(label)
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(vm.i18n.t("dns-server-edit"));
    response.widget_info(|| {
        let server = vm.dns_server();
        let server = server.unwrap_or_else(|| vm.i18n.t("capture-wg-dns-default"));
        let label = format!("{} {server}", vm.i18n.t("capture-wg-dns"));
        egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label)
    });
    response.clicked().then_some(CaptureAction::EditDns)
}

/// The dialog that chooses the DNS server of connected devices, on any page.
pub(crate) fn show_dns_dialog(ctx: &egui::Context, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let Some(mut draft) = vm.capture.dns_draft.take() else {
        return;
    };
    let t = &vm.i18n;
    let window = dialog::dialog(ctx, "dns-server", 400.0, tokens, |ui| {
        dialog::title(ui, &t.t("dns-server-title"), tokens);
        dialog::note(ui, t.t("dns-server-note"), tokens);
        ui.add_space(tokens.spacing_md);
        ui.radio_value(&mut draft.custom, false, t.t("dns-server-default"));
        ui.add_space(tokens.spacing_sm);
        let custom = ui.radio_value(&mut draft.custom, true, t.t("dns-server-custom"));
        ui.add_space(tokens.spacing_sm);
        // Below the text of its radio button.
        let indent = ui.spacing().icon_width + ui.spacing().icon_spacing;
        let field = TextEdit::singleline(&mut draft.address)
            .id_salt("dns-server-address")
            .hint_text("192.168.1.1")
            .margin(Margin::symmetric(8, 5))
            .desired_width(f32::INFINITY);
        let field = ui
            .horizontal(|ui| {
                ui.add_space(indent);
                ui.add(field).labelled_by(custom.id)
            })
            .inner;
        if custom.clicked() || std::mem::take(&mut draft.focus) && draft.custom {
            field.request_focus();
        }
        // Going to the field is choosing it.
        draft.custom |= field.gained_focus() || field.changed();
        if draft.invalid && draft.custom {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.add_space(indent);
                ui.colored_label(tokens.error_fg, t.t("dns-server-invalid"));
            });
        }
        let enter = field.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
        dialog::actions(ui, tokens, |ui| {
            if primary_button(ui, &t.t("settings-apply"), tokens).clicked() || enter {
                return Some(true);
            }
            let cancel = subtle_button(ui, &t.t("plugin-cancel"), false, tokens);
            cancel.clicked().then_some(false)
        })
    });
    let done = match window.inner {
        Some(true) => vm.apply_dns_server(&mut draft),
        Some(false) => true,
        None => window.should_close(),
    };
    if !done {
        vm.capture.dns_draft = Some(draft);
    }
}

/// The client QR code dialog, open only on request while WireGuard runs. It carries the
/// private-key warning and a copy button; Esc, a click outside or Close dismisses it.
fn qr_dialog(
    ctx: &egui::Context,
    vm: &AppViewModel,
    tokens: &DesignTokens,
) -> Option<CaptureAction> {
    let open = ctx.data(|d| d.get_temp::<bool>(qr_open_id()).unwrap_or(false));
    if !open {
        return None;
    }
    let qr = vm
        .capture
        .client_qr()
        .filter(|_| vm.capture_running(CaptureKind::WireGuard));
    let Some(qr) = qr else {
        // WireGuard stopped (or lost its config): the next start opens no stale dialog.
        return Some(CaptureAction::ShowQr(false));
    };
    let screen = ctx.content_rect();
    let side = QR_SIDE
        .min(screen.width() - 96.0)
        .min(screen.height() - 220.0)
        .max(QR_MIN_SIDE);
    let mut action = None;
    let response = dialog::dialog(ctx, "capture_wg_qr_dialog", side, tokens, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        dialog::title(ui, &vm.i18n.t("capture-wg-scan"), tokens);
        ui.add_space(tokens.spacing_sm);
        paint_qr(ui, qr, side);
        ui.add_space(tokens.spacing_md);
        if vm
            .runtime()
            .is_plugin_active(mitmora_runtime::ONBOARDING_PLUGIN_ID)
        {
            let cert = vm.i18n.t_text(
                "capture-wg-cert",
                &[("url", vm.system.onboarding_url.as_str())],
            );
            ui.add(
                egui::Label::new(RichText::new(cert).color(tokens.text_primary).size(12.5))
                    .wrap()
                    .selectable(true),
            );
            ui.add_space(tokens.spacing_sm);
        }
        let secret = format!("{} {}", icons::LOCK_SIMPLE, vm.i18n.t("capture-wg-secret"));
        ui.add(egui::Label::new(RichText::new(secret).color(tokens.warning_fg).size(12.5)).wrap());
        ui.add_space(tokens.spacing_md);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            let copy = format!("{} {}", icons::COPY, vm.i18n.t("capture-wg-copy"));
            if subtle_button(ui, &copy, false, tokens).clicked() {
                action = Some(CaptureAction::CopyConfig);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if subtle_button(ui, &vm.i18n.t("toast-close"), false, tokens).clicked() {
                    action = Some(CaptureAction::ShowQr(false));
                }
            });
        });
    });
    if action.is_none() && response.should_close() {
        action = Some(CaptureAction::ShowQr(false));
    }
    action
}

/// Paints `qr` as a `side`-point square with a white quiet zone.
fn paint_qr(ui: &mut Ui, qr: &QrMatrix, side: f32) {
    let (rect, _) = ui.allocate_exact_size(vec2(side, side), Sense::hover());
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

/// The local process card; its process list ends at `list_bottom` (see
/// [`unscrolled_viewport_bottom`]).
fn local_card(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    tokens: &DesignTokens,
    list_bottom: f32,
) -> Option<CaptureAction> {
    let title = vm.i18n.t("capture-local-title");
    if !vm.capture.local_available {
        let state = (vm.i18n.t("capture-local-unavailable"), tokens.text_muted);
        two_col_row(
            ui,
            160.0,
            |ui| card_title(ui, &title, &vm.i18n.t("capture-local-desc"), tokens),
            |ui| badge(ui, &state, tokens),
        );
        return None;
    }
    let editable = !vm.capture_running(CaptureKind::Local) && vm.capture.busy().is_none();
    let action = header_row(
        ui,
        vm,
        CaptureKind::Local,
        &title,
        &vm.i18n.t("capture-local-elevation"),
        tokens,
    );
    notice(ui, vm, CaptureKind::Local, tokens);
    system_proxy_hint(ui, vm, tokens);
    row_divider(ui, tokens);
    show_process_picker(ui, vm, editable, list_bottom, tokens);
    action
}

/// While the OS system proxy points at Mitmora, every app that honours it shows up beside the
/// selected processes; say so and offer to turn it off right here.
fn system_proxy_hint(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    if !vm.system.proxy_active() {
        return;
    }
    ui.add_space(tokens.spacing_sm);
    let off = banner(ui, tokens.warning_bg, tokens, |ui| {
        two_col_row(
            ui,
            120.0,
            |ui| {
                let text = format!("{} {}", icons::INFO, vm.i18n.t("capture-local-proxy-on"));
                ui.add(
                    egui::Label::new(RichText::new(text).color(tokens.warning_fg).size(12.5))
                        .wrap(),
                );
            },
            |ui| subtle_button(ui, &vm.i18n.t("capture-local-proxy-off"), false, tokens).clicked(),
        )
    });
    if off {
        vm.set_system_proxy_enabled(false);
    }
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
