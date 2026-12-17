//! First-run setup guide (FR-UI-005): a centered modal card with three numbered steps —
//! trust the HTTPS CA, enable the system proxy, capture from phones/LAN devices — plus
//! Skip / Get started actions. Escape dismisses it like Skip.

use egui::{
    Align, Align2, CornerRadius, Frame, Id, Key, Layout, Margin, Modifiers, RichText, ScrollArea,
    Sense, Stroke, Ui, vec2,
};

use crate::icon::paint_brand_mark;
use crate::model::AppViewModel;
use crate::theme::DesignTokens;
use crate::views::system::{
    SystemAction, apply_action, badge, cert_badge, cert_button, cert_download_row, copy_row,
    proxy_switch,
};
use crate::views::widgets::{primary_button, split_row, subtle_button, two_col_row};
use mitmora_runtime::CertTrustStatus;

/// Preferred width of the guide card.
const CARD_WIDTH: f32 = 600.0;
/// Minimum distance between the card and the window edges.
const WINDOW_GUTTER: f32 = 24.0;
/// Inner padding of the guide card.
const CARD_PADDING: i8 = 22;
/// Vertical space reserved for the header and footer outside the scrollable steps.
const CHROME_HEIGHT: f32 = 150.0;
/// Diameter of the numbered step badge.
const STEP_BADGE: f32 = 24.0;

/// Outcome of one frame of the guide.
enum GuideAction {
    System(SystemAction),
    Finish,
}

/// Renders the guide modal over the whole window.
pub(crate) fn show_onboarding(ctx: &egui::Context, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let screen = ctx.content_rect();
    let width = CARD_WIDTH
        .min(screen.width() - WINDOW_GUTTER * 2.0)
        .max(280.0);
    let padding = f32::from(CARD_PADDING);
    let body_height =
        (screen.height() - WINDOW_GUTTER * 2.0 - padding * 2.0 - CHROME_HEIGHT).max(120.0);
    let frame = Frame::new()
        .fill(tokens.bg_surface)
        .stroke(Stroke::new(1.0_f32, tokens.border))
        .corner_radius(CornerRadius::same(tokens.radius_lg as u8 + 2))
        .inner_margin(Margin::same(CARD_PADDING));
    let response = egui::Modal::new(Id::new("mitmora_onboarding"))
        .frame(frame)
        .backdrop_color(tokens.shadow(110))
        .show(ctx, |ui| {
            let inner = width - padding * 2.0;
            ui.set_width(inner);
            ui.with_layout(Layout::top_down(Align::Min), |ui| {
                ui.set_width(inner);
                guide_contents(ui, vm, body_height, tokens)
            })
            .inner
        });
    let escape =
        response.is_top_modal && ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape));
    match response.inner {
        Some(GuideAction::Finish) => vm.complete_onboarding(),
        Some(GuideAction::System(action)) => {
            apply_action(ctx, vm, action);
        }
        None if escape => vm.complete_onboarding(),
        None => {}
    }
}

fn guide_contents(
    ui: &mut Ui,
    vm: &AppViewModel,
    body_height: f32,
    tokens: &DesignTokens,
) -> Option<GuideAction> {
    let t = |key: &str| vm.i18n.t(key);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 12.0;
        paint_brand_mark(ui, 30.0, tokens.accent);
        ui.label(
            RichText::new(t("onboarding-title"))
                .size(20.0)
                .strong()
                .color(tokens.text_primary),
        );
    });
    ui.add_space(6.0);
    ui.label(
        RichText::new(t("onboarding-subtitle"))
            .size(13.0)
            .color(tokens.text_muted),
    );
    ui.add_space(tokens.spacing_lg);

    let mut action = ScrollArea::vertical()
        .id_salt("onboarding_steps")
        .max_height(body_height)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            let cert_desc = t(if vm.system.needs_system_trust_warning() {
                "system-cert-all-users-desc"
            } else {
                "onboarding-step-cert-desc"
            });
            let first = step_card(
                ui,
                Step {
                    number: 1,
                    title: &t("onboarding-step-cert"),
                    desc: &cert_desc,
                    control_width: 220.0,
                },
                tokens,
                |ui| cert_control(ui, vm, tokens),
                |ui| cert_extra(ui, vm, tokens),
            );
            ui.add_space(tokens.spacing_md);
            let second = step_card(
                ui,
                Step {
                    number: 2,
                    title: &t("onboarding-step-proxy"),
                    desc: &t("onboarding-step-proxy-desc"),
                    control_width: 52.0,
                },
                tokens,
                |ui| proxy_switch(ui, vm, tokens),
                |ui| proxy_extra(ui, vm, tokens),
            );
            ui.add_space(tokens.spacing_md);
            let third = step_card(
                ui,
                Step {
                    number: 3,
                    title: &t("onboarding-step-lan"),
                    desc: &t("onboarding-step-lan-desc"),
                    control_width: 0.0,
                },
                tokens,
                |_| None,
                |ui| lan_extra(ui, vm, tokens),
            );
            first.or(second).or(third)
        })
        .inner
        .map(GuideAction::System);

    ui.add_space(tokens.spacing_lg);
    let row = vec2(ui.available_width(), 30.0);
    ui.allocate_ui_with_layout(row, Layout::right_to_left(Align::Center), |ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        if primary_button(ui, &t("onboarding-finish"), tokens).clicked() {
            action = Some(GuideAction::Finish);
        }
        if subtle_button(ui, &t("onboarding-skip"), false, tokens).clicked() {
            action = Some(GuideAction::Finish);
        }
    });
    action
}

/// Heading of one numbered step.
struct Step<'a> {
    number: u8,
    title: &'a str,
    desc: &'a str,
    /// Width reserved on the right for the step's control (0 for none).
    control_width: f32,
}

/// One numbered step: number badge, title and description, the step's control (button or
/// switch with its state) right-aligned beside them, and any extra rows below.
fn step_card(
    ui: &mut Ui,
    step: Step<'_>,
    tokens: &DesignTokens,
    control: impl FnOnce(&mut Ui) -> Option<SystemAction>,
    extra: impl FnOnce(&mut Ui) -> Option<SystemAction>,
) -> Option<SystemAction> {
    Frame::new()
        .fill(tokens.bg_canvas)
        .stroke(Stroke::new(1.0_f32, tokens.border))
        .corner_radius(CornerRadius::same(tokens.radius_md as u8))
        .inner_margin(Margin::symmetric(14, 12))
        .show(ui, |ui| {
            let inner = ui.available_width();
            ui.set_width(inner);
            split_row(
                ui,
                STEP_BADGE,
                12.0,
                STEP_BADGE,
                Layout::top_down(Align::Min),
                |ui| step_number(ui, step.number, tokens),
                |ui| {
                    let heading = |ui: &mut Ui| {
                        ui.spacing_mut().item_spacing.y = 4.0;
                        ui.label(
                            RichText::new(step.title)
                                .strong()
                                .size(tokens.font_body + 0.5)
                                .color(tokens.text_primary),
                        );
                        ui.label(RichText::new(step.desc).size(12.5).color(tokens.text_muted));
                    };
                    let action = if step.control_width > 0.0 {
                        two_col_row(ui, step.control_width, heading, control)
                    } else {
                        heading(ui);
                        None
                    };
                    action.or(extra(ui))
                },
            )
            .1
        })
        .inner
}

fn step_number(ui: &mut Ui, number: u8, tokens: &DesignTokens) {
    let (rect, _) = ui.allocate_exact_size(vec2(STEP_BADGE, STEP_BADGE), Sense::hover());
    let painter = ui.painter();
    painter.circle_filled(
        rect.center(),
        STEP_BADGE * 0.5,
        tokens.soft_tint(tokens.accent),
    );
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        number.to_string(),
        egui::FontId::proportional(12.5),
        tokens.accent,
    );
}

/// Install button with the trust state beside it.
fn cert_control(ui: &mut Ui, vm: &AppViewModel, tokens: &DesignTokens) -> Option<SystemAction> {
    let action = cert_button(ui, vm, tokens);
    badge(ui, &cert_badge(vm, tokens), tokens);
    action
}

/// Where the OS trust store cannot be used, the download page installs the certificate.
fn cert_extra(ui: &mut Ui, vm: &AppViewModel, tokens: &DesignTokens) -> Option<SystemAction> {
    if vm.system.cert_trust != CertTrustStatus::Unsupported {
        return None;
    }
    cert_download_row(ui, vm, "system-cert-download", tokens)
}

fn proxy_extra(ui: &mut Ui, vm: &AppViewModel, tokens: &DesignTokens) -> Option<SystemAction> {
    if !vm.system.proxy.supported {
        ui.add_space(4.0);
        ui.label(
            RichText::new(vm.i18n.t("system-proxy-unsupported-note"))
                .size(12.0)
                .color(tokens.text_muted),
        );
    }
    None
}

fn lan_extra(ui: &mut Ui, vm: &AppViewModel, tokens: &DesignTokens) -> Option<SystemAction> {
    ui.add_space(6.0);
    let action = if let Some(proxy) = vm.lan_proxy_addresses().into_iter().next() {
        copy_row(ui, vm, &vm.i18n.t("onboarding-proxy-addr"), &proxy, tokens)
    } else {
        ui.label(
            RichText::new(vm.i18n.t("system-lan-empty"))
                .size(12.5)
                .color(tokens.text_muted),
        );
        None
    };
    action.or(cert_download_row(ui, vm, "system-cert-download", tokens))
}
