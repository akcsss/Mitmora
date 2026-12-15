//! Settings → System integration cards (system proxy, CA trust, LAN & environment), the
//! Flows toolbar system proxy pill and the "upstream proxy detected" banner.
//!
//! Drawing code only records a [`SystemAction`]; [`apply_action`] runs it against the
//! view-model afterwards, so no business logic lives inside `egui` closures.

use egui::{Color32, RichText, Ui};
use egui_phosphor::regular as icons;
use mitmora_runtime::CertTrustStatus;

use crate::model::AppViewModel;
use crate::theme::DesignTokens;
use crate::views::widgets::{
    banner, capture_pill_button, card_header, copy_field_row, pill_badge, primary_button,
    row_divider, section_card, subtle_button, title_block, toggle_switch, two_col_row, value_chip,
};

/// Localization keys whose text makes the system cards match a settings search query.
const SEARCH_KEYS: [&str; 9] = [
    "settings-system",
    "settings-system-desc",
    "system-proxy-title",
    "system-close-to-tray",
    "system-cert-title",
    "system-env-title",
    "system-lan-title",
    "system-data-dir",
    "system-guide-title",
];

/// Draws one system card and returns the action the user triggered, if any.
type CardFn = fn(&mut Ui, &AppViewModel, &DesignTokens) -> Option<SystemAction>;

/// A user intent recorded while drawing, applied once drawing is done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SystemAction {
    /// Enable (`true`) or disable the OS system proxy.
    SetProxy(bool),
    /// Chain the detected upstream proxy.
    ChainUpstream,
    /// Hide the upstream banner.
    DismissUpstream,
    /// Install the CA into the OS trust store.
    InstallCert,
    /// Remove the CA from the OS trust store.
    UninstallCert,
    /// Copy text to the clipboard.
    Copy(String),
    /// Change the close-to-tray preference.
    CloseToTray(bool),
    /// Reopen the first-run setup guide.
    OpenGuide,
}

/// Runs a recorded [`SystemAction`].
pub(crate) fn apply_action(ctx: &egui::Context, vm: &mut AppViewModel, action: SystemAction) {
    match action {
        SystemAction::SetProxy(on) => vm.set_system_proxy_enabled(on),
        SystemAction::ChainUpstream => vm.chain_detected_upstream(),
        SystemAction::DismissUpstream => vm.dismiss_upstream_banner(),
        SystemAction::InstallCert => vm.install_ca_cert(),
        SystemAction::UninstallCert => vm.request_uninstall_ca_cert(),
        SystemAction::Copy(text) => {
            ctx.copy_text(text);
            vm.notify(vm.i18n.t("mcp-copied"));
        }
        SystemAction::CloseToTray(on) => vm.close_to_tray = on,
        SystemAction::OpenGuide => vm.open_onboarding(),
    }
}

/// Whether the system cards match the (already lowercased, trimmed) settings search `query`.
pub(crate) fn matches_search(vm: &AppViewModel, query: &str) -> bool {
    query.is_empty()
        || "system proxy tray certificate lan windows".contains(query)
        || SEARCH_KEYS
            .iter()
            .any(|key| vm.i18n.t(key).to_lowercase().contains(query))
}

/// Localized badge text and color for the system proxy state.
pub(crate) fn proxy_badge(vm: &AppViewModel, tokens: &DesignTokens) -> (String, Color32) {
    let proxy = &vm.system.proxy;
    let (key, color) = match (proxy.supported, vm.system.proxy_active()) {
        (false, _) => ("system-unsupported", tokens.text_muted),
        (true, true) => ("system-proxy-enabled", tokens.status_2xx),
        (true, false) => ("system-proxy-disabled", tokens.text_muted),
    };
    (vm.i18n.t(key), color)
}

/// Localized badge text and color for the CA trust state.
pub(crate) fn cert_badge(vm: &AppViewModel, tokens: &DesignTokens) -> (String, Color32) {
    let (key, color) = match vm.system.cert_trust {
        CertTrustStatus::Trusted => ("system-cert-trusted", tokens.status_2xx),
        CertTrustStatus::NotTrusted => ("system-cert-not-installed", tokens.warning_fg),
        CertTrustStatus::Unsupported => ("system-unsupported", tokens.text_muted),
    };
    (vm.i18n.t(key), color)
}

/// Colored status badge.
pub(crate) fn badge(ui: &mut Ui, (text, color): &(String, Color32), tokens: &DesignTokens) {
    pill_badge(ui, text, *color, tokens.soft_tint(*color));
}

/// The cert install/uninstall button for the current trust state (disabled if unsupported).
pub(crate) fn cert_button(
    ui: &mut Ui,
    vm: &AppViewModel,
    tokens: &DesignTokens,
) -> Option<SystemAction> {
    if vm.system.cert_pending() {
        ui.spinner();
        return None;
    }
    match vm.system.cert_trust {
        CertTrustStatus::Trusted => {
            let key = if vm.system.confirm_cert_uninstall {
                "system-cert-uninstall-confirm"
            } else {
                "system-cert-uninstall"
            };
            let label = vm.i18n.t(key);
            subtle_button(ui, &label, vm.system.confirm_cert_uninstall, tokens)
                .clicked()
                .then_some(SystemAction::UninstallCert)
        }
        CertTrustStatus::NotTrusted => {
            let label = format!(
                "{} {}",
                icons::SHIELD_CHECK,
                vm.i18n.t("system-cert-install")
            );
            primary_button(ui, &label, tokens)
                .clicked()
                .then_some(SystemAction::InstallCert)
        }
        CertTrustStatus::Unsupported => {
            let label = vm.i18n.t("system-cert-install");
            ui.add_enabled_ui(false, |ui| subtle_button(ui, &label, false, tokens))
                .inner
                .on_disabled_hover_text(vm.i18n.t("system-cert-unsupported-note"));
            None
        }
    }
}

/// System proxy toggle switch (disabled when unsupported).
pub(crate) fn proxy_switch(
    ui: &mut Ui,
    vm: &AppViewModel,
    tokens: &DesignTokens,
) -> Option<SystemAction> {
    let supported = vm.system.proxy.supported;
    let mut on = vm.system.proxy_active();
    let label = vm.i18n.t("system-proxy-toggle");
    let changed = ui
        .add_enabled_ui(supported, |ui| toggle_switch(ui, &mut on, &label, tokens))
        .inner
        .on_disabled_hover_text(vm.i18n.t("system-proxy-unsupported-note"))
        .changed();
    changed.then_some(SystemAction::SetProxy(on))
}

/// Copy row helper that turns a click into a [`SystemAction::Copy`].
pub(crate) fn copy_row(
    ui: &mut Ui,
    vm: &AppViewModel,
    label: &str,
    value: &str,
    tokens: &DesignTokens,
) -> Option<SystemAction> {
    let copy_label = format!("{} {}", icons::COPY, vm.i18n.t("copy-btn"));
    copy_field_row(ui, label, value, &copy_label, tokens)
        .then(|| SystemAction::Copy(value.to_owned()))
}

/// Renders the system integration cards into the settings column. `with_cert` is false when the
/// page already shows the certificate card at the top, so it is not drawn twice.
pub(crate) fn show_system_cards(
    ui: &mut Ui,
    vm: &mut AppViewModel,
    tokens: &DesignTokens,
    with_cert: bool,
) {
    let mut action = None;
    let cards: &[CardFn] = if with_cert {
        &[proxy_card, cert_card, environment_card]
    } else {
        &[proxy_card, environment_card]
    };
    for card in cards {
        if let Some(next) = section_card(ui, tokens, |ui| card(ui, vm, tokens)) {
            action = Some(next);
        }
        ui.add_space(tokens.spacing_md);
    }
    if let Some(notice) = &vm.system.notice {
        let (fill, fg) = if notice.error {
            (tokens.error_bg, tokens.error_fg)
        } else if notice.neutral {
            (tokens.soft_tint(tokens.accent), tokens.text_primary)
        } else {
            (tokens.soft_tint(tokens.status_2xx), tokens.status_2xx)
        };
        banner(ui, fill, tokens, |ui| {
            let message = RichText::new(&notice.message).color(fg).size(12.5);
            ui.add(egui::Label::new(message).wrap().selectable(true));
        });
        ui.add_space(tokens.spacing_md);
    }
    if let Some(action) = action {
        apply_action(&ui.ctx().clone(), vm, action);
    }
}

fn proxy_card(ui: &mut Ui, vm: &AppViewModel, tokens: &DesignTokens) -> Option<SystemAction> {
    let t = |key: &str| vm.i18n.t(key);
    let mut action = None;
    card_header(
        ui,
        &t("system-proxy-title"),
        Some(&t("system-proxy-desc")),
        tokens,
    );
    ui.add_space(4.0);
    let proxy = &vm.system.proxy;
    let desc = if proxy.supported {
        t("system-proxy-toggle-desc")
    } else {
        t("system-proxy-unsupported-note")
    };
    let state = proxy_badge(vm, tokens);
    two_col_row(
        ui,
        170.0,
        |ui| title_block(ui, &t("system-proxy-toggle"), None, &desc, tokens),
        |ui| {
            action = proxy_switch(ui, vm, tokens);
            badge(ui, &state, tokens);
        },
    );
    if let Some(server) = &proxy.server {
        row_divider(ui, tokens);
        two_col_row(
            ui,
            240.0,
            |ui| title_block(ui, &t("system-proxy-server"), None, "", tokens),
            |ui| value_chip(ui, server, false, tokens),
        );
    }
    if let Some(upstream) = &proxy.detected_upstream {
        ui.add_space(tokens.spacing_md);
        banner(ui, tokens.soft_tint(tokens.accent), tokens, |ui| {
            let chained = upstream_row(ui, vm, upstream, false, tokens);
            action = action.take().or(chained);
        });
    }
    row_divider(ui, tokens);
    let mut tray = vm.tray_available && vm.close_to_tray;
    let tray_title = t("system-close-to-tray");
    let tray_desc = if vm.tray_available {
        t("system-close-to-tray-desc")
    } else {
        t("system-close-to-tray-unavailable")
    };
    let tray_changed = two_col_row(
        ui,
        52.0,
        |ui| title_block(ui, &tray_title, None, &tray_desc, tokens),
        |ui| {
            ui.add_enabled_ui(vm.tray_available, |ui| {
                toggle_switch(ui, &mut tray, &tray_title, tokens).changed()
            })
            .inner
        },
    );
    if tray_changed {
        action = Some(SystemAction::CloseToTray(tray));
    }
    action
}

/// The "local trust status" row with its one-click install/uninstall button, shared by every
/// place that tells the user about the certificate.
pub(crate) fn cert_trust_row(
    ui: &mut Ui,
    vm: &AppViewModel,
    tokens: &DesignTokens,
) -> Option<SystemAction> {
    let t = |key: &str| vm.i18n.t(key);
    let desc = match vm.system.cert_trust {
        CertTrustStatus::Trusted => t("system-cert-trusted-desc"),
        CertTrustStatus::NotTrusted if vm.system.needs_system_trust_warning() => {
            t("system-cert-all-users-desc")
        }
        CertTrustStatus::NotTrusted => t("system-cert-not-installed-desc"),
        CertTrustStatus::Unsupported => t("system-cert-unsupported-note"),
    };
    let state = cert_badge(vm, tokens);
    let mut action = None;
    two_col_row(
        ui,
        250.0,
        |ui| title_block(ui, &t("system-cert-status"), None, &desc, tokens),
        |ui| {
            action = cert_button(ui, vm, tokens);
            badge(ui, &state, tokens);
        },
    );
    action
}

fn cert_card(ui: &mut Ui, vm: &AppViewModel, tokens: &DesignTokens) -> Option<SystemAction> {
    let t = |key: &str| vm.i18n.t(key);
    card_header(
        ui,
        &t("system-cert-title"),
        Some(&t("system-cert-desc")),
        tokens,
    );
    ui.add_space(4.0);
    let mut action = cert_trust_row(ui, vm, tokens);
    row_divider(ui, tokens);
    if let Some(dir) = &vm.system.ca_dir {
        let dir = dir.display().to_string();
        action = action.or(copy_row(ui, vm, &t("system-ca-dir"), &dir, tokens));
        ui.add_space(tokens.spacing_sm);
    }
    action.or(cert_download_row(ui, vm, "system-cert-download", tokens))
}

pub(crate) fn cert_download_row(
    ui: &mut Ui,
    vm: &AppViewModel,
    label_key: &str,
    tokens: &DesignTokens,
) -> Option<SystemAction> {
    if !vm
        .runtime()
        .is_plugin_active(mitmora_runtime::ONBOARDING_PLUGIN_ID)
    {
        return None;
    }
    row_divider(ui, tokens);
    copy_row(
        ui,
        vm,
        &vm.i18n.t(label_key),
        &vm.system.onboarding_url,
        tokens,
    )
}

fn environment_card(ui: &mut Ui, vm: &AppViewModel, tokens: &DesignTokens) -> Option<SystemAction> {
    let t = |key: &str| vm.i18n.t(key);
    let mut action = None;
    card_header(
        ui,
        &t("system-env-title"),
        Some(&t("system-env-desc")),
        tokens,
    );
    ui.add_space(4.0);
    let lan = vm.lan_proxy_addresses();
    if lan.is_empty() {
        title_block(
            ui,
            &t("system-lan-title"),
            None,
            &t("system-lan-empty"),
            tokens,
        );
    }
    for addr in &lan {
        action = action.or(copy_row(ui, vm, &t("system-lan-title"), addr, tokens));
        ui.add_space(tokens.spacing_sm);
    }
    row_divider(ui, tokens);
    if let Some(dir) = &vm.system.data_dir {
        let dir = dir.display().to_string();
        action = action.or(copy_row(ui, vm, &t("system-data-dir"), &dir, tokens));
    }
    row_divider(ui, tokens);
    let elevation = if vm.system.elevated {
        (t("system-elevated"), tokens.warning_fg)
    } else {
        (t("system-standard-user"), tokens.text_muted)
    };
    two_col_row(
        ui,
        160.0,
        |ui| {
            title_block(
                ui,
                &t("system-elevation"),
                None,
                &t("system-elevation-desc"),
                tokens,
            )
        },
        |ui| badge(ui, &elevation, tokens),
    );
    row_divider(ui, tokens);
    let open = two_col_row(
        ui,
        160.0,
        |ui| {
            title_block(
                ui,
                &t("system-guide-title"),
                None,
                &t("system-guide-desc"),
                tokens,
            )
        },
        |ui| subtle_button(ui, &t("system-guide-open"), false, tokens).clicked(),
    );
    if open {
        action = Some(SystemAction::OpenGuide);
    }
    action
}

/// One wrapped "upstream detected · chain · (dismiss)" row.
fn upstream_row(
    ui: &mut Ui,
    vm: &AppViewModel,
    upstream: &str,
    dismissible: bool,
    tokens: &DesignTokens,
) -> Option<SystemAction> {
    let mut action = None;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        ui.label(RichText::new(icons::INFO).color(tokens.accent));
        ui.label(
            RichText::new(vm.i18n.t("system-upstream-detected"))
                .color(tokens.text_primary)
                .strong(),
        );
        let upstream = RichText::new(upstream).monospace().color(tokens.text_muted);
        ui.add(egui::Label::new(upstream).selectable(true));
        let pending = vm.system.task_pending();
        let chain = vm.i18n.t("system-chain-upstream");
        if ui
            .add_enabled_ui(!pending, |ui| primary_button(ui, &chain, tokens))
            .inner
            .clicked()
        {
            action = Some(SystemAction::ChainUpstream);
        }
        if dismissible && subtle_button(ui, &vm.i18n.t("tls-fail-dismiss"), false, tokens).clicked()
        {
            action = Some(SystemAction::DismissUpstream);
        }
    });
    action
}

/// Slim dismissible banner below the Flows toolbar offering to chain a detected upstream.
pub(crate) fn show_upstream_banner(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let Some(upstream) = vm.pending_upstream().map(str::to_owned) else {
        return;
    };
    ui.add_space(8.0);
    let action = banner(ui, tokens.soft_tint(tokens.accent), tokens, |ui| {
        upstream_row(ui, vm, &upstream, true, tokens)
    });
    if let Some(action) = action {
        apply_action(&ui.ctx().clone(), vm, action);
    }
}

/// Compact system proxy pill for the Flows toolbar (right-to-left row). Disabled with an
/// explanatory tooltip when the platform cannot change the system proxy.
pub(crate) fn show_proxy_pill(ui: &mut Ui, vm: &mut AppViewModel, tokens: &DesignTokens) {
    let supported = vm.system.proxy.supported;
    let enabled = vm.system.proxy_active();
    let label = vm.i18n.t("toolbar-system-proxy");
    let tip = vm.i18n.t(if enabled {
        "toolbar-system-proxy-on-tip"
    } else {
        "toolbar-system-proxy-off-tip"
    });
    let clicked = ui
        .add_enabled_ui(supported, |ui| {
            capture_pill_button(ui, enabled, &label, tokens)
        })
        .inner
        .on_hover_text(tip)
        .on_disabled_hover_text(vm.i18n.t("system-proxy-unsupported-note"))
        .clicked();
    if clicked {
        vm.toggle_system_proxy();
    }
}
