//! Layout geometry of Settings → System, the first-run setup guide and the Flows toolbar
//! system proxy pill, rendered against fake OS integration (never the real system).

use egui_kittest::kittest::Queryable;
use egui_phosphor::regular as icons;
use mitmora_runtime::{ModeService, SystemProxySnapshot, SystemService};

use super::*;
use crate::common::{prior_upstream, system_fixture};

#[test]
fn settings_system_category_cards_stack_top_down_right_of_nav() {
    for size in SIZES {
        let fx = system_fixture(prior_upstream(), false);
        let mut app = MitmoraApp::new(Arc::clone(&fx.runtime), Arc::new(NoopMcpController));
        app.vm.set_system_proxy_enabled(true);
        app.vm.settings_category = SettingsCategory::System;
        app.vm.set_active_page(ActivePage::Settings);
        let t = |key: &str| app.vm.i18n.t(key);
        let nav_proxy = t("settings-group-proxy");
        let labels = [
            t("system-proxy-title"),
            t("system-proxy-toggle"),
            t("system-proxy-server"),
            t("system-upstream-detected"),
            t("system-close-to-tray"),
            t("system-cert-title"),
            t("system-cert-status"),
            t("system-cert-download"),
            t("system-env-title"),
            t("system-lan-title"),
            t("system-data-dir"),
            t("system-elevation"),
            t("system-guide-title"),
        ];
        let foreign = t("cert-onboarding");
        let install = format!("{} {}", icons::SHIELD_CHECK, t("system-cert-install"));
        let repeated = [
            "settings-system-desc",
            "system-proxy-desc",
            "system-cert-desc",
            "system-env-desc",
        ]
        .map(t);
        let lan = app.vm.lan_proxy_addresses();
        let items = render_items(app, size);

        assert_no_test_content(&items);
        assert_inside_window(&items, size);
        assert_stacked_column(&items, &labels);
        let nav_right = find(&items, &nav_proxy).rect.right();
        for label in &labels {
            assert!(find(&items, label).rect.left() >= nav_right, "{label:?}");
        }
        assert!(find_all(&items, &foreign).is_empty());
        // The install action sits right of the trust status title, never over it.
        assert_disjoint(find(&items, &install), find(&items, &labels[6]));
        // Card headings carry no subtitle that repeats their first row, and the category page
        // no description that repeats its cards.
        for text in &repeated {
            assert!(find_all(&items, text).is_empty(), "{text:?}");
        }
        // Default loopback listener is not reachable over LAN, so no unreachable LAN address is advertised.
        assert!(lan.is_empty());
        fx.runtime.disable_system_proxy().unwrap();
    }
}

#[test]
fn searching_tray_in_all_settings_shows_the_system_cards() {
    let mut app = MitmoraApp::new(build_runtime(), Arc::new(NoopMcpController));
    app.vm.set_active_page(ActivePage::Settings);
    app.vm.settings_search = app.vm.i18n.t("system-close-to-tray").to_lowercase();
    let t = |key: &str| app.vm.i18n.t(key);
    let labels = [t("system-proxy-title"), t("system-cert-title")];
    let items = render_items(app, (1280.0, 800.0));
    assert_stacked_column(&items, &labels);
}

#[test]
fn onboarding_guide_stacks_steps_inside_window_and_finish_closes_it() {
    for size in SIZES {
        let fx = system_fixture(SystemProxySnapshot::default(), true);
        let app = MitmoraApp::new(Arc::clone(&fx.runtime), Arc::new(NoopMcpController));
        assert!(app.vm.show_onboarding);
        let t = |key: &str| app.vm.i18n.t(key);
        let labels = [
            t("onboarding-title"),
            t("onboarding-step-cert"),
            t("onboarding-step-proxy"),
            t("onboarding-step-lan"),
        ];
        let finish = t("onboarding-finish");
        let skip = t("onboarding-skip");
        let mut harness = Harness::builder()
            .with_size(egui::vec2(size.0, size.1))
            .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
        harness.run_steps(4);
        let items = collect_items(&harness);

        assert_no_test_content(&items);
        assert_inside_window(&items, size);
        assert_stacked_column(&items, &labels);
        for label in labels.iter().chain([&finish, &skip]) {
            let rect = find(&items, label).rect;
            assert!(
                rect.top() >= 0.0 && rect.bottom() <= size.1,
                "{label:?} at {rect:?} leaves a {size:?} window"
            );
        }
        let step3 = find(&items, &labels[3]).rect;
        let finish_rect = find(&items, &finish).rect;
        assert!(
            finish_rect.top() >= step3.bottom(),
            "footer sits below the steps"
        );
        assert!(find(&items, &skip).rect.right() <= finish_rect.left());
        assert!(!find_all(&items, "http://mitmora.local/").is_empty());

        harness
            .get_by_role_and_label(egui::accesskit::Role::Button, &finish)
            .click();
        harness.run_steps(2);
        assert!(!harness.state().vm.show_onboarding);
        assert!(!fx.runtime.needs_onboarding());
    }
}

#[test]
fn lan_endpoint_matches_in_toolbar_empty_state_and_status_bar() {
    for size in SIZES {
        let fx = system_fixture(SystemProxySnapshot::default(), false);
        let mode = fx.tokio.block_on(fx.runtime.set_proxy_lan(true)).unwrap();
        let app = MitmoraApp::new(Arc::clone(&fx.runtime), Arc::new(NoopMcpController));
        let address = format!("192.168.1.20:{}", mode.listen_addr.unwrap().port());
        let toolbar = format!("{}  {address}", icons::GLOBE_SIMPLE);
        let status = format!("{} {address}", app.vm.i18n.t("status-proxy"));
        let items = render_items(app, size);
        assert_inside_window(&items, size);
        for text in [toolbar, address, status] {
            find(&items, &text);
        }
    }
}

#[test]
fn flows_toolbar_row_with_system_proxy_pill_fits_narrow_window() {
    for size in SIZES {
        let fx = system_fixture(prior_upstream(), false);
        let mut app = MitmoraApp::new(Arc::clone(&fx.runtime), Arc::new(NoopMcpController));
        app.vm.set_system_proxy_enabled(true);
        app.vm.dispatch_action(UiActionId::ToggleIntercept);
        app.vm.modes = fx.runtime.modes();
        let t = |key: &str| app.vm.i18n.t(key);
        let row = [
            t("toolbar-capturing"),
            format!("{} {}", icons::HAND_PALM, t("toolbar-intercept")),
            format!("{} {}", icons::TRASH, t("toolbar-clear")),
            t("toolbar-system-proxy"),
            format!("{}  {}", icons::GLOBE_SIMPLE, app.vm.primary_proxy_addr()),
        ];
        let chain = t("system-chain-upstream");
        let items = render_items(app, size);

        assert_no_test_content(&items);
        assert_inside_window(&items, size);
        let rects: Vec<&Item> = row.iter().map(|label| find(&items, label)).collect();
        for pair in rects.windows(2) {
            assert!(
                pair[1].rect.left() >= pair[0].rect.right(),
                "{:?} must sit right of {:?}",
                pair[1],
                pair[0]
            );
            assert!((pair[1].rect.center().y - pair[0].rect.center().y).abs() < 1.0);
        }
        // The upstream banner sits below the toolbar row.
        assert!(find(&items, &chain).rect.top() >= rects[0].rect.bottom());
        fx.runtime.disable_system_proxy().unwrap();
    }
}

/// Every place that tells the user about the certificate offers the one-click install, not only
/// Settings → System: the HTTPS certificate card (TLS and All categories) and the empty flow list.
#[test]
fn every_certificate_hint_offers_one_click_install() {
    let pages: [(&str, Option<SettingsCategory>); 4] = [
        ("tls", Some(SettingsCategory::Tls)),
        ("all", Some(SettingsCategory::All)),
        ("system", Some(SettingsCategory::System)),
        ("empty flows", None),
    ];
    for (name, category) in pages {
        let fx = system_fixture(prior_upstream(), false);
        let mut app = MitmoraApp::new(Arc::clone(&fx.runtime), Arc::new(NoopMcpController));
        if let Some(category) = category {
            app.vm.settings_category = category;
            app.vm.set_active_page(ActivePage::Settings);
        }
        let install = format!(
            "{} {}",
            icons::SHIELD_CHECK,
            app.vm.i18n.t("system-cert-install")
        );
        let mut harness = Harness::builder()
            .with_size(egui::vec2(1280.0, 800.0))
            .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
        harness.run_steps(4);
        let items = collect_items(&harness);
        assert_eq!(
            find_all(&items, &install).len(),
            1,
            "{name}: one install button"
        );

        harness.get_by_label(&install).click();
        harness.run_steps(3);
        let start = std::time::Instant::now();
        while harness.state().vm.system.cert_pending() {
            assert!(start.elapsed().as_secs() < 5);
            harness.run_steps(1);
        }
        assert_eq!(
            fx.runtime.cert_trust_status(),
            mitmora_runtime::CertTrustStatus::Trusted,
            "{name}: clicking installs the certificate"
        );
        let items = collect_items(&harness);
        assert!(
            find_all(&items, &install).is_empty(),
            "{name}: button turns into uninstall"
        );
    }
}
