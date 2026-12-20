//! Toasts float at the top of every page; TLS handshake failures fold into one line.

use egui_kittest::Harness;
use mitmora_runtime::TlsFailureRecord;

use super::*;

fn failure(host: &str, timestamp: f64) -> TlsFailureRecord {
    TlsFailureRecord {
        source: Some([192, 0, 2, 5].into()),
        host: host.into(),
        port: 443,
        sni: Some(host.into()),
        error: "received fatal alert: CertificateUnknown".into(),
        timestamp,
        ignored: false,
    }
}

#[test]
fn toasts_show_at_the_bottom_right_of_every_page_until_closed() {
    for page in [ActivePage::Flows, ActivePage::Capture, ActivePage::Settings] {
        for size in SIZES {
            let mut app = MitmoraApp::new(build_runtime(), Arc::new(NoopMcpController));
            app.vm.set_active_page(page);
            app.vm
                .notify_error("cannot chain the upstream proxy: address in use");
            let items = render_items(app, size);
            let toast = items
                .iter()
                .find(|item| item.text.contains("address in use"))
                .unwrap_or_else(|| panic!("{page:?} {size:?}: toast not shown"));
            assert!(
                toast.rect.top() > size.1 / 2.0 && toast.rect.bottom() <= size.1,
                "{page:?} {size:?}: {:?}",
                toast.rect
            );
            assert!(toast.rect.right() <= size.0 && toast.rect.left() >= size.0 / 2.0);
        }
    }

    let mut app = MitmoraApp::new(build_runtime(), Arc::new(NoopMcpController));
    app.vm.notify("copied");
    let close = app.vm.i18n.t("toast-close");
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    harness.run_steps(2);
    harness.get_by_label(egui_phosphor::regular::X).click();
    harness.run_steps(2);
    assert!(harness.state().vm.toasts.items().is_empty(), "{close}");
}

#[test]
fn tls_failures_show_as_a_toolbar_badge_that_lists_them_and_dismisses_all() {
    for size in SIZES {
        let mut app = MitmoraApp::new(build_runtime(), Arc::new(NoopMcpController));
        app.vm.tls_failures = (0..5)
            .map(|i| failure(&format!("host{i}.mitmora.com"), f64::from(i)))
            .collect();
        let t = |key: &str| app.vm.i18n.t(key);
        let (ignore, dismiss_all, clear) = (
            t("tls-fail-ignore"),
            t("tls-fail-dismiss-all"),
            format!("{} {}", egui_phosphor::regular::TRASH, t("toolbar-clear")),
        );
        let summary = app.vm.i18n.t_with("tls-fail-summary", &[("count", 5)]);
        let badge = format!("{} 5", egui_phosphor::regular::WARNING);
        let mut harness = Harness::builder()
            .with_size(egui::vec2(size.0, size.1))
            .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
        harness.run_steps(2);

        // Only a badge in the toolbar row: nothing pushes the flow list down.
        let items = collect_items(&harness);
        let badge_rect = find(&items, &badge).rect;
        let toolbar = find(&items, &clear).rect;
        assert!(
            (badge_rect.center().y - toolbar.center().y).abs() < 2.0,
            "{size:?}"
        );
        assert!(find_all(&items, &summary).is_empty() && find_all(&items, &ignore).is_empty());

        // Clicking it lists every host with its own buttons, inside the window.
        harness.get_by_label(&badge).click();
        harness.run_steps(2);
        let items = collect_items(&harness);
        let rows: Vec<Item> = find_all(&items, &ignore).into_iter().cloned().collect();
        assert_eq!(rows.len(), 5, "{size:?}");
        assert!(!find_all(&items, &summary).is_empty());
        assert_inside_window(&rows, size);

        harness.get_by_label(&dismiss_all).click();
        harness.run_steps(2);
        assert!(harness.state().vm.active_tls_failures().is_empty());
        assert!(find_all(&collect_items(&harness), &badge).is_empty());
    }
}
