//! Exercises proxy settings with an isolated listener and fake OS proxy.
#![allow(clippy::unwrap_used, reason = "test assertions")]

mod common;
use egui_kittest::kittest::NodeT;

use std::sync::Arc;

use egui::accesskit::Role;
use egui_kittest::{Harness, kittest::Queryable};
use mitmora_runtime::SystemProxySnapshot;
use mitmora_ui::{ActivePage, MitmoraApp, NoopMcpController, SettingsCategory};

#[test]
fn upstream_editor_preserves_the_endpoint_when_switching_dns_policy() {
    use mitmora_runtime::OptionService;

    let fx = common::system_fixture(SystemProxySnapshot::default(), false);
    let mut app = MitmoraApp::new(Arc::clone(&fx.runtime), Arc::new(NoopMcpController));
    app.vm.set_active_page(ActivePage::Settings);
    app.vm.set_settings_category(SettingsCategory::Proxy);
    app.vm.settings_search = "upstream_proxy".into();
    let direct = app.vm.i18n.t("route-direct");
    let local = app.vm.i18n.t("route-local-dns");
    let remote = app.vm.i18n.t("route-proxy-dns");
    let apply = app.vm.i18n.t("settings-apply");
    let mut harness = Harness::builder()
        .with_size(egui::vec2(940.0, 700.0))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    harness.run_steps(4);
    harness
        .root()
        .children_recursive()
        .find(|node| {
            let ak = node.accesskit_node();
            ak.role() == Role::Button && ak.label().is_some_and(|s| s.contains(&direct))
        })
        .expect("outgoing proxy editor")
        .click();
    harness.run_steps(3);
    let choose = |harness: &mut Harness<'static, MitmoraApp>, choice: &str| {
        harness
            .root()
            .children_recursive()
            .find(|node| node.accesskit_node().role() == Role::ComboBox)
            .expect("proxy scheme selector")
            .click();
        harness.run_steps(3);
        harness.get_by_label(choice).click();
        harness.run_steps(3);
    };
    choose(&mut harness, &local);
    harness
        .root()
        .children_recursive()
        .find(|node| {
            let ak = node.accesskit_node();
            ak.role() == Role::TextInput && ak.value().is_none_or(|s| s.is_empty())
        })
        .expect("outgoing proxy address")
        .click();
    harness.run_steps(2);
    harness.event(egui::Event::Text("127.0.0.1:9050".into()));
    harness.run_steps(2);
    choose(&mut harness, &remote);
    let read = || {
        fx.runtime
            .get_option("upstream_proxy")
            .unwrap()
            .value
            .display_text()
    };
    assert!(read().is_empty());
    harness.get_by_role_and_label(Role::Button, &apply).click();
    harness.run_steps(3);
    assert_eq!(read(), "socks5h://127.0.0.1:9050");
}

#[test]
fn editing_the_port_changes_the_live_listener_only_after_apply() {
    let fx = common::system_fixture(SystemProxySnapshot::default(), false);
    let _entered = fx.tokio.enter();
    let mut app = MitmoraApp::new(Arc::clone(&fx.runtime), Arc::new(NoopMcpController));
    app.vm.set_active_page(ActivePage::Settings);
    app.vm.set_settings_category(SettingsCategory::Proxy);
    let old = app.vm.running_proxy_addr().unwrap();
    let next = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let apply = app.vm.i18n.t("settings-apply");
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1100.0, 760.0))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    harness.run_steps(4);
    let port = old.port().to_string();
    harness
        .root()
        .children_recursive()
        .find(|node| {
            let ak = node.accesskit_node();
            ak.role() == Role::Button && ak.label().is_some_and(|v| v.contains(&port))
        })
        .expect("editable HTTP port")
        .click();
    harness.run_steps(3);
    harness
        .root()
        .children_recursive()
        .find(|node| node.accesskit_node().value().as_deref() == Some(port.as_str()))
        .expect("port editor")
        .click();
    harness.run_steps(2);
    for invalid in ["0", "70000", "abc"] {
        harness.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::A);
        harness.event(egui::Event::Text(invalid.to_owned()));
        harness.run_steps(2);
        harness.get_by_role_and_label(Role::Button, &apply).click();
        harness.run_steps(3);
        assert_eq!(harness.state().vm.running_proxy_addr(), Some(old));
        assert!(!harness.state().vm.capture.lan_pending());
        harness
            .root()
            .children_recursive()
            .find(|node| node.accesskit_node().value().as_deref() == Some(invalid))
            .expect("invalid draft stays editable")
            .click();
        harness.run_steps(2);
    }
    harness.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::A);
    harness.event(egui::Event::Text(next.port().to_string()));
    harness.run_steps(2);
    assert_eq!(harness.state().vm.running_proxy_addr(), Some(old));
    // Opening another setting must not erase the unsubmitted port.
    harness
        .state_mut()
        .vm
        .set_settings_category(SettingsCategory::Protocol);
    harness.state_mut().vm.settings_search = "body_size_limit".into();
    harness.run_steps(3);
    harness
        .root()
        .children_recursive()
        .find(|node| {
            let ak = node.accesskit_node();
            ak.role() == Role::Button
                && ak
                    .label()
                    .is_some_and(|v| v.contains(egui_phosphor::regular::PENCIL_SIMPLE))
        })
        .expect("body size editor")
        .click();
    harness.run_steps(3);
    harness.get_by_role_and_label(Role::Button, &apply);
    harness.state_mut().vm.settings_search.clear();
    harness
        .state_mut()
        .vm
        .set_settings_category(SettingsCategory::Proxy);
    harness.run_steps(3);
    let pending = next.port().to_string();
    assert!(
        harness
            .root()
            .children_recursive()
            .any(|node| node.accesskit_node().value().as_deref() == Some(pending.as_str()))
    );
    harness.get_by_role_and_label(Role::Button, &apply).click();
    harness.run_steps(3);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while harness.state().vm.capture.lan_pending() {
        assert!(std::time::Instant::now() < deadline);
        harness.run_steps(1);
    }
    assert_eq!(harness.state().vm.running_proxy_addr(), Some(next));
    std::net::TcpStream::connect(next).unwrap();
}
