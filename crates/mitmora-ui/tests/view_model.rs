#![allow(
    clippy::unwrap_used,
    reason = "integration tests and their helpers fail by panicking"
)]

#[cfg(test)]
mod common;
#[path = "view_model/editor.rs"]
mod editor;
#[path = "view_model/payload.rs"]
mod payload;
#[path = "view_model/search.rs"]
mod search;
#[path = "view_model/sessions.rs"]
mod sessions;

use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use mitmora_model::{
    Body, ClientConn, Flow, FlowId, Headers, HttpFlow, Request, Response, ServerConn,
};
use std::sync::{Mutex, PoisonError};

use mitmora_runtime::{
    BusEvent, CertTrustStatus, EventService, ExportFormat, FlowService, OptionService, Runtime,
    RuntimeConfig, SystemProxySnapshot, SystemService,
};
use mitmora_ui::{
    ActivePage, AppViewModel, DesktopHost, FlowColumnId, FlowRow, HostCommand, Locale, MitmoraApp,
    NoopMcpController, QuickFilter, SettingsCategory, ThemePreference, UiActionId,
};

fn make_http_flow(
    host: &str,
    path: &str,
    status: u16,
    content_type: &'static str,
    body: &'static str,
) -> Flow {
    let addr = SocketAddr::from(([127, 0, 0, 1], 42000));
    let mut headers = Headers::new();
    headers.append("Host", host.to_owned());
    headers.append("Cookie", "sid=abc; theme=dark");
    let request = Request {
        host: host.to_owned(),
        port: 443,
        method: Bytes::from_static(b"GET"),
        scheme: Bytes::from_static(b"https"),
        authority: Bytes::new(),
        path: Bytes::copy_from_slice(path.as_bytes()),
        http_version: Bytes::from_static(b"HTTP/1.1"),
        headers,
        body: Body::Empty,
        trailers: None,
        stream: false,
        timestamp_start: Some(10.0),
        timestamp_end: Some(10.01),
    };
    let mut flow = HttpFlow::new(
        ClientConn::new(addr, addr, 10.0),
        ServerConn::new(Some((host.to_owned(), 443))),
        request,
        10.0,
    );
    flow.live = false;
    let mut resp_headers = Headers::new();
    resp_headers.append("Content-Type", content_type);
    resp_headers.append("Set-Cookie", "token=xyz; Path=/");
    let mut resp = Response::new(status, resp_headers, body);
    resp.timestamp_start = Some(10.05);
    resp.timestamp_end = Some(10.12);
    flow.response = Some(resp);
    Flow::Http(flow)
}

#[test]
fn clearing_a_filtered_capture_cancels_breakpoints_only_after_confirmation() {
    use mitmora_ui::model::review::ReviewSummary;
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    let fixture = common::system_fixture(SystemProxySnapshot::default(), false);
    let runtime = &fixture.runtime;
    let mut vm = AppViewModel::new(Arc::clone(runtime), Arc::new(NoopMcpController));
    vm.intercept_filter_text = "~u /hold".into();
    vm.apply_intercept_filter();
    let proxy = vm.running_proxy_addr().unwrap();
    for i in 0..98 {
        let path = if i < 8 { "/visible" } else { "/other" };
        runtime
            .store()
            .upsert(make_http_flow("example.org", path, 200, "text/plain", ""));
    }
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = origin.local_addr().unwrap();
    let mut clients = Vec::new();
    for i in 0..2 {
        let mut client = TcpStream::connect(proxy).unwrap();
        write!(
            client,
            "GET http://{target}/hold/{i} HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        clients.push(client);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while vm.intercepted_count() != 2 || runtime.store().len() != 100 {
        assert!(
            Instant::now() < deadline,
            "both proxy requests must reach the breakpoint"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    vm.reload_all_flows();
    vm.set_query("/visible".into());
    vm.dispatch_action(UiActionId::ClearFlows);
    assert_eq!(
        vm.review_summary(),
        Some(ReviewSummary::Clear {
            total: 100,
            hidden: 92,
            intercepted: 2,
        })
    );
    vm.cancel_flow_review();
    assert_eq!(runtime.store().len(), 100);
    assert_eq!(vm.intercepted_count(), 2);
    vm.set_query(String::new());
    assert_eq!(vm.visible_ids().len(), 100);
    vm.dispatch_action(UiActionId::ClearFlows);
    vm.confirm_flow_review();
    assert_eq!(vm.intercepted_count(), 0);
    for client in clients {
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut byte = [0; 1];
        let closed = client.peek(&mut byte);
        assert!(
            matches!(closed, Ok(0))
                || matches!(&closed, Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset),
            "expected the held connection to close, got {closed:?}"
        );
    }
    assert!(
        runtime.store().is_empty(),
        "final proxy callbacks repopulated the cleared list"
    );
    assert!(runtime.device_reports().is_empty());
}

#[test]
fn clearing_flows_releases_rows_rendered_bodies_and_edit_drafts() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let mut vm = AppViewModel::new(Arc::clone(&runtime), Arc::new(NoopMcpController));
    for external in [false, true] {
        let flow = make_http_flow("example.org", "/", 200, "text/plain", "captured body");
        let id = flow.id();
        runtime.store().upsert(flow);
        vm.reload_all_flows();
        vm.select_flow(Some(id));
        assert_eq!(vm.draft.resp_body.text, "captured body");
        assert!(vm.detail_cache.resp_rendered.is_some());
        if external {
            runtime.clear();
            vm.poll_events();
        } else {
            vm.dispatch_action(UiActionId::ClearFlows);
            assert!(vm.review_summary().is_some());
            vm.confirm_flow_review();
        }
        assert_eq!(vm.rows.capacity(), 0);
        assert_eq!(vm.visible.capacity(), 0);
        assert!(vm.detail_cache.resp_rendered.is_none());
        assert!(vm.draft.resp_body.text.is_empty());
        assert!(vm.draft.baseline.is_none());
        vm.poll_events();
    }
}

#[test]
fn view_model_filters_edits_diffs_exports_and_handles_tls_failures() {
    let runtime = Arc::new(
        Runtime::build(RuntimeConfig {
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );
    let mut vm = AppViewModel::new(Arc::clone(&runtime), Arc::new(NoopMcpController));

    let f1 = make_http_flow(
        "api.mitmora.com",
        "/v1/users?page=2&limit=10",
        200,
        "application/json",
        r#"{"ok":true}"#,
    );
    let f2 = make_http_flow(
        "cdn.mitmora.com",
        "/app.js",
        500,
        "application/javascript",
        "console.log(1);",
    );
    let id1 = f1.id();
    let id2 = f2.id();
    runtime.store().upsert(f1.clone());
    runtime.publish(BusEvent::FlowAdded(Arc::new(f1)));
    runtime.store().upsert(f2.clone());
    runtime.publish(BusEvent::FlowAdded(Arc::new(f2)));

    assert!(vm.poll_events());
    assert_eq!(vm.rows.len(), 2);
    assert_eq!(vm.visible.len(), 2);

    // Quick filters (FR-VIEW-006).
    vm.set_quick_filter(QuickFilter::Xhr);
    assert_eq!(vm.visible.len(), 1);
    assert_eq!(vm.rows[vm.visible[0]].id, id1);

    vm.set_quick_filter(QuickFilter::Errors);
    assert_eq!(vm.visible.len(), 1);
    assert_eq!(vm.rows[vm.visible[0]].id, id2);
    vm.set_quick_filter(QuickFilter::All);

    // Filter expression + error column reporting (FR-VIEW-005).
    vm.set_filter_text("~c 200".into());
    assert!(vm.filter_error.is_none());
    assert_eq!(vm.visible.len(), 1);

    vm.set_filter_text("~badop".into());
    assert!(vm.filter_error.is_some());
    vm.set_filter_text(String::new());

    // One search box: `~…` is a filter expression, anything else a plain search.
    vm.set_query(" ~c 200".into());
    assert!(vm.query_is_expression() && vm.search_text.is_empty());
    assert_eq!(vm.filter_text, " ~c 200");
    assert_eq!(vm.visible.len(), 1);
    vm.set_query("!~c 200".into());
    assert!(vm.query_is_expression() && vm.filter_error.is_none());
    vm.set_query("~badop".into());
    assert!(vm.filter_error.is_some());
    vm.set_query("~c 2".into());
    vm.set_query("zzz-no-such-flow".into());
    assert!(!vm.query_is_expression() && vm.filter_text.is_empty());
    assert!(vm.filter_error.is_none() && vm.visible.is_empty());
    vm.set_query(String::new());
    assert_eq!(vm.visible.len(), vm.rows.len());

    // Selection, ContentView rendering, mark/comment, diff and cURL export.
    vm.select_flow(Some(id1));
    assert!(vm.detail_cache.resp_rendered.is_some());
    vm.draft.mark = ":star:".into();
    vm.draft.comment = "checked".into();
    vm.save_mark_and_comment();

    // Shared service layer sees the update immediately (FR-MCP-006).
    let stored = runtime.get(id1).unwrap();
    let Flow::Http(http) = stored.as_ref() else {
        unreachable!()
    };
    assert_eq!(http.marked, ":star:");
    assert_eq!(http.comment, "checked");

    // Cookies (FR-VIEW-003); query parsing is covered in `mitmora-model`.
    assert_eq!(http.request.cookies().len(), 2);

    // Diff between id1 and id2 (FR-VIEW-009).
    vm.dispatch_action(UiActionId::PinForDiff);
    vm.select_flow(Some(id2));
    assert!(vm.diff_result.is_some());

    // Copy as cURL (FR-VIEW-010).
    vm.dispatch_action(UiActionId::CopyAs(ExportFormat::Curl));
    assert!(
        vm.last_exported
            .as_deref()
            .unwrap()
            .contains("https://cdn.mitmora.com/app.js")
    );
    // Other actions never bring an earlier export back, and a failed export clears it.
    vm.last_exported.take();
    vm.dispatch_action(UiActionId::PinForDiff);
    assert!(vm.last_exported.is_none());
    vm.select_flow(None);
    vm.last_exported = Some("stale".into());
    vm.dispatch_action(UiActionId::CopyAs(ExportFormat::Curl));
    assert!(
        vm.last_exported.is_none(),
        "nothing is copied without a fresh export"
    );
    vm.select_flow(Some(id2));

    // One-click ignore on TLS failure (FR-TLS-006).
    vm.ignore_tls_failure("pinned.mitmora.com", 443);
    let ignore_opt = runtime.get_option("ignore_hosts").unwrap();
    assert!(ignore_opt.value.display_text().contains("pinned"));

    // Locale and theme switching (FR-UI-002/003).
    assert_eq!(vm.i18n.locale(), Locale::ZhCn);
    vm.dispatch_action(UiActionId::ToggleLocale);
    assert_eq!(vm.i18n.locale(), Locale::En);
    vm.dispatch_action(UiActionId::CycleTheme);
    assert_eq!(vm.theme_pref, ThemePreference::Light);

    // MCP toggle via injected controller.
    assert!(!vm.mcp_status.running);
    vm.toggle_mcp();
    assert!(vm.mcp_status.running);
    vm.toggle_mcp();
    assert!(!vm.mcp_status.running);

    // MCP lives inside Settings: the toggle action opens Settings → MCP and back.
    vm.dispatch_action(UiActionId::ToggleMcpPanel);
    assert_eq!(vm.active_page, ActivePage::Settings);
    assert_eq!(vm.settings_category, SettingsCategory::Mcp);
    vm.dispatch_action(UiActionId::ToggleMcpPanel);
    assert_eq!(vm.active_page, ActivePage::Flows);
    vm.settings_search = "proxy".into();
    vm.open_mcp_settings();
    assert!(
        vm.settings_search.is_empty(),
        "jumping to MCP clears the search"
    );
    assert_eq!(vm.settings_category, SettingsCategory::Mcp);

    // Sorting and clear.
    vm.toggle_sort(FlowColumnId::Status);
    vm.dispatch_action(UiActionId::ClearFlows);
    assert!(vm.review_summary().is_some());
    vm.confirm_flow_review();
    assert!(vm.rows.is_empty());
}

#[test]
fn performance_filters_and_sorts_100k_flows() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let mut vm = AppViewModel::new(runtime, Arc::new(NoopMcpController));

    let count = 100_000usize;
    let rows: Vec<FlowRow> = (0..count)
        .map(|i| {
            let is_err = i % 20 == 0;
            let host = format!("svc-{}.mitmora.com", i % 50);
            let path = format!("/api/v1/item/{i}");
            let search_haystack = format!("{host}{path}");
            FlowRow {
                index: i + 1,
                id: FlowId::new(),
                mark: String::new(),
                method: if i % 3 == 0 { "POST" } else { "GET" }.into(),
                host,
                path,
                status: Some(if is_err { 502 } else { 200 }),
                content_type: if i % 5 == 0 { "js" } else { "json" }.into(),
                size: (i % 8192) as u64,
                duration_ms: Some((i % 300) as u64),
                timestamp_created: 1_700_000_000.0 + i as f64 * 0.001,
                intercepted: false,
                has_error: is_err,
                is_websocket: false,
                websocket_active: false,
                source: None,
                is_http: true,
                message_count: None,
                search_haystack,
                process: String::new(),
                pid: None,
            }
        })
        .collect();

    vm.load_rows_for_benchmark(rows);
    assert_eq!(vm.visible.len(), count);

    let start = Instant::now();
    vm.set_quick_filter(QuickFilter::Errors);
    vm.set_search_text("svc-10".into());
    vm.toggle_sort(FlowColumnId::Size);
    let elapsed = start.elapsed();
    writeln!(
        std::io::stdout(),
        "100k list filter, search and sort ms={:.3}",
        elapsed.as_secs_f64() * 1_000.0
    )
    .unwrap();

    assert!(!vm.visible.is_empty());
    assert!(
        elapsed.as_millis() < 500,
        "100k flow filter+search+sort took {elapsed:?}, exceeding 500ms NFR-PERF-004 budget"
    );
}

#[test]
fn plugin_page_manages_repositories_catalog_order_and_install_errors() {
    use mitmora_runtime::{PluginId, PluginService};
    use mitmora_ui::{CatalogAction, PluginTab};

    let examples =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../plugins/examples");
    let runtime = Arc::new(
        Runtime::build(RuntimeConfig {
            dev_plugin_dirs: vec![examples.join("theme-sunset")],
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );
    let mut vm = AppViewModel::new(Arc::clone(&runtime), Arc::new(NoopMcpController));
    let sunset: PluginId = "com.mitmora.theme.sunset".parse().unwrap();

    // A custom repository listing a third-party theme and a plugin posing as official.
    let index = std::env::temp_dir().join(format!("mitmora-ui-repo-{}.json", std::process::id()));
    std::fs::write(
        &index,
        r#"{"plugins":[
            {"id":"io.github.tester.dusk","name":"Dusk","version":"1.4.0",
             "downloadUrl":"https://plugins.mitmora.com/dusk-1.4.0.mitmora-plugin"},
            {"id":"com.mitmora.theme.sunset","name":"Sunset","version":"9.0.0",
             "downloadUrl":"https://plugins.mitmora.com/fake.mitmora-plugin"}]}"#,
    )
    .unwrap();
    let url = format!("file://{}", index.display());
    vm.plugin_page.repository_input = "not a url".into();
    vm.add_plugin_repository();
    assert_eq!(vm.plugin_page.repository_error, Some("plugin-repo-invalid"));
    vm.plugin_page.repository_input = url.clone();
    vm.add_plugin_repository();
    assert_eq!(runtime.plugin_repositories(), vec![url.clone()]);
    assert!(
        vm.plugin_page.catalog.is_none(),
        "never reads repositories on its own"
    );
    vm.set_plugin_tab(PluginTab::Repository);
    settle_plugin_tasks(&mut vm);
    let catalog = vm.plugin_page.catalog.clone().unwrap();
    std::fs::remove_file(&index).ok();
    let listed: Vec<&str> = catalog
        .plugins
        .iter()
        .map(|p| p.plugin.id.as_str())
        .collect();
    assert_eq!(
        listed,
        ["io.github.tester.dusk"],
        "official ids only from the official index"
    );
    assert_eq!(
        vm.catalog_action(&catalog.plugins[0]),
        CatalogAction::Install
    );
    vm.remove_plugin_repository(0);
    assert!(runtime.plugin_repositories().is_empty());

    // Enable switch and priority order go straight to the runtime.
    vm.set_plugin_enabled_from_ui(&sunset, false);
    assert!(!vm.plugin(&sunset).unwrap().enabled);
    vm.set_plugin_enabled_from_ui(&sunset, true);
    assert!(vm.plugin(&sunset).unwrap().enabled);
    let before = vm.plugins.iter().position(|p| p.id == sunset).unwrap();
    vm.move_plugin(&sunset, -1);
    let after = vm.plugins.iter().position(|p| p.id == sunset).unwrap();
    assert!(after < before, "moved up from {before} to {after}");

    // A missing package fails the preview with a visible error instead of installing.
    vm.install_plugin_from_path("D:\\missing\\demo.mitmora-plugin", false);
    settle_plugin_tasks(&mut vm);
    let notice = vm.plugin_page.notice.clone().unwrap();
    assert!(notice.is_error && notice.detail.is_some());
    assert!(vm.plugin_page.pending_install.is_none());

    // Details expand with logs and collapse again.
    vm.toggle_plugin_details(&sunset);
    assert!(vm.plugin_page.logs.contains_key(&sunset));
    vm.toggle_plugin_details(&sunset);
    assert!(vm.plugin_page.expanded.is_empty());
}

#[test]
fn plugin_resources_fall_back_even_when_the_plugin_change_event_was_dropped() {
    use mitmora_runtime::PluginService;
    use mitmora_ui::ThemeChoice;

    let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/examples");
    let runtime = Arc::new(
        Runtime::build(RuntimeConfig {
            dev_plugin_dirs: vec![examples.join("locale-ja"), examples.join("theme-sunset")],
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );
    let mut vm = AppViewModel::new(Arc::clone(&runtime), Arc::new(NoopMcpController));
    assert!(vm.i18n.set_language("ja"));
    let theme = vm.plugin_themes[0].key.clone();
    vm.set_theme_choice(ThemeChoice::Plugin(theme.clone()));
    assert_eq!(vm.theme_choice(), ThemeChoice::Plugin(theme));

    for id in ["com.mitmora.locale.ja", "com.mitmora.theme.sunset"] {
        runtime
            .set_plugin_enabled(&id.parse().unwrap(), false)
            .unwrap();
    }
    for _ in 0..8192 {
        runtime.publish(BusEvent::FlowsCleared);
    }
    vm.poll_events();
    assert_eq!(vm.i18n.language_code(), Locale::default().code());
    assert!(!vm.i18n.set_language("ja"));
    assert!(vm.i18n.languages().iter().all(|item| item.code != "ja"));
    assert!(vm.plugin_themes.is_empty());
    assert_eq!(
        vm.theme_choice(),
        ThemeChoice::Builtin(ThemePreference::System)
    );

    let locale = "com.mitmora.locale.ja".parse().unwrap();
    vm.set_plugin_enabled_from_ui(&locale, true);
    assert!(vm.i18n.set_language("ja"));
    vm.set_plugin_enabled_from_ui(&locale, false);
    assert!(!vm.i18n.set_language("ja"));
    assert_eq!(vm.i18n.language_code(), Locale::default().code());
}

fn host_frame(
    app: &mut MitmoraApp,
    ctx: &egui::Context,
    close: bool,
) -> Vec<egui::ViewportCommand> {
    let mut input = egui::RawInput::default();
    if close {
        input
            .viewports
            .entry(egui::ViewportId::ROOT)
            .or_default()
            .events
            .push(egui::ViewportEvent::Close);
    }
    let output = ctx.run(input, |ctx| app.pump_host(ctx));
    output
        .viewport_output
        .get(&egui::ViewportId::ROOT)
        .map(|vp| vp.commands.clone())
        .unwrap_or_default()
}

/// Desktop shell double that replays queued commands and records proxy reports.
#[derive(Default)]
struct FakeHost {
    queued: Mutex<Vec<HostCommand>>,
    reported: Mutex<Vec<bool>>,
}

impl DesktopHost for FakeHost {
    fn poll_commands(&self) -> Vec<HostCommand> {
        std::mem::take(&mut *self.queued.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn set_proxy_enabled(&self, enabled: bool) {
        self.reported
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(enabled);
    }
}

#[test]
fn changing_port_updates_managed_system_proxy_and_restores_previous_proxy() {
    let prior = common::prior_upstream();
    let fx = common::system_fixture(prior.clone(), false);
    let mut vm = AppViewModel::new(Arc::clone(&fx.runtime), Arc::new(NoopMcpController));
    vm.toggle_system_proxy();
    assert!(vm.system.proxy_active());
    let addr = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    fx.tokio.block_on(async {
        vm.set_proxy_port(addr.port());
        while vm.capture.lan_pending() || vm.system.waiting() {
            tokio::task::yield_now().await;
            vm.poll_capture_tasks();
            vm.poll_system_tasks();
        }
    });
    assert_eq!(vm.running_proxy_addr(), Some(addr));
    assert_eq!(vm.system.proxy.server, Some(addr.to_string()));
    assert!(vm.system.proxy_active());
    vm.set_system_proxy_enabled(false);
    assert_eq!(vm.system.proxy.server, prior.server);
}

#[test]
fn lan_switch_shows_the_client_endpoint_and_keeps_the_os_proxy_local() {
    let fx = common::system_fixture(SystemProxySnapshot::default(), false);
    let mut vm = AppViewModel::new(Arc::clone(&fx.runtime), Arc::new(NoopMcpController));
    let local = vm.primary_proxy_addr();
    let port = vm.running_proxy_addr().unwrap().port();
    vm.toggle_system_proxy();
    assert!(vm.system.proxy_active());
    for enabled in [true, false] {
        fx.tokio.block_on(async {
            vm.set_proxy_lan(enabled);
            while vm.capture.lan_pending() || vm.system.waiting() {
                tokio::task::yield_now().await;
                vm.poll_capture_tasks();
                vm.poll_system_tasks();
            }
        });
        assert!(vm.system.proxy_active());
        assert_eq!(vm.system.proxy.server.as_deref(), Some(local.as_str()));
        if enabled {
            let lan = format!("192.168.1.20:{port}");
            assert_eq!(vm.primary_proxy_addr(), lan);
            assert_eq!(vm.lan_proxy_addresses(), [lan]);
        } else {
            assert_eq!(vm.primary_proxy_addr(), local);
            assert!(vm.lan_proxy_addresses().is_empty());
        }
    }
}

#[test]
fn system_proxy_toggle_detects_upstream_and_restores_prior_settings() {
    let fx = common::system_fixture(common::prior_upstream(), false);
    let mut vm = AppViewModel::new(Arc::clone(&fx.runtime), Arc::new(NoopMcpController));
    // The OS proxy is on, but it belongs to another client (e.g. a VPN), not Mitmora.
    assert!(vm.system.proxy.supported && vm.system.proxy.enabled);
    assert!(!vm.system.proxy_active());
    assert!(vm.close_to_tray, "close to tray defaults to on");

    vm.toggle_system_proxy();
    assert!(vm.system.proxy_active());
    assert!(vm.system.proxy.owned_by_mitmora);
    assert_eq!(
        vm.system.proxy.server.as_deref(),
        Some(vm.primary_proxy_addr().as_str())
    );
    assert_eq!(vm.pending_upstream(), Some("http://10.0.0.5:7890"));
    assert!(!vm.system.notice.as_ref().unwrap().error);

    // Without an ambient Tokio runtime chaining reports an error instead of panicking.
    vm.chain_detected_upstream();
    assert!(vm.system.notice.as_ref().unwrap().error);
    // The failure is raised as a toast, visible whatever page is open.
    let toast = vm.toasts.items().last().unwrap();
    assert_eq!(toast.level, mitmora_ui::ToastLevel::Error);
    assert!(
        toast
            .message
            .starts_with(&vm.i18n.t("system-chain-no-runtime"))
    );
    assert!(!vm.system.task_pending());
    vm.dismiss_upstream_banner();
    assert_eq!(vm.pending_upstream(), None);

    vm.toggle_system_proxy();
    assert!(!vm.system.proxy_active());
    assert_eq!(*fx.proxy.0.lock().unwrap(), common::prior_upstream());
    assert_eq!(vm.system.proxy.detected_upstream, None);
}

fn finish_cert_task(vm: &mut AppViewModel) {
    let started = Instant::now();
    while vm.system.cert_pending() {
        assert!(
            started.elapsed().as_secs() < 5,
            "certificate worker timed out"
        );
        vm.poll_system_tasks();
        std::thread::yield_now();
    }
}

#[test]
fn unsupported_platform_reports_system_actions_without_changing_state() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let mut vm = AppViewModel::new(runtime, Arc::new(NoopMcpController));
    assert!(
        !vm.show_onboarding,
        "test runtimes never show the first-run guide"
    );
    vm.toggle_system_proxy();
    assert!(!vm.system.proxy_active());
    assert!(vm.system.notice.as_ref().unwrap().error);
    vm.install_ca_cert();
    finish_cert_task(&mut vm);
    assert_eq!(vm.system.cert_trust, CertTrustStatus::Unsupported);
    assert!(vm.system.notice.as_ref().unwrap().error);
}

#[test]
fn certificate_warning_follows_the_store_scope_and_installation_state() {
    for system_wide in [false, true] {
        let runtime = Runtime::build(RuntimeConfig {
            cert_trust: Box::new(common::FakeTrust {
                system_wide,
                ..Default::default()
            }),
            ..RuntimeConfig::default()
        })
        .unwrap();
        let mut vm = AppViewModel::new(Arc::new(runtime), Arc::new(NoopMcpController));
        assert_eq!(vm.system.needs_system_trust_warning(), system_wide);
        vm.install_ca_cert();
        finish_cert_task(&mut vm);
        assert!(!vm.system.needs_system_trust_warning());
    }
}

#[test]
fn cert_install_and_uninstall_refresh_trust_status() {
    let fx = common::system_fixture(SystemProxySnapshot::default(), false);
    let mut vm = AppViewModel::new(Arc::clone(&fx.runtime), Arc::new(NoopMcpController));
    assert_eq!(vm.system.cert_trust, CertTrustStatus::NotTrusted);
    vm.install_ca_cert();
    assert!(vm.system.cert_pending());
    vm.uninstall_ca_cert(); // ignored while authorization is pending
    finish_cert_task(&mut vm);
    assert_eq!(vm.system.cert_trust, CertTrustStatus::Trusted);
    vm.uninstall_ca_cert();
    finish_cert_task(&mut vm);
    assert_eq!(vm.system.cert_trust, CertTrustStatus::NotTrusted);
    // Loopback-only listener must not advertise unreachable LAN addresses (#3).
    assert!(vm.lan_proxy_addresses().is_empty());
    assert_eq!(vm.system.onboarding_url, "http://c.mitmora.com/");
}

#[test]
fn onboarding_opens_on_first_run_and_completes_once() {
    let fx = common::system_fixture(SystemProxySnapshot::default(), true);
    let mut vm = AppViewModel::new(Arc::clone(&fx.runtime), Arc::new(NoopMcpController));
    assert!(vm.show_onboarding);
    vm.complete_onboarding();
    assert!(!vm.show_onboarding);
    assert!(!fx.runtime.needs_onboarding());
    assert!(fx.scratch.path().join("onboarding-done").is_file());
    vm.open_onboarding();
    assert!(vm.show_onboarding);
}

#[test]
fn proxy_captures_while_the_tray_window_is_not_rendering() {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    let fx = common::system_fixture(SystemProxySnapshot::default(), false);
    let host = Arc::new(FakeHost::default());
    let mut app = MitmoraApp::new_with_host(
        Arc::clone(&fx.runtime),
        Arc::new(NoopMcpController),
        host.clone(),
    );
    let ctx = egui::Context::default();
    host.queued
        .lock()
        .unwrap()
        .push(HostCommand::TrayAvailable(true));
    assert!(host_frame(&mut app, &ctx, true).contains(&egui::ViewportCommand::Visible(false)));
    let proxy = app.vm.running_proxy_addr().unwrap();

    // No UI frames between hiding the window and receiving the response.
    fx.tokio.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = origin.local_addr().unwrap();
            let mut client = TcpStream::connect(proxy).await.unwrap();
            let request = format!(
                "GET http://{addr}/tray HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
            );
            client.write_all(request.as_bytes()).await.unwrap();
            let (mut server, _) = origin.accept().await.unwrap();
            let mut headers = [0; 1024];
            let _ = server.read(&mut headers).await.unwrap();
            server
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert!(response.starts_with(b"HTTP/1.1 204"));
        })
        .await
        .unwrap();
    });

    host.queued.lock().unwrap().push(HostCommand::ShowWindow);
    assert!(host_frame(&mut app, &ctx, false).contains(&egui::ViewportCommand::Visible(true)));
    app.vm.poll_events();
    assert_eq!(app.vm.rows.len(), 1);
    assert_eq!(app.vm.rows[0].status, Some(204));
}

#[test]
fn host_commands_toggle_proxy_show_window_and_quit_past_the_tray() {
    let fx = common::system_fixture(SystemProxySnapshot::default(), false);
    let host = Arc::new(FakeHost::default());
    let mut app = MitmoraApp::new_with_host(
        Arc::clone(&fx.runtime),
        Arc::new(NoopMcpController),
        Arc::clone(&host) as Arc<dyn DesktopHost>,
    );
    let ctx = egui::Context::default();

    host_frame(&mut app, &ctx, false);
    assert_eq!(*host.reported.lock().unwrap(), vec![false]);

    host.queued
        .lock()
        .unwrap()
        .push(HostCommand::ToggleSystemProxy);
    host_frame(&mut app, &ctx, false);
    assert!(app.vm.system.proxy_active());
    assert_eq!(*host.reported.lock().unwrap(), vec![false, true]);

    host.queued.lock().unwrap().push(HostCommand::ShowWindow);
    let commands = host_frame(&mut app, &ctx, false);
    assert!(commands.contains(&egui::ViewportCommand::Visible(true)));
    assert!(commands.contains(&egui::ViewportCommand::Focus));

    // Closing the window hides it to the tray...
    host.queued
        .lock()
        .unwrap()
        .push(HostCommand::TrayAvailable(true));
    let commands = host_frame(&mut app, &ctx, true);
    assert!(commands.contains(&egui::ViewportCommand::CancelClose));
    assert!(commands.contains(&egui::ViewportCommand::Visible(false)));
    assert!(!app.is_quitting());

    // A disappearing panel must not strand a hidden application or reset the preference.
    host.queued
        .lock()
        .unwrap()
        .push(HostCommand::TrayAvailable(false));
    let commands = host_frame(&mut app, &ctx, false);
    assert!(commands.contains(&egui::ViewportCommand::Visible(true)));
    assert!(app.vm.close_to_tray);
    assert!(!app.is_quitting());
    host.queued
        .lock()
        .unwrap()
        .push(HostCommand::TrayAvailable(true));

    // An explicit quit must bypass close-to-tray.
    host.queued.lock().unwrap().push(HostCommand::Quit);
    let commands = host_frame(&mut app, &ctx, true);
    assert!(app.is_quitting());
    assert!(commands.contains(&egui::ViewportCommand::Close));
    assert!(!commands.contains(&egui::ViewportCommand::CancelClose));

    // Leave the fake OS proxy as we found it.
    app.vm.set_system_proxy_enabled(false);
    assert!(!fx.proxy.0.lock().unwrap().enabled);
}

mod capture_modes {
    use std::net::Ipv4Addr;

    use mitmora_runtime::SystemProxySnapshot;
    use mitmora_ui::{CaptureKind, NoopMcpController, ProcessTarget, WireGuardBind};

    use super::*;
    use crate::common::system_fixture;

    fn vm() -> (AppViewModel, crate::common::SystemFixture) {
        let fx = system_fixture(SystemProxySnapshot::default(), false);
        let vm = AppViewModel::new(Arc::clone(&fx.runtime), Arc::new(NoopMcpController));
        (vm, fx)
    }

    #[test]
    fn wireguard_spec_defaults_to_primary_lan_address() {
        let (vm, _fx) = vm();
        assert_eq!(
            vm.wireguard_bind(),
            Some(WireGuardBind::Lan(Ipv4Addr::new(192, 168, 1, 20)))
        );
        assert_eq!(vm.wireguard_spec().unwrap(), "wireguard@192.168.1.20:51820");
    }

    #[test]
    fn wireguard_spec_for_all_interfaces_uses_wildcard_host() {
        let (mut vm, _fx) = vm();
        vm.capture.wg_bind = Some(WireGuardBind::AllInterfaces);
        vm.capture.wg_port = " 51821 ".into();
        assert_eq!(vm.wireguard_spec().unwrap(), "wireguard@0.0.0.0:51821");
    }

    #[test]
    fn invalid_wireguard_port_reports_inline_error_without_starting() {
        let (mut vm, _fx) = vm();
        for port in ["0", "70000", "abc", ""] {
            vm.capture.wg_port = port.into();
            vm.toggle_capture(CaptureKind::WireGuard);
            let notice = vm.capture.wg_notice.clone().unwrap();
            assert!(notice.error);
            assert_eq!(notice.message, vm.i18n.t("capture-port-invalid"));
            assert!(vm.capture.busy().is_none());
        }
    }

    #[test]
    fn local_spec_requires_a_target_and_keeps_pid_or_name() {
        let (mut vm, _fx) = vm();
        assert_eq!(vm.local_spec(), Err("capture-local-empty-target"));
        vm.capture.picker.selected = vec![ProcessTarget::App("chrome.exe".into())];
        assert_eq!(vm.local_spec().unwrap(), "local:chrome.exe");
        vm.capture.picker.toggle_pid(1234);
        assert_eq!(vm.local_spec().unwrap(), "local:chrome.exe,1234");
    }

    #[test]
    fn starting_without_tokio_runtime_reports_error_instead_of_blocking() {
        let (mut vm, _fx) = vm();
        vm.capture.picker.toggle_pid(1234);
        vm.toggle_capture(CaptureKind::Local);
        let notice = vm.capture.local_notice.clone().unwrap();
        assert!(notice.error);
        assert!(!vm.capture.pending());
    }

    #[test]
    fn capture_state_debug_does_not_leak_client_config() {
        let (vm, _fx) = vm();
        let debug = format!("{:?}", vm.capture);
        assert!(!debug.contains("PrivateKey"));
    }
}

#[test]
fn preferences_survive_a_restart_and_are_written_only_when_changed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let vm_with_settings = |path: &std::path::Path| {
        let runtime = Runtime::build(RuntimeConfig {
            settings_file: Some(path.to_path_buf()),
            ..RuntimeConfig::default()
        })
        .unwrap();
        AppViewModel::new(Arc::new(runtime), Arc::new(NoopMcpController))
    };
    let mut vm = vm_with_settings(&path);
    assert!(!vm.persist_preferences(), "nothing changed yet");
    assert!(!path.exists());

    vm.set_theme_choice(mitmora_ui::ThemeChoice::Builtin(ThemePreference::Dark));
    vm.i18n.set_locale(Locale::En);
    vm.hosts.toggle_pin("api.mitmora.com");
    vm.hosts.set_sort(mitmora_ui::HostSort::Name);
    vm.close_to_tray = false;
    vm.mcp_port_input = "8123".into();
    assert!(vm.persist_preferences());
    assert!(!vm.persist_preferences(), "saved once");
    drop(vm);

    let restored = vm_with_settings(&path);
    assert_eq!(restored.theme_pref, ThemePreference::Dark);
    assert_eq!(restored.i18n.language_code(), "en");
    assert!(restored.hosts.is_pinned("api.mitmora.com"));
    assert_eq!(restored.hosts.sort(), mitmora_ui::HostSort::Name);
    assert!(!restored.close_to_tray);
    assert_eq!(restored.mcp_port_input, "8123");
}

#[test]
fn an_unreadable_preference_does_not_reset_the_others() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    // As left behind by a newer version.
    let saved = r#"{"ui":{"savedFilters":[{"name":"slow","mode":"quantum"}],"theme":"dark",
        "pinnedHosts":["api.test"],"sourceAliases":{"192.168.1.9":"Phone"}}}"#;
    std::fs::write(&path, saved).unwrap();
    let runtime = Runtime::build(RuntimeConfig {
        settings_file: Some(path),
        ..RuntimeConfig::default()
    });
    let mut vm = AppViewModel::new(Arc::new(runtime.unwrap()), Arc::new(NoopMcpController));
    assert!(vm.saved_filters.is_empty());
    assert_eq!(vm.theme_pref, ThemePreference::Dark);
    assert_eq!(vm.hosts.pinned_hosts(), ["api.test"]);
    assert_eq!(vm.current_preferences().source_aliases.len(), 1);
    let copy = dir.path().join("settings.invalid.json");
    let toast = vm.toasts.latest().unwrap();
    assert!(toast.contains(&*copy.to_string_lossy()), "{toast}");
    // The first change overwrites the file, but not the copy.
    vm.close_to_tray = false;
    assert!(vm.persist_preferences());
    assert_eq!(std::fs::read_to_string(copy).unwrap(), saved);
}

#[test]
fn plugins_install_from_the_file_dialog_or_a_drop_after_reviewing_permissions() {
    use mitmora_runtime::PluginId;
    use mitmora_ui::FileDialogRequest;

    let dir = tempfile::tempdir().unwrap();
    let examples =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../plugins/examples");
    // A third-party copy of the example theme (official ids need the official index).
    let source = dir.path().join("dusk");
    std::fs::create_dir_all(source.join("themes")).unwrap();
    std::fs::copy(
        examples.join("theme-sunset/themes/sunset.json"),
        source.join("themes/sunset.json"),
    )
    .unwrap();
    let descriptor = std::fs::read_to_string(examples.join("theme-sunset/plugin.json")).unwrap();
    std::fs::write(
        source.join("plugin.json"),
        descriptor.replace("com.mitmora.theme.sunset", "io.github.tester.dusk"),
    )
    .unwrap();
    let archive = dir.path().join("dusk.mitmora-plugin");
    mitmora_runtime::pack_plugin(&source, &archive).unwrap();

    let runtime = Runtime::build(RuntimeConfig {
        plugins_dir: Some(dir.path().join("plugins")),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let mut vm = AppViewModel::new(Arc::new(runtime), Arc::new(NoopMcpController));
    let dusk: PluginId = "io.github.tester.dusk".parse().unwrap();
    let settle = |vm: &mut AppViewModel| {
        vm.poll_file_tasks();
        settle_plugin_tasks(vm);
    };

    vm.request_plugin_install(false, false);
    let (request, done) = vm.files.take_dialog().unwrap();
    assert_eq!(request, FileDialogRequest::OpenPluginArchive);
    done(vec![archive.clone()]);
    settle(&mut vm);
    let pending = vm.plugin_page.pending_install.clone().unwrap();
    assert_eq!(pending.preview.descriptor.id(), &dusk);
    assert!(
        vm.plugin(&dusk).is_none(),
        "nothing installs before confirming"
    );
    vm.plugin_page.pending_install = None;

    // Dropping the package anywhere opens the same review on the Plugins page.
    vm.set_active_page(ActivePage::Flows);
    vm.import_dropped_files(vec![archive]);
    settle(&mut vm);
    assert_eq!(vm.active_page, ActivePage::Plugins);
    assert!(vm.plugin_page.pending_install.is_some());
    vm.confirm_pending_install();
    settle(&mut vm);
    assert!(vm.plugin(&dusk).is_some());
    assert!(vm.plugin_page.pending_install.is_none());
}

#[test]
fn dropped_files_of_every_known_format_are_imported_and_the_others_reported() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, content: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, content).unwrap();
        path
    };
    let har = r#"{"log":{"version":"1.2","creator":{"name":"t","version":"1"},"entries":[{
        "startedDateTime":"2026-01-01T00:00:00Z","time":1,
        "request":{"method":"GET","url":"https://har.test/","httpVersion":"HTTP/1.1",
            "headers":[],"queryString":[],"cookies":[],"headersSize":-1,"bodySize":0},
        "response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[],
            "cookies":[],"content":{"size":0,"mimeType":"text/plain"},"redirectURL":"",
            "headersSize":-1,"bodySize":0},
        "cache":{},"timings":{"send":0,"wait":1,"receive":0}}]}}"#;
    let runtime = Runtime::build(RuntimeConfig {
        dev_plugin_dirs: vec![
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../plugins/official/importers"),
        ],
        ..RuntimeConfig::default()
    });
    let runtime = Arc::new(runtime.unwrap());
    let mut vm = AppViewModel::new(Arc::clone(&runtime), Arc::new(NoopMcpController));
    vm.import_dropped_files(vec![
        write("notes.docx", ""),
        write("capture.HAR", har),
        write("requests.http", "GET https://http.test/\n"),
        write(
            "collection.json",
            r#"{"info":{"name":"c","schema":"https://schema.getpostman.com/json/collection/v2.1.0/"},
                "item":[{"name":"r","request":{"method":"GET","url":"https://postman.test/"}}]}"#,
        ),
        write("no-extension", ""),
    ]);
    vm.poll_file_tasks();
    vm.poll_events();
    let mut hosts: Vec<&str> = vm.rows.iter().map(|row| &*row.host).collect();
    hosts.sort_unstable();
    assert_eq!(hosts, ["har.test", "http.test", "postman.test"]);
    let toasts: Vec<&str> = vm.toasts.items().iter().map(|t| &*t.message).collect();
    let ignored = vm.i18n.t_with("drop-ignored", &[("count", 2)]);
    assert!(toasts.contains(&&*ignored), "{toasts:?}");
}

#[test]
fn edit_draft_sends_only_the_fields_the_user_changed() {
    let mut draft = mitmora_ui::EditDraft {
        method: "POST".into(),
        url: "https://a.test/x".into(),
        req_headers: "Content-Encoding: gzip".into(),
        req_body: mitmora_ui::model::draft::DraftBody {
            text: "\u{fffd}binary".into(),
            ..Default::default()
        },
        status_code: "200".into(),
        resp_headers: "Content-Type: text/plain".into(),
        resp_body: mitmora_ui::model::draft::DraftBody {
            text: "hello".into(),
            ..Default::default()
        },
        ..Default::default()
    }
    .with_baseline();

    let untouched = draft.try_to_patch(true).unwrap();
    assert_eq!(untouched, mitmora_runtime::FlowPatch::default());

    draft.req_headers = "Content-Encoding: gzip\nX-New: 1".into();
    let patch = draft.try_to_patch(true).unwrap();
    let request = patch.request.unwrap();
    assert!(request.headers.is_some());
    assert!(request.decoded_body.is_none() && request.body.is_none());
    assert!(request.method.is_none() && request.url.is_none());
    assert!(patch.response.is_none());

    draft.resp_body.text = "edited".into();
    let response = draft.try_to_patch(true).unwrap().response.unwrap();
    assert_eq!(response.decoded_body.as_deref(), Some(&b"edited"[..]));
    assert!(response.headers.is_none());
}

#[test]
fn system_proxy_needs_a_running_listener_and_is_restored_when_it_stops() {
    use mitmora_runtime::ModeService;
    let fx = common::system_fixture(common::prior_upstream(), false);
    let spec = fx
        .runtime
        .modes()
        .into_iter()
        .find(|m| m.state == mitmora_runtime::ModeState::Running)
        .unwrap()
        .spec;
    let mut vm = AppViewModel::new(Arc::clone(&fx.runtime), Arc::new(NoopMcpController));
    vm.toggle_system_proxy();
    assert!(vm.system.proxy_active());
    assert!(fx.proxy.0.lock().unwrap().server.as_deref() != Some("10.0.0.5:7890"));

    // Stopping the listener hands the OS proxy back instead of pointing at a closed port.
    fx.tokio
        .block_on(ModeService::stop_mode(fx.runtime.as_ref(), &spec))
        .unwrap();
    assert_eq!(*fx.proxy.0.lock().unwrap(), common::prior_upstream());

    // With no listener the system proxy cannot be enabled at all.
    vm.refresh_system_state();
    vm.toggle_system_proxy();
    assert!(!vm.system.proxy_active());
    assert_eq!(*fx.proxy.0.lock().unwrap(), common::prior_upstream());
}

#[test]
fn switching_the_system_proxy_waits_for_a_slow_desktop_off_the_ui_thread() {
    let fx = common::system_fixture(SystemProxySnapshot::default(), false);
    let _entered = fx.tokio.enter();
    let mut vm = AppViewModel::new(Arc::clone(&fx.runtime), Arc::new(NoopMcpController));
    let finish = |vm: &mut AppViewModel| {
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        while vm.system.proxy_pending() {
            assert!(Instant::now() < deadline, "the proxy was never switched");
            vm.poll_system_tasks();
            std::thread::yield_now();
        }
    };
    {
        // Until the desktop answers nothing blocks, and further clicks do not queue up.
        let _slow = fx.proxy.0.lock().unwrap();
        vm.refresh_system_state();
        vm.toggle_system_proxy();
        vm.toggle_system_proxy();
        vm.refresh_system_state();
        assert!(vm.system.proxy_pending());
        assert!(!vm.system.proxy_active());
    }
    finish(&mut vm);
    assert!(vm.system.proxy_active());
    assert!(!vm.system.notice.as_ref().unwrap().error);

    // Quitting while the proxy is being switched never leaves it on.
    vm.toggle_system_proxy();
    finish(&mut vm);
    vm.toggle_system_proxy();
    fx.tokio.block_on(fx.runtime.stop_all_modes());
    finish(&mut vm);
    assert!(!fx.proxy.0.lock().unwrap().enabled);
}

#[test]
fn closing_without_a_tray_quits_instead_of_hiding_the_window() {
    let fx = common::system_fixture(SystemProxySnapshot::default(), false);
    let mut app = MitmoraApp::new_with_host(
        Arc::clone(&fx.runtime),
        Arc::new(NoopMcpController),
        Arc::new(mitmora_ui::NoopDesktopHost) as Arc<dyn DesktopHost>,
    );
    assert!(app.vm.close_to_tray, "the preference stays on");
    let ctx = egui::Context::default();
    let commands = host_frame(&mut app, &ctx, true);
    assert!(!commands.contains(&egui::ViewportCommand::CancelClose));
    assert!(!commands.contains(&egui::ViewportCommand::Visible(false)));
    assert!(app.is_quitting());
}

#[test]
fn closing_with_tray_disabled_accepts_the_exit_request() {
    let fx = common::system_fixture(SystemProxySnapshot::default(), false);
    let mut app = MitmoraApp::new(Arc::clone(&fx.runtime), Arc::new(NoopMcpController));
    let ctx = egui::Context::default();
    app.handle_host_command(&ctx, HostCommand::TrayAvailable(true));
    app.vm.close_to_tray = false;
    let commands = host_frame(&mut app, &ctx, true);
    assert!(!commands.contains(&egui::ViewportCommand::CancelClose));
    assert!(app.is_quitting());
}

#[test]
fn paused_capture_keeps_new_flows_out_but_updates_listed_ones() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let mut vm = AppViewModel::new(Arc::clone(&runtime), Arc::new(NoopMcpController));
    let listed = make_http_flow("listed.test", "/", 200, "text/plain", "a");
    runtime.store().upsert(listed.clone());
    runtime.publish(BusEvent::FlowAdded(Arc::new(listed.clone())));
    vm.poll_events();
    assert_eq!(vm.rows.len(), 1);

    vm.capture_paused = true;
    // A new flow: added at its request, updated at its response.
    let fresh = make_http_flow("fresh.test", "/", 200, "text/plain", "b");
    runtime.store().upsert(fresh.clone());
    runtime.publish(BusEvent::FlowAdded(Arc::new(fresh.clone())));
    runtime.publish(BusEvent::FlowUpdated(Arc::new(fresh)));
    // The listed flow changes too.
    let Flow::Http(mut changed) = listed.clone() else {
        unreachable!()
    };
    changed.comment = "edited".into();
    runtime.store().upsert(Flow::Http(changed.clone()));
    runtime.publish(BusEvent::FlowUpdated(Arc::new(Flow::Http(changed))));
    vm.poll_events();

    assert_eq!(
        vm.rows.len(),
        1,
        "no row for a flow that started while paused"
    );
    assert_eq!(vm.rows[0].id, listed.id());
    vm.capture_paused = false;
}

#[test]
fn intercept_filter_draft_is_applied_only_when_submitted() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let mut vm = AppViewModel::new(Arc::clone(&runtime), Arc::new(NoopMcpController));
    vm.intercept_filter_text = "~d api.test".into();
    vm.check_intercept_filter();
    assert!(vm.intercept_error.is_none());
    assert!(
        !runtime.is_intercept_active(),
        "typing alone applies nothing"
    );
    vm.apply_intercept_filter();
    assert!(runtime.is_intercept_active());

    // Turned off; submitting the unchanged filter again must not turn it back on.
    vm.dispatch_action(UiActionId::ToggleIntercept);
    assert!(!runtime.is_intercept_active());
    vm.apply_intercept_filter();
    assert!(!runtime.is_intercept_active());

    // A trailing space being typed survives an option change event.
    vm.intercept_filter_text = "~d api.test ".into();
    runtime.publish(BusEvent::OptionChanged {
        name: "intercept".into(),
    });
    vm.poll_events();
    assert_eq!(vm.intercept_filter_text, "~d api.test ");

    vm.intercept_filter_text = "~zzz(".into();
    vm.check_intercept_filter();
    assert!(vm.intercept_error.is_some());
}

#[test]
fn a_dialog_callback_the_host_drops_counts_as_cancelled() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let mut vm = AppViewModel::new(runtime, Arc::new(NoopMcpController));
    vm.files.dialogs_available = true;
    vm.request_capture_import();
    let (_, done) = vm.files.take_dialog().unwrap();
    assert!(vm.files.busy());
    // Like a host whose dialog thread failed to start.
    drop(done);
    vm.poll_file_tasks();
    assert!(!vm.files.busy(), "the UI must not stay busy forever");
    vm.request_capture_import();
    assert!(
        vm.files.take_dialog().is_some(),
        "and dialogs can be opened again"
    );
}

#[test]
fn large_bodies_render_off_the_ui_thread_and_late_results_are_dropped() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let mut vm = AppViewModel::new(Arc::clone(&runtime), Arc::new(NoopMcpController));
    let big = format!("[{}1]", "1,".repeat(400_000));
    let big: &'static str = Box::leak(big.into_boxed_str());
    let large = make_http_flow("big.test", "/", 200, "application/json", big);
    let small = make_http_flow("small.test", "/", 200, "text/plain", "tiny");
    for flow in [&large, &small] {
        runtime.store().upsert(flow.clone());
        runtime.publish(BusEvent::FlowAdded(Arc::new(flow.clone())));
    }
    vm.poll_events();

    let started = Instant::now();
    vm.select_flow(Some(large.id()));
    assert!(
        vm.detail_jobs.rendering(large.id()),
        "large bodies go to a worker"
    );
    assert!(started.elapsed() < std::time::Duration::from_millis(500));

    // Switching away first: the late result must not show for the small flow.
    vm.select_flow(Some(small.id()));
    assert!(!vm.detail_jobs.pending());
    std::thread::sleep(std::time::Duration::from_millis(300));
    vm.poll_detail_jobs();
    assert_eq!(vm.detail_cache.flow_id, Some(small.id()));

    vm.select_flow(Some(large.id()));
    finish_rendering(&mut vm);
    assert!(vm.detail_cache.resp_rendered.is_some());
}

fn finish_rendering(vm: &mut AppViewModel) {
    let deadline = Instant::now() + std::time::Duration::from_secs(20);
    while vm.detail_jobs.pending() {
        assert!(Instant::now() < deadline, "rendering never finished");
        vm.poll_detail_jobs();
        std::thread::yield_now();
    }
}

#[test]
fn a_view_chosen_while_another_is_rendering_replaces_it() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let json = format!("[{}1]", "1,".repeat(200_000));
    let flow = make_http_flow("view.test", "/", 200, "application/json", json.leak());
    let id = flow.id();
    runtime.store().upsert(flow);
    let mut vm = AppViewModel::new(runtime, Arc::new(NoopMcpController));
    vm.select_flow(Some(id));
    assert!(vm.detail_jobs.rendering(id));
    vm.set_content_view(true, "raw".into());
    finish_rendering(&mut vm);
    let shown = vm.detail_cache.resp_rendered.as_ref().unwrap();
    assert_eq!(shown.view_id, "raw");
}

#[test]
fn a_response_that_grows_while_it_is_rendered_still_shows() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let mut flow = make_http_flow("grow.test", "/", 200, "text/plain", "");
    let id = flow.id();
    let mut grow = |lines: usize| {
        let Flow::Http(http) = &mut flow else {
            unreachable!()
        };
        http.response.as_mut().unwrap().body = Body::from("line\n".repeat(lines).into_bytes());
        runtime.store().upsert(flow.clone());
        runtime.publish(BusEvent::FlowUpdated(Arc::new(flow.clone())));
    };
    grow(60_000);
    let mut vm = AppViewModel::new(Arc::clone(&runtime), Arc::new(NoopMcpController));
    vm.select_flow(Some(id));
    let shown = |vm: &AppViewModel| {
        let body = vm.detail_cache.resp_rendered.as_ref();
        body.map_or(0, |body| body.view.lines.len())
    };
    // The flow has changed again by the time each rendering is done.
    let deadline = Instant::now() + std::time::Duration::from_secs(20);
    for lines in 60_001.. {
        assert!(Instant::now() < deadline, "nothing ever shows");
        grow(lines);
        vm.poll_events();
        vm.poll_detail_jobs();
        if shown(&vm) > 0 {
            break;
        }
    }
    grow(70_000);
    vm.poll_events();
    finish_rendering(&mut vm);
    assert!((70_000..=70_001).contains(&shown(&vm)), "{}", shown(&vm));
}

#[test]
fn compressed_grpc_messages_are_unpacked_off_the_ui_thread() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let mut flow = make_http_flow("grpc.test", "/", 200, "application/grpc", "");
    let id = flow.id();
    let Flow::Http(http) = &mut flow else {
        unreachable!()
    };
    let response = http.response.as_mut().unwrap();
    response.headers.append("Grpc-Encoding", "gzip");
    response.body = Body::from(vec![0, 0, 0, 0, 2, 8, 1]);
    runtime.store().upsert(flow);
    let mut vm = AppViewModel::new(runtime, Arc::new(NoopMcpController));
    vm.select_flow(Some(id));
    assert!(vm.detail_jobs.rendering(id), "however small they are");
    finish_rendering(&mut vm);
    assert!(vm.detail_cache.resp_rendered.is_some());
}

#[test]
fn a_plugin_reload_drops_tab_renderings_bound_to_the_old_tab_list() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let mut vm = AppViewModel::new(runtime, Arc::new(NoopMcpController));
    let flow = FlowId::new();
    vm.plugin_tasks.tab_view = Some(mitmora_ui::model::PluginTabView {
        flow,
        tab: 0,
        generation: 0,
        result: Err("old".into()),
    });
    vm.refresh_plugin_contributions();
    assert!(vm.plugin_tasks.tab_view.is_none());
}

#[test]
fn late_flow_events_neither_roll_rows_back_nor_resurrect_cleared_flows() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let mut vm = AppViewModel::new(Arc::clone(&runtime), Arc::new(NoopMcpController));
    let old = make_http_flow("order.test", "/", 200, "text/plain", "a");
    let Flow::Http(mut newer) = old.clone() else {
        unreachable!()
    };
    newer.response.as_mut().unwrap().status_code = 404;
    runtime.store().upsert(Flow::Http(newer.clone()));
    // The older snapshot's event arrives after the newer commit.
    runtime.publish(BusEvent::FlowUpdated(Arc::new(Flow::Http(newer))));
    runtime.publish(BusEvent::FlowUpdated(Arc::new(old.clone())));
    vm.poll_events();
    assert_eq!(vm.rows.len(), 1);
    assert_eq!(vm.rows[0].status, Some(404), "the committed state wins");

    runtime.clear();
    runtime.publish(BusEvent::FlowsCleared);
    runtime.publish(BusEvent::FlowAdded(Arc::new(old)));
    vm.poll_events();
    assert!(
        vm.rows.is_empty(),
        "a late event does not bring a cleared flow back"
    );
}

#[test]
fn svg_images_are_listed_as_images() {
    let svg = make_http_flow("img.test", "/a.svg", 200, "image/svg+xml", "<svg/>");
    let row = FlowRow::from_flow(1, &svg);
    assert!(row.matches_quick(QuickFilter::Image));
}

/// Real-store benchmark: 100 000 flows go through the store and bus like captured
/// traffic, then the list is filtered and the first flow's detail opened. Run in release:
/// `cargo test -p mitmora-ui --release --test view_model performance_real_store_100k -- --ignored
/// --nocapture`.
#[test]
#[ignore = "benchmark; run in release and record the numbers"]
fn performance_real_store_100k_flows_events_filter_and_detail() {
    let runtime = Arc::new(
        Runtime::build(RuntimeConfig {
            store_limits: mitmora_runtime::StoreLimits {
                max_flows: 100_000,
                ..mitmora_runtime::StoreLimits::default()
            },
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );
    let mut vm = AppViewModel::new(Arc::clone(&runtime), Arc::new(NoopMcpController));
    let count = 100_000;
    let flows: Vec<Flow> = (0..count)
        .map(|i| {
            make_http_flow(
                &format!("svc-{}.mitmora.com", i % 50),
                "/api/v1/item",
                if i % 20 == 0 { 502 } else { 200 },
                "application/json",
                r#"{"ok":true}"#,
            )
        })
        .collect();
    let started = Instant::now();
    for (i, flow) in flows.iter().enumerate() {
        runtime.store().upsert(flow.clone());
        if i % 1000 == 999 {
            vm.poll_events();
        }
    }
    vm.poll_events();
    let ingest = started.elapsed();
    let started = Instant::now();
    vm.set_filter_text("~s 502".into());
    let filter = started.elapsed();
    let started = Instant::now();
    vm.select_flow(Some(flows[0].id()));
    let detail = started.elapsed();
    println!(
        "rows={} ingest={ingest:?} ({:.0} events/s) filter={filter:?} first_detail={detail:?}",
        vm.rows.len(),
        count as f64 / ingest.as_secs_f64()
    );
    assert_eq!(vm.rows.len(), count);
}

/// Waits for the plugin page's background task, failing instead of hanging when it never
/// finishes.
fn settle_plugin_tasks(vm: &mut AppViewModel) {
    let deadline = Instant::now() + std::time::Duration::from_secs(30);
    while vm.plugin_page.is_busy() {
        assert!(
            Instant::now() < deadline,
            "plugin task did not finish within 30 s"
        );
        vm.poll_plugin_tasks();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[test]
fn changing_a_specific_bind_retargets_the_os_proxy_and_preserves_restore_state() {
    use mitmora_runtime::ModeService;
    // A specific address other than 127.0.0.1: IPv6 loopback, as macOS has no 127.0.0.2.
    if std::net::TcpListener::bind("[::1]:0").is_err() {
        eprintln!("skipped: no IPv6 loopback");
        return;
    }
    let prior = common::prior_upstream();
    let fx = common::system_fixture(prior.clone(), false);
    fx.tokio.block_on(async {
        fx.runtime.stop_all_modes().await;
        let original = fx
            .runtime
            .start_mode("regular@::1:0")
            .await
            .unwrap()
            .listen_addr
            .unwrap();
        assert_eq!(
            fx.runtime.enable_system_proxy().unwrap().server,
            Some(original.to_string())
        );
        let changed = fx
            .runtime
            .set_proxy_lan(false)
            .await
            .unwrap()
            .listen_addr
            .unwrap();
        assert_eq!(changed.ip().to_string(), "127.0.0.1");
        assert_eq!(
            fx.runtime.system_proxy_status().server,
            Some(changed.to_string())
        );
        fx.runtime.disable_system_proxy().unwrap();
        assert_eq!(fx.runtime.system_proxy_status().server, prior.server);
    });
}

#[test]
fn external_proxy_change_prevents_port_switch_without_losing_the_old_listener() {
    let fx = common::system_fixture(SystemProxySnapshot::default(), false);
    let mut vm = AppViewModel::new(Arc::clone(&fx.runtime), Arc::new(NoopMcpController));
    let old = vm.running_proxy_addr().unwrap();
    vm.toggle_system_proxy();
    assert!(vm.system.proxy_active());
    *fx.proxy.0.lock().unwrap() = common::prior_upstream();
    let next = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    assert!(
        fx.tokio
            .block_on(fx.runtime.set_proxy_port(next.port()))
            .is_err()
    );
    vm.set_active_page(ActivePage::Settings);
    assert_eq!(vm.running_proxy_addr(), Some(old));
    assert_eq!(vm.system.proxy.server, common::prior_upstream().server);
    // No listener was opened on the refused port. (Re-binding it would race with other tests
    // that pick ephemeral ports in parallel.)
    assert!(
        mitmora_runtime::ModeService::modes(fx.runtime.as_ref())
            .iter()
            .all(|mode| mode.listen_addr.map(|addr| addr.port()) != Some(next.port()))
    );
}

#[test]
fn captured_processes_show_in_their_own_column_and_filter_by_proc() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let mut vm = AppViewModel::new(Arc::clone(&runtime), Arc::new(NoopMcpController));
    let proxied = make_http_flow("a.mitmora.com", "/", 200, "text/plain", "a");
    runtime.store().upsert(proxied.clone());
    runtime.publish(BusEvent::FlowAdded(Arc::new(proxied)));
    assert!(vm.poll_events());
    assert!(vm.rows[0].process.is_empty());
    assert!(!vm.visible_columns.contains(&FlowColumnId::Process));

    let Flow::Http(mut captured) = make_http_flow("b.mitmora.com", "/", 200, "text/plain", "b")
    else {
        unreachable!()
    };
    captured.client_conn.process = Some(mitmora_model::ProcessInfo {
        pid: Some(4242),
        name: Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()),
    });
    let captured = Flow::Http(captured);
    runtime.store().upsert(captured.clone());
    runtime.publish(BusEvent::FlowAdded(Arc::new(captured)));
    assert!(vm.poll_events());
    let row = vm.rows.iter().find(|row| row.pid.is_some()).unwrap();
    assert_eq!((row.process.as_str(), row.pid), ("chrome.exe", Some(4242)));
    // Off by default: the user turns the column on from the header menu.
    assert!(!vm.visible_columns.contains(&FlowColumnId::Process));

    vm.set_filter_text("~proc chrome".into());
    assert_eq!(vm.visible.len(), 1);
    assert_eq!(vm.rows[vm.visible[0]].process, "chrome.exe");
    vm.set_filter_text("!~proc chrome".into());
    assert_eq!(vm.visible.len(), 1);
    assert!(vm.rows[vm.visible[0]].process.is_empty());
}

#[test]
fn clear_and_single_delete_drop_pinned_diff_baseline() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let mut vm = AppViewModel::new(Arc::clone(&runtime), Arc::new(NoopMcpController));
    let a = make_http_flow("diff.test", "/a", 200, "text/plain", "a");
    let b = make_http_flow("diff.test", "/b", 200, "text/plain", "b");
    let (id_a, id_b) = (a.id(), b.id());
    runtime.store().upsert(a);
    runtime.store().upsert(b);
    vm.reload_all_flows();

    vm.select_flow(Some(id_a));
    vm.dispatch_action(UiActionId::PinForDiff);
    vm.select_flow(Some(id_b));
    assert_eq!(vm.diff_left, Some(id_a));
    assert!(vm.diff_result.is_some());

    // Single delete of the pinned baseline clears diff_left and diff_result.
    runtime.delete(id_a);
    vm.poll_events();
    assert_eq!(vm.diff_left, None);
    assert!(vm.diff_result.is_none());

    // Clear all also drops diff_left.
    vm.select_flow(Some(id_b));
    vm.dispatch_action(UiActionId::PinForDiff);
    assert_eq!(vm.diff_left, Some(id_b));
    runtime.clear();
    vm.poll_events();
    assert_eq!(vm.diff_left, None);
    assert!(vm.diff_result.is_none());
}

#[test]
fn visible_columns_persist_across_restart_and_honor_legacy_source_column() {
    let dir = tempfile::tempdir().unwrap();
    let settings = dir.path().join("settings.json");

    // Legacy preferences with only `sourceColumn: true` still enable the Source column.
    std::fs::write(&settings, r#"{"ui":{"sourceColumn":true}}"#).unwrap();
    let rt = Arc::new(
        Runtime::build(RuntimeConfig {
            settings_file: Some(settings.clone()),
            ..Default::default()
        })
        .unwrap(),
    );
    let mut vm = AppViewModel::new(rt, Arc::new(NoopMcpController));
    assert!(vm.visible_columns.contains(&FlowColumnId::Source));

    // Enabling additional columns persists them across restarts.
    vm.visible_columns.insert(FlowColumnId::Size);
    vm.visible_columns.insert(FlowColumnId::Duration);
    assert!(vm.persist_preferences());
    drop(vm);

    let rt2 = Arc::new(
        Runtime::build(RuntimeConfig {
            settings_file: Some(settings),
            ..Default::default()
        })
        .unwrap(),
    );
    let vm2 = AppViewModel::new(rt2, Arc::new(NoopMcpController));
    assert!(vm2.visible_columns.contains(&FlowColumnId::Source));
    assert!(vm2.visible_columns.contains(&FlowColumnId::Size));
    assert!(vm2.visible_columns.contains(&FlowColumnId::Duration));
}

#[test]
fn failed_replay_queue_start_preserves_batch_for_retry() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let flow = make_http_flow("queue.test", "/retry", 200, "text/plain", "ok");
    let id = flow.id();
    runtime.store().upsert(flow);
    let mut vm = AppViewModel::new(runtime, Arc::new(NoopMcpController));
    vm.reload_all_flows();
    vm.select_flow(Some(id));
    vm.review_replay(mitmora_ui::model::FlowScope::Selected);
    assert!(vm.replay_queue.reviewing());

    // Without a Tokio runtime, starting the queue returns an error; the batch must stay reusable.
    vm.start_reviewed_replay();
    assert!(vm.replay_queue.error.is_some());
    assert!(vm.replay_queue.reviewing());
    assert!(!vm.replay_queue.running());
}

#[test]
fn draft_errors_localize_in_chinese() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let flow = make_http_flow("i18n.test", "/edit", 200, "text/plain", "ok");
    let id = flow.id();
    runtime.store().upsert(flow);
    let mut vm = AppViewModel::new(runtime, Arc::new(NoopMcpController));
    vm.select_flow(Some(id));
    vm.draft.req_headers = "BrokenHeader".into();
    let err = vm.preview_draft(false).unwrap_err();
    assert!(
        err.contains("第 1 行"),
        "expected Chinese error, got: {err}"
    );
}
