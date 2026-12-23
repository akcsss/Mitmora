//! A script plugin's actions, detail tab and content view, driven through the view model and
//! the rendered Flows page.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};
use mitmora_model::{Body, ClientConn, Flow, Headers, HttpFlow, Request, Response, ServerConn};
use mitmora_runtime::{PluginService, Runtime, RuntimeConfig};
use mitmora_ui::{
    ActivePage, AppViewModel, DesktopHost, DetailTabId, FileDialogRequest, HostCommand, MitmoraApp,
    NoopMcpController, PLUGIN_VIEW_PREFIX, PickedFiles, PluginTab, ToastLevel,
};
use serde_json::json;

const SCRIPT: &str = r#"
mitmora.onAction("copyUrl", (ctx) => {
  const flow = mitmora.flows.get(ctx.flowIds[0]);
  return { copy: flow.url, notify: "Copied " + ctx.flowIds.length };
});
mitmora.onAction("save", (ctx) => ({ saveFile: { name: "flows.txt", text: ctx.flowIds.join("\n") } }));
mitmora.onAction("fail", () => { throw new Error("boom"); });
mitmora.onUiRender("summary", (ctx) => {
  const flow = mitmora.flows.get(ctx.flowId);
  return { type: "column", children: [
    { type: "text", text: "Status " + flow.statusCode, tone: "strong" },
    { type: "button", label: "Copy URL", action: "copyUrl" },
  ]};
});
mitmora.onContentView("events", (input) => ({
  description: "Events",
  lines: input.bodyText.split("\n").filter(Boolean).map((line) => ({ spans: [{ kind: "text", text: "> " + line }] })),
}));
"#;

fn write_plugin(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::write(dir.join("main.js"), SCRIPT)?;
    let descriptor = json!({
        "id": "io.github.tester.inspector",
        "name": "Inspector",
        "version": "1.0.0",
        "compatibility": {"apiVersion": "^1"},
        "main": "main.js",
        "permissions": {"flows": "read"},
        "actions": [
            {"id": "copyUrl", "text": "Copy URL", "groups": ["FlowContextMenu", "FlowDetailToolbar"]},
            {"id": "save", "text": "Save ids", "groups": ["FlowContextMenu"]},
            {"id": "fail", "text": "Fail", "groups": ["FlowContextMenu"]},
        ],
        "extensions": {
            "mitmora.flowDetailTab": [{"id": "summary", "title": "Summary"}],
            "mitmora.contentView": [
                {"id": "events", "name": "Events", "contentTypes": ["text/event-stream"]}
            ],
        },
    });
    fs::write(dir.join("plugin.json"), descriptor.to_string())
}

fn sse_flow() -> Flow {
    let addr = SocketAddr::from(([127, 0, 0, 1], 43000));
    let mut headers = Headers::new();
    headers.append("Host", "api.mitmora.com");
    let request = Request {
        host: "api.mitmora.com".into(),
        port: 443,
        method: Bytes::from_static(b"GET"),
        scheme: Bytes::from_static(b"https"),
        authority: Bytes::new(),
        path: Bytes::from_static(b"/stream"),
        http_version: Bytes::from_static(b"HTTP/1.1"),
        headers,
        body: Body::Empty,
        trailers: None,
        stream: false,
        timestamp_start: Some(1.0),
        timestamp_end: Some(1.0),
    };
    let server = ServerConn::new(Some(("api.mitmora.com".into(), 443)));
    let mut flow = HttpFlow::new(ClientConn::new(addr, addr, 1.0), server, request, 1.0);
    flow.live = false;
    let mut response_headers = Headers::new();
    response_headers.append("Content-Type", "text/event-stream");
    flow.response = Some(Response::new(
        200,
        response_headers,
        "data: one\n\ndata: two\n",
    ));
    Flow::Http(flow)
}

/// Polls plugin calls until `done` holds, failing after a few seconds.
fn wait(vm: &mut AppViewModel, done: impl Fn(&AppViewModel) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done(vm) {
        assert!(Instant::now() < deadline, "plugin call did not finish");
        vm.poll_plugin_calls();
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn plugin_actions_tabs_and_content_views_reach_the_interface() {
    let dir = tempfile::tempdir().unwrap();
    write_plugin(dir.path()).unwrap();
    let runtime = Arc::new(
        Runtime::build(RuntimeConfig {
            dev_plugin_dirs: vec![dir.path().to_path_buf()],
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );
    let flow = sse_flow();
    let id = flow.id();
    runtime.store().upsert(flow);
    let mut vm = AppViewModel::new(Arc::clone(&runtime), Arc::new(NoopMcpController));
    let contributions = vm.plugin_contributions.clone();
    assert!(contributions.tools.is_empty());
    let labels: Vec<_> = contributions
        .actions
        .iter()
        .map(|a| a.label.as_str())
        .collect();
    assert_eq!(labels, ["Copy URL", "Save ids", "Fail"]);
    assert!(
        contributions.actions[0].in_detail_toolbar && !contributions.actions[1].in_detail_toolbar
    );

    // The content view is picked automatically for its media type and renders in the background.
    vm.select_flow(Some(id));
    wait(&mut vm, |vm| vm.detail_cache.resp_rendered.is_some());
    let body = vm.detail_cache.resp_rendered.clone().unwrap();
    assert!(
        body.view_id.starts_with(PLUGIN_VIEW_PREFIX),
        "{}",
        body.view_id
    );
    let lines: Vec<String> = body
        .view
        .lines
        .iter()
        .map(|l| l.spans[0].text.clone())
        .collect();
    assert_eq!(lines, ["> data: one", "> data: two"]);

    // Actions: copy with a toast, a file to save, and a failure reported as an error toast.
    vm.run_plugin_action(0, vec![id]);
    wait(&mut vm, |vm| vm.plugin_tasks.clipboard.is_some());
    assert_eq!(
        vm.plugin_tasks.clipboard.as_deref(),
        Some("https://api.mitmora.com/stream")
    );
    assert!(vm.toasts.items().iter().any(|t| t.message == "Copied 1"));
    vm.run_plugin_action(1, vec![id]);
    wait(&mut vm, |vm| vm.files.busy());
    let (request, _) = vm.files.take_dialog().unwrap();
    assert_eq!(
        request,
        mitmora_ui::FileDialogRequest::SaveFile {
            file_name: "flows.txt".into()
        }
    );
    vm.run_plugin_action(2, vec![id]);
    wait(&mut vm, |vm| {
        vm.toasts
            .items()
            .iter()
            .any(|t| t.level == ToastLevel::Error)
    });
    let error = vm
        .toasts
        .items()
        .iter()
        .find(|t| t.level == ToastLevel::Error)
        .unwrap();
    assert!(error.message.starts_with("Fail: ") && error.message.contains("boom"));

    // The detail tab renders the plugin's tree in the Flows page.
    vm.detail_tab = DetailTabId::Plugin(0);
    let mut app = MitmoraApp::new(Arc::clone(&runtime), Arc::new(NoopMcpController));
    app.vm = vm;
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    let deadline = Instant::now() + Duration::from_secs(5);
    while harness.query_by_label("Status 200").is_none() {
        assert!(Instant::now() < deadline, "the plugin tab never rendered");
        harness.run_steps(1);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(harness.query_by_label("Summary").is_some(), "tab title");
    assert!(harness.query_by_label("Copy URL").is_some(), "tab button");

    let view_key = contributions.content_views[0].key.clone();
    harness.state_mut().vm.set_content_view(true, view_key);
    let plugin = "io.github.tester.inspector".parse().unwrap();
    runtime.set_plugin_enabled(&plugin, false).unwrap();
    harness.run_steps(3);
    let vm = &harness.state().vm;
    assert_eq!(vm.detail_tab, DetailTabId::Request);
    assert_eq!(vm.detail_cache.resp_view_id, "auto");
    let rendered = vm.detail_cache.resp_rendered.as_ref().unwrap();
    assert!(!rendered.view_id.starts_with(PLUGIN_VIEW_PREFIX));
    assert!(vm.plugin_contributions.actions.is_empty());
    assert!(harness.query_by_label("Summary").is_none());
}

#[test]
fn plugin_action_labels_use_the_plugin_translations_and_follow_the_language() {
    let redact = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/official/redact-export");
    let runtime = Arc::new(
        Runtime::build(RuntimeConfig {
            dev_plugin_dirs: vec![redact],
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );
    let mut vm = AppViewModel::new(runtime, Arc::new(NoopMcpController));
    vm.i18n.set_locale(mitmora_ui::Locale::ZhCn);
    vm.poll_plugin_calls();
    assert_eq!(vm.plugin_contributions.actions[0].label, "导出脱敏 HAR…");
    assert_eq!(vm.plugin_contributions.tools[0].title, "HAR 脱敏");
    vm.i18n.set_locale(mitmora_ui::Locale::En);
    vm.poll_plugin_calls();
    assert_eq!(
        vm.plugin_contributions.actions[0].label,
        "Export redacted HAR…"
    );
    assert_eq!(vm.plugin_contributions.tools[0].title, "Redacted HAR");
}

#[derive(Default)]
struct SaveHost(Mutex<Option<FileDialogRequest>>);

impl DesktopHost for SaveHost {
    fn poll_commands(&self) -> Vec<HostCommand> {
        Vec::new()
    }

    fn supports_file_dialogs(&self) -> bool {
        true
    }

    fn pick_files(&self, request: FileDialogRequest, done: PickedFiles) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(request);
        done(Vec::new());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn official_tool_opens_without_a_selection_and_removes_its_entry_when_disabled() {
    let redact = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/official/redact-export");
    let runtime = Arc::new(
        Runtime::build(RuntimeConfig {
            dev_plugin_dirs: vec![redact],
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );
    runtime.store().upsert(sse_flow());
    let host = Arc::new(SaveHost::default());
    let mut app = MitmoraApp::new_with_host(
        Arc::clone(&runtime),
        Arc::new(NoopMcpController),
        host.clone(),
    );
    app.vm.i18n.set_locale(mitmora_ui::Locale::En);
    let mut harness = Harness::builder()
        .with_size(egui::vec2(800.0, 600.0))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    let rail_button = egui::accesskit::Role::Button;
    harness.run_steps(2);
    assert_eq!(harness.state().vm.active_page, ActivePage::Flows);
    assert!(!harness.state().vm.plugin_tasks.busy());
    let plugins = harness.get_by_role_and_label(rail_button, "Plugins").rect();
    let tool = harness.get_by_role_and_label(rail_button, "Redacted HAR");
    assert!(tool.rect().top() >= plugins.bottom() && tool.rect().right() <= 56.5);
    tool.click();
    let export = "Preview redaction";
    let deadline = Instant::now() + Duration::from_secs(5);
    while harness.query_by_label(export).is_none() {
        assert!(Instant::now() < deadline, "tool page did not render");
        harness.step();
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(harness.state().vm.active_page, ActivePage::PluginTool);
    harness
        .root()
        .children_recursive()
        .find(|node| node.accesskit_node().role() == egui::accesskit::Role::ComboBox)
        .expect("export scope control")
        .click();
    harness.run_steps(3);
    assert!(harness.query_by_label("Latest 200 HTTP flows").is_some());
    harness.get_by_label("Latest 50 HTTP flows").click();
    harness.run_steps(2);
    harness.get_by_role_and_label(rail_button, export).click();
    let deadline = Instant::now() + Duration::from_secs(5);
    while harness.query_by_label("Save HAR…").is_none() {
        assert!(
            Instant::now() < deadline,
            "redaction preview did not finish"
        );
        harness.step();
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        host.0.lock().unwrap().is_none(),
        "preview must not open a dialog"
    );
    assert!(
        harness
            .query_by_label("Latest 50 HTTP flows · Redacted 0 values")
            .is_some()
    );
    harness
        .get_by_role_and_label(rail_button, "Save HAR…")
        .click();
    let deadline = Instant::now() + Duration::from_secs(5);
    while host.0.lock().unwrap().is_none() {
        assert!(
            Instant::now() < deadline,
            "tool action did not open a save dialog: {:?}",
            harness.state().vm.toasts.items()
        );
        harness.step();
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(matches!(
        host.0.lock().unwrap().as_ref(),
        Some(FileDialogRequest::SaveFile { file_name }) if file_name.ends_with(".har")
    ));

    let id = "com.mitmora.redact-export".parse().unwrap();
    runtime.set_plugin_enabled(&id, false).unwrap();
    harness.state_mut().vm.refresh_plugin_contributions();
    harness.run_steps(2);
    assert_eq!(harness.state().vm.active_page, ActivePage::Flows);
    assert!(harness.query_by_label("Redacted HAR").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn comparison_action_reveals_the_original_flow_under_an_existing_filter() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/official/flow-compare");
    let data = tempfile::tempdir().unwrap();
    let runtime = Arc::new(
        Runtime::build(RuntimeConfig {
            dev_plugin_dirs: vec![source],
            plugin_data_dir: Some(data.path().to_path_buf()),
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );
    let flow = sse_flow();
    let id = flow.id();
    runtime.store().upsert(flow);
    let mut app = MitmoraApp::new(runtime, Arc::new(NoopMcpController));
    app.vm.i18n.set_locale(mitmora_ui::Locale::En);
    app.vm.refresh_plugin_contributions();
    app.vm.run_plugin_action(0, Vec::new());
    assert!(!app.vm.plugin_tasks.busy(), "action requires a selection");
    app.vm.set_query("hidden by the traffic query".into());
    app.vm.run_plugin_action(0, vec![id]);

    let mut harness = Harness::builder()
        .with_size(egui::vec2(800.0, 600.0))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    let deadline = Instant::now() + Duration::from_secs(5);
    while harness.query_by_label("Open").is_none() {
        assert!(Instant::now() < deadline, "comparison never rendered");
        harness.step();
        std::thread::sleep(Duration::from_millis(10));
    }
    harness
        .get_by_role_and_label(egui::accesskit::Role::Button, "Open")
        .click();
    while harness.state().vm.selected_flow != Some(id) {
        assert!(
            Instant::now() < deadline,
            "comparison did not reveal the original flow"
        );
        harness.step();
        std::thread::sleep(Duration::from_millis(10));
    }
    let vm = &harness.state().vm;
    assert_eq!(vm.active_page, ActivePage::Flows);
    assert_eq!(vm.query_text, "hidden by the traffic query");
    assert_eq!(vm.visible.len(), 1);
    assert_eq!(vm.rows[vm.visible[0]].id, id);
}

/// Packs a third-party plugin that brings its texts in Chinese and its name in Japanese.
fn write_translated_package(dir: &Path) -> std::io::Result<PathBuf> {
    let source = dir.join("tea");
    fs::create_dir_all(&source)?;
    let descriptor = json!({
        "id": "io.github.tester.tea", "name": "Tea Timer", "version": "1.0.0",
        "description": "Reminds you of your tea",
        "compatibility": {"apiVersion": "^1"},
        "extensions": {"mitmora.locale": [
            {"code": "zh-CN", "resource": "zh-CN.ftl"}, {"code": "ja", "resource": "ja.ftl"},
        ]},
    });
    fs::write(source.join("plugin.json"), descriptor.to_string())?;
    let chinese = "plugin-name-io-github-tester-tea = 泡茶计时\n\
                   plugin-desc-io-github-tester-tea = 提醒你喝茶\n";
    fs::write(source.join("zh-CN.ftl"), chinese)?;
    let japanese = "plugin-name-io-github-tester-tea = お茶タイマー\n";
    fs::write(source.join("ja.ftl"), japanese)?;
    let archive = dir.join("tea.mitmora-plugin");
    mitmora_runtime::pack_plugin(&source, &archive).map_err(std::io::Error::other)?;
    Ok(archive)
}

#[test]
fn offered_plugins_follow_the_language_and_may_come_without_translations() {
    let dir = tempfile::tempdir().unwrap();
    let archive = write_translated_package(dir.path()).unwrap();
    let archive = format!("file://{}", archive.display());
    let index = dir.path().join("index.json");
    let plugins = json!({"plugins": [
        {
            "id": "io.github.tester.tea", "name": "Tea Timer", "version": "1.0.0",
            "description": "Reminds you of your tea", "downloadUrl": archive,
            "translations": {
                "zh-CN": {"name": "泡茶计时", "description": "提醒你喝茶"},
                "ja": {"name": "お茶タイマー"},
            },
        },
        {
            "id": "io.github.tester.plain", "name": "Plain Plugin", "version": "1.0.0",
            "description": "In one language only", "downloadUrl": archive,
        },
    ]});
    fs::write(&index, plugins.to_string()).unwrap();
    let japanese = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/official/locale-ja");
    let runtime = Arc::new(
        Runtime::build(RuntimeConfig {
            dev_plugin_dirs: vec![japanese],
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );
    let repository = format!("file://{}", index.display());
    runtime.set_plugin_repositories(vec![repository.clone()]);
    let mut app = MitmoraApp::new(runtime, Arc::new(NoopMcpController));
    app.vm.active_page = ActivePage::Plugins;
    app.vm.set_plugin_tab(PluginTab::Repository);
    app.vm.poll_plugin_tasks();
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1000.0, 900.0))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);

    let languages = [
        ("zh-CN", "泡茶计时", "提醒你喝茶"),
        ("ja", "お茶タイマー", "Reminds you of your tea"),
        ("en", "Tea Timer", "Reminds you of your tea"),
    ];
    for (language, name, description) in languages {
        assert!(harness.state_mut().vm.i18n.set_language(language));
        harness.run_steps(2);
        for text in [name, description, "Plain Plugin", "In one language only"] {
            assert!(harness.query_by_label(text).is_some(), "{language}: {text}");
        }
    }

    // The confirmation reads the same texts from the package.
    let vm = &mut harness.state_mut().vm;
    vm.download_catalog_plugin(&repository, &"io.github.tester.tea".parse().unwrap());
    vm.poll_plugin_tasks();
    assert!(vm.plugin_page.pending_install.is_some());
    vm.set_plugin_tab(PluginTab::Installed);
    for (language, name, description) in languages {
        assert!(harness.state_mut().vm.i18n.set_language(language));
        harness.run_steps(2);
        let title = format!("{name}io.github.tester.tea · v1.0.0");
        for text in [&title, description] {
            assert!(harness.query_by_label(text).is_some(), "{language}: {text}");
        }
    }
}
