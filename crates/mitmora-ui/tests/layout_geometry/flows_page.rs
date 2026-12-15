//! Flows page interactions driven like a user: multi-select with Ctrl/Shift, HAR export via
//! the toolbar menu, host list filtering, drag-and-drop import and the maximized detail.

use std::path::PathBuf;
use std::sync::Mutex;

use egui_kittest::Harness;
use mitmora_runtime::FlowService;
use mitmora_ui::{DesktopHost, FileDialogRequest, HostCommand, PickedFiles};

use super::*;

/// Host whose "file dialog" immediately returns a fixed path.
struct FakeDialogHost {
    path: PathBuf,
    requests: Mutex<Vec<FileDialogRequest>>,
}

impl DesktopHost for FakeDialogHost {
    fn poll_commands(&self) -> Vec<HostCommand> {
        Vec::new()
    }

    fn supports_file_dialogs(&self) -> bool {
        true
    }

    fn pick_files(&self, request: FileDialogRequest, done: PickedFiles) {
        self.requests.lock().unwrap().push(request);
        done(vec![self.path.clone()]);
    }

    fn needs_polling(&self) -> bool {
        false
    }
}

/// A finished GET to `host` + `path` answering `status`.
fn flow_to(host: &str, path: &str, status: u16, created: f64) -> Flow {
    let Flow::Http(mut http) = sample_flow() else {
        unreachable!("sample_flow is HTTP")
    };
    http.id = FlowId::new();
    http.request.host = host.into();
    http.request.path = Bytes::from(path.to_owned());
    http.request.headers = Headers::new();
    http.request.headers.append("Host", host.to_owned());
    http.timestamp_created = created;
    if let Some(resp) = http.response.as_mut() {
        resp.status_code = status;
    }
    Flow::Http(http)
}

fn harness_with(runtime: Arc<Runtime>, host: Arc<FakeDialogHost>) -> Harness<'static, MitmoraApp> {
    let app = MitmoraApp::new_with_host(runtime, Arc::new(NoopMcpController), host);
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    harness.run_steps(4);
    harness
}

fn fake_host(path: PathBuf) -> Arc<FakeDialogHost> {
    Arc::new(FakeDialogHost {
        path,
        requests: Mutex::new(Vec::new()),
    })
}

/// Left-most node labelled `text`, or ending with it (a path in the table's URL column).
fn leftmost(harness: &Harness<'static, MitmoraApp>, text: &str) -> egui::Rect {
    collect_items(harness)
        .into_iter()
        .filter(|item| item.text == text || item.text.ends_with(text))
        .min_by(|a, b| a.rect.left().total_cmp(&b.rect.left()))
        .unwrap_or_else(|| panic!("no node labelled {text:?}"))
        .rect
}

/// Clicks at `pos` while `modifiers` are held.
fn click_with(
    harness: &mut Harness<'static, MitmoraApp>,
    pos: egui::Pos2,
    modifiers: egui::Modifiers,
) {
    harness.input_mut().modifiers = modifiers;
    harness.event(egui::Event::PointerMoved(pos));
    for pressed in [true, false] {
        harness.event(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers,
        });
    }
    harness.run_steps(3);
    harness.input_mut().modifiers = egui::Modifiers::NONE;
    harness.run_steps(1);
}

fn click_label(harness: &mut Harness<'static, MitmoraApp>, text: &str, modifiers: egui::Modifiers) {
    let pos = leftmost(harness, text).center();
    click_with(harness, pos, modifiers);
}

#[test]
fn ctrl_and_shift_clicks_select_rows_and_the_menu_exports_them_as_har() {
    let runtime = build_runtime();
    for i in 0..5 {
        let flow = flow_to("api.kittest.local", &format!("/p{i}"), 200, 1.0 + i as f64);
        runtime.store().upsert(flow);
    }
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("picked.har");
    let host = fake_host(target.clone());
    let mut harness = harness_with(runtime, Arc::clone(&host));

    click_label(&mut harness, "/p0", egui::Modifiers::NONE);
    click_label(&mut harness, "/p2", egui::Modifiers::SHIFT);
    assert_eq!(harness.state().vm.selection.len(), 3);
    click_label(&mut harness, "/p4", egui::Modifiers::COMMAND);
    assert_eq!(harness.state().vm.selection.len(), 4);
    click_label(&mut harness, "/p1", egui::Modifiers::COMMAND);
    assert_eq!(harness.state().vm.selection.len(), 3);

    let i18n = &harness.state().vm.i18n;
    let menu_label = i18n.t("har-menu");
    let item = i18n.t_with("har-export-selected", &[("count", 3)]);
    let exported = i18n.t_with("har-exported", &[("count", 3)]);
    let menu = collect_items(&harness)
        .into_iter()
        .find(|item| item.text.ends_with(&menu_label))
        .expect("HAR menu button")
        .rect;
    click_with(&mut harness, menu.center(), egui::Modifiers::NONE);
    click_label(&mut harness, &item, egui::Modifiers::NONE);
    harness.run_steps(3);

    let requests = host.requests.lock().unwrap().clone();
    assert!(matches!(
        requests.as_slice(),
        [FileDialogRequest::SaveHar { file_name }] if file_name.ends_with(".har")
    ));
    let har: serde_json::Value = serde_json::from_slice(&std::fs::read(&target).unwrap()).unwrap();
    let urls: Vec<&str> = har["log"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["request"]["url"].as_str().unwrap())
        .collect();
    assert_eq!(urls.len(), 3);
    assert!(urls[0].ends_with("/p0") && urls[1].ends_with("/p2") && urls[2].ends_with("/p4"));
    assert_eq!(harness.state().vm.toasts.latest(), Some(exported.as_str()));

    harness.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::A);
    harness.run_steps(2);
    assert_eq!(harness.state().vm.selection.len(), 5);
}

#[test]
fn host_list_clicks_filter_the_table_and_delete_removes_the_selection() {
    let runtime = build_runtime();
    for (i, (host, status)) in [
        ("a.test", 200),
        ("a.test", 500),
        ("a.test", 200),
        ("b.test", 200),
        ("b.test", 404),
    ]
    .into_iter()
    .enumerate()
    {
        runtime
            .store()
            .upsert(flow_to(host, &format!("/q{i}"), status, 1.0 + i as f64));
    }
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness_with(Arc::clone(&runtime), fake_host(dir.path().join("x.har")));
    let stats = harness.state().vm.hosts.stats("a.test").cloned().unwrap();
    assert_eq!((stats.flows, stats.errors), (3, 1));

    click_label(&mut harness, "a.test", egui::Modifiers::NONE);
    assert_eq!(harness.state().vm.visible.len(), 3);
    click_label(&mut harness, "b.test", egui::Modifiers::COMMAND);
    assert_eq!(harness.state().vm.visible.len(), 5);
    click_label(&mut harness, "b.test", egui::Modifiers::NONE);
    assert_eq!(harness.state().vm.visible.len(), 2);
    let all = harness.state().vm.i18n.t("hosts-all");
    click_label(&mut harness, &all, egui::Modifiers::NONE);
    assert_eq!(harness.state().vm.visible.len(), 5);

    click_label(&mut harness, "/q0", egui::Modifiers::NONE);
    click_label(&mut harness, "/q1", egui::Modifiers::COMMAND);
    harness.key_press(egui::Key::Delete);
    harness.run_steps(3);
    assert_eq!(runtime.all_flows().len(), 3);
    assert_eq!(harness.state().vm.rows.len(), 3);
    assert_eq!(
        harness.state().vm.hosts.stats("a.test").map(|s| s.flows),
        Some(1)
    );
}

#[test]
fn har_files_dropped_on_the_window_are_imported() {
    let source = build_runtime();
    for i in 0..3 {
        source
            .store()
            .upsert(flow_to("drop.test", &format!("/d{i}"), 200, 1.0 + i as f64));
    }
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("dropped.HAR");
    let ids: Vec<FlowId> = source.all_flows().iter().map(|flow| flow.id()).collect();
    source.export_har(&ids, &file).unwrap();

    let mut harness = harness_with(build_runtime(), fake_host(dir.path().join("unused.har")));
    harness.input_mut().dropped_files = vec![
        egui::DroppedFile {
            path: Some(dir.path().join("notes.txt")),
            ..Default::default()
        },
        egui::DroppedFile {
            path: Some(file),
            ..Default::default()
        },
    ];
    harness.run_steps(4);
    let vm = &harness.state().vm;
    assert_eq!(vm.rows.len(), 3, "toast: {:?}", vm.toasts.latest());
    assert_eq!(
        vm.toasts.latest(),
        Some(
            vm.i18n
                .t_with("har-imported", &[("count", 3), ("skipped", 0)])
                .as_str()
        )
    );
}

#[test]
fn maximized_detail_hides_the_table_until_escape() {
    let runtime = build_runtime();
    let flow = sample_flow();
    let id = flow.id();
    runtime.store().upsert(flow);
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness_with(runtime, fake_host(dir.path().join("x.har")));
    harness.state_mut().vm.select_flow(Some(id));
    harness.state_mut().vm.detail_maximized = true;
    harness.run_steps(3);
    let i18n = &harness.state().vm.i18n;
    let [overview, path, hosts] =
        ["detail-tab-overview", "col-url", "hosts-all"].map(|key| i18n.t(key));
    let has = |harness: &Harness<'static, MitmoraApp>, text: &str| {
        collect_items(harness).iter().any(|item| item.text == text)
    };
    assert!(has(&harness, &overview));
    assert!(!has(&harness, &path) && !has(&harness, &hosts));

    harness.key_press(egui::Key::Escape);
    harness.run_steps(3);
    assert!(!harness.state().vm.detail_maximized);
    assert!(has(&harness, &path) && has(&harness, &hosts));
}
