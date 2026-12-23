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
    let menu = collect_items(&harness)
        .into_iter()
        .find(|item| item.text.ends_with(&menu_label))
        .expect("HAR menu button")
        .rect;
    click_with(&mut harness, menu.center(), egui::Modifiers::NONE);
    click_label(&mut harness, &item, egui::Modifiers::NONE);
    assert!(host.requests.lock().unwrap().is_empty());
    let save = harness.state().vm.i18n.t("har-review-save");
    harness.run_steps(2);
    click_label(&mut harness, &save, egui::Modifiers::NONE);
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
    let actual_size = mitmora_ui::model::format_size(std::fs::metadata(&target).unwrap().len());
    let exported = harness
        .state()
        .vm
        .i18n
        .t_text("export-saved", &[("count", "3"), ("size", &actual_size)]);
    assert_eq!(harness.state().vm.toasts.latest(), Some(exported.as_str()));

    harness.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::A);
    harness.run_steps(2);
    assert_eq!(harness.state().vm.selection.len(), 5);
}

#[test]
fn har_review_accounts_for_mixed_selection_and_flows_arriving_while_paused() {
    use mitmora_model::{Body, TransportFlow};
    use mitmora_runtime::HarSummary;
    use mitmora_ui::{FlowScope, model::review::ReviewSummary};

    let runtime = build_runtime();
    let Flow::Http(mut http) = sample_flow() else {
        unreachable!()
    };
    http.live = true;
    http.request.body = Body::Truncated {
        prefix: Bytes::from_static(b"abc"),
        size: 12,
    };
    let udp = TransportFlow::new(http.client_conn.clone(), http.server_conn.clone(), 1.0);
    runtime.store().upsert(Flow::Http(http));
    runtime.store().upsert(Flow::Udp(udp));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mixed.har");
    let host = fake_host(path.clone());
    let mut harness = harness_with(Arc::clone(&runtime), Arc::clone(&host));
    let vm = &mut harness.state_mut().vm;
    vm.select_all_visible();
    vm.capture_paused = true;
    runtime
        .store()
        .upsert(flow_to("api.test", "/paused", 200, 2.0));
    vm.poll_events();
    assert_eq!(vm.visible_ids().len(), 2);
    for (scope, count) in [
        (FlowScope::Selected, 1),
        (FlowScope::Filtered, 1),
        (FlowScope::All, 2),
    ] {
        assert_eq!(vm.http_scope_count(scope), count);
        vm.request_export(scope);
        assert_eq!(
            vm.review_summary(),
            Some(ReviewSummary::Export(HarSummary {
                http: count,
                truncated: 1,
                incomplete: 1,
                excluded: 1,
            }))
        );
        if scope != FlowScope::All {
            vm.cancel_flow_review();
        }
    }
    let save = vm.i18n.t("har-review-save");
    let summary = vm.i18n.t_with(
        "har-review-summary",
        &[("truncated", 1), ("incomplete", 1), ("excluded", 1)],
    );
    runtime
        .store()
        .upsert(flow_to("api.test", "/too-late", 200, 3.0));
    harness.run_steps(4);
    find(&collect_items(&harness), &summary);
    assert!(host.requests.lock().unwrap().is_empty());
    click_label(&mut harness, &save, egui::Modifiers::NONE);
    harness.run_steps(3);
    let har: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let entries = har["log"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(
        entries[1]["request"]["url"]
            .as_str()
            .unwrap()
            .ends_with("/paused")
    );
    let actual_size = mitmora_ui::model::format_size(std::fs::metadata(&path).unwrap().len());
    let toast = harness
        .state()
        .vm
        .i18n
        .t_text("export-saved", &[("count", "2"), ("size", &actual_size)]);
    assert_eq!(harness.state().vm.toasts.latest(), Some(toast.as_str()));
}

#[test]
fn saved_filter_menu_applies_a_named_query_in_one_click() {
    let runtime = build_runtime();
    let mut harness = harness_with(runtime, fake_host(PathBuf::new()));
    harness.state_mut().vm.set_query("~m POST".into());
    harness.run_steps(3);
    let button = egui_phosphor::regular::BOOKMARK_SIMPLE;
    click_label(&mut harness, button, egui::Modifiers::NONE);
    let save = harness.state().vm.i18n.t("saved-add");
    harness.event(egui::Event::Text("Form submissions".into()));
    harness.run_steps(3);
    click_label(&mut harness, &save, egui::Modifiers::NONE);
    assert_eq!(harness.state().vm.saved_filters.len(), 1);
    harness.state_mut().vm.set_query(String::new());
    harness.run_steps(3);
    click_label(&mut harness, button, egui::Modifiers::NONE);
    click_label(&mut harness, "Form submissions", egui::Modifiers::NONE);
    assert_eq!(harness.state().vm.query_text, "~m POST");
}

#[test]
fn clearing_from_a_filtered_list_requires_confirmation_and_escape_is_safe() {
    use mitmora_ui::model::review::ReviewSummary;
    let runtime = build_runtime();
    for path in ["/first", "/second"] {
        runtime.store().upsert(flow_to("a.test", path, 200, 1.0));
    }
    let mut harness = harness_with(Arc::clone(&runtime), fake_host(PathBuf::new()));
    harness.state_mut().vm.set_query("first".into());
    harness.run_steps(3);
    harness.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::K);
    harness.run_steps(3);
    assert_eq!(
        harness.state().vm.review_summary(),
        Some(ReviewSummary::Clear {
            total: 2,
            hidden: 1,
            intercepted: 0,
        })
    );
    harness.key_press(egui::Key::Escape);
    harness.run_steps(3);
    assert!(harness.state().vm.review_summary().is_none());
    assert_eq!(runtime.store().len(), 2);
    let t = &harness.state().vm.i18n;
    let clear = format!("{} {}", egui_phosphor::regular::TRASH, t.t("toolbar-clear"));
    let confirm = t.t("flows-confirm-clear");
    click_label(&mut harness, &clear, egui::Modifiers::NONE);
    harness.run_steps(3);
    click_label(&mut harness, &confirm, egui::Modifiers::NONE);
    assert!(runtime.store().is_empty());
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
fn a_host_filter_is_never_hidden_and_the_empty_list_offers_to_end_it() {
    let runtime = build_runtime();
    let flow = |host: &str| flow_to(host, "/", 200, 1.0);
    runtime.store().upsert(flow("a.test"));
    let dir = tempfile::tempdir().unwrap();
    let mut harness = harness_with(Arc::clone(&runtime), fake_host(dir.path().join("x.har")));
    click_label(&mut harness, "a.test", egui::Modifiers::NONE);

    // The flows are cleared, others arrive, and the user looks for their host.
    runtime.clear();
    runtime.store().upsert(flow("b.test"));
    harness.state_mut().vm.hosts.set_search("b.".into());
    harness.run_steps(4);
    assert_eq!(harness.state().vm.visible.len(), 0);
    let items = collect_items(&harness);
    let filter = find(&items, "a.test").rect;
    assert!(filter.bottom() <= find(&items, "b.test").rect.top());

    let show_all = harness.state().vm.i18n.t("flows-show-all-hosts");
    click_label(&mut harness, &show_all, egui::Modifiers::NONE);
    assert_eq!(harness.state().vm.visible.len(), 1);
    let items = collect_items(&harness);
    assert!(find_all(&items, "a.test").is_empty());
    assert!(find_all(&items, &show_all).is_empty());
}

#[test]
fn images_are_picked_in_the_gallery_and_saved_into_a_folder() {
    let runtime = build_runtime();
    let mut ids = Vec::new();
    for (i, path) in ["/a/logo.png", "/b/logo.png", "/c/photo", "/d/cut.png"]
        .into_iter()
        .enumerate()
    {
        let Flow::Http(mut http) = flow_to("img.test", path, 200, 1.0 + i as f64) else {
            unreachable!()
        };
        let response = http.response.as_mut().unwrap();
        response.headers = Headers::new();
        response.headers.append("Content-Type", "image/png");
        response.set_body(vec![i as u8; 4]);
        if path == "/d/cut.png" {
            response.body = Body::Truncated {
                prefix: vec![0].into(),
                size: 9,
            };
        }
        ids.push(http.id);
        runtime.store().upsert(Flow::Http(http));
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("logo.png"), "mine").unwrap();
    let host = fake_host(dir.path().to_path_buf());
    let mut harness = harness_with(runtime, Arc::clone(&host));
    let t = |harness: &Harness<'static, MitmoraApp>, key: &str| harness.state().vm.i18n.t(key);
    harness
        .state_mut()
        .vm
        .set_quick_filter(mitmora_ui::QuickFilter::Image);
    harness.run_steps(2);
    let gallery = t(&harness, "images-gallery");
    click_label(&mut harness, &gallery, egui::Modifiers::NONE);

    // Looking at an image keeps the gallery open.
    let tile = |harness: &Harness<'static, MitmoraApp>, path: &str| {
        let items = collect_items(harness);
        let tile = items.iter().find(|item| item.text.ends_with(path));
        tile.unwrap_or_else(|| panic!("no tile for {path}")).rect
    };
    let first = tile(&harness, "/a/logo.png");
    click_with(&mut harness, first.center(), egui::Modifiers::NONE);
    assert_eq!(harness.state().vm.selected_flow, Some(ids[0]));
    tile(&harness, "/b/logo.png");

    // The check box adds to the selection without changing the details; Shift takes a range.
    let corner = egui::vec2(17.0, 17.0);
    let last = tile(&harness, "/d/cut.png");
    harness.event(egui::Event::PointerMoved(last.min + corner));
    harness.run_steps(2);
    click_with(&mut harness, last.min + corner, egui::Modifiers::SHIFT);
    assert_eq!(harness.state().vm.selection.len(), 4);
    assert_eq!(harness.state().vm.selected_flow, Some(ids[0]));

    harness.state_mut().vm.save_selected_images();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    harness.run_steps(2);
    while harness.state().vm.files.busy() {
        assert!(std::time::Instant::now() < deadline);
        harness.run_steps(1);
    }
    assert_eq!(
        *host.requests.lock().unwrap(),
        [FileDialogRequest::SaveFolder]
    );
    let read = |name: &str| std::fs::read(dir.path().join(name)).ok();
    assert_eq!(
        read("logo.png").as_deref(),
        Some(&b"mine"[..]),
        "not replaced"
    );
    assert_eq!(read("logo (2).png"), Some(vec![0; 4]));
    assert_eq!(read("logo (3).png"), Some(vec![1; 4]));
    assert_eq!(read("photo.png"), Some(vec![2; 4]));
    assert_eq!(read("cut.png"), None, "only its beginning was kept");
    let toast = harness.state().vm.i18n.t_text(
        "images-saved-partly",
        &[
            ("saved", "3"),
            ("failed", "1"),
            ("folder", &dir.path().display().to_string()),
        ],
    );
    assert_eq!(harness.state().vm.toasts.latest(), Some(toast.as_str()));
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
