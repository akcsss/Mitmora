#![allow(
    clippy::unwrap_used,
    reason = "integration tests and their helpers fail by panicking"
)]

#[cfg(test)]
mod common;

use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use mitmora_model::{
    Body, ClientConn, Flow, FlowId, Headers, HttpFlow, Request, Response, ServerConn,
};
use mitmora_runtime::{ModeState, ModeStatus, Runtime, RuntimeConfig};
use mitmora_ui::{
    ActivePage, FlowRow, MitmoraApp, NoopMcpController, SettingsCategory, UiActionId,
};

fn sample_flow() -> Flow {
    let addr = SocketAddr::from(([127, 0, 0, 1], 43000));
    let mut headers = Headers::new();
    headers.append("Host", "api.kittest.local");
    let request = Request {
        host: "api.kittest.local".into(),
        port: 443,
        method: Bytes::from_static(b"GET"),
        scheme: Bytes::from_static(b"https"),
        authority: Bytes::new(),
        path: Bytes::from_static(b"/status"),
        http_version: Bytes::from_static(b"HTTP/1.1"),
        headers,
        body: Body::Empty,
        trailers: None,
        stream: false,
        timestamp_start: Some(1.0),
        timestamp_end: Some(1.01),
    };
    let mut flow = HttpFlow::new(
        ClientConn::new(addr, addr, 1.0),
        ServerConn::new(Some(("api.kittest.local".into(), 443))),
        request,
        1.0,
    );
    flow.live = false;
    let mut rh = Headers::new();
    rh.append("Content-Type", "application/json");
    flow.response = Some(Response::new(200, rh, r#"{"status":"ok"}"#));
    Flow::Http(flow)
}

#[test]
fn kittest_renders_main_ui_settings_mcp_and_detail_without_panics() {
    let runtime = Arc::new(
        Runtime::build(RuntimeConfig {
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );
    let flow = sample_flow();
    let id = flow.id();
    runtime.store().upsert(flow);

    let mut app = MitmoraApp::new(runtime, Arc::new(NoopMcpController));
    app.vm.select_flow(Some(id));

    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .build(move |ctx| {
            app.render(ctx);
        });

    harness.run_steps(2);
    assert!(
        harness
            .query_all_by_label_contains("api.kittest.local")
            .next()
            .is_some(),
        "the flow list shows the captured flow"
    );

    // Also verify dedicated Settings and MCP pages render cleanly.
    let runtime2 = Arc::new(
        Runtime::build(RuntimeConfig {
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );
    let mut app2 = MitmoraApp::new(runtime2, Arc::new(NoopMcpController));
    app2.vm.set_active_page(ActivePage::Settings);
    let mut settings_harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .build(move |ctx| {
            app2.render(ctx);
        });
    settings_harness.run_steps(2);
    assert!(
        settings_harness
            .query_all_by_label_contains("Settings")
            .next()
            .is_some()
            || settings_harness
                .query_all_by_label_contains("设置")
                .next()
                .is_some()
    );

    let runtime3 = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let mut app3 = MitmoraApp::new(runtime3, Arc::new(NoopMcpController));
    app3.vm.open_mcp_settings();
    app3.vm.toggle_mcp();
    let mut mcp_harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .build(move |ctx| {
            app3.render(ctx);
        });
    mcp_harness.run_steps(2);
    assert!(
        mcp_harness
            .query_all_by_label_contains("MCP")
            .next()
            .is_some(),
        "the MCP settings page is shown"
    );
}

#[test]
fn performance_scrolls_100k_flows() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let mut app = MitmoraApp::new(runtime, Arc::new(NoopMcpController));
    app.vm.dispatch_action(UiActionId::ToggleLocale);

    let rows: Vec<FlowRow> = (0..100_000usize)
        .map(|i| FlowRow {
            index: i + 1,
            id: FlowId::new(),
            mark: String::new(),
            method: "GET".into(),
            host: "bench.local".into(),
            path: format!("/row/{i}"),
            status: Some(200),
            content_type: "json".into(),
            size: 512,
            duration_ms: Some(12),
            timestamp_created: i as f64,
            intercepted: false,
            has_error: false,
            is_websocket: false,
            websocket_active: false,
            source: None,
            is_http: true,
            message_count: None,
            search_haystack: format!("bench.local/row/{i}"),
            process: String::new(),
            pid: None,
        })
        .collect();
    app.vm.load_rows_for_benchmark(rows);

    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 800.0))
        .build(move |ctx| {
            app.render(ctx);
        });

    // Place the pointer over the virtual list and measure CPU work on successive scroll frames.
    harness.event(egui::Event::PointerMoved(egui::pos2(690.0, 400.0)));
    harness.run_steps(2);
    let samples = if std::env::var_os("MITMORA_BENCH_REPORT").is_some() {
        120
    } else {
        5
    };
    let mut frames = Vec::with_capacity(samples);
    for _ in 0..samples {
        harness.event(egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: egui::vec2(0.0, -60.0),
            modifiers: egui::Modifiers::NONE,
        });
        let start = Instant::now();
        harness.run_steps(1);
        frames.push(start.elapsed());
    }
    assert!(
        frames
            .iter()
            .take(5)
            .sum::<std::time::Duration>()
            .as_millis()
            < 1000,
        "scrolling over 100k virtual rows took {frames:?}"
    );
    frames.sort_unstable();
    let p95 = frames[(samples * 95).div_ceil(100) - 1].as_secs_f64() * 1_000.0;
    writeln!(
        std::io::stdout(),
        "Virtual list CPU frame ms p95={p95:.3} (n={samples})"
    )
    .unwrap();
}

/// Layout geometry regression tests: pages must stack top-down, stay inside the window and
/// never show developer/test content to end users.
#[cfg(test)]
mod layout_geometry {
    use super::*;
    use egui_kittest::kittest::{NodeT, Queryable};

    mod capture;
    mod detail;
    mod dialogs;
    mod flows_page;
    mod notices;
    mod plugin_pages;
    mod profiles;
    mod system;
    mod workspace;

    /// Shows the fixture's loopback proxy as one opened to the LAN, without listening there.
    fn show_lan_proxy(app: &mut MitmoraApp, port: u16) {
        app.vm.modes.retain(|m| !m.spec.starts_with("regular"));
        app.vm.modes.push(ModeStatus {
            spec: format!("regular@0.0.0.0:{port}"),
            state: ModeState::Running,
            listen_addr: Some(SocketAddr::from(([0, 0, 0, 0], port))),
        });
    }

    /// Standard and narrow window sizes every page must lay out cleanly in.
    const SIZES: [(f32, f32); 2] = [(1280.0, 800.0), (960.0, 640.0)];

    /// Developer/test artefacts that must never appear in the end-user UI.
    const FORBIDDEN_TEXT: [&str; 6] = [
        "example.com",
        "curl ",
        "复制测试命令",
        "Copy Test Command",
        "Copy test command",
        "mitm.it",
    ];

    /// Snapshot of one accessibility node: its text and its on-screen rectangle.
    #[derive(Debug, Clone)]
    struct Item {
        text: String,
        rect: egui::Rect,
    }

    fn build_runtime() -> Arc<Runtime> {
        Arc::new(
            Runtime::build(RuntimeConfig {
                ..RuntimeConfig::default()
            })
            .unwrap(),
        )
    }

    /// Renders `app` at `size` for a few frames and returns every labelled node.
    fn render_items(mut app: MitmoraApp, size: (f32, f32)) -> Vec<Item> {
        let mut harness = Harness::builder()
            .with_size(egui::vec2(size.0, size.1))
            .build(move |ctx| app.render(ctx));
        harness.run_steps(4);
        collect_items(&harness)
    }

    /// Every labelled node of an already rendered harness.
    fn collect_items<State>(harness: &Harness<'_, State>) -> Vec<Item> {
        harness
            .root()
            .children_recursive()
            .filter_map(|node| {
                let ak = node.accesskit_node();
                let text = [ak.label(), ak.value()]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" ");
                let bounds = ak.bounding_box()?;
                let rect = egui::Rect::from_min_max(
                    egui::pos2(bounds.x0 as f32, bounds.y0 as f32),
                    egui::pos2(bounds.x1 as f32, bounds.y1 as f32),
                );
                (!text.trim().is_empty()).then_some(Item { text, rect })
            })
            .collect()
    }

    /// First node whose text equals `text` exactly.
    fn find<'a>(items: &'a [Item], text: &str) -> &'a Item {
        items
            .iter()
            .find(|item| item.text == text)
            .unwrap_or_else(|| panic!("no node labelled {text:?}"))
    }

    /// All nodes whose text equals `text` exactly.
    fn find_all<'a>(items: &'a [Item], text: &str) -> Vec<&'a Item> {
        items.iter().filter(|item| item.text == text).collect()
    }

    fn assert_no_test_content(items: &[Item]) {
        for item in items {
            for bad in FORBIDDEN_TEXT {
                assert!(
                    !item.text.contains(bad),
                    "user-facing UI must not contain {bad:?}: {:?}",
                    item.text
                );
            }
        }
    }

    fn assert_inside_window(items: &[Item], size: (f32, f32)) {
        for item in items {
            assert!(
                item.rect.left() >= -0.5 && item.rect.right() <= size.0 + 0.5,
                "{:?} at {:?} overflows a {}px wide window",
                item.text,
                item.rect,
                size.0
            );
        }
    }

    /// Asserts `labels` appear in this exact top-to-bottom order without vertical overlap and
    /// share the same left edge (a single column, not laid out sideways).
    fn assert_stacked_column(items: &[Item], labels: &[String]) {
        let rects: Vec<egui::Rect> = labels.iter().map(|l| find(items, l).rect).collect();
        for (pair, names) in rects.windows(2).zip(labels.windows(2)) {
            assert!(
                pair[1].top() >= pair[0].bottom() - 0.5,
                "{:?} ({:?}) must sit below {:?} ({:?})",
                names[1],
                pair[1],
                names[0],
                pair[0]
            );
        }
        let left = rects[0].left();
        for (rect, name) in rects.iter().zip(labels) {
            assert!(
                rect.left() >= left - 64.0 && rect.left() <= left + 64.0,
                "{name:?} at {rect:?} is not in the same column as {:?}",
                labels[0]
            );
        }
    }

    fn assert_disjoint(a: &Item, b: &Item) {
        let overlap = a.rect.shrink(0.5).intersects(b.rect.shrink(0.5));
        assert!(
            !overlap,
            "{:?} ({:?}) overlaps {:?} ({:?})",
            a.text, a.rect, b.text, b.rect
        );
    }

    #[test]
    fn flows_empty_state_is_centered_stacked_and_free_of_test_content() {
        for size in SIZES {
            let app = MitmoraApp::new(build_runtime(), Arc::new(NoopMcpController));
            let t = |key: &str| app.vm.i18n.t(key);
            let labels = [
                t("empty-title"),
                t("empty-proxy-addr"),
                app.vm.primary_proxy_addr(),
                t("empty-cert-url"),
                "http://c.mitmora.com/".to_owned(),
            ];
            let toolbar_clear = format!("{} {}", egui_phosphor::regular::TRASH, t("toolbar-clear"));
            let copy_label = format!("{} {}", egui_phosphor::regular::COPY, t("copy-btn"));
            let items = render_items(app, size);

            assert_no_test_content(&items);
            assert_inside_window(&items, size);
            assert_stacked_column(&items[..], &labels[1..]);
            let title = find(&items, &labels[0]);
            let proxy_label = find(&items, &labels[1]);
            assert!(title.rect.bottom() <= proxy_label.rect.top());
            // The toolbar sits above the empty state.
            assert!(find(&items, &toolbar_clear).rect.bottom() <= title.rect.top());
            // Every copy button stays to the right of the value it copies.
            let copy_buttons = find_all(&items, &copy_label);
            assert_eq!(
                copy_buttons.len(),
                2,
                "proxy address and certificate page copy buttons"
            );
            for (button, value) in copy_buttons.iter().zip([&labels[2], &labels[4]]) {
                let value = find(&items, value);
                assert!(
                    button.rect.left() >= value.rect.right(),
                    "{button:?} vs {value:?}"
                );
            }
        }
    }

    #[test]
    fn flows_with_data_show_the_detail_beside_the_table_or_below_it_when_narrow() {
        for size in SIZES {
            let runtime = build_runtime();
            let flow = sample_flow();
            let id = flow.id();
            runtime.store().upsert(flow);
            let mut app = MitmoraApp::new(runtime, Arc::new(NoopMcpController));
            app.vm.select_flow(Some(id));
            let t = |key: &str| app.vm.i18n.t(key);
            let url_header = t("col-url");
            let method_header = t("col-method");
            let status_header = t("col-status");
            let all_hosts = t("hosts-all");
            let [request_tab, response_tab, overview_tab] = [
                "detail-tab-request",
                "detail-tab-response",
                "detail-tab-overview",
            ]
            .map(t);
            let headers_title = t("detail-headers");
            let body_title = t("detail-body");
            let items = render_items(app, size);

            assert_no_test_content(&items);
            assert_inside_window(&items, size);
            let hosts = find(&items, &all_hosts).rect;
            let request = find(&items, &request_tab).rect;
            let url = find(&items, &url_header).rect;
            if size.0 >= 1280.0 {
                let status = find(&items, &status_header).rect;
                assert!(status.right() <= url.left(), "{size:?}: {status:?}");
            }
            for header in [&method_header, &url_header] {
                let rect = find(&items, header).rect;
                assert!(
                    rect.left() >= hosts.right(),
                    "{size:?}: {header:?} overlaps hosts"
                );
            }
            if size.0 >= 1100.0 {
                // Beside: the table keeps its height, the detail starts right of it.
                assert!(request.left() >= url.right(), "{size:?}: {request:?}");
                assert!(request.top() < size.1 / 3.0, "{size:?}: {request:?}");
            } else {
                // Below: the detail spans the full width under the table and host list.
                assert!(request.top() >= url.bottom(), "{size:?}: {request:?}");
                assert!(
                    request.left() <= hosts.left() + 16.0,
                    "{size:?}: {request:?}"
                );
            }
            // Request and response are separate tabs, opened on the request; the overview
            // comes last.
            let response = find(&items, &response_tab).rect;
            let overview = find(&items, &overview_tab).rect;
            assert!(request.right() <= response.left() && response.right() <= overview.left());
            assert!((request.center().y - response.center().y).abs() < 1.0);
            let headers = items
                .iter()
                .find(|item| item.text.starts_with(&headers_title))
                .expect("headers selector");
            let body = find(&items, &body_title).rect;
            assert!(body.top() > request.bottom());
            assert!(body.right() <= headers.rect.left());
            assert!((body.center().y - headers.rect.center().y).abs() < 1.0);
        }
    }

    /// Width of the left activity bar (see `app.rs`).
    const ACTIVITY_BAR_WIDTH: f32 = 56.0;

    #[test]
    fn activity_bar_lists_pages_top_and_bottom_without_mcp() {
        for size in SIZES {
            let app = MitmoraApp::new(build_runtime(), Arc::new(NoopMcpController));
            let t = |key: &str| app.vm.i18n.t(key);
            let top = [t("nav-flows"), t("nav-capture"), t("nav-plugins")];
            let (about, settings) = (t("settings-about"), t("nav-settings"));
            let items = render_items(app, size);

            // The activity bar spans the full window height, left of the status bar.
            let rail: Vec<&Item> = items
                .iter()
                .filter(|i| i.rect.right() <= ACTIVITY_BAR_WIDTH + 0.5)
                .collect();
            let on_rail = |text: &str| {
                rail.iter()
                    .find(|i| i.text == text)
                    .unwrap_or_else(|| panic!("{size:?}: {text:?} missing from {rail:#?}"))
                    .rect
            };
            let top: Vec<egui::Rect> = top.iter().map(|text| on_rail(text)).collect();
            for pair in top.windows(2) {
                assert!(
                    pair[0].bottom() <= pair[1].top(),
                    "{size:?}: top pages in order"
                );
            }
            let settings = on_rail(&settings);
            assert!(rail.iter().all(|item| item.text != about));
            assert!(
                top[2].bottom() < settings.top(),
                "bottom group stays below the pages"
            );
            let lowest = rail.iter().map(|i| i.rect.bottom()).fold(0.0, f32::max);
            assert!(
                (settings.bottom() - lowest).abs() < 12.0,
                "Settings is the lowest entry"
            );
            for item in &rail {
                assert!(
                    !item.text.contains("MCP"),
                    "activity bar must not offer MCP: {item:?}"
                );
            }
        }
    }

    #[test]
    fn settings_navigation_no_longer_repeats_capture_or_plugins() {
        let mut app = MitmoraApp::new(build_runtime(), Arc::new(NoopMcpController));
        app.vm.set_active_page(ActivePage::Settings);
        let t = |key: &str| app.vm.i18n.t(key);
        let gone = [t("settings-capture"), t("settings-plugins")];
        let about = t("settings-about");
        let mcp = t("mcp-title");
        let items = render_items(app, (1280.0, 800.0));
        for text in &gone {
            // The activity bar's own entries share these names.
            let in_page = find_all(&items, text)
                .into_iter()
                .any(|item| item.rect.left() >= ACTIVITY_BAR_WIDTH);
            assert!(!in_page, "{text:?} still in Settings");
        }
        let about = find(&items, &about).rect;
        assert!(about.left() >= ACTIVITY_BAR_WIDTH && about.right() <= 276.5);
        let mcp = find_all(&items, &mcp)
            .into_iter()
            .find(|item| item.rect.left() >= ACTIVITY_BAR_WIDTH && item.rect.right() <= 276.5)
            .expect("MCP entry in settings");
        assert!(mcp.rect.bottom() <= about.top());
    }

    #[test]
    fn the_status_bar_says_that_mcp_runs_and_leads_to_its_settings() {
        let mut app = MitmoraApp::new(build_runtime(), Arc::new(NoopMcpController));
        app.vm.toggle_mcp();
        let running = app.vm.i18n.t("status-mcp-on");
        let address = app.vm.mcp_status.endpoint_url.clone();
        let mut harness = Harness::builder()
            .with_size(egui::vec2(1280.0, 800.0))
            .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
        harness.run_steps(4);
        let items = collect_items(&harness);
        assert!(items.iter().all(|item| !item.text.contains(&address)));
        harness
            .get_by_role_and_label(egui::accesskit::Role::Button, &running)
            .click();
        harness.run_steps(4);
        let vm = &harness.state().vm;
        assert_eq!(vm.active_page, ActivePage::Settings);
        assert_eq!(vm.settings_category, SettingsCategory::Mcp);
    }

    #[test]
    fn settings_mcp_category_cards_stack_top_down_right_of_nav() {
        for size in SIZES {
            let mut app = MitmoraApp::new(build_runtime(), Arc::new(NoopMcpController));
            app.vm.open_mcp_settings();
            app.vm.toggle_mcp();
            let t = |key: &str| app.vm.i18n.t(key);
            let nav_proxy = t("settings-group-proxy");
            let labels = [
                t("mcp-subtitle"),
                t("mcp-running"),
                t("mcp-config-section"),
                t("mcp-port"),
                t("mcp-read-only"),
                t("mcp-require-token"),
                t("mcp-config-title"),
            ];
            // Other option groups are hidden in the MCP category.
            let foreign = t("cert-onboarding");
            let items = render_items(app, size);

            assert_no_test_content(&items);
            assert_inside_window(&items, size);
            assert_stacked_column(&items, &labels);
            let nav_right = find(&items, &nav_proxy).rect.right();
            for label in &labels {
                assert!(find(&items, label).rect.left() >= nav_right, "{label:?}");
            }
            assert!(find_all(&items, &foreign).is_empty());
        }
    }

    #[test]
    fn searching_mcp_in_all_settings_shows_the_mcp_cards() {
        let mut app = MitmoraApp::new(build_runtime(), Arc::new(NoopMcpController));
        app.vm.set_active_page(ActivePage::Settings);
        app.vm.settings_search = "mcp".into();
        let t = |key: &str| app.vm.i18n.t(key);
        let status = t("mcp-stopped");
        let config = t("mcp-config-section");
        let items = render_items(app, (1280.0, 800.0));

        assert_inside_window(&items, (1280.0, 800.0));
        assert_stacked_column(&items, &[status, config]);
    }

    #[test]
    fn clicking_status_bar_mcp_indicator_opens_settings_mcp() {
        let app = MitmoraApp::new(build_runtime(), Arc::new(NoopMcpController));
        let label = app.vm.i18n.t("status-mcp-off");
        let mut harness = Harness::builder()
            .with_size(egui::vec2(1280.0, 800.0))
            .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
        harness.run_steps(2);
        harness
            .get_by_role_and_label(egui::accesskit::Role::Button, &label)
            .click();
        harness.run_steps(2);

        let vm = &harness.state().vm;
        assert_eq!(vm.active_page, ActivePage::Settings);
        assert_eq!(vm.settings_category, SettingsCategory::Mcp);
    }

    #[test]
    fn settings_page_keeps_content_right_of_category_nav_without_overlap() {
        for size in SIZES {
            let mut app = MitmoraApp::new(build_runtime(), Arc::new(NoopMcpController));
            app.vm.set_active_page(ActivePage::Settings);
            let t = |key: &str| app.vm.i18n.t(key);
            let nav_labels = [
                t("settings-cat-all"),
                t("settings-group-proxy"),
                t("settings-group-tls"),
                t("mcp-title"),
            ];
            let page_title = t("settings-cat-all");
            let cards = [t("cert-onboarding"), t("settings-modes")];
            let bool_title = app.vm.option_title("http2");
            let bool_desc = app.vm.option_description("http2", "");
            let value_title = app.vm.option_title("listen_host");
            let value_desc = app.vm.option_description("listen_host", "");
            let items = render_items(app, size);

            assert_no_test_content(&items);
            assert_inside_window(&items, size);

            let nav: Vec<&Item> = nav_labels.iter().map(|l| find(&items, l)).collect();
            let nav_right = nav.iter().map(|i| i.rect.right()).fold(0.0, f32::max);
            let nav_left = nav[0].rect.left();
            for item in &nav {
                assert!(
                    (item.rect.left() - nav_left).abs() < 0.5,
                    "nav item {item:?} is not left aligned"
                );
            }
            let content_title = find_all(&items, &page_title)
                .into_iter()
                .map(|i| i.rect)
                .fold(egui::Rect::NOTHING, |acc, r| {
                    if r.left() > acc.left() || acc == egui::Rect::NOTHING {
                        r
                    } else {
                        acc
                    }
                });
            assert!(
                content_title.left() >= nav_right,
                "content title must be right of the nav"
            );
            assert_stacked_column(&items, &cards);
            assert!(find(&items, &cards[0]).rect.left() >= nav_right);

            // Boolean option: title above description, toggle switch right of both.
            // The title label carries the option key tag; the switch is labelled by the title.
            let title = find(&items, &format!("{bool_title}http2"));
            let desc = find(&items, &bool_desc);
            assert!(title.rect.bottom() <= desc.rect.top() + 0.5);
            let toggle = find(&items, &bool_title);
            assert!(
                toggle.rect.left() > title.rect.right(),
                "toggle must sit right of its title"
            );
            assert!(
                toggle.rect.left() >= desc.rect.right(),
                "toggle must not overlap description"
            );
            assert!(title.rect.left() >= nav_right);

            // Value option: title/description never collide.
            let vtitle = find(&items, &format!("{value_title}listen_host"));
            let vdesc = find(&items, &value_desc);
            assert_disjoint(vtitle, vdesc);
        }
    }
}
