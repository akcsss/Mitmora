//! Layout geometry of the flow inspector's body view picker.

use egui_kittest::Harness;
use mitmora_ui::DetailTabId;

use super::*;

/// The flow inspector on the Response tab, rendered in a harness the test can drive.
fn response_harness(size: (f32, f32)) -> Harness<'static, MitmoraApp> {
    message_harness(size, sample_flow(), DetailTabId::Response)
}

fn message_harness(size: (f32, f32), flow: Flow, tab: DetailTabId) -> Harness<'static, MitmoraApp> {
    let runtime = build_runtime();
    let id = flow.id();
    runtime.store().upsert(flow);
    let mut app = MitmoraApp::new(runtime, Arc::new(NoopMcpController));
    app.vm.select_flow(Some(id));
    app.vm.detail_tab = tab;
    let mut harness = Harness::builder()
        .with_size(egui::vec2(size.0, size.1))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    harness.run_steps(4);
    harness
}

fn copy_body(harness: &mut Harness<'static, MitmoraApp>) -> String {
    let label = harness.state().vm.i18n.t("detail-copy-body");
    harness
        .get_by_role_and_label(egui::accesskit::Role::Button, &label)
        .click();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        harness.step();
        if let Some(text) = harness
            .output()
            .platform_output
            .commands
            .iter()
            .find_map(|cmd| match cmd {
                egui::OutputCommand::CopyText(text) => Some(text.clone()),
                _ => None,
            })
        {
            return text;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "copy never reached the clipboard"
        );
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

#[test]
fn recorded_rule_opens_the_exact_settings_row_and_search_keeps_its_number() {
    use mitmora_model::{RuleOutcome, RuleStage};
    use mitmora_runtime::OptionService;

    let runtime = build_runtime();
    let lines = (1..=32)
        .map(|n| format!("|/source/{n}|/Target-{n}"))
        .collect::<Vec<_>>();
    runtime
        .set_option("map_remote", lines.clone(), false)
        .unwrap();
    let target = Arc::clone(&runtime.rule_definitions()[31].key);
    let Flow::Http(mut http) = sample_flow() else {
        unreachable!()
    };
    http.rule_trace
        .record(&target, RuleStage::RequestHeaders, RuleOutcome::Applied);
    let id = http.id;
    runtime.store().upsert(Flow::Http(http));
    let mut app = MitmoraApp::new(runtime, Arc::new(NoopMcpController));
    app.vm.select_flow(Some(id));
    app.vm.detail_tab = DetailTabId::Rules;
    app.vm.settings_search = "previous filter".into();
    let locate = app.vm.i18n.t("rule-locate");
    let mut harness = Harness::builder()
        .with_size(egui::vec2(940.0, 700.0))
        .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
    harness.run_steps(4);
    let items = collect_items(&harness);
    find(&items, &harness.state().vm.i18n.t("rule-request-headers"));
    find(&items, &harness.state().vm.i18n.t("rule-applied"));
    assert_inside_window(&items, (940.0, 700.0));
    harness
        .get_by_role_and_label(egui::accesskit::Role::Button, &locate)
        .click();
    harness.run_steps(20);
    let vm = &harness.state().vm;
    assert_eq!(vm.active_page, ActivePage::Settings);
    assert_eq!(vm.settings_category, SettingsCategory::Rules);
    assert_eq!(vm.rules.focused(), Some(target.as_ref()));
    assert!(vm.settings_search.is_empty());
    let items = collect_items(&harness);
    let row = find(&items, &lines[31]);
    assert!(
        (0.0..700.0).contains(&row.rect.center().y),
        "{:?}",
        row.rect
    );
    assert_inside_window(&items, (940.0, 700.0));

    harness.state_mut().vm.settings_search = "target-32".into();
    harness.run_steps(4);
    let items = collect_items(&harness);
    find(&items, "#32");
    find(&items, &lines[31]);
    assert!(find_all(&items, &lines[0]).is_empty());

    let vm = &mut harness.state_mut().vm;
    vm.set_active_page(ActivePage::Flows);
    let mut changed = lines;
    changed[31] = "|/other|/revision".into();
    vm.set_option_from_ui("map_remote", changed);
    vm.open_rule(&target);
    assert_eq!(vm.active_page, ActivePage::Flows);
    assert!(vm.rules.focused().is_none());
    harness.run_steps(4);
    find(
        &collect_items(&harness),
        &harness.state().vm.i18n.t("rule-changed"),
    );
}

#[test]
fn search_reaches_the_source_beyond_the_pretty_preview_and_f3_cycles() {
    let Flow::Http(mut http) = sample_flow() else {
        unreachable!()
    };
    for index in 0..60 {
        http.request
            .headers
            .append(format!("X-Row-{index}"), "preceding");
    }
    http.request.headers.append("X-Result", "late-match");
    let response = http.response.as_mut().unwrap();
    response.headers.set("Content-Type", "text/plain");
    response.body =
        mitmora_model::Body::from(("line\n".repeat(2000) + "正文 late-MATCH 结尾").into_bytes());
    let mut harness = message_harness((940.0, 700.0), Flow::Http(http), DetailTabId::Overview);
    harness.state_mut().vm.set_query("late-match".into());
    harness.run_steps(20);
    assert_eq!(harness.state().vm.detail_tab, DetailTabId::Request);
    let header = find(&collect_items(&harness), "X-Result").rect;
    assert!((0.0..700.0).contains(&header.center().y), "{header:?}");
    harness.key_press(egui::Key::F3);
    harness.run_steps(3);
    assert_eq!(harness.state().vm.detail_tab, DetailTabId::Response);
    let items = collect_items(&harness);
    find(&items, "2 / 2");
    find(&items, "正文 late-MATCH 结尾");
    assert!(
        harness.output().shapes.iter().any(|shape| {
            matches!(&shape.shape, egui::Shape::Text(text)
            if text.galley.text().contains("line\n正文 late-MATCH 结尾"))
        }),
        "the raw viewport must reach the match, too"
    );
    assert_inside_window(&items, (940.0, 700.0));
    harness.key_press_modifiers(egui::Modifiers::SHIFT, egui::Key::F3);
    harness.run_steps(3);
    assert_eq!(harness.state().vm.detail_tab, DetailTabId::Request);
}

#[test]
fn request_and_response_copy_body_without_preview_formatting_or_line_limit() {
    let Flow::Http(mut http) = sample_flow() else {
        unreachable!()
    };
    let request = "line of request text\n".repeat(2_100) + "请求结尾";
    let response = r#"{"response":true}"#;
    http.request.body = mitmora_model::Body::from(request.as_bytes().to_vec());
    http.response.as_mut().unwrap().body = mitmora_model::Body::from(response);
    let flow = Flow::Http(http);

    for (tab, expected) in [
        (DetailTabId::Request, request.as_str()),
        (DetailTabId::Response, response),
    ] {
        let mut harness = message_harness((1280.0, 800.0), flow.clone(), tab);
        assert_eq!(copy_body(&mut harness), expected);
    }
}

#[test]
fn binary_response_copies_the_retained_prefix_as_base64() {
    let Flow::Http(mut http) = sample_flow() else {
        unreachable!()
    };
    http.response.as_mut().unwrap().body = mitmora_model::Body::Truncated {
        prefix: vec![0, 128, 255].into(),
        size: 20,
    };
    let mut harness = message_harness((1280.0, 800.0), Flow::Http(http), DetailTabId::Response);
    assert_eq!(copy_body(&mut harness), "AID/");
}

#[test]
fn an_image_is_copied_as_an_image_and_can_be_saved_from_the_details() {
    let Flow::Http(mut http) = sample_flow() else {
        unreachable!()
    };
    let mut png = std::io::Cursor::new(Vec::new());
    image::RgbaImage::from_pixel(3, 2, image::Rgba([90, 80, 220, 255]))
        .write_to(&mut png, image::ImageFormat::Png)
        .unwrap();
    let response = http.response.as_mut().unwrap();
    response.headers = Headers::new();
    response.headers.append("Content-Type", "image/png");
    response.set_body(png.into_inner());
    for size in SIZES {
        let flow = Flow::Http(http.clone());
        let mut harness = message_harness(size, flow, DetailTabId::Response);
        let t = |key: &str| harness.state().vm.i18n.t(key);
        let (copy, save) = (t("images-copy"), t("images-save-as"));
        let items = collect_items(&harness);
        assert_inside_window(&items, size);
        find(&items, &save);
        harness
            .get_by_role_and_label(egui::accesskit::Role::Button, &copy)
            .click();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let copied = loop {
            harness.step();
            let commands = &harness.output().platform_output.commands;
            let image = commands.iter().find_map(|command| match command {
                egui::OutputCommand::CopyImage(image) => Some(image.size),
                egui::OutputCommand::CopyText(text) => panic!("copied as text: {text}"),
                _ => None,
            });
            if let Some(size) = image {
                break size;
            }
            assert!(std::time::Instant::now() < deadline, "never copied");
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        assert_eq!(copied, [3, 2]);
    }
}

#[test]
fn a_long_body_uses_the_available_height_below_the_message_controls() {
    let Flow::Http(mut http) = sample_flow() else {
        unreachable!()
    };
    let payload = Bytes::from("body viewport test line\n".repeat(140));
    http.request.body = Body::from(payload.clone());
    let response = http.response.as_mut().unwrap();
    response.headers.set("Content-Type", "text/plain");
    response.body = Body::from(payload);
    let flow = Flow::Http(http);

    for tab in [DetailTabId::Request, DetailTabId::Response] {
        let size = (1864.0, 960.0);
        let harness = message_harness(size, flow.clone(), tab);
        let viewport = harness
            .output()
            .shapes
            .iter()
            .find_map(|clipped| {
                if let egui::Shape::Text(text) = &clipped.shape
                    && text.galley.text().starts_with("body viewport test line")
                {
                    return Some(clipped.clip_rect);
                }
                None
            })
            .expect("the long body has a scroll viewport");
        assert!(viewport.bottom() >= size.1 - 60.0, "{tab:?}: {viewport:?}");
    }
}

#[test]
fn each_message_opens_on_its_body_and_can_switch_to_copy_its_headers() {
    let Flow::Http(mut http) = sample_flow() else {
        unreachable!()
    };
    http.request.body = Body::from("request body");
    http.request.headers = Headers::new();
    http.request
        .headers
        .append("X-Test-Request", "captured request header");
    let response = http.response.as_mut().unwrap();
    response.headers = Headers::new();
    response.headers.append("Content-Type", "text/plain");
    response.body = Body::from("response body");
    let flow = Flow::Http(http);

    for (tab, body, name, value) in [
        (
            DetailTabId::Request,
            "request body",
            "X-Test-Request",
            "captured request header",
        ),
        (
            DetailTabId::Response,
            "response body",
            "Content-Type",
            "text/plain",
        ),
    ] {
        let mut harness = message_harness((1280.0, 800.0), flow.clone(), tab);
        let headers = format!("{} (1)", harness.state().vm.i18n.t("detail-headers"));
        let copy = harness.state().vm.i18n.t("detail-copy-headers");
        assert!(harness.query_by_label(body).is_some());
        assert!(harness.query_by_label(name).is_none());

        let pos = harness.get_by_label(&headers).rect().center();
        click(&mut harness, pos);
        assert!(harness.query_by_label(body).is_none());
        assert!(harness.query_by_label(name).is_some());
        assert!(harness.query_by_label(value).is_some());
        harness
            .get_by_role_and_label(egui::accesskit::Role::Button, &copy)
            .click();
        harness.step();
        let expected = format!("{name}: {value}");
        assert!(
            harness
                .output()
                .platform_output
                .commands
                .iter()
                .any(|cmd| matches!(cmd, egui::OutputCommand::CopyText(text) if text == &expected))
        );

        let body_selector = harness.state().vm.i18n.t("detail-body");
        let pos = harness.get_by_label(&body_selector).rect().center();
        click(&mut harness, pos);
        assert!(harness.query_by_label(body).is_some());
        assert!(harness.query_by_label(name).is_none());
    }
}

#[test]
fn dragging_over_part_of_either_body_copies_only_the_selection() {
    use egui_kittest::kittest::Queryable;

    let Flow::Http(mut http) = sample_flow() else {
        unreachable!()
    };
    let text = "alpha bravo charlie";
    http.request.headers.set("content-type", "text/plain");
    http.request.body = mitmora_model::Body::from(text);
    let response = http.response.as_mut().unwrap();
    response.headers.set("content-type", "text/plain");
    response.body = mitmora_model::Body::from(text);
    let flow = Flow::Http(http);

    for tab in [DetailTabId::Request, DetailTabId::Response] {
        let mut harness = message_harness((1280.0, 800.0), flow.clone(), tab);
        let rect = harness.get_by_label(text).rect();
        let cell = rect.width() / text.len() as f32;
        let start = egui::pos2(rect.left() + cell * 0.1, rect.center().y);
        let end = egui::pos2(rect.left() + cell * 5.1, rect.center().y);
        let pointer_button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        harness.event(egui::Event::PointerMoved(start));
        harness.event(pointer_button(start, true));
        harness.step();
        harness.event(egui::Event::PointerMoved(end));
        harness.step();
        harness.event(pointer_button(end, false));
        harness.step();
        harness.event(egui::Event::Copy);
        harness.step();
        assert!(
            harness
                .output()
                .platform_output
                .commands
                .iter()
                .any(|cmd| matches!(cmd, egui::OutputCommand::CopyText(text) if text == "alpha")),
            "{tab:?}: {:?}",
            harness.output().platform_output.commands
        );
    }
}

/// Screen rect of the response body view picker button (the right-hand column).
fn view_picker_rect(harness: &Harness<'static, MitmoraApp>) -> egui::Rect {
    let auto = harness.state().vm.i18n.t("detail-view-auto");
    collect_items(harness)
        .into_iter()
        .filter(|item| item.text == auto)
        .max_by(|a, b| a.rect.left().total_cmp(&b.rect.left()))
        .expect("body view picker")
        .rect
}

/// Scrolls the inspector's tab content in small steps, as a user does in a short window, until
/// the body view picker is fully above the status bar. The pointer sits inside the scrolling
/// content, just above the status bar.
fn scroll_picker_into_view(harness: &mut Harness<'static, MitmoraApp>, size: (f32, f32)) {
    let limit = size.1 - 40.0;
    for _ in 0..40 {
        if view_picker_rect(harness).bottom() <= limit {
            return;
        }
        harness.event(egui::Event::PointerMoved(egui::pos2(
            size.0 - 120.0,
            size.1 - 60.0,
        )));
        harness.event(egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: egui::vec2(0.0, -20.0),
            modifiers: egui::Modifiers::default(),
        });
        harness.run_steps(5);
    }
    panic!("{size:?}: body view picker cannot be scrolled into view");
}

/// Opens the body view drop-down with a click on its button, like a user.
fn open_view_picker(harness: &mut Harness<'static, MitmoraApp>) {
    let pos = view_picker_rect(harness).center();
    click(harness, pos);
}

fn click(harness: &mut Harness<'static, MitmoraApp>, pos: egui::Pos2) {
    harness.event(egui::Event::PointerMoved(pos));
    for pressed in [true, false] {
        harness.event(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::default(),
        });
    }
    harness.run_steps(3);
}

/// Rows of the open picker fully inside the visible window, by view name.
fn visible_view_rows(harness: &Harness<'static, MitmoraApp>, size: (f32, f32)) -> Vec<Item> {
    let names: Vec<String> = harness
        .state()
        .vm
        .content_views
        .iter()
        .map(|info| info.name.clone())
        .collect();
    let popup = harness.ctx.memory(|mem| {
        mem.layer_ids()
            .filter(|layer| layer.order == egui::Order::Foreground)
            .filter_map(|layer| mem.area_rect(layer.id))
            .max_by(|a, b| a.height().total_cmp(&b.height()))
            .expect("open view popup")
    });
    collect_items(harness)
        .into_iter()
        .filter(|item| names.contains(&item.text))
        .filter(|item| {
            popup.x_range().contains(item.rect.center().x)
                && item.rect.top() >= popup.top() - 0.5
                && item.rect.bottom() <= popup.bottom().min(size.1) + 0.5
        })
        .collect()
}

#[test]
fn body_view_picker_shows_many_views_and_reaches_the_last_one() {
    for size in [(1280.0, 800.0), (960.0, 480.0)] {
        let mut harness = response_harness(size);
        let views = harness.state().vm.content_views.clone();
        assert!(
            views.len() >= 6,
            "enough views to need a list: {}",
            views.len()
        );
        scroll_picker_into_view(&mut harness, size);
        open_view_picker(&mut harness);

        let visible = visible_view_rows(&harness, size);
        assert!(
            visible.len() >= 4,
            "{size:?}: only {} views visible",
            visible.len()
        );

        let last = views.last().expect("views").clone();
        let mut row = visible.iter().find(|item| item.text == last.name).cloned();
        for _ in 0..20 {
            if row.is_some() {
                break;
            }
            let anchor = visible.first().expect("visible row").rect.center();
            harness.event(egui::Event::PointerMoved(anchor));
            harness.event(egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, -120.0),
                modifiers: egui::Modifiers::default(),
            });
            harness.run_steps(10);
            row = visible_view_rows(&harness, size)
                .into_iter()
                .find(|item| item.text == last.name);
        }
        let row = row.unwrap_or_else(|| panic!("{size:?}: {:?} not reachable", last.name));
        click(&mut harness, row.rect.center());
        assert_eq!(
            harness.state().vm.detail_cache.resp_view_id,
            last.id,
            "{size:?}"
        );
    }
}

#[test]
fn a_dns_flow_lists_the_answers_of_its_response() {
    use mitmora_model::{ClientConn, ServerConn, TcpMessage, TransportFlow};

    let question = b"\x07mitmora\x03com\x00\x00\x01\x00\x01";
    let mut answer = b"\x00\x07\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00".to_vec();
    answer.extend_from_slice(question);
    answer.extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\xc0\x00\x02\x07");
    let address = std::net::SocketAddr::from(([10, 0, 0, 2], 5353));
    let server = ServerConn::new(Some(("10.0.0.53".into(), 53)));
    let mut flow = TransportFlow::new(ClientConn::new(address, address, 1.0), server, 1.0);
    flow.messages.push(TcpMessage {
        from_client: false,
        content: answer.into(),
        timestamp: 1.0,
    });
    flow.live = false;
    let id = flow.id;
    let runtime = build_runtime();
    runtime.store().upsert(Flow::Dns(flow));
    let mut app = MitmoraApp::new(runtime, Arc::new(NoopMcpController));
    app.vm.select_flow(Some(id));

    let items = render_items(app, (1280.0, 800.0));
    let found = items
        .iter()
        .find(|item| item.text.contains("mitmora.com. A"));
    let text = &found.expect("the DNS response line").text;
    assert!(text.contains("A 192.0.2.7"), "{text}");
    // The list has it under the name asked for, not under the DNS server.
    let listed = "mitmora.com A · No Error";
    assert!(items.iter().any(|item| item.text.starts_with(listed)));
    assert!(!find_all(&items, "mitmora.com").is_empty(), "the sidebar");
}

#[test]
fn a_name_not_found_over_wireguard_is_an_error_that_leads_to_the_dns_setting() {
    use mitmora_model::{ClientConn, ServerConn, TcpMessage, TransportFlow};

    let response = b"\x00\x07\x81\x83\x00\x01\x00\x00\x00\x00\x00\x00\
        \x01m\x07mitmora\x04test\x00\x00\x01\x00\x01";
    let ask = |server: &str| {
        let address = std::net::SocketAddr::from(([10, 0, 0, 1], 5353));
        let server = ServerConn::new(Some((server.into(), 53)));
        let mut flow = TransportFlow::new(ClientConn::new(address, address, 1.0), server, 1.0);
        flow.messages.push(TcpMessage {
            from_client: false,
            content: response.to_vec().into(),
            timestamp: 1.0,
        });
        flow.live = false;
        let id = flow.id;
        let runtime = build_runtime();
        runtime.store().upsert(Flow::Dns(flow));
        let mut app = MitmoraApp::new(runtime, Arc::new(NoopMcpController));
        app.vm.select_flow(Some(id));
        app
    };
    for size in SIZES {
        let app = ask("198.19.0.53");
        let button = app.vm.i18n.t("dns-set-server");
        let mut harness = Harness::builder()
            .with_size(egui::vec2(size.0, size.1))
            .build_state(|ctx, app: &mut MitmoraApp| app.render(ctx), app);
        harness.run_steps(4);
        let stats = harness.state().vm.hosts.stats("m.mitmora.test").unwrap();
        assert_eq!((stats.flows, stats.errors), (1, 1));
        let items = collect_items(&harness);
        assert_inside_window(&items, size);
        assert!(find(&items, &button).rect.bottom() <= size.1, "{size:?}");
        harness.get_by_label(&button).click();
        harness.run_steps(3);
        let title = harness.state().vm.i18n.t("dns-server-title");
        find(&collect_items(&harness), &title);
    }
    // Devices set up with 1.4.1 or earlier have another address for Mitmora. The setting does
    // not concern those that ask a DNS server of their own.
    for (server, hint) in [("10.0.0.53", true), ("192.0.2.53", false)] {
        let app = ask(server);
        let button = app.vm.i18n.t("dns-set-server");
        let items = render_items(app, (1280.0, 800.0));
        assert_eq!(!find_all(&items, &button).is_empty(), hint, "{server}");
    }
}

#[test]
fn the_request_shows_its_url_parameters_next_to_body_and_headers() {
    let request = |path: &str, body: &str| {
        let Flow::Http(mut http) = sample_flow() else {
            unreachable!()
        };
        http.request.path = path.to_owned().into();
        http.request.set_body(body.as_bytes().to_vec());
        Flow::Http(http)
    };
    let listed = "/list?page=1&start=2026-12-21&name=%E6%B8%B8%E4%BE%A0&empty=";
    for size in SIZES {
        // Without a body there is nothing else to see.
        let mut harness = message_harness(size, request(listed, ""), DetailTabId::Request);
        let t = |harness: &Harness<'static, MitmoraApp>, key: &str| harness.state().vm.i18n.t(key);
        let query = format!("{} (4)", t(&harness, "detail-tab-query"));
        let items = collect_items(&harness);
        assert_inside_window(&items, size);
        for text in [&query, "page", "2026-12-21", "游侠", "empty"] {
            find(&items, text);
        }
        let copy = t(&harness, "detail-copy-query");
        harness.get_by_label(&copy).click();
        harness.step();
        let copied = harness.output().platform_output.commands.iter().any(|cmd| {
            matches!(cmd, egui::OutputCommand::CopyText(text) if listed.ends_with(text.as_str()))
        });
        assert!(copied, "the query as it was sent");

        // The choice of another part stays until another flow is selected.
        let body = t(&harness, "detail-body");
        harness.get_by_label(&body).click();
        harness.run_steps(2);
        find(&collect_items(&harness), &t(&harness, "detail-body-empty"));
        let other = request(listed, "a body");
        let id = other.id();
        harness.state().vm.runtime().store().upsert(other);
        harness.state_mut().vm.select_flow(Some(id));
        harness.run_steps(4);
        let items = collect_items(&harness);
        find(&items, "a body");
        assert_inside_window(&items, size);
        harness.get_by_label(&query).click();
        harness.run_steps(2);
        find(&collect_items(&harness), "游侠");

        let plain = message_harness(size, request("/list", ""), DetailTabId::Request);
        let items = collect_items(&plain);
        find(&items, &t(&plain, "detail-body-empty"));
        let title = t(&plain, "detail-tab-query");
        assert!(
            !items
                .iter()
                .any(|item| item.text.starts_with(&format!("{title} (")))
        );
    }
}

#[test]
fn a_request_being_edited_shows_the_parameters_of_the_edited_url() {
    let Flow::Http(mut http) = sample_flow() else {
        unreachable!()
    };
    http.request.path = "/list?page=1&name=%E6%B8%B8%E4%BE%A0".into();
    let mut harness = message_harness((1320.0, 840.0), Flow::Http(http), DetailTabId::Request);
    harness.state_mut().vm.editing_selected = true;
    harness.run_steps(3);
    let title = harness.state().vm.i18n.t("detail-tab-query");
    harness.get_by_label(&format!("{title} (2)")).click();
    harness.run_steps(20);
    find(&collect_items(&harness), "游侠");
    harness.state_mut().vm.draft.url.push_str("&size=50");
    harness.run_steps(3);
    let items = collect_items(&harness);
    for text in [&format!("{title} (3)"), "size", "50"] {
        find(&items, text);
    }
    harness.state_mut().vm.draft.url = "https://mitmora.com/list".into();
    harness.run_steps(3);
    let items = collect_items(&harness);
    assert!(
        !items
            .iter()
            .any(|item| item.text.starts_with(&format!("{title} (")))
    );
}
