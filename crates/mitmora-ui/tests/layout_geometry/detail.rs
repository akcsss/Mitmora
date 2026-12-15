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
}
