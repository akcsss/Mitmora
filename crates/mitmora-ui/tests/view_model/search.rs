//! Behavior shared by the toolbar and inspector.

use super::*;
use mitmora_model::{MessageKind, WebSocketData, WebSocketMessage};
use mitmora_runtime::{SearchMatches, SearchPart};
use mitmora_ui::DetailTabId;

fn model(runtime: Arc<Runtime>) -> AppViewModel {
    AppViewModel::new(runtime, Arc::new(NoopMcpController))
}

#[test]
fn navigating_results_opens_the_matching_side_in_wire_order() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let mut flow = make_http_flow("example.org", "/", 101, "text/plain", "");
    let Flow::Http(http) = &mut flow else {
        unreachable!()
    };
    let request_index = http.request.headers.len();
    http.request.headers.append("X-Test", "mAtCh");
    http.request.body = Body::from("请求 MATCH");
    let response = http.response.as_mut().unwrap();
    let response_index = response.headers.len();
    response.headers.append("X-Match", "answer");
    response.body = Body::from(("line\n".repeat(2000) + "第 2001 行 match 正文").into_bytes());
    let mut ws = WebSocketData::default();
    ws.messages.push(WebSocketMessage::new(
        MessageKind::Text,
        true,
        ("汉字".repeat(512) + "match 消息").into(),
        12.0,
    ));
    http.websocket = Some(ws);
    let id = flow.id();
    runtime.store().upsert(flow);
    let mut vm = model(runtime);
    vm.set_query("match".into());
    assert_eq!(vm.visible_ids(), [id]);
    vm.select_flow(Some(id));
    for (i, (part, tab)) in [
        (
            SearchPart::RequestHeader(request_index),
            DetailTabId::Request,
        ),
        (SearchPart::RequestBody, DetailTabId::Request),
        (
            SearchPart::ResponseHeader(response_index),
            DetailTabId::Response,
        ),
        (SearchPart::ResponseBody, DetailTabId::Response),
        (SearchPart::WebSocket(0), DetailTabId::WebSocket),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(vm.detail_matches.position(), (i + 1, 5));
        assert_eq!(vm.detail_tab, tab);
        let hit = vm.detail_matches.current().unwrap();
        assert_eq!(hit.part, part);
        assert!(hit.matched.eq_ignore_ascii_case("match"));
        if part == SearchPart::ResponseBody {
            assert_eq!(hit.line, 2001);
            assert_eq!(hit.after, " 正文");
        }
        if part == SearchPart::WebSocket(0) {
            assert!(hit.before.starts_with('…'));
            assert_eq!(hit.after, " 消息");
        }
        vm.step_match(false);
    }
    assert_eq!(vm.detail_matches.position(), (1, 5));
    vm.step_match(true);
    assert_eq!(vm.detail_matches.position(), (5, 5));
    vm.set_query("~m GET".into());
    assert!(vm.detail_matches.current().is_none());
}

#[test]
fn searching_while_editing_keeps_the_original_body_and_the_draft_separate() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let flow = make_http_flow("example.org", "/", 200, "text/plain", "from the wire");
    let id = flow.id();
    runtime.store().upsert(flow);
    let mut vm = model(runtime);
    vm.select_flow(Some(id));
    vm.editing_selected = true;
    vm.draft.resp_body.text = "pending edits".into();
    vm.set_query("wire".into());
    assert_eq!(vm.visible_ids(), [id]);
    assert_eq!(vm.detail_matches.current().unwrap().matched, "wire");
    assert_eq!(vm.draft.resp_body.text, "pending edits");
}

#[test]
fn dense_matches_and_utf8_boundaries_survive_sparse_indexing() {
    let flow = make_http_flow("example.org", "/", 200, "text/plain", "");
    let body = "甲Aa乙\n".repeat(600);
    let matches = SearchMatches::collect(&flow, "aa", body.as_bytes(), b"");
    assert_eq!(matches.len(), 600);
    for i in [0, 1, 255, 256, 257, 511, 512, 599] {
        let hit = matches.get(i).unwrap();
        assert_eq!(&hit.text[hit.range], "Aa");
        assert_eq!(hit.line, i + 1);
    }
    assert!(matches.get(600).is_none());
}

#[test]
fn latest_query_wins_while_a_large_body_is_rendering() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let mut flow = make_http_flow("example.org", "/", 200, "text/plain", "");
    if let Flow::Http(http) = &mut flow {
        let body = "earlier\n".to_owned() + &"line\n".repeat(60_000) + "later";
        http.response.as_mut().unwrap().body = Body::from(body.into_bytes());
    }
    let id = flow.id();
    runtime.store().upsert(flow);
    let mut vm = model(runtime);
    vm.set_query("earlier".into());
    vm.select_flow(Some(id));
    vm.set_query("later".into());
    let deadline = Instant::now() + std::time::Duration::from_secs(15);
    while vm.detail_jobs.pending() {
        assert!(Instant::now() < deadline);
        vm.poll_detail_jobs();
        std::thread::yield_now();
    }
    let hit = vm.detail_matches.current().unwrap();
    assert_eq!(hit.line, 60_002);
    assert_eq!(hit.matched, "later");
}

#[test]
fn named_filters_restore_hosts_and_category_and_can_be_removed_individually() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let open = || {
        model(Arc::new(
            Runtime::build(RuntimeConfig {
                settings_file: Some(path.clone()),
                ..RuntimeConfig::default()
            })
            .unwrap(),
        ))
    };
    let mut vm = open();
    vm.set_query("~m GET".into());
    vm.set_quick_filter(QuickFilter::Errors);
    vm.click_host("a.test", false);
    vm.click_host("b.test", true);
    assert!(vm.save_filter(" failures "));
    assert!(!vm.save_filter("failures"));
    vm.show_all_hosts();
    vm.set_query("needle".into());
    vm.set_quick_filter(QuickFilter::All);
    assert!(vm.save_filter("text"));
    vm.set_query("unsaved".into());
    assert!(vm.persist_preferences());
    drop(vm);
    let mut vm = open();
    assert!(vm.query_text.is_empty());
    assert_eq!(vm.saved_filters.len(), 2);
    vm.apply_saved_filter(0);
    assert_eq!(vm.query_text, "~m GET");
    assert_eq!(vm.quick_filter, QuickFilter::Errors);
    assert!(vm.hosts.is_selected("a.test") && vm.hosts.is_selected("b.test"));
    vm.remove_saved_filter(0);
    assert_eq!(vm.query_text, "~m GET");
    vm.apply_saved_filter(0);
    assert_eq!(vm.query_text, "needle");
    assert_eq!(vm.quick_filter, QuickFilter::All);
    assert_eq!(vm.hosts.selected_count(), 0);
    assert!(vm.persist_preferences());
    let restored = open();
    assert_eq!(restored.saved_filters.len(), 1);
    assert_eq!(restored.saved_filters[0].name, "text");
}

/// The hosts listed, in order.
fn hosts(vm: &AppViewModel) -> Vec<&str> {
    vm.visible.iter().map(|&i| &*vm.rows[i].host).collect()
}

#[test]
fn a_search_over_large_bodies_runs_beside_the_list_and_then_follows_changes() {
    let tokio = tokio::runtime::Runtime::new().unwrap();
    let _entered = tokio.enter();
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let large: &'static str = Box::leak(("x".repeat(300 << 10) + "needle").into_boxed_str());
    let found = make_http_flow("large.test", "/", 200, "text/plain", large);
    runtime.store().upsert(found.clone());
    runtime
        .store()
        .upsert(make_http_flow("other.test", "/", 200, "text/plain", "hay"));
    let mut vm = model(Arc::clone(&runtime));
    let settle = |vm: &mut AppViewModel, expected: &[&str]| {
        let deadline = Instant::now() + std::time::Duration::from_secs(15);
        while hosts(vm) != expected {
            assert!(Instant::now() < deadline, "listed: {:?}", hosts(vm));
            vm.poll_events();
            std::thread::yield_now();
        }
    };

    vm.set_query("needle".into());
    assert_eq!(
        hosts(&vm),
        ["large.test", "other.test"],
        "nothing disappears before the search is through"
    );
    settle(&mut vm, &["large.test"]);

    // A new flow is judged as it arrives, and a changed one again.
    let publish = |event: fn(Arc<Flow>) -> BusEvent, flow: Flow| {
        runtime.store().upsert(flow.clone());
        runtime.publish(event(Arc::new(flow)));
    };
    let fresh = make_http_flow("fresh.test", "/", 200, "text/plain", "a needle");
    publish(BusEvent::FlowAdded, fresh);
    settle(&mut vm, &["large.test", "fresh.test"]);
    let Flow::Http(mut changed) = found else {
        unreachable!()
    };
    changed.response.as_mut().unwrap().body = Body::from("nothing here");
    publish(BusEvent::FlowUpdated, Flow::Http(changed));
    settle(&mut vm, &["fresh.test"]);

    vm.set_query(String::new());
    assert_eq!(vm.visible_ids().len(), 3);
}

#[test]
fn rows_keep_their_numbers_and_their_order_when_old_flows_are_evicted() {
    let runtime = Arc::new(
        Runtime::build(RuntimeConfig {
            store_limits: mitmora_runtime::StoreLimits {
                max_flows: 3,
                ..mitmora_runtime::StoreLimits::default()
            },
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );
    let mut vm = model(Arc::clone(&runtime));
    vm.set_query("~d kept".into());
    for host in ["a.test", "kept-1.test", "b.test", "kept-2.test", "c.test"] {
        let flow = make_http_flow(host, "/", 200, "text/plain", "");
        runtime.store().upsert(flow.clone());
        runtime.publish(BusEvent::FlowAdded(Arc::new(flow)));
        vm.poll_events();
    }
    assert_eq!(hosts(&vm), ["kept-2.test"]);
    let numbers: Vec<usize> = vm.rows.iter().map(|row| row.index).collect();
    assert_eq!(numbers, [3, 4, 5]);
    vm.reload_all_flows();
    assert_eq!(vm.rows[0].index, 3, "a reload keeps the numbers too");
}
