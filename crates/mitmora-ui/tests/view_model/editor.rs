//! Real view-model actions against a captured exchange.

use super::*;

fn editor() -> AppViewModel {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let flow = make_http_flow("draft.test", "/start", 200, "text/plain", "hello");
    let id = flow.id();
    runtime.store().upsert(flow);
    let mut vm = AppViewModel::new(runtime, Arc::new(NoopMcpController));
    vm.select_flow(Some(id));
    vm.editing_selected = true;
    vm
}

#[test]
fn raw_draft_validates_both_sides_and_never_changes_the_store() {
    let mut vm = editor();
    let id = vm.selected_flow.unwrap();
    let original = vm.runtime().get(id).unwrap();
    vm.draft.start_raw(false).unwrap();
    vm.draft.start_raw(true).unwrap();
    assert_eq!(
        vm.draft.try_to_patch(true).unwrap(),
        mitmora_runtime::FlowPatch::default()
    );
    vm.draft.raw[0] = Some("POST /changed HTTP/1.1\r\nX-New: 1\r\nX-New: 2\r\n\r\na\r\nb".into());
    vm.draft.raw[1] = Some("HTTP/1.1 201 Created\n\nnew\nbody".into());
    let preview = vm.preview_draft(true).unwrap();
    assert_eq!(preview.request.url(), "https://draft.test/changed");
    assert_eq!(preview.request.body.as_bytes(), b"a\r\nb");
    assert_eq!(
        preview
            .request
            .headers
            .iter()
            .filter(|(k, _)| *k == b"X-New")
            .count(),
        2
    );
    let resp = preview.response.unwrap();
    assert_eq!(resp.status_code, 201);
    assert_eq!(resp.reason_str(), "Created");
    assert_eq!(resp.body.as_bytes(), b"new\nbody");
    assert!(
        vm.export_draft(ExportFormat::Curl)
            .unwrap()
            .contains("/changed")
    );
    assert!(
        vm.runtime()
            .export_flow(id, ExportFormat::Curl)
            .unwrap()
            .contains("/start")
    );
    assert!(Arc::ptr_eq(&original, &vm.runtime().get(id).unwrap()));
    for invalid in [
        "POST /bad HTTP/1.1\nx\n\n",
        "GET /ok HTTP/2\n\n",
        "GET /ok HTTP/1.1\n",
    ] {
        vm.draft.raw[0] = Some(invalid.into());
        assert!(vm.preview_draft(false).is_err());
        assert!(vm.draft.raw[0].is_some());
    }
}

#[test]
fn a_late_file_cannot_replace_edits_and_hex_round_trips_without_a_patch() {
    let mut vm = editor();
    vm.draft.resp_body.toggle_hex().unwrap();
    assert!(vm.draft.try_to_patch(true).unwrap().response.is_none());
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("binary");
    std::fs::write(&path, b"\xff\0").unwrap();
    vm.request_body_file(false);
    let (_, reply) = vm.files.take_dialog().unwrap();
    vm.draft.req_body.text = "in progress".into();
    reply(vec![path.clone()]);
    vm.poll_file_tasks();
    assert_eq!(vm.draft.req_body.text, "in progress");
    vm.request_body_file(false);
    let (_, reply) = vm.files.take_dialog().unwrap();
    reply(vec![path]);
    vm.poll_file_tasks();
    assert!(vm.draft.req_body.hex);
    assert!(vm.draft.req_body.toggle_hex().is_err());
    assert_eq!(
        vm.preview_draft(false).unwrap().request.body.as_bytes(),
        b"\xff\0"
    );
    for invalid in ["a", "0g", "ff x0"] {
        vm.draft.req_body.text = invalid.into();
        assert!(vm.preview_draft(false).is_err());
    }
}

#[test]
fn saved_headers_merge_by_name_and_only_explicit_variables_expand() {
    let mut vm = editor();
    let captured = vm.draft.req_headers.clone();
    vm.templates.name = "service".into();
    vm.draft.req_headers =
        "cookie: sid={{id}}\nX-Now: {{timestamp}}\nX-Ms: {{timestamp_ms}}".into();
    vm.templates.save(&vm.draft, true).unwrap();
    vm.draft.req_headers = captured;
    vm.templates.saved["service"].apply(&mut vm.draft).unwrap();
    assert_eq!(
        vm.preview_draft(false)
            .unwrap()
            .request
            .headers
            .get_str("cookie"),
        Some("sid={{id}}")
    );
    vm.draft.expand_variables = true;
    assert!(vm.preview_draft(false).is_err());
    vm.templates.variables = "id=private-value".into();
    let headers = vm.preview_draft(false).unwrap().request.headers;
    assert_eq!(headers.get_str("cookie"), Some("sid=private-value"));
    assert_eq!(headers.get_str("host"), Some("draft.test"));
    let number = |k| headers.get_str(k).unwrap().parse::<i64>().unwrap();
    assert_eq!(number("x-ms") / 1000, number("x-now"));
    assert!(
        !serde_json::to_string(&vm.current_preferences())
            .unwrap()
            .contains("private-value")
    );
}

#[test]
fn upload_header_edits_preserve_binary_and_neighbouring_parts() {
    let mut vm = editor();
    vm.draft.req_headers = "Content-Type: multipart/form-data; boundary=\"file\"".into();
    let start = b"--file\r\nX: keep\r\n\r\nv\r\n--file\r\n";
    let end = b"\r\n\r\n\0\xff--file\r\n--file-abc\r\n--file--\r\n";
    vm.draft
        .req_body
        .load(&[start.as_slice(), b"X: old", end].concat())
        .unwrap();
    vm.draft.start_parts().unwrap();
    let fields = vm.draft.parts.as_mut().unwrap();
    assert_eq!(fields.len(), 2);
    fields[1] = "X: new\nX-File: yes".into();
    assert_eq!(
        vm.preview_draft(false).unwrap().request.body.as_bytes(),
        [start.as_slice(), b"X: new\r\nX-File: yes", end]
            .concat()
            .as_slice()
    );
}

#[test]
fn template_limit_covers_headers_and_expansion_includes_trailing_literal_bytes() {
    let mut vm = editor();
    vm.templates.name = "large".into();
    vm.draft.req_headers = format!("X-Large: {}", "x".repeat(128 << 10));
    assert!(vm.templates.save(&vm.draft, true).is_err());
    assert!(vm.templates.saved.is_empty());
    vm.draft.req_headers = "X-Field: {{a}}suffix".into();
    vm.templates.variables = format!("a={}", "a".repeat((4 << 20) - "X-Field: ".len()));
    vm.draft.expand_variables = true;
    assert!(vm.preview_draft(false).is_err());
}

#[test]
fn a_long_body_is_edited_in_a_file_and_sent_unchanged_otherwise() {
    let mut vm = editor();
    let long = "x".repeat((256 << 10) + 1);
    vm.draft.req_body.load(long.as_bytes()).unwrap();
    assert!(vm.draft.req_body.external);
    assert_eq!(
        vm.preview_draft(false).unwrap().request.body.as_bytes(),
        long.as_bytes()
    );
    // A shorter one goes back into the editor, and stays there as it is typed longer.
    vm.draft.req_body.load(b"short").unwrap();
    assert!(!vm.draft.req_body.external);
    vm.draft.req_body.text = long;
    assert!(!vm.draft.req_body.external);
}
