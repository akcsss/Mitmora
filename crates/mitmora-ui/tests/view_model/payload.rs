//! Native file dialog round-trips and preservation of non-text payloads.

use super::*;
use mitmora_runtime::HttpPart;
use mitmora_ui::FileDialogRequest;

#[test]
fn saving_a_failed_decode_keeps_the_destination_and_allows_raw_export() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let Flow::Http(mut http) =
        make_http_flow("file.test", "/data", 200, "application/x-protobuf", "")
    else {
        return;
    };
    let resp = http.response.as_mut().unwrap();
    resp.headers.append("Content-Encoding", "gzip");
    let binary = Bytes::from_static(b"\0\xff\x82");
    resp.set_body(binary.clone());
    let id = http.id;
    runtime.store().upsert(Flow::Http(http));
    let mut vm = AppViewModel::new(runtime, Arc::new(NoopMcpController));
    vm.select_flow(Some(id));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("archive");
    std::fs::write(&path, b"old").unwrap();
    vm.save_http_part(true, HttpPart::Decoded);
    let (dialog, reply) = vm.files.take_dialog().unwrap();
    assert!(matches!(dialog, FileDialogRequest::SaveFile{file_name} if file_name.ends_with(".pb")));
    reply(vec![path.clone()]);
    vm.poll_file_tasks();
    assert_eq!(std::fs::read(&path).unwrap(), b"old");
    for part in [HttpPart::Stored, HttpPart::Message, HttpPart::Exchange] {
        vm.select_flow(Some(id));
        vm.save_http_part(true, part);
        let (_, reply) = vm.files.take_dialog().unwrap();
        vm.select_flow(None);
        reply(vec![path.clone()]);
        vm.poll_file_tasks();
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.ends_with(&binary));
        if part == HttpPart::Stored {
            assert_eq!(bytes, binary);
        } else if part == HttpPart::Message {
            assert!(bytes.starts_with(b"HTTP/1.1 200"));
        } else {
            assert!(bytes.starts_with(b"GET /data HTTP/1.1\r\n"));
            assert!(bytes.windows(12).any(|w| w == b"HTTP/1.1 200"));
        }
    }
}

#[test]
fn saved_prefix_is_identified_and_only_retained_bytes_are_written() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let Flow::Http(mut http) = make_http_flow("sse.test", "/", 200, "text/event-stream", "") else {
        return;
    };
    let resp = http.response.as_mut().unwrap();
    resp.body = Body::Truncated {
        prefix: "data: kept".into(),
        size: 12_345,
    };
    resp.stream = true;
    let id = http.id;
    runtime.store().upsert(Flow::Http(http));
    let mut vm = AppViewModel::new(runtime, Arc::new(NoopMcpController));
    vm.select_flow(Some(id));
    vm.save_http_part(true, HttpPart::Stored);
    let (dialog, reply) = vm.files.take_dialog().unwrap();
    assert!(
        matches!(dialog, FileDialogRequest::SaveFile{file_name} if file_name.ends_with("-partial.txt"))
    );
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("prefix");
    reply(vec![target.clone()]);
    vm.poll_file_tasks();
    assert_eq!(std::fs::read(target).unwrap(), b"data: kept");
}

#[test]
fn source_aliases_follow_the_ip_and_export_names_are_safe() {
    use mitmora_ui::FlowScope;

    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let source = std::net::IpAddr::from([192, 0, 2, 5]);
    for address in [source, std::net::IpAddr::from([192, 0, 2, 6])] {
        let Flow::Http(mut http) = make_http_flow("api.test", "/same", 200, "text/plain", "hello")
        else {
            unreachable!()
        };
        http.client_conn.peername.set_ip(address);
        runtime.store().upsert(Flow::Http(http));
    }
    let mut vm = AppViewModel::new(Arc::clone(&runtime), Arc::new(NoopMcpController));
    vm.sources.rename(source, "Dev/Phone");
    vm.filter_source(Some(source));
    assert_eq!(vm.visible.len(), 1);
    vm.save_filter("device");
    vm.persist_preferences();
    vm.request_export(FlowScope::Filtered);
    vm.confirm_flow_review();
    let (dialog, _) = vm.files.take_dialog().unwrap();
    assert!(
        matches!(dialog, FileDialogRequest::SaveHar{file_name} if file_name.ends_with("-Dev_Phone.har"))
    );
    let mut restored = AppViewModel::new(runtime, Arc::new(NoopMcpController));
    restored.apply_saved_filter(0);
    assert_eq!(restored.sources.label(source), "Dev/Phone");
    assert_eq!(restored.visible.len(), 1);
    assert_eq!(restored.snapshot(FlowScope::Filtered).source, Some(source));
    assert_eq!(restored.snapshot(FlowScope::All).source, None);
}
