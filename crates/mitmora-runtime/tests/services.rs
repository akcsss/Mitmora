#![allow(
    clippy::unwrap_used,
    reason = "integration tests and their helpers fail by panicking"
)]

use std::net::SocketAddr;

use bytes::Bytes;
use mitmora_model::{Body, ClientConn, Flow, Headers, HttpFlow, Request, Response, ServerConn};
use mitmora_runtime::{
    BusEvent, EventService, ExportFormat, FlowFileFormat, FlowPatch, FlowService, MessagePatch,
    ModeService, ModeState, OptionService, PluginService, Runtime, RuntimeConfig, SystemService,
};

fn sample_http_flow(host: &str, path: &str, status: u16, resp_body: &'static str) -> Flow {
    let addr = SocketAddr::from(([127, 0, 0, 1], 40000));
    let mut headers = Headers::new();
    headers.append("Host", host.to_owned());
    headers.append("Content-Type", "application/json");
    let request = Request {
        host: host.to_owned(),
        port: 443,
        method: Bytes::from_static(b"POST"),
        scheme: Bytes::from_static(b"https"),
        authority: Bytes::new(),
        path: Bytes::copy_from_slice(path.as_bytes()),
        http_version: Bytes::from_static(b"HTTP/1.1"),
        headers,
        body: Body::from(r#"{"q":"hello"}"#),
        trailers: None,
        stream: false,
        timestamp_start: Some(1.0),
        timestamp_end: Some(1.1),
    };
    let mut flow = HttpFlow::new(
        ClientConn::new(addr, addr, 1.0),
        ServerConn::new(Some((host.to_owned(), 443))),
        request,
        1.0,
    );
    flow.live = false;
    let mut resp_headers = Headers::new();
    resp_headers.append("Content-Type", "application/json");
    flow.response = Some(Response::new(status, resp_headers, resp_body));
    Flow::Http(flow)
}

#[test]
fn mitm_file_import_is_atomic_and_adds_snapshots_without_replacing_live_ids() {
    let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
    let mut events = runtime.subscribe();
    let flow = sample_http_flow("mitmora.test", "/capture", 200, "captured");
    let id = flow.id();
    runtime.store().upsert(flow);
    assert!(matches!(events.try_recv(), Ok(BusEvent::FlowAdded(f)) if f.id() == id));
    let mut bytes = Vec::new();
    assert_eq!(
        runtime
            .write_flow_file(&[id], FlowFileFormat::Mitm, &mut bytes)
            .unwrap(),
        1
    );
    let mut damaged = bytes.clone();
    damaged.extend_from_slice(b"23:broken");
    assert!(
        runtime
            .read_flow_file(FlowFileFormat::Mitm, &mut damaged.as_slice())
            .is_err()
    );
    assert_eq!(runtime.count(None).unwrap(), 1);
    assert!(events.try_recv().is_err());
    let imported = runtime
        .read_flow_file(FlowFileFormat::Mitm, &mut bytes.as_slice())
        .unwrap();
    assert_eq!(imported.imported, 1);
    assert_eq!(runtime.count(None).unwrap(), 2);
    assert!(matches!(events.try_recv(), Ok(BusEvent::FlowAdded(flow)) if flow.id() != id));
}

#[tokio::test]
async fn flow_service_covers_filter_search_edit_revert_diff_export_and_contentview() {
    let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
    let mut events = runtime.subscribe();

    let f1 = sample_http_flow("api.mitmora.com", "/v1/a", 200, r#"{"ok":true}"#);
    let f2 = sample_http_flow("cdn.mitmora.com", "/v1/b", 404, r#"{"ok":false}"#);
    let id1 = f1.id();
    let id2 = f2.id();
    runtime.store().upsert(f1);
    runtime.store().upsert(f2);
    assert!(matches!(events.try_recv(), Ok(BusEvent::FlowAdded(f)) if f.id() == id1));
    assert!(matches!(events.try_recv(), Ok(BusEvent::FlowAdded(f)) if f.id() == id2));

    assert_eq!(runtime.count(None).unwrap(), 2);
    assert_eq!(runtime.count(Some("~c 404")).unwrap(), 1);
    assert_eq!(
        runtime
            .list(Some("~d api.mitmora.com"), 0, 10)
            .unwrap()
            .len(),
        1
    );
    assert!(runtime.list(Some("~invalid"), 0, 10).is_err());

    assert_eq!(runtime.search("hello", 10).len(), 2);
    assert_eq!(runtime.search("cdn.mitmora", 10), vec![id2]);

    runtime.set_mark(id1, ":star:".into()).unwrap();
    runtime.set_comment(id1, "important".into()).unwrap();
    assert!(runtime.is_modified(id1));
    assert!(matches!(events.try_recv(), Ok(BusEvent::FlowUpdated(_))));

    let curl = runtime.export_flow(id1, ExportFormat::Curl).unwrap();
    assert!(curl.contains("https://api.mitmora.com/v1/a"));

    let (view_id, view) = runtime
        .render_content(None, br#"{"ok":true}"#, Some("application/json"), None)
        .unwrap();
    assert_eq!(view_id, "json");
    assert!(view.to_plain_text().contains("\"ok\": true"));

    let diff = runtime.diff_flows(id1, id2).unwrap();
    assert_eq!(diff.status_code, Some((Some(200), Some(404))));
    assert!(!diff.response_body_diff.is_empty());

    let dup = runtime.duplicate(id1).unwrap();
    assert_ne!(dup.id(), id1);
    assert_eq!(runtime.count(None).unwrap(), 3);

    runtime
        .update_flow(
            id1,
            FlowPatch {
                response: Some(MessagePatch {
                    status_code: Some(201),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .unwrap();
    let reverted = runtime.revert(id1).unwrap();
    let Flow::Http(http) = reverted.as_ref() else {
        unreachable!()
    };
    assert_eq!(http.response.as_ref().unwrap().status_code, 200);
    assert_eq!(http.marked, ":star:");
    assert_eq!(http.comment, "important");

    assert!(runtime.delete(dup.id()));
    runtime.clear();
    assert_eq!(runtime.count(None).unwrap(), 0);
}

#[tokio::test]
async fn option_mode_system_and_plugin_services_work_together() {
    let runtime = Runtime::build(RuntimeConfig::default()).unwrap();

    // High-risk options are rejected when MCP restriction is enforced (FR-MCP-004).
    let err = runtime
        .set_option("listen_port", vec!["9999".into()], true)
        .unwrap_err();
    assert_eq!(err.code, "option_restricted");

    // Non-restricted options like intercept can be changed via MCP.
    runtime
        .set_option("intercept", vec!["~d mitmora.com".into()], true)
        .unwrap();
    assert_eq!(
        runtime.intercept_filter().as_deref(),
        Some("~d mitmora.com")
    );

    // One-click ignore appends an exact regex pattern.
    let pattern = runtime.add_ignore_host("pinned.test", 443).unwrap();
    assert_eq!(pattern, r"^pinned\.test:443$");

    // Dynamic mode start/stop on an ephemeral loopback port.
    let started = runtime.start_mode("regular@127.0.0.1:0").await.unwrap();
    assert_eq!(started.state, ModeState::Running);
    assert!(started.listen_addr.is_some());
    runtime.stop_mode(&started.spec).await.unwrap();

    // System & plugin services.
    assert!(runtime.ca_certificate_pem().contains("BEGIN CERTIFICATE"));
    assert_eq!(runtime.onboarding_url(), "http://c.mitmora.com/");
    let plugin_ids: Vec<String> = runtime
        .plugins()
        .into_iter()
        .map(|p| p.id.to_string())
        .collect();
    assert!(plugin_ids.contains(&"mitmora.onboarding".to_owned()));
    assert!(plugin_ids.contains(&"mitmora.rules".to_owned()));
    assert!(plugin_ids.contains(&"mitmora.intercept".to_owned()));
}

#[tokio::test]
async fn har_export_writes_decoded_http_flows_and_import_adds_them_back() {
    let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
    let mut gzipped = sample_http_flow("api.mitmora.com", "/v1/a", 200, "");
    if let Flow::Http(http) = &mut gzipped
        && let Some(response) = http.response.as_mut()
    {
        response.headers.append("Content-Encoding", "gzip");
        let body = mitmora_proto::encoding::encode(br#"{"ok":true}"#, "gzip").unwrap();
        response.set_body(Bytes::from(body));
    }
    let plain = sample_http_flow("cdn.mitmora.com", "/v1/b", 404, r#"{"ok":false}"#);
    let ids = [gzipped.id(), plain.id(), mitmora_model::FlowId::new()];
    runtime.store().upsert(gzipped);
    runtime.store().upsert(plain);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("flows.har");
    assert_eq!(runtime.export_har(&ids, &path).unwrap(), 2);
    let har: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let entries = har["log"]["entries"].as_array().unwrap();
    assert_eq!(entries[0]["response"]["content"]["text"], r#"{"ok":true}"#);
    assert_eq!(entries[1]["request"]["url"], "https://cdn.mitmora.com/v1/b");

    let mut events = runtime.subscribe();
    let summary = runtime.import_har(&path).unwrap();
    assert_eq!((summary.imported, summary.skipped), (2, 0));
    let added = std::iter::from_fn(|| events.try_recv().ok())
        .filter(|event| matches!(event, BusEvent::FlowAdded(_)))
        .count();
    assert_eq!(added, 2, "imported flows are announced to the UI and MCP");
    assert_eq!(runtime.count(None).unwrap(), 4);
    assert_eq!(
        runtime.count(Some("~d cdn.mitmora.com & ~c 404")).unwrap(),
        2
    );
}

#[test]
fn har_review_counts_overlaps_and_writes_the_reviewed_snapshots() {
    use mitmora_model::TransportFlow;
    use mitmora_runtime::HarSummary;

    let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
    let mut flow = sample_http_flow("review.test", "/a", 200, "before");
    let Flow::Http(http) = &mut flow else {
        unreachable!()
    };
    http.live = true;
    http.request.body = Body::Truncated {
        prefix: Bytes::from_static(b"q"),
        size: 9,
    };
    let udp = TransportFlow::new(http.client_conn.clone(), http.server_conn.clone(), 1.0);
    let id = flow.id();
    runtime.store().upsert(flow);
    runtime.store().upsert(Flow::Udp(udp));
    let export = runtime.prepare_export(None);
    assert_eq!(
        export.summary(),
        HarSummary {
            http: 1,
            truncated: 1,
            incomplete: 1,
            excluded: 1
        }
    );
    assert_eq!(runtime.prepare_export(Some(&[id])).summary().excluded, 0);

    runtime.store().clear();
    runtime
        .store()
        .upsert(sample_http_flow("review.test", "/b", 200, "after"));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snapshot.har");
    assert_eq!(
        export
            .write(&path, mitmora_runtime::BatchFormat::Har)
            .unwrap()
            .count,
        1
    );
    let har: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        har["log"]["entries"][0]["response"]["content"]["text"],
        "before"
    );
}

#[tokio::test]
async fn failed_har_export_leaves_no_file_and_bad_files_are_rejected() {
    let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let missing_dir = dir.path().join("missing").join("flows.har");
    let error = runtime.export_har(&[], &missing_dir).unwrap_err();
    assert_eq!(error.code, "har_write_failed");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);

    let not_har = dir.path().join("page.html");
    std::fs::write(&not_har, "<html></html>").unwrap();
    assert_eq!(
        runtime.import_har(&not_har).unwrap_err().code,
        "har_invalid"
    );
    assert_eq!(
        runtime
            .import_har(&dir.path().join("absent.har"))
            .unwrap_err()
            .code,
        "har_read_failed"
    );
}

#[test]
fn settings_reject_invalid_edits_without_losing_applied_values() {
    let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
    for (key, valid, invalid) in [
        ("body_size_limit", "2m", "many"),
        ("stream_large_bodies", "64k", "1kb?"),
        ("ignore_hosts", "^localhost:443$", "["),
        ("allow_hosts", "^example:443$", "["),
        ("tcp_hosts", "^localhost:1234$", "["),
        ("intercept", "~d localhost", "~("),
        ("modify_headers", "/~q/X-Rule/added", "broken"),
        ("block_list", "/~u blocked/403", "broken"),
    ] {
        let applied = runtime.set_option(key, vec![valid.into()], false).unwrap();
        assert!(
            runtime
                .set_option(key, vec![invalid.into()], false)
                .is_err(),
            "{key}"
        );
        assert_eq!(runtime.get_option(key).unwrap().value, applied.value);
        let clear = if matches!(applied.value, mitmora_runtime::OptionValue::StringList(_)) {
            vec![]
        } else {
            vec![String::new()]
        };
        assert!(
            runtime
                .set_option(key, clear, false)
                .unwrap()
                .value
                .display_text()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn changing_port_recovers_a_listener_that_failed_at_startup() {
    let blocked = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let runtime = Runtime::build(RuntimeConfig {
        options: mitmora_runtime::Options {
            listen_port: Some(blocked.local_addr().unwrap().port()),
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    assert!(runtime.start_mode("regular").await.is_err());
    let next = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let status = runtime.set_proxy_port(next.port()).await.unwrap();
    assert_eq!(runtime.modes(), [status]);
    tokio::net::TcpStream::connect(next).await.unwrap();
    runtime.stop_all_modes().await;
}

#[tokio::test]
async fn port_changes_preserve_the_old_listener_on_failure_and_persist_on_success() {
    let dir = tempfile::tempdir().unwrap();
    let build = || {
        Runtime::build(RuntimeConfig {
            settings_file: Some(dir.path().join("settings.json")),
            ..RuntimeConfig::default()
        })
        .unwrap()
    };
    let runtime = build();
    let original = runtime
        .start_mode("regular@0")
        .await
        .unwrap()
        .listen_addr
        .unwrap();
    let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let next = occupied.local_addr().unwrap();
    assert!(runtime.set_proxy_port(0).await.is_err());
    assert!(runtime.set_proxy_port(next.port()).await.is_err());
    tokio::net::TcpStream::connect(original).await.unwrap();
    assert_eq!(build().options().listen_port, None);
    drop(occupied);
    let mode = runtime.set_proxy_port(next.port()).await.unwrap();
    assert_eq!(mode.listen_addr, Some(next));
    tokio::net::TcpStream::connect(next).await.unwrap();
    let old = tokio::net::TcpListener::bind(original).await.unwrap();
    assert_eq!(old.local_addr().unwrap(), original);
    runtime.stop_all_modes().await;
    let restarted = build();
    assert_eq!(
        restarted.start_managed_modes().await[0].listen_addr,
        Some(next)
    );
    restarted.stop_all_modes().await;
}

#[tokio::test]
async fn port_changes_keep_the_upstream_and_wireguard_running() {
    let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
    let wireguard = runtime.start_mode("wireguard@127.0.0.1:0").await.unwrap();
    runtime.start_mode("regular@0").await.unwrap();
    runtime
        .start_chained_upstream("http://127.0.0.1:10809")
        .await
        .unwrap();
    runtime.set_proxy_lan(true).await.unwrap();
    let port = tokio::net::TcpListener::bind("0.0.0.0:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mode = runtime.set_proxy_port(port).await.unwrap();
    assert_eq!(
        mode.spec,
        format!("upstream:http://127.0.0.1:10809@0.0.0.0:{port}")
    );
    assert!(runtime.modes().contains(&wireguard));
    runtime.stop_all_modes().await;
}

#[tokio::test]
async fn lan_switch_preserves_http_port_wireguard_and_saved_host() {
    let dir = tempfile::tempdir().unwrap();
    let build = || {
        Runtime::build(RuntimeConfig {
            settings_file: Some(dir.path().join("settings.json")),
            ..RuntimeConfig::default()
        })
        .unwrap()
    };
    let runtime = build();
    let initial = runtime
        .start_mode("regular@0")
        .await
        .unwrap()
        .listen_addr
        .unwrap();
    assert!(initial.ip().is_loopback());
    let wg = "wireguard@127.0.0.1:0";
    let wireguard = runtime.start_mode(wg).await.unwrap();
    let config = runtime.wireguard_client_config(wg).unwrap();
    for enabled in [true, false] {
        let status = runtime.set_proxy_lan(enabled).await.unwrap();
        let addr = status.listen_addr.unwrap();
        assert_eq!(addr.port(), initial.port());
        assert_eq!(addr.ip().is_unspecified(), enabled);
        assert_eq!(
            build().configured_http_address(),
            Some((addr.ip().to_string(), addr.port()))
        );
        assert!(runtime.modes().contains(&wireguard));
        assert_eq!(runtime.wireguard_client_config(wg).unwrap(), config);
        tokio::net::TcpStream::connect(initial).await.unwrap();
    }
    runtime.stop_all_modes().await;
}

#[tokio::test]
async fn chaining_an_upstream_replaces_the_regular_mode_on_the_same_address() {
    let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
    let regular = runtime.start_mode("regular@127.0.0.1:0").await.unwrap();
    let addr = regular.listen_addr.unwrap();
    let running = || -> Vec<String> {
        let modes = runtime.modes().into_iter();
        modes
            .filter(|m| m.state == ModeState::Running)
            .map(|m| m.spec)
            .collect()
    };

    // A spec that cannot be parsed leaves the running proxy alone.
    let invalid = runtime.start_chained_upstream("").await.unwrap_err();
    assert_eq!(invalid.code, "invalid_mode");
    assert_eq!(running(), std::slice::from_ref(&regular.spec));

    let chained = runtime
        .start_chained_upstream("http://127.0.0.1:10809")
        .await
        .unwrap();
    assert_eq!(chained.state, ModeState::Running);
    assert_eq!(chained.listen_addr, Some(addr));
    assert_eq!(
        running(),
        [format!("upstream:http://127.0.0.1:10809@{addr}")]
    );

    // Chaining again swaps the upstream, still on the same address.
    let again = runtime
        .start_chained_upstream("http://127.0.0.1:7890")
        .await
        .unwrap();
    assert_eq!(again.listen_addr, Some(addr));
    assert_eq!(
        running(),
        [format!("upstream:http://127.0.0.1:7890@{addr}")]
    );
}

fn gzip_flow() -> (Flow, Vec<u8>) {
    let Flow::Http(mut http) = sample_http_flow("gz.test", "/z", 200, "") else {
        unreachable!()
    };
    let raw = mitmora_proto::encoding::encode(b"{\"zipped\":true}", "gzip").unwrap();
    let resp = http.response.as_mut().unwrap();
    resp.headers.append("Content-Encoding", "gzip");
    resp.set_body(raw.clone());
    (Flow::Http(http), raw)
}

fn response_of(flow: &Flow) -> Response {
    let Flow::Http(http) = flow else {
        unreachable!()
    };
    http.response.clone().unwrap()
}

#[test]
fn header_only_edit_keeps_compressed_body_bytes_and_decoded_edit_is_reencoded() {
    let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
    let (flow, raw) = gzip_flow();
    let id = flow.id();
    runtime.store().upsert(flow);

    let headers_only = FlowPatch {
        response: Some(MessagePatch {
            headers: Some(vec![
                ("Content-Type".into(), "application/json".into()),
                ("Content-Encoding".into(), "gzip".into()),
                ("X-Edited".into(), "1".into()),
            ]),
            ..Default::default()
        }),
        ..Default::default()
    };
    let updated = runtime.update_flow(id, headers_only).unwrap();
    assert_eq!(&response_of(&updated).body.to_bytes()[..], &raw[..]);

    let body_edit = FlowPatch {
        response: Some(MessagePatch {
            decoded_body: Some(b"{\"edited\":1}".to_vec()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let updated = runtime.update_flow(id, body_edit).unwrap();
    let resp = response_of(&updated);
    assert_eq!(resp.headers.get_str("content-encoding"), Some("gzip"));
    let decoded = mitmora_proto::encoding::decode(&resp.body.to_bytes(), "gzip", 1 << 20).unwrap();
    assert_eq!(decoded, b"{\"edited\":1}");

    let empty_edit = FlowPatch {
        response: Some(MessagePatch {
            decoded_body: Some(Vec::new()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let cleared = runtime.update_flow(id, empty_edit).unwrap();
    let resp = response_of(&cleared);
    assert_eq!(resp.headers.get_str("content-encoding"), Some("gzip"));
    let raw_empty = resp.body.to_bytes();
    assert!(
        !raw_empty.is_empty(),
        "empty gzip body must carry a valid gzip stream"
    );
    assert_eq!(
        mitmora_proto::encoding::decode(&raw_empty, "gzip", 1 << 20).unwrap(),
        b""
    );
}

#[test]
fn failing_patch_commits_nothing() {
    let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
    let flow = sample_http_flow("atomic.test", "/a", 200, "ok");
    let id = flow.id();
    runtime.store().upsert(flow);
    let mut events = runtime.subscribe();

    let bad = FlowPatch {
        request: Some(MessagePatch {
            method: Some("PUT".into()),
            url: Some("not a url".into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert!(runtime.update_flow(id, bad).is_err());
    let Flow::Http(http) = runtime.store().get(id).unwrap().as_ref().clone() else {
        unreachable!()
    };
    assert_eq!(&http.request.method[..], b"POST");
    assert!(!runtime.store().is_modified(id));
    assert!(events.try_recv().is_err(), "no event for a rejected patch");
}

#[test]
fn concurrent_plugin_toggles_end_in_the_state_of_the_last_one() {
    let runtime = std::sync::Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let id = runtime
        .plugins()
        .into_iter()
        .find(|plugin| plugin.bundled)
        .map(|plugin| plugin.id)
        .unwrap();
    let workers: Vec<_> = (0..8)
        .map(|i| {
            let (runtime, id) = (std::sync::Arc::clone(&runtime), id.clone());
            std::thread::spawn(move || {
                for round in 0..5 {
                    let _ = runtime.set_plugin_enabled(&id, (i + round) % 2 == 0);
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    runtime.set_plugin_enabled(&id, false).unwrap();
    let summary = runtime.plugins().into_iter().find(|p| p.id == id).unwrap();
    assert!(!summary.enabled);
    assert_eq!(summary.status, mitmora_runtime::PluginStatus::Disabled);
}

#[tokio::test]
async fn spilled_bodies_are_searchable_and_a_vanished_spill_fails_the_export() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = Runtime::build(RuntimeConfig {
        spill: Some(mitmora_runtime::SpillConfig {
            dir: dir.path().join("spill"),
            threshold_bytes: 4,
        }),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let flow = sample_http_flow("spill.test", "/s", 200, "needle-in-a-spilled-body");
    let id = flow.id();
    runtime.store().upsert(flow);
    assert_eq!(
        runtime.count(Some("~b needle")).unwrap(),
        1,
        "~b searches spilled bodies"
    );

    // A snapshot outlives the flow in the store; its spilled file is gone with it.
    let snapshot = runtime.store().get(id).unwrap();
    let copy = runtime.duplicate(id).unwrap();
    let Flow::Http(http) = snapshot.as_ref() else {
        unreachable!()
    };
    let path = http
        .response
        .as_ref()
        .unwrap()
        .body
        .spilled_path()
        .unwrap()
        .to_path_buf();
    std::fs::remove_file(&path).unwrap();
    let out = dir.path().join("out.har");
    let result = runtime.export_har(&[copy.id()], &out);
    assert!(
        result.is_err(),
        "an unreadable body is an error, not an empty body"
    );
    assert!(!out.exists());
}

#[tokio::test]
async fn http_changes_are_scoped_to_the_explicit_http_mode_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let build = || {
        Runtime::build(RuntimeConfig {
            settings_file: Some(dir.path().join("settings.json")),
            options: mitmora_runtime::Options {
                mode: vec!["regular@127.0.0.1:0".into(), "socks5@0".into()],
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap()
    };
    let runtime = build();
    runtime.start_managed_modes().await;
    let port = tokio::net::TcpListener::bind("0.0.0.0:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    runtime.set_proxy_port(port).await.unwrap();
    runtime.set_proxy_lan(true).await.unwrap();
    runtime.stop_all_modes().await;
    let restarted = build();
    assert_eq!(restarted.options().listen_host, "127.0.0.1");
    assert_eq!(restarted.options().listen_port, None);
    let modes = restarted.start_managed_modes().await;
    assert_eq!(modes.len(), 2);
    let socks = modes
        .iter()
        .find(|m| m.spec == "socks5@0")
        .unwrap()
        .listen_addr
        .unwrap();
    assert!(socks.ip().is_loopback());
    assert_ne!(socks.port(), port);
    assert!(
        modes
            .iter()
            .any(|m| m.listen_addr == Some(SocketAddr::from(([0, 0, 0, 0], port))))
    );
    restarted.stop_all_modes().await;
}

#[tokio::test]
async fn editing_the_port_does_not_start_a_manually_stopped_proxy() {
    let runtime = Runtime::build(RuntimeConfig {
        options: mitmora_runtime::Options {
            listen_port: Some(0),
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    runtime.start_mode("regular").await.unwrap();
    runtime.stop_mode("regular").await.unwrap();
    assert_eq!(
        runtime.set_proxy_port(9090).await.unwrap_err().code,
        "mode_not_running"
    );
    assert_eq!(runtime.modes()[0].state, ModeState::Stopped);
}

#[tokio::test]
async fn failed_lan_bind_restores_only_the_previous_listener() {
    // The proxy listens on IPv6 loopback, so turning LAN access off (127.0.0.1, same port) can
    // be made to fail by taking that address first. macOS has no 127.0.0.2, and a wildcard
    // listener shares its port with specific addresses on Windows, so neither serves here.
    if std::net::TcpListener::bind("[::1]:0").is_err() {
        eprintln!("skipped: no IPv6 loopback");
        return;
    }
    let runtime = Runtime::build(RuntimeConfig {
        options: mitmora_runtime::Options {
            listen_host: "::1".into(),
            listen_port: Some(0),
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    let addr = runtime
        .start_mode("regular")
        .await
        .unwrap()
        .listen_addr
        .unwrap();
    let _other = tokio::net::TcpListener::bind(("127.0.0.1", addr.port()))
        .await
        .unwrap();
    assert!(runtime.set_proxy_lan(false).await.is_err());
    let modes = runtime.modes();
    assert_eq!(modes.len(), 1);
    assert_eq!(modes[0].listen_addr, Some(addr));
    tokio::net::TcpStream::connect(addr).await.unwrap();
    runtime.stop_all_modes().await;
}

#[cfg(not(windows))]
#[test]
fn unsupported_process_lookup_is_neither_advertised_nor_writable() {
    let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
    assert!(runtime.get_option("client_process").is_err());
    assert!(
        runtime
            .set_option("client_process", vec!["true".into()], false)
            .is_err()
    );
}

#[cfg(windows)]
#[tokio::test]
async fn proxy_clients_on_this_machine_are_attributed_to_their_process() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = upstream.accept().await {
            let mut head = [0; 1024];
            let _ = stream.read(&mut head).await.unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
        }
    });
    let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
    let proxy = runtime
        .start_mode("regular@127.0.0.1:0")
        .await
        .unwrap()
        .listen_addr
        .unwrap();
    // Off by default: nothing is looked up until the setting is turned on.
    assert!(request_process(&runtime, proxy, target).await.is_none());
    runtime
        .set_option("client_process", vec!["true".into()], false)
        .unwrap();
    let process = request_process(&runtime, proxy, target)
        .await
        .expect("attributed");
    assert_eq!(process.pid, Some(std::process::id()));
    let exe = std::env::current_exe().unwrap();
    let name = exe.file_name().unwrap().to_string_lossy();
    assert!(
        process.file_name().unwrap().eq_ignore_ascii_case(&name),
        "{process:?}"
    );
    runtime.stop_all_modes().await;
}

/// Sends one request through the proxy and returns the newest flow's client process.
#[cfg(windows)]
async fn request_process(
    runtime: &Runtime,
    proxy: SocketAddr,
    target: SocketAddr,
) -> Option<mitmora_model::ProcessInfo> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
    let request =
        format!("GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(response.ends_with(b"ok"));
    let flows = runtime.list(Some("~http"), 0, 10).unwrap();
    let newest = flows
        .iter()
        .filter_map(|flow| match flow.as_ref() {
            Flow::Http(flow) => Some(flow),
            _ => None,
        })
        .max_by(|a, b| a.timestamp_created.total_cmp(&b.timestamp_created))
        .unwrap();
    newest.client_conn.process.clone()
}

#[test]
fn each_batch_format_uses_the_same_snapshot_and_reports_written_bytes() {
    use mitmora_runtime::BatchFormat;
    let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
    let first = sample_http_flow("snapshot.test", "/a", 200, "one");
    let second = sample_http_flow("snapshot.test", "/b", 200, "second");
    let ids = [second.id(), first.id()];
    runtime.store().upsert(first);
    runtime.store().upsert(second);
    let batch = runtime.prepare_export(Some(&ids));
    assert_eq!(batch.request_bytes, 2 * br#"{"q":"hello"}"#.len() as u64);
    assert_eq!(batch.response_bytes, 9);
    runtime.clear();
    let dir = tempfile::tempdir().unwrap();
    for format in [
        BatchFormat::Curl,
        BatchFormat::Http,
        BatchFormat::Mitm,
        BatchFormat::Har,
    ] {
        let file = dir.path().join("snapshot");
        let report = batch.write(&file, format).unwrap();
        let bytes = std::fs::read(&file).unwrap();
        assert_eq!(report.bytes, bytes.len() as u64);
        assert_eq!(report.count, 2);
        if format == BatchFormat::Mitm {
            let result = runtime
                .read_flow_file(FlowFileFormat::Mitm, &mut bytes.as_slice())
                .unwrap();
            assert_eq!(result.imported, 2);
        } else {
            let text = String::from_utf8(bytes).unwrap();
            assert!(text.find("/b").unwrap() < text.find("/a").unwrap());
        }
    }
}

#[test]
fn command_exports_agree_for_encoded_requests_and_never_replace_files_with_partial_commands() {
    use mitmora_runtime::BatchFormat;
    let runtime = Runtime::build(RuntimeConfig::default()).unwrap();
    let mut flow = sample_http_flow("snapshot.test", "/text", 200, "");
    let Flow::Http(http) = &mut flow else {
        unreachable!()
    };
    http.request.headers.set("Content-Encoding", "gzip");
    http.request.headers.set("Transfer-Encoding", "chunked");
    http.request.body = Body::from(mitmora_proto::encoding::encode(b"@literal", "gzip").unwrap());
    http.response.as_mut().unwrap().body = Body::Spilled {
        path: "unavailable-response".into(),
        size: 4,
    };
    let id = flow.id();
    runtime.store().upsert(flow);
    let command = runtime.export_flow(id, ExportFormat::Curl).unwrap();
    assert!(command.ends_with("--data-raw @literal"), "{command}");
    assert!(!command.to_lowercase().contains("encoding:"));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("commands.txt");
    runtime
        .prepare_export(Some(&[id]))
        .write(&path, BatchFormat::Curl)
        .unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(text.trim_end(), command);

    for body in [
        Body::Truncated {
            prefix: Bytes::from_static(b"prefix"),
            size: 100,
        },
        Body::from(&b"abc\0def"[..]),
    ] {
        let mut partial = sample_http_flow("snapshot.test", "/partial", 200, "");
        let Flow::Http(h) = &mut partial else {
            unreachable!()
        };
        h.request.body = body;
        runtime.store().upsert(partial);
        assert!(
            runtime
                .prepare_export(None)
                .write(&path, BatchFormat::Curl)
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }
}
