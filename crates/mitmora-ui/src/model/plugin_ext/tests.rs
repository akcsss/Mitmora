//! Integration of plugin workers with the view model.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mitmora_model::{Body, ClientConn, Flow, Headers, HttpFlow, Request, ServerConn};
use mitmora_runtime::{Runtime, RuntimeConfig};
use serde_json::{Value, json};

use super::{ActionEffects, PluginContentView, job::JobStatus};
use crate::model::{ActivePage, AppViewModel, NoopMcpController};

#[tokio::test]
async fn background_job_keeps_completed_results_when_cancelled_after_switching_pages() {
    let dir = tempfile::tempdir().unwrap();
    let descriptor = json!({
        "id": "com.mitmora.job-fixture", "name": "Job fixture", "version": "1.0.0",
        "compatibility": {"apiVersion": "^1.1"}, "main": "main.js",
        "actions": [{"id": "run", "text": "Run", "groups": ["MainToolbar"]}]
    });
    std::fs::write(dir.path().join("plugin.json"), descriptor.to_string()).unwrap();
    std::fs::write(
        dir.path().join("main.js"),
        r#"
        mitmora.onAction("run", () => ({
          job: { label: "Run", step: "work", items: Array.from({length: 500}, (_, index) => index),
            finish: "finish" }
        }));
        mitmora.onJobStep("work", ({ item }) => ({ summary: "Item " + item, value: item }));
        mitmora.onJobFinish("finish", () => ({ copy: "Finished" }));
    "#,
    )
    .unwrap();
    let runtime = Runtime::build(RuntimeConfig {
        dev_plugin_dirs: vec![dir.path().to_owned()],
        ..RuntimeConfig::default()
    })
    .unwrap();
    let mut vm = AppViewModel::new(Arc::new(runtime), Arc::new(NoopMcpController));
    vm.run_plugin_action(0, Vec::new());
    vm.set_active_page(ActivePage::Capture);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            vm.poll_plugin_calls();
            if vm
                .plugin_tasks
                .jobs
                .first()
                .is_some_and(|job| job.completed > 0)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        vm.plugin_tasks.jobs[0].cancel();
        while vm.plugin_tasks.jobs[0].active() {
            vm.poll_plugin_calls();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    let job = &vm.plugin_tasks.jobs[0];
    assert_eq!(vm.active_page, ActivePage::Capture);
    assert!(matches!(job.status, JobStatus::Cancelled));
    assert!((1..500).contains(&job.completed));
    assert_eq!(job.summaries.len(), job.completed);
    assert_eq!(job.summaries[0], "Item 0");
    assert!(vm.plugin_tasks.clipboard.is_none());
}

fn graphql_request(query: &str) -> HttpFlow {
    let address = ([127, 0, 0, 1], 42000).into();
    let mut headers = Headers::new();
    headers.append("content-type", "application/graphql");
    HttpFlow::new(
        ClientConn::new(address, address, 1.0),
        ServerConn::new(Some(("localhost".into(), 80))),
        Request {
            host: "localhost".into(),
            port: 80,
            method: Bytes::from_static(b"POST"),
            scheme: Bytes::from_static(b"http"),
            authority: Bytes::new(),
            path: Bytes::from_static(b"/graphql"),
            http_version: Bytes::from_static(b"HTTP/1.1"),
            headers,
            body: Body::from(Bytes::copy_from_slice(query.as_bytes())),
            trailers: None,
            stream: false,
            timestamp_start: Some(1.0),
            timestamp_end: Some(1.0),
        },
        1.0,
    )
}

#[tokio::test]
async fn graphql_column_filters_by_the_same_values_displayed_in_the_table() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let runtime = Arc::new(
        Runtime::build(RuntimeConfig {
            dev_plugin_dirs: vec![root.join("../../plugins/official/graphql")],
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );
    let a = graphql_request("query GetUser { user { id } }");
    let b = graphql_request("query ListTeams { teams { id } }");
    let (a_id, b_id) = (a.id, b.id);
    runtime.store().upsert(Flow::Http(a));
    runtime.store().upsert(Flow::Http(b));
    let mut vm = AppViewModel::new(runtime, Arc::new(NoopMcpController));
    let key = vm.plugin_contributions.columns[0].key.clone();
    vm.set_plugin_column_filter(key.clone(), "getuser".into());
    tokio::time::timeout(Duration::from_secs(5), async {
        while vm.plugin_tasks.columns.filter_pending() {
            vm.poll_plugin_calls();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(vm.plugin_tasks.columns.value(&key, a_id), Some("GetUser"));
    assert_eq!(vm.plugin_tasks.columns.value(&key, b_id), Some("ListTeams"));
    assert_eq!(vm.visible.len(), 1);
    assert_eq!(vm.rows[vm.visible[0]].id, a_id);
    vm.set_plugin_column_filter(key, String::new());
    assert_eq!(vm.visible.len(), 2);
}

#[test]
fn content_views_match_media_types_and_actions_read_their_effects() {
    let view = PluginContentView {
        key: "plugin:a/sse".into(),
        plugin: "io.github.tester.sse".parse().unwrap(),
        id: "sse".into(),
        name: "SSE".into(),
        content_types: vec!["text/event-stream".into(), "application/graphql*".into()],
    };
    assert!(view.handles("text/event-stream; charset=utf-8"));
    assert!(view.handles("application/graphql-response+json"));
    assert!(!view.handles("application/json"));

    let effects = ActionEffects::from_value(&json!({
        "notify": "done",
        "saveFile": {"name": "redacted.har", "text": "{}"},
        "unknown": 1,
    }));
    assert_eq!(effects.notify.as_deref(), Some("done"));
    assert_eq!(effects.copy, None);
    assert_eq!(
        effects.save_file,
        Some(Ok(("redacted.har".into(), "{}".into())))
    );
    let save_file = |file: Value| ActionEffects::from_value(&json!({ "saveFile": file })).save_file;
    assert_eq!(save_file(Value::Null), None);
    assert_eq!(
        save_file(json!({"name": "a.bin", "base64": "AP8="})),
        Some(Ok(("a.bin".into(), vec![0, 255])))
    );
    for invalid in [
        json!({"name": "a.bin", "base64": "%"}),
        json!({"name": "..", "text": ""}),
        json!({"name": "a.txt"}),
        json!("a.txt"),
    ] {
        assert_eq!(save_file(invalid), Some(Err("plugin-file-invalid")));
    }
    let text = "x".repeat(mitmora_runtime::MAX_EXPORT_BYTES + 1);
    assert_eq!(
        save_file(json!({"name": "a.txt", "text": text})),
        Some(Err("plugin-file-too-large"))
    );
    assert_eq!(
        ActionEffects::from_value(&Value::Null),
        ActionEffects::default()
    );
}
