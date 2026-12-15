//! Scripts read captured flows through `mitmora.flows` when they declare `flows: read`.

use std::fs;
use std::net::SocketAddr;
use std::path::Path;

use bytes::Bytes;
use mitmora_model::{Body, ClientConn, Flow, Headers, HttpFlow, Request, Response, ServerConn};
use mitmora_runtime::{PluginId, Runtime, RuntimeConfig};
use serde_json::{Value, json};

const SCRIPT: &str = r#"
mitmora.onMcpTool("list", (input) => mitmora.flows.list(input.filter, input.limit));
mitmora.onMcpTool("get", (input) => mitmora.flows.get(input.id));
mitmora.onMcpTool("har", (input) => JSON.parse(mitmora.flows.har(input.ids)));
"#;

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;

fn flow(host: &str, path: &str, gzip_body: Option<&[u8]>) -> TestResult<Flow> {
    let addr = SocketAddr::from(([127, 0, 0, 1], 40000));
    let mut headers = Headers::new();
    headers.append("Host", host.to_owned());
    let request = Request {
        host: host.to_owned(),
        port: 443,
        method: Bytes::from_static(b"GET"),
        scheme: Bytes::from_static(b"https"),
        authority: Bytes::new(),
        path: Bytes::copy_from_slice(path.as_bytes()),
        http_version: Bytes::from_static(b"HTTP/1.1"),
        headers,
        body: Body::Empty,
        trailers: None,
        stream: false,
        timestamp_start: Some(1.0),
        timestamp_end: Some(1.1),
    };
    let server = ServerConn::new(Some((host.to_owned(), 443)));
    let mut flow = HttpFlow::new(ClientConn::new(addr, addr, 1.0), server, request, 1.0);
    flow.live = false;
    let mut response_headers = Headers::new();
    response_headers.append("Content-Type", "application/json");
    let body = match gzip_body {
        Some(body) => {
            response_headers.append("Content-Encoding", "gzip");
            Bytes::from(mitmora_proto::encoding::encode(body, "gzip")?)
        }
        None => Bytes::from_static(&[0xff, 0x00]),
    };
    flow.response = Some(Response::new(200, response_headers, body));
    Ok(Flow::Http(flow))
}

fn write_plugin(dir: &Path, id: &str, flows: &str) -> TestResult<()> {
    fs::create_dir_all(dir)?;
    fs::write(dir.join("main.js"), SCRIPT)?;
    let tools: Vec<Value> = ["list", "get", "har"]
        .iter()
        .map(|name| json!({"id": name, "name": name, "description": name, "readOnly": true}))
        .collect();
    let descriptor = json!({
        "id": id,
        "name": "Flow reader",
        "version": "1.0.0",
        "compatibility": {"apiVersion": "^1"},
        "main": "main.js",
        "permissions": {"flows": flows},
        "extensions": {"mitmora.mcpTool": tools},
    });
    fs::write(dir.join("plugin.json"), descriptor.to_string())?;
    Ok(())
}

#[tokio::test]
async fn scripts_list_get_and_export_flows_with_decoded_bodies() {
    let dir = tempfile::tempdir().unwrap();
    let (reader, denied) = (dir.path().join("reader"), dir.path().join("denied"));
    write_plugin(&reader, "io.github.tester.reader", "read").unwrap();
    write_plugin(&denied, "io.github.tester.denied", "none").unwrap();
    let runtime = Runtime::build(RuntimeConfig {
        dev_plugin_dirs: vec![reader, denied],
        ..RuntimeConfig::default()
    })
    .unwrap();
    let api = flow(
        "api.mitmora.com",
        "/v1/user",
        Some(br#"{"name":"mitmora"}"#),
    )
    .unwrap();
    let image = flow("cdn.mitmora.com", "/logo.bin", None).unwrap();
    let (api_id, image_id) = (api.id().to_string(), image.id().to_string());
    runtime.store().upsert(api);
    runtime.store().upsert(image);
    let pid: PluginId = "io.github.tester.reader".parse().unwrap();
    let call = async |tool: &str, input: Value| {
        runtime
            .call_plugin_extension(&pid, "mcpTool", tool, &input)
            .await
    };

    let listed = call("list", json!({"filter": "~d api.mitmora.com"}))
        .await
        .unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["url"], "https://api.mitmora.com/v1/user");
    assert_eq!(listed[0]["statusCode"], 200);
    let all = call("list", json!({"limit": 1})).await.unwrap();
    assert_eq!(all[0]["id"], image_id, "the newest flows are kept");
    let invalid = call("list", json!({"filter": "~bogus"})).await;
    assert!(invalid.is_err());

    // Bodies arrive decoded: gzip JSON as text, binary as base64.
    let detail = call("get", json!({"id": api_id})).await.unwrap();
    assert_eq!(detail["response"]["bodyText"], r#"{"name":"mitmora"}"#);
    let binary = call("get", json!({"id": image_id})).await.unwrap();
    assert_eq!(binary["response"]["bodyBase64"], "/wA=");
    assert_eq!(
        call("get", json!({"id": "nope"})).await.unwrap(),
        Value::Null
    );

    let har = call("har", json!({"ids": [api_id]})).await.unwrap();
    assert_eq!(har["log"]["entries"].as_array().unwrap().len(), 1);

    let denied: PluginId = "io.github.tester.denied".parse().unwrap();
    let refused = runtime
        .call_plugin_extension(&denied, "mcpTool", "list", &json!({}))
        .await
        .unwrap_err();
    assert!(refused.message.contains("flows"), "{}", refused.message);
}
