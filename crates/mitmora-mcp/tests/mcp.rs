#![allow(
    clippy::unwrap_used,
    reason = "integration tests and their helpers fail by panicking"
)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use mitmora_mcp::{McpConfig, McpPlugin, start_server};
use mitmora_model::{Body, ClientConn, Flow, Headers, HttpFlow, Request, Response, ServerConn};
use mitmora_runtime::{FlowService, Runtime, RuntimeConfig};
use rmcp::ServiceExt;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use serde_json::{Map, Value, json};

fn sample_flow() -> Flow {
    let addr = SocketAddr::from(([127, 0, 0, 1], 45000));
    let mut headers = Headers::new();
    headers.append("Host", "api.demo.test");
    let request = Request {
        host: "api.demo.test".into(),
        port: 443,
        method: Bytes::from_static(b"GET"),
        scheme: Bytes::from_static(b"https"),
        authority: Bytes::new(),
        path: Bytes::from_static(b"/hello"),
        http_version: Bytes::from_static(b"HTTP/1.1"),
        headers,
        body: Body::Empty,
        trailers: None,
        stream: false,
        timestamp_start: Some(1.0),
        timestamp_end: Some(1.0),
    };
    let mut flow = HttpFlow::new(
        ClientConn::new(addr, addr, 1.0),
        ServerConn::new(Some(("api.demo.test".into(), 443))),
        request,
        1.0,
    );
    flow.live = false;
    flow.response = Some(Response::new(200, Headers::new(), r#"{"ok":true}"#));
    Flow::Http(flow)
}

fn json_args(value: Value) -> Option<Map<String, Value>> {
    value.as_object().cloned()
}

#[tokio::test]
async fn rejects_a_non_loopback_listener_and_hides_the_token_in_debug() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let config = McpConfig {
        listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        token: Some("mitmora-secret".into()),
        ..McpConfig::default()
    };
    assert!(!format!("{config:?}").contains("mitmora-secret"));
    assert!(matches!(
        start_server(runtime, config).await,
        Err(mitmora_mcp::Error::NonLoopback(_))
    ));
}

#[tokio::test]
async fn rmcp_client_lists_and_calls_tools_and_security_guards_reject_bad_requests() {
    let runtime = Arc::new(
        Runtime::build(RuntimeConfig {
            plugins: vec![Arc::new(McpPlugin)],
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );
    let flow = sample_flow();
    let flow_id = flow.id();
    runtime.store().upsert(flow);

    let server = start_server(
        Arc::clone(&runtime),
        McpConfig {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            read_only: false,
            require_token: true,
            token: Some("test-secret-token".into()),
        },
    )
    .await
    .unwrap();

    let url = server.endpoint_url();
    let http = reqwest::Client::new();

    // Missing token -> 401 Unauthorized.
    let unauth = http
        .post(&url)
        .header("Content-Type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Untrusted Origin -> 403 Forbidden.
    let bad_origin = http
        .post(&url)
        .header("Authorization", "Bearer test-secret-token")
        .header("Origin", "https://evil.mitmora")
        .header("Content-Type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), reqwest::StatusCode::FORBIDDEN);

    // Connect with the real rmcp Streamable HTTP client using the bearer token.
    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(url.clone()).auth_header("test-secret-token"),
    );
    let client = ().serve(transport).await.unwrap();

    let tools = client.list_all_tools().await.unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert!(names.contains(&"list_flows"));
    assert!(names.contains(&"mark_flow"));
    assert!(names.contains(&"set_option"));

    // Call count_flows.
    let count_res = client
        .call_tool(CallToolRequestParams::new("count_flows"))
        .await
        .unwrap();
    assert_ne!(count_res.is_error, Some(true));

    // Mutate flow via MCP and verify the shared runtime reflects it immediately (FR-MCP-006).
    let mut mark_params = CallToolRequestParams::new("mark_flow");
    mark_params.arguments = json_args(json!({
        "flow_id": flow_id.to_string(),
        "mark": ":rocket:"
    }));
    let mark_res = client.call_tool(mark_params).await.unwrap();
    assert_ne!(mark_res.is_error, Some(true));
    let stored = runtime.get(flow_id).unwrap();
    let Flow::Http(http_flow) = stored.as_ref() else {
        unreachable!()
    };
    assert_eq!(http_flow.marked, ":rocket:");

    for format in ["mitm", "har"] {
        let mut export = CallToolRequestParams::new("export_flows");
        export.arguments = json_args(json!({
            "format": format,
            "flow_ids": [flow_id.to_string()],
        }));
        let result = client.call_tool(export).await.unwrap();
        assert_ne!(result.is_error, Some(true));
        let payload: Value =
            serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap();
        assert_eq!(payload["count"], 1);

        let mut import = CallToolRequestParams::new("import_flows");
        import.arguments = json_args(json!({
            "format": format,
            "data_base64": payload["data_base64"],
        }));
        let result = client.call_tool(import).await.unwrap();
        assert_ne!(result.is_error, Some(true));
        let payload: Value =
            serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap();
        assert_eq!(payload["imported"], 1);
        assert_eq!(payload["skipped"], 0);
    }
    assert_eq!(runtime.count(None).unwrap(), 3);

    // High-risk option must be rejected (FR-MCP-004).
    let mut opt_params = CallToolRequestParams::new("set_option");
    opt_params.arguments = json_args(json!({
        "name": "listen_port",
        "values": ["9999"]
    }));
    let opt_res = client.call_tool(opt_params).await.unwrap();
    assert_eq!(opt_res.is_error, Some(true));

    client.cancel().await.unwrap();
    server.shutdown().await;
}

#[tokio::test]
async fn read_only_history_requires_explicit_grants_even_for_a_known_id() {
    use mitmora_runtime::sessions::SaveAs;
    let dir = tempfile::tempdir().unwrap();
    let rt = Arc::new(
        Runtime::build(RuntimeConfig {
            data_dir: Some(dir.path().into()),
            ..Default::default()
        })
        .unwrap(),
    );
    rt.store().upsert(sample_flow());
    let session = rt
        .save_session(SaveAs::Named("sample".into()), &rt.prepare_export(None))
        .unwrap();
    rt.clear();
    let server = start_server(
        Arc::clone(&rt),
        McpConfig {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            read_only: true,
            require_token: true,
            token: Some("session-test".into()),
        },
    )
    .await
    .unwrap();
    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(server.endpoint_url())
            .auth_header("session-test"),
    );
    let client = ().serve(transport).await.unwrap();
    let mut detail = CallToolRequestParams::new("get_saved_flow");
    detail.arguments = json_args(json!({"session_id":session.id,"index":0}));
    let denied = client.call_tool(detail.clone()).await.unwrap();
    assert_eq!(denied.is_error, Some(true));
    rt.set_session_flags(&session.id, false, true).unwrap();
    let list = client
        .call_tool(CallToolRequestParams::new("list_saved_sessions"))
        .await
        .unwrap();
    assert!(
        list.content[0]
            .as_text()
            .unwrap()
            .text
            .contains(&session.id)
    );
    let mut search = CallToolRequestParams::new("search_saved_sessions");
    search.arguments = json_args(json!({"session_ids":[session.id], "query":"hello"}));
    let hits = client.call_tool(search).await.unwrap();
    assert!(
        hits.content[0]
            .as_text()
            .unwrap()
            .text
            .contains("api.demo.test")
    );
    let allowed = client.call_tool(detail.clone()).await.unwrap();
    assert_ne!(allowed.is_error, Some(true));
    assert!(
        allowed.content[0]
            .as_text()
            .unwrap()
            .text
            .contains("/hello")
    );
    rt.set_session_flags(&session.id, false, false).unwrap();
    assert_eq!(client.call_tool(detail).await.unwrap().is_error, Some(true));
    for bad_id in [
        "../settings",
        "autosave",
        "draft-00000000-0000-0000-0000-000000000000",
    ] {
        let mut bad = CallToolRequestParams::new("get_saved_flow");
        bad.arguments = json_args(json!({"session_id": bad_id, "index": 0}));
        assert_eq!(client.call_tool(bad).await.unwrap().is_error, Some(true));
    }
    assert_eq!(rt.count(None).unwrap(), 0);
    client.cancel().await.unwrap();
    server.shutdown().await;
}

#[tokio::test]
async fn read_only_mode_hides_and_rejects_write_tools() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let server = start_server(
        Arc::clone(&runtime),
        McpConfig {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            read_only: true,
            require_token: true,
            token: Some("ro-token".into()),
        },
    )
    .await
    .unwrap();

    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(server.endpoint_url())
            .auth_header("ro-token"),
    );
    let client = ().serve(transport).await.unwrap();

    let tools = client.list_all_tools().await.unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert!(names.contains(&"list_flows"));
    assert!(!names.contains(&"clear_flows"));
    assert!(!names.contains(&"set_option"));
    assert!(names.contains(&"export_flows"));
    assert!(!names.contains(&"import_flows"));

    let res = client
        .call_tool(CallToolRequestParams::new("clear_flows"))
        .await
        .unwrap();
    assert_eq!(res.is_error, Some(true));
    let mut import = CallToolRequestParams::new("import_flows");
    import.arguments = json_args(json!({ "format": "mitm", "data_base64": "" }));
    let res = client.call_tool(import).await.unwrap();
    assert_eq!(res.is_error, Some(true));
    assert!(
        res.content[0]
            .as_text()
            .unwrap()
            .text
            .contains("read_only_mode")
    );

    client.cancel().await.unwrap();
    server.shutdown().await;
}

#[tokio::test]
async fn get_flow_shows_transport_payloads_and_decoded_dns() {
    use mitmora_model::{TcpMessage, TransportFlow};

    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let addr = SocketAddr::from(([10, 0, 0, 2], 5353));
    let transport = |server: (&str, u16), messages: Vec<(bool, Vec<u8>)>| {
        let server = ServerConn::new(Some((server.0.into(), server.1)));
        let mut flow = TransportFlow::new(ClientConn::new(addr, addr, 1.0), server, 1.0);
        for (from_client, content) in messages {
            flow.messages.push(TcpMessage {
                from_client,
                content: content.into(),
                timestamp: 1.0,
            });
        }
        flow.live = false;
        flow
    };
    let question = b"\x07mitmora\x03com\x00\x00\x01\x00\x01";
    let mut query = b"\x00\x07\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00".to_vec();
    query.extend_from_slice(question);
    let mut answer = b"\x00\x07\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00".to_vec();
    answer.extend_from_slice(question);
    answer.extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\xc0\x00\x02\x07");
    let dns = transport(("10.0.0.53", 53), vec![(true, query), (false, answer)]);
    let tcp = transport(
        ("192.0.2.9", 993),
        vec![(true, b"a1 NOOP\r\n".to_vec()), (false, vec![0xff, 0x00])],
    );
    let (dns_id, tcp_id) = (dns.id, tcp.id);
    runtime.store().upsert(Flow::Dns(dns));
    runtime.store().upsert(Flow::Tcp(tcp));

    let server = start_server(
        Arc::clone(&runtime),
        McpConfig {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            token: Some("test-secret-token".into()),
            ..McpConfig::default()
        },
    )
    .await
    .unwrap();
    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(server.endpoint_url())
            .auth_header("test-secret-token"),
    );
    let client = ().serve(transport).await.unwrap();
    let get_flow = async |id: mitmora_model::FlowId| -> Value {
        let mut params = CallToolRequestParams::new("get_flow");
        params.arguments = json_args(json!({ "flow_id": id.to_string() }));
        let result = client.call_tool(params).await.unwrap();
        serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap()
    };

    let dns = get_flow(dns_id).await;
    assert_eq!(dns["query"], "mitmora.com. A");
    assert_eq!(dns["messages"][0]["dns"]["response_code"], Value::Null);
    let response = &dns["messages"][1]["dns"];
    assert_eq!(response["response_code"], "No Error");
    assert_eq!(response["answers"][0]["data"], "192.0.2.7");
    assert_eq!(response["answers"][0]["ttl"], 300);

    let tcp = get_flow(tcp_id).await;
    assert_eq!(tcp["messages"][0]["text"], "a1 NOOP\r\n");
    assert_eq!(tcp["messages"][1]["base64"], "/wA=");
    assert_eq!(tcp["messages"][1]["size"], 2);
    assert_eq!(tcp["truncated"], false);

    client.cancel().await.unwrap();
    server.shutdown().await;
}

/// Writes a script plugin offering a tool, a prompt and a resource into `<dir>/<id>`.
fn mcp_plugin(dir: &std::path::Path, id: &str, permissions: &str) {
    let root = dir.join(id);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(
        root.join("plugin.json"),
        format!(
            r#"{{"id": "{id}", "name": "MCP sample", "version": "1.0.0",
                "compatibility": {{"apiVersion": "^1"}}, "main": "main.js",
                "permissions": {permissions},
                "extensions": {{
                    "mitmora.mcpTool": [{{"id": "peek", "name": "peek",
                        "description": "d", "readOnly": true}}],
                    "mitmora.mcpPrompt": [{{"id": "triage", "name": "triage",
                        "description": "Triage a flow"}}],
                    "mitmora.mcpResource": [{{"id": "notes", "uri": "mitmora://{id}/notes",
                        "name": "notes"}}],
                    "mitmora.exporter": [{{"id": "count", "name": "Count"}}]
                }}}}"#
        ),
    )
    .unwrap();
    std::fs::write(
        root.join("main.js"),
        r#"mitmora.onMcpTool("peek", () => ({ ok: true }));
           mitmora.onMcpPrompt("triage", (args) => ({ description: "triage",
             messages: [{ role: "user", text: "look at " + (args.flow || "?") }] }));
           mitmora.onMcpResource("notes", ({ uri }) => ({ text: "notes for " + uri,
             mimeType: "text/markdown" }));
           mitmora.onExporter("count", ({ flowIds }) => "flows: " + flowIds.length);"#,
    )
    .unwrap();
}

/// An MCP server over a runtime with one test plugin. The returned directory holds the plugin
/// and must outlive the server; each call gets its own, so parallel tests never share one.
async fn plugin_server(
    read_only: bool,
    permissions: &str,
) -> (mitmora_mcp::RunningMcpServer, String, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    mcp_plugin(dir.path(), "org.example.mcp", permissions);
    let runtime = Arc::new(
        Runtime::build(RuntimeConfig {
            plugins_dir: Some(dir.path().to_path_buf()),
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );
    let server = start_server(
        runtime,
        McpConfig {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            read_only,
            require_token: true,
            token: Some("plugin-token".into()),
        },
    )
    .await
    .unwrap();
    let url = server.endpoint_url();
    (server, url, dir)
}

#[tokio::test]
async fn plugin_prompts_and_resources_can_be_read_after_listing() {
    let (server, url, _plugins) = plugin_server(false, "{}").await;
    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(url).auth_header("plugin-token"),
    );
    let client = ().serve(transport).await.unwrap();

    let prompts = client.list_all_prompts().await.unwrap();
    assert_eq!(prompts[0].name, "org.example.mcp.triage");
    let mut request = rmcp::model::GetPromptRequestParams::new("org.example.mcp.triage");
    request.arguments = json_args(json!({ "flow": "f1" }));
    let prompt = client.get_prompt(request).await.unwrap();
    let text = serde_json::to_string(&prompt).unwrap();
    assert!(text.contains("look at f1"), "{text}");

    let resources = client.list_all_resources().await.unwrap();
    let uri = resources[0].uri.clone();
    let read = client
        .read_resource(rmcp::model::ReadResourceRequestParams::new(uri.clone()))
        .await
        .unwrap();
    let text = serde_json::to_string(&read).unwrap();
    assert!(
        text.contains("notes for mitmora://org.example.mcp/notes"),
        "{text}"
    );
    assert!(text.contains("text/markdown"));

    assert!(
        client
            .read_resource(rmcp::model::ReadResourceRequestParams::new(
                "mitmora://none"
            ))
            .await
            .is_err()
    );

    let listed = client
        .call_tool(CallToolRequestParams::new("list_exporters"))
        .await
        .unwrap();
    assert!(
        listed.content[0]
            .as_text()
            .unwrap()
            .text
            .contains("org.example.mcp.count")
    );
    let mut export = CallToolRequestParams::new("export_with_plugin");
    export.arguments = json_args(json!({
        "exporter": "org.example.mcp.count",
        "flow_ids": [mitmora_model::FlowId::new().to_string()]
    }));
    let exported = client.call_tool(export).await.unwrap();
    let text = &exported.content[0].as_text().unwrap().text;
    assert!(text.contains("flows: 1"), "{text}");
    client.cancel().await.unwrap();
    server.shutdown().await;
}

#[tokio::test]
async fn read_only_sessions_do_not_trust_a_plugin_that_can_write() {
    let (server, url, _plugins) = plugin_server(true, r#"{"storage": true}"#).await;
    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(url).auth_header("plugin-token"),
    );
    let client = ().serve(transport).await.unwrap();
    let tools = client.list_all_tools().await.unwrap();
    assert!(
        tools.iter().all(|t| t.name != "org.example.mcp.peek"),
        "a plugin with storage cannot promise a read-only call"
    );
    let res = client
        .call_tool(CallToolRequestParams::new("org.example.mcp.peek"))
        .await
        .unwrap();
    assert_eq!(res.is_error, Some(true));
    client.cancel().await.unwrap();
    server.shutdown().await;
}

#[tokio::test]
async fn invalid_patch_fields_are_rejected_instead_of_dropped() {
    let runtime = Arc::new(Runtime::build(RuntimeConfig::default()).unwrap());
    let flow = sample_flow();
    let id = flow.id();
    runtime.store().upsert(flow);
    let server = start_server(
        Arc::clone(&runtime),
        McpConfig {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            read_only: false,
            require_token: true,
            token: Some("patch-token".into()),
        },
    )
    .await
    .unwrap();
    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(server.endpoint_url())
            .auth_header("patch-token"),
    );
    let client = ().serve(transport).await.unwrap();
    let mut call = CallToolRequestParams::new("update_flow");
    call.arguments = json_args(json!({
        "flow_id": id.to_string(),
        "patch": { "response": { "status_code": 70000, "headers": [["X-Ok", "1"]] } }
    }));
    let res = client.call_tool(call).await.unwrap();
    assert_eq!(res.is_error, Some(true));
    let text = &res.content[0].as_text().unwrap().text;
    assert!(
        text.contains("invalid_params") && text.contains("status_code"),
        "{text}"
    );
    let Flow::Http(http) = runtime.store().get(id).unwrap().as_ref().clone() else {
        unreachable!()
    };
    assert_eq!(
        http.response.unwrap().status_code,
        200,
        "the flow is untouched"
    );
    client.cancel().await.unwrap();
    server.shutdown().await;
}
