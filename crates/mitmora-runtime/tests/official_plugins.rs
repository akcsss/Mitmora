#![allow(
    clippy::unwrap_used,
    reason = "integration tests and their helpers fail by panicking"
)]

//! The official plugins in `plugins/official`, run in the real QuickJS runtime on sample flows.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use mitmora_model::{Body, ClientConn, Flow, Headers, HttpFlow, Request, Response, ServerConn};
use mitmora_runtime::{
    FlowService, PluginId, PluginService, PluginStatus, Runtime, RuntimeConfig, ScriptLimits,
};
use serde_json::{Value, json};

fn official(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../plugins/official/{name}"))
}

/// A runtime with the official plugin `name`.
struct Fixture {
    runtime: Runtime,
    plugin: PluginId,
    _data: tempfile::TempDir,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let data = tempfile::tempdir().unwrap();
        let runtime = Runtime::build(RuntimeConfig {
            dev_plugin_dirs: vec![official(name)],
            plugin_data_dir: Some(data.path().to_owned()),
            // The script engine is many times slower in a debug build.
            script_limits: ScriptLimits {
                call_timeout: Duration::from_secs(5),
                ..ScriptLimits::default()
            },
            ..RuntimeConfig::default()
        });
        Self {
            runtime: runtime.unwrap(),
            plugin: format!("com.mitmora.{name}").parse().unwrap(),
            _data: data,
        }
    }

    /// Stores the flow and returns its id.
    fn add(&self, flow: Flow) -> String {
        let id = flow.id().to_string();
        self.runtime.store().upsert(flow);
        id
    }

    async fn call(&self, category: &str, id: &str, input: Value) -> Value {
        self.runtime
            .call_plugin_extension(&self.plugin, category, id, &input)
            .await
            .unwrap()
    }
}

/// An HTTP flow: method, URL path with query, request headers and body, response headers
/// and body.
struct Exchange<'a> {
    method: &'static str,
    path: &'a str,
    request_headers: &'a [(&'a str, &'a str)],
    request_body: &'a str,
    response_headers: &'a [(&'a str, &'a str)],
    response_body: &'a str,
}

fn flow(exchange: &Exchange<'_>) -> Flow {
    let addr = SocketAddr::from(([127, 0, 0, 1], 40000));
    let mut headers = Headers::new();
    headers.append("Host", "api.mitmora.com");
    for (name, value) in exchange.request_headers {
        headers.append(name.to_string(), value.to_string());
    }
    let request = Request {
        host: "api.mitmora.com".into(),
        port: 443,
        method: Bytes::from_static(exchange.method.as_bytes()),
        scheme: Bytes::from_static(b"https"),
        authority: Bytes::new(),
        path: Bytes::copy_from_slice(exchange.path.as_bytes()),
        http_version: Bytes::from_static(b"HTTP/1.1"),
        headers,
        body: Body::from(Bytes::copy_from_slice(exchange.request_body.as_bytes())),
        trailers: None,
        stream: false,
        timestamp_start: Some(1.0),
        timestamp_end: Some(1.1),
    };
    let server = ServerConn::new(Some(("api.mitmora.com".into(), 443)));
    let mut flow = HttpFlow::new(ClientConn::new(addr, addr, 1.0), server, request, 1.0);
    flow.live = false;
    let mut response_headers = Headers::new();
    for (name, value) in exchange.response_headers {
        response_headers.append(name.to_string(), value.to_string());
    }
    flow.response = Some(Response::new(
        200,
        response_headers,
        Bytes::copy_from_slice(exchange.response_body.as_bytes()),
    ));
    Flow::Http(flow)
}

fn jwt(claims: &Value) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    format!("{header}.{payload}.c2lnbmF0dXJl")
}

/// Every string in a UI tree or other JSON value, flattened.
fn strings(value: &Value) -> Vec<String> {
    match value {
        Value::String(text) => vec![text.clone()],
        Value::Array(items) => items.iter().flat_map(strings).collect(),
        Value::Object(map) => map.values().flat_map(strings).collect(),
        _ => Vec::new(),
    }
}

#[tokio::test]
async fn official_plugins_decode_tokens_graphql_streams_and_redact_exports() {
    let names = [
        "token-decoder",
        "graphql",
        "redact-export",
        "sse-viewer",
        "flow-compare",
    ];
    let plugin_data = tempfile::tempdir().unwrap();
    let runtime = Runtime::build(RuntimeConfig {
        dev_plugin_dirs: names.iter().map(|name| official(name)).collect(),
        plugin_data_dir: Some(plugin_data.path().to_owned()),
        ..RuntimeConfig::default()
    })
    .unwrap();
    for plugin in runtime.plugins() {
        assert_eq!(plugin.status, PluginStatus::Loaded, "{}", plugin.id);
    }
    let call = async |plugin: &str, category: &str, id: &str, input: Value| {
        let pid: PluginId = plugin.parse().unwrap();
        runtime
            .call_plugin_extension(&pid, category, id, &input)
            .await
            .unwrap()
    };
    let add = |flow: Flow| {
        let id = flow.id().to_string();
        runtime.store().upsert(flow);
        id
    };

    // Token decoder: a bearer JWT with its expiry, and masked Basic credentials.
    let token = jwt(&json!({"sub": "user-42", "exp": 4_102_444_800_u64}));
    let bearer = format!("Bearer {token}");
    let tokens = add(flow(&Exchange {
        method: "GET",
        path: "/v1/me",
        request_headers: &[
            ("Authorization", &bearer),
            ("X-Upstream", "Basic dXNlcjpzM2NyZXQ="),
        ],
        request_body: "",
        response_headers: &[],
        response_body: "{}",
    }));
    let tree = call(
        "com.mitmora.token-decoder",
        "uiRender",
        "tokens",
        json!({"flowId": tokens, "locale": "en"}),
    )
    .await;
    let text = strings(&tree);
    assert!(text.contains(&"user-42".to_owned()), "{text:?}");
    assert!(
        text.iter()
            .any(|t| t.contains("2100-01-01") && t.contains("expires")),
        "{text:?}"
    );
    assert!(text.contains(&"user".to_owned()) && !text.iter().any(|t| t.contains("s3cret")));
    let copied = call(
        "com.mitmora.token-decoder",
        "action",
        "copyClaims",
        json!({"flowIds": [tokens]}),
    )
    .await;
    assert!(copied["copy"].as_str().unwrap().contains("user-42"));

    // GraphQL: the operation, its variables and the errors of the response.
    let graphql = add(flow(&Exchange {
        method: "POST",
        path: "/graphql",
        request_headers: &[("Content-Type", "application/json")],
        request_body: r#"{"query":"query GetUser($id: ID!) { user(id: $id) { name } }","variables":{"id":7}}"#,
        response_headers: &[("Content-Type", "application/json")],
        response_body: r#"{"data":{"user":null},"errors":[{"message":"denied","path":["user"]}]}"#,
    }));
    let tree = call(
        "com.mitmora.graphql",
        "uiRender",
        "graphql",
        json!({"flowId": graphql, "locale": "zh-CN"}),
    )
    .await;
    let text = strings(&tree);
    for expected in ["query", "GetUser", "denied", "user", "错误 · 1"] {
        assert!(text.iter().any(|t| t == expected), "{expected}: {text:?}");
    }
    let view = call(
        "com.mitmora.graphql",
        "contentView",
        "document",
        json!({"contentType": "application/graphql", "bodyText": "query Q { me }", "size": 14}),
    )
    .await;
    assert_eq!(
        view["lines"][0]["spans"][0],
        json!({"kind": "keyword", "text": "query"})
    );
    let operation = call(
        "com.mitmora.graphql",
        "flowColumn",
        "operation",
        json!({"flowIds": [graphql, tokens], "locale": "en"}),
    )
    .await;
    assert_eq!(operation, json!(["GetUser", null]));

    // Big ordinary JSON is not parsed for the column, so the column stays within budget.
    let big = format!(r#"{{"items":[{}]}}"#, vec!["1"; 200_000].join(","));
    let plain_json = add(flow(&Exchange {
        method: "POST",
        path: "/api/items",
        request_headers: &[("Content-Type", "application/json")],
        request_body: &big,
        response_headers: &[],
        response_body: "{}",
    }));
    let started = std::time::Instant::now();
    let operation = call(
        "com.mitmora.graphql",
        "flowColumn",
        "operation",
        json!({"flowIds": vec![plain_json.clone(); 16], "locale": "en"}),
    )
    .await;
    assert_eq!(operation, json!(vec![Value::Null; 16]));
    assert!(started.elapsed() < std::time::Duration::from_secs(2));

    // A token whose expiry is not a real date still renders, showing the raw value.
    let broken = jwt(&json!({"sub": "user-43", "exp": 1e20}));
    let broken_bearer = format!("Bearer {broken}");
    let broken_tokens = add(flow(&Exchange {
        method: "GET",
        path: "/v1/me",
        request_headers: &[("Authorization", &broken_bearer)],
        request_body: "",
        response_headers: &[],
        response_body: "{}",
    }));
    let tree = call(
        "com.mitmora.token-decoder",
        "uiRender",
        "tokens",
        json!({"flowId": broken_tokens, "locale": "en"}),
    )
    .await;
    let text = strings(&tree);
    assert!(text.contains(&"user-43".to_owned()), "{text:?}");
    assert!(
        text.iter().any(|t| t.contains("not a valid time")),
        "{text:?}"
    );

    let settings = call(
        "com.mitmora.flow-compare",
        "uiRender",
        "preferences",
        json!({"settingsPageId": "preferences", "flowIds": [], "locale": "en"}),
    )
    .await;
    assert_eq!(settings["fields"][0]["value"], true);
    call(
        "com.mitmora.flow-compare",
        "action",
        "savePreferences",
        json!({"settingsPageId": "preferences", "flowIds": [], "locale": "en",
            "values": {"showDelta": false}}),
    )
    .await;
    let view = call(
        "com.mitmora.flow-compare",
        "uiRender",
        "compare",
        json!({"toolWindowId": "compare", "flowIds": [graphql, tokens], "locale": "en"}),
    )
    .await;
    assert_eq!(view["children"][0]["rows"].as_array().unwrap().len(), 2);
    assert!(!strings(&view).contains(&"Δ time (ms)".to_owned()));

    // Redacted export: no secret survives, the rest of the exchange does.
    let secret_jwt = jwt(&json!({"sub": "leak"}));
    let response_body =
        format!(r#"{{"token":"t-123","profile":{{"name":"Ada","note":"{secret_jwt}"}}}}"#);
    let redact = add(flow(&Exchange {
        method: "POST",
        path: "/login?access_token=q-secret&page=2",
        request_headers: &[
            ("Authorization", &bearer),
            ("Cookie", "sid=c-secret; theme=dark; prefs=k-secret"),
            ("Content-Type", "application/json"),
        ],
        request_body: r#"{"user":"ada","password":"p-secret","session":{"id":"n-secret"}}"#,
        response_headers: &[
            ("Content-Type", "application/json"),
            ("Set-Cookie", "sid=s-secret; Path=/; HttpOnly"),
            ("Set-Cookie", "lang=l-secret; Path=/"),
            (
                "Location",
                "https://app.test/cb?code=o-secret&step=3#access_token=f-secret&kind=x",
            ),
        ],
        response_body: &response_body,
    }));
    let context = json!({
        "flowIds": [redact], "locale": "en", "toolWindowId": "redactedHar",
        "values": {"scope": "selected"}
    });
    let launch = call(
        "com.mitmora.redact-export",
        "action",
        "exportRedacted",
        context.clone(),
    )
    .await;
    assert_eq!(
        launch["navigate"],
        json!({"type": "tool", "id": "redactedHar"})
    );
    let preview = call(
        "com.mitmora.redact-export",
        "action",
        "previewRedacted",
        context.clone(),
    )
    .await;
    assert!(preview.get("saveFile").is_none());
    let items = preview["job"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    let item = call(
        "com.mitmora.redact-export",
        "jobStep",
        "redactEntry",
        json!({"item": items[0], "index": 0, "context": context}),
    )
    .await;
    call(
        "com.mitmora.redact-export",
        "jobFinish",
        "preparePreview",
        json!({"context": context, "results": [item["value"]]}),
    )
    .await;
    let view = call(
        "com.mitmora.redact-export",
        "uiRender",
        "redactedHar",
        context.clone(),
    )
    .await;
    let shown = strings(&view).join("\n");
    assert!(shown.contains("[REDACTED]") && !shown.contains("q-secret"));
    let exported = call(
        "com.mitmora.redact-export",
        "action",
        "savePreview",
        context,
    )
    .await;
    let file = exported["saveFile"]["text"].as_str().unwrap();
    assert!(
        exported["saveFile"]["name"]
            .as_str()
            .unwrap()
            .ends_with(".har")
    );
    for secret in [
        "q-secret",
        "c-secret",
        "p-secret",
        "s-secret",
        "t-123",
        "k-secret",
        "n-secret",
        "l-secret",
        "o-secret",
        "f-secret",
        &token,
        &secret_jwt,
    ] {
        assert!(!file.contains(secret), "{secret} leaked");
    }
    for kept in [
        "page=2", "theme=", "Ada", "ada", "Path=/", "step=3", "kind=x",
    ] {
        assert!(file.contains(kept), "{kept} was removed");
    }
    assert!(
        exported["notify"]
            .as_str()
            .unwrap()
            .starts_with("Redacted ")
    );
    let binary_har = json!({"log": {"version": "1.2", "entries": [{
        "request": {"method": "GET", "url": "https://bin.test/", "headers": []},
        "response": {"status": 200, "headers": [], "cookies": [],
            "content": {"mimeType": "application/octet-stream", "encoding": "base64",
                "text": "c2VjcmV0LWJsb2I="}}
    }]}});
    let redacted = call(
        "com.mitmora.redact-export",
        "mcpTool",
        "redactHar",
        json!({"har": binary_har.to_string()}),
    )
    .await;
    let content = &redacted["har"]["log"]["entries"][0]["response"]["content"];
    assert_eq!(content["text"], "", "binary content is not shared");
    assert!(content.get("encoding").is_none());
    assert!(redacted["count"].as_u64().unwrap() >= 1);
    let empty = call(
        "com.mitmora.redact-export",
        "action",
        "previewRedacted",
        json!({"flowIds": [], "locale": "zh-CN", "values": {"scope": "selected"}}),
    )
    .await;
    assert_eq!(empty["notify"], "没有可导出的 HTTP 流量");

    // Streams: events listed one by one, LLM replies rebuilt.
    let openai = "data: {\"model\":\"gpt-test\",\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\n\
        data: {\"choices\":[{\"delta\":{\"content\":\"lo\",\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"lookup\",\"arguments\":\"{\\\"q\\\":\"}}]}}]}\n\n\
        data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"1}\"}}]},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":5}}\n\n\
        data: [DONE]\n\n";
    let view = call(
        "com.mitmora.sse-viewer",
        "contentView",
        "events",
        json!({"contentType": "text/event-stream", "bodyText": openai, "size": openai.len()}),
    )
    .await;
    assert_eq!(view["description"], "4 events");
    let stream = add(flow(&Exchange {
        method: "POST",
        path: "/v1/chat/completions",
        request_headers: &[("Content-Type", "application/json")],
        request_body: r#"{"messages":[{"role":"system","content":"x"},{"role":"user","content":"Say hello"}]}"#,
        response_headers: &[("Content-Type", "text/event-stream")],
        response_body: openai,
    }));
    let text = strings(
        &call(
            "com.mitmora.sse-viewer",
            "uiRender",
            "llm",
            json!({"flowId": stream, "locale": "en"}),
        )
        .await,
    );
    for expected in [
        "gpt-test",
        "Hello",
        "lookup",
        "{\"q\":1}",
        "12",
        "5",
        "tool_calls",
        "Say hello",
        "2",
    ] {
        assert!(text.iter().any(|t| t == expected), "{expected}: {text:?}");
    }
    let anthropic = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-test\",\"usage\":{\"input_tokens\":9,\"output_tokens\":1}}}\n\n\
        event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hi there\"}}\n\n\
        event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"name\":\"search\"}}\n\n\
        event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{}\"}}\n\n\
        event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":7}}\n\n";
    let claude = add(flow(&Exchange {
        method: "POST",
        path: "/v1/messages",
        request_headers: &[],
        request_body: "",
        response_headers: &[("Content-Type", "text/event-stream")],
        response_body: anthropic,
    }));
    let text = strings(
        &call(
            "com.mitmora.sse-viewer",
            "uiRender",
            "llm",
            json!({"flowId": claude, "locale": "zh-CN"}),
        )
        .await,
    );
    for expected in [
        "Anthropic Messages · 5 个事件",
        "claude-test",
        "Hi there",
        "search",
        "end_turn",
        "9",
        "7",
    ] {
        assert!(text.iter().any(|t| t == expected), "{expected}: {text:?}");
    }
    let plain = call(
        "com.mitmora.sse-viewer",
        "uiRender",
        "llm",
        json!({"flowId": graphql, "locale": "en"}),
    )
    .await;
    assert_eq!(plain["text"], "Not recognized as an LLM API response.");

    // Tool indices from the response are bounded: a huge or negative index is ignored.
    let hostile = "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1000000000,\"content_block\":{\"type\":\"tool_use\",\"name\":\"far\"}}\n\n\
        event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":-1,\"content_block\":{\"type\":\"tool_use\",\"name\":\"neg\"}}\n\n\
        event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-test\"}}\n\n";
    let hostile = add(flow(&Exchange {
        method: "POST",
        path: "/v1/messages",
        request_headers: &[],
        request_body: "",
        response_headers: &[("Content-Type", "text/event-stream")],
        response_body: hostile,
    }));
    let rendered = call(
        "com.mitmora.sse-viewer",
        "uiRender",
        "llm",
        json!({"flowId": hostile, "locale": "en"}),
    )
    .await;
    assert!(strings(&rendered).iter().any(|t| t == "claude-test"));

    // The MCP tool and the localized action label are registered.
    let actions = runtime.plugin_actions();
    assert!(
        actions
            .iter()
            .any(|(_, action)| action.id.as_str() == "exportRedacted")
    );
}

#[tokio::test]
async fn code_export_copies_requests_as_code_and_exports_collections() {
    let plugin_data = tempfile::tempdir().unwrap();
    let runtime = Runtime::build(RuntimeConfig {
        dev_plugin_dirs: vec![official("code-export")],
        plugin_data_dir: Some(plugin_data.path().to_owned()),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let pid: PluginId = "com.mitmora.code-export".parse().unwrap();
    assert!(
        runtime
            .plugins()
            .iter()
            .all(|plugin| plugin.id != pid || plugin.status == PluginStatus::Loaded)
    );
    let note = r#"say "hi" \ $name"#;
    let post = flow(&Exchange {
        method: "POST",
        path: "/v1/items?q=a%20b",
        request_headers: &[
            ("Content-Type", "application/json"),
            ("Accept-Encoding", "gzip"),
            ("X-Note", note),
        ],
        request_body: r#"{"name":"line1\nline2"}"#,
        response_headers: &[("Content-Type", "application/json")],
        response_body: r#"{"ok":true}"#,
    });
    let post_id = post.id();
    runtime.store().upsert(post);
    let get = flow(&Exchange {
        method: "GET",
        path: "/ping",
        request_headers: &[],
        request_body: "",
        response_headers: &[],
        response_body: "pong",
    });
    let get_id = get.id();
    runtime.store().upsert(get);

    let generated = async |generator: &str| {
        runtime
            .generate_code_with_plugin(post_id, &pid, generator)
            .await
            .unwrap()
    };
    let go = generated("go").await;
    assert!(
        go.contains(r#"http.NewRequest("POST", "https://api.mitmora.com/v1/items?q=a%20b""#),
        "{go}"
    );
    assert!(
        go.contains(r#"req.Header.Add("X-Note", "say \"hi\" \\ $name")"#),
        "{go}"
    );
    // Hop-by-hop, length and compression headers are left to the client library.
    assert!(
        !go.contains("Accept-Encoding") && !go.contains("\"Host\""),
        "{go}"
    );
    let kotlin = generated("okhttp").await;
    assert!(
        kotlin.contains(r#"\$name"#),
        "Kotlin templates are escaped: {kotlin}"
    );
    let httpie = generated("httpie").await;
    assert!(
        httpie.starts_with("http --raw '{\"name\":\"line1\\nline2\"}' 'POST' "),
        "{httpie}"
    );
    for generator in [
        "axios",
        "httpx",
        "go",
        "java",
        "okhttp",
        "csharp",
        "reqwest",
        "php",
        "swift",
        "powershell",
        "httpie",
    ] {
        let code = generated(generator).await;
        assert!(
            code.contains("api.mitmora.com/v1/items"),
            "{generator}: {code}"
        );
    }

    let export = async |exporter: &str| {
        let data = runtime
            .export_flows_with_plugin(&[post_id, get_id], &pid, exporter)
            .await
            .unwrap();
        String::from_utf8(data.bytes).unwrap()
    };
    let postman: Value = serde_json::from_str(&export("postman").await).unwrap();
    assert_eq!(
        postman["info"]["schema"],
        "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
    );
    let items = postman["item"].as_array().unwrap();
    assert_eq!(items.len(), 2, "one host means no folders");
    assert_eq!(items[0]["name"], "POST /v1/items");
    assert_eq!(
        items[0]["request"]["body"]["raw"],
        r#"{"name":"line1\nline2"}"#
    );
    assert_eq!(items[0]["request"]["url"]["query"][0]["key"], "q");
    assert_eq!(items[0]["response"][0]["body"], r#"{"ok":true}"#);
    let insomnia: Value = serde_json::from_str(&export("insomnia").await).unwrap();
    assert_eq!(insomnia["__export_format"], 4);
    assert_eq!(insomnia["resources"].as_array().unwrap().len(), 3);
    let http = export("http").await;
    assert!(
        http.starts_with(
            "### POST /v1/items\nPOST https://api.mitmora.com/v1/items?q=a%20b HTTP/1.1\n"
        ),
        "{http}"
    );
    assert!(
        http.contains("### GET /ping\nGET https://api.mitmora.com/ping HTTP/1.1"),
        "{http}"
    );
}

#[tokio::test]
async fn openapi_generator_infers_paths_parameters_and_schemas() {
    let plugin_data = tempfile::tempdir().unwrap();
    let runtime = Runtime::build(RuntimeConfig {
        dev_plugin_dirs: vec![official("openapi")],
        plugin_data_dir: Some(plugin_data.path().to_owned()),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let pid: PluginId = "com.mitmora.openapi".parse().unwrap();
    let mut ids = Vec::new();
    for (path, body) in [
        (
            "/v1/users/42?verbose=true",
            r#"{"id":42,"name":"Ada","email":"ada@mitmora.com","tags":["a"],"manager":null}"#,
        ),
        (
            "/v1/users/7",
            r#"{"id":7,"name":"Lin","tags":[],"score":1.5,"manager":{"id":1}}"#,
        ),
    ] {
        let flow = flow(&Exchange {
            method: "GET",
            path,
            request_headers: &[],
            request_body: "",
            response_headers: &[("Content-Type", "application/json")],
            response_body: body,
        });
        ids.push(flow.id());
        runtime.store().upsert(flow);
    }
    let created = flow(&Exchange {
        method: "POST",
        path: "/v1/users/7/posts",
        request_headers: &[("Content-Type", "application/json")],
        request_body: r#"{"title":"Hi","publishedAt":"2026-12-20T10:00:00Z"}"#,
        response_headers: &[("Content-Type", "application/json")],
        response_body: r#"{"id":"0f8fad5b-d9cb-469f-a165-70867728950e"}"#,
    });
    ids.push(created.id());
    runtime.store().upsert(created);

    let export = async |exporter: &str| {
        let data = runtime
            .export_flows_with_plugin(&ids, &pid, exporter)
            .await
            .unwrap();
        String::from_utf8(data.bytes).unwrap()
    };
    let spec: Value = serde_json::from_str(&export("openapi").await).unwrap();
    assert_eq!(spec["openapi"], "3.1.0");
    assert_eq!(spec["servers"][0]["url"], "https://api.mitmora.com");
    let user = &spec["paths"]["/v1/users/{userId}"];
    assert_eq!(user["parameters"][0]["name"], "userId");
    assert_eq!(user["parameters"][0]["schema"]["type"], "integer");
    let get = &user["get"];
    assert_eq!(get["operationId"], "getV1UsersByUserId");
    assert_eq!(get["parameters"][0]["name"], "verbose");
    assert_eq!(get["parameters"][0]["required"], false);
    assert_eq!(get["parameters"][0]["schema"]["type"], "boolean");
    let schema = &get["responses"]["200"]["content"]["application/json"]["schema"];
    assert_eq!(schema["required"], json!(["id", "name", "tags", "manager"]));
    assert_eq!(schema["properties"]["email"]["format"], "email");
    assert_eq!(
        schema["properties"]["manager"]["type"],
        json!(["object", "null"])
    );
    assert_eq!(schema["properties"]["tags"]["items"]["type"], "string");
    let post = &spec["paths"]["/v1/users/{userId}/posts"]["post"];
    let request = &post["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(request["properties"]["publishedAt"]["format"], "date-time");
    assert_eq!(
        post["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["id"]["format"],
        "uuid"
    );
    // No captured values are written as examples.
    let text = spec.to_string();
    assert!(
        !text.contains("Ada") && !text.contains("ada@mitmora.com"),
        "{text}"
    );

    let types = export("typescript").await;
    assert!(
        types.contains("export interface GetV1UsersByUserIdResponse200 {"),
        "{types}"
    );
    assert!(
        types.contains("  manager: {\n    id: number;\n  } | null;"),
        "{types}"
    );
    assert!(types.contains("  email?: string;"), "{types}");
    assert!(
        types.contains("export interface PostV1UsersByUserIdPostsRequest {"),
        "{types}"
    );
    let schemas: Value = serde_json::from_str(&export("jsonschema").await).unwrap();
    assert!(schemas["$defs"]["GetV1UsersByUserIdQuery"]["properties"]["verbose"].is_object());

    let inferred = runtime
        .call_plugin_extension(
            &pid,
            "mcpTool",
            "inferOpenapi",
            &json!({"filter": "~m POST"}),
        )
        .await
        .unwrap();
    assert_eq!(inferred["paths"].as_object().unwrap().len(), 1);
}

#[tokio::test]
async fn secret_scanner_masks_findings_in_details_jobs_filters_and_mcp() {
    let plugin_data = tempfile::tempdir().unwrap();
    let runtime = Runtime::build(RuntimeConfig {
        dev_plugin_dirs: vec![official("secret-scanner")],
        plugin_data_dir: Some(plugin_data.path().to_owned()),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let pid: PluginId = "com.mitmora.secret-scanner".parse().unwrap();
    let call = async |category: &str, id: &str, input: Value| {
        runtime
            .call_plugin_extension(&pid, category, id, &input)
            .await
            .unwrap()
    };
    let aws = "AKIAIOSFODNN7EXAMPLE";
    let leaky = flow(&Exchange {
        method: "POST",
        path: "/v1/login?access_token=abcd1234efgh",
        request_headers: &[
            (
                "Authorization",
                "Bearer sk-ant-api03-expected-credential-header-value",
            ),
            ("Content-Type", "application/json"),
        ],
        request_body: r#"{"phone":"13812345678","id":"11010519491231002X","note":"call 12345678901234"}"#,
        response_headers: &[
            ("Set-Cookie", "sessionid=abc; Path=/"),
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Content-Type", "application/json"),
        ],
        response_body: &format!(r#"{{"key":"{aws}","pem":"-----BEGIN RSA PRIVATE KEY-----"}}"#),
    });
    let leaky_id = leaky.id().to_string();
    runtime.store().upsert(leaky);
    let clean = flow(&Exchange {
        method: "GET",
        path: "/v1/ping",
        request_headers: &[],
        request_body: "",
        response_headers: &[],
        response_body: "pong",
    });
    let clean_id = clean.id().to_string();
    runtime.store().upsert(clean);

    let tab = call(
        "uiRender",
        "findings",
        json!({"flowId": leaky_id, "locale": "en"}),
    )
    .await;
    let text = strings(&tab);
    for expected in [
        "AWS access key",
        "Private key",
        "Secret in query string",
        "Phone number",
        "ID card number",
        "Cookie without Secure over HTTPS",
        "Session cookie without HttpOnly",
        "CORS allows any origin with credentials",
        "AKIA…LE (20)",
        "High · 3",
        "sessionid",
    ] {
        assert!(text.iter().any(|t| t == expected), "{expected}: {text:?}");
    }
    // Full values never appear, and the expected Authorization credential is not reported.
    assert!(
        !text
            .iter()
            .any(|t| t.contains(aws) || t.contains("13812345678")),
        "{text:?}"
    );
    assert!(!text.iter().any(|t| t.contains("Anthropic")), "{text:?}");
    let ok = call(
        "uiRender",
        "findings",
        json!({"flowId": clean_id, "locale": "zh-CN"}),
    )
    .await;
    assert_eq!(ok["text"], "这个请求里没有发现敏感信息或安全问题。");

    // The predicate sees only URL and headers.
    let detail = |id: &str| {
        let flow = runtime.store().get(id.parse().unwrap()).unwrap();
        let mitmora_model::Flow::Http(http) = flow.as_ref() else {
            unreachable!()
        };
        json!({
            "type": "http",
            "url": http.request.pretty_url(),
            "request": {"url": http.request.pretty_url(), "headers": http.request.headers.iter().map(|(k, v)| [String::from_utf8_lossy(k).into_owned(), String::from_utf8_lossy(v).into_owned()]).collect::<Vec<_>>()},
            "response": {"statusCode": 200, "headers": http.response.as_ref().unwrap().headers.iter().map(|(k, v)| [String::from_utf8_lossy(k).into_owned(), String::from_utf8_lossy(v).into_owned()]).collect::<Vec<_>>()},
        })
    };
    assert_eq!(
        call(
            "filterPredicate",
            "secret",
            json!({"arg": null, "flow": detail(&leaky_id)})
        )
        .await,
        json!(true)
    );
    assert_eq!(
        call(
            "filterPredicate",
            "secret",
            json!({"arg": "high", "flow": detail(&leaky_id)})
        )
        .await,
        json!(true)
    );
    assert_eq!(
        call(
            "filterPredicate",
            "secret",
            json!({"arg": null, "flow": detail(&clean_id)})
        )
        .await,
        json!(false)
    );

    // A scan job over the selection fills the tool window.
    let started = call(
        "action",
        "scanSelected",
        json!({"flowIds": [leaky_id, clean_id], "locale": "en"}),
    )
    .await;
    let items = started["job"]["items"].as_array().unwrap().clone();
    let mut results = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let step = call(
            "jobStep",
            "scanOne",
            json!({"context": {"flowIds": [], "locale": "en"}, "item": item, "index": index}),
        )
        .await;
        results.push(step["value"].clone());
    }
    let done = call(
        "jobFinish",
        "scanDone",
        json!({"context": {"flowIds": [], "locale": "en"}, "results": results}),
    )
    .await;
    assert!(
        done["notify"]
            .as_str()
            .unwrap()
            .starts_with("Scanned 2 requests:"),
        "{done}"
    );
    let window = strings(
        &call(
            "uiRender",
            "scanner",
            json!({"toolWindowId": "scanner", "flowIds": [], "locale": "en"}),
        )
        .await,
    );
    assert!(window.iter().any(|t| t == "AKIA…LE (20)"), "{window:?}");

    let report = call("mcpTool", "scanSecrets", json!({})).await;
    assert_eq!(report["scanned"], 2);
    assert_eq!(report["flowsWithFindings"], 1);
    assert!(!report.to_string().contains(aws));
}

/// A Fiddler archive: a chunked POST with its response, comment and start time, a CONNECT
/// tunnel (skipped) and a plain-HTTP GET without a response.
const SAZ_FIXTURE: &str = "UEsDBBQAAAAIAABQlF2wQWYMegAAAIMAAAAMAAAAcmF3LzAxX2MudHh0FcmxCsIwEADQ/eD+IXRvYyYhIA4idGvB/EBIo0bNXUhOUcR/l67vzdPJKf0yOknMbf/eGTU6N2szGISRm1jlSxpykszVD4EzwoFJIknvPiWuXR4peElM+taYEFz11M6x9kcKvCS6WBWuT7rHBQFhi/DtfGfND2Gzwh9QSwMEFAAAAAgAAFCUXaMaEZdRAAAAVwAAAAwAAAByYXcvMDFfcy50eHTzCAkJ0DfUM1QwMjBUcC5KTSxJTeHlcs7PK0nNK9ENqSxItVJILCjIyUxOLMnMz9PPKs7PQ8j7pOall2RYKRga8nLxclUr5WcrWZUUlabWAgBQSwMEFAAAAAgAAFCUXb+oRvOiAAAA5AAAAAwAAAByYXcvMDFfbS54bWxVjk0LgkAQhu9B/2GYQ5dYXfcQUa5CRdClQ0r30FUW9gPdNfr5rYpBw1yel3ceJs0/WsFb9E5awzGJKIIwla2laTkOviF7zLP1Ki2EGytQ3C6hhtkSlFKHYzgrKYw/iVaah+gG4TxHRtmOJIwwWib0QMeN6DzbiRDin+eqXq37I7iHBySprNZB7RCeHJveath0g/XHRta1Ev0Mkyn+Vy2YfQFQSwMEFAAAAAgAAFCUXT95CkQzAAAAQwAAAAwAAAByYXcvMDJfYy50eHRz9vfzc3UOUUgsyNTLzSzJzS9K1EvOz7UyMTFW8AgJCdA31DPk5fLILy6xwqaGl4uXCwBQSwMEFAAAAAgAAFCUXeqvYkU7AAAASQAAAAwAAAByYXcvMDNfYy50eHRzdw1RyCgpKbDS189JTU9MrtTLzSzJzS9K1EvOz9UvyMxLV/AICQnQN9Qz5OXyyC8usVLAVMfLxcsFAFBLAwQUAAAACAAAUJRdxxwXPAoAAAAIAAAAEwAAAFtDb250ZW50X1R5cGVzXS54bWyzCaksSC3WtwMAUEsBAhQAFAAAAAgAAFCUXbBBZgx6AAAAgwAAAAwAAAAAAAAAAAAAAIABAAAAAHJhdy8wMV9jLnR4dFBLAQIUABQAAAAIAABQlF2jGhGXUQAAAFcAAAAMAAAAAAAAAAAAAACAAaQAAAByYXcvMDFfcy50eHRQSwECFAAUAAAACAAAUJRdv6hG86IAAADkAAAADAAAAAAAAAAAAAAAgAEfAQAAcmF3LzAxX20ueG1sUEsBAhQAFAAAAAgAAFCUXT95CkQzAAAAQwAAAAwAAAAAAAAAAAAAAIAB6wEAAHJhdy8wMl9jLnR4dFBLAQIUABQAAAAIAABQlF3qr2JFOwAAAEkAAAAMAAAAAAAAAAAAAACAAUgCAAByYXcvMDNfYy50eHRQSwECFAAUAAAACAAAUJRdxxwXPAoAAAAIAAAAEwAAAAAAAAAAAAAAgAGtAgAAW0NvbnRlbnRfVHlwZXNdLnhtbFBLBQYAAAAABgAGAGMBAADoAgAAAAA=";

fn http_flows(runtime: &Runtime) -> Vec<HttpFlow> {
    let mut flows: Vec<HttpFlow> = runtime
        .store()
        .all()
        .iter()
        .filter_map(|flow| match flow.as_ref() {
            Flow::Http(http) => Some(http.clone()),
            _ => None,
        })
        .collect();
    flows.sort_by(|a, b| a.timestamp_created.total_cmp(&b.timestamp_created));
    flows
}

#[tokio::test]
async fn binary_decoder_reads_protobuf_grpc_msgpack_and_cbor() {
    let plugin_data = tempfile::tempdir().unwrap();
    let runtime = Runtime::build(RuntimeConfig {
        dev_plugin_dirs: vec![official("proto-decode")],
        plugin_data_dir: Some(plugin_data.path().to_owned()),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let pid: PluginId = "com.mitmora.proto-decode".parse().unwrap();
    let decode = async |codec: &str, content_type: &str, bytes: &[u8]| {
        let input = json!({
            "contentEncoding": null,
            "contentType": content_type,
            "bodyBase64": base64::engine::general_purpose::STANDARD.encode(bytes),
            "bodyText": null,
            "size": bytes.len(),
        });
        let out = runtime
            .call_plugin_extension(&pid, "bodyCodec", codec, &input)
            .await
            .unwrap();
        serde_json::from_str::<Value>(out.as_str().unwrap()).unwrap()
    };
    // {1: 150, 2: "testing", 3: {1: "Ada", 3: "a@x.io"}, 4: [1, 2]}
    let mut message = vec![0x08, 0x96, 0x01, 0x12, 0x07];
    message.extend_from_slice(b"testing");
    message.extend_from_slice(&[0x1a, 0x0d, 0x0a, 0x03]);
    message.extend_from_slice(b"Ada");
    message.extend_from_slice(&[0x1a, 0x06]);
    message.extend_from_slice(b"a@x.io");
    message.extend_from_slice(&[0x20, 0x01, 0x20, 0x02]);
    assert_eq!(
        decode("protobuf", "application/x-protobuf", &message).await,
        json!({"1": 150, "2": "testing", "3": {"1": "Ada", "3": "a@x.io"}, "4": [1, 2]})
    );

    // Field names apply by number path.
    let saved = runtime
        .call_plugin_extension(
            &pid,
            "action",
            "saveNames",
            &json!({"flowIds": [], "locale": "en", "values": {"names": "1 = id\n3 = user\n3.1 = name"}}),
        )
        .await
        .unwrap();
    assert_eq!(saved["notify"], "Saved 3 field names");
    let refused = runtime
        .call_plugin_extension(
            &pid,
            "action",
            "saveNames",
            &json!({"flowIds": [], "locale": "zh-CN", "values": {"names": "oops"}}),
        )
        .await
        .unwrap();
    assert_eq!(refused["notify"], "未保存：无法识别这一行「oops」");

    // gRPC-Web: a message frame and a trailers frame.
    let trailers = b"grpc-status:0\r\ngrpc-message:OK\r\n";
    let mut frames = vec![0x00, 0, 0, 0, u8::try_from(message.len()).unwrap()];
    frames.extend_from_slice(&message);
    frames.extend_from_slice(&[0x80, 0, 0, 0, u8::try_from(trailers.len()).unwrap()]);
    frames.extend_from_slice(trailers);
    let grpc = decode("protobuf", "application/grpc-web+proto", &frames).await;
    assert_eq!(grpc["messages"][0]["id"], 150);
    assert_eq!(
        grpc["messages"][0]["user"],
        json!({"name": "Ada", "3": "a@x.io"})
    );
    assert_eq!(grpc["trailers"]["grpc-status"], "0");
    let text_frames = base64::engine::general_purpose::STANDARD.encode(&frames);
    let grpc_text = decode(
        "protobuf",
        "application/grpc-web-text",
        text_frames.as_bytes(),
    )
    .await;
    assert_eq!(grpc_text["messages"][0]["2"], "testing");

    let msgpack = [
        0x83, 0xa1, 0x61, 0x01, 0xa1, 0x62, 0x92, 0xc3, 0xc0, 0xa1, 0x63, 0xa2, 0x68, 0x69,
    ];
    assert_eq!(
        decode("msgpack", "application/msgpack", &msgpack).await,
        json!({"a": 1, "b": [true, null], "c": "hi"})
    );
    let cbor = [0xa2, 0x61, 0x61, 0x01, 0x61, 0x62, 0x82, 0xf5, 0xf6];
    assert_eq!(
        decode("cbor", "application/cbor", &cbor).await,
        json!({"a": 1, "b": [true, null]})
    );

    // Bytes that are not the declared format are left alone.
    let garbage = runtime
        .call_plugin_extension(
            &pid,
            "bodyCodec",
            "msgpack",
            &json!({"contentEncoding": null, "contentType": "application/msgpack", "bodyBase64": "wQ==", "bodyText": null, "size": 1}),
        )
        .await
        .unwrap();
    assert!(garbage.is_null(), "{garbage}");
}

#[tokio::test]
async fn importers_open_fiddler_charles_postman_insomnia_and_http_files() {
    let plugin_data = tempfile::tempdir().unwrap();
    let runtime = Runtime::build(RuntimeConfig {
        dev_plugin_dirs: vec![official("importers")],
        plugin_data_dir: Some(plugin_data.path().to_owned()),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let pid: PluginId = "com.mitmora.importers".parse().unwrap();
    let import = async |importer: &str, name: &str, bytes: &[u8]| {
        runtime.store().clear();
        let summary = runtime
            .import_bytes_with_plugin(&pid, importer, name, bytes)
            .await
            .unwrap();
        (summary.imported, http_flows(&runtime))
    };
    let body = |message: &Body| message.to_bytes();

    let saz = base64::engine::general_purpose::STANDARD
        .decode(SAZ_FIXTURE)
        .unwrap();
    let (imported, flows) = import("saz", "capture.saz", &saz).await;
    assert_eq!(imported, 2, "the CONNECT tunnel is skipped");
    let post = flows
        .iter()
        .find(|f| f.request.method_str() == "POST")
        .unwrap();
    assert_eq!(
        post.request.pretty_url(),
        "https://api.mitmora.com/v1/items?x=1"
    );
    assert_eq!(
        &body(&post.request.body)[..],
        br#"{"a":1}"#,
        "chunked body is decoded"
    );
    assert!(post.request.headers.get_str("transfer-encoding").is_none());
    let response = post.response.as_ref().unwrap();
    assert_eq!(response.status_code, 201);
    assert_eq!(&body(&response.body)[..], br#"{"ok":true}"#);
    assert_eq!(post.comment, r#"from "fiddler""#);
    assert!(
        (post.timestamp_created - 1_797_760_800.0).abs() < 1.0,
        "{}",
        post.timestamp_created
    );
    let get = flows
        .iter()
        .find(|f| f.request.method_str() == "GET")
        .unwrap();
    assert_eq!(get.request.pretty_url(), "http://legacy.mitmora.com/ping");
    assert!(get.response.is_none());

    let charles = json!([{
        "status": "COMPLETE", "method": "PUT", "scheme": "https", "host": "api.mitmora.com",
        "actualPort": 8443, "path": "/v2/user", "query": "a=1", "startTime": "2026-12-20T10:00:00.000Z",
        "request": {"header": {"headers": [{"name": "Content-Type", "value": "application/json"}]}, "body": {"text": "{\"n\":1}"}},
        "response": {"status": 200, "header": {"headers": [{"name": "Content-Type", "value": "application/octet-stream"}]}, "body": {"encoded": "AAEC"}}
    }]);
    let (imported, flows) = import("chlsj", "session.chlsj", charles.to_string().as_bytes()).await;
    assert_eq!(imported, 1);
    assert_eq!(
        flows[0].request.pretty_url(),
        "https://api.mitmora.com:8443/v2/user?a=1"
    );
    assert_eq!(
        &body(&flows[0].response.as_ref().unwrap().body)[..],
        &[0, 1, 2]
    );

    let postman = json!({
        "info": {"name": "Demo", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "variable": [{"key": "base", "value": "https://api.mitmora.com"}],
        "item": [{"name": "Users", "item": [{
            "name": "Create user",
            "request": {"method": "POST", "header": [{"key": "X-Off", "value": "1", "disabled": true}],
                "url": {"raw": "{{base}}/users"},
                "body": {"mode": "urlencoded", "urlencoded": [{"key": "name", "value": "Ada Lovelace"}]}},
            "response": [{"name": "ok", "code": 201, "status": "Created", "header": [], "body": "{\"id\":1}"}]
        }]}]
    });
    let (imported, flows) = import("collection", "demo.json", postman.to_string().as_bytes()).await;
    assert_eq!(imported, 1);
    let created = &flows[0];
    assert_eq!(
        created.request.pretty_url(),
        "https://api.mitmora.com/users"
    );
    assert_eq!(&body(&created.request.body)[..], b"name=Ada%20Lovelace");
    assert_eq!(
        created.request.headers.get_str("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    assert!(created.request.headers.get_str("x-off").is_none());
    assert_eq!(created.response.as_ref().unwrap().status_code, 201);
    assert_eq!(created.comment, "Users / Create user");

    let insomnia = json!({
        "_type": "export", "__export_format": 4,
        "resources": [
            {"_id": "env", "_type": "environment", "data": {"host": "api.mitmora.com"}},
            {"_id": "fld", "_type": "request_group", "parentId": "wrk", "name": "Orders"},
            {"_id": "req", "_type": "request", "parentId": "fld", "name": "List", "method": "GET",
             "url": "https://{{ _.host }}/orders", "headers": [{"name": "Accept", "value": "application/json"}], "body": {}}
        ]
    });
    let (imported, flows) = import(
        "collection",
        "insomnia.json",
        insomnia.to_string().as_bytes(),
    )
    .await;
    assert_eq!(imported, 1);
    assert_eq!(
        flows[0].request.pretty_url(),
        "https://api.mitmora.com/orders"
    );
    assert_eq!(flows[0].comment, "Orders / List");

    let http = "@host = api.mitmora.com\n\n### List\nGET https://{{host}}/items HTTP/1.1\nAccept: */*\n\n### Create\n# comment\nPOST https://{{host}}/items\nContent-Type: application/json\n\n{\"name\": \"x\"}\n";
    let (imported, flows) = import("http", "api.http", http.as_bytes()).await;
    assert_eq!(imported, 2);
    let create = flows
        .iter()
        .find(|f| f.request.method_str() == "POST")
        .unwrap();
    assert_eq!(create.request.pretty_url(), "https://api.mitmora.com/items");
    assert_eq!(&body(&create.request.body)[..], br#"{"name": "x"}"#);
}

#[tokio::test]
async fn rpc_inspector_labels_mcp_calls_and_explains_llm_usage() {
    let plugin_data = tempfile::tempdir().unwrap();
    let runtime = Runtime::build(RuntimeConfig {
        dev_plugin_dirs: vec![official("rpc-inspector")],
        plugin_data_dir: Some(plugin_data.path().to_owned()),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let pid: PluginId = "com.mitmora.rpc-inspector".parse().unwrap();
    let call = async |category: &str, id: &str, input: Value| {
        runtime
            .call_plugin_extension(&pid, category, id, &input)
            .await
            .unwrap()
    };
    let add = |flow: Flow| {
        let id = flow.id().to_string();
        runtime.store().upsert(flow);
        id
    };
    let tool_call = add(flow(&Exchange {
        method: "POST",
        path: "/mcp",
        request_headers: &[
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", "s-1"),
        ],
        request_body: r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"search","arguments":{"q":"rust"}}}"#,
        response_headers: &[("Content-Type", "text/event-stream")],
        response_body: "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"3 results\"}],\"isError\":false}}\n\n",
    }));
    let list = add(flow(&Exchange {
        method: "POST",
        path: "/mcp",
        request_headers: &[("Content-Type", "application/json")],
        request_body: r#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","method":"notifications/initialized"}]"#,
        response_headers: &[("Content-Type", "application/json")],
        response_body: r#"[{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search","description":"Search docs"}]}}]"#,
    }));
    let llm = add(flow(&Exchange {
        method: "POST",
        path: "/chat/completions",
        request_headers: &[("Content-Type", "application/json")],
        request_body: r#"{"model":"deepseek-reasoner","messages":[{"role":"user","content":"hi"}],"stream":false}"#,
        response_headers: &[("Content-Type", "application/json")],
        response_body: r#"{"choices":[{"message":{"content":"Hello!","reasoning_content":"The user greets."},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":30,"completion_tokens_details":{"reasoning_tokens":20}}}"#,
    }));
    let plain = add(flow(&Exchange {
        method: "GET",
        path: "/health",
        request_headers: &[],
        request_body: "",
        response_headers: &[],
        response_body: "ok",
    }));

    let column = call(
        "flowColumn",
        "rpc",
        json!({"flowIds": [tool_call, list, llm, plain], "locale": "en"}),
    )
    .await;
    assert_eq!(
        column,
        json!([
            "tools/call · search",
            "batch ×2",
            "deepseek-reasoner · OpenAI Chat",
            null
        ])
    );

    let tab = strings(
        &call(
            "uiRender",
            "rpc",
            json!({"flowId": tool_call, "locale": "en"}),
        )
        .await,
    );
    for expected in ["s-1", "tools/call · search", "search", "3 results"] {
        assert!(tab.iter().any(|t| t == expected), "{expected}: {tab:?}");
    }
    let tab = strings(
        &call(
            "uiRender",
            "rpc",
            json!({"flowId": list, "locale": "zh-CN"}),
        )
        .await,
    );
    for expected in [
        "批量请求 · 2",
        "工具 · 1",
        "Search docs",
        "通知（不需要响应）",
    ] {
        assert!(tab.iter().any(|t| t == expected), "{expected}: {tab:?}");
    }
    let tab = strings(&call("uiRender", "rpc", json!({"flowId": llm, "locale": "en"})).await);
    for expected in [
        "deepseek-reasoner",
        "Reasoning",
        "20",
        "42",
        "The user greets.",
        "Hello!",
        "stop",
    ] {
        assert!(tab.iter().any(|t| t == expected), "{expected}: {tab:?}");
    }
    let none = call("uiRender", "rpc", json!({"flowId": plain, "locale": "en"})).await;
    assert_eq!(none["text"], "Not a JSON-RPC or LLM API request.");

    let session = json!({"request": {"headers": [["Mcp-Session-Id", "s-1"]]}});
    assert_eq!(
        call(
            "filterPredicate",
            "mcp",
            json!({"arg": null, "flow": session})
        )
        .await,
        json!(true)
    );
    assert_eq!(
        call(
            "filterPredicate",
            "mcp",
            json!({"arg": null, "flow": {"request": {"headers": []}}})
        )
        .await,
        json!(false)
    );
}

/// Sets when a flow started, how long its response took and its status code.
fn timed(mut flow: Flow, started: f64, seconds: f64, status: u16) -> Flow {
    if let Flow::Http(http) = &mut flow {
        http.timestamp_created = started;
        http.request.timestamp_start = Some(started);
        if let Some(response) = http.response.as_mut() {
            response.status_code = status;
            response.timestamp_end = Some(started + seconds);
        }
    }
    flow
}

fn get(path: &str) -> Flow {
    flow(&Exchange {
        method: "GET",
        path,
        request_headers: &[],
        request_body: "",
        response_headers: &[("Content-Type", "application/json")],
        response_body: "{}",
    })
}

#[tokio::test]
async fn every_new_official_plugin_loads() {
    let names = [
        "mock-lab",
        "openapi",
        "secret-scanner",
        "proto-decode",
        "importers",
        "rpc-inspector",
        "endpoint-profiler",
        "auth-tracer",
        "alert-notifier",
        "ai-prompts",
        "themes",
        "locale-ja",
        "locale-ko",
        "locale-zh-tw",
        "code-export",
        "cors-unblock",
    ];
    let plugin_data = tempfile::tempdir().unwrap();
    let runtime = Runtime::build(RuntimeConfig {
        dev_plugin_dirs: names.iter().map(|name| official(name)).collect(),
        plugin_data_dir: Some(plugin_data.path().to_owned()),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let plugins = runtime.plugins();
    for name in names {
        let plugin = plugins
            .iter()
            .find(|p| p.root_dir.as_deref().is_some_and(|d| d.ends_with(name)))
            .unwrap_or_else(|| panic!("{name} not loaded"));
        assert_eq!(
            plugin.status,
            PluginStatus::Loaded,
            "{name}: {:?}",
            plugin.warnings
        );
        assert!(plugin.warnings.is_empty(), "{name}: {:?}", plugin.warnings);
    }
}

#[tokio::test]
async fn endpoint_profiler_groups_endpoints_and_finds_bursts() {
    let plugin_data = tempfile::tempdir().unwrap();
    let runtime = Runtime::build(RuntimeConfig {
        dev_plugin_dirs: vec![official("endpoint-profiler")],
        plugin_data_dir: Some(plugin_data.path().to_owned()),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let pid: PluginId = "com.mitmora.endpoint-profiler".parse().unwrap();
    for (index, (path, seconds, status)) in [
        ("/v1/users/1", 0.1, 200),
        ("/v1/users/2", 0.2, 200),
        ("/v1/users/3", 0.3, 200),
        ("/v1/users/4", 2.0, 500),
    ]
    .into_iter()
    .enumerate()
    {
        runtime.store().upsert(timed(
            get(path),
            100.0 + index as f64 * 10.0,
            seconds,
            status,
        ));
    }
    for offset in [0.0, 0.2, 0.4] {
        runtime
            .store()
            .upsert(timed(get("/v1/config"), 200.0 + offset, 0.05, 200));
    }

    let stats = runtime
        .call_plugin_extension(&pid, "mcpTool", "endpointStats", &json!({}))
        .await
        .unwrap();
    assert_eq!(stats["requests"], 7);
    let users = stats["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["path"] == "/v1/users/{id}")
        .unwrap();
    assert_eq!(users["count"], 4);
    assert_eq!(users["errors"], 1);
    assert!(
        (users["p50Ms"].as_f64().unwrap() - 200.0).abs() < 1.0,
        "{users}"
    );
    assert!(
        (users["maxMs"].as_f64().unwrap() - 2000.0).abs() < 1.0,
        "{users}"
    );
    assert_eq!(stats["repeatedRequests"][0]["count"], 3);
    assert_eq!(
        stats["repeatedRequests"][0]["url"],
        "https://api.mitmora.com/v1/config"
    );

    let page = strings(
        &runtime
            .call_plugin_extension(
                &pid,
                "uiRender",
                "profiler",
                &json!({"toolWindowId": "profiler", "flowIds": [], "locale": "zh-CN"}),
            )
            .await
            .unwrap(),
    );
    for expected in [
        "GET api.mitmora.com/v1/users/{id}",
        "1 (25%)",
        "2.00 s",
        "重复请求（可能是 N+1） · 1",
    ] {
        assert!(page.iter().any(|t| t == expected), "{expected}: {page:?}");
    }
    // Each row opens a filter for its endpoint.
    let filter = runtime
        .call_plugin_extension(
            &pid,
            "action",
            "showEndpoint",
            &json!({"flowIds": [], "locale": "en", "values": {"row": "~m GET & ~u ^https?://api\\.mitmora\\.com(:\\d+)?/v1/users/[^/]+(\\?|$)"}}),
        )
        .await
        .unwrap();
    assert_eq!(filter["navigate"]["type"], "filter");
}

#[tokio::test]
async fn auth_tracer_lines_up_oauth_saml_and_cookie_steps() {
    let plugin_data = tempfile::tempdir().unwrap();
    let runtime = Runtime::build(RuntimeConfig {
        dev_plugin_dirs: vec![official("auth-tracer")],
        plugin_data_dir: Some(plugin_data.path().to_owned()),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let pid: PluginId = "com.mitmora.auth-tracer".parse().unwrap();
    let access = jwt(&json!({"sub": "user-42", "exp": 4_102_444_800_u64}));
    let token_body = json!({"access_token": access, "expires_in": 3600, "refresh_token": "r-1", "id_token": jwt(&json!({"sub": "user-42", "iss": "https://id.mitmora.com"}))}).to_string();
    let bearer = format!("Bearer {access}");
    let saml = base64::engine::general_purpose::STANDARD.encode(
        r#"<samlp:Response><saml:Issuer>https://idp.mitmora.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion><saml:Subject><saml:NameID>ada@mitmora.com</saml:NameID></saml:Subject><saml:Conditions NotOnOrAfter="2026-12-20T11:00:00Z"/></saml:Assertion></samlp:Response>"#,
    );
    let saml_form = format!(
        "SAMLResponse={}",
        saml.replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D")
    );
    let steps = [
        (
            Exchange {
                method: "GET",
                path: "/oauth/authorize?response_type=code&client_id=web&state=s1&code_challenge=abc&code_challenge_method=S256",
                request_headers: &[],
                request_body: "",
                response_headers: &[(
                    "Location",
                    "https://app.mitmora.com/callback?code=CODE-123456789&state=s1",
                )],
                response_body: "",
            },
            302,
        ),
        (
            Exchange {
                method: "POST",
                path: "/oauth/token",
                request_headers: &[("Content-Type", "application/x-www-form-urlencoded")],
                request_body: "grant_type=authorization_code&code=CODE-123456789&code_verifier=v",
                response_headers: &[
                    ("Content-Type", "application/json"),
                    ("Set-Cookie", "session=abc; Path=/; Secure"),
                ],
                response_body: &token_body,
            },
            200,
        ),
        (
            Exchange {
                method: "GET",
                path: "/api/me",
                request_headers: &[("Authorization", &bearer)],
                request_body: "",
                response_headers: &[],
                response_body: "{}",
            },
            200,
        ),
        (
            Exchange {
                method: "GET",
                path: "/oauth/authorize?response_type=token&client_id=legacy",
                request_headers: &[],
                request_body: "",
                response_headers: &[],
                response_body: "",
            },
            200,
        ),
        (
            Exchange {
                method: "POST",
                path: "/saml/acs",
                request_headers: &[("Content-Type", "application/x-www-form-urlencoded")],
                request_body: &saml_form,
                response_headers: &[],
                response_body: "",
            },
            200,
        ),
        (
            Exchange {
                method: "GET",
                path: "/api/admin",
                request_headers: &[],
                request_body: "",
                response_headers: &[("WWW-Authenticate", "Bearer error=\"invalid_token\"")],
                response_body: "",
            },
            401,
        ),
    ];
    for (index, (exchange, status)) in steps.iter().enumerate() {
        runtime
            .store()
            .upsert(timed(flow(exchange), 1000.0 + index as f64, 0.05, *status));
    }
    let page = strings(
        &runtime
            .call_plugin_extension(
                &pid,
                "uiRender",
                "auth",
                &json!({"toolWindowId": "auth", "flowIds": [], "locale": "en"}),
            )
            .await
            .unwrap(),
    );
    let has = |needle: &str| page.iter().any(|t| t.contains(needle));
    for expected in [
        "Authorize",
        "PKCE S256",
        "Callback",
        "code=CODE-1…6789",
        "state=s1",
        "Token",
        "grant_type=authorization_code",
        "code_verifier ✓",
        "refresh_token ✓",
        "id_token: sub=user-42",
        "New bearer token",
        "Session cookie set",
        "SAML response",
        "NameID=ada@mitmora.com",
        "Status=Success",
        "Challenge",
        "invalid_token",
        "Implicit flow returns tokens in the URL",
        "Session cookie session is missing Secure or HttpOnly.",
    ] {
        assert!(has(expected), "{expected}: {page:?}");
    }
    assert!(!has(&access), "tokens are masked");
}

#[tokio::test]
async fn traffic_alerts_mark_failures_once_and_explain_webhook_errors() {
    let plugin_data = tempfile::tempdir().unwrap();
    let runtime = Runtime::build(RuntimeConfig {
        dev_plugin_dirs: vec![official("alert-notifier")],
        plugin_data_dir: Some(plugin_data.path().to_owned()),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let pid: PluginId = "com.mitmora.alert-notifier".parse().unwrap();
    let call = async |category: &str, id: &str, input: Value| {
        runtime
            .call_plugin_extension(&pid, category, id, &input)
            .await
            .unwrap()
    };
    let saved = call(
        "action",
        "saveRules",
        json!({"flowIds": [], "locale": "zh-CN", "values": {
            "enabled": true, "hosts": "*.mitmora.com", "serverErrors": true, "clientErrors": false,
            "failures": true, "slowMs": 1000, "keyword": "panic", "notify": true, "mark": true,
            "webhook": "", "secret": "",
        }}),
    )
    .await;
    assert_eq!(saved["notify"], "已保存告警规则");
    let add = |flow: Flow| {
        let id = flow.id();
        runtime.store().upsert(flow);
        id
    };
    let failing = add(timed(get("/v1/orders"), 10.0, 0.1, 503));
    let slow = add(timed(get("/v1/report"), 11.0, 2.5, 200));
    let keyword = add(timed(
        flow(&Exchange {
            method: "GET",
            path: "/v1/logs",
            request_headers: &[],
            request_body: "",
            response_headers: &[],
            response_body: "thread main panic: oops",
        }),
        12.0,
        0.1,
        200,
    ));
    let fine = add(timed(get("/v1/ok"), 13.0, 0.1, 200));
    for id in [failing, slow, keyword, fine, failing] {
        call(
            "listener",
            "flow.updated",
            json!({"topic": "flow.updated", "flowId": id.to_string()}),
        )
        .await;
    }
    let mark = |id| match runtime.store().get(id).unwrap().as_ref() {
        Flow::Http(http) => http.marked.clone(),
        _ => unreachable!(),
    };
    assert_eq!(mark(failing), "🔔");
    assert_eq!(mark(slow), "🔔");
    assert_eq!(mark(keyword), "🔔");
    assert_eq!(mark(fine), "");

    let page = strings(
        &call(
            "uiRender",
            "alerts",
            json!({"toolWindowId": "alerts", "flowIds": [], "locale": "zh-CN"}),
        )
        .await,
    );
    for expected in [
        "共 3 条告警",
        "HTTP 503",
        "耗时 2500 ms",
        "包含「panic」",
        "把 3 条新告警发送到 Webhook",
    ] {
        assert!(page.iter().any(|t| t == expected), "{expected}: {page:?}");
    }
    let no_webhook = call(
        "action",
        "sendDigest",
        json!({"flowIds": [], "locale": "en"}),
    )
    .await;
    assert_eq!(
        no_webhook["notify"],
        "Set a webhook URL in Settings → Alert rules first."
    );
    call("action", "saveRules", json!({"flowIds": [], "locale": "en", "values": {
        "enabled": true, "hosts": "", "serverErrors": true, "failures": true, "slowMs": 0,
        "notify": false, "mark": false, "webhook": "https://open.feishu.cn/open-apis/bot/v2/hook/x", "secret": "s",
    }})).await;
    let refused = call(
        "action",
        "sendDigest",
        json!({"flowIds": [], "locale": "en"}),
    )
    .await;
    assert_eq!(
        refused["notify"],
        "Webhook not delivered: the host is not authorized; add it under this plugin's Authorized outbound hosts"
    );
}

#[tokio::test]
async fn ai_prompts_build_masked_triage_prompts_and_resources() {
    let plugin_data = tempfile::tempdir().unwrap();
    let runtime = Runtime::build(RuntimeConfig {
        dev_plugin_dirs: vec![official("ai-prompts")],
        plugin_data_dir: Some(plugin_data.path().to_owned()),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let pid: PluginId = "com.mitmora.ai-prompts".parse().unwrap();
    let call = async |category: &str, id: &str, input: Value| {
        runtime
            .call_plugin_extension(&pid, category, id, &input)
            .await
            .unwrap()
    };
    let secret = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlLXZhbHVl";
    let ok = timed(
        flow(&Exchange {
            method: "POST",
            path: "/v1/orders/1",
            request_headers: &[("Authorization", secret)],
            request_body: r#"{"qty":1}"#,
            response_headers: &[],
            response_body: r#"{"id":1}"#,
        }),
        10.0,
        0.1,
        200,
    );
    let ok_id = ok.id().to_string();
    runtime.store().upsert(ok);
    let bad = timed(
        flow(&Exchange {
            method: "POST",
            path: "/v1/orders/2?access_token=abc123",
            request_headers: &[("Authorization", secret)],
            request_body: r#"{"qty":-1}"#,
            response_headers: &[],
            response_body: r#"{"error":"qty must be positive"}"#,
        }),
        11.0,
        0.2,
        422,
    );
    let bad_id = bad.id().to_string();
    runtime.store().upsert(bad);

    let triage = call("mcpPrompt", "triageErrors", json!({})).await;
    let text = triage["messages"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("qty must be positive") && text.contains(&bad_id),
        "{text}"
    );
    assert!(text.contains("access_token=[REDACTED]"), "{text}");
    assert!(
        !text.contains("c2lnbmF0dXJlLXZhbHVl") && !text.contains("abc123"),
        "{text}"
    );

    let compare = call("mcpPrompt", "compareFailure", json!({})).await;
    let text = compare["messages"][0]["text"].as_str().unwrap();
    assert!(
        compare["description"]
            .as_str()
            .unwrap()
            .contains("POST api.mitmora.com/v1/orders/{id}")
    );
    assert!(text.contains(&ok_id) && text.contains(&bad_id), "{text}");

    let summary = call(
        "mcpResource",
        "summary",
        json!({"uri": "mitmora://traffic/summary"}),
    )
    .await;
    assert!(
        summary["text"]
            .as_str()
            .unwrap()
            .contains("- api.mitmora.com: 2"),
        "{summary}"
    );
    let errors = call(
        "mcpResource",
        "errors",
        json!({"uri": "mitmora://traffic/errors"}),
    )
    .await;
    let errors: Value = serde_json::from_str(errors["text"].as_str().unwrap()).unwrap();
    assert_eq!(errors["count"], 1);
    for prompt in ["securityReview", "slowEndpoints", "summarizeSession"] {
        let built = call("mcpPrompt", prompt, json!({})).await;
        assert!(
            built["messages"][0]["text"].as_str().unwrap().len() > 100,
            "{prompt}: {built}"
        );
    }
}

/// Bodies whose secrets have to go, whatever their format, with the secrets in them.
const LOGINS: [(&str, &str, &[&str]); 12] = [
    (
        "multipart/form-data; boundary=x",
        "--x\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nmp-secret\r\n\
         --x\r\nContent-Disposition: form-data; name=\"meta\"\r\nContent-Type: application/json\r\n\r\n\
         {\"token\":\"part-secret\"}\r\n\
         --x\r\nContent-Disposition: form-data; name=\"kept\"\r\n\r\nplain\r\n--x--",
        &["mp-secret", "part-secret"],
    ),
    (
        "application/x-ndjson",
        "{\"password\":\"nd-secret\",\"kept\":1}\n{\"session\":{\"id\":\"obj-secret\"}}\n",
        &["nd-secret", "obj-secret"],
    ),
    (
        "text/event-stream",
        "event: login\ndata: {\"access_token\":\"sse-secret\",\"kept\":true}\n\n",
        &["sse-secret"],
    ),
    (
        "application/json",
        "{\"kept\":1,\"client_secret\":\"cut-secret\",\"otp\":987654,\"list\":[{\"a\"",
        &["cut-secret", "987654"],
    ),
    (
        "application/json",
        r#"{"kept":"{\"password\":\"inner-secret\"}","next":"https://u:url-secret@a.test/?token=t-secret&page=2"}"#,
        &["inner-secret", "url-secret", "t-secret"],
    ),
    // As written by encoders that escape slashes or ampersands.
    (
        "application/json",
        r#"{"kept":"https:\/\/bob:slash-secret@a.test\/","next":"\/?a=1\u0026token=amp-secret\u0026b=2"}"#,
        &["slash-secret", "amp-secret"],
    ),
    (
        "application/json",
        r#"{"log":"{\"password\":\"cut-log-secret","kept":1}"#,
        &["cut-log-secret"],
    ),
    (
        "application/json",
        "{\n  \"kept\": \"a \\\"quoted\\\" word\",\n  \"tokens\": [\n    \"list-secret\",\n    {\"a\": \"]\"}\n  ]\n}",
        &["list-secret"],
    ),
    (
        "application/json",
        r#"{"kept":null,"log":"{\"inner\":\"{\\\"password\\\":\\\"deep \\\\\\\"secret\\\"}\"}"}"#,
        &["deep", "secret"],
    ),
    (
        "application/x-www-form-urlencoded",
        "password=first-secret&kept=1&client_secret=form-secret",
        &["first-secret", "form-secret"],
    ),
    ("", "passwd=untyped-secret&kept=1", &["untyped-secret"]),
    (
        "text/plain",
        "kept: key sk-abcdefghijklmnopqrst0123 in a log",
        &["sk-abcdefghijklmnopqrst0123"],
    ),
];

#[tokio::test]
async fn redacted_exports_mask_secrets_in_every_body_format() {
    let fixture = Fixture::new("redact-export");
    let entries: Vec<Value> = LOGINS
        .iter()
        .map(|(mime, body, _)| {
            json!({
                "request": {"method": "POST", "url": "https://bob:user-secret@a.test/?code=code-secret&page=2",
                    "headers": [{"name": "X-Access-Token", "value": "header-secret"}],
                    "queryString": [{"name": "code", "value": "code-secret"}],
                    "postData": {"mimeType": mime, "text": body}},
                "response": {"status": 302,
                    "headers": [{"name": "Location", "value": "https://bob:location-secret@b.test/cb#id_token=hash-secret&kept=1"}],
                    "redirectURL": "https://bob:location-secret@b.test/",
                    "content": {"mimeType": mime, "text": body}},
                "comment": "comment-secret",
                "_webSocketMessages": [{"type": "send", "opcode": 1, "data": "ws-secret"}],
            })
        })
        .collect();
    let har = json!({"log": {"version": "1.2", "entries": entries}}).to_string();
    let redacted = fixture
        .call("mcpTool", "redactHar", json!({ "har": har }))
        .await;
    for (entry, (mime, body, secrets)) in redacted["har"]["log"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .zip(LOGINS)
    {
        for text in [
            &entry["request"]["postData"]["text"],
            &entry["response"]["content"]["text"],
        ] {
            let text = text.as_str().unwrap();
            assert!(
                secrets.iter().all(|secret| !text.contains(secret)),
                "{text}"
            );
            assert!(text.contains("kept"), "{mime}: {body} became {text}");
            if serde_json::from_str::<Value>(body).is_ok() {
                assert!(serde_json::from_str::<Value>(text).is_ok(), "{text}");
            }
        }
        let entry = entry.to_string();
        for secret in [
            "user", "code", "header", "location", "hash", "comment", "ws",
        ] {
            assert!(!entry.contains(&format!("{secret}-secret")), "{entry}");
        }
        assert!(
            entry.contains("page=2") && entry.contains("b.test/cb"),
            "{entry}"
        );
    }
}

/// A script that runs out of memory is ended and its export fails, so large bodies have to be
/// redacted in little memory or left out.
#[tokio::test]
async fn large_bodies_are_redacted_or_left_out_but_never_shared_as_they_are() {
    let fixture = Fixture::new("redact-export");
    let row = r#"{"id":12345,"name":"some user","token":"row-secret"},"#;
    let rows = |bytes: usize| row.repeat(bytes / row.len());
    for (mime, body, kept) in [
        ("application/json", format!("[{}1]", rows(1_500_000)), true),
        ("application/json", format!("[{}", rows(1_500_000)), true),
        ("text/plain", "a".repeat(1_500_000), true),
        (
            "text/plain",
            format!("token=row-secret&a={}", "a".repeat(1_500_000)),
            true,
        ),
        ("application/json", format!("[{}1]", rows(2_500_000)), false),
    ] {
        let har = json!({"log": {"entries": [{
            "request": {"method": "GET", "url": "https://a.test/", "headers": []},
            "response": {"headers": [], "content": {"mimeType": mime, "text": body}},
        }]}});
        let redacted = fixture
            .call("mcpTool", "redactHar", json!({ "har": har.to_string() }))
            .await;
        let content = &redacted["har"]["log"]["entries"][0]["response"]["content"];
        let text = content["text"].as_str().unwrap();
        assert!(!text.contains("row-secret"), "{mime}, {} bytes", body.len());
        assert_eq!(text.is_empty(), !kept, "{mime}, {} bytes", body.len());
        assert_eq!(content["comment"].is_string(), !kept);
    }
}

#[tokio::test]
async fn ai_prompts_mask_secrets_in_every_body_format() {
    for (mime, body, secrets) in LOGINS {
        let fixture = Fixture::new("ai-prompts");
        fixture.add(timed(
            flow(&Exchange {
                method: "POST",
                path: "/login",
                request_headers: &[("Content-Type", mime), ("X-Access-Token", "header-secret")],
                request_body: body,
                response_headers: &[("Content-Type", mime)],
                response_body: body,
            }),
            10.0,
            0.1,
            401,
        ));
        let prompt = fixture.call("mcpPrompt", "triageErrors", json!({})).await;
        let text = prompt["messages"][0]["text"].as_str().unwrap();
        assert!(
            secrets.iter().all(|secret| !text.contains(secret)),
            "{text}"
        );
        assert!(
            !text.contains("header-secret") && text.contains("kept"),
            "{text}"
        );
    }
}

/// Plugins are installed one by one and cannot share code, so this part exists twice.
#[test]
fn redaction_is_the_same_in_both_plugins_that_have_it() {
    let redaction = |plugin: &str| {
        let script = std::fs::read_to_string(official(plugin).join("main.js")).unwrap();
        let (_, rest) = script.split_once("// --- Redaction ---").unwrap();
        let (code, _) = rest.split_once("// --- End of redaction ---").unwrap();
        code.to_owned()
    };
    assert_eq!(redaction("redact-export"), redaction("ai-prompts"));
}

#[tokio::test]
async fn generated_commands_cannot_be_broken_out_of() {
    let fixture = Fixture::new("code-export");
    let attack = flow(&Exchange {
        method: "GET;INJECTED;",
        path: "/",
        request_headers: &[("X-File", "@/etc/passwd")],
        request_body: "x\u{2019}; Remove-Item INJECTED; \u{2018}y '\u{201a}\u{201b}",
        response_headers: &[],
        response_body: "",
    });
    let id = attack.id();
    fixture.add(attack);
    let generated = async |generator: &str| {
        fixture
            .runtime
            .generate_code_with_plugin(id, &fixture.plugin, generator)
            .await
            .unwrap()
    };
    let powershell = generated("powershell").await;
    // PowerShell takes curly quotes for straight ones; doubled they stand for themselves.
    assert!(
        powershell.contains(
            "$body = 'x\u{2019}\u{2019}; Remove-Item INJECTED; \u{2018}\u{2018}y ''\u{201a}\u{201a}\u{201b}\u{201b}'\n"
        ),
        "{powershell}"
    );
    let httpie = generated("httpie").await;
    assert!(httpie.contains(" 'GET;INJECTED;' "), "{httpie}");
    // HTTPie would read `Name:@path` from a file.
    assert!(httpie.contains(r"'X-File:\@/etc/passwd'"), "{httpie}");
}

#[tokio::test]
async fn every_filter_of_the_profiler_finds_the_requests_of_its_row() {
    let fixture = Fixture::new("endpoint-profiler");
    let paths = [
        "/users/1/orders",
        "/users/2/orders?page=2",
        "/users/3/orders/",
        "/users/1",
    ];
    for path in paths {
        fixture.add(timed(get(path), 1.0, 0.1, 200));
    }
    for offset in [0.0, 0.1, 0.2] {
        let burst = timed(get("/search?q=(a)~b\"c\\d"), 50.0 + offset, 0.1, 200);
        fixture.add(burst);
    }
    let page = fixture
        .call(
            "uiRender",
            "profiler",
            json!({"toolWindowId": "profiler", "flowIds": [], "locale": "en"}),
        )
        .await;
    fn rows<'a>(node: &'a Value, found: &mut Vec<(&'a str, &'a str)>) {
        if let (Some(filter), Some(count)) = (node["value"].as_str(), node["cells"][1].as_str()) {
            found.push((filter, count));
        }
        match node {
            Value::Array(items) => items.iter().for_each(|item| rows(item, found)),
            Value::Object(map) => map.values().for_each(|item| rows(item, found)),
            _ => {}
        }
    }
    let mut found = Vec::new();
    rows(&page, &mut found);
    assert_eq!(found.len(), 4, "three endpoints and a burst: {found:?}");
    for (filter, count) in found {
        let matching = fixture.runtime.count(Some(filter)).unwrap();
        assert_eq!(matching.to_string(), count, "{filter}");
    }
}

#[tokio::test]
async fn protobuf_messages_that_look_like_text_are_told_from_text() {
    let fixture = Fixture::new("proto-decode");
    let decode = async |bytes: &[u8]| {
        let input = json!({
            "contentType": "application/x-protobuf",
            "bodyBase64": base64::engine::general_purpose::STANDARD.encode(bytes),
            "size": bytes.len(),
        });
        let decoded = fixture.call("bodyCodec", "protobuf", input).await;
        decoded
            .as_str()
            .map(|text| serde_json::from_str::<Value>(text).unwrap())
    };
    // Field 2 with the given bytes.
    let nested = |content: &[u8]| {
        let mut message = vec![0x12, u8::try_from(content.len()).unwrap()];
        message.extend_from_slice(content);
        message
    };
    for length in [1_u8, 5, 32, 40, 100, 125] {
        let name = "a".repeat(length.into());
        let mut message = vec![0x0a, length];
        message.extend_from_slice(name.as_bytes());
        assert_eq!(
            decode(&nested(&message)).await,
            Some(json!({"2": {"1": name}}))
        );
    }
    // Some of these happen to be valid messages, too: "hi" is field 13 with value 105.
    for text in [
        "hi",
        "01",
        "8.8.",
        "x1",
        "(5",
        "",
        "\nHello",
        "\n",
        "\n\n",
        "line 1\nline 2",
        "\ttab",
        "中文",
    ] {
        assert_eq!(
            decode(&nested(text.as_bytes())).await,
            Some(json!({ "2": text })),
            "{text:?}"
        );
    }
    let large = |number: u64| {
        let mut message = vec![0x08];
        let mut rest = number;
        while rest >= 0x80 {
            message.push(u8::try_from(rest & 0x7f).unwrap() | 0x80);
            rest >>= 7;
        }
        message.push(u8::try_from(rest).unwrap());
        message
    };
    for number in [0, 127, 128, 1 << 32, (1 << 49) - 1, 1 << 49, (1 << 53) - 1] {
        assert_eq!(decode(&large(number)).await, Some(json!({ "1": number })));
    }
    assert_eq!(
        decode(&large(u64::MAX)).await,
        Some(json!({"1": u64::MAX.to_string()}))
    );
    let mut long = vec![0x0a, 0x80, 0x80, 0x0c];
    long.extend_from_slice(&[b'a'; 0x3_0000]);
    assert_eq!(
        decode(&long).await.unwrap()["1"].as_str().unwrap().len(),
        0x3_0000
    );
    // So many fields would exceed the time a codec has and get the plugin disabled.
    assert_eq!(decode(&nested(b"a").repeat(10_000)).await, None);
}

#[tokio::test]
async fn grpc_web_text_frames_can_be_encoded_one_by_one() {
    let fixture = Fixture::new("proto-decode");
    let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let body = encode(&[0, 0, 0, 0, 2, 8, 1]) + &encode(&[0x80, 0, 0, 0, 3, b'a', b':', b'b']);
    assert!(body.trim_end_matches('=').contains('='), "{body}");
    let decoded = fixture
        .call(
            "bodyCodec",
            "protobuf",
            json!({"contentType": "application/grpc-web-text", "bodyText": body, "size": body.len()}),
        )
        .await;
    let decoded: Value = serde_json::from_str(decoded.as_str().unwrap()).unwrap();
    assert_eq!(
        decoded,
        json!({"messages": [{"1": 1}], "trailers": {"a": "b"}})
    );
}

#[tokio::test]
async fn auth_tracer_survives_a_token_without_a_valid_expiry() {
    let fixture = Fixture::new("auth-tracer");
    for expiry in [json!(1_700_000_000), json!(1e20)] {
        let bearer = format!("Bearer {}", jwt(&json!({"sub": "ada", "exp": expiry})));
        fixture.add(flow(&Exchange {
            method: "GET",
            path: "/me",
            request_headers: &[("Authorization", &bearer)],
            request_body: "",
            response_headers: &[],
            response_body: "",
        }));
    }
    let page = fixture
        .call("uiRender", "auth", json!({"flowIds": [], "locale": "en"}))
        .await;
    let text = strings(&page).join("\n");
    for shown in ["exp=2023-11-14T22:13:20Z", "exp=100000000000000000000"] {
        assert!(text.contains(shown), "{shown}: {text}");
    }
}

#[tokio::test]
async fn a_streamed_tool_call_without_text_is_listed_once() {
    let fixture = Fixture::new("sse-viewer");
    let events = [
        json!({"type": "response.output_item.added", "output_index": 0,
            "item": {"type": "function_call", "name": "get_weather"}}),
        json!({"type": "response.function_call_arguments.delta", "output_index": 0, "delta": "{}"}),
        json!({"type": "response.completed", "response": {"object": "response", "model": "m",
            "status": "completed",
            "output": [{"type": "function_call", "name": "get_weather", "arguments": "{}"}]}}),
    ];
    let body: String = events
        .iter()
        .map(|event| format!("data: {event}\n\n"))
        .collect();
    let id = fixture.add(flow(&Exchange {
        method: "POST",
        path: "/v1/responses",
        request_headers: &[],
        request_body: "",
        response_headers: &[("Content-Type", "text/event-stream")],
        response_body: &body,
    }));
    let page = fixture
        .call("uiRender", "llm", json!({"flowId": id, "locale": "en"}))
        .await;
    let calls = strings(&page)
        .iter()
        .filter(|text| *text == "get_weather")
        .count();
    assert_eq!(calls, 1, "{page}");
}

#[tokio::test]
async fn http_files_keep_every_line_of_a_body() {
    let fixture = Fixture::new("importers");
    let body = "# Title\n\n// kept\nend";
    let file =
        format!("# a comment\nPOST https://a.test/ HTTP/1.1\nX-A: 1\n\n{body}\n\n### next\n");
    fixture
        .runtime
        .import_bytes_with_plugin(&fixture.plugin, "http", "notes.http", file.as_bytes())
        .await
        .unwrap();
    let flows = http_flows(&fixture.runtime);
    assert_eq!(&flows[0].request.body.to_bytes()[..], body.as_bytes());
}

#[tokio::test]
async fn openapi_documents_leave_out_names_that_are_data() {
    let fixture = Fixture::new("openapi");
    fixture.add(flow(&Exchange {
        method: "GET",
        path: "/v2beta1/users/alice@corp.test/reset/tok9f3a?address1Line2=x&1766361600000=1",
        request_headers: &[],
        request_body: "",
        response_headers: &[("Content-Type", "application/json")],
        response_body: r#"{"address1Line2":"x","balances":{"bob@corp.test":10,"eve@corp.test":2}}"#,
    }));
    let document = fixture.call("mcpTool", "inferOpenapi", json!({})).await;
    let text = document.to_string();
    for data in ["corp.test", "tok9f3a", "1766361600000"] {
        assert!(!text.contains(data), "{data}: {text}");
    }
    let path = &document["paths"]["/v2beta1/users/{userId}/reset/{resetId}"]["get"];
    assert_eq!(path["parameters"][0]["name"], "address1Line2", "{text}");
    let schema = &path["responses"]["200"]["content"]["application/json"]["schema"];
    assert_eq!(schema["properties"]["address1Line2"]["type"], "string");
    assert_eq!(
        schema["properties"]["balances"],
        json!({"type": "object", "additionalProperties": {"type": "integer"}})
    );
    let id = fixture.runtime.store().all()[0].id();
    let types = fixture
        .runtime
        .export_flows_with_plugin(&[id], &fixture.plugin, "typescript")
        .await
        .unwrap();
    let types = String::from_utf8(types.bytes).unwrap();
    assert!(
        types.contains("  balances: Record<string, number>;"),
        "{types}"
    );
}

#[tokio::test]
async fn the_scanner_masks_secrets_in_the_urls_it_reports() {
    let fixture = Fixture::new("secret-scanner");
    let id = fixture.add(get("/x?access_token=URLSECRET123456&page=2&token=toke"));
    let report = fixture.call("mcpTool", "scanSecrets", json!({})).await;
    let url = report["results"][0]["url"].as_str().unwrap();
    assert!(
        url.contains("/x?access_token=URLS…56 (15)&page=2&token=t…"),
        "{url}"
    );
    assert!(!report.to_string().contains("URLSECRET123456"), "{report}");
    assert!(report.get("notScanned").is_none());

    let step = fixture
        .call(
            "jobStep",
            "scanOne",
            json!({"item": id, "index": 0, "context": {"locale": "en"}}),
        )
        .await;
    assert!(!step.to_string().contains("URLSECRET123456"), "{step}");
}
