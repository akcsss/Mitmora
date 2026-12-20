#![allow(
    clippy::unwrap_used,
    reason = "integration tests and their helpers fail by panicking"
)]

//! The official plugins in `plugins/official`, run in the real QuickJS runtime on sample flows.

use std::net::SocketAddr;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use mitmora_model::{Body, ClientConn, Flow, Headers, HttpFlow, Request, Response, ServerConn};
use mitmora_runtime::{PluginId, PluginService, PluginStatus, Runtime, RuntimeConfig};
use serde_json::{Value, json};

fn official(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../plugins/official/{name}"))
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
        httpie.starts_with("http --raw '{\"name\":\"line1\\nline2\"}' POST"),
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
