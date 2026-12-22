#![allow(
    clippy::unwrap_used,
    reason = "integration tests and their helpers fail by panicking"
)]

//! Official plugins that rewrite traffic (`plugins/official/cors-unblock`, `mock-lab`), run on
//! real flow hooks.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use mitmora_model::{Body, ClientConn, Headers, HttpFlow, Request, Response, ServerConn};
use mitmora_plugin_api::PluginId;
use mitmora_plugins::{PluginHost, PluginStatus};
use mitmora_proxy::Addon;
use serde_json::json;

fn plugin_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../plugins/official/{name}"))
}

fn temp_data_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("mitmora-{tag}-{nanos}"))
}

fn request_flow(method: &str, host: &str, headers: &[(&str, &str)]) -> HttpFlow {
    request_flow_at(method, host, "/v1/items", headers)
}

fn request_flow_at(method: &str, host: &str, path: &str, headers: &[(&str, &str)]) -> HttpFlow {
    let addr = SocketAddr::from(([127, 0, 0, 1], 45000));
    let mut request_headers = Headers::new();
    request_headers.append("Host", host.as_bytes().to_vec());
    for (name, value) in headers {
        request_headers.append(name.to_string(), value.to_string());
    }
    let request = Request {
        host: host.to_owned(),
        port: 443,
        method: Bytes::copy_from_slice(method.as_bytes()),
        scheme: Bytes::from_static(b"https"),
        authority: Bytes::new(),
        path: Bytes::copy_from_slice(path.as_bytes()),
        http_version: Bytes::from_static(b"HTTP/1.1"),
        headers: request_headers,
        body: Body::Empty,
        trailers: None,
        stream: false,
        timestamp_start: Some(1.0),
        timestamp_end: Some(1.01),
    };
    HttpFlow::new(
        ClientConn::new(addr, addr, 1.0),
        ServerConn::new(Some((host.to_owned(), 443))),
        request,
        1.0,
    )
}

fn header(flow: &HttpFlow, name: &str) -> Option<String> {
    flow.response
        .as_ref()?
        .headers
        .get_str(name)
        .map(str::to_owned)
}

#[tokio::test]
async fn cors_unblocker_answers_preflights_and_relaxes_allowed_responses() {
    let data = temp_data_dir("cors");
    let host = PluginHost::builder()
        .external_dir(plugin_dir("cors-unblock"))
        .data_dir(data.clone())
        .build();
    let pid: PluginId = "com.mitmora.cors-unblock".parse().unwrap();
    assert_eq!(host.plugin(&pid).unwrap().status(), &PluginStatus::Loaded);
    let hooks = host.flow_hooks();

    // A preflight from a local dev page is answered without an upstream response.
    let mut preflight = request_flow(
        "OPTIONS",
        "api.mitmora.com",
        &[
            ("Origin", "http://localhost:5173"),
            ("Access-Control-Request-Method", "PATCH"),
            ("Access-Control-Request-Headers", "authorization, x-trace"),
            ("Access-Control-Request-Private-Network", "true"),
        ],
    );
    hooks.request(&mut preflight).await;
    assert_eq!(
        preflight.response.as_ref().map(|r| r.status_code),
        Some(204)
    );
    assert_eq!(
        header(&preflight, "access-control-allow-origin").as_deref(),
        Some("http://localhost:5173")
    );
    assert_eq!(
        header(&preflight, "access-control-allow-credentials").as_deref(),
        Some("true")
    );
    assert!(
        header(&preflight, "access-control-allow-methods")
            .unwrap()
            .contains("PATCH")
    );
    assert_eq!(
        header(&preflight, "access-control-allow-headers").as_deref(),
        Some("authorization, x-trace")
    );
    assert_eq!(
        header(&preflight, "access-control-allow-private-network").as_deref(),
        Some("true")
    );

    // A real response gets the allow headers, keeps its Vary and exposes its custom headers.
    let mut get = request_flow(
        "GET",
        "api.mitmora.com",
        &[("Origin", "http://127.0.0.1:3000")],
    );
    let mut response_headers = Headers::new();
    response_headers.append("Content-Type", "application/json");
    response_headers.append("Vary", "Accept-Encoding");
    response_headers.append("X-Request-Id", "abc");
    response_headers.append("Content-Security-Policy", "default-src 'self'");
    get.response = Some(Response::new(200, response_headers, "{}"));
    hooks.response_headers(&mut get).await;
    assert_eq!(
        header(&get, "access-control-allow-origin").as_deref(),
        Some("http://127.0.0.1:3000")
    );
    assert_eq!(
        header(&get, "vary").as_deref(),
        Some("Accept-Encoding, Origin")
    );
    assert_eq!(
        header(&get, "access-control-expose-headers").as_deref(),
        Some("Vary, X-Request-Id, Content-Security-Policy")
    );
    assert!(
        header(&get, "content-security-policy").is_some(),
        "isolation headers stay by default"
    );

    // `http://localhost:*` includes the default port, which browsers leave out. Pages outside
    // the allowed origins pass through unchanged.
    for (origin, allowed) in [
        ("http://localhost", true),
        ("https://localhost", true),
        ("https://evil.example", false),
        ("http://localhost.evil.example", false),
        ("http://localhost:1.evil.example", false),
    ] {
        let mut page = request_flow("GET", "api.mitmora.com", &[("Origin", origin)]);
        page.response = Some(Response::new(200, Headers::new(), "{}"));
        hooks.response_headers(&mut page).await;
        let allow = header(&page, "access-control-allow-origin");
        assert_eq!(allow.as_deref(), allowed.then_some(origin), "{origin}");
    }

    // Saved settings restrict API hosts, drop credentials and strip isolation headers.
    let saved = host
        .call_script_extension(
            &pid,
            "action",
            "saveSettings",
            &json!({"flowIds": [], "locale": "zh-CN", "values": {
                "enabled": true,
                "origins": "https://app.mitmora.com\n*",
                "hosts": "*.mitmora.com",
                "credentials": false,
                "isolation": true,
                "noStore": true,
            }}),
        )
        .await
        .unwrap();
    assert_eq!(saved["notify"], "已保存 CORS 设置");
    let mut other_host = request_flow(
        "GET",
        "api.other.test",
        &[("Origin", "https://evil.example")],
    );
    other_host.response = Some(Response::new(200, Headers::new(), "{}"));
    hooks.response_headers(&mut other_host).await;
    assert_eq!(header(&other_host, "access-control-allow-origin"), None);
    let mut strict = request_flow(
        "GET",
        "cdn.mitmora.com",
        &[("Origin", "https://evil.example")],
    );
    let mut strict_headers = Headers::new();
    strict_headers.append("Content-Security-Policy", "default-src 'self'");
    strict_headers.append("X-Frame-Options", "DENY");
    strict_headers.append("ETag", "\"v1\"");
    strict.response = Some(Response::new(200, strict_headers, "{}"));
    hooks.response_headers(&mut strict).await;
    assert_eq!(
        header(&strict, "access-control-allow-origin").as_deref(),
        Some("https://evil.example")
    );
    assert_eq!(header(&strict, "access-control-allow-credentials"), None);
    assert_eq!(header(&strict, "content-security-policy"), None);
    assert_eq!(header(&strict, "x-frame-options"), None);
    assert_eq!(header(&strict, "etag"), None);
    assert_eq!(
        header(&strict, "cache-control").as_deref(),
        Some("no-store")
    );

    // The toolbar action turns unblocking off; preflights then go upstream untouched.
    let toggled = host
        .call_script_extension(
            &pid,
            "action",
            "toggle",
            &json!({"flowIds": [], "locale": "en"}),
        )
        .await
        .unwrap();
    assert_eq!(toggled["notify"], "CORS unblocking is off");
    let mut passthrough = request_flow(
        "OPTIONS",
        "api.mitmora.com",
        &[
            ("Origin", "http://localhost:5173"),
            ("Access-Control-Request-Method", "GET"),
        ],
    );
    hooks.request(&mut passthrough).await;
    assert!(passthrough.response.is_none());

    // The settings page reflects the saved state.
    let page = host
        .call_script_extension(
            &pid,
            "uiRender",
            "settings",
            &json!({"settingsPageId": "settings", "flowIds": [], "locale": "en"}),
        )
        .await
        .unwrap();
    let rendered = page.to_string();
    assert!(rendered.contains("Unblocking is off"), "{rendered}");
    assert!(rendered.contains("*.mitmora.com"), "{rendered}");
    drop(host);
    let _ = std::fs::remove_dir_all(data);
}

#[tokio::test]
async fn mock_lab_answers_by_call_count_and_templates_request_values() {
    let data = temp_data_dir("mock");
    let host = PluginHost::builder()
        .external_dir(plugin_dir("mock-lab"))
        .data_dir(data.clone())
        .build();
    let pid: PluginId = "com.mitmora.mock-lab".parse().unwrap();
    assert_eq!(host.plugin(&pid).unwrap().status(), &PluginStatus::Loaded);
    let hooks = host.flow_hooks();

    // Without rules every request goes upstream.
    let mut untouched = request_flow_at("POST", "api.mitmora.com", "/v1/orders", &[]);
    hooks.request_headers(&mut untouched).await;
    assert!(untouched.response.is_none());

    // Invalid rules are refused with the reason, and nothing is saved.
    let save = async |rules: &str| {
        host.call_script_extension(
            &pid,
            "action",
            "saveRules",
            &json!({"flowIds": [], "locale": "en", "values": {"enabled": true, "rules": rules}}),
        )
        .await
        .unwrap()
    };
    let refused = save(r#"[{"status": 503}]"#).await;
    assert_eq!(
        refused["notify"],
        "Rules not saved: #1: `match` is required"
    );

    let rules = r#"[
        {"name": "retry", "match": "api.mitmora.com/v1/orders", "method": "post", "times": 2,
         "status": 503, "headers": {"Retry-After": "1"}, "json": {"attempt": "{{n}}"}},
        {"match": "api.mitmora.com/v1/items?*", "sequence": [
            {"json": {"page": "{{query.page}}", "q": "{{query.q}}"}},
            {"status": 204}
        ]},
        {"match": "*.mitmora.com/off", "status": 500, "enabled": false}
    ]"#;
    assert_eq!(save(rules).await["notify"], "Saved 3 mock rules");

    // Fail the first two orders, then let the third through.
    for attempt in 1..=3 {
        let mut order = request_flow_at("POST", "api.mitmora.com", "/v1/orders?x=1", &[]);
        hooks.request_headers(&mut order).await;
        if attempt <= 2 {
            let response = order.response.as_ref().unwrap();
            assert_eq!(response.status_code, 503);
            assert_eq!(response.headers.get_str("retry-after"), Some("1"));
            assert_eq!(
                response.headers.get_str("content-type"),
                Some("application/json")
            );
            let body: serde_json::Value = serde_json::from_slice(response.body.as_bytes()).unwrap();
            assert_eq!(body["attempt"], attempt.to_string());
            assert_eq!(order.comment, format!("Mock Lab: retry (#{attempt})"));
        } else {
            assert!(
                order.response.is_none(),
                "the third order reaches the server"
            );
        }
    }
    // GET does not match the POST-only rule.
    let mut get_order = request_flow_at("GET", "api.mitmora.com", "/v1/orders", &[]);
    hooks.request_headers(&mut get_order).await;
    assert!(get_order.response.is_none());

    // A sequence answers call by call and its last response repeats; query values are escaped.
    let mut first = request_flow_at("GET", "api.mitmora.com", "/v1/items?page=2&q=a%22b", &[]);
    hooks.request_headers(&mut first).await;
    let body: serde_json::Value =
        serde_json::from_slice(first.response.as_ref().unwrap().body.as_bytes()).unwrap();
    assert_eq!(body, json!({"page": "2", "q": "a\"b"}));
    for _ in 0..2 {
        let mut next = request_flow_at("GET", "api.mitmora.com", "/v1/items?page=3", &[]);
        hooks.request_headers(&mut next).await;
        assert_eq!(next.response.as_ref().unwrap().status_code, 204);
    }
    // Without a query the `?` rule does not match; disabled rules never answer.
    let mut no_query = request_flow_at("GET", "api.mitmora.com", "/v1/items", &[]);
    hooks.request_headers(&mut no_query).await;
    assert!(no_query.response.is_none());
    let mut off = request_flow_at("GET", "cdn.mitmora.com", "/off", &[]);
    hooks.request_headers(&mut off).await;
    assert!(off.response.is_none());

    // The lab lists counts; resetting starts the retry rule over.
    let lab = host
        .call_script_extension(
            &pid,
            "uiRender",
            "lab",
            &json!({"toolWindowId": "lab", "flowIds": [], "locale": "zh-CN"}),
        )
        .await
        .unwrap()
        .to_string();
    assert!(
        lab.contains("2 / 3") && lab.contains("已应答 / 已匹配"),
        "{lab}"
    );
    host.call_script_extension(
        &pid,
        "action",
        "resetAll",
        &json!({"flowIds": [], "locale": "en"}),
    )
    .await
    .unwrap();
    let mut again = request_flow_at("POST", "api.mitmora.com", "/v1/orders", &[]);
    hooks.request_headers(&mut again).await;
    assert_eq!(again.response.as_ref().unwrap().status_code, 503);
    drop(host);
    let _ = std::fs::remove_dir_all(data);
}
