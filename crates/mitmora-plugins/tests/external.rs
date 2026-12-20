#![allow(
    clippy::unwrap_used,
    reason = "integration tests and their helpers fail by panicking"
)]

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use mitmora_model::{Body, ClientConn, Flow, Headers, HttpFlow, Request, Response, ServerConn};
use mitmora_plugin_api::{PluginId, UiNode};
use mitmora_plugins::{
    BusEvent, InstallTrust, MessageBus, PluginFetchRequest, PluginFetchResponse, PluginFetcher,
    PluginHost, PluginLogLevel, PluginStatus, ScriptError, ScriptHostCallbacks, ScriptLimits,
    install_from_archive, pack_plugin,
};
use mitmora_proxy::Addon;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("mitmora-ext-{tag}-{nanos}"));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn sample_http_flow(host: &str, path: &str) -> HttpFlow {
    let addr = SocketAddr::from(([127, 0, 0, 1], 45000));
    let mut headers = Headers::new();
    headers.append("Host", host.as_bytes().to_vec());
    let req = Request {
        host: host.to_owned(),
        port: 443,
        method: Bytes::from_static(b"GET"),
        scheme: Bytes::from_static(b"https"),
        authority: Bytes::new(),
        path: Bytes::from(path.as_bytes().to_vec()),
        http_version: Bytes::from_static(b"HTTP/1.1"),
        headers,
        body: Body::Empty,
        trailers: None,
        stream: false,
        timestamp_start: Some(1.0),
        timestamp_end: Some(1.01),
    };
    let mut flow = HttpFlow::new(
        ClientConn::new(addr, addr, 1.0),
        ServerConn::new(Some((host.to_owned(), 443))),
        req,
        1.0,
    );
    let mut rh = Headers::new();
    rh.append("Content-Type", "application/json");
    flow.response = Some(Response::new(200, rh, r#"{"real":true}"#));
    flow
}

struct MockFetcher;

impl PluginFetcher for MockFetcher {
    fn fetch(&self, req: PluginFetchRequest) -> Result<PluginFetchResponse, String> {
        Ok(PluginFetchResponse {
            status: 200,
            headers: BTreeMap::from([("x-mock".into(), "yes".into())]),
            body: format!("fetched:{}", req.url),
            body_base64: None,
        })
    }
}

#[tokio::test]
async fn script_plugin_rewrites_matching_flow_and_enforces_permissions() {
    let dir = temp_dir("script-rewrite");
    let data = temp_dir("script-data");
    fs::create_dir_all(dir.join("dist")).unwrap();
    fs::write(
        dir.join("plugin.json"),
        r#"{
            "id": "com.mitmora.api-mock",
            "name": "API Mock",
            "version": "1.0.0",
            "compatibility": { "apiVersion": "^1" },
            "main": "dist/index.js",
            "permissions": {
                "flows": "write",
                "storage": true,
                "fetch": ["allowed.local"],
                "notifications": true
            },
            "extensions": {
                "mitmora.flowHook": [
                    { "id": "rewrite", "hooks": ["response"], "match": "~d target.local" }
                ],
                "mitmora.contentView": [
                    { "id": "customView", "name": "Custom View" }
                ],
                "mitmora.flowDetailTab": [
                    { "id": "summaryTab", "title": "Summary" }
                ],
                "mitmora.mcpTool": [
                    { "id": "pingTool", "description": "Ping test" }
                ],
                "mitmora.listener": [
                    { "topic": "flow.added" }
                ]
            }
        }"#,
    )
    .unwrap();
    fs::write(
        dir.join("dist/index.js"),
        r#"
        mitmora.onFlowHook("rewrite", (flow) => {
            const count = (mitmora.storage.get("hits") || 0) + 1;
            mitmora.storage.set("hits", count);
            console.log("rewriting", flow.request.host, "hit", count);
            const fetched = mitmora.fetch("https://allowed.local/data");
            mitmora.notify("Mock", "Hit #" + count);
            return {
                mark: "mocked",
                response: {
                    statusCode: 201,
                    setHeaders: [["X-Plugin", "api-mock"], ["X-Fetched", fetched.body]],
                    bodyText: JSON.stringify({ mocked: true, hits: count })
                }
            };
        });
        mitmora.onContentView("customView", (input) => ({
            description: "Custom JS View",
            lines: [{ spans: [{ kind: "key", text: "len=" }, { kind: "number", text: String(input.size) }] }]
        }));
        mitmora.onUiRender("summaryTab", (ctx) => ({
            type: "text",
            text: "Hello " + ctx.host,
            tone: "accent"
        }));
        mitmora.onMcpTool("pingTool", (args) => {
            try {
                mitmora.fetch("https://forbidden.local/secret");
                return { leaked: true };
            } catch (e) {
                return { pong: args.msg, denied: String(e) };
            }
        });
        mitmora.onEvent("flow.added", (ev) => {
            mitmora.storage.set("lastEvent", ev.type || "added");
        });
        "#,
    )
    .unwrap();

    let bus = MessageBus::new();
    let mut bus_rx = bus.subscribe();
    let host = PluginHost::builder()
        .external_dir(dir.clone())
        .data_dir(data.clone())
        .callbacks(ScriptHostCallbacks {
            bus: Some(bus),
            clipboard: None,
            fetcher: Some(Arc::new(MockFetcher)),
            user_fetch_allowed: None,
            flows: None,
        })
        .build();

    let id: PluginId = "com.mitmora.api-mock".parse().unwrap();
    assert_eq!(host.plugin(&id).unwrap().status(), &PluginStatus::Loaded);

    // Matching flow gets rewritten.
    let mut matched = sample_http_flow("target.local", "/v1/user");
    host.flow_hooks().response(&mut matched).await;
    assert_eq!(matched.marked, "mocked");
    let resp = matched.response.as_ref().unwrap();
    assert_eq!(resp.status_code, 201);
    assert_eq!(resp.headers.get("x-plugin"), Some(b"api-mock".as_slice()));
    assert_eq!(
        resp.headers.get("x-fetched"),
        Some(b"fetched:https://allowed.local/data".as_slice())
    );
    assert_eq!(resp.body.as_bytes(), br#"{"mocked":true,"hits":1}"#);

    // Non-matching flow is untouched (never invokes QuickJS).
    let mut other = sample_http_flow("other.local", "/v1/user");
    host.flow_hooks().response(&mut other).await;
    assert_eq!(other.response.as_ref().unwrap().status_code, 200);
    assert!(other.marked.is_empty());

    // Notification arrived on the bus.
    let bus_ev = bus_rx.try_recv().unwrap();
    assert!(
        matches!(&bus_ev, BusEvent::PluginNotification { title, body, .. }
            if title == "Mock" && body == "Hit #1"),
        "{bus_ev:?}"
    );

    // ContentView extension works.
    let view = host
        .invoke_content_view(&id, "customView", "text/plain", b"hello")
        .await
        .unwrap();
    assert_eq!(view.description, "Custom JS View");
    assert_eq!(view.lines[0].spans[1].text, "5");

    // Declarative UI node extension works.
    let ui = host
        .invoke_ui_render(
            &id,
            "summaryTab",
            &serde_json::json!({ "host": "target.local" }),
        )
        .await
        .unwrap();
    assert!(matches!(ui, UiNode::Text { text, .. } if text == "Hello target.local"));

    // MCP tool works & unauthorized fetch host is denied.
    let tool_out = host
        .call_script_extension(
            &id,
            "mcpTool",
            "pingTool",
            &serde_json::json!({ "msg": "hi" }),
        )
        .await
        .unwrap();
    assert_eq!(tool_out["pong"], "hi");
    assert!(
        tool_out["denied"]
            .as_str()
            .unwrap()
            .contains("permission denied")
    );

    // Listener receives bus events.
    host.dispatch_bus_event(&BusEvent::FlowAdded(Arc::new(Flow::Http(matched))))
        .await;

    // Plugin logs captured console.log + notify.
    let logs = host.plugin_logs(&id);
    assert!(
        logs.iter().any(
            |l| l.level == PluginLogLevel::Info && l.message.contains("rewriting target.local")
        )
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&data);
}

#[tokio::test]
async fn infinite_loop_times_out_safely_and_auto_disables_plugin() {
    let dir = temp_dir("script-timeout");
    fs::create_dir_all(dir.join("dist")).unwrap();
    fs::write(
        dir.join("plugin.json"),
        r#"{
            "id": "com.mitmora.hang",
            "name": "Hanging Plugin",
            "version": "1.0.0",
            "compatibility": { "apiVersion": "^1" },
            "main": "dist/index.js",
            "permissions": { "flows": "write" },
            "extensions": {
                "mitmora.flowHook": [
                    { "id": "hang", "hooks": ["request"], "match": "~all" }
                ]
            }
        }"#,
    )
    .unwrap();
    fs::write(
        dir.join("dist/index.js"),
        r#"mitmora.onFlowHook("hang", () => { while (true) {} });"#,
    )
    .unwrap();

    let host = PluginHost::builder()
        .external_dir(dir.clone())
        .script_limits(ScriptLimits {
            call_timeout: Duration::from_millis(40),
            max_consecutive_failures: 2,
            ..ScriptLimits::default()
        })
        .build();

    let id: PluginId = "com.mitmora.hang".parse().unwrap();
    let mut flow = sample_http_flow("any.local", "/");

    // 1st and 2nd calls time out cleanly without mutating the flow.
    host.flow_hooks().request(&mut flow).await;
    assert_eq!(flow.request.host, "any.local");
    assert!(!host.plugin(&id).unwrap().is_auto_disabled());

    host.flow_hooks().request(&mut flow).await;
    assert!(host.plugin(&id).unwrap().is_auto_disabled());

    // 3rd call immediately returns AutoDisabled without burning CPU.
    let res = host
        .call_script_extension(&id, "flowHook", "hang", &serde_json::json!({}))
        .await;
    assert_eq!(res, Err(ScriptError::AutoDisabled));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn packed_archive_installs_and_dynamically_replaces_live_hooks() {
    let base = temp_dir("dynamic-swap");
    let src = base.join("src");
    let installed_root = base.join("plugins");
    let archive = base.join("synth.mitmora-plugin");
    fs::create_dir_all(src.join("dist")).unwrap();
    fs::write(
        src.join("plugin.json"),
        r#"{
            "id": "com.mitmora.synth",
            "name": "Synthetic",
            "version": "1.0.0",
            "compatibility": { "apiVersion": "^1" },
            "main": "dist/index.js",
            "permissions": { "flows": "write" },
            "extensions": {
                "mitmora.flowHook": [
                    { "id": "mock", "hooks": ["request"], "match": "~d mock.local" }
                ]
            }
        }"#,
    )
    .unwrap();
    fs::write(
        src.join("dist/index.js"),
        r#"
        mitmora.onFlowHook("mock", () => ({
            respond: { statusCode: 200, headers: [["Content-Type", "text/plain"]], bodyText: "synthetic-ok" }
        }));
        "#,
    )
    .unwrap();

    pack_plugin(&src, &archive).unwrap();
    install_from_archive(&archive, &installed_root, InstallTrust::VerifiedOfficial).unwrap();

    // Start with empty host, then hot-swap hooks from newly loaded host.
    let initial = PluginHost::builder().build();
    let live_addon = initial.flow_hooks();
    assert!(live_addon.is_empty());

    let reloaded = PluginHost::builder().scan_dir(installed_root).build();
    live_addon.replace_from(&reloaded.flow_hooks());

    let mut flow = sample_http_flow("mock.local", "/ping");
    flow.response = None;
    live_addon.request(&mut flow).await;
    assert_eq!(
        flow.response.as_ref().unwrap().body.as_bytes(),
        b"synthetic-ok"
    );

    let _ = fs::remove_dir_all(&base);
}

fn script_plugin(
    dir: &std::path::Path,
    id: &str,
    depends: &str,
    source: &str,
) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::write(
        dir.join("plugin.json"),
        format!(
            r#"{{"id": "{id}", "name": "{id}", "version": "1.0.0",
                "compatibility": {{"apiVersion": "^1"}}, "main": "main.js",
                "depends": [{depends}]}}"#
        ),
    )?;
    fs::write(dir.join("main.js"), source)
}

#[test]
fn a_script_that_fails_to_start_stops_the_plugins_requiring_it() {
    let base = temp_dir("init-failure");
    script_plugin(
        &base.join("a"),
        "org.example.lib",
        "",
        "throw new Error('boom');",
    )
    .unwrap();
    script_plugin(
        &base.join("b"),
        "org.example.app",
        r#"{"id": "org.example.lib"}"#,
        "",
    )
    .unwrap();
    script_plugin(
        &base.join("c"),
        "org.example.extra",
        r#"{"id": "org.example.lib", "optional": true}"#,
        "",
    )
    .unwrap();
    let host = PluginHost::builder().scan_dir(base.clone()).build();
    let status = |id: &str| host.plugin(&id.parse().unwrap()).unwrap().status().clone();

    assert!(matches!(status("org.example.lib"), PluginStatus::Failed(_)));
    let app = status("org.example.app");
    assert!(
        matches!(&app, PluginStatus::Failed(reason) if reason.to_string().contains("org.example.lib")),
        "{app:?}"
    );
    assert_eq!(status("org.example.extra"), PluginStatus::Loaded);
    let loaded: Vec<_> = host
        .loaded()
        .map(|p| p.descriptor().id().to_string())
        .collect();
    assert_eq!(loaded, ["org.example.extra"]);
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_flow_hooks_share_one_budget_instead_of_waiting_in_turn() {
    let dir = temp_dir("script-queue");
    fs::write(
        dir.join("plugin.json"),
        r#"{"id": "org.example.slow", "name": "Slow", "version": "1.0.0",
            "compatibility": {"apiVersion": "^1"}, "main": "main.js",
            "permissions": {"flows": "write"},
            "extensions": {"mitmora.flowHook": [
                {"id": "slow", "hooks": ["request"], "match": "~all"}]}}"#,
    )
    .unwrap();
    fs::write(
        dir.join("main.js"),
        r#"mitmora.onFlowHook("slow", () => { while (true) {} });"#,
    )
    .unwrap();
    let host = Arc::new(
        PluginHost::builder()
            .external_dir(dir.clone())
            .script_limits(ScriptLimits {
                call_timeout: Duration::from_millis(200),
                max_consecutive_failures: 100,
                ..ScriptLimits::default()
            })
            .build(),
    );
    let started = std::time::Instant::now();
    let calls: Vec<_> = (0..4)
        .map(|_| {
            let host = Arc::clone(&host);
            tokio::spawn(async move {
                let mut flow = sample_http_flow("any.local", "/");
                host.flow_hooks().request(&mut flow).await;
                flow.request.host
            })
        })
        .collect();
    for call in calls {
        assert_eq!(
            call.await.unwrap(),
            "any.local",
            "a timed-out hook changes nothing"
        );
    }
    // Waiting in turn would take 4 × 200 ms; with one end-to-end budget the last caller is
    // released when the first budget runs out.
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_millis(600), "{elapsed:?}");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn binary_hook_replacements_validate_the_entire_patch_and_keep_source_ip() {
    let root = temp_dir("binary");
    fs::write(
        root.join("plugin.json"),
        r#"{
        "id":"test.binary.write","name":"Binary","version":"1.0.0",
        "compatibility":{"apiVersion":"^1"},"main":"main.js","permissions":{"flows":"write"},
        "extensions":{"mitmora.flowHook":[{"id":"edit","hooks":["request","response"],"match":"~all"}]}
    }"#,
    )
    .unwrap();
    fs::write(root.join("main.js"), r#"
        mitmora.onFlowHook("edit", flow => {
            if (flow.clientIp !== "127.0.0.1") return null;
            if (flow.request.path === "/bad") return { mark: "bad", request: {bodyBase64:"!!!"} };
            if (flow.request.path === "/both") return {request:{bodyText:"text", bodyBase64:"AA=="}};
            if (flow.request.path === "/mock") return {respond:{statusCode:200, bodyBase64:"/wA="}};
            return flow.stage === "request" ? {request:{bodyBase64:"/wA="}} : {response:{bodyBase64:"AQD+"}};
        });
    "#).unwrap();
    let host = PluginHost::builder().external_dir(root.clone()).build();
    let id: PluginId = "test.binary.write".parse().unwrap();
    assert_eq!(host.plugin(&id).unwrap().status(), &PluginStatus::Loaded);
    let hooks = host.flow_hooks();
    for path in ["/bad", "/both"] {
        let mut flow = sample_http_flow("example.test", path);
        let original = flow.clone();
        hooks.request(&mut flow).await;
        assert_eq!(flow, original);
    }
    let mut flow = sample_http_flow("example.test", "/ok");
    flow.request.headers.append("Content-Encoding", "gzip");
    hooks.request(&mut flow).await;
    assert_eq!(flow.request.body.as_bytes(), b"\xff\0");
    assert_eq!(flow.request.headers.get_str("content-length"), Some("2"));
    assert!(!flow.request.headers.contains("content-encoding"));
    hooks.response(&mut flow).await;
    assert_eq!(flow.response.unwrap().body.as_bytes(), b"\x01\0\xfe");
    let mut flow = sample_http_flow("example.test", "/mock");
    flow.response = None;
    hooks.request(&mut flow).await;
    assert_eq!(flow.response.unwrap().body.as_bytes(), b"\xff\0");
    let _ = fs::remove_dir_all(root);
}
