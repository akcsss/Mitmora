#![allow(
    clippy::unwrap_used,
    reason = "integration tests and their helpers fail by panicking"
)]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mitmora_runtime::{
    BusEvent, EventService, FlowService, INTERCEPT_PLUGIN_ID, OptionService, Options, PluginId,
    PluginService, PluginStatus, Runtime, RuntimeConfig, ScriptLimits, pack_plugin,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("mitmora-rt-ext-{tag}-{nanos}"));
    let _ = fs::create_dir_all(&dir);
    dir
}

async fn start_echo_upstream()
-> std::io::Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"origin\":true}";
                let _ = socket.write_all(resp).await;
            });
        }
    });
    Ok((addr, task))
}

async fn send_via_proxy(
    proxy_addr: std::net::SocketAddr,
    url: &str,
    host: &str,
) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(proxy_addr).await?;
    let req = format!("GET {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

#[tokio::test]
async fn auto_disable_withdraws_required_dependents_and_survives_unrelated_reload() {
    let provider = tempfile::tempdir().unwrap();
    fs::write(
        provider.path().join("plugin.json"),
        r#"{
        "id": "test.provider", "name": "Provider", "version": "1.0.0",
        "compatibility": {"apiVersion": "^1"}, "main": "main.js",
        "actions": [{"id": "fail", "text": "Fail", "groups": ["MainToolbar"]}]
    }"#,
    )
    .unwrap();
    fs::write(
        provider.path().join("main.js"),
        r#"mitmora.onAction("fail", () => { throw new Error("expected failure"); });
           mitmora.onAction("ok", () => ({ ok: true }));"#,
    )
    .unwrap();
    let child = tempfile::tempdir().unwrap();
    fs::write(child.path().join("plugin.json"), r#"{
        "id": "test.child", "name": "Child", "version": "1.0.0",
        "compatibility": {"apiVersion": "^1"}, "depends": [{"id": "test.provider"}],
        "extensions": {
            "mitmora.locale": [{"code": "ja", "name": "Japanese", "resource": "ja.ftl"}],
            "mitmora.rule": [{"id": "local", "type": "mapLocal", "url": "/hello$", "file": "body.txt"}]
        }
    }"#).unwrap();
    fs::write(child.path().join("ja.ftl"), "hello = Japanese").unwrap();
    fs::write(child.path().join("body.txt"), "from-dependent").unwrap();
    let runtime = Arc::new(
        Runtime::build(RuntimeConfig {
            options: Options {
                listen_port: Some(0),
                ..Options::default()
            },
            dev_plugin_dirs: vec![provider.path().into(), child.path().into()],
            script_limits: ScriptLimits {
                max_consecutive_failures: 1,
                ..ScriptLimits::default()
            },
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );
    let proxy = runtime.start().await.unwrap();
    let (upstream, upstream_task) = start_echo_upstream().await.unwrap();
    let url = format!("http://{upstream}/hello");
    let proxy_addr = proxy.local_addr();
    assert!(
        send_via_proxy(proxy_addr, &url, &upstream.to_string())
            .await
            .unwrap()
            .contains("from-dependent")
    );

    let id: PluginId = "test.provider".parse().unwrap();
    let child_id = "test.child".parse().unwrap();
    let lease = runtime.plugin_activation(&child_id).unwrap();
    let old_session = runtime.plugin_session(&id).unwrap();
    let mut events = runtime.subscribe();
    assert!(
        runtime
            .invoke_plugin_action(&id, "fail", &serde_json::json!({}))
            .await
            .is_err()
    );
    assert!(
        std::iter::from_fn(|| events.try_recv().ok())
            .any(|event| matches!(event, BusEvent::PluginChanged { id: changed } if changed == id))
    );
    assert!(!lease.is_active());
    assert!(!runtime.is_plugin_active("test.child"));
    assert!(runtime.plugin_locales().is_empty());
    assert!(runtime.plugin_actions().is_empty());
    assert!(
        send_via_proxy(proxy_addr, &url, &upstream.to_string())
            .await
            .unwrap()
            .contains(r#"{"origin":true}"#)
    );

    runtime.set_plugin_order(vec![id.clone()]);
    assert!(
        runtime
            .plugins()
            .iter()
            .any(|plugin| plugin.id == id && plugin.auto_disabled)
    );
    assert!(!runtime.is_plugin_active("test.child"));
    runtime.set_plugin_enabled(&id, true).unwrap();
    assert!(runtime.is_plugin_active("test.child"));
    assert_eq!(runtime.plugin_locales().len(), 1);
    assert!(!lease.is_active());
    assert!(
        old_session
            .call("action", "ok", &serde_json::json!({}))
            .await
            .is_err()
    );
    assert_eq!(
        runtime
            .plugin_session(&id)
            .unwrap()
            .call("action", "ok", &serde_json::json!({}))
            .await
            .unwrap()["ok"],
        true
    );
    proxy.shutdown().await;
    upstream_task.abort();
}

#[tokio::test]
async fn disabling_interception_leaves_held_flows_resumable_and_blocks_new_ones() {
    let runtime = Arc::new(
        Runtime::build(RuntimeConfig {
            options: Options {
                listen_port: Some(0),
                ..Options::default()
            },
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );
    let proxy = runtime.start().await.unwrap();
    let (upstream, upstream_task) = start_echo_upstream().await.unwrap();
    let addr = proxy.local_addr();
    let url = format!("http://{upstream}/hello");
    runtime.set_intercept_filter(Some("~q")).unwrap();
    let held = tokio::spawn({
        let url = url.clone();
        async move { send_via_proxy(addr, &url, &upstream.to_string()).await }
    });
    let held_id = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(id) = runtime.intercepted_flows().first() {
                break *id;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    let id = INTERCEPT_PLUGIN_ID.parse().unwrap();
    runtime.set_plugin_enabled(&id, false).unwrap();
    assert!(!runtime.is_intercept_active());
    assert!(
        runtime
            .set_option("intercept_active", vec!["true".into()], false)
            .is_err()
    );
    assert!(
        tokio::time::timeout(
            Duration::from_secs(5),
            send_via_proxy(addr, &url, &upstream.to_string())
        )
        .await
        .unwrap()
        .unwrap()
        .contains("200 OK")
    );
    assert!(runtime.resume_flow(held_id, None).unwrap());
    assert!(
        tokio::time::timeout(Duration::from_secs(5), held)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .contains("200 OK")
    );
    runtime.set_plugin_enabled(&id, true).unwrap();
    assert!(!runtime.is_intercept_active());
    proxy.shutdown().await;
    upstream_task.abort();
}

#[tokio::test]
async fn example_plugins_load_rewrite_and_support_dynamic_lifecycle() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let examples = repo_root.join("plugins").join("examples");
    let plugins_dir = temp_dir("managed-plugins");
    let data_dir = temp_dir("plugin-data");

    // Pack the example plugins and list them in a local stand-in for the official index:
    // com.mitmora.* archives install only when the index has their exact SHA-256.
    let archives = temp_dir("archives");
    let mut entries = Vec::new();
    for name in ["api-rewrite", "locale-ja", "theme-sunset"] {
        let archive = archives.join(format!("{name}.mitmora-plugin"));
        let descriptor = pack_plugin(&examples.join(name), &archive).unwrap();
        entries.push(serde_json::json!({
            "id": descriptor.id().as_str(),
            "name": name,
            "version": descriptor.version().to_string(),
            "downloadUrl": format!("https://plugins.mitmora.com/{name}.mitmora-plugin"),
            "sha256": sha256_hex(&fs::read(&archive).unwrap()),
        }));
    }
    let official_index = data_dir.join("official-index.json");
    let index = serde_json::json!({ "schemaVersion": 1, "plugins": entries });
    fs::write(&official_index, index.to_string()).unwrap();

    let runtime = Arc::new(
        Runtime::build(RuntimeConfig {
            options: Options {
                listen_port: Some(0),
                ..Options::default()
            },
            plugins_dir: Some(plugins_dir.clone()),
            plugin_data_dir: Some(data_dir.clone()),
            official_plugin_repository: Some(format!("file://{}", official_index.display())),
            ..RuntimeConfig::default()
        })
        .unwrap(),
    );

    let preview = runtime
        .inspect_plugin_archive(&archives.join("api-rewrite.mitmora-plugin"))
        .unwrap();
    assert_eq!(preview.descriptor.id().as_str(), "com.mitmora.api-rewrite");
    assert!(preview.permissions.storage);

    // Install script + locale + theme example plugins dynamically while proxy is running!
    let proxy = runtime.start().await.unwrap();
    let proxy_addr = proxy.local_addr();

    let installed_script = runtime
        .install_plugin_archive(&archives.join("api-rewrite.mitmora-plugin"))
        .unwrap();
    assert_eq!(installed_script.status, PluginStatus::Loaded);
    // Directories cannot be verified, so official ids only install from listed archives.
    let refused = runtime
        .install_plugin_dir(&examples.join("locale-ja"))
        .unwrap_err();
    assert_eq!(refused.code, "plugin_install_failed");
    for name in ["locale-ja", "theme-sunset"] {
        let archive = archives.join(format!("{name}.mitmora-plugin"));
        runtime.install_plugin_archive(&archive).unwrap();
    }
    // An archive that differs from the listed one is refused.
    let altered = archives.join("altered.mitmora-plugin");
    let mut bytes = fs::read(archives.join("theme-sunset.mitmora-plugin")).unwrap();
    bytes.extend_from_slice(b"trailing");
    fs::write(&altered, bytes).unwrap();
    let refused = runtime.install_plugin_archive(&altered).unwrap_err();
    assert_eq!(refused.code, "plugin_not_official");

    let mut languages: Vec<_> = runtime
        .plugin_locales()
        .into_iter()
        .map(|locale| (locale.plugin.to_string(), locale.decl.code))
        .collect();
    languages.sort();
    assert_eq!(
        languages,
        [
            ("com.mitmora.locale.ja".into(), "ja".into()),
            ("com.mitmora.theme.sunset".into(), "zh-CN".into()),
        ]
    );
    assert_eq!(runtime.plugin_themes().len(), 1);
    assert_eq!(runtime.plugin_themes()[0].decl.id.as_str(), "sunset");

    // Manual update check: only the official repository can offer official plugins, and only
    // releases this version can run count.
    let index = |version: &str, api: &str| {
        serde_json::json!({ "schemaVersion": 1, "plugins": [{
            "id": "com.mitmora.api-rewrite",
            "name": "API Response Rewriter",
            "version": version,
            "apiVersion": api,
            "downloadUrl": "https://repo.local/api-rewrite.mitmora-plugin",
            "permissions": { "flows": "write" },
        }]})
        .to_string()
    };
    let impostor = data_dir.join("impostor-index.json");
    fs::write(&impostor, index("9.9.9", "^1")).unwrap();
    runtime.set_plugin_repositories(vec![format!("file://{}", impostor.display())]);
    assert_eq!(runtime.check_plugin_updates(), []);
    fs::write(&official_index, index("2.0.0", "^99")).unwrap();
    assert_eq!(runtime.check_plugin_updates(), []);
    fs::write(&official_index, index("1.1.0", "^1")).unwrap();
    let updates = runtime.check_plugin_updates();
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].available.to_string(), "1.1.0");
    assert!(updates[0].permissions.is_some());
    assert!(updates[0].repository_url.ends_with("official-index.json"));

    // Proxy a request matching `~d api.demo.local` and verify script rewrites it live.
    let (upstream_addr, upstream_task) = start_echo_upstream().await.unwrap();
    let url = format!("http://127.0.0.1:{}/hello", upstream_addr.port());
    let resp = send_via_proxy(proxy_addr, &url, "api.demo.local")
        .await
        .unwrap();
    assert!(resp.contains("X-Mitmora-Rewritten: true"), "resp={resp}");
    assert!(resp.contains(r#""rewriteCount":1"#), "resp={resp}");

    // Verify script MCP tool returns updated count.
    let pid: PluginId = "com.mitmora.api-rewrite".parse().unwrap();
    let stats = runtime
        .call_plugin_extension(&pid, "mcpTool", "stats", &serde_json::json!({}))
        .await
        .unwrap();
    assert_eq!(stats["rewriteCount"], 1);

    // Disable the plugin dynamically without restarting the proxy.
    runtime.set_plugin_enabled(&pid, false).unwrap();
    let resp2 = send_via_proxy(proxy_addr, &url, "api.demo.local")
        .await
        .unwrap();
    assert!(resp2.contains(r#"{"origin":true}"#), "resp2={resp2}");

    // Uninstall dynamically and confirm directory removal.
    assert!(runtime.uninstall_plugin(&pid).unwrap());
    assert!(!plugins_dir.join("com.mitmora.api-rewrite").exists());

    proxy.shutdown().await;
    upstream_task.abort();
    let _ = fs::remove_dir_all(&plugins_dir);
    let _ = fs::remove_dir_all(&data_dir);
    let _ = fs::remove_dir_all(&archives);
}

/// Counts calls in memory and in its storage.
fn write_counter(dir: &std::path::Path, id: &str, version: &str) {
    let descriptor = serde_json::json!({
        "id": id, "name": "Counter", "version": version,
        "compatibility": { "apiVersion": "^1" }, "main": "main.js",
        "permissions": { "storage": true },
        "actions": [{ "id": "count", "text": "Count", "groups": ["MainToolbar"] }],
    });
    fs::write(dir.join("plugin.json"), descriptor.to_string()).unwrap();
    let script = r#"
        let calls = 0;
        mitmora.onAction("count", () => {
            calls += 1;
            mitmora.storage.set("total", (mitmora.storage.get("total") || 0) + 1);
            return { version: "VERSION", calls, total: mitmora.storage.get("total") };
        });"#;
    fs::write(dir.join("main.js"), script.replace("VERSION", version)).unwrap();
}

#[tokio::test]
async fn a_change_to_one_plugin_leaves_the_others_running() {
    let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let data = tempfile::tempdir().unwrap();
    write_counter(first.path(), "test.first", "1.0.0");
    write_counter(second.path(), "test.second", "1.0.0");
    let runtime = Runtime::build(RuntimeConfig {
        dev_plugin_dirs: vec![first.path().into(), second.path().into()],
        plugin_data_dir: Some(data.path().into()),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let runtime = Arc::new(runtime);
    let id = |name: &str| name.parse::<PluginId>().unwrap();
    let count = async |name: &str| {
        let result = runtime
            .invoke_plugin_action(&id(name), "count", &serde_json::json!({}))
            .await
            .unwrap();
        let number = |key: &str| result[key].as_u64().unwrap();
        (number("calls"), number("total"))
    };
    assert_eq!(count("test.first").await, (1, 1));
    assert_eq!(count("test.second").await, (1, 1));

    // A stopped script starts over; its storage stays.
    runtime
        .set_plugin_enabled(&id("test.first"), false)
        .unwrap();
    runtime.set_plugin_enabled(&id("test.first"), true).unwrap();
    runtime.set_plugin_order(vec![id("test.second")]);
    assert_eq!(count("test.first").await, (1, 2));
    assert_eq!(count("test.second").await, (2, 2), "kept running");

    // So does one whose files change, here noticed by the development watcher.
    let watcher = runtime
        .spawn_dev_plugin_watcher(Duration::from_millis(20))
        .unwrap();
    let mut events = runtime.subscribe();
    write_counter(first.path(), "test.first", "2.0.0-changed");
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(BusEvent::PluginsReloaded) = events.recv().await
                && runtime.plugins().iter().any(|p| p.version.starts_with('2'))
            {
                break;
            }
        }
    })
    .await
    .unwrap();
    watcher.abort();
    assert_eq!(count("test.first").await, (1, 3));
    assert_eq!(count("test.second").await, (3, 3));

    // Reloading everything on request does restart everything.
    runtime.reload_plugins();
    assert_eq!(count("test.second").await, (1, 4));
}

#[tokio::test]
async fn external_rule_pack_resolves_map_local_files_inside_plugin_dir() {
    let pack_dir = temp_dir("rule-pack");
    fs::create_dir_all(pack_dir.join("responses")).unwrap();
    fs::write(
        pack_dir.join("responses/user.json"),
        r#"{"fromRulePackFile":true}"#,
    )
    .unwrap();
    fs::write(
        pack_dir.join("plugin.json"),
        r#"{
            "id": "com.mitmora.rulepack",
            "name": "Local File Rule Pack",
            "version": "1.0.0",
            "compatibility": { "apiVersion": "^1" },
            "extensions": {
                "mitmora.rule": [
                    {
                        "id": "mockUser",
                        "type": "mapLocal",
                        "match": "~d pack.local",
                        "url": "/user$",
                        "file": "responses/user.json"
                    }
                ]
            }
        }"#,
    )
    .unwrap();

    let runtime = Runtime::build(RuntimeConfig {
        options: Options {
            listen_port: Some(0),
            ..Options::default()
        },
        dev_plugin_dirs: vec![pack_dir.clone()],
        ..RuntimeConfig::default()
    })
    .unwrap();
    let proxy = runtime.start().await.unwrap();
    let resp = send_via_proxy(proxy.local_addr(), "http://pack.local/user", "pack.local")
        .await
        .unwrap();
    assert!(resp.contains("200 OK"), "resp={resp}");
    assert!(resp.contains(r#"{"fromRulePackFile":true}"#), "resp={resp}");

    proxy.shutdown().await;
    let _ = fs::remove_dir_all(&pack_dir);
}

#[tokio::test]
async fn ten_installed_script_plugins_keep_unmatched_forwarding_overhead_low() {
    let plugins_dir = temp_dir("perf-10-plugins");
    for i in 0..10 {
        let dir = plugins_dir.join(format!("com.mitmora.p{i}"));
        fs::create_dir_all(dir.join("dist")).unwrap();
        fs::write(
            dir.join("plugin.json"),
            format!(
                r#"{{
                    "id": "com.mitmora.p{i}",
                    "name": "Perf Plugin {i}",
                    "version": "1.0.0",
                    "compatibility": {{ "apiVersion": "^1" }},
                    "main": "dist/index.js",
                    "permissions": {{ "flows": "write" }},
                    "extensions": {{
                        "mitmora.flowHook": [
                            {{ "id": "hook", "hooks": ["request", "response"], "match": "~d unmatched-{i}.local" }}
                        ]
                    }}
                }}"#
            ),
        )
        .unwrap();
        fs::write(
            dir.join("dist/index.js"),
            r#"mitmora.onFlowHook("hook", () => ({ mark: "hit" }));"#,
        )
        .unwrap();
    }

    let runtime = Runtime::build(RuntimeConfig {
        options: Options {
            listen_port: Some(0),
            ..Options::default()
        },
        plugins_dir: Some(plugins_dir.clone()),
        ..RuntimeConfig::default()
    })
    .unwrap();
    assert_eq!(
        runtime
            .plugins()
            .iter()
            .filter(|p| !p.bundled && p.status == PluginStatus::Loaded)
            .count(),
        10
    );

    let (upstream_addr, upstream_task) = start_echo_upstream().await.unwrap();
    let proxy = runtime.start().await.unwrap();
    let url = format!("http://127.0.0.1:{}/bench", upstream_addr.port());

    // Warm up one request, then time 30 sequential proxied requests with 10 loaded script plugins.
    let _ = send_via_proxy(proxy.local_addr(), &url, "bench.local")
        .await
        .unwrap();
    let start = Instant::now();
    for _ in 0..30 {
        let resp = send_via_proxy(proxy.local_addr(), &url, "bench.local")
            .await
            .unwrap();
        assert!(resp.contains("200 OK"));
    }
    let avg = start.elapsed() / 30;
    // Forwarding overhead remains minimal when `match` filters skip QuickJS.
    assert!(
        avg < Duration::from_millis(50),
        "average proxied request latency with 10 plugins was {avg:?}"
    );

    proxy.shutdown().await;
    upstream_task.abort();
    let _ = fs::remove_dir_all(&plugins_dir);
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
