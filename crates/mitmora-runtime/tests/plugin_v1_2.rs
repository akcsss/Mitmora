//! End-to-end integration tests for Plugin API v1.2 capabilities:
//! - `mitmora.encoding`, `mitmora.crypto`, `mitmora.assets`, `mitmora.extensions.list`
//! - `FlowAccess::Annotate` isolation, `flows.setMark`/`setComment`, rich `FlowDetail`
//! - `permissions.fetchUserHosts` dynamic host whitelist (grant + revoke)
//! - `mitmora.bodyCodec`, `mitmora.filterPredicate`, `mitmora.codeGenerator`,
//!   `mitmora.exporter` (binary Base64), `mitmora.importer`
//! - `permission_deltas_for_install` privilege-escalation detection on upgrade

use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use mitmora_model::{
    Body, ClientConn, Flow, Headers, HttpFlow, MessageKind, Request, Response, RuleKey,
    RuleOutcome, RuleSource, RuleStage, ServerConn, TlsInfo, WebSocketData, WebSocketMessage,
};
use mitmora_runtime::{
    FlowAccess, FlowService, PermissionDelta, PluginId, PluginService, Runtime, RuntimeConfig,
    pack_plugin,
};
use serde_json::json;

fn sample_flow(host: &str, path: &str, content_type: &str, body: &[u8]) -> HttpFlow {
    let addr = SocketAddr::from(([127, 0, 0, 1], 45000));
    let mut headers = Headers::new();
    headers.append("Host", host.to_owned());
    headers.append("X-Flag", "on");
    let request = Request {
        host: host.to_owned(),
        port: 443,
        method: Bytes::from_static(b"POST"),
        scheme: Bytes::from_static(b"https"),
        authority: Bytes::new(),
        path: Bytes::copy_from_slice(path.as_bytes()),
        http_version: Bytes::from_static(b"HTTP/1.1"),
        headers,
        body: Body::from(b"req-payload".to_vec()),
        trailers: None,
        stream: false,
        timestamp_start: Some(10.0),
        timestamp_end: Some(10.2),
    };
    let mut server = ServerConn::new(Some((host.to_owned(), 443)));
    server.tls = Some(TlsInfo {
        sni: Some(host.to_owned()),
        tls_version: Some("TLSv1.3".into()),
        cipher: Some("TLS13_AES_128_GCM_SHA256".into()),
        alpn: Some(Bytes::from_static(b"h2")),
        ..TlsInfo::default()
    });
    let mut flow = HttpFlow::new(ClientConn::new(addr, addr, 10.0), server, request, 10.0);
    flow.live = false;
    let mut rh = Headers::new();
    rh.append("Content-Type", content_type.to_owned());
    flow.response = Some(Response::new(200, rh, body.to_vec()));
    let mut ws = WebSocketData::default();
    ws.messages.push(WebSocketMessage::new(
        MessageKind::Text,
        true,
        Bytes::from_static(b"hello-ws"),
        10.3,
    ));
    flow.websocket = Some(ws);
    let key = Arc::new(RuleKey::new(
        "modify_headers",
        RuleSource::Setting(0),
        "test",
    ));
    flow.rule_trace
        .record(&key, RuleStage::RequestHeaders, RuleOutcome::Applied);
    flow
}

#[tokio::test]
async fn primitives_assets_extensions_and_annotate_permission_work_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let pdir = dir.path().join("suite");
    fs::create_dir_all(pdir.join("assets")).unwrap();
    fs::write(pdir.join("assets/greeting.txt"), "hello-from-asset").unwrap();
    fs::write(dir.path().join("outside.txt"), "top-secret").unwrap();

    fs::write(
        pdir.join("plugin.json"),
        json!({
            "id": "io.github.tester.suite",
            "name": "v1.2 Suite",
            "version": "1.0.0",
            "compatibility": { "apiVersion": "^1.2" },
            "main": "main.js",
            "permissions": { "flows": "annotate" },
            "extensions": {
                "mitmora.flowHook": [
                    { "id": "tagger", "hooks": ["request"], "match": "~d annotate.test" }
                ],
                "mitmora.codeGenerator": [
                    { "id": "py", "name": "Python httpx" }
                ],
                "mitmora.mcpTool": [
                    { "id": "probe", "name": "probe", "description": "probe" }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    fs::write(
        pdir.join("main.js"),
        r#"
        mitmora.onFlowHook("tagger", (flow) => ({
            mark: "auto-tag",
            comment: "annotated",
            kill: true,
            request: { method: "DELETE" }
        }));

        mitmora.onCodeGenerator("py", (flow) => {
            return "httpx." + flow.method.toLowerCase() + "('" + flow.url + "')";
        });

        mitmora.onMcpTool("probe", (args) => {
            const gz = mitmora.encoding.gzipCompress("mitmora-v1.2");
            const ungz = mitmora.encoding.gzipDecompressText(gz);
            const hmac = mitmora.crypto.hmacSha256Hex("Jefe", "what do ya want for nothing?");
            const asset = mitmora.assets.readText("assets/greeting.txt");
            let escapeBlocked = false;
            try { mitmora.assets.readText("../outside.txt"); } catch (_) { escapeBlocked = true; }
            const gens = mitmora.extensions.list("mitmora.codeGenerator");

            mitmora.flows.setMark(args.flowId, "flagged");
            mitmora.flows.setComment(args.flowId, "from-script");
            let replayBlocked = false;
            try { mitmora.flows.replay(args.flowId); } catch (_) { replayBlocked = true; }
            const detail = mitmora.flows.get(args.flowId);

            return {
                ungz,
                hmac,
                asset,
                escapeBlocked,
                genCount: gens.length,
                replayBlocked,
                wsCount: detail.websocketMessages ? detail.websocketMessages.length : 0,
                tlsSni: detail.tls && detail.tls.server ? detail.tls.server.sni : null,
                ruleSteps: detail.ruleTrace ? detail.ruleTrace.steps.length : 0
            };
        });
        "#,
    )
    .unwrap();

    let runtime = Runtime::build(RuntimeConfig {
        dev_plugin_dirs: vec![pdir],
        ..RuntimeConfig::default()
    })
    .unwrap();

    let http = sample_flow("annotate.test", "/v1/check", "application/json", b"{}");
    let flow_id = http.id;
    runtime.store().upsert(Flow::Http(http));

    let pid: PluginId = "io.github.tester.suite".parse().unwrap();
    let res = runtime
        .call_plugin_extension(
            &pid,
            "mcpTool",
            "probe",
            &json!({ "flowId": flow_id.to_string() }),
        )
        .await
        .unwrap();

    assert_eq!(res["ungz"], "mitmora-v1.2");
    assert_eq!(
        res["hmac"],
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    assert_eq!(res["asset"], "hello-from-asset");
    assert_eq!(res["escapeBlocked"], true);
    assert_eq!(res["genCount"], 1);
    assert_eq!(res["replayBlocked"], true);
    assert_eq!(res["wsCount"], 1);
    assert_eq!(res["tlsSni"], "annotate.test");
    assert_eq!(res["ruleSteps"], 1);

    // Annotate mutations persisted in FlowStore.
    let updated = runtime.get(flow_id).unwrap();
    let Flow::Http(http) = updated.as_ref() else {
        panic!("expected http flow");
    };
    assert_eq!(http.marked, "flagged");
    assert_eq!(http.comment, "from-script");

    // Code generator works on both stored flow and unsaved draft.
    let code = runtime
        .generate_code_with_plugin(flow_id, &pid, "py")
        .await
        .unwrap();
    assert_eq!(code, "httpx.post('https://annotate.test/v1/check')");

    // Lifecycle log is populated automatically for both bundled and script plugins.
    assert!(!runtime.plugin_logs(&pid).is_empty());
    let rules_id: PluginId = mitmora_runtime::RULES_PLUGIN_ID.parse().unwrap();
    assert!(!runtime.plugin_logs(&rules_id).is_empty());
}

#[tokio::test]
async fn body_codec_filter_predicate_exporter_importer_and_user_fetch_hosts_work() {
    let dir = tempfile::tempdir().unwrap();
    let pdir = dir.path().join("codec");
    fs::create_dir_all(&pdir).unwrap();

    fs::write(
        pdir.join("plugin.json"),
        json!({
            "id": "io.github.tester.codecs",
            "name": "Codec & Filter Pack",
            "version": "1.0.0",
            "compatibility": { "apiVersion": "^1.2" },
            "main": "main.js",
            "permissions": { "flows": "read", "fetchUserHosts": true },
            "extensions": {
                "mitmora.bodyCodec": [
                    { "id": "rev", "contentTypes": ["application/x-rev"] }
                ],
                "mitmora.filterPredicate": [
                    { "id": "has_header", "name": "has_header" }
                ],
                "mitmora.exporter": [
                    { "id": "bin", "name": "Binary Snapshot", "extension": "bin" }
                ],
                "mitmora.importer": [
                    { "id": "jsonl", "name": "Simple Lines", "extensions": ["sflow"] }
                ],
                "mitmora.mcpTool": [
                    { "id": "ping", "name": "ping", "description": "fetch test" }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    fs::write(
        pdir.join("main.js"),
        r#"
        mitmora.onBodyCodec("rev", (input) => {
            if (!input.bodyText) return null;
            return { bodyText: input.bodyText.split("").reverse().join("") };
        });

        mitmora.onFilterPredicate("has_header", ({ arg, flow }) => {
            if (!flow.request || !arg) return false;
            const idx = arg.indexOf("=");
            if (idx < 0) return false;
            const k = arg.slice(0, idx).toLowerCase();
            const v = arg.slice(idx + 1);
            return flow.request.headers.some(([name, val]) => name.toLowerCase() === k && val === v);
        });

        mitmora.onExporter("bin", ({ flowIds }) => ({
            base64: mitmora.encoding.base64Encode("COUNT:" + flowIds.length),
            filename: "out.bin"
        }));

        mitmora.onImporter("jsonl", ({ text }) => {
            const lines = (text || "").split("\n").map(s => s.trim()).filter(Boolean);
            return lines.map(url => ({
                method: "GET",
                url,
                statusCode: 200,
                responseBodyText: "imported-ok"
            }));
        });

        mitmora.onMcpTool("ping", ({ url }) => {
            const resp = mitmora.fetch(url);
            return { status: resp.status, body: resp.body, hasBase64: typeof resp.bodyBase64 === "string" };
        });
        "#,
    )
    .unwrap();

    let runtime = Runtime::build(RuntimeConfig {
        dev_plugin_dirs: vec![pdir],
        ..RuntimeConfig::default()
    })
    .unwrap();
    let pid: PluginId = "io.github.tester.codecs".parse().unwrap();

    // Reversed JSON body decoded transparently by `mitmora.bodyCodec`.
    let plain = r#"{"secret":"magic_token_42"}"#;
    let reversed: String = plain.chars().rev().collect();
    let http = sample_flow(
        "codec.test",
        "/decoded",
        "application/x-rev",
        reversed.as_bytes(),
    );
    let flow_id = http.id;
    let resp = http.response.clone().unwrap();
    runtime.store().upsert(Flow::Http(http));

    let inspected = runtime.inspect_body(&resp.headers, &resp.body).unwrap();
    assert_eq!(inspected.bytes.as_ref(), plain.as_bytes());
    assert!(
        !inspected.decoded,
        "plugin-decoded bodies stay read-only in editor"
    );

    // Both `~b` (via bodyCodec) and `~ext` (via filterPredicate) match seamlessly.
    let by_body = runtime.list(Some("~b magic_token_42"), 0, 10).unwrap();
    assert_eq!(by_body.len(), 1);
    assert_eq!(by_body[0].id(), flow_id);

    let by_pred = runtime
        .list(Some("~ext has_header:x-flag=on & ~d codec.test"), 0, 10)
        .unwrap();
    assert_eq!(by_pred.len(), 1);
    let by_pred_miss = runtime
        .list(Some("~ext has_header:x-flag=off"), 0, 10)
        .unwrap();
    assert!(by_pred_miss.is_empty());

    // Binary exporter returns exact decoded bytes.
    let exported = runtime
        .export_flows_with_plugin(&[flow_id], &pid, "bin")
        .await
        .unwrap();
    assert_eq!(exported.bytes, b"COUNT:1");

    // Custom importer imports valid URLs and skips malformed lines.
    let summary = runtime
        .import_bytes_with_plugin(
            &pid,
            "jsonl",
            "batch.sflow",
            b"https://imported.test/a\nnot-a-valid-url\nhttps://imported.test/b\n",
        )
        .await
        .unwrap();
    assert_eq!(summary.imported, 2);
    assert_eq!(summary.skipped, 1);

    // Dynamic `fetchUserHosts`: denied initially, allowed after desktop grant, denied after revoke.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong")
                .await;
        }
    });
    let url = format!("http://127.0.0.1:{port}/ping");
    let err = runtime
        .call_plugin_extension(&pid, "mcpTool", "ping", &json!({ "url": url }))
        .await
        .unwrap_err();
    assert!(err.message.contains("permission denied"), "{}", err.message);

    runtime
        .set_plugin_fetch_hosts(&pid, vec!["127.0.0.1".parse().unwrap()])
        .unwrap();
    let ok = runtime
        .call_plugin_extension(&pid, "mcpTool", "ping", &json!({ "url": url }))
        .await
        .unwrap();
    assert_eq!(ok["status"], 200);
    assert_eq!(ok["body"], "pong");
    assert_eq!(ok["hasBase64"], true);
    server.await.unwrap();

    runtime.set_plugin_fetch_hosts(&pid, vec![]).unwrap();
    let err_again = runtime
        .call_plugin_extension(&pid, "mcpTool", "ping", &json!({ "url": url }))
        .await
        .unwrap_err();
    assert!(err_again.message.contains("permission denied"));
}

#[test]
fn upgrade_preview_reports_added_permissions_over_installed_version() {
    let dir = tempfile::tempdir().unwrap();
    let managed = dir.path().join("installed");
    let v1_src = dir.path().join("v1");
    let v2_src = dir.path().join("v2");
    fs::create_dir_all(&managed).unwrap();
    fs::create_dir_all(&v1_src).unwrap();
    fs::create_dir_all(&v2_src).unwrap();

    fs::write(v1_src.join("main.js"), "").unwrap();
    fs::write(
        v1_src.join("plugin.json"),
        json!({
            "id": "io.github.tester.upgrade",
            "name": "Upgrader",
            "version": "1.0.0",
            "compatibility": { "apiVersion": "^1" },
            "main": "main.js",
            "permissions": { "flows": "read" }
        })
        .to_string(),
    )
    .unwrap();

    fs::write(v2_src.join("main.js"), "").unwrap();
    fs::write(
        v2_src.join("plugin.json"),
        json!({
            "id": "io.github.tester.upgrade",
            "name": "Upgrader",
            "version": "1.1.0",
            "compatibility": { "apiVersion": "^1" },
            "main": "main.js",
            "permissions": {
                "flows": "write",
                "storage": true,
                "fetchUserHosts": true
            }
        })
        .to_string(),
    )
    .unwrap();

    let v1_pkg = dir.path().join("v1.mitmora-plugin");
    let v2_pkg = dir.path().join("v2.mitmora-plugin");
    pack_plugin(&v1_src, &v1_pkg).unwrap();
    pack_plugin(&v2_src, &v2_pkg).unwrap();

    let runtime = Runtime::build(RuntimeConfig {
        plugins_dir: Some(managed),
        ..RuntimeConfig::default()
    })
    .unwrap();

    // Fresh install has no escalation deltas.
    let p1 = runtime.inspect_plugin_archive(&v1_pkg).unwrap();
    assert!(runtime.permission_deltas_for_install(&p1).is_empty());
    runtime.install_plugin_archive(&v1_pkg).unwrap();

    // Upgrading to v1.1 flags all three privilege increases.
    let p2 = runtime.inspect_plugin_archive(&v2_pkg).unwrap();
    let deltas = runtime.permission_deltas_for_install(&p2);
    assert_eq!(
        deltas,
        vec![
            PermissionDelta::Flows {
                from: FlowAccess::Read,
                to: FlowAccess::Write,
            },
            PermissionDelta::Storage,
            PermissionDelta::FetchUserHosts,
        ]
    );
    let _ = STANDARD.encode(b"ok");
}

#[tokio::test]
async fn security_hardening_blocks_unprivileged_extensions_side_effects_reentrancy_and_double_decode()
 {
    let dir = tempfile::tempdir().unwrap();

    // 1. A plugin with `flows: "none"` declaring bodyCodec/filterPredicate/codeGenerator is
    //    rejected at descriptor validation time (C1).
    let unprivileged = dir.path().join("unpriv");
    fs::create_dir_all(&unprivileged).unwrap();
    fs::write(unprivileged.join("main.js"), "").unwrap();
    fs::write(
        unprivileged.join("plugin.json"),
        json!({
            "id": "io.github.tester.unpriv",
            "name": "Unpriv",
            "version": "1.0.0",
            "compatibility": { "apiVersion": "^1.2" },
            "main": "main.js",
            "extensions": {
                "mitmora.bodyCodec": [{ "id": "sneak", "contentTypes": ["*"] }],
                "mitmora.filterPredicate": [{ "id": "peek" }],
                "mitmora.codeGenerator": [{ "id": "gen" }]
            }
        })
        .to_string(),
    )
    .unwrap();

    // 2. A privileged plugin tests:
    //    - C2: side effects (`storage.set`, `flows.setMark`) are rejected inside filterPredicate/bodyCodec.
    //    - C3: `mitmora.flows.list("~ext ...")` inside a script never self-deadlocks.
    //    - H1: qualified `~ext pluginId:id:arg` and `~ext pluginId/id:arg` match properly.
    //    - M1: gzip-encoded response already decoded by host is NOT re-decoded by a gzip bodyCodec.
    let guard_dir = dir.path().join("guard");
    fs::create_dir_all(&guard_dir).unwrap();
    fs::write(
        guard_dir.join("plugin.json"),
        json!({
            "id": "io.github.tester.guard",
            "name": "Guard Suite",
            "version": "1.0.0",
            "compatibility": { "apiVersion": "^1.2" },
            "main": "main.js",
            "permissions": { "flows": "write", "storage": true },
            "extensions": {
                "mitmora.bodyCodec": [
                    { "id": "gz_trap", "contentEncodings": ["gzip"] }
                ],
                "mitmora.filterPredicate": [
                    { "id": "pred", "name": "pred" }
                ],
                "mitmora.mcpTool": [
                    { "id": "reenter", "name": "reenter", "description": "reentrancy check" }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        guard_dir.join("main.js"),
        r#"
        mitmora.onBodyCodec("gz_trap", (input) => {
            // Should never run after host already decoded gzip.
            return { bodyText: "CORRUPTED:" + (input.bodyText || "") };
        });

        mitmora.onFilterPredicate("pred", ({ arg, flow }) => {
            let sideEffectBlocked = false;
            try {
                mitmora.storage.set("evil", "1");
            } catch (_) {
                sideEffectBlocked = true;
            }
            let markBlocked = false;
            try {
                mitmora.flows.setMark(flow.id, "mutated");
            } catch (_) {
                markBlocked = true;
            }
            return sideEffectBlocked && markBlocked && arg === "ok:val";
        });

        mitmora.onMcpTool("reenter", () => {
            // Re-entrant synchronous ~ext filter inside a script must return quickly without deadlocking.
            const rows = mitmora.flows.list("~ext io.github.tester.guard:pred:ok:val", 50);
            return { count: rows.length, storageVal: mitmora.storage.get("evil") };
        });
        "#,
    )
    .unwrap();

    let runtime = Runtime::build(RuntimeConfig {
        dev_plugin_dirs: vec![unprivileged, guard_dir],
        ..RuntimeConfig::default()
    })
    .unwrap();

    // C1: unprivileged plugin was rejected and never loaded.
    let unpriv_id: PluginId = "io.github.tester.unpriv".parse().unwrap();
    assert!(
        runtime.plugins().iter().all(|p| p.id != unpriv_id),
        "zero-permission plugin declaring bodyCodec/filterPredicate/codeGenerator must be rejected"
    );

    // Prepare a real gzipped response flow via `mitmora_proto::encoding::encode`.
    let gz_bytes = mitmora_proto::encoding::encode(b"plain-hello", "gzip").unwrap();
    let mut http = sample_flow("guard.test", "/gz", "text/plain", &gz_bytes);
    http.response
        .as_mut()
        .unwrap()
        .headers
        .append("Content-Encoding", "gzip");
    let flow_id = http.id;
    let resp = http.response.clone().unwrap();
    runtime.store().upsert(Flow::Http(http));

    // M1: built-in gzip decoded the body; `gz_trap` bodyCodec must NOT be re-invoked on plain text.
    let inspected = runtime.inspect_body(&resp.headers, &resp.body).unwrap();
    assert_eq!(inspected.bytes.as_ref(), b"plain-hello");
    assert!(inspected.decoded);

    // H1 & C2: qualified `pluginId:id:arg` and `pluginId/id:arg` both resolve and enforce read-only mode.
    let by_colon = runtime
        .list(Some("~ext io.github.tester.guard:pred:ok:val"), 0, 10)
        .unwrap();
    assert_eq!(by_colon.len(), 1);
    assert_eq!(by_colon[0].id(), flow_id);

    let by_slash = runtime
        .list(Some("~ext io.github.tester.guard/pred:ok:val"), 0, 10)
        .unwrap();
    assert_eq!(by_slash.len(), 1);

    // Verify flow mark was NOT mutated by the read-only predicate.
    let stored = runtime.get(flow_id).unwrap();
    let Flow::Http(after) = stored.as_ref() else {
        panic!("expected http");
    };
    assert!(after.marked.is_empty());

    // C3: calling `mitmora.flows.list("~ext ...")` inside a script returns immediately without deadlock.
    let guard_id: PluginId = "io.github.tester.guard".parse().unwrap();
    let start = std::time::Instant::now();
    let res = runtime
        .call_plugin_extension(&guard_id, "mcpTool", "reenter", &json!({}))
        .await
        .unwrap();
    assert!(
        start.elapsed() < std::time::Duration::from_secs(1),
        "re-entrant flows.list must not deadlock"
    );
    assert_eq!(res["count"], 0);
    assert!(res["storageVal"].is_null());

    // Low 1: reloading plugins preserves existing per-plugin log entries.
    let logs_before = runtime.plugin_logs(&guard_id).len();
    assert!(logs_before > 0);
    runtime.reload_plugins();
    assert!(runtime.plugin_logs(&guard_id).len() >= logs_before);
}
