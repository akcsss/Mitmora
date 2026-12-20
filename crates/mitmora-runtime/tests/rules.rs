//! The bundled rule engine rewrites proxied flows, and the store records the result.
#![allow(clippy::unwrap_used, reason = "integration tests fail by panicking")]

use mitmora_model::Flow;
use std::sync::Arc;

use mitmora_runtime::{BuiltinPlugin, Error, Options, RuleOptions, Runtime, RuntimeConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[path = "rules/groups.rs"]
mod groups;

/// A server answering each connection's request with its head as the body.
async fn echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0u8; 1];
                    if stream.read(&mut byte).await.unwrap() == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nServer: echo\r\nContent-Length: {}\r\n\r\n",
                    head.len()
                );
                stream.write_all(reply.as_bytes()).await.unwrap();
                stream.write_all(&head).await.unwrap();
            });
        }
    });
    port
}

fn config(rules: RuleOptions) -> RuntimeConfig {
    RuntimeConfig {
        options: Options {
            listen_port: Some(0),
            ..Options::default()
        },
        rules,
        ..RuntimeConfig::default()
    }
}

async fn get(proxy: std::net::SocketAddr, url: &str) -> String {
    let mut client = TcpStream::connect(proxy).await.unwrap();
    let request = format!("GET {url} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    String::from_utf8(response).unwrap()
}

#[tokio::test]
async fn changed_http_port_serves_requests_with_live_rules() {
    use mitmora_runtime::{ModeService, OptionService};
    let origin = echo_server().await;
    let runtime = Runtime::build(config(RuleOptions::default())).unwrap();
    runtime.start_mode("regular").await.unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let proxy = runtime
        .set_proxy_port(port)
        .await
        .unwrap()
        .listen_addr
        .unwrap();
    runtime
        .set_option("modify_headers", vec!["/~q/X-Rule/added".into()], false)
        .unwrap();
    let response = get(proxy, &format!("http://127.0.0.1:{origin}/port")).await;
    assert!(response.to_lowercase().contains("x-rule: added"));
    runtime.stop_all_modes().await;
}

#[tokio::test]
async fn rules_rewrite_proxied_flows() {
    let port = echo_server().await;
    let mut rules = RuleOptions::default();
    rules
        .set("modify_headers", &["/~q/X-Rule/added", "/~s/Server/"])
        .unwrap();
    rules.set("block_list", &["/~u blocked/403"]).unwrap();
    let runtime = Runtime::build(config(rules)).unwrap();
    let proxy = runtime.start().await.unwrap();

    let echoed = get(proxy.local_addr(), &format!("http://127.0.0.1:{port}/ok")).await;
    assert!(echoed.contains("\r\nX-Rule: added\r\n"), "{echoed}");
    assert!(!echoed.contains("Server: echo"), "{echoed}");
    let definitions = runtime.rule_definitions();
    let stored = runtime.store().list(0, 1);
    let Flow::Http(stored) = stored[0].as_ref() else {
        unreachable!()
    };
    let steps = stored.rule_trace.steps();
    assert_eq!(steps.len(), 5);
    assert_eq!(steps[0].key, definitions[0].key);
    assert_eq!(steps[0].outcome, mitmora_model::RuleOutcome::Applied);
    assert_eq!(steps[4].stage, mitmora_model::RuleStage::ResponseHeaders);
    assert_eq!(steps[4].outcome, mitmora_model::RuleOutcome::Applied);
    let blocked = get(
        proxy.local_addr(),
        &format!("http://127.0.0.1:{port}/blocked"),
    )
    .await;
    assert!(
        blocked.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "{blocked}"
    );

    let recorded: Vec<u16> = runtime
        .store()
        .list(0, 10)
        .iter()
        .filter_map(|flow| match flow.as_ref() {
            Flow::Http(flow) => flow.response.as_ref().map(|response| response.status_code),
            _ => None,
        })
        .collect();
    assert_eq!(recorded, [200, 403]);
    proxy.shutdown().await;
}

#[test]
fn invalid_rules_stop_the_runtime_from_building() {
    let mut rules = RuleOptions::default();
    rules.set("map_remote", &["/(unclosed/x"]).unwrap();
    assert!(matches!(
        Runtime::build(config(rules)),
        Err(Error::Rules(_))
    ));
}

/// A rule pack shipped as a bundled plugin.
struct Pack;

impl BuiltinPlugin for Pack {
    fn descriptor(&self) -> &str {
        r#"{
            "id": "mitmora.test-pack",
            "name": "Test pack",
            "version": "1.0.0",
            "compatibility": { "apiVersion": "^1" },
            "extensions": { "mitmora.rule": [
                { "id": "tag", "type": "modifyHeaders", "match": "~q", "name": "X-Pack", "value": "on" },
                { "id": "teapot", "type": "block", "match": "~u /tea", "status": 418 },
                { "id": "file", "type": "mapLocal", "url": "x", "file": "x.json" }
            ]}
        }"#
    }
}

#[tokio::test]
async fn rules_of_plugins_apply_after_option_rules() {
    let port = echo_server().await;
    let runtime = Runtime::build(RuntimeConfig {
        plugins: vec![Arc::new(Pack)],
        ..config(RuleOptions::default())
    })
    .unwrap();
    let proxy = runtime.start().await.unwrap();

    let echoed = get(proxy.local_addr(), &format!("http://127.0.0.1:{port}/")).await;
    assert!(echoed.contains("\r\nX-Pack: on\r\n"), "{echoed}");
    let tea = get(proxy.local_addr(), &format!("http://127.0.0.1:{port}/tea")).await;
    assert!(tea.starts_with("HTTP/1.1 418 "), "{tea}");
    proxy.shutdown().await;
}
