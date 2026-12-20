//! Desktop rules through a real proxy and the same engine's side-effect-free preview.

use std::time::{Duration, Instant};

use mitmora_model::{Flow, RuleOutcome, RuleSource, RuleStage};
use mitmora_runtime::{
    FieldKind, FieldRule, GroupAction, MessageSide, NamedRule, NetworkAction, NetworkRule,
    RuleGroup, RuleOptions, Runtime,
};
use tokio::net::TcpListener;

use super::{config, echo_server, get};

fn group(rules: Vec<NamedRule>) -> RuleGroup {
    RuleGroup {
        name: "Local".into(),
        enabled: true,
        exclusive: false,
        rules,
    }
}

fn network(path: &str, action: NetworkAction, amount: u64) -> NamedRule {
    NamedRule {
        name: path.into(),
        enabled: true,
        action: GroupAction::Network(NetworkRule {
            filter: format!("~u {path}"),
            tunnel: false,
            action,
            amount,
        }),
    }
}

#[tokio::test]
async fn preview_is_isolated_and_validated_groups_survive_restart() {
    let folder = tempfile::tempdir().unwrap();
    let open = || {
        let mut cfg = config(RuleOptions::default());
        cfg.settings_file = Some(folder.path().join("settings.json"));
        Runtime::build(cfg).unwrap()
    };
    let runtime = open();
    let proxy = runtime.start().await.unwrap();
    let url = format!("http://127.0.0.1:{}/test", echo_server().await);
    let original = get(proxy.local_addr(), &url).await;
    assert!(original.contains("Server: echo"));
    let id = runtime.store().list(0, 1)[0].id();
    let rule = NamedRule {
        name: "Override".into(),
        enabled: true,
        action: GroupAction::Field(FieldRule {
            filter: "~all".into(),
            condition: None,
            side: MessageSide::Response,
            field: FieldKind::Header,
            name: "Server".into(),
            value: "{{method}}-mock".into(),
        }),
    };
    let preview = runtime.preview_rule(id, rule.clone()).await.unwrap();
    assert_eq!(preview.diff.response_headers[0].left, ["echo"]);
    assert_eq!(preview.diff.response_headers[0].right, ["GET-mock"]);
    assert_eq!(preview.trace.steps()[0].stage, RuleStage::ResponseHeaders);
    assert!(runtime.rule_groups().is_empty());
    let stored = runtime.store().get(id).unwrap();
    let Flow::Http(stored) = stored.as_ref() else {
        unreachable!()
    };
    assert_eq!(
        stored.response.as_ref().unwrap().headers.get("server"),
        Some(&b"echo"[..])
    );
    assert!(stored.rule_trace.steps().is_empty());

    let groups = vec![group(vec![rule])];
    runtime.set_rule_groups(groups.clone()).unwrap();
    let invalid = network("/slow", NetworkAction::Delay, 0);
    assert!(runtime.set_rule_groups(vec![group(vec![invalid])]).is_err());
    assert_eq!(runtime.rule_groups(), groups);
    let updated = get(proxy.local_addr(), &url).await;
    assert!(updated.contains("Server: GET-mock"), "{updated}");
    let stored = runtime.store().list(1, 1);
    let Flow::Http(stored) = stored[0].as_ref() else {
        unreachable!()
    };
    let step = &stored.rule_trace.steps()[0];
    assert_eq!(step.outcome, RuleOutcome::Applied);
    assert!(matches!(&step.key.source, RuleSource::Group { group, rule }
        if &**group == "Local" && &**rule == "Override"));
    proxy.shutdown().await;
    drop(runtime);
    assert_eq!(open().rule_groups(), groups);
}

#[tokio::test]
async fn timeout_and_immediate_disconnect_never_reach_the_origin() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", origin.local_addr().unwrap());
    let runtime = Runtime::build(config(RuleOptions::default())).unwrap();
    runtime
        .set_rule_groups(vec![group(vec![
            network("/timeout", NetworkAction::Timeout, 80),
            network("/off", NetworkAction::Disconnect, 0),
        ])])
        .unwrap();
    let proxy = runtime.start().await.unwrap();
    let start = Instant::now();
    let requests = async {
        assert!(
            get(proxy.local_addr(), &format!("{base}/timeout"))
                .await
                .is_empty()
        );
        assert!(start.elapsed() >= Duration::from_millis(75));
        assert!(
            get(proxy.local_addr(), &format!("{base}/off"))
                .await
                .is_empty()
        );
    };
    tokio::select! {
        () = requests => {}
        _ = origin.accept() => panic!("simulated failures must not contact the origin"),
        _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("client not disconnected"),
    }
    proxy.shutdown().await;
}

#[tokio::test]
async fn delayed_and_interrupted_downloads_work_with_either_body_strategy() {
    let port = echo_server().await;
    for threshold in [None, Some(1)] {
        let mut cfg = config(RuleOptions::default());
        cfg.options.stream_large_bodies = threshold;
        let runtime = Runtime::build(cfg).unwrap();
        runtime
            .set_rule_groups(vec![group(vec![
                network("/wait", NetworkAction::Delay, 80),
                network("/cut", NetworkAction::Disconnect, 5),
                network("/limit", NetworkAction::Download, 1),
            ])])
            .unwrap();
        let proxy = runtime.start().await.unwrap();
        let base = format!("http://127.0.0.1:{port}");
        let start = Instant::now();
        let reply = get(proxy.local_addr(), &format!("{base}/wait")).await;
        assert!(reply.contains("GET /wait"));
        assert!(start.elapsed() >= Duration::from_millis(75));

        let start = Instant::now();
        let reply = get(
            proxy.local_addr(),
            &format!("{base}/limit/{}", "a".repeat(160)),
        )
        .await;
        assert!(reply.contains("GET /limit/"));
        assert!(start.elapsed() >= Duration::from_millis(150));

        let reply = get(proxy.local_addr(), &format!("{base}/cut")).await;
        assert_eq!(reply.split_once("\r\n\r\n").unwrap().1, "GET /");
        let recorded = runtime.store().list(2, 1);
        let Flow::Http(interrupted) = recorded[0].as_ref() else {
            unreachable!()
        };
        assert!(
            interrupted
                .error
                .as_ref()
                .is_some_and(|e| e.msg.contains("Simulated disconnect"))
        );
        proxy.shutdown().await;
    }
}

#[tokio::test]
async fn a_connect_timeout_applies_before_the_tls_handshake() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };

    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    let runtime = Runtime::build(config(RuleOptions::default())).unwrap();
    let rule = NamedRule {
        name: "Tunnel".into(),
        enabled: true,
        action: GroupAction::Network(NetworkRule {
            filter: "~m CONNECT".into(),
            tunnel: true,
            action: NetworkAction::Timeout,
            amount: 80,
        }),
    };
    runtime.set_rule_groups(vec![group(vec![rule])]).unwrap();
    let proxy = runtime.start().await.unwrap();
    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let head = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    let start = Instant::now();
    client.write_all(head.as_bytes()).await.unwrap();
    let mut response = [0u8; 1];
    tokio::select! {
        n = client.read(&mut response) => assert_eq!(n.unwrap(), 0),
        _ = origin.accept() => panic!("the CONNECT request reached the server"),
        _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("tunnel still open"),
    }
    assert!(start.elapsed() >= Duration::from_millis(75));
    proxy.shutdown().await;
}

#[tokio::test]
async fn duplicate_saved_group_names_do_not_disable_the_rule_engine() {
    use mitmora_runtime::OptionService;

    let dir = tempfile::tempdir().unwrap();
    let settings = dir.path().join("settings.json");
    let duplicate = serde_json::json!({
        "ruleGroups": [
            { "name": "Dup", "enabled": true, "exclusive": false, "rules": [] },
            { "name": "Dup ", "enabled": true, "exclusive": false, "rules": [] }
        ]
    });
    std::fs::write(&settings, serde_json::to_vec_pretty(&duplicate).unwrap()).unwrap();
    let mut cfg = config(RuleOptions {
        modify_headers: vec!["/~q/X-Base/active".into()],
        ..Default::default()
    });
    cfg.settings_file = Some(settings);
    let runtime = Runtime::build(cfg).unwrap();
    let groups = runtime.rule_groups();
    assert_eq!(groups.len(), 2);
    assert!(groups[0].enabled);
    assert!(!groups[1].enabled);
    assert_ne!(groups[0].name, groups[1].name);
    // Base CLI rules and subsequent rule updates must remain functional.
    runtime
        .set_option("modify_headers", vec!["/~q/X-Updated/1".into()], false)
        .unwrap();
    let proxy = runtime.start().await.unwrap();
    let url = format!("http://127.0.0.1:{}/dup", echo_server().await);
    let reply = get(proxy.local_addr(), &url).await;
    assert!(reply.contains("GET /dup"), "{reply}");
    proxy.shutdown().await;
}
