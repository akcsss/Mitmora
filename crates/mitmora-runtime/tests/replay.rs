//! Replaying stored flows through the runtime.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests fail by panicking"
)]

use std::time::Duration;

use mitmora_model::{Flow, FlowId, HttpFlow, Replay};
use mitmora_runtime::{Options, ReplayError, Runtime, RuntimeConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A server answering every request with `hit <n>`, n counting its connections.
async fn counting_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut hits = 0;
        while let Ok((mut stream, _)) = listener.accept().await {
            hits += 1;
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0u8; 1];
                if stream.read(&mut byte).await.unwrap() == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            let body = format!("hit {hits}");
            let reply = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    port
}

fn stored(runtime: &Runtime, id: FlowId) -> HttpFlow {
    match runtime.store().get(id).unwrap().as_ref() {
        Flow::Http(flow) => flow.clone(),
        other => panic!("{other:?}"),
    }
}

/// Waits for the one stored flow to finish and returns its id.
async fn finished(runtime: &Runtime) -> FlowId {
    for _ in 0..200 {
        if let [flow] = &runtime.store().list(0, 10)[..]
            && let Flow::Http(flow) = flow.as_ref()
            && !flow.live
        {
            return flow.id;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no flow finished");
}

#[tokio::test]
async fn stored_flows_are_replayed_without_interception() {
    let port = counting_server().await;
    let runtime = Runtime::build(RuntimeConfig {
        options: Options {
            listen_port: Some(0),
            ..Options::default()
        },
        ..RuntimeConfig::default()
    })
    .unwrap();
    let proxy = runtime.start().await.unwrap();
    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let request = format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: x\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let id = finished(&runtime).await;
    runtime.interception().set_filter(Some("~all")).unwrap();

    let replay = runtime.replay(id).unwrap();
    assert!(
        stored(&runtime, id).live,
        "the store shows the replay at once"
    );
    assert_eq!(runtime.replay(id).err(), Some(ReplayError::Live));
    let replayed = replay.await;

    assert_eq!(replayed.is_replay, Some(Replay::Request));
    let body = replayed.response.unwrap().body.to_bytes();
    assert_eq!(&body[..], b"hit 2", "replays are not intercepted");
    let stored = stored(&runtime, id);
    assert!(!stored.live && stored.response.is_some());
    assert_eq!(
        runtime.replay(FlowId::new()).err(),
        Some(ReplayError::NotFound)
    );
    proxy.shutdown().await;
}

#[tokio::test]
async fn dropping_an_unpolled_replay_settles_the_flow_and_releases_the_claim() {
    let port = counting_server().await;
    let runtime = Runtime::build(RuntimeConfig {
        options: Options {
            listen_port: Some(0),
            ..Options::default()
        },
        ..RuntimeConfig::default()
    })
    .unwrap();
    let proxy = runtime.start().await.unwrap();
    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let request = format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: x\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let id = finished(&runtime).await;

    let replay = runtime.replay(id).unwrap();
    assert!(stored(&runtime, id).live);
    drop(replay);
    let settled = stored(&runtime, id);
    assert!(!settled.live, "a cancelled replay must not stay live");
    assert!(settled.error.is_some());

    // The claim is released: the flow can be replayed again and completes.
    let replayed = runtime.replay(id).unwrap().await;
    assert!(replayed.response.is_some());
    proxy.shutdown().await;
}
