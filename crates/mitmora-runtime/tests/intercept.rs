//! Intercepted flows are held by the proxy and shown as intercepted in the store until they
//! are resumed.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests fail by panicking"
)]

use std::time::Duration;

use mitmora_model::{Flow, FlowId, HttpFlow};
use mitmora_runtime::{Options, Runtime, RuntimeConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn echo_path_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0u8; 1];
                if stream.read(&mut byte).await.unwrap() == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            let line = String::from_utf8_lossy(&head);
            let path = line.split(' ').nth(1).unwrap_or_default().to_owned();
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{path}",
                path.len()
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

async fn held(runtime: &Runtime) -> FlowId {
    for _ in 0..200 {
        if let [id] = runtime.interception().intercepted()[..] {
            return id;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("nothing was intercepted");
}

#[tokio::test]
async fn intercepted_requests_wait_for_the_user() {
    let port = echo_path_server().await;
    let runtime = Runtime::build(RuntimeConfig {
        options: Options {
            listen_port: Some(0),
            ..Options::default()
        },
        intercept: Some("~u /hold".into()),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let interception = runtime.interception();
    assert!(interception.is_active());
    let proxy = runtime.start().await.unwrap();

    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let request = format!(
        "GET http://127.0.0.1:{port}/hold HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let id = held(&runtime).await;
    let mut flow = stored(&runtime, id);
    assert!(flow.intercepted, "the store shows the flow as intercepted");

    flow.request.path = "/released".into();
    assert!(interception.resume(id, Some(flow)));
    let resumed = stored(&runtime, id);
    assert!(!resumed.intercepted);
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(
        response.ends_with(b"/released"),
        "{}",
        String::from_utf8_lossy(&response)
    );

    interception.set_filter(None).unwrap();
    assert!(!interception.is_active());
    assert!(interception.set_filter(Some("~bad")).is_err());
    proxy.shutdown().await;
}
