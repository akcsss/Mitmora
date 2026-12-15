//! The runtime records proxied flows into the store.
#![allow(clippy::unwrap_used, reason = "integration tests fail by panicking")]

use mitmora_model::Flow;
use mitmora_runtime::{Options, Runtime, RuntimeConfig, StoreEvent};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn read_until_blank_line(stream: &mut TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    while !data.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        if stream.read(&mut byte).await.unwrap() == 0 {
            break;
        }
        data.push(byte[0]);
    }
    data
}

#[tokio::test]
async fn proxied_flow_is_recorded_with_response() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = upstream.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        read_until_blank_line(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
    });
    let options = Options {
        listen_port: Some(0),
        ..Options::default()
    };
    let runtime = Runtime::build(RuntimeConfig {
        options,
        ..RuntimeConfig::default()
    })
    .unwrap();
    let mut events = runtime.store().subscribe();
    let proxy = runtime.start().await.unwrap();

    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let request =
        format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(response.ends_with(b"\r\n\r\nok"));

    assert!(matches!(events.recv().await.unwrap(), StoreEvent::Added(_)));
    let flows = runtime.store().list(0, 10);
    assert_eq!(flows.len(), 1);
    let Flow::Http(flow) = flows[0].as_ref() else {
        unreachable!()
    };
    assert_eq!(flow.response.as_ref().map(|r| r.status_code), Some(200));
    assert!(!flow.live);
    proxy.shutdown().await;
}
