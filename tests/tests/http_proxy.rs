//! End-to-end: a real HTTP client (reqwest) talks to a real HTTP server (hyper) through the
//! Mitmora runtime, and the flows end up in the store.
#![allow(clippy::unwrap_used, reason = "integration tests fail by panicking")]

use mitmora_model::Flow;
use mitmora_runtime::Runtime;
use mitmora_tests::{spawn_echo_upstream, start_runtime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn client_via(proxy: std::net::SocketAddr) -> reqwest::Client {
    reqwest::Client::builder()
        .proxy(reqwest::Proxy::http(format!("http://{proxy}")).unwrap())
        .build()
        .unwrap()
}

async fn wait_for_open_stream(runtime: &Runtime, prefix: &[u8]) {
    loop {
        let flows = runtime.store().list(0, 1);
        if let Some(Flow::Http(flow)) = flows.first().map(AsRef::as_ref)
            && flow
                .response
                .as_ref()
                .is_some_and(|response| response.body.as_bytes() == prefix)
        {
            assert!(flow.live);
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn requests_pass_through_and_are_recorded() {
    let upstream = spawn_echo_upstream().await.unwrap();
    let (runtime, proxy) = start_runtime().await.unwrap();
    let client = client_via(proxy.local_addr());

    let get = client
        .get(format!("http://{upstream}/hello?x=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(get.headers()["x-upstream"], "hyper");
    assert_eq!(get.text().await.unwrap(), "GET /hello?x=1 ");
    let post = client
        .post(format!("http://{upstream}/submit"))
        .body("payload")
        .send()
        .await
        .unwrap();
    assert_eq!(post.text().await.unwrap(), "POST /submit payload");

    let flows = runtime.store().list(0, 10);
    assert_eq!(flows.len(), 2);
    let Flow::Http(flow) = flows[1].as_ref() else {
        unreachable!()
    };
    assert_eq!(flow.request.url(), format!("http://{upstream}/submit"));
    assert_eq!(flow.request.body.as_bytes(), b"payload");
    assert_eq!(flow.response.as_ref().unwrap().status_code, 200);
    proxy.shutdown().await;
}

#[tokio::test]
async fn large_bodies_round_trip_intact() {
    let upstream = spawn_echo_upstream().await.unwrap();
    let (_runtime, proxy) = start_runtime().await.unwrap();
    let body: String = (0..1_000_000)
        .map(|i| char::from(b'a' + (i % 26) as u8))
        .collect();

    let response = client_via(proxy.local_addr())
        .put(format!("http://{upstream}/big"))
        .body(body.clone())
        .send()
        .await
        .unwrap();

    assert_eq!(response.text().await.unwrap(), format!("PUT /big {body}"));
    proxy.shutdown().await;
}

#[tokio::test]
async fn event_stream_updates_are_recorded_while_upstream_waits() {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let (next, send_next) = tokio::sync::oneshot::channel();
        let (finish, wait_finish) = tokio::sync::oneshot::channel();
        let upstream = tokio::spawn(async move {
            let (mut peer, _) = upstream.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(peer.read_u8().await.unwrap());
            }
            peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\nB\r\ndata: one\n\n\r\n").await.unwrap();
            send_next.await.unwrap();
            peer.write_all(b"B\r\ndata: two\n\n\r\n").await.unwrap();
            wait_finish.await.unwrap();
            peer.write_all(b"0\r\n\r\n").await.unwrap();
        });
        let (runtime, proxy) = start_runtime().await.unwrap();
        let client = client_via(proxy.local_addr());
        let mut response = client.get(format!("http://{address}/events")).send().await.unwrap();
        assert_eq!(response.chunk().await.unwrap().unwrap().as_ref(), b"data: one\n\n");
        wait_for_open_stream(&runtime, b"data: one\n\n").await;
        next.send(()).unwrap();
        assert_eq!(response.chunk().await.unwrap().unwrap().as_ref(), b"data: two\n\n");
        wait_for_open_stream(&runtime, b"data: one\n\ndata: two\n\n").await;
        finish.send(()).unwrap();
        assert!(response.chunk().await.unwrap().is_none());
        upstream.await.unwrap();
        proxy.shutdown().await;
    }).await.unwrap();
}
