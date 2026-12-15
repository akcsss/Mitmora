//! Large bodies are streamed (`stream_large_bodies`) instead of buffered, and the flow keeps
//! their beginning.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail by panicking"
)]

mod common;

use std::sync::Arc;

use async_trait::async_trait;
use common::{Client, Recorder, Upstream, start_proxy};
use mitmora_model::{Body, HttpFlow};
use mitmora_proxy::{Addon, Options};

const LARGE: usize = 200 * 1024;
const KEPT: usize = 64 * 1024;

fn streaming(threshold: u64) -> Options {
    Options {
        stream_large_bodies: Some(threshold),
        ..Options::default()
    }
}

fn large_response() -> Vec<u8> {
    let mut response = format!("HTTP/1.1 200 OK\r\nContent-Length: {LARGE}\r\n\r\n").into_bytes();
    response.extend(std::iter::repeat_n(b'x', LARGE));
    response
}

fn assert_truncated(body: &Body, size: usize) {
    let Body::Truncated {
        prefix,
        size: total,
    } = body
    else {
        panic!("expected a truncated body, got {} bytes", body.len());
    };
    assert_eq!((prefix.len(), *total), (KEPT, size as u64));
}

#[tokio::test]
async fn responses_above_the_threshold_are_streamed_and_truncated_in_the_flow() {
    let upstream = Upstream::start(Arc::new(|_| large_response())).await;
    let recorder = Arc::new(Recorder::default());
    let proxy = start_proxy(streaming(1024), vec![recorder.clone()]).await;
    let mut client = Client::connect(&proxy).await;

    let port = upstream.port;
    client
        .send(format!("GET http://127.0.0.1:{port}/big HTTP/1.1\r\nHost: a\r\n\r\n").as_bytes())
        .await;
    let response = client.response("GET").await;

    assert_eq!(response.body.len(), LARGE);
    let flow = recorder.flows.lock().unwrap()[0].clone();
    let recorded = flow.response.unwrap();
    assert!(recorded.stream);
    assert_truncated(&recorded.body, LARGE);
    proxy.shutdown().await;
}

#[tokio::test]
async fn chunked_responses_switch_to_streaming_once_they_grow_large() {
    let upstream = Upstream::start(Arc::new(|_| {
        let chunk = vec![b'y'; 40 * 1024];
        let mut response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for _ in 0..5 {
            response.extend(format!("{:x}\r\n", chunk.len()).as_bytes());
            response.extend(&chunk);
            response.extend(b"\r\n");
        }
        response.extend(b"0\r\n\r\n");
        response
    }))
    .await;
    let recorder = Arc::new(Recorder::default());
    let proxy = start_proxy(streaming(50 * 1024), vec![recorder.clone()]).await;
    let mut client = Client::connect(&proxy).await;

    let port = upstream.port;
    client
        .send(format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: a\r\n\r\n").as_bytes())
        .await;
    let response = client.response("GET").await;

    assert_eq!(response.body.len(), 200 * 1024);
    let flow = recorder.flows.lock().unwrap()[0].clone();
    assert_truncated(&flow.response.unwrap().body, 200 * 1024);
    // The connection stays usable after a streamed chunked response.
    client
        .send(format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: a\r\n\r\n").as_bytes())
        .await;
    assert_eq!(client.response("GET").await.body.len(), 200 * 1024);
    proxy.shutdown().await;
}

#[tokio::test]
async fn request_bodies_above_the_threshold_are_streamed_upstream() {
    let upstream = Upstream::start(Arc::new(|request| {
        common::ok(&request.body.len().to_string())
    }))
    .await;
    let recorder = Arc::new(Recorder::default());
    let proxy = start_proxy(streaming(1024), vec![recorder.clone()]).await;
    let mut client = Client::connect(&proxy).await;

    let port = upstream.port;
    let mut request = format!(
        "POST http://127.0.0.1:{port}/upload HTTP/1.1\r\nHost: a\r\nContent-Length: {LARGE}\r\n\r\n"
    )
    .into_bytes();
    request.extend(std::iter::repeat_n(b'z', LARGE));
    client.send(&request).await;
    let response = client.response("POST").await;

    assert_eq!(response.body.as_bytes(), LARGE.to_string().as_bytes());
    let flow = recorder.flows.lock().unwrap()[0].clone();
    assert!(flow.request.stream);
    assert_truncated(&flow.request.body, LARGE);
    proxy.shutdown().await;
}

/// Streams every response, like a mitmproxy addon setting `flow.response.stream = True`.
struct StreamEverything;

#[async_trait]
impl Addon for StreamEverything {
    fn name(&self) -> &str {
        "stream-everything"
    }
    async fn response_headers(&self, flow: &mut HttpFlow) {
        if let Some(response) = &mut flow.response {
            response.stream = true;
        }
    }
}

#[tokio::test]
async fn addons_can_stream_small_bodies_which_are_kept_whole() {
    let upstream = Upstream::start(Arc::new(|_| common::ok("small"))).await;
    let recorder = Arc::new(Recorder::default());
    let addons: Vec<Arc<dyn Addon>> = vec![Arc::new(StreamEverything), recorder.clone()];
    let proxy = start_proxy(Options::default(), addons).await;
    let mut client = Client::connect(&proxy).await;

    let port = upstream.port;
    client
        .send(format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: a\r\n\r\n").as_bytes())
        .await;

    assert_eq!(client.response("GET").await.body.as_bytes(), b"small");
    let flow = recorder.flows.lock().unwrap()[0].clone();
    let response = flow.response.unwrap();
    assert!(response.stream);
    assert_eq!(response.body, Body::from("small"));
    proxy.shutdown().await;
}
