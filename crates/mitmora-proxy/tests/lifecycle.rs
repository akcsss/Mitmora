//! How flows end when a peer leaves early, a kept connection turns out to be closed or the
//! server stops, and what the client gets when addons change a response head.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail by panicking"
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use common::{Client, Recorder, Upstream, ok, start_proxy};
use mitmora_model::{Body, Headers, HttpFlow, Response};
use mitmora_proxy::{Addon, Options, RunningProxy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

const SOON: Duration = Duration::from_secs(3);

/// A server that answers every connection with `reply` (after reading something), leaves it
/// open and reports when the proxy closes it.
struct Hanging {
    port: u16,
    closed: mpsc::UnboundedReceiver<()>,
}

impl Hanging {
    async fn start(reply: &'static [u8]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (report, closed) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let report = report.clone();
                tokio::spawn(async move {
                    let mut buf = [0; 4096];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream.write_all(reply).await;
                    while matches!(stream.read(&mut buf).await, Ok(read) if read > 0) {}
                    let _ = report.send(());
                });
            }
        });
        Self { port, closed }
    }

    async fn sees_close(&mut self) {
        timeout(SOON, self.closed.recv())
            .await
            .expect("the server connection must be closed");
    }
}

async fn get(proxy: &RunningProxy, port: u16) -> Client {
    let mut client = Client::connect(proxy).await;
    client.send(&request(port, "/")).await;
    client
}

fn request(port: u16, path: &str) -> Vec<u8> {
    format!("GET http://127.0.0.1:{port}{path} HTTP/1.1\r\nHost: a\r\n\r\n").into_bytes()
}

fn error(flow: &HttpFlow) -> &str {
    flow.error
        .as_ref()
        .map_or("no error", |error| error.msg.as_str())
}

const EVENTS: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: one\n\ndata: two\n\n";

#[tokio::test]
async fn requests_after_the_server_closed_its_idle_connection_succeed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&connections);
    tokio::spawn(async move {
        // Answers one request per connection and closes it, without announcing that.
        while let Ok((mut stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = bytes::BytesMut::new();
                let head = common::read_head(&mut stream, &mut buf).await.unwrap();
                let request = mitmora_proto::http1::parse_request_head(&head).unwrap();
                let size = mitmora_proto::http1::expected_body_size(&request, None).unwrap();
                let decoder = mitmora_proto::http1::BodyDecoder::new(size);
                let (body, _) = common::read_body(&mut stream, &mut buf, decoder).await;
                stream
                    .write_all(&ok(&body.len().to_string()))
                    .await
                    .unwrap();
            });
        }
    });
    let options = Options {
        stream_large_bodies: Some(1024),
        ..Options::default()
    };
    let proxy = start_proxy(options, Vec::new()).await;
    let mut client = get(&proxy, port).await;
    assert_eq!(client.response("GET").await.body.as_bytes(), b"0");

    // One buffered and one streamed body; neither request may be sent twice.
    for (method, size) in [("POST", 5), ("PUT", 100_000)] {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut request = format!(
            "{method} http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: a\r\nContent-Length: {size}\r\n\r\n"
        )
        .into_bytes();
        request.extend(std::iter::repeat_n(b'x', size));
        client.send(&request).await;
        let response = client.response(method).await;
        assert_eq!(
            (response.status_code, response.body.as_bytes()),
            (200, size.to_string().as_bytes()),
            "{method}"
        );
    }
    assert_eq!(connections.load(Ordering::SeqCst), 3);
    proxy.shutdown().await;
}

#[tokio::test]
async fn a_client_leaving_before_the_response_ends_the_server_connection() {
    let mut server = Hanging::start(b"").await;
    let recorder = Arc::new(Recorder::default());
    let proxy = start_proxy(Options::default(), vec![recorder.clone()]).await;

    let client = get(&proxy, server.port).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(client);

    server.sees_close().await;
    let flow = recorder.wait_for_flows(1).await;
    assert_eq!(error(&flow), "Client disconnected.");
    assert!(!flow.live);
    proxy.shutdown().await;
}

#[tokio::test]
async fn pipelined_requests_are_answered_in_order() {
    let upstream = Upstream::start(Arc::new(|request| {
        std::thread::sleep(Duration::from_millis(20));
        ok(&String::from_utf8_lossy(&request.path))
    }))
    .await;
    let proxy = start_proxy(Options::default(), Vec::new()).await;
    let mut client = Client::connect(&proxy).await;
    let both = [request(upstream.port, "/a"), request(upstream.port, "/b")].concat();
    client.send(&both).await;
    assert_eq!(client.response("GET").await.body.as_bytes(), b"/a");
    assert_eq!(client.response("GET").await.body.as_bytes(), b"/b");
    proxy.shutdown().await;
}

#[tokio::test]
async fn an_interrupted_stream_keeps_what_was_passed_on() {
    let expected = b"data: one\n\ndata: two\n\n";
    let mut server = Hanging::start(EVENTS).await;
    let recorder = Arc::new(Recorder::default());
    let proxy = start_proxy(Options::default(), vec![recorder.clone()]).await;

    // The client leaves while the server is silent.
    let mut client = get(&proxy, server.port).await;
    let mut received = vec![0; EVENTS.len()];
    client.stream.read_exact(&mut received).await.unwrap();
    drop(client);
    server.sees_close().await;
    let flow = recorder.wait_for_flows(1).await;
    assert_eq!(error(&flow), "Client disconnected.");
    let body = &flow.response.as_ref().unwrap().body;
    assert_eq!(body.as_bytes(), expected);
    assert!(body.is_truncated());

    // The server breaks off in the middle.
    let broken = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = broken.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = broken.accept().await.unwrap();
        let _ = stream.read(&mut [0; 1024]).await;
        let head =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 99\r\n\r\npart";
        stream.write_all(head).await.unwrap();
    });
    let mut client = get(&proxy, port).await;
    let mut received = Vec::new();
    client.stream.read_to_end(&mut received).await.unwrap();
    let flow = recorder.wait_for_flows(2).await;
    assert!(error(&flow).starts_with("Server connection failed"));
    assert_eq!(flow.response.unwrap().body.as_bytes(), b"part");
    proxy.shutdown().await;
}

/// Holds every request until someone decides about it, which nobody does here.
struct HoldRequests;

#[async_trait]
impl Addon for HoldRequests {
    fn name(&self) -> &str {
        "hold-requests"
    }
    async fn request(&self, flow: &mut HttpFlow) {
        if &flow.request.path[..] == b"/held" {
            flow.intercept();
        }
    }
}

#[tokio::test]
async fn stopping_the_proxy_ends_every_flow_through_its_hooks() {
    let waiting = Hanging::start(b"").await;
    let streaming = Hanging::start(EVENTS).await;
    let raw = Hanging::start(b"hello").await;
    let recorder = Arc::new(Recorder::default());
    let addons: Vec<Arc<dyn Addon>> = vec![Arc::new(HoldRequests), recorder.clone()];
    let proxy = start_proxy(Options::default(), addons).await;

    let _waiting = get(&proxy, waiting.port).await;
    let _streaming = get(&proxy, streaming.port).await;
    let mut held = Client::connect(&proxy).await;
    held.send(&request(waiting.port, "/held")).await;
    let mut tunnel = Client::tunnel(&proxy, &format!("127.0.0.1:{}", raw.port)).await;
    tunnel.send(b"\x00raw").await;
    let mut answer = [0; 5];
    tunnel.stream.read_exact(&mut answer).await.unwrap();
    // An idle connection has no flow to end.
    let _idle = Client::connect(&proxy).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(recorder.flows.lock().unwrap().is_empty());

    timeout(SOON, proxy.shutdown()).await.expect("stops soon");

    let flows = recorder.flows.lock().unwrap().clone();
    assert_eq!(flows.len(), 3);
    for flow in &flows {
        assert_eq!(error(flow), "Proxy stopped.");
        assert!(!flow.live);
    }
    assert!(flows.iter().any(|flow| {
        flow.response
            .as_ref()
            .is_some_and(|response| response.body.as_bytes().starts_with(b"data: one"))
    }));
    let tcp = recorder.tcp_flows.lock().unwrap().clone();
    assert_eq!(tcp.len(), 1);
    assert_eq!(tcp[0].messages.len(), 2);
    let reason = &tcp[0].error.as_ref().unwrap().msg;
    assert!(reason.contains("Proxy stopped."), "{reason}");
}

/// What an addon does to the response head.
type Change = fn(&mut HttpFlow);

struct OnHead(Change);

#[async_trait]
impl Addon for OnHead {
    fn name(&self) -> &str {
        "on-head"
    }
    async fn response_headers(&self, flow: &mut HttpFlow) {
        (self.0)(flow);
    }
}

fn respond(flow: &mut HttpFlow) {
    flow.response = Some(Response::new(403, Headers::new(), "short"));
}

fn replace_body(flow: &mut HttpFlow) {
    flow.response.as_mut().unwrap().set_body("short");
}

fn empty_body(flow: &mut HttpFlow) {
    flow.response.as_mut().unwrap().set_body(Vec::new());
}

fn no_content(flow: &mut HttpFlow) {
    flow.response = Some(Response::new(204, Headers::new(), Vec::new()));
}

#[tokio::test]
async fn an_answer_given_for_the_response_head_replaces_the_servers_body() {
    let cases: [(Change, u16, &str); 4] = [
        (respond, 403, "short"),
        (replace_body, 200, "short"),
        (empty_body, 200, ""),
        (no_content, 204, ""),
    ];
    for streamed in [false, true] {
        for (change, status, body) in cases {
            let upstream = Upstream::start(Arc::new(|_| ok(&"U".repeat(60)))).await;
            let recorder = Arc::new(Recorder::default());
            let options = Options {
                stream_large_bodies: streamed.then_some(10),
                ..Options::default()
            };
            let addons: Vec<Arc<dyn Addon>> = vec![Arc::new(OnHead(change)), recorder.clone()];
            let proxy = start_proxy(options, addons).await;
            // The same connection carries on, so nothing may be left over on it.
            let mut client = Client::connect(&proxy).await;
            for _ in 0..2 {
                client.send(&request(upstream.port, "/")).await;
                let response = client.response("GET").await;
                assert_eq!(response.status_code, status);
                assert_eq!(response.body.as_bytes(), body.as_bytes());
                assert!(client.buf.is_empty(), "{:?}", client.buf);
            }
            let recorded = recorder.wait_for_flows(2).await.response.unwrap();
            assert_eq!(recorded.body.as_bytes(), body.as_bytes());
            proxy.shutdown().await;
        }
    }
}

#[tokio::test]
async fn streamed_bodies_use_the_framing_the_client_was_told() {
    let upstream = Upstream::start(Arc::new(|_| {
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nsome data\r\n0\r\n\r\n".to_vec()
    }))
    .await;
    let unframed: Change = |flow| {
        let response = flow.response.as_mut().unwrap();
        response.headers.remove("Transfer-Encoding");
        response.stream = true;
    };
    let proxy = start_proxy(Options::default(), vec![Arc::new(OnHead(unframed))]).await;
    let mut client = get(&proxy, upstream.port).await;
    // Without any framing the body lasts until the connection closes.
    let mut received = Vec::new();
    timeout(SOON, client.stream.read_to_end(&mut received))
        .await
        .expect("the proxy closes the connection")
        .unwrap();
    assert_eq!(received, b"HTTP/1.1 200 OK\r\n\r\nsome data");
    proxy.shutdown().await;
}

#[tokio::test]
async fn a_silent_upstream_proxy_times_out() {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = silent.local_addr().unwrap();
    let options = Options {
        mode: vec![format!("upstream:http://{address}")],
        ..Options::default()
    };
    let proxy = start_proxy(options, Vec::new()).await;
    let accepting = async {
        let (mut stream, _) = silent.accept().await.unwrap();
        let mut buf = bytes::BytesMut::new();
        common::read_head(&mut stream, &mut buf).await.unwrap();
        // From here on everything waits for the timeout, which then comes at once.
        tokio::time::pause();
        stream
    };
    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    client
        .write_all(b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n")
        .await
        .unwrap();
    let _silent = accepting.await;
    let mut answer = String::new();
    client.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    assert!(answer.contains("did not answer HTTP CONNECT in time"));
    tokio::time::resume();
    proxy.shutdown().await;
}

#[tokio::test]
async fn replays_honour_an_answer_given_for_the_response_head() {
    use mitmora_model::{ClientConn, Request, ServerConn};
    use mitmora_proxy::{AddonChain, Proxy, TlsSettings};

    let upstream = Upstream::start(Arc::new(|_| ok(&"U".repeat(60)))).await;
    let tls = TlsSettings {
        certificates: Arc::new(mitmora_tls::CertStore::new(common::authority("CA"))),
        trusted_roots: rustls::RootCertStore::empty(),
    };
    let addons = AddonChain::new(vec![Arc::new(OnHead(respond))]);
    let proxy = Proxy::new(Options::default(), addons, tls).unwrap();
    let head = request(upstream.port, "/");
    let mut request: Request = mitmora_proto::http1::parse_request_head(&head).unwrap();
    request.authority = bytes::Bytes::new();
    let peer = ([127, 0, 0, 1], 1).into();
    let client = ClientConn::new(peer, peer, 0.0);
    let flow = HttpFlow::new(client, ServerConn::new(None), request, 0.0);
    let replayed = proxy.replay(flow).await;
    let response = replayed.response.unwrap();
    assert_eq!(response.status_code, 403);
    assert_eq!(response.body, Body::from("short"));
}
