//! HTTP/2 clients through intercepted TLS, against HTTP/2 and HTTP/1 servers.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail by panicking"
)]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use common::{Client, Recorder, Upstream, authority, ok, roots, start_proxy_with_tls};
use h2::RecvStream;
use h2::client::SendRequest;
use http::{HeaderMap, Request};
use mitmora_model::{Body, HttpFlow, Response};
use mitmora_proxy::{Addon, Options, RunningProxy, TlsSettings};
use mitmora_tls::{AltName, CertStore, CertificateAuthority, LeafSpec, UpstreamTls, server_config};
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// What the test server answers.
struct Reply {
    status: u16,
    body: Bytes,
    trailers: Option<HeaderMap>,
    content_type: Option<&'static str>,
}

impl Reply {
    fn ok(body: impl Into<Bytes>) -> Self {
        Self {
            status: 200,
            body: body.into(),
            trailers: None,
            content_type: None,
        }
    }
}

/// Answers a request (head and body); `None` resets the stream.
type Handler = Arc<dyn Fn(&http::request::Parts, &Bytes) -> Option<Reply> + Send + Sync>;

/// An HTTPS server speaking only HTTP/2, with a certificate for `localhost`.
struct H2Upstream {
    port: u16,
    connections: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<(http::request::Parts, Bytes)>>>,
}

impl H2Upstream {
    async fn start(handler: Handler, authority: &CertificateAuthority) -> Self {
        let spec = LeafSpec {
            common_name: Some("localhost".to_owned()),
            alt_names: vec![AltName::from_host("localhost")],
            organization: None,
        };
        let config = server_config(authority.issue(&spec).unwrap(), Some(b"h2".to_vec()));
        let acceptor = TlsAcceptor::from(config.unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (count, log) = (Arc::clone(&connections), Arc::clone(&requests));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let (acceptor, handler, log) =
                    (acceptor.clone(), Arc::clone(&handler), Arc::clone(&log));
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut connection = h2::server::handshake(tls).await.unwrap();
                    while let Some(Ok((request, respond))) = connection.accept().await {
                        let (handler, log) = (Arc::clone(&handler), Arc::clone(&log));
                        tokio::spawn(answer(request, respond, handler, log));
                    }
                });
            }
        });
        Self {
            port,
            connections,
            requests,
        }
    }
}

async fn answer(
    request: Request<RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    handler: Handler,
    log: Arc<Mutex<Vec<(http::request::Parts, Bytes)>>>,
) {
    let (parts, body) = request.into_parts();
    let (body, _) = read_body(body).await;
    let reply = handler(&parts, &body);
    log.lock().unwrap().push((parts, body));
    let Some(reply) = reply else {
        respond.send_reset(h2::Reason::INTERNAL_ERROR);
        return;
    };
    let mut head = http::Response::builder().status(reply.status);
    if let Some(value) = reply.content_type {
        head = head.header(http::header::CONTENT_TYPE, value);
    }
    let head = head.body(()).unwrap();
    let mut stream = respond.send_response(head, false).unwrap();
    stream
        .send_data(reply.body, reply.trailers.is_none())
        .unwrap();
    if let Some(trailers) = reply.trailers {
        stream.send_trailers(trailers).unwrap();
    }
}

async fn read_body(mut body: RecvStream) -> (Bytes, Option<HeaderMap>) {
    let mut data = BytesMut::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
        data.extend_from_slice(&chunk);
    }
    (data.freeze(), body.trailers().await.unwrap())
}

/// A proxy with its own CA that trusts `server_ca`, and the roots its clients trust.
async fn intercepting_proxy(
    options: Options,
    addons: Vec<Arc<dyn Addon>>,
    server_ca: &CertificateAuthority,
) -> (RunningProxy, RootCertStore) {
    let proxy_ca = authority("Mitmora test proxy CA");
    let client_roots = roots(&proxy_ca);
    let tls = TlsSettings {
        certificates: Arc::new(CertStore::new(proxy_ca)),
        trusted_roots: roots(server_ca),
    };
    (
        start_proxy_with_tls(options, addons, tls).await,
        client_roots,
    )
}

/// Opens a TLS connection to `port` through the proxy, offering `h2` and `http/1.1`. Returns
/// the negotiated protocol and, for `h2`, a client.
async fn connect(
    proxy: &RunningProxy,
    port: u16,
    roots: RootCertStore,
) -> (Vec<u8>, Option<SendRequest<Bytes>>) {
    let tunnel = Client::tunnel(proxy, &format!("127.0.0.1:{port}")).await;
    let config = UpstreamTls::verified(roots)
        .unwrap()
        .client_config(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let name = ServerName::try_from("localhost").unwrap();
    let tls = TlsConnector::from(config)
        .connect(name, tunnel.stream)
        .await
        .unwrap();
    let alpn = tls.get_ref().1.alpn_protocol().unwrap_or_default().to_vec();
    if alpn != b"h2" {
        return (alpn, None);
    }
    let (sender, connection) = h2::client::handshake(tls).await.unwrap();
    tokio::spawn(connection);
    (alpn, Some(sender))
}

async fn h2_client(proxy: &RunningProxy, port: u16, roots: RootCertStore) -> SendRequest<Bytes> {
    let (alpn, sender) = connect(proxy, port, roots).await;
    sender.unwrap_or_else(|| panic!("negotiated {:?} instead of h2", String::from_utf8(alpn)))
}

/// A response as the client received it.
struct Fetched {
    status: u16,
    body: Bytes,
    trailers: Option<HeaderMap>,
}

async fn fetch(sender: &SendRequest<Bytes>, request: Request<()>, body: &'static [u8]) -> Fetched {
    let mut sender = sender.clone().ready().await.unwrap();
    let (response, mut stream) = sender.send_request(request, body.is_empty()).unwrap();
    if !body.is_empty() {
        stream.send_data(Bytes::from_static(body), true).unwrap();
    }
    let (parts, body) = response.await.unwrap().into_parts();
    let (body, trailers) = read_body(body).await;
    Fetched {
        status: parts.status.as_u16(),
        body,
        trailers,
    }
}

fn get(path: &str) -> Request<()> {
    Request::get(format!("https://localhost{path}"))
        .body(())
        .unwrap()
}

#[tokio::test]
async fn concurrent_streams_are_flows_sharing_one_server_connection() {
    let server_ca = authority("test server CA");
    let handler: Handler = Arc::new(|parts, _| Some(Reply::ok(format!("at {}", parts.uri.path()))));
    let upstream = H2Upstream::start(handler, &server_ca).await;
    let recorder = Arc::new(Recorder::default());
    let options = Options::default();
    let (proxy, roots) = intercepting_proxy(options, vec![recorder.clone()], &server_ca).await;
    let client = h2_client(&proxy, upstream.port, roots).await;

    let (a, b, c) = tokio::join!(
        fetch(&client, get("/a"), b""),
        fetch(&client, get("/b"), b""),
        fetch(&client, get("/c"), b"")
    );
    let bodies = [a.body, b.body, c.body];
    assert_eq!(bodies, ["at /a", "at /b", "at /c"]);
    assert_eq!(upstream.connections.load(Ordering::SeqCst), 1);

    let flow = recorder.wait_for_flows(3).await;
    assert!(flow.request.is_http2() && flow.response.as_ref().unwrap().is_http2());
    let path = String::from_utf8_lossy(&flow.request.path).into_owned();
    let url = format!("https://127.0.0.1:{}{path}", upstream.port);
    assert_eq!(flow.request.url(), url);
    assert_eq!(
        flow.request.pretty_url(),
        format!("https://localhost{path}")
    );
    let alpn = |tls: Option<&mitmora_model::TlsInfo>| tls.unwrap().alpn.clone().unwrap();
    assert_eq!(alpn(flow.client_conn.tls.as_ref()), "h2");
    assert_eq!(alpn(flow.server_conn.tls.as_ref()), "h2");
    proxy.shutdown().await;
}

#[tokio::test]
async fn http1_servers_get_one_converted_request_per_connection() {
    let server_ca = authority("test server CA");
    let upstream = Upstream::start_tls(Arc::new(|_| ok("from HTTP/1")), &server_ca).await;
    let recorder = Arc::new(Recorder::default());
    // Without upstream_cert the client picks h2 before the server's protocol is known.
    let options = Options {
        upstream_cert: false,
        ..Options::default()
    };
    let (proxy, roots) = intercepting_proxy(options, vec![recorder.clone()], &server_ca).await;
    let client = h2_client(&proxy, upstream.port, roots).await;

    let post = Request::post("https://localhost/form")
        .header("cookie", "a=1")
        .header("cookie", "b=2")
        .body(())
        .unwrap();
    let posted = fetch(&client, post, b"hello").await;
    assert_eq!(
        (posted.status, &posted.body[..]),
        (200, &b"from HTTP/1"[..])
    );
    fetch(&client, get("/again"), b"").await;

    assert_eq!(upstream.connections.load(Ordering::SeqCst), 2);
    let heads = upstream.request_heads();
    assert_eq!(
        heads[0],
        "POST /form HTTP/1.1\r\nHost: localhost\r\ncookie: a=1; b=2\r\ncontent-length: 5\r\n\r\n"
    );
    assert_eq!(
        upstream.requests.lock().unwrap()[0].1.body.as_bytes(),
        b"hello"
    );
    let flow = recorder.wait_for_flows(2).await;
    assert!(flow.request.is_http2());
    assert!(
        flow.response.unwrap().is_http11(),
        "recorded as the server sent it"
    );
    proxy.shutdown().await;
}

#[tokio::test]
async fn clients_speak_http1_when_the_server_does() {
    let server_ca = authority("test server CA");
    let upstream = Upstream::start_tls(Arc::new(|_| ok("")), &server_ca).await;
    let (proxy, roots) = intercepting_proxy(Options::default(), Vec::new(), &server_ca).await;
    let (alpn, _) = connect(&proxy, upstream.port, roots).await;
    assert_eq!(
        alpn, b"http/1.1",
        "upstream_cert mirrors the server's protocol"
    );
    proxy.shutdown().await;
}

#[tokio::test]
async fn http2_can_be_turned_off() {
    let server_ca = authority("test server CA");
    let handler: Handler = Arc::new(|_, _| Some(Reply::ok("")));
    let upstream = H2Upstream::start(handler, &server_ca).await;
    let options = Options {
        http2: false,
        upstream_cert: false,
        ..Options::default()
    };
    let (proxy, roots) = intercepting_proxy(options, Vec::new(), &server_ca).await;
    let (alpn, _) = connect(&proxy, upstream.port, roots).await;
    assert_eq!(alpn, b"http/1.1");
    proxy.shutdown().await;
}

#[tokio::test]
async fn large_bodies_are_streamed_both_ways() {
    const LARGE: usize = 300 * 1024;
    let server_ca = authority("test server CA");
    let handler: Handler = Arc::new(|_, body| {
        assert_eq!(body.len(), 200 * 1024, "the whole request arrived");
        Some(Reply::ok(vec![b'r'; LARGE]))
    });
    let upstream = H2Upstream::start(handler, &server_ca).await;
    let recorder = Arc::new(Recorder::default());
    let options = Options {
        stream_large_bodies: Some(1024),
        ..Options::default()
    };
    let (proxy, roots) = intercepting_proxy(options, vec![recorder.clone()], &server_ca).await;
    let client = h2_client(&proxy, upstream.port, roots).await;

    let request_body: &'static [u8] = Box::leak(vec![b'q'; 200 * 1024].into_boxed_slice());
    let post = Request::post("https://localhost/upload").body(()).unwrap();
    let fetched = fetch(&client, post, request_body).await;
    assert_eq!(fetched.body.len(), LARGE);

    let flow = recorder.wait_for_flows(1).await;
    let response = flow.response.unwrap();
    assert!(flow.request.stream && response.stream);
    assert!(matches!(&flow.request.body, Body::Truncated { size, .. } if *size == 200 * 1024));
    assert!(matches!(&response.body, Body::Truncated { prefix, size }
        if *size == LARGE as u64 && prefix.len() == 64 * 1024));
    proxy.shutdown().await;
}

#[tokio::test]
async fn tiny_http2_event_stream_publishes_a_live_preview() {
    struct Observe(tokio::sync::mpsc::UnboundedSender<(bool, Body)>);
    #[async_trait]
    impl Addon for Observe {
        fn name(&self) -> &str {
            "observe_preview"
        }
        fn response_body_progress(&self, flow: &HttpFlow, body: Body) {
            self.0.send((flow.live, body)).unwrap();
        }
    }

    let server_ca = authority("test server CA");
    let handler: Handler = Arc::new(|_, _| {
        Some(Reply {
            content_type: Some("text/event-stream"),
            ..Reply::ok("data: hello\n\n")
        })
    });
    let upstream = H2Upstream::start(handler, &server_ca).await;
    let (updates, mut views) = tokio::sync::mpsc::unbounded_channel();
    let options = Options {
        stream_large_bodies: None,
        ..Options::default()
    };
    let (proxy, roots) =
        intercepting_proxy(options, vec![Arc::new(Observe(updates))], &server_ca).await;
    let client = h2_client(&proxy, upstream.port, roots).await;
    let request = Request::get("https://localhost/events").body(()).unwrap();
    let fetched = fetch(&client, request, b"").await;
    let (live, prefix) = tokio::time::timeout(std::time::Duration::from_secs(2), views.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(live);
    assert_eq!(prefix.as_bytes(), fetched.body.as_ref());
    proxy.shutdown().await;
}

#[tokio::test]
async fn trailers_are_relayed_and_recorded() {
    let server_ca = authority("test server CA");
    let handler: Handler = Arc::new(|_, _| {
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());
        Some(Reply {
            trailers: Some(trailers),
            ..Reply::ok("message")
        })
    });
    let upstream = H2Upstream::start(handler, &server_ca).await;
    let recorder = Arc::new(Recorder::default());
    let options = Options::default();
    let (proxy, roots) = intercepting_proxy(options, vec![recorder.clone()], &server_ca).await;
    let client = h2_client(&proxy, upstream.port, roots).await;

    let fetched = fetch(&client, get("/rpc"), b"").await;
    assert_eq!(fetched.body, "message");
    assert_eq!(fetched.trailers.unwrap()["grpc-status"], "0");
    let response = recorder.wait_for_flows(1).await.response.unwrap();
    assert_eq!(
        response.trailers.unwrap().get("grpc-status"),
        Some(&b"0"[..])
    );
    proxy.shutdown().await;
}

/// Answers requests for `/local` itself.
struct LocalAnswer;

#[async_trait]
impl Addon for LocalAnswer {
    fn name(&self) -> &str {
        "local_answer"
    }
    async fn request(&self, flow: &mut HttpFlow) {
        if &flow.request.path[..] == b"/local" {
            let headers = [("Connection", "close")].into_iter().collect();
            flow.response = Some(Response::new(203, headers, "from an addon"));
        }
    }
}

#[tokio::test]
async fn addons_can_answer_and_server_failures_become_502() {
    let server_ca = authority("test server CA");
    let handler: Handler = Arc::new(|_, _| None);
    let upstream = H2Upstream::start(handler, &server_ca).await;
    let recorder = Arc::new(Recorder::default());
    let addons: Vec<Arc<dyn Addon>> = vec![Arc::new(LocalAnswer), recorder.clone()];
    let (proxy, roots) = intercepting_proxy(Options::default(), addons, &server_ca).await;
    let client = h2_client(&proxy, upstream.port, roots).await;

    let local = fetch(&client, get("/local"), b"").await;
    assert_eq!(
        (local.status, &local.body[..]),
        (203, &b"from an addon"[..])
    );
    assert!(upstream.requests.lock().unwrap().is_empty());

    let failed = fetch(&client, get("/reset"), b"").await;
    assert_eq!(failed.status, 502);
    let flow = recorder.wait_for_flows(2).await;
    assert!(
        flow.error
            .unwrap()
            .msg
            .starts_with("Server connection failed")
    );
    assert!(
        recorder
            .events
            .lock()
            .unwrap()
            .contains(&"error".to_owned())
    );
    proxy.shutdown().await;
}

/// Kills requests for `/kill`.
struct Killer;

#[async_trait]
impl Addon for Killer {
    fn name(&self) -> &str {
        "killer"
    }
    async fn request(&self, flow: &mut HttpFlow) {
        if &flow.request.path[..] == b"/kill" {
            flow.kill(0.0);
        }
    }
}

#[tokio::test]
async fn killed_streams_are_reset_without_reaching_the_server() {
    let server_ca = authority("test server CA");
    let handler: Handler = Arc::new(|_, _| Some(Reply::ok("served")));
    let upstream = H2Upstream::start(handler, &server_ca).await;
    let recorder = Arc::new(Recorder::default());
    let addons: Vec<Arc<dyn Addon>> = vec![Arc::new(Killer), recorder.clone()];
    let (proxy, roots) = intercepting_proxy(Options::default(), addons, &server_ca).await;
    let client = h2_client(&proxy, upstream.port, roots).await;

    let mut sender = client.clone().ready().await.unwrap();
    let (response, _) = sender.send_request(get("/kill"), true).unwrap();
    assert!(response.await.is_err(), "the stream is reset");
    let flow = recorder.wait_for_flows(1).await;
    assert!(flow.is_killed());
    assert!(upstream.requests.lock().unwrap().is_empty());

    let other = fetch(&client, get("/other"), b"").await;
    assert_eq!((other.status, &other.body[..]), (200, &b"served"[..]));
    proxy.shutdown().await;
}

/// Sends `/moved` requests to `target` instead, like mitmproxy map-remote.
struct Redirect {
    target: String,
}

#[async_trait]
impl Addon for Redirect {
    fn name(&self) -> &str {
        "redirect"
    }
    async fn request(&self, flow: &mut HttpFlow) {
        if &flow.request.path[..] == b"/moved" {
            flow.request.set_url(&self.target).unwrap();
        }
    }
}

#[tokio::test]
async fn redirected_streams_get_their_own_server_connection() {
    let server_ca = authority("test server CA");
    let handler: Handler = Arc::new(|_, _| Some(Reply::ok("h2 server")));
    let upstream = H2Upstream::start(handler, &server_ca).await;
    let other = Upstream::start(Arc::new(|_| ok("redirected"))).await;
    let target = format!("http://127.0.0.1:{}/new", other.port);
    let addons: Vec<Arc<dyn Addon>> = vec![Arc::new(Redirect { target })];
    let (proxy, roots) = intercepting_proxy(Options::default(), addons, &server_ca).await;
    let client = h2_client(&proxy, upstream.port, roots).await;

    let moved = fetch(&client, get("/moved"), b"").await;
    assert_eq!((moved.status, &moved.body[..]), (200, &b"redirected"[..]));
    assert!(other.request_heads()[0].starts_with("GET /new HTTP/1.1\r\n"));
    let stayed = fetch(&client, get("/stay"), b"").await;
    assert_eq!(&stayed.body[..], b"h2 server");
    proxy.shutdown().await;
}

struct NetworkSimulation;

#[async_trait]
impl Addon for NetworkSimulation {
    fn name(&self) -> &str {
        "network"
    }

    async fn request_headers(&self, flow: &mut HttpFlow) {
        match &flow.request.path[..] {
            b"/timeout" => flow.network.timeout_ms = Some(60),
            b"/cut" => flow.network.disconnect_after = Some(3),
            _ => {}
        }
    }
}

#[tokio::test]
async fn simulated_network_failures_reset_only_the_matching_stream() {
    let server_ca = authority("test server CA");
    let handler: Handler = Arc::new(|_, _| Some(Reply::ok("served")));
    let upstream = H2Upstream::start(handler, &server_ca).await;
    for stream_large_bodies in [None, Some(1)] {
        let options = Options {
            stream_large_bodies,
            ..Default::default()
        };
        let (proxy, roots) =
            intercepting_proxy(options, vec![Arc::new(NetworkSimulation)], &server_ca).await;
        let client = h2_client(&proxy, upstream.port, roots).await;
        let mut sender = client.clone().ready().await.unwrap();
        let start = std::time::Instant::now();
        let (timeout, _) = sender.send_request(get("/timeout"), true).unwrap();
        assert!(timeout.await.unwrap_err().is_reset());
        assert!(start.elapsed() >= std::time::Duration::from_millis(55));
        let mut sender = client.clone().ready().await.unwrap();
        let (cut, _) = sender.send_request(get("/cut"), true).unwrap();
        // An HTTP/2 reset may discard already queued data, including the response head.
        match cut.await {
            Err(error) => assert!(error.is_reset()),
            Ok(reply) => {
                let mut body = reply.into_body();
                let mut received = 0;
                loop {
                    match body.data().await {
                        Some(Ok(chunk)) => received += chunk.len(),
                        Some(Err(error)) if error.is_reset() => break,
                        _ => panic!("stream should be interrupted"),
                    }
                }
                assert!(received <= 3);
            }
        }
        assert_eq!(fetch(&client, get("/ok"), b"").await.body, "served");
        proxy.shutdown().await;
    }
    let requests = upstream.requests.lock().unwrap();
    assert_eq!(requests.len(), 4);
    assert!(
        requests
            .iter()
            .all(|(request, _)| request.uri.path() != "/timeout")
    );
}

/// Concurrent streams an [`h2_server`] accepts.
const SERVER_STREAMS: u32 = 5;

/// An HTTPS server for `localhost` whose HTTP/2 connections are handled by `serve`, which gets
/// the number of the connection.
async fn h2_server<F, Fut>(authority: &CertificateAuthority, serve: F) -> (u16, Arc<AtomicUsize>)
where
    F: Fn(usize, h2::server::Connection<tokio_rustls::server::TlsStream<TcpStream>, Bytes>) -> Fut
        + Send
        + Sync
        + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let spec = LeafSpec {
        common_name: Some("localhost".to_owned()),
        alt_names: vec![AltName::from_host("localhost")],
        organization: None,
    };
    let config = server_config(authority.issue(&spec).unwrap(), Some(b"h2".to_vec()));
    let acceptor = TlsAcceptor::from(config.unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&connections);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let number = count.fetch_add(1, Ordering::SeqCst);
            if let Ok(tls) = acceptor.accept(tcp).await
                && let Ok(connection) = h2::server::Builder::new()
                    .max_concurrent_streams(SERVER_STREAMS)
                    .handshake(tls)
                    .await
            {
                tokio::spawn(serve(number, connection));
            }
        }
    });
    (port, connections)
}

fn answer_ok(respond: &mut h2::server::SendResponse<Bytes>) {
    let head = http::Response::new(());
    let mut stream = respond.send_response(head, false).unwrap();
    stream.send_data(Bytes::from_static(b"ok"), true).unwrap();
}

#[tokio::test]
async fn requests_after_a_goaway_use_a_new_connection() {
    let server_ca = authority("test server CA");
    // The first connection takes one request without finishing it and then shuts down.
    let (port, connections) = h2_server(&server_ca, |number, mut connection| async move {
        let mut open = Vec::new();
        while let Some(Ok((_, mut respond))) = connection.accept().await {
            if number == 0 {
                let stream = respond.send_response(http::Response::new(()), false);
                open.push(stream.unwrap());
                connection.graceful_shutdown();
            } else {
                answer_ok(&mut respond);
            }
        }
    })
    .await;
    let (proxy, roots) = intercepting_proxy(Options::default(), Vec::new(), &server_ca).await;
    let client = h2_client(&proxy, port, roots).await;

    // The buffered response keeps this stream waiting, and its server connection open.
    let mut sender = client.clone().ready().await.unwrap();
    let (unfinished, _) = sender.send_request(get("/endless"), true).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let post = Request::post("https://localhost/form").body(()).unwrap();
    assert_eq!(fetch(&client, post, b"data").await.status, 200);
    assert_eq!(fetch(&client, get("/next"), b"").await.status, 200);
    assert_eq!(connections.load(Ordering::SeqCst), 2);
    let still_open = tokio::time::timeout(Duration::from_millis(50), unfinished).await;
    assert!(still_open.is_err(), "the old stream goes on");
    proxy.shutdown().await;
}

#[tokio::test]
async fn refused_streams_are_sent_again() {
    let server_ca = authority("test server CA");
    let seen = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&seen);
    let (port, _) = h2_server(&server_ca, move |_, mut connection| {
        let count = Arc::clone(&count);
        async move {
            while let Some(Ok((_, mut respond))) = connection.accept().await {
                match count.fetch_add(1, Ordering::SeqCst) {
                    0 => respond.send_reset(h2::Reason::REFUSED_STREAM),
                    1 => answer_ok(&mut respond),
                    _ => respond.send_reset(h2::Reason::INTERNAL_ERROR),
                }
            }
        }
    })
    .await;
    let (proxy, roots) = intercepting_proxy(Options::default(), Vec::new(), &server_ca).await;
    let client = h2_client(&proxy, port, roots).await;
    let post = Request::post("https://localhost/form").body(()).unwrap();
    assert_eq!(fetch(&client, post, b"data").await.status, 200);
    // Any other reset may come after the server acted on the request.
    assert_eq!(fetch(&client, get("/failed"), b"").await.status, 502);
    assert_eq!(seen.load(Ordering::SeqCst), 3);
    proxy.shutdown().await;
}

#[tokio::test]
async fn cancelled_streams_are_cancelled_at_the_server() {
    let server_ca = authority("test server CA");
    let cancelled = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&cancelled);
    let (port, connections) = h2_server(&server_ca, move |_, mut connection| {
        let count = Arc::clone(&count);
        async move {
            while let Some(Ok((request, mut respond))) = connection.accept().await {
                if request.uri().path() == "/ok" {
                    answer_ok(&mut respond);
                    continue;
                }
                let count = Arc::clone(&count);
                tokio::spawn(async move {
                    let reset = std::future::poll_fn(|cx| respond.poll_reset(cx)).await;
                    if reset.is_ok() {
                        count.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
        }
    })
    .await;
    let recorder = Arc::new(Recorder::default());
    let options = Options::default();
    let (proxy, roots) = intercepting_proxy(options, vec![recorder.clone()], &server_ca).await;
    let client = h2_client(&proxy, port, roots).await;
    let mut waiting = Vec::new();
    for _ in 0..SERVER_STREAMS {
        let mut sender = client.clone().ready().await.unwrap();
        waiting.push(sender.send_request(get("/hang"), true).unwrap());
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(waiting);

    // The server has room for this one only once it knows about the others.
    let fetched = tokio::time::timeout(Duration::from_secs(3), fetch(&client, get("/ok"), b""));
    assert_eq!(fetched.await.expect("a free stream").status, 200);
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    let flow = recorder.wait_for_flows(SERVER_STREAMS as usize).await;
    assert!(!flow.live);
    assert_eq!(flow.error.unwrap().msg, "Client disconnected.");
    for _ in 0..100 {
        if cancelled.load(Ordering::SeqCst) == SERVER_STREAMS as usize {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(cancelled.load(Ordering::SeqCst), SERVER_STREAMS as usize);
    proxy.shutdown().await;
}

#[tokio::test]
async fn lengths_of_responses_without_a_body_do_not_count_against_the_limit() {
    let server_ca = authority("test server CA");
    let (port, _) = h2_server(&server_ca, |_, mut connection| async move {
        while let Some(Ok((_, mut respond))) = connection.accept().await {
            let head = http::Response::builder().header("content-length", "5000000");
            let head = head.body(()).unwrap();
            let mut stream = respond.send_response(head, false).unwrap();
            // The end comes separately, so the head alone does not tell.
            stream.send_data(Bytes::new(), true).unwrap();
        }
    })
    .await;
    let options = Options {
        body_size_limit: Some(1000),
        ..Options::default()
    };
    let (proxy, roots) = intercepting_proxy(options, Vec::new(), &server_ca).await;
    let client = h2_client(&proxy, port, roots).await;
    let head = Request::head("https://localhost/large").body(()).unwrap();
    let fetched = fetch(&client, head, b"").await;
    assert_eq!((fetched.status, fetched.body.len()), (200, 0));
    proxy.shutdown().await;
}

/// Answers for the server as soon as its response head is there.
struct Respond;

#[async_trait]
impl Addon for Respond {
    fn name(&self) -> &str {
        "respond"
    }
    async fn response_headers(&self, flow: &mut HttpFlow) {
        let headers = mitmora_model::Headers::new();
        flow.response = Some(Response::new(403, headers, "short"));
    }
}

#[tokio::test]
async fn an_answer_given_for_the_response_head_replaces_the_servers_body() {
    let server_ca = authority("test server CA");
    let handler: Handler = Arc::new(|_, _| Some(Reply::ok("U".repeat(60))));
    let upstream = H2Upstream::start(handler, &server_ca).await;
    let options = Options::default();
    let (proxy, roots) = intercepting_proxy(options, vec![Arc::new(Respond)], &server_ca).await;
    let client = h2_client(&proxy, upstream.port, roots).await;
    for _ in 0..2 {
        let fetched = fetch(&client, get("/"), b"").await;
        assert_eq!((fetched.status, &fetched.body[..]), (403, &b"short"[..]));
    }
    assert_eq!(upstream.connections.load(Ordering::SeqCst), 1);
    proxy.shutdown().await;
}

#[tokio::test]
async fn stopping_the_proxy_ends_unfinished_streams() {
    let server_ca = authority("test server CA");
    let (port, _) = h2_server(&server_ca, |_, mut connection| async move {
        let mut open = Vec::new();
        while let Some(Ok((_, respond))) = connection.accept().await {
            open.push(respond);
        }
    })
    .await;
    let recorder = Arc::new(Recorder::default());
    let options = Options::default();
    let (proxy, roots) = intercepting_proxy(options, vec![recorder.clone()], &server_ca).await;
    let client = h2_client(&proxy, port, roots).await;
    let mut sender = client.clone().ready().await.unwrap();
    let _waiting = sender.send_request(get("/hang"), true).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    proxy.shutdown().await;
    let flows = recorder.flows.lock().unwrap().clone();
    assert_eq!(flows.len(), 1);
    assert_eq!(flows[0].error.as_ref().unwrap().msg, "Proxy stopped.");
}
