//! Test support: a scripted local upstream server (plain or TLS), a raw HTTP/1 client, test
//! certificate authorities and a recording addon.

#![allow(
    dead_code,
    reason = "each test binary uses a different subset of the helpers"
)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::BytesMut;
use mitmora_model::{HttpFlow, Request, Response, TcpFlow};
use mitmora_proto::http1::{
    BodyDecoder, BodyEvent, HeadScan, expected_body_size, parse_request_head, parse_response_head,
    scan_head,
};
use mitmora_proxy::{
    Addon, AddonChain, ClientHelloData, Options, Proxy, RunningProxy, TlsSettings,
};
use mitmora_tls::{AltName, CertStore, CertificateAuthority, LeafSpec, UpstreamTls, server_config};
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::client::TlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// What the upstream does with a request.
pub(crate) type Handler = Arc<dyn Fn(&Request) -> Vec<u8> + Send + Sync>;

/// Raw head and parsed request of everything the upstream received.
pub(crate) type RequestLog = Arc<Mutex<Vec<(Vec<u8>, Request)>>>;

/// A local upstream server answering every request with `handler`.
pub(crate) struct Upstream {
    pub(crate) port: u16,
    pub(crate) connections: Arc<AtomicUsize>,
    pub(crate) requests: RequestLog,
}

impl Upstream {
    pub(crate) async fn start(handler: Handler) -> Self {
        Self::start_with(handler, None).await
    }

    /// An HTTPS upstream presenting a certificate for `localhost` issued by `authority`.
    pub(crate) async fn start_tls(handler: Handler, authority: &CertificateAuthority) -> Self {
        let spec = LeafSpec {
            common_name: Some("localhost".to_owned()),
            alt_names: vec![AltName::from_host("localhost")],
            organization: None,
        };
        let config = server_config(authority.issue(&spec).unwrap(), Some(b"http/1.1".to_vec()));
        Self::start_with(handler, Some(TlsAcceptor::from(config.unwrap()))).await
    }

    async fn start_with(handler: Handler, tls: Option<TlsAcceptor>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (count, log) = (Arc::clone(&connections), Arc::clone(&requests));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let (handler, log, tls) = (Arc::clone(&handler), Arc::clone(&log), tls.clone());
                tokio::spawn(async move {
                    match tls {
                        None => serve(stream, handler, log).await,
                        Some(tls) => {
                            if let Ok(stream) = tls.accept(stream).await {
                                serve(stream, handler, log).await;
                            }
                        }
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

    /// Raw request heads received so far, as text.
    pub(crate) fn request_heads(&self) -> Vec<String> {
        let requests = self.requests.lock().unwrap();
        requests
            .iter()
            .map(|(head, _)| String::from_utf8_lossy(head).into_owned())
            .collect()
    }
}

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    handler: Handler,
    log: RequestLog,
) {
    let mut buf = BytesMut::new();
    loop {
        let Some(head) = read_head(&mut stream, &mut buf).await else {
            return;
        };
        let mut request = parse_request_head(&head).unwrap();
        let size = expected_body_size(&request, None).unwrap();
        let (body, _) = read_body(&mut stream, &mut buf, BodyDecoder::new(size)).await;
        request.body = body.into();
        let reply = handler(&request);
        log.lock().unwrap().push((head, request));
        if reply.is_empty() || stream.write_all(&reply).await.is_err() {
            return;
        }
        if reply.starts_with(b"HTTP/1.1 101") {
            // Echo everything after the upgrade.
            let (mut read, mut write) = tokio::io::split(stream);
            write.write_all(&buf).await.unwrap();
            let _ = tokio::io::copy(&mut read, &mut write).await;
            return;
        }
    }
}

/// Reads a message head; `None` on a clean close.
pub(crate) async fn read_head(
    stream: &mut (impl AsyncRead + Unpin),
    buf: &mut BytesMut,
) -> Option<Vec<u8>> {
    loop {
        if let HeadScan::Complete { start, end } = scan_head(buf, 64 * 1024).unwrap() {
            let head = buf.split_to(end);
            return Some(head[start..].to_vec());
        }
        if stream.read_buf(buf).await.unwrap_or(0) == 0 {
            return None;
        }
    }
}

/// Reads a body with the given decoder.
pub(crate) async fn read_body(
    stream: &mut (impl AsyncRead + Unpin),
    buf: &mut BytesMut,
    mut decoder: BodyDecoder,
) -> (Vec<u8>, Option<mitmora_model::Headers>) {
    let mut body = Vec::new();
    loop {
        while let Some(event) = decoder.decode(buf).unwrap() {
            match event {
                BodyEvent::Data(data) => body.extend_from_slice(&data),
                BodyEvent::End { trailers } => return (body, trailers),
            }
        }
        if stream.read_buf(buf).await.unwrap() == 0 {
            if let Some(BodyEvent::End { trailers }) = decoder.finish_eof().unwrap() {
                return (body, trailers);
            }
            panic!("connection closed inside a body");
        }
    }
}

/// A raw HTTP/1 client connection to the proxy, possibly TLS inside a tunnel.
pub(crate) struct Client<S = TcpStream> {
    pub(crate) stream: S,
    pub(crate) buf: BytesMut,
}

impl Client {
    pub(crate) async fn connect(proxy: &RunningProxy) -> Self {
        let stream = TcpStream::connect(proxy.local_addr()).await.unwrap();
        Self {
            stream,
            buf: BytesMut::new(),
        }
    }

    /// Opens a `CONNECT` tunnel to `target` and checks that the proxy accepted it.
    pub(crate) async fn tunnel(proxy: &RunningProxy, target: &str) -> Self {
        let mut client = Self::connect(proxy).await;
        client
            .send(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .await;
        let response = client.response("CONNECT").await;
        assert_eq!(response.status_code, 200, "tunnel to {target} refused");
        assert!(response.headers.is_empty(), "like mitmproxy, no headers");
        client
    }

    /// Starts TLS for `server_name`, trusting only `roots`.
    pub(crate) async fn start_tls(
        self,
        roots: RootCertStore,
        server_name: &str,
    ) -> std::io::Result<Client<TlsStream<TcpStream>>> {
        assert!(self.buf.is_empty());
        let config = UpstreamTls::verified(roots)
            .unwrap()
            .client_config(vec![b"http/1.1".to_vec()]);
        let server_name = ServerName::try_from(server_name.to_owned()).unwrap();
        let stream = TlsConnector::from(config)
            .connect(server_name, self.stream)
            .await?;
        Ok(Client {
            stream,
            buf: BytesMut::new(),
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    pub(crate) async fn send(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).await.unwrap();
    }

    /// Reads one response to a request with the given method.
    pub(crate) async fn response(&mut self, method: &str) -> Response {
        let head = read_head(&mut self.stream, &mut self.buf)
            .await
            .expect("response head");
        let mut response = parse_response_head(&head).unwrap();
        let request =
            parse_request_head(format!("{method} / HTTP/1.1\r\n\r\n").as_bytes()).unwrap();
        let size = expected_body_size(&request, Some(&response)).unwrap();
        let (body, trailers) =
            read_body(&mut self.stream, &mut self.buf, BodyDecoder::new(size)).await;
        response.body = body.into();
        response.trailers = trailers;
        response
    }

    /// Whether the proxy closed the connection.
    pub(crate) async fn is_closed(&mut self) -> bool {
        matches!(self.stream.read_buf(&mut self.buf).await, Ok(0) | Err(_))
    }
}

/// Which hooks ran, in order, plus the final flows.
#[derive(Default)]
pub(crate) struct Recorder {
    pub(crate) events: Mutex<Vec<String>>,
    pub(crate) flows: Mutex<Vec<HttpFlow>>,
    /// The flows as the `request` hook saw them.
    pub(crate) requests: Mutex<Vec<HttpFlow>>,
    pub(crate) tcp_flows: Mutex<Vec<TcpFlow>>,
}

#[async_trait]
impl Addon for Recorder {
    fn name(&self) -> &str {
        "recorder"
    }
    async fn http_connect(&self, _flow: &mut HttpFlow) {
        self.events.lock().unwrap().push("http_connect".into());
    }
    async fn tls_clienthello(&self, _data: &mut ClientHelloData) {
        self.events.lock().unwrap().push("tls_clienthello".into());
    }
    async fn request_headers(&self, _flow: &mut HttpFlow) {
        self.events.lock().unwrap().push("request_headers".into());
    }
    async fn request(&self, flow: &mut HttpFlow) {
        self.events.lock().unwrap().push("request".into());
        self.requests.lock().unwrap().push(flow.clone());
    }
    async fn response_headers(&self, _flow: &mut HttpFlow) {
        self.events.lock().unwrap().push("response_headers".into());
    }
    async fn response(&self, flow: &mut HttpFlow) {
        self.events.lock().unwrap().push("response".into());
        self.flows.lock().unwrap().push(flow.clone());
    }
    async fn error(&self, flow: &mut HttpFlow) {
        self.events.lock().unwrap().push("error".into());
        self.flows.lock().unwrap().push(flow.clone());
    }
    async fn websocket_start(&self, _flow: &mut HttpFlow) {
        self.events.lock().unwrap().push("websocket_start".into());
    }
    async fn websocket_message(&self, _flow: &mut HttpFlow) {
        self.events.lock().unwrap().push("websocket_message".into());
    }
    async fn websocket_end(&self, flow: &mut HttpFlow) {
        self.events.lock().unwrap().push("websocket_end".into());
        self.flows.lock().unwrap().push(flow.clone());
    }
    async fn tcp_start(&self, _flow: &mut TcpFlow) {
        self.events.lock().unwrap().push("tcp_start".into());
    }
    async fn tcp_message(&self, _flow: &mut TcpFlow) {
        self.events.lock().unwrap().push("tcp_message".into());
    }
    async fn tcp_end(&self, flow: &mut TcpFlow) {
        self.events.lock().unwrap().push("tcp_end".into());
        self.tcp_flows.lock().unwrap().push(flow.clone());
    }
    async fn tcp_error(&self, flow: &mut TcpFlow) {
        self.events.lock().unwrap().push("tcp_error".into());
        self.tcp_flows.lock().unwrap().push(flow.clone());
    }
}

impl Recorder {
    /// Waits until `count` flows were recorded and returns the last one.
    pub(crate) async fn wait_for_flows(&self, count: usize) -> HttpFlow {
        for _ in 0..500 {
            if let Some(flow) = self.flows.lock().unwrap().get(count - 1) {
                return flow.clone();
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("{count} flows were not recorded");
    }

    /// Waits until a TCP flow ended and returns it.
    pub(crate) async fn wait_for_tcp_flow(&self) -> TcpFlow {
        for _ in 0..500 {
            if let Some(flow) = self.tcp_flows.lock().unwrap().first() {
                return flow.clone();
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("no TCP flow was recorded");
    }
}

/// Starts a proxy on an ephemeral loopback port with the given addons and a throwaway CA.
pub(crate) async fn start_proxy(options: Options, addons: Vec<Arc<dyn Addon>>) -> RunningProxy {
    let tls = TlsSettings {
        certificates: Arc::new(CertStore::new(authority("proxy CA"))),
        trusted_roots: RootCertStore::empty(),
    };
    start_proxy_with_tls(options, addons, tls).await
}

/// Starts a proxy on an ephemeral loopback port.
pub(crate) async fn start_proxy_with_tls(
    options: Options,
    addons: Vec<Arc<dyn Addon>>,
    tls: TlsSettings,
) -> RunningProxy {
    let options = Options {
        listen_host: "127.0.0.1".into(),
        listen_port: Some(0),
        ..options
    };
    Proxy::new(options, AddonChain::new(addons), tls)
        .unwrap()
        .start()
        .await
        .unwrap()
}

/// A freshly generated certificate authority.
pub(crate) fn authority(name: &str) -> CertificateAuthority {
    CertificateAuthority::generate(name).unwrap()
}

/// A root store trusting only `authority`.
pub(crate) fn roots(authority: &CertificateAuthority) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(authority.certificate_der().clone()).unwrap();
    roots
}

/// A `200 OK` response with the given body.
pub(crate) fn ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}
