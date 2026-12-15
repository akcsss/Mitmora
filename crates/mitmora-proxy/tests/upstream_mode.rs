//! Upstream mode: everything goes through another HTTP proxy, here a second Mitmora instance
//! in regular mode.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail by panicking"
)]

mod common;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use common::{Client, Recorder, Upstream, authority, ok, roots, start_proxy_with_tls};
use mitmora_model::HttpFlow;
use mitmora_proxy::{Addon, Options, RunningProxy, TlsSettings};
use mitmora_tls::{CertStore, CertificateAuthority};
use rustls::RootCertStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// The `Proxy-Authorization` headers the upstream proxy received, by request line.
#[derive(Default)]
struct SeenAuthorization(Mutex<Vec<(String, Option<String>)>>);

impl SeenAuthorization {
    fn record(&self, flow: &HttpFlow) {
        let line = format!("{} {}", flow.request.method_str(), flow.request.host);
        let value = flow
            .request
            .headers
            .get_str("proxy-authorization")
            .map(str::to_owned);
        self.0.lock().unwrap().push((line, value));
    }
}

#[async_trait]
impl Addon for SeenAuthorization {
    fn name(&self) -> &str {
        "seen-authorization"
    }
    async fn http_connect(&self, flow: &mut HttpFlow) {
        self.record(flow);
    }
    async fn request_headers(&self, flow: &mut HttpFlow) {
        self.record(flow);
    }
}

fn tls(authority: CertificateAuthority, trusted_roots: RootCertStore) -> TlsSettings {
    TlsSettings {
        certificates: Arc::new(CertStore::new(authority)),
        trusted_roots,
    }
}

/// A proxy in upstream mode forwarding to `upstream_proxy`.
async fn chained(
    upstream_proxy: &RunningProxy,
    addons: Vec<Arc<dyn Addon>>,
    tls: TlsSettings,
) -> RunningProxy {
    let options = Options {
        mode: vec![format!("upstream:http://{}", upstream_proxy.local_addr())],
        upstream_auth: Some("user:pass".to_owned()),
        ..Options::default()
    };
    start_proxy_with_tls(options, addons, tls).await
}

#[tokio::test]
async fn plain_requests_are_forwarded_to_the_upstream_proxy() {
    let server = Upstream::start(Arc::new(|_| ok("origin"))).await;
    let seen = Arc::new(SeenAuthorization::default());
    let inner_tls = tls(authority("inner CA"), RootCertStore::empty());
    let inner = start_proxy_with_tls(Options::default(), vec![seen.clone()], inner_tls).await;
    let recorder = Arc::new(Recorder::default());
    let outer_tls = tls(authority("outer CA"), RootCertStore::empty());
    let outer = chained(&inner, vec![recorder.clone()], outer_tls).await;
    let mut client = Client::connect(&outer).await;

    for path in ["/a", "/b"] {
        let request = format!(
            "GET http://127.0.0.1:{}{path} HTTP/1.1\r\nHost: x\r\n\r\n",
            server.port
        );
        client.send(request.as_bytes()).await;
        assert_eq!(client.response("GET").await.body.as_bytes(), b"origin");
    }

    let seen = seen.0.lock().unwrap().clone();
    let expected = Some("Basic dXNlcjpwYXNz".to_owned());
    assert_eq!(
        seen,
        [
            ("GET 127.0.0.1".into(), expected.clone()),
            ("GET 127.0.0.1".into(), expected)
        ]
    );
    let flow = recorder.wait_for_flows(2).await;
    assert!(
        !flow.request.headers.contains("proxy-authorization"),
        "credentials stay out of recorded flows"
    );
    assert_eq!(&flow.request.path[..], b"/b");
    proxy_shutdown([outer, inner]).await;
}

#[tokio::test]
async fn tls_is_tunneled_through_the_upstream_proxy() {
    let server_ca = authority("server CA");
    let server = Upstream::start_tls(Arc::new(|_| ok("secret")), &server_ca).await;
    let seen = Arc::new(SeenAuthorization::default());
    let inner_ca = authority("inner CA");
    let inner_roots = roots(&inner_ca);
    let inner_tls = tls(inner_ca, roots(&server_ca));
    let inner = start_proxy_with_tls(Options::default(), vec![seen.clone()], inner_tls).await;
    let outer_ca = authority("outer CA");
    let client_roots = roots(&outer_ca);
    let recorder = Arc::new(Recorder::default());
    let outer = chained(&inner, vec![recorder.clone()], tls(outer_ca, inner_roots)).await;

    let target = format!("localhost:{}", server.port);
    let tunnel = Client::tunnel(&outer, &target).await;
    let mut client = tunnel.start_tls(client_roots, "localhost").await.unwrap();
    client
        .send(b"GET /secure HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await;

    assert_eq!(client.response("GET").await.body.as_bytes(), b"secret");
    let flow = recorder.wait_for_flows(1).await;
    assert_eq!(&flow.request.scheme[..], b"https");
    let seen = seen.0.lock().unwrap().clone();
    let auth = Some("Basic dXNlcjpwYXNz".to_owned());
    assert_eq!(seen[0], ("CONNECT localhost".to_owned(), auth));
    assert_eq!(
        seen[1],
        ("GET localhost".to_owned(), None),
        "only CONNECT carries credentials"
    );
    proxy_shutdown([outer, inner]).await;
}

#[tokio::test]
async fn refused_tunnels_are_reported_to_the_client() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let refusal =
                b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n";
            let _ = stream.write_all(refusal).await;
        }
    });
    let options = Options {
        mode: vec![format!("upstream:http://{address}")],
        ..Options::default()
    };
    let outer = start_proxy_with_tls(
        options,
        Vec::new(),
        tls(authority("CA"), RootCertStore::empty()),
    )
    .await;
    let mut client = Client::connect(&outer).await;

    client
        .send(b"CONNECT mitmora.com:443 HTTP/1.1\r\nHost: mitmora.com:443\r\n\r\n")
        .await;

    let response = client.response("CONNECT").await;
    assert_eq!(response.status_code, 502);
    let message = String::from_utf8_lossy(response.body.as_bytes()).into_owned();
    assert_eq!(
        message,
        format!(
            "Upstream proxy {address} refused HTTP CONNECT request: 407 Proxy Authentication Required"
        )
    );
    outer.shutdown().await;
}

async fn proxy_shutdown<const N: usize>(proxies: [RunningProxy; N]) {
    for proxy in proxies {
        proxy.shutdown().await;
    }
}
