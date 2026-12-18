//! `CONNECT` tunnels and TLS interception against local plain and HTTPS upstream servers.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail by panicking"
)]

mod common;

use std::sync::Arc;

use async_trait::async_trait;
use common::{Client, Recorder, Upstream, authority, ok, roots, start_proxy, start_proxy_with_tls};
use mitmora_proxy::{Addon, ClientHelloData, Options, TlsSettings};
use mitmora_tls::CertStore;
use rustls::RootCertStore;

const GET: &[u8] = b"GET /secret HTTP/1.1\r\nHost: localhost\r\n\r\n";

/// A proxy with its own CA, trusting `upstream_roots` for server certificates.
struct InterceptingProxy {
    proxy: mitmora_proxy::RunningProxy,
    /// Roots for clients that trust the proxy's CA.
    client_roots: RootCertStore,
}

impl InterceptingProxy {
    async fn start(
        options: Options,
        addons: Vec<Arc<dyn Addon>>,
        upstream_roots: RootCertStore,
    ) -> Self {
        let authority = authority("Mitmora test proxy CA");
        let client_roots = roots(&authority);
        let tls = TlsSettings {
            certificates: Arc::new(CertStore::new(authority)),
            trusted_roots: upstream_roots,
        };
        let proxy = start_proxy_with_tls(options, addons, tls).await;
        Self {
            proxy,
            client_roots,
        }
    }
}

#[tokio::test]
async fn tls_inside_a_tunnel_is_decrypted_and_recorded() {
    let server_ca = authority("test server CA");
    let upstream = Upstream::start_tls(Arc::new(|_| ok("top secret")), &server_ca).await;
    let recorder = Arc::new(Recorder::default());
    let proxy = InterceptingProxy::start(
        Options::default(),
        vec![recorder.clone()],
        roots(&server_ca),
    )
    .await;

    let target = format!("127.0.0.1:{}", upstream.port);
    let tunnel = Client::tunnel(&proxy.proxy, &target).await;
    let mut client = tunnel
        .start_tls(proxy.client_roots.clone(), "localhost")
        .await
        .expect("the client trusts certificates issued by the proxy CA");
    client.send(GET).await;
    let response = client.response("GET").await;

    assert_eq!(response.body.as_bytes(), b"top secret");
    let events = recorder.events.lock().unwrap().clone();
    assert_eq!(
        events[..3],
        ["http_connect", "tls_clienthello", "request_headers"]
    );
    let flow = recorder.flows.lock().unwrap()[0].clone();
    assert_eq!(
        flow.request.url(),
        format!("https://127.0.0.1:{}/secret", upstream.port)
    );
    let client_tls = flow.client_conn.tls.expect("client TLS details");
    assert_eq!(client_tls.sni.as_deref(), Some("localhost"));
    assert_eq!(client_tls.alpn.as_deref(), Some(&b"http/1.1"[..]));
    assert!(client_tls.established() && client_tls.tls_version.is_some());
    assert!(!client_tls.cipher_list.is_empty());
    let server_tls = flow.server_conn.tls.expect("server TLS details");
    assert_eq!(server_tls.sni.as_deref(), Some("localhost"));
    assert!(server_tls.established() && !server_tls.certificate_list.is_empty());
    proxy.proxy.shutdown().await;
}

#[tokio::test]
async fn untrusted_server_certificates_fail_unless_ssl_insecure() {
    let server_ca = authority("unknown server CA");
    let upstream = Upstream::start_tls(Arc::new(|_| ok("hello")), &server_ca).await;
    let target = format!("127.0.0.1:{}", upstream.port);

    for (ssl_insecure, expected_status) in [(false, 502), (true, 200)] {
        let options = Options {
            ssl_insecure,
            ..Options::default()
        };
        let proxy = InterceptingProxy::start(options, vec![], RootCertStore::empty()).await;
        let tunnel = Client::tunnel(&proxy.proxy, &target).await;
        let mut client = tunnel
            .start_tls(proxy.client_roots.clone(), "localhost")
            .await
            .unwrap();
        client.send(GET).await;
        let response = client.response("GET").await;

        assert_eq!(
            response.status_code, expected_status,
            "ssl_insecure={ssl_insecure}"
        );
        if !ssl_insecure {
            let body = String::from_utf8_lossy(response.body.as_bytes()).into_owned();
            assert!(
                body.contains("TLS handshake with the server failed"),
                "{body}"
            );
        }
        proxy.proxy.shutdown().await;
    }
}

#[tokio::test]
async fn ignored_hosts_are_passed_through_without_interception() {
    let server_ca = authority("test server CA");
    let upstream = Upstream::start_tls(Arc::new(|_| ok("direct")), &server_ca).await;
    let recorder = Arc::new(Recorder::default());
    let options = Options {
        ignore_hosts: vec![r"^LOCALHOST:".to_owned()],
        ..Options::default()
    };
    let proxy =
        InterceptingProxy::start(options, vec![recorder.clone()], RootCertStore::empty()).await;

    let tunnel = Client::tunnel(&proxy.proxy, &format!("127.0.0.1:{}", upstream.port)).await;
    let mut client = tunnel
        .start_tls(roots(&server_ca), "localhost")
        .await
        .expect("the client sees the server's own certificate");
    client.send(GET).await;
    let response = client.response("GET").await;

    assert_eq!(response.body.as_bytes(), b"direct");
    assert!(recorder.flows.lock().unwrap().is_empty());
    proxy.proxy.shutdown().await;
}

#[tokio::test]
async fn allow_hosts_pass_through_everything_else() {
    let server_ca = authority("test server CA");
    let upstream = Upstream::start_tls(Arc::new(|_| ok("direct")), &server_ca).await;
    let options = Options {
        allow_hosts: vec![r"mitmora\.com".to_owned()],
        ..Options::default()
    };
    let proxy = InterceptingProxy::start(options, vec![], RootCertStore::empty()).await;

    let tunnel = Client::tunnel(&proxy.proxy, &format!("127.0.0.1:{}", upstream.port)).await;
    let client = tunnel.start_tls(roots(&server_ca), "localhost").await;

    assert!(
        client.is_ok(),
        "not intercepted, so the server's certificate is seen"
    );
    proxy.proxy.shutdown().await;
}

struct IgnoreEverything;

#[async_trait]
impl Addon for IgnoreEverything {
    fn name(&self) -> &str {
        "ignore-everything"
    }
    async fn tls_clienthello(&self, data: &mut ClientHelloData) {
        data.ignore_connection = true;
    }
}

#[tokio::test]
async fn tls_clienthello_hook_can_ignore_a_connection() {
    let server_ca = authority("test server CA");
    let upstream = Upstream::start_tls(Arc::new(|_| ok("direct")), &server_ca).await;
    let proxy = InterceptingProxy::start(
        Options::default(),
        vec![Arc::new(IgnoreEverything)],
        roots(&server_ca),
    )
    .await;

    let tunnel = Client::tunnel(&proxy.proxy, &format!("127.0.0.1:{}", upstream.port)).await;
    let client = tunnel.start_tls(roots(&server_ca), "localhost").await;

    assert!(client.is_ok());
    proxy.proxy.shutdown().await;
}

#[tokio::test]
async fn plain_http_inside_a_tunnel_is_proxied() {
    let upstream = Upstream::start(Arc::new(|_| ok("plain"))).await;
    let recorder = Arc::new(Recorder::default());
    let proxy = start_proxy(Options::default(), vec![recorder.clone()]).await;

    let mut client = Client::tunnel(&proxy, &format!("127.0.0.1:{}", upstream.port)).await;
    client
        .send(b"GET /inside HTTP/1.1\r\nHost: mitmora.com\r\n\r\n")
        .await;
    let response = client.response("GET").await;

    assert_eq!(response.body.as_bytes(), b"plain");
    let flow = recorder.flows.lock().unwrap()[0].clone();
    assert_eq!(
        flow.request.url(),
        format!("http://127.0.0.1:{}/inside", upstream.port)
    );
    assert!(flow.client_conn.tls.is_none());
    proxy.shutdown().await;
}

#[tokio::test]
async fn connect_to_an_unreachable_server_is_refused_with_502() {
    let unused = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = unused.local_addr().unwrap().port();
    drop(unused);
    let proxy = start_proxy(Options::default(), vec![]).await;
    let mut client = Client::connect(&proxy).await;

    client
        .send(format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n").as_bytes())
        .await;
    let response = client.response("CONNECT").await;

    assert_eq!(response.status_code, 502);
    assert!(client.is_closed().await);
    proxy.shutdown().await;
}

/// Sends every request to `target` instead, like mitmproxy map-remote.
struct Redirect {
    target: String,
}

#[async_trait]
impl Addon for Redirect {
    fn name(&self) -> &str {
        "redirect"
    }
    async fn request(&self, flow: &mut mitmora_model::HttpFlow) {
        flow.request.set_url(&self.target).unwrap();
    }
}

#[tokio::test]
async fn requests_redirected_inside_a_tunnel_reach_the_new_destination() {
    let server_ca = authority("test server CA");
    let original = Upstream::start_tls(Arc::new(|_| ok("original")), &server_ca).await;
    let other = Upstream::start(Arc::new(|_| ok("redirected"))).await;
    let target = format!("http://127.0.0.1:{}/elsewhere", other.port);
    let proxy = InterceptingProxy::start(
        Options::default(),
        vec![Arc::new(Redirect { target })],
        roots(&server_ca),
    )
    .await;

    let tunnel = Client::tunnel(&proxy.proxy, &format!("127.0.0.1:{}", original.port)).await;
    let mut client = tunnel
        .start_tls(proxy.client_roots.clone(), "localhost")
        .await
        .unwrap();
    client.send(GET).await;

    assert_eq!(client.response("GET").await.body.as_bytes(), b"redirected");
    let head = other.request_heads()[0].clone();
    assert!(head.starts_with("GET /elsewhere HTTP/1.1\r\n"), "{head}");
    assert!(
        head.contains(&format!("Host: 127.0.0.1:{}", other.port)),
        "{head}"
    );
    proxy.proxy.shutdown().await;
}

#[tokio::test]
async fn reconfiguring_during_process_lookup_only_affects_subsequent_connections() {
    let server_ca = authority("unknown server CA");
    let upstream = Upstream::start_tls(Arc::new(|_| ok("hello")), &server_ca).await;
    let target = format!("127.0.0.1:{}", upstream.port);
    let proxy_ca = authority("Mitmora test proxy CA");
    let client_roots = roots(&proxy_ca);
    let options = Options {
        listen_host: "127.0.0.1".into(),
        listen_port: Some(0),
        ssl_insecure: true,
        client_process: true,
        ..Options::default()
    };
    let engine = mitmora_proxy::Proxy::new(
        options.clone(),
        mitmora_proxy::AddonChain::new(vec![]),
        TlsSettings {
            certificates: Arc::new(CertStore::new(proxy_ca)),
            trusted_roots: RootCertStore::empty(),
        },
    )
    .unwrap();
    // Switch settings after the first client is accepted but before its TLS handshake.
    let control = engine.clone();
    let engine = engine.with_process_lookup(mitmora_proxy::ProcessLookup::new(move |_, _| {
        control
            .reconfigure(Options {
                ssl_insecure: false,
                client_process: false,
                ..options.clone()
            })
            .unwrap();
        None
    }));
    let running = engine.start().await.unwrap();

    assert_eq!(status_via(&running, &target, &client_roots).await, 200);
    assert!(!engine.current_options().ssl_insecure);
    assert_eq!(
        status_via(&running, &target, &client_roots).await,
        502,
        "new connections verify the server"
    );
    running.shutdown().await;
}

async fn status_via(
    running: &mitmora_proxy::RunningProxy,
    target: &str,
    roots: &RootCertStore,
) -> u16 {
    let tunnel = Client::tunnel(running, target).await;
    let mut client = tunnel.start_tls(roots.clone(), "localhost").await.unwrap();
    client.send(GET).await;
    client.response("GET").await.status_code
}
