//! Several proxy modes running side by side, each started and stopped on its own.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail by panicking"
)]

mod common;

use std::sync::Arc;

use common::{Upstream, authority, ok};
use mitmora_proxy::{AddonChain, ModeSpec, Options, Proxy, TlsSettings};
use mitmora_tls::CertStore;
use rustls::RootCertStore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

fn proxy(modes: &[&str]) -> Proxy {
    let options = Options {
        mode: modes.iter().map(|&mode| mode.to_owned()).collect(),
        ..Options::default()
    };
    let tls = TlsSettings {
        certificates: Arc::new(CertStore::new(authority("proxy CA"))),
        trusted_roots: RootCertStore::empty(),
    };
    Proxy::new(options, AddonChain::new(Vec::new()), tls).unwrap()
}

async fn get(proxy: std::net::SocketAddr, port: u16) -> String {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let request =
        format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    response
}

#[tokio::test]
async fn every_mode_gets_its_own_server() {
    let upstream = Upstream::start(Arc::new(|_| ok("hi"))).await;
    let proxy = proxy(&["regular@127.0.0.1:0", "regular@127.0.0.1:0"]);
    let running = proxy.start().await.unwrap();
    let [first, second] = running.servers() else {
        panic!("two servers expected");
    };
    assert_ne!(first.local_addr(), second.local_addr());
    assert_eq!(first.spec().to_string(), "regular@127.0.0.1:0");
    for server in running.servers() {
        assert!(
            get(server.local_addr(), upstream.port)
                .await
                .ends_with("hi")
        );
    }
    running.shutdown().await;
}

#[tokio::test]
async fn modes_start_and_stop_independently() {
    let upstream = Upstream::start(Arc::new(|_| ok("hi"))).await;
    let proxy = proxy(&["regular"]);
    let spec = ModeSpec::parse("regular@127.0.0.1:0").unwrap();
    let first = proxy.start_mode(spec.clone()).await.unwrap();
    let second = proxy.start_mode(spec).await.unwrap();
    let (stopped, kept) = (first.local_addr(), second.local_addr());

    first.shutdown().await;

    assert!(
        TcpStream::connect(stopped).await.is_err(),
        "the stopped server is gone"
    );
    assert!(get(kept, upstream.port).await.ends_with("hi"));
    second.shutdown().await;
}

#[tokio::test]
async fn a_server_that_cannot_start_stops_the_others() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let proxy = proxy(&["regular@127.0.0.1:0", &format!("regular@127.0.0.1:{port}")]);
    let error = proxy.start().await.unwrap_err();
    assert!(error.to_string().contains("cannot listen"), "{error}");
}

#[tokio::test]
async fn transparent_http_uses_the_captured_destination_without_connect() {
    let upstream = Upstream::start(Arc::new(|_| ok("captured"))).await;
    let proxy = proxy(&["wireguard"]);
    let spec = Arc::new(ModeSpec::parse("wireguard").unwrap());
    let target = ([127, 0, 0, 1], upstream.port).into();
    let (mut client, captured) = tokio::io::duplex(4096);
    let serving = tokio::spawn(async move {
        let peer = ([10, 0, 0, 1], 1234).into();
        let (_closer, closing) = mitmora_proxy::closing();
        proxy
            .serve_captured(spec, captured, peer, target, None, closing)
            .await;
    });
    client
        .write_all(b"GET /captured HTTP/1.1\r\nHost: test.invalid\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client.read_to_string(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(response.ends_with("captured"));
    assert!(upstream.request_heads()[0].starts_with("GET /captured HTTP/1.1"));
    serving.await.unwrap();
}

/// Answers every request for a `*.test` host itself, like the certificate page addon.
struct VirtualPage;

#[async_trait::async_trait]
impl mitmora_proxy::Addon for VirtualPage {
    fn name(&self) -> &str {
        "virtual-page"
    }

    async fn request(&self, flow: &mut mitmora_model::HttpFlow) {
        if flow.request.pretty_host().ends_with(".test") {
            flow.response = Some(mitmora_model::Response::new(
                200,
                mitmora_model::Headers::new(),
                "page",
            ));
        }
    }
}

/// Marks every TLS connection as one to pass through.
struct IgnoreTls;

#[async_trait::async_trait]
impl mitmora_proxy::Addon for IgnoreTls {
    fn name(&self) -> &str {
        "ignore-tls"
    }

    async fn tls_clienthello(&self, data: &mut mitmora_proxy::ClientHelloData) {
        data.ignore_connection = true;
    }
}

/// A WireGuard-mode proxy with [`VirtualPage`] (plus `extra`) and the roots trusting its CA.
fn virtual_proxy(
    options: Options,
    extra: Vec<Arc<dyn mitmora_proxy::Addon>>,
) -> (Proxy, RootCertStore) {
    let ca = authority("proxy CA");
    let client_roots = common::roots(&ca);
    let tls = TlsSettings {
        certificates: Arc::new(CertStore::new(ca)),
        trusted_roots: RootCertStore::empty(),
    };
    let options = Options {
        mode: vec!["wireguard".into()],
        ..options
    };
    let mut addons: Vec<Arc<dyn mitmora_proxy::Addon>> = vec![Arc::new(VirtualPage)];
    addons.extend(extra);
    let proxy = Proxy::new(options, AddonChain::new(addons), tls).unwrap();
    (proxy, client_roots)
}

/// A client stream captured towards the virtual host address on `port`.
fn capture_virtual(
    proxy: Proxy,
    port: u16,
) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
    let spec = Arc::new(ModeSpec::parse("wireguard").unwrap());
    let target = (mitmora_proxy::VIRTUAL_HOST_IP, port).into();
    let (client, captured) = tokio::io::duplex(16 * 1024);
    let serving = tokio::spawn(async move {
        let peer = ([10, 0, 0, 1], 1234).into();
        let (_closer, closing) = mitmora_proxy::closing();
        proxy
            .serve_captured(spec, captured, peer, target, None, closing)
            .await;
    });
    (client, serving)
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, request: &str) -> String {
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let read = stream.read_to_end(&mut response);
    // A TLS peer may close without close_notify; what arrived is what counts.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), read)
        .await
        .unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

#[tokio::test]
async fn the_virtual_host_serves_addon_pages_and_never_dials_anything_else() {
    let upstream = Upstream::start(Arc::new(|_| ok("forwarded"))).await;
    let requests = [
        // Answered by the addon.
        ("virtual.test".to_owned(), "GET", "200", "page"),
        // Not answered: refused instead of forwarded, whatever the Host says.
        (format!("127.0.0.1:{}", upstream.port), "GET", "502", ""),
        (mitmora_proxy::VIRTUAL_HOST_IP.to_string(), "GET", "502", ""),
        (format!("127.0.0.1:{}", upstream.port), "CONNECT", "502", ""),
    ];
    for (host, method, status, body) in requests {
        let (proxy, _) = virtual_proxy(Options::default(), Vec::new());
        let (mut client, serving) = capture_virtual(proxy, 80);
        let target = if method == "CONNECT" {
            host.clone()
        } else {
            "/".into()
        };
        let request =
            format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let response = exchange(&mut client, &request).await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status}")),
            "{host} {method}: {response}"
        );
        assert!(response.ends_with(body), "{host}: {response}");
        serving.await.unwrap();
    }
    assert!(
        upstream.request_heads().is_empty(),
        "the virtual host dialed out"
    );
}

async fn virtual_tls(
    options: Options,
    extra: Vec<Arc<dyn mitmora_proxy::Addon>>,
) -> std::io::Result<String> {
    let (proxy, roots) = virtual_proxy(options, extra);
    let (client, serving) = capture_virtual(proxy, 443);
    let config = mitmora_tls::UpstreamTls::verified(roots)
        .unwrap()
        .client_config(vec![b"http/1.1".to_vec()]);
    let name = rustls::pki_types::ServerName::try_from("virtual.test").unwrap();
    let connected = tokio_rustls::TlsConnector::from(config)
        .connect(name, client)
        .await;
    let result = match connected {
        Ok(mut stream) => Ok(exchange(
            &mut stream,
            "GET / HTTP/1.1\r\nHost: virtual.test\r\nConnection: close\r\n\r\n",
        )
        .await),
        Err(error) => Err(error),
    };
    serving.await.unwrap();
    result
}

#[tokio::test]
async fn tls_to_the_virtual_host_is_intercepted_by_sni_without_dialing() {
    let response = virtual_tls(Options::default(), Vec::new()).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("page"), "{response}");
}

#[tokio::test]
async fn virtual_host_tls_is_refused_where_it_would_be_passed_through() {
    let hosts = |ignore: &[&str], allow: &[&str], tcp: &[&str]| Options {
        ignore_hosts: ignore.iter().map(|&host| host.to_owned()).collect(),
        allow_hosts: allow.iter().map(|&host| host.to_owned()).collect(),
        tcp_hosts: tcp.iter().map(|&host| host.to_owned()).collect(),
        ..Options::default()
    };
    for (label, options) in [
        ("ignore by SNI", hosts(&[r"^virtual\.test"], &[], &[])),
        ("ignore by address", hosts(&[r"^198\.18\.0\.1"], &[], &[])),
        ("not allowed", hosts(&[], &[r"^other\.test"], &[])),
        ("tcp_hosts", hosts(&[], &[], &[r"^virtual\.test"])),
    ] {
        assert!(virtual_tls(options, Vec::new()).await.is_err(), "{label}");
    }
    let allowed = hosts(&[], &[r"^virtual\.test"], &[]);
    let page = virtual_tls(allowed, Vec::new()).await.unwrap();
    assert!(page.ends_with("page"), "allowed by SNI: {page}");
    let hooked: Vec<Arc<dyn mitmora_proxy::Addon>> = vec![Arc::new(IgnoreTls)];
    assert!(
        virtual_tls(Options::default(), hooked).await.is_err(),
        "tls_clienthello"
    );
}

#[tokio::test]
async fn every_plain_request_on_the_virtual_host_is_checked_against_the_host_rules() {
    let options = Options {
        ignore_hosts: vec![r"^secret\.test".into()],
        tcp_hosts: vec![r"^raw\.test".into()],
        ..Options::default()
    };
    // Switching to an ignored host on a kept-alive connection closes it unanswered.
    let (proxy, _) = virtual_proxy(options.clone(), Vec::new());
    let (mut client, serving) = capture_virtual(proxy, 80);
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: virtual.test\r\n\r\n")
        .await
        .unwrap();
    let response = exchange(
        &mut client,
        "GET / HTTP/1.1\r\nHost: secret.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        response.ends_with("page"),
        "only the first request is answered: {response}"
    );
    serving.await.unwrap();

    let (proxy, _) = virtual_proxy(options, Vec::new());
    let (mut client, serving) = capture_virtual(proxy, 80);
    let response = exchange(
        &mut client,
        "GET / HTTP/1.1\r\nHost: raw.test:80\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.is_empty(), "tcp_hosts: {response}");
    serving.await.unwrap();
}

/// Clears whatever the host rules decided for every TLS connection.
struct InterceptAll;

#[async_trait::async_trait]
impl mitmora_proxy::Addon for InterceptAll {
    fn name(&self) -> &str {
        "intercept-all"
    }

    async fn tls_clienthello(&self, data: &mut mitmora_proxy::ClientHelloData) {
        data.ignore_connection = false;
    }
}

#[tokio::test]
async fn the_tls_hook_can_override_ignore_hosts_but_not_tcp_hosts_on_the_virtual_host() {
    let hook = || -> Vec<Arc<dyn mitmora_proxy::Addon>> { vec![Arc::new(InterceptAll)] };
    let ignored = Options {
        ignore_hosts: vec![r"^virtual\.test".into()],
        ..Options::default()
    };
    let page = virtual_tls(ignored, hook()).await.unwrap();
    assert!(
        page.starts_with("HTTP/1.1 200") && page.ends_with("page"),
        "hook overrides ignore_hosts: {page}"
    );
    let raw = Options {
        tcp_hosts: vec![r"^virtual\.test".into()],
        ..Options::default()
    };
    assert!(virtual_tls(raw, hook()).await.is_err(), "tcp_hosts stays");
}
