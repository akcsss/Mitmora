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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
        proxy
            .serve_captured(spec, captured, ([10, 0, 0, 1], 1234).into(), target, None)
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

#[tokio::test]
async fn the_virtual_host_address_is_routed_by_host_header_without_dialing_it() {
    let upstream = Upstream::start(Arc::new(|_| ok("virtual"))).await;
    let proxy = proxy(&["wireguard"]);
    let spec = Arc::new(ModeSpec::parse("wireguard").unwrap());
    let target = (mitmora_proxy::VIRTUAL_HOST_IP, 80).into();
    let (mut client, captured) = tokio::io::duplex(4096);
    let serving = tokio::spawn(async move {
        proxy
            .serve_captured(spec, captured, ([10, 0, 0, 1], 1234).into(), target, None)
            .await;
    });
    let request = format!(
        "GET /page HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        upstream.port
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client.read_to_string(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(response.ends_with("virtual"), "{response}");
    assert!(upstream.request_heads()[0].starts_with("GET /page HTTP/1.1"));
    serving.await.unwrap();
}

/// Answers every request for `virtual.test` itself, like the certificate page addon.
struct VirtualPage;

#[async_trait::async_trait]
impl mitmora_proxy::Addon for VirtualPage {
    fn name(&self) -> &str {
        "virtual-page"
    }

    async fn request(&self, flow: &mut mitmora_model::HttpFlow) {
        if flow.request.pretty_host() == "virtual.test" {
            flow.response = Some(mitmora_model::Response::new(
                200,
                mitmora_model::Headers::new(),
                "page",
            ));
        }
    }
}

#[tokio::test]
async fn tls_to_the_virtual_host_address_is_intercepted_by_sni_without_dialing() {
    let ca = authority("proxy CA");
    let client_roots = common::roots(&ca);
    let tls = TlsSettings {
        certificates: Arc::new(CertStore::new(ca)),
        trusted_roots: RootCertStore::empty(),
    };
    let options = Options {
        mode: vec!["wireguard".into()],
        ..Options::default()
    };
    let proxy = Proxy::new(options, AddonChain::new(vec![Arc::new(VirtualPage)]), tls).unwrap();
    let spec = Arc::new(ModeSpec::parse("wireguard").unwrap());
    let target = (mitmora_proxy::VIRTUAL_HOST_IP, 443).into();
    let (client, captured) = tokio::io::duplex(16 * 1024);
    let serving = tokio::spawn(async move {
        proxy
            .serve_captured(spec, captured, ([10, 0, 0, 1], 1234).into(), target, None)
            .await;
    });
    let config = mitmora_tls::UpstreamTls::verified(client_roots)
        .unwrap()
        .client_config(vec![b"http/1.1".to_vec()]);
    let name = rustls::pki_types::ServerName::try_from("virtual.test").unwrap();
    let mut stream = tokio_rustls::TlsConnector::from(config)
        .connect(name, client)
        .await
        .unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: virtual.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    let read = stream.read_to_end(&mut response);
    tokio::time::timeout(std::time::Duration::from_secs(5), read)
        .await
        .unwrap()
        .ok();
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("page"), "{response}");
    serving.await.unwrap();
}
