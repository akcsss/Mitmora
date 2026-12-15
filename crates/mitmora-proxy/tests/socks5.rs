//! SOCKS5 mode: the handshake, then the connection served like a `CONNECT` tunnel.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail by panicking"
)]

mod common;

use std::sync::Arc;

use bytes::BytesMut;
use common::{Client, Recorder, Upstream, authority, ok, roots, start_proxy_with_tls};
use mitmora_proxy::{Addon, Options, RunningProxy, TlsSettings};
use mitmora_tls::{CertStore, CertificateAuthority};
use rustls::RootCertStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const GREETING: &[u8] = b"\x05\x01\x00";
const SUCCEEDED: &[u8] = b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00";

async fn socks_proxy(
    addons: Vec<Arc<dyn Addon>>,
    proxy_ca: CertificateAuthority,
    upstream_roots: RootCertStore,
) -> RunningProxy {
    let options = Options {
        mode: vec!["socks5".to_owned()],
        ..Options::default()
    };
    let tls = TlsSettings {
        certificates: Arc::new(CertStore::new(proxy_ca)),
        trusted_roots: upstream_roots,
    };
    start_proxy_with_tls(options, addons, tls).await
}

/// A `CONNECT` request for a domain name.
fn connect_to(host: &str, port: u16) -> Vec<u8> {
    let mut request = vec![0x05, 0x01, 0x00, 0x03, u8::try_from(host.len()).unwrap()];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    request
}

async fn read_exactly(stream: &mut TcpStream, len: usize) -> Vec<u8> {
    let mut buf = vec![0; len];
    stream.read_exact(&mut buf).await.unwrap();
    buf
}

/// Completes the handshake for `host:port` and returns the connection for what follows.
async fn handshake(proxy: &RunningProxy, host: &str, port: u16) -> Client {
    let mut stream = TcpStream::connect(proxy.local_addr()).await.unwrap();
    stream.write_all(GREETING).await.unwrap();
    assert_eq!(read_exactly(&mut stream, 2).await, b"\x05\x00");
    stream.write_all(&connect_to(host, port)).await.unwrap();
    assert_eq!(read_exactly(&mut stream, 10).await, SUCCEEDED);
    Client {
        stream,
        buf: BytesMut::new(),
    }
}

#[tokio::test]
async fn plain_http_through_socks_is_recorded() {
    let upstream = Upstream::start(Arc::new(|_| ok("via socks"))).await;
    let recorder = Arc::new(Recorder::default());
    let addons: Vec<Arc<dyn Addon>> = vec![recorder.clone()];
    let proxy = socks_proxy(addons, authority("proxy CA"), RootCertStore::empty()).await;
    let mut client = handshake(&proxy, "127.0.0.1", upstream.port).await;

    for _ in 0..2 {
        client
            .send(b"GET /socks HTTP/1.1\r\nHost: mitmora.com\r\n\r\n")
            .await;
        let response = client.response("GET").await;
        assert_eq!(response.body.as_bytes(), b"via socks");
    }

    let flow = recorder.wait_for_flows(2).await;
    assert_eq!(flow.request.host, "127.0.0.1");
    assert_eq!(flow.request.port, upstream.port);
    assert_eq!(&flow.request.path[..], b"/socks");
    assert_eq!(
        upstream
            .connections
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    proxy.shutdown().await;
}

#[tokio::test]
async fn tls_through_socks_is_intercepted() {
    let server_ca = authority("upstream CA");
    let upstream = Upstream::start_tls(Arc::new(|_| ok("secret")), &server_ca).await;
    let proxy_ca = authority("proxy CA");
    let client_roots = roots(&proxy_ca);
    let recorder = Arc::new(Recorder::default());
    let addons: Vec<Arc<dyn Addon>> = vec![recorder.clone()];
    let proxy = socks_proxy(addons, proxy_ca, roots(&server_ca)).await;
    let client = handshake(&proxy, "localhost", upstream.port).await;
    let mut client = client.start_tls(client_roots, "localhost").await.unwrap();

    client
        .send(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await;

    assert_eq!(client.response("GET").await.body.as_bytes(), b"secret");
    let flow = recorder.wait_for_flows(1).await;
    assert_eq!(&flow.request.scheme[..], b"https");
    proxy.shutdown().await;
}

#[tokio::test]
async fn unreachable_destinations_are_reported_to_the_client() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let proxy = socks_proxy(Vec::new(), authority("proxy CA"), RootCertStore::empty()).await;
    let mut stream = TcpStream::connect(proxy.local_addr()).await.unwrap();
    stream.write_all(GREETING).await.unwrap();
    stream
        .write_all(&connect_to("127.0.0.1", port))
        .await
        .unwrap();

    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.unwrap();
    assert_eq!(answer, b"\x05\x00\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00");
    proxy.shutdown().await;
}

#[tokio::test]
async fn invalid_handshakes_close_the_connection() {
    let proxy = socks_proxy(Vec::new(), authority("proxy CA"), RootCertStore::empty()).await;
    for (data, answer) in [
        (&b"GET / HTTP/1.1\r\n\r\n"[..], &b""[..]),
        (b"\x05\x01\x02", b"\x05\xff"),
        (
            b"\x05\x01\x00\x05\x02\x00\x01\x7f\x00\x00\x01\x12\x34",
            b"\x05\x00\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00",
        ),
        (
            b"\x05\x01\x00\x05\x01\x00\xff\x00\x00",
            b"\x05\x00\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00",
        ),
    ] {
        let mut stream = TcpStream::connect(proxy.local_addr()).await.unwrap();
        stream.write_all(data).await.unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, answer, "answer to {data:?}");
    }
    proxy.shutdown().await;
}
