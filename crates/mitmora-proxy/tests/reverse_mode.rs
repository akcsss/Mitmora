//! Reverse mode: every connection goes to the configured server.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail by panicking"
)]

mod common;

use std::sync::Arc;

use common::{Client, Recorder, Upstream, authority, ok, roots, start_proxy_with_tls};
use mitmora_proxy::{Addon, AddonChain, Error, Options, Proxy, RunningProxy, TlsSettings};
use mitmora_tls::{CertStore, CertificateAuthority};
use rustls::RootCertStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn options(target: &str) -> Options {
    Options {
        mode: vec![format!("reverse:{target}")],
        ..Options::default()
    }
}

async fn reverse_proxy(
    target: &str,
    recorder: &Arc<Recorder>,
    proxy_ca: CertificateAuthority,
    upstream_roots: RootCertStore,
) -> RunningProxy {
    let tls = TlsSettings {
        certificates: Arc::new(CertStore::new(proxy_ca)),
        trusted_roots: upstream_roots,
    };
    let addons: Vec<Arc<dyn Addon>> = vec![recorder.clone()];
    start_proxy_with_tls(options(target), addons, tls).await
}

fn host_header_of(upstream: &Upstream, index: usize) -> String {
    let requests = upstream.requests.lock().unwrap();
    let host = requests[index].1.headers.get_str("host").unwrap();
    host.to_owned()
}

#[tokio::test]
async fn requests_go_to_the_target_with_its_host() {
    let upstream = Upstream::start(Arc::new(|_| ok("backend"))).await;
    let recorder = Arc::new(Recorder::default());
    let target = format!("http://127.0.0.1:{}", upstream.port);
    let proxy = reverse_proxy(&target, &recorder, authority("CA"), RootCertStore::empty()).await;
    let mut client = Client::connect(&proxy).await;

    for _ in 0..2 {
        client
            .send(b"GET /api HTTP/1.1\r\nHost: public.mitmora\r\n\r\n")
            .await;
        assert_eq!(client.response("GET").await.body.as_bytes(), b"backend");
    }

    assert_eq!(
        host_header_of(&upstream, 1),
        format!("127.0.0.1:{}", upstream.port)
    );
    let flow = recorder.wait_for_flows(2).await;
    assert_eq!(
        (flow.request.host.as_str(), flow.request.port),
        ("127.0.0.1", upstream.port)
    );
    assert_eq!(&flow.request.scheme[..], b"http");
    proxy.shutdown().await;
}

#[tokio::test]
async fn https_targets_are_reached_over_tls_whatever_the_client_speaks() {
    let server_ca = authority("server CA");
    let upstream = Upstream::start_tls(Arc::new(|_| ok("secure backend")), &server_ca).await;
    let proxy_ca = authority("proxy CA");
    let client_roots = roots(&proxy_ca);
    let recorder = Arc::new(Recorder::default());
    let target = format!("https://localhost:{}", upstream.port);
    let proxy = reverse_proxy(&target, &recorder, proxy_ca, roots(&server_ca)).await;

    let mut plain = Client::connect(&proxy).await;
    plain.send(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert_eq!(
        plain.response("GET").await.body.as_bytes(),
        b"secure backend"
    );

    let client = Client::connect(&proxy).await;
    let mut secure = client.start_tls(client_roots, "localhost").await.unwrap();
    secure.send(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert_eq!(
        secure.response("GET").await.body.as_bytes(),
        b"secure backend"
    );

    assert_eq!(
        host_header_of(&upstream, 1),
        format!("localhost:{}", upstream.port)
    );
    let flow = recorder.wait_for_flows(2).await;
    assert_eq!(&flow.request.scheme[..], b"https");
    assert!(flow.client_conn.tls.is_some() && flow.server_conn.tls.is_some());
    proxy.shutdown().await;
}

#[tokio::test]
async fn tcp_targets_are_relayed_as_raw_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(b"220 hello\r\n").await.unwrap();
        let mut buf = [0u8; 64];
        let read = stream.read(&mut buf).await.unwrap();
        stream.write_all(&buf[..read]).await.unwrap();
    });
    let recorder = Arc::new(Recorder::default());
    let target = format!("tcp://127.0.0.1:{port}");
    let proxy = reverse_proxy(&target, &recorder, authority("CA"), RootCertStore::empty()).await;
    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();

    let mut greeting = [0u8; 11];
    client.read_exact(&mut greeting).await.unwrap();
    assert_eq!(&greeting, b"220 hello\r\n", "the server speaks first");
    client.write_all(b"EHLO x\r\n").await.unwrap();
    let mut echo = [0u8; 8];
    client.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"EHLO x\r\n");
    drop(client);

    let flow = recorder.wait_for_tcp_flow().await;
    let directions: Vec<bool> = flow
        .messages
        .iter()
        .map(|message| message.from_client)
        .collect();
    assert_eq!(directions, [false, true, false]);
    proxy.shutdown().await;
}

#[tokio::test]
async fn datagram_targets_are_managed_by_the_runtime() {
    let tls = TlsSettings {
        certificates: Arc::new(CertStore::new(authority("CA"))),
        trusted_roots: RootCertStore::empty(),
    };
    let proxy = Proxy::new(options("dns://127.0.0.1"), AddonChain::new(Vec::new()), tls).unwrap();
    assert!(matches!(
        proxy.start().await,
        Err(Error::UnsupportedMode(_))
    ));
}
