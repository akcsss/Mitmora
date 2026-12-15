//! Connections that are not HTTP, or not to be intercepted: relayed and recorded as TCP flows.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail by panicking"
)]

mod common;

use std::sync::Arc;

use common::{Client, Recorder, Upstream, authority, ok, roots, start_proxy, start_proxy_with_tls};
use mitmora_proxy::{Addon, Options, RunningProxy, TlsSettings};
use mitmora_tls::{AltName, CertStore, CertificateAuthority, LeafSpec, UpstreamTls, server_config};
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// A server that optionally greets, then echoes what it receives in upper case.
async fn echo_server(greeting: &'static [u8], tls: Option<TlsAcceptor>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let tls = tls.clone();
            tokio::spawn(async move {
                match tls {
                    None => echo(stream, greeting).await,
                    Some(tls) => echo(tls.accept(stream).await.unwrap(), greeting).await,
                }
            });
        }
    });
    port
}

async fn echo(mut stream: impl AsyncRead + AsyncWrite + Unpin, greeting: &[u8]) {
    stream.write_all(greeting).await.unwrap();
    let mut buf = [0; 1024];
    while let Ok(read @ 1..) = stream.read(&mut buf).await {
        let upper = buf[..read].to_ascii_uppercase();
        if stream.write_all(&upper).await.is_err() {
            return;
        }
    }
}

/// Sends `data` and reads `expected.len()` bytes back.
async fn exchange(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    data: &[u8],
    expected: &[u8],
) {
    stream.write_all(data).await.unwrap();
    let mut answer = vec![0; expected.len()];
    stream.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer, expected);
}

fn messages(flow: &mitmora_model::TcpFlow) -> Vec<(bool, Vec<u8>)> {
    flow.messages
        .iter()
        .map(|message| (message.from_client, message.content.to_vec()))
        .collect()
}

#[tokio::test]
async fn non_http_tunnels_are_recorded_as_tcp_flows() {
    let port = echo_server(b"", None).await;
    let recorder = Arc::new(Recorder::default());
    let proxy = start_proxy(Options::default(), vec![recorder.clone()]).await;
    let mut client = Client::tunnel(&proxy, &format!("127.0.0.1:{port}")).await;

    exchange(&mut client.stream, b"\x00binary", b"\x00BINARY").await;
    drop(client);

    let flow = recorder.wait_for_tcp_flow().await;
    assert_eq!(
        messages(&flow),
        [
            (true, b"\x00binary".to_vec()),
            (false, b"\x00BINARY".to_vec())
        ]
    );
    assert!(!flow.live && flow.error.is_none());
    assert_eq!(
        flow.server_conn.address,
        Some(("127.0.0.1".to_owned(), port))
    );
    let events = recorder.events.lock().unwrap().clone();
    assert_eq!(
        events[1..],
        ["tcp_start", "tcp_message", "tcp_message", "tcp_end"]
    );
    proxy.shutdown().await;
}

#[tokio::test]
async fn servers_that_speak_first_are_raw_tcp() {
    let port = echo_server(b"220 ready\r\n", None).await;
    let recorder = Arc::new(Recorder::default());
    let proxy = start_proxy(Options::default(), vec![recorder.clone()]).await;
    let mut client = Client::tunnel(&proxy, &format!("127.0.0.1:{port}")).await;

    let mut greeting = [0; 11];
    client.stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(&greeting, b"220 ready\r\n");
    exchange(&mut client.stream, b"EHLO x\r\n", b"EHLO X\r\n").await;
    drop(client);

    let flow = recorder.wait_for_tcp_flow().await;
    assert_eq!(messages(&flow)[0], (false, b"220 ready\r\n".to_vec()));
    proxy.shutdown().await;
}

#[tokio::test]
async fn rawtcp_off_passes_connections_through_unrecorded() {
    let port = echo_server(b"", None).await;
    let recorder = Arc::new(Recorder::default());
    let options = Options {
        rawtcp: false,
        ..Options::default()
    };
    let proxy = start_proxy(options, vec![recorder.clone()]).await;
    let mut client = Client::tunnel(&proxy, &format!("127.0.0.1:{port}")).await;

    exchange(&mut client.stream, b"\x01raw", b"\x01RAW").await;
    drop(client);
    proxy.shutdown().await;
    assert_eq!(*recorder.events.lock().unwrap(), ["http_connect"]);
}

#[tokio::test]
async fn ignore_hosts_match_the_host_header_of_plain_http() {
    let upstream = Upstream::start(Arc::new(|_| ok("direct"))).await;
    let recorder = Arc::new(Recorder::default());
    let options = Options {
        ignore_hosts: vec![r"^ignored\.test:".to_owned()],
        show_ignored_hosts: true,
        ..Options::default()
    };
    let proxy = start_proxy(options, vec![recorder.clone()]).await;
    let mut client = Client::tunnel(&proxy, &format!("127.0.0.1:{}", upstream.port)).await;

    // The head arrives in two pieces; the proxy waits for all of it.
    client.send(b"GET / HTTP/1.1\r\nHost: ign").await;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    client.send(b"ored.test\r\n\r\n").await;
    assert_eq!(client.response("GET").await.body.as_bytes(), b"direct");
    drop(client);

    let flow = recorder.wait_for_tcp_flow().await;
    assert!(
        messages(&flow).len() >= 2,
        "recorded with show_ignored_hosts"
    );
    let events = recorder.events.lock().unwrap().clone();
    assert!(
        !events.contains(&"request_headers".to_owned()),
        "not intercepted"
    );
    proxy.shutdown().await;
}

/// A proxy that trusts `server_ca`, and the roots its clients trust.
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

fn tls_acceptor(authority: &CertificateAuthority) -> TlsAcceptor {
    let spec = LeafSpec {
        common_name: Some("localhost".to_owned()),
        alt_names: vec![AltName::from_host("localhost")],
        organization: None,
    };
    TlsAcceptor::from(server_config(authority.issue(&spec).unwrap(), None).unwrap())
}

/// Opens TLS without ALPN to `port` through the proxy.
async fn tls_client(
    proxy: &RunningProxy,
    port: u16,
    roots: RootCertStore,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let tunnel = Client::tunnel(proxy, &format!("127.0.0.1:{port}")).await;
    let config = UpstreamTls::verified(roots)
        .unwrap()
        .client_config(Vec::new());
    let name = ServerName::try_from("localhost").unwrap();
    TlsConnector::from(config)
        .connect(name, tunnel.stream)
        .await
        .unwrap()
}

#[tokio::test]
async fn tls_without_alpn_carrying_other_protocols_is_decrypted_tcp() {
    let server_ca = authority("test server CA");
    let port = echo_server(b"* OK IMAP ready\r\n", Some(tls_acceptor(&server_ca))).await;
    let recorder = Arc::new(Recorder::default());
    let options = Options::default();
    let (proxy, roots) = intercepting_proxy(options, vec![recorder.clone()], &server_ca).await;
    let mut client = tls_client(&proxy, port, roots).await;

    let mut greeting = [0; 17];
    client.read_exact(&mut greeting).await.unwrap();
    assert_eq!(&greeting, b"* OK IMAP ready\r\n");
    exchange(&mut client, b"a1 noop\r\n", b"A1 NOOP\r\n").await;
    drop(client);

    let flow = recorder.wait_for_tcp_flow().await;
    assert_eq!(
        messages(&flow)[1],
        (true, b"a1 noop\r\n".to_vec()),
        "in plain text"
    );
    assert!(flow.server_conn.tls.is_some() && flow.client_conn.tls.is_some());
    proxy.shutdown().await;
}

#[tokio::test]
async fn tcp_hosts_are_relayed_raw_after_tls_interception() {
    let server_ca = authority("test server CA");
    let port = echo_server(b"", Some(tls_acceptor(&server_ca))).await;
    let recorder = Arc::new(Recorder::default());
    let options = Options {
        tcp_hosts: vec!["^localhost$".to_owned()],
        upstream_cert: false,
        ..Options::default()
    };
    let (proxy, roots) = intercepting_proxy(options, vec![recorder.clone()], &server_ca).await;
    let mut client = tls_client(&proxy, port, roots).await;

    // Looks like HTTP, but tcp_hosts makes it raw TCP.
    exchange(
        &mut client,
        b"GET / HTTP/1.1\r\n\r\n",
        b"GET / HTTP/1.1\r\n\r\n",
    )
    .await;
    drop(client);

    let flow = recorder.wait_for_tcp_flow().await;
    assert_eq!(messages(&flow)[0].1, b"GET / HTTP/1.1\r\n\r\n");
    let events = recorder.events.lock().unwrap().clone();
    assert!(!events.contains(&"request_headers".to_owned()));
    proxy.shutdown().await;
}

#[tokio::test]
async fn tcp_hosts_win_over_http2_offered_by_the_client() {
    let server_ca = authority("test server CA");
    let port = echo_server(b"", Some(tls_acceptor(&server_ca))).await;
    for upstream_cert in [false, true] {
        let recorder = Arc::new(Recorder::default());
        let options = Options {
            tcp_hosts: vec!["^localhost$".to_owned()],
            upstream_cert,
            ..Options::default()
        };
        let (proxy, roots) = intercepting_proxy(options, vec![recorder.clone()], &server_ca).await;
        let tunnel = Client::tunnel(&proxy, &format!("127.0.0.1:{port}")).await;
        let config = UpstreamTls::verified(roots)
            .unwrap()
            .client_config(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        let name = ServerName::try_from("localhost").unwrap();
        let mut client = TlsConnector::from(config)
            .connect(name, tunnel.stream)
            .await
            .unwrap();
        assert_ne!(
            client.get_ref().1.alpn_protocol(),
            Some(&b"h2"[..]),
            "a raw relay cannot translate HTTP/2 (upstream_cert={upstream_cert})"
        );
        exchange(&mut client, b"PING\r\n", b"PING\r\n").await;
        drop(client);

        let flow = recorder.wait_for_tcp_flow().await;
        assert_eq!(messages(&flow)[0].1, b"PING\r\n");
        let events = recorder.events.lock().unwrap().clone();
        assert!(!events.contains(&"request_headers".to_owned()));
        proxy.shutdown().await;
    }
}
