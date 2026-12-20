//! End-to-end checks against a loopback SOCKS5 server that resolves all names to the
//! fixture origin. The remote DNS case deliberately uses an unresolvable name.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

mod common;

use std::sync::Arc;

use bytes::BytesMut;
use common::{Client, Recorder, Upstream, authority, ok, roots, start_proxy};
use mitmora_proto::socks5::{ConnectRequest, Reply, connect_request, parse_connect};
use mitmora_proxy::{AddonChain, Options, Proxy, ServerSpec, TlsSettings};
use mitmora_tls::CertStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

#[derive(Clone, Copy)]
enum Behavior {
    Forward,
    RequirePassword,
    DenyMethod,
    RefuseTarget,
}

async fn socks_server(behavior: Behavior) -> (String, mpsc::Receiver<ConnectRequest>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel(8);
    tokio::spawn(async move {
        loop {
            let mut conn = tokio::select! {
                result = listener.accept() => result.unwrap().0,
                () = tx.closed() => return,
            };
            let mut greeting = [0; 3];
            conn.read_exact(&mut greeting).await.unwrap();
            let password = matches!(behavior, Behavior::RequirePassword);
            let method = if password { 2 } else { 0 };
            assert_eq!(greeting, [5, 1, method]);
            if matches!(behavior, Behavior::DenyMethod) {
                conn.write_all(&[5, 255]).await.unwrap();
                continue;
            }
            conn.write_all(&[5, method]).await.unwrap();
            if password {
                let mut auth = [0; 11];
                conn.read_exact(&mut auth).await.unwrap();
                assert_eq!(&auth, b"\x01\x04user\x04pass");
                conn.write_all(&[1, 0]).await.unwrap();
            }
            let mut buf = BytesMut::new();
            let request = loop {
                assert_ne!(conn.read_buf(&mut buf).await.unwrap(), 0);
                if let Some(request) = parse_connect(&buf).unwrap() {
                    break request;
                }
            };
            let port = request.port;
            tx.send(request).await.unwrap();
            if matches!(behavior, Behavior::RefuseTarget) {
                conn.write_all(&Reply::HostUnreachable.encode())
                    .await
                    .unwrap();
                continue;
            }
            let mut origin = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            conn.write_all(&Reply::Succeeded.encode()).await.unwrap();
            tokio::spawn(async move {
                let _ = tokio::io::copy_bidirectional(&mut conn, &mut origin).await;
            });
        }
    });
    (addr.to_string(), rx)
}

fn options(endpoint: &str) -> Options {
    Options {
        listen_host: "127.0.0.1".into(),
        listen_port: Some(0),
        upstream_proxy: Some(ServerSpec::upstream(endpoint).unwrap()),
        ..Options::default()
    }
}

#[tokio::test]
async fn remote_dns_http_and_replay_use_the_listener_route_without_leaking_credentials() {
    let origin = Upstream::start(Arc::new(|_| ok("remote"))).await;
    let (addr, mut requests) = socks_server(Behavior::RequirePassword).await;
    let url = format!("socks5h://{addr}");
    let recorder = Arc::new(Recorder::default());
    let proxy = Proxy::new(
        Options {
            upstream_auth: Some("user:pass".into()),
            ..options(&url)
        },
        AddonChain::new(vec![recorder.clone()]),
        TlsSettings {
            certificates: Arc::new(CertStore::new(authority("CA"))),
            trusted_roots: rustls::RootCertStore::empty(),
        },
    )
    .unwrap();
    let running = proxy.start().await.unwrap();
    let mut client = Client::connect(&running).await;
    client.send(format!("GET http://remote.invalid:{}/test HTTP/1.1\r\nHost: remote.invalid\r\nProxy-Authorization: client\r\n\r\n", origin.port).as_bytes()).await;
    assert_eq!(client.response("GET").await.body.as_bytes(), b"remote");
    let flow = recorder.wait_for_flows(1).await;
    assert_eq!(flow.server_conn.via.as_deref(), Some(url.as_str()));
    assert_eq!(flow.server_conn.peername.unwrap().to_string(), addr);
    let replay = proxy.replay(flow).await;
    assert_eq!(replay.response.unwrap().body.as_bytes(), b"remote");
    assert_eq!(replay.server_conn.via.as_deref(), Some(url.as_str()));
    for _ in 0..2 {
        let target = requests.try_recv().unwrap();
        assert_eq!(target.host, "remote.invalid");
        assert_eq!(target.port, origin.port);
    }
    for head in origin.request_heads() {
        assert!(head.starts_with("GET /test HTTP/1.1"));
        assert!(!head.to_lowercase().contains("proxy-authorization"));
    }
    running.shutdown().await;
}

#[tokio::test]
async fn https_and_replay_keep_the_explicit_route_and_original_tls_name_with_local_dns() {
    let server_ca = authority("server CA");
    let origin = Upstream::start_tls(Arc::new(|_| ok("local")), &server_ca).await;
    let (addr, mut requests) = socks_server(Behavior::Forward).await;
    let url = format!("socks5://{addr}");
    let recorder = Arc::new(Recorder::default());
    let proxy_ca = authority("proxy CA");
    let client_roots = roots(&proxy_ca);
    let (other, mut unexpected) = socks_server(Behavior::Forward).await;
    let defaults = options(&format!("socks5h://{other}"));
    let engine = Proxy::new(
        Options {
            mode: vec![format!("upstream:{url}")],
            ..defaults.clone()
        },
        AddonChain::new(vec![recorder.clone()]),
        TlsSettings {
            certificates: Arc::new(CertStore::new(proxy_ca)),
            trusted_roots: roots(&server_ca),
        },
    )
    .unwrap();
    let proxy = engine.start().await.unwrap();
    let target = format!("localhost:{}", origin.port);
    let tunnel = Client::tunnel(&proxy, &target).await;
    let mut client = tunnel.start_tls(client_roots, "localhost").await.unwrap();
    client
        .send(b"GET /secure HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await;
    assert_eq!(client.response("GET").await.body.as_bytes(), b"local");
    let flow = recorder.wait_for_flows(1).await;
    // Changing the default cannot change the explicit listener that accepted this flow.
    engine.reconfigure(defaults).unwrap();
    let replay = engine.replay(flow.clone()).await;
    assert_eq!(replay.response.as_ref().unwrap().body.as_bytes(), b"local");
    for exchange in [flow, replay] {
        assert_eq!(exchange.server_conn.via.as_deref(), Some(url.as_str()));
        assert_eq!(
            exchange.server_conn.tls.unwrap().sni.as_deref(),
            Some("localhost")
        );
        let destination = requests.try_recv().unwrap();
        assert!(
            destination
                .host
                .parse::<std::net::IpAddr>()
                .unwrap()
                .is_loopback()
        );
        assert_eq!(destination.port, origin.port);
    }
    assert!(unexpected.try_recv().is_err());
    proxy.shutdown().await;
}

#[tokio::test]
async fn socks_listener_chains_through_the_configured_exit() {
    let origin = Upstream::start(Arc::new(|_| ok("chained"))).await;
    let (addr, mut requests) = socks_server(Behavior::Forward).await;
    let proxy = start_proxy(
        Options {
            mode: vec!["socks5".into()],
            ..options(&format!("socks5h://{addr}"))
        },
        Vec::new(),
    )
    .await;
    let mut client = Client::connect(&proxy).await;
    client.send(&[5, 1, 0]).await;
    let mut reply = [0; 10];
    client.stream.read_exact(&mut reply[..2]).await.unwrap();
    assert_eq!(&reply[..2], &[5, 0]);
    client
        .send(&connect_request("chain.invalid", origin.port).unwrap())
        .await;
    client.stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, Reply::Succeeded.encode());
    client
        .send(b"GET /chain HTTP/1.1\r\nHost: chain.invalid\r\n\r\n")
        .await;
    assert_eq!(client.response("GET").await.body.as_bytes(), b"chained");
    assert_eq!(requests.try_recv().unwrap().host, "chain.invalid");
    proxy.shutdown().await;
}

#[tokio::test]
async fn handshake_errors_name_the_stage_and_do_not_fall_back_to_direct() {
    let origin = Upstream::start(Arc::new(|_| ok("bypass"))).await;
    for (behavior, stage) in [
        (Behavior::DenyMethod, "authentication"),
        (Behavior::RefuseTarget, "CONNECT"),
    ] {
        let (addr, _requests) = socks_server(behavior).await;
        let proxy = start_proxy(options(&format!("socks5h://{addr}")), Vec::new()).await;
        let mut client = Client::connect(&proxy).await;
        client
            .send(
                format!(
                    "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: x\r\n\r\n",
                    origin.port
                )
                .as_bytes(),
            )
            .await;
        let response = client.response("CONNECT").await;
        assert_eq!(response.status_code, 502);
        let failure = String::from_utf8_lossy(response.body.as_bytes());
        assert!(
            failure.contains(stage) && failure.contains(&addr),
            "{failure}"
        );
        proxy.shutdown().await;
    }
    assert!(origin.request_heads().is_empty());
}
