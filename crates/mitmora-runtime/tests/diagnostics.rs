//! Exercise device diagnostics with an ephemeral CA. No system trust or public network.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration test failures"
)]

use std::net::SocketAddr;
use std::time::Duration;

use mitmora_runtime::{
    ConnectionOutcome, FlowService, ONBOARDING_PLUGIN_ID, Options, PluginService, Runtime,
    RuntimeConfig, SystemService,
};
use mitmora_tls::UpstreamTls;
use rustls::RootCertStore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

const HOST: &str = "setup.invalid";

fn runtime(options: Options) -> Runtime {
    Runtime::build(RuntimeConfig {
        options: Options {
            listen_host: "127.0.0.1".into(),
            listen_port: Some(0),
            ..options
        },
        onboarding_host: HOST.into(),
        ..RuntimeConfig::default()
    })
    .unwrap()
}

async fn get(mut socket: impl AsyncRead + AsyncWrite + Unpin, path: &str) -> String {
    let request = format!("GET {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n");
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    socket.read_to_string(&mut response).await.unwrap();
    response
}

async fn tunnel(proxy: SocketAddr, target: &str) -> TcpStream {
    let mut socket = TcpStream::connect(proxy).await.unwrap();
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(socket.read_u8().await.unwrap());
    }
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    socket
}

fn browser(roots: RootCertStore) -> TlsConnector {
    TlsConnector::from(
        UpstreamTls::verified(roots)
            .unwrap()
            .client_config(vec![b"http/1.1".to_vec()]),
    )
}

#[tokio::test]
async fn only_a_real_client_tls_request_completes_the_probe() {
    let runtime = runtime(Options::default());
    let proxy = runtime.start().await.unwrap();
    let addr = proxy.local_addr();
    let index = get(
        TcpStream::connect(addr).await.unwrap(),
        "http://setup.invalid/",
    )
    .await;
    assert!(index.contains("https://setup.invalid/check-https"));
    let plain = get(
        TcpStream::connect(addr).await.unwrap(),
        "http://setup.invalid/check-https",
    )
    .await;
    assert!(!plain.contains("HTTPS 已连通"));
    let reports = runtime.device_reports();
    assert_eq!(reports.len(), 1);
    assert!(reports[0].source.is_loopback());
    assert!(reports[0].probe.is_none());

    let socket = tunnel(addr, "setup.invalid:443").await;
    let mut roots = RootCertStore::empty();
    roots.add(runtime.ca_certificate_der().into()).unwrap();
    let browser = browser(roots);
    let secured = browser
        .connect(HOST.try_into().unwrap(), socket)
        .await
        .unwrap();
    let page = get(secured, "/check-https").await;
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    assert!(page.contains("HTTPS 已连通"));
    let current = runtime.device_reports();
    let check = current[0].probe.as_ref().unwrap();
    assert_eq!(check.outcome, ConnectionOutcome::Https);
    assert!(runtime.get(check.flow.unwrap()).is_some());
    assert!(current[0].targets.is_empty());
    assert!(
        reports[0].probe.is_none(),
        "an earlier snapshot is immutable"
    );
    let socket = tunnel(addr, "setup.invalid:443").await;
    let secured = browser
        .connect(HOST.try_into().unwrap(), socket)
        .await
        .unwrap();
    let _ = get(secured, "/favicon.ico").await;
    assert_eq!(
        runtime.device_reports()[0].probe.as_ref().unwrap().flow,
        check.flow
    );
    runtime.clear();
    assert!(runtime.device_reports().is_empty());
    proxy.shutdown().await;
}

#[tokio::test]
async fn disabling_the_certificate_page_restores_normal_tunnel_routing() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut options = Options::default();
    let endpoint = format!("http://{}", upstream.local_addr().unwrap());
    options.set("upstream_proxy", &[&endpoint]).unwrap();
    let runtime = runtime(options);
    let proxy = runtime.start().await.unwrap();
    // While enabled the host is local and works even without a serving upstream.
    let addr = proxy.local_addr();
    drop(tunnel(addr, "setup.invalid:443").await);
    runtime
        .set_plugin_enabled(&ONBOARDING_PLUGIN_ID.parse().unwrap(), false)
        .unwrap();
    let answer = async {
        let (mut socket, _) = upstream.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(socket.read_u8().await.unwrap());
        }
        assert!(head.starts_with(b"CONNECT setup.invalid:443 "));
        socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(answer, tunnel(addr, "setup.invalid:443"));
    })
    .await
    .unwrap();
    proxy.shutdown().await;
}

#[tokio::test]
async fn untrusted_client_and_excluded_virtual_host_are_distinct() {
    for excluded in [false, true] {
        let runtime = runtime(Options {
            ignore_hosts: if excluded {
                vec![r"^setup\.invalid:443$".into()]
            } else {
                Vec::new()
            },
            ..Options::default()
        });
        let proxy = runtime.start().await.unwrap();
        let socket = tunnel(proxy.local_addr(), "setup.invalid:443").await;
        let result = browser(RootCertStore::empty())
            .connect(HOST.try_into().unwrap(), socket)
            .await;
        assert!(result.is_err());
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let reports = runtime.device_reports();
                let outcome = &reports[0].probe.as_ref().unwrap().outcome;
                if excluded {
                    assert_eq!(*outcome, ConnectionOutcome::Excluded);
                    assert!(runtime.tls_failures().is_empty());
                    break;
                }
                if let Some(failure) = runtime.tls_failures().first() {
                    assert_eq!(failure.source, Some(reports[0].source));
                    assert!(matches!(outcome, ConnectionOutcome::ClientTlsFailed(_)));
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        proxy.shutdown().await;
    }
}

#[tokio::test]
async fn hidden_pass_through_is_reported_without_recording_its_bytes() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = origin.local_addr().unwrap();
    let runtime = runtime(Options {
        ignore_hosts: vec![format!(r"^target\.invalid:{}$", addr.port())],
        show_ignored_hosts: false,
        ..Options::default()
    });
    let proxy = runtime.start().await.unwrap();
    let socket = tunnel(proxy.local_addr(), &addr.to_string()).await;
    let handshake = tokio::spawn(async move {
        browser(RootCertStore::empty())
            .connect("target.invalid".try_into().unwrap(), socket)
            .await
    });
    let (mut upstream, _) = origin.accept().await.unwrap();
    assert_eq!(upstream.read_u8().await.unwrap(), 0x16);
    let reports = runtime.device_reports();
    assert_eq!(reports[0].targets[0].host, "target.invalid");
    assert_eq!(
        reports[0].targets[0].outcome,
        ConnectionOutcome::PassedThrough
    );
    assert!(reports[0].targets[0].flow.is_none());
    assert_eq!(runtime.store().len(), 0);
    drop(upstream);
    assert!(handshake.await.unwrap().is_err());
    proxy.shutdown().await;
}
