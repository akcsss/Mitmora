//! Client replay: recorded requests sent again through the hooks to their server.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail by panicking"
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{Client, Recorder, Upstream, authority, ok, roots};
use mitmora_model::{HttpFlow, Replay};
use mitmora_proxy::{Addon, AddonChain, Options, Proxy, TlsSettings};
use mitmora_tls::{CertStore, CertificateAuthority};
use rustls::RootCertStore;

fn proxy(recorder: &Arc<Recorder>, trusted_roots: RootCertStore) -> Proxy {
    let options = Options {
        listen_host: "127.0.0.1".into(),
        listen_port: Some(0),
        ..Options::default()
    };
    let addons: Vec<Arc<dyn Addon>> = vec![recorder.clone()];
    let tls = TlsSettings {
        certificates: Arc::new(CertStore::new(authority("proxy CA"))),
        trusted_roots,
    };
    Proxy::new(options, AddonChain::new(addons), tls).unwrap()
}

/// An upstream answering `served <n>` to its n-th request.
async fn counting_upstream(tls: Option<&CertificateAuthority>) -> Upstream {
    let served = Arc::new(AtomicUsize::new(0));
    let handler = Arc::new(move |_: &_| {
        let n = served.fetch_add(1, Ordering::SeqCst) + 1;
        ok(&format!("served {n}"))
    });
    match tls {
        None => Upstream::start(handler).await,
        Some(authority) => Upstream::start_tls(handler, authority).await,
    }
}

/// Proxies one request to `url` and returns its flow.
async fn record(proxy: &Proxy, recorder: &Recorder, url: &str) -> HttpFlow {
    let running = proxy.start().await.unwrap();
    let mut client = Client::connect(&running).await;
    let body = "a=1";
    let request = format!(
        "POST {url} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    client.send(request.as_bytes()).await;
    assert_eq!(client.response("POST").await.status_code, 200);
    let flow = recorder.wait_for_flows(1).await;
    recorder.events.lock().unwrap().clear();
    flow
}

#[tokio::test]
async fn replayed_requests_run_through_the_hooks_to_the_server_again() {
    let upstream = counting_upstream(None).await;
    let recorder = Arc::new(Recorder::default());
    let proxy = proxy(&recorder, RootCertStore::empty());
    let url = format!("http://127.0.0.1:{}/form", upstream.port);
    let recorded = record(&proxy, &recorder, &url).await;

    let replayed = proxy.replay(recorded.clone()).await;

    assert_eq!(
        replayed.id, recorded.id,
        "a replay is a new run of the same flow"
    );
    assert_eq!(replayed.is_replay, Some(Replay::Request));
    assert!(replayed.error.is_none());
    assert!(!replayed.live);
    let response = replayed.response.unwrap();
    assert_eq!(response.body.as_bytes(), b"served 2");
    assert!(response.timestamp_end.is_some());
    let events = recorder.events.lock().unwrap().clone();
    assert_eq!(
        events,
        ["request_headers", "request", "response_headers", "response"]
    );
    let requests = upstream.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(&requests[1].1.path[..], b"/form");
    assert_eq!(requests[1].1.body.as_bytes(), b"a=1");
}

#[tokio::test]
async fn replayed_https_requests_verify_the_server_certificate() {
    let server_authority = authority("upstream CA");
    let upstream = counting_upstream(Some(&server_authority)).await;
    let recorder = Arc::new(Recorder::default());
    let proxy = proxy(&recorder, roots(&server_authority));
    let mut flow = record_plain(&proxy, &recorder).await;
    flow.request.scheme = "https".into();
    flow.request.host = "localhost".into();
    flow.request.port = upstream.port;

    let replayed = proxy.replay(flow).await;

    assert!(replayed.error.is_none(), "{:?}", replayed.error);
    let response = replayed.response.unwrap();
    assert_eq!(response.body.as_bytes(), b"served 1");
    assert!(replayed.server_conn.tls.is_some());
}

/// A recorded flow to a plain upstream that is thrown away afterwards.
async fn record_plain(proxy: &Proxy, recorder: &Recorder) -> HttpFlow {
    let upstream = counting_upstream(None).await;
    record(
        proxy,
        recorder,
        &format!("http://127.0.0.1:{}/", upstream.port),
    )
    .await
}

#[tokio::test]
async fn failed_replays_record_an_error() {
    let recorder = Arc::new(Recorder::default());
    let proxy = proxy(&recorder, RootCertStore::empty());
    let mut flow = record_plain(&proxy, &recorder).await;
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    flow.request.port = closed.local_addr().unwrap().port();
    drop(closed);

    let replayed = proxy.replay(flow).await;

    assert!(replayed.response.is_none());
    assert!(!replayed.live);
    let error = replayed.error.unwrap();
    assert!(error.msg.contains("Server connection"), "{}", error.msg);
    assert_eq!(recorder.events.lock().unwrap().last().unwrap(), "error");
}

#[tokio::test]
async fn replays_answered_by_an_addon_do_not_reach_the_server() {
    struct Answer;
    #[async_trait::async_trait]
    impl Addon for Answer {
        fn name(&self) -> &str {
            "answer"
        }
        async fn request(&self, flow: &mut HttpFlow) {
            if flow.is_replay.is_some() {
                let headers = mitmora_model::Headers::new();
                flow.response = Some(mitmora_model::Response::new(204, headers, ""));
            }
        }
    }
    let upstream = counting_upstream(None).await;
    let recorder = Arc::new(Recorder::default());
    let addons: Vec<Arc<dyn Addon>> = vec![Arc::new(Answer), recorder.clone()];
    let tls = TlsSettings {
        certificates: Arc::new(CertStore::new(authority("proxy CA"))),
        trusted_roots: RootCertStore::empty(),
    };
    let options = Options {
        listen_host: "127.0.0.1".into(),
        listen_port: Some(0),
        ..Options::default()
    };
    let proxy = Proxy::new(options, AddonChain::new(addons), tls).unwrap();
    let url = format!("http://127.0.0.1:{}/", upstream.port);
    let recorded = record(&proxy, &recorder, &url).await;

    let replayed = proxy.replay(recorded).await;

    assert_eq!(replayed.response.unwrap().status_code, 204);
    assert_eq!(upstream.requests.lock().unwrap().len(), 1);
    assert_eq!(
        recorder.events.lock().unwrap().clone(),
        ["request_headers", "request", "response"]
    );
}
