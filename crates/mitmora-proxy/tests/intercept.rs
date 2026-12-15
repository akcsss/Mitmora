//! Intercepted flows wait for the flow control to resume (possibly edited) or kill them.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail by panicking"
)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use common::{Client, Recorder, Upstream, authority, ok};
use mitmora_model::{FlowId, HttpFlow};
use mitmora_proxy::{Addon, AddonChain, FlowControl, Options, Proxy, RunningProxy, TlsSettings};
use mitmora_tls::CertStore;
use rustls::RootCertStore;

/// Intercepts requests whose path contains `/hold` and responses whose request path contains
/// `/hold-response`.
struct Interceptor;

#[async_trait]
impl Addon for Interceptor {
    fn name(&self) -> &str {
        "interceptor"
    }
    async fn request(&self, flow: &mut HttpFlow) {
        if flow.request.path.starts_with(b"/hold") && !flow.request.path.ends_with(b"-response") {
            flow.intercept();
        }
    }
    async fn response(&self, flow: &mut HttpFlow) {
        if flow.request.path.ends_with(b"/hold-response") {
            flow.intercept();
        }
    }
}

async fn start(recorder: Arc<Recorder>) -> (RunningProxy, FlowControl) {
    let chain = AddonChain::new(vec![Arc::new(Interceptor), recorder]);
    let control = chain.flow_control().clone();
    let tls = TlsSettings {
        certificates: Arc::new(CertStore::new(authority("proxy CA"))),
        trusted_roots: RootCertStore::empty(),
    };
    let options = Options {
        listen_port: Some(0),
        ..Options::default()
    };
    let proxy = Proxy::new(options, chain, tls)
        .unwrap()
        .start()
        .await
        .unwrap();
    (proxy, control)
}

/// Waits until the control holds exactly one flow and returns it.
async fn held(control: &FlowControl) -> FlowId {
    for _ in 0..200 {
        if let [id] = control.intercepted()[..] {
            return id;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no flow was intercepted");
}

fn get(port: u16, path: &str) -> Vec<u8> {
    format!("GET http://127.0.0.1:{port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
        .into_bytes()
}

#[tokio::test]
async fn intercepted_requests_continue_with_the_edits_they_are_resumed_with() {
    let upstream = Upstream::start(Arc::new(|request| {
        ok(&String::from_utf8_lossy(&request.path))
    }))
    .await;
    let recorder = Arc::new(Recorder::default());
    let (proxy, control) = start(recorder.clone()).await;
    let mut client = Client::connect(&proxy).await;

    client.send(&get(upstream.port, "/hold")).await;
    let id = held(&control).await;
    assert!(upstream.request_heads().is_empty(), "the request waits");
    let mut edited = recorder.flows.lock().unwrap().clone();
    assert!(edited.is_empty(), "the response hook has not run yet");
    let mut flow = recorder_request(&recorder);
    assert!(
        flow.intercepted,
        "addons after the interceptor see it intercepted"
    );
    flow.request.path = Bytes::from_static(b"/edited");
    flow.comment = "changed by hand".into();
    assert!(control.resume(id, Some(flow)));
    assert!(
        !control.resume(id, None),
        "a resumed flow is not held any more"
    );

    assert_eq!(client.response("GET").await.body.as_bytes(), b"/edited");
    edited = recorder.flows.lock().unwrap().clone();
    assert_eq!(edited[0].comment, "changed by hand");
    assert!(!edited[0].intercepted);
    assert!(control.intercepted().is_empty());
    proxy.shutdown().await;
}

/// The flow as the recorder saw it in the last `request` hook.
fn recorder_request(recorder: &Recorder) -> HttpFlow {
    recorder.requests.lock().unwrap().last().cloned().unwrap()
}

#[tokio::test]
async fn killed_and_bulk_resumed_flows() {
    let upstream = Upstream::start(Arc::new(|_| ok("served"))).await;
    let recorder = Arc::new(Recorder::default());
    let (proxy, control) = start(recorder.clone()).await;

    let mut killed = Client::connect(&proxy).await;
    killed.send(&get(upstream.port, "/hold")).await;
    assert!(control.kill(held(&control).await));
    assert!(killed.is_closed().await);
    assert!(recorder.wait_for_flows(1).await.is_killed());

    let mut response = Client::connect(&proxy).await;
    response.send(&get(upstream.port, "/hold-response")).await;
    held(&control).await;
    assert_eq!(upstream.request_heads().len(), 1, "the request went out");
    assert_eq!(control.resume_all(), 1);
    assert_eq!(response.response("GET").await.body.as_bytes(), b"served");
    proxy.shutdown().await;
}
