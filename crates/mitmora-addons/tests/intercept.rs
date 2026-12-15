//! The intercept addon marks the flows its filter selects while it is active.
#![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

use bytes::Bytes;
use mitmora_addons::Intercept;
use mitmora_filter::Filter;
use mitmora_model::{Body, ClientConn, Headers, HttpFlow, Request, ServerConn};
use mitmora_proxy::Addon;

fn flow(host: &str) -> HttpFlow {
    let peer = "127.0.0.1:50000".parse().unwrap();
    let request = Request {
        host: host.to_owned(),
        port: 80,
        method: Bytes::from_static(b"GET"),
        scheme: Bytes::from_static(b"http"),
        authority: Bytes::new(),
        path: Bytes::from_static(b"/"),
        http_version: Bytes::from_static(b"HTTP/1.1"),
        headers: Headers::new(),
        body: Body::Empty,
        trailers: None,
        stream: false,
        timestamp_start: None,
        timestamp_end: None,
    };
    let server = ServerConn::new(Some((host.to_owned(), 80)));
    HttpFlow::new(ClientConn::new(peer, peer, 0.0), server, request, 0.0)
}

async fn intercepted(intercept: &Intercept, host: &str) -> bool {
    let mut flow = flow(host);
    intercept.request(&mut flow).await;
    flow.intercepted
}

#[tokio::test]
async fn matching_flows_are_intercepted_while_active() {
    let intercept = Intercept::new(Some(Filter::parse("~d mitmora.com").unwrap()));
    assert!(intercept.is_active(), "a filter turns interception on");
    assert_eq!(intercept.filter().as_deref(), Some("~d mitmora.com"));
    assert!(intercepted(&intercept, "mitmora.com").await);
    assert!(!intercepted(&intercept, "other.test").await);

    intercept.set_active(false);
    assert!(!intercepted(&intercept, "mitmora.com").await);
    intercept.set_active(true);
    assert!(intercepted(&intercept, "mitmora.com").await);

    intercept.set_filter(None);
    assert!(!intercept.is_active());
    assert!(!intercepted(&intercept, "mitmora.com").await);
    let mut killed = flow("mitmora.com");
    killed.kill(0.0);
    Intercept::new(Some(Filter::parse("~all").unwrap()))
        .response(&mut killed)
        .await;
    assert!(!killed.intercepted, "killed flows cannot be intercepted");
}

#[tokio::test]
async fn replayed_flows_are_not_intercepted() {
    let intercept = Intercept::new(Some(Filter::parse("~all").unwrap()));
    let mut replayed = flow("mitmora.com");
    replayed.start_replay(1.0);
    intercept.request(&mut replayed).await;
    assert!(!replayed.intercepted);
}

#[tokio::test]
async fn streamed_messages_are_not_offered_for_editing_after_they_were_forwarded() {
    let intercept = Intercept::new(Some(Filter::parse("~all").unwrap()));
    let mut streamed = flow("mitmora.com");
    streamed.request.stream = true;
    intercept.request(&mut streamed).await;
    assert!(
        !streamed.intercepted,
        "the streamed request was already sent"
    );

    let mut response = mitmora_model::Response::new(200, Headers::new(), Body::Empty);
    response.stream = true;
    let mut flow = flow("mitmora.com");
    flow.response = Some(response);
    intercept.response(&mut flow).await;
    assert!(
        !flow.intercepted,
        "the streamed response was already delivered"
    );

    flow.response.as_mut().unwrap().stream = false;
    intercept.response(&mut flow).await;
    assert!(flow.intercepted, "buffered responses are still intercepted");
}
