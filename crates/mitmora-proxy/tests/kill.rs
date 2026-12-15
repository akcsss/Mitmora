//! Addons killing HTTP/1 flows at each stage.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail by panicking"
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use async_trait::async_trait;
use common::{Client, Recorder, Upstream, ok, start_proxy};
use mitmora_model::{FlowError, HttpFlow};
use mitmora_proxy::{Addon, Options};

/// The stage at which [`Killer`] kills every flow.
#[derive(Clone, Copy, PartialEq)]
enum Stage {
    RequestHeaders,
    Request,
    ResponseHeaders,
    Response,
}

struct Killer(Stage);

impl Killer {
    fn at(&self, stage: Stage, flow: &mut HttpFlow) {
        if self.0 == stage {
            assert!(flow.kill(0.0));
        }
    }
}

#[async_trait]
impl Addon for Killer {
    fn name(&self) -> &str {
        "killer"
    }
    async fn request_headers(&self, flow: &mut HttpFlow) {
        self.at(Stage::RequestHeaders, flow);
    }
    async fn request(&self, flow: &mut HttpFlow) {
        self.at(Stage::Request, flow);
    }
    async fn response_headers(&self, flow: &mut HttpFlow) {
        self.at(Stage::ResponseHeaders, flow);
    }
    async fn response(&self, flow: &mut HttpFlow) {
        self.at(Stage::Response, flow);
    }
}

#[tokio::test]
async fn killed_flows_close_the_client_connection_without_a_response() {
    for (stage, reaches_server) in [
        (Stage::RequestHeaders, false),
        (Stage::Request, false),
        (Stage::ResponseHeaders, true),
        (Stage::Response, true),
    ] {
        let upstream = Upstream::start(Arc::new(|_| ok("served"))).await;
        let recorder = Arc::new(Recorder::default());
        let addons: Vec<Arc<dyn Addon>> = vec![Arc::new(Killer(stage)), recorder.clone()];
        let proxy = start_proxy(Options::default(), addons).await;
        let mut client = Client::connect(&proxy).await;
        let port = upstream.port;

        client
            .send(format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
            .await;

        assert!(client.is_closed().await, "no response is sent");
        let flow = recorder.wait_for_flows(1).await;
        assert!(flow.is_killed());
        assert_eq!(flow.error.unwrap().msg, FlowError::KILLED_MESSAGE);
        assert_eq!(recorder.events.lock().unwrap().last().unwrap(), "error");
        let connections = upstream.connections.load(Ordering::SeqCst);
        assert_eq!(connections > 0, reaches_server);
        proxy.shutdown().await;
    }
}
