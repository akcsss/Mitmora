//! `CONNECT` tunnels.
//!
//! Behaviour ported from mitmproxy `proxy/layers/http/__init__.py` (`handle_connect`, v12.2.3,
//! MIT). After `CONNECT host:port` the proxy connects to the server (mitmproxy's default
//! `connection_strategy=eager`), answers `200 Connection established` and serves what runs
//! inside the tunnel ([`super::tunnel`]).

use bytes::Bytes;
use mitmora_model::{Body, Headers, HttpFlow, Request, Response};

use super::{Next, Session};
use crate::clock::now;

impl Session {
    /// Answers a `CONNECT` request and serves the tunnel.
    pub(super) async fn handle_connect(&mut self, mut flow: HttpFlow) -> Next {
        self.context.addons.http_connect(&mut flow).await;
        let address = (flow.request.host.clone(), flow.request.port);
        if flow.response.is_none() {
            match self.route.tunnel(&self.context, &address).await {
                Ok(upstream) => {
                    flow.server_conn = upstream.info.clone();
                    self.upstream = Some(upstream);
                }
                Err(message) => {
                    tracing::debug!(%message, "cannot open tunnel");
                    flow.response = Some(Response::new(502, Headers::new(), message.into_bytes()));
                }
            }
        }
        let response = flow
            .response
            .get_or_insert_with(|| connection_established(&flow.request));
        let established = (200..300).contains(&response.status_code);
        if let Err(error) = self.send_response(&flow.request, response).await {
            tracing::debug!(%error, "cannot answer CONNECT");
            return Next::Close;
        }
        if !established {
            return Next::Close;
        }
        let upstream = match self.upstream.take() {
            Some(upstream) => upstream,
            // An addon accepted the tunnel itself.
            None => match self.route.tunnel(&self.context, &address).await {
                Ok(upstream) => upstream,
                Err(message) => {
                    tracing::debug!(%message, "cannot open tunnel");
                    return Next::Close;
                }
            },
        };
        self.serve_tunnel(address, upstream).await
    }
}

/// The response to an accepted `CONNECT`. No headers, as some clients (Android emulators with
/// `-http-proxy`) cannot handle them.
fn connection_established(request: &Request) -> Response {
    let now = now();
    Response {
        http_version: request.http_version.clone(),
        status_code: 200,
        reason: Bytes::from_static(b"Connection established"),
        headers: Headers::new(),
        body: Body::Empty,
        trailers: None,
        stream: false,
        timestamp_start: Some(now),
        timestamp_end: Some(now),
    }
}
