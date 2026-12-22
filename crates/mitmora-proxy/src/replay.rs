//! Client replay: sending a recorded request again (FR-ACT-002).
//!
//! Behaviour ported from mitmproxy `addons/clientplayback.py` (`ReplayHandler`, v12.2.3, MIT):
//! the flow runs through the same hooks as a request from a client (`request_headers`,
//! `request`, `response_headers`, `response` or `error`) with `is_replay` set, and goes to the
//! server named by its request. The request is sent as HTTP/1.1 and the response is buffered
//! (there is no client to stream it to), up to `body_size_limit`.

use std::time::Duration;

use mitmora_model::{FlowError, HttpFlow, Request, Response};
use mitmora_proto::http1::{BodyDecoder, BodySize, expected_body_size, parse_response_head};
use mitmora_proto::http2::downgrade_request;

use crate::body::{BodyLimits, ReadError, Received, is_replaced, receive};
use crate::clock::now;
use crate::http1::{Destination, Http1Body, Upstream, announced_length};
use crate::route::Route;
use crate::server::{Context, Proxy};

/// Overall deadline for one replayed request so a stalling origin cannot block the replay queue.
const REPLAY_TIMEOUT: Duration = Duration::from_secs(60);

impl Proxy {
    /// Replays the request of `flow` as a new run of the same flow and returns it as it ended:
    /// with a response, or with an error (recorded by the `error` hook).
    /// Intercept and other addons see `is_replay` set; the caller checks that the flow is
    /// replayable (not live, not a WebSocket, body complete).
    pub async fn replay(&self, mut flow: HttpFlow) -> HttpFlow {
        flow.start_replay(now());
        let context = self.context();
        let outcome =
            match tokio::time::timeout(REPLAY_TIMEOUT, exchange(&context, &mut flow)).await {
                Ok(result) => result,
                Err(_) => Err(format!(
                    "Replay timed out after {}s",
                    REPLAY_TIMEOUT.as_secs()
                )),
            };
        if let Err(message) = outcome {
            tracing::debug!(url = %flow.request.url(), error = %message, "replay failed");
            flow.error = Some(FlowError {
                msg: message,
                timestamp: now(),
            });
            flow.live = false;
            flow.intercepted = false;
            context.addons.error(&mut flow).await;
        }
        flow
    }
}

/// Fails if an addon killed the flow in the last hook.
fn unless_killed(flow: &HttpFlow) -> Result<(), String> {
    match flow.is_killed() {
        true => Err(FlowError::KILLED_MESSAGE.to_owned()),
        false => Ok(()),
    }
}

async fn exchange(context: &Context, flow: &mut HttpFlow) -> Result<(), String> {
    let addons = &context.addons;
    addons.request_headers(flow).await;
    unless_killed(flow)?;
    addons.request(flow).await;
    unless_killed(flow)?;
    if flow.response.is_none() {
        let route = Route::for_replay(context, flow.client_conn.sockname);
        let mut upstream = connect(context, &route, &flow.request).await?;
        flow.server_conn = upstream.info.clone();
        let request = downgrade_request(&flow.request, Some(flow.request.body.size()));
        upstream
            .send_request(&request)
            .await
            .map_err(|error| format!("Server connection failed: {error}"))?;
        let mut response = read_head(&mut upstream).await?;
        // Fixed by the head the server sent, before any addon can rewrite it.
        let size = expected_body_size(&request, Some(&response))
            .map_err(|error| format!("Cannot parse HTTP response: {error}"))?;
        response.timestamp_start = Some(now());
        flow.response = Some(response);
        addons.response_headers(flow).await;
        unless_killed(flow)?;
        let Some(response) = flow.response.as_mut() else {
            return Err("An addon removed the response.".to_owned());
        };
        if !is_replaced(response, size) {
            read_body(context, &mut upstream, size, response).await?;
        }
        response.timestamp_end = Some(now());
    }
    flow.live = false;
    addons.response(flow).await;
    unless_killed(flow)
}

/// A connection to the server the request names, obeying active upstream proxy routing and
/// self-connect loop protection.
async fn connect(context: &Context, route: &Route, request: &Request) -> Result<Upstream, String> {
    let destination = Destination::for_request(request, None).map_err(|failure| failure.message)?;
    let upstream = match destination.server_name {
        None => route.plain_http(context, &destination.address).await?,
        Some(_) => route.tunnel(context, &destination.address).await?,
    };
    match destination.server_name {
        None => Ok(upstream),
        Some(name) => {
            let config = context.upstream_tls.offering(false);
            upstream.start_tls(config, name).await
        }
    }
}

/// The final response head; informational responses are skipped.
async fn read_head(upstream: &mut Upstream) -> Result<Response, String> {
    loop {
        let head = upstream
            .conn
            .read_head()
            .await
            .map_err(|error| format!("Cannot parse HTTP response: {error}"))?
            .ok_or_else(|| "Server closed connection.".to_owned())?;
        let response = parse_response_head(&head)
            .map_err(|error| format!("Cannot parse HTTP response: {error}"))?;
        if !(100..200).contains(&response.status_code) || response.status_code == 101 {
            return Ok(response);
        }
    }
}

async fn read_body(
    context: &Context,
    upstream: &mut Upstream,
    size: BodySize,
    response: &mut Response,
) -> Result<(), String> {
    let mut decoder = BodyDecoder::new(size);
    let mut source = Http1Body {
        conn: &mut upstream.conn,
        decoder: &mut decoder,
        streaming: false,
    };
    let limits = BodyLimits::buffered(&context.options);
    let received = receive(&mut source, announced_length(size), false, limits)
        .await
        .map_err(|error| match error {
            ReadError::TooLarge => "Response body exceeds the body_size_limit option.".to_owned(),
            other => format!("Cannot read HTTP response body: {other}"),
        })?;
    let Received::Complete { body, trailers } = received else {
        return Err("Cannot read HTTP response body: it was to be streamed".to_owned());
    };
    response.body = body.into();
    response.trailers = trailers;
    Ok(())
}
