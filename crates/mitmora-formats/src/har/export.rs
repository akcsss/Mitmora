//! Flows to HAR entries.

use std::collections::HashSet;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use mitmora_model::urlencoded::parse_pairs;
use mitmora_model::{ConnectionId, Headers, HttpFlow, MessageKind, Request, Response};

use super::types::{
    Content, Entry, HarCookie, HarRequest, HarResponse, NameValue, PostData, Timings,
    WebSocketEntry,
};
use super::{BodyReader, format_time};

/// Builds the entry of `flow`. `seen` holds the server connections already reported, whose
/// connection setup is not counted again (as in mitmproxy and browsers).
pub(super) fn entry(
    flow: &HttpFlow,
    bodies: &dyn BodyReader,
    seen: &mut HashSet<ConnectionId>,
) -> Entry {
    let timings = timings(flow, seen);
    let time = [timings.connect, timings.send, timings.wait, timings.receive]
        .into_iter()
        .filter(|phase| *phase > 0.0)
        // A fold from +0.0: an empty `sum` of floats is -0.0, written as `-0.0` in HAR.
        .fold(0.0, |total, phase| total + phase);
    let started = flow
        .request
        .timestamp_start
        .unwrap_or(flow.timestamp_created);
    let (resource_type, web_socket_messages) = match &flow.websocket {
        Some(websocket) => (
            Some("websocket".to_owned()),
            Some(websocket.messages.iter().map(web_socket_entry).collect()),
        ),
        None => (None, None),
    };
    Entry {
        started_date_time: format_time(started),
        time,
        request: request(&flow.request, bodies),
        response: flow.response.as_ref().map_or_else(
            || missing_response(flow),
            |response| self::response(response, bodies),
        ),
        cache: serde_json::Map::new(),
        timings,
        server_ip_address: flow.server_conn.peername.map(|addr| addr.ip().to_string()),
        comment: (!flow.comment.is_empty()).then(|| flow.comment.clone()),
        resource_type,
        web_socket_messages,
        in_progress: flow.in_progress_at_capture().then_some(true),
        omitted: flow.websocket.as_ref().and_then(|ws| {
            let omitted = ws.messages.omitted();
            (omitted.messages > 0).then_some(super::types::OmittedMessages {
                messages: omitted.messages,
                bytes: omitted.bytes,
            })
        }),
    }
}

/// Phase durations. Unlike mitmproxy, `connect` includes `ssl` as the HAR spec defines it, so
/// the TLS handshake is not counted twice in `time`.
fn timings(flow: &HttpFlow, seen: &mut HashSet<ConnectionId>) -> Timings {
    let server = &flow.server_conn;
    let (connect, ssl) = match (server.timestamp_start, server.timestamp_tcp_setup) {
        (Some(start), Some(tcp)) if seen.insert(server.id) => {
            let tls = server.tls.as_ref().and_then(|tls| tls.timestamp_tls_setup);
            (
                millis(start, tls.unwrap_or(tcp)),
                tls.map_or(-1.0, |tls| millis(tcp, tls)),
            )
        }
        _ => (-1.0, -1.0),
    };
    let request = &flow.request;
    let response = flow.response.as_ref();
    let span = |from: Option<f64>, to: Option<f64>| match (from, to) {
        (Some(from), Some(to)) => millis(from, to),
        _ => 0.0,
    };
    Timings {
        connect,
        ssl,
        send: span(request.timestamp_start, request.timestamp_end),
        wait: span(
            request.timestamp_end,
            response.and_then(|r| r.timestamp_start),
        ),
        receive: span(
            response.and_then(|r| r.timestamp_start),
            response.and_then(|r| r.timestamp_end),
        ),
    }
}

/// Milliseconds from `from` to `to` (seconds), never negative, to the microsecond: Unix
/// timestamps in `f64` are only exact to about 0.2 µs, so more digits would be noise.
fn millis(from: f64, to: f64) -> f64 {
    ((to - from) * 1_000_000.0).round().max(0.0) / 1000.0
}

fn request(request: &Request, bodies: &dyn BodyReader) -> HarRequest {
    let url = if request.is_method("CONNECT") {
        format!("https://{}/", request.pretty_url())
    } else {
        request.pretty_url()
    };
    HarRequest {
        method: request.method_str().into_owned(),
        url,
        http_version: lossy(&request.http_version),
        cookies: request
            .cookies()
            .into_iter()
            .map(|(name, value)| HarCookie {
                name,
                value,
                ..HarCookie::default()
            })
            .collect(),
        headers: name_values(&request.headers),
        query_string: pairs(request.query()),
        post_data: (!request.body.is_empty()).then(|| post_data(request, bodies)),
        headers_size: head_size(&request.headers),
        body_size: to_i64(request.body.size()),
    }
}

/// The request body. mitmproxy writes it only for POST, PUT and PATCH; any request with a body
/// gets it here, and a body that is not text is base64-encoded instead of mangled.
fn post_data(request: &Request, bodies: &dyn BodyReader) -> PostData {
    let mime_type = header_text(&request.headers, "content-type");
    let body = bodies.decoded(&request.headers, &request.body);
    let (text, encoding) = body_text(&body);
    let params = if mime_type.starts_with("application/x-www-form-urlencoded") && encoding.is_none()
    {
        pairs(parse_pairs(&text))
    } else {
        Vec::new()
    };
    PostData {
        mime_type,
        params,
        text,
        encoding,
        truncated_size: request.body.is_truncated().then(|| request.body.size()),
    }
}

fn response(response: &Response, bodies: &dyn BodyReader) -> HarResponse {
    let body = bodies.decoded(&response.headers, &response.body);
    let (text, encoding) = body_text(&body);
    let transferred = to_i64(response.body.size());
    let size = i64::try_from(body.len()).unwrap_or(i64::MAX);
    let truncated = response.body.is_truncated();
    HarResponse {
        status: response.status_code,
        status_text: response.reason_str().into_owned(),
        http_version: lossy(&response.http_version),
        cookies: response.set_cookies().into_iter().map(set_cookie).collect(),
        headers: name_values(&response.headers),
        content: Content {
            size: if truncated { transferred } else { size },
            compression: (!truncated && size > transferred).then(|| size - transferred),
            mime_type: header_text(&response.headers, "content-type"),
            text: Some(text),
            encoding,
            comment: truncated.then(|| {
                format!(
                    "Only the first {} of {transferred} bytes were recorded.",
                    body.len()
                )
            }),
            truncated_size: truncated.then(|| response.body.size()),
        },
        redirect_url: header_text(&response.headers, "location"),
        headers_size: head_size(&response.headers),
        body_size: transferred,
        error: None,
    }
}

fn missing_response(flow: &HttpFlow) -> HarResponse {
    HarResponse {
        headers_size: -1,
        body_size: -1,
        error: flow.error.as_ref().map(|error| error.msg.clone()),
        ..HarResponse::default()
    }
}

fn set_cookie(cookie: mitmora_model::cookies::SetCookie) -> HarCookie {
    let attribute = |name: &str| cookie.attribute(name).map(str::to_owned);
    HarCookie {
        path: attribute("path"),
        domain: attribute("domain"),
        expires: attribute("expires"),
        http_only: Some(cookie.attribute("httponly").is_some()),
        secure: Some(cookie.attribute("secure").is_some()),
        same_site: attribute("samesite"),
        name: cookie.name,
        value: cookie.value,
    }
}

fn web_socket_entry(message: &mitmora_model::WebSocketMessage) -> WebSocketEntry {
    let (opcode, data) = match message.kind {
        MessageKind::Text => (1, message.text().into_owned()),
        MessageKind::Binary => (2, BASE64.encode(&message.content)),
    };
    WebSocketEntry {
        kind: if message.from_client {
            "send"
        } else {
            "receive"
        }
        .to_owned(),
        time: message.timestamp,
        opcode,
        data,
    }
}

/// A body as HAR text: UTF-8 text as is, anything else base64-encoded.
fn body_text(body: &[u8]) -> (String, Option<String>) {
    match std::str::from_utf8(body) {
        Ok(text) if !text.contains('\0') => (text.to_owned(), None),
        _ => (BASE64.encode(body), Some("base64".to_owned())),
    }
}

/// Size of the header block as sent over HTTP/1 (`name: value\r\n` lines and the blank line).
fn head_size(headers: &Headers) -> i64 {
    let size: usize = headers
        .iter()
        .map(|(name, value)| name.len() + value.len() + 4)
        .sum();
    i64::try_from(size + 2).unwrap_or(i64::MAX)
}

fn name_values(headers: &Headers) -> Vec<NameValue> {
    headers
        .iter()
        .map(|(name, value)| NameValue::new(lossy(name), lossy(value)))
        .collect()
}

fn pairs(pairs: Vec<(String, String)>) -> Vec<NameValue> {
    pairs
        .into_iter()
        .map(|(name, value)| NameValue::new(name, value))
        .collect()
}

fn header_text(headers: &Headers, name: &str) -> String {
    headers.get(name).map(lossy).unwrap_or_default()
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn to_i64(size: u64) -> i64 {
    i64::try_from(size).unwrap_or(i64::MAX)
}
