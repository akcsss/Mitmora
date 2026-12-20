//! HAR entries to flows.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use mitmora_model::authority::host_port;
use mitmora_model::{
    Body, ClientConn, FlowError, HTTP_2, Headers, HttpFlow, MessageKind, Request, Response,
    ServerConn, WebSocketData, WebSocketMessage,
};

use super::parse_time;
use super::types::{Entry, HarResponse, NameValue, WebSocketEntry};

/// The flow of one entry, or `None` if the entry has no usable URL or start time.
pub(super) fn flow(entry: Entry) -> Option<HttpFlow> {
    let start = parse_time(&entry.started_date_time)?;
    let timings = &entry.timings;
    let request_end = start + positive(timings.send) / 1000.0;
    let response_start = request_end + positive(timings.wait) / 1000.0;
    let end = (start + positive(entry.time) / 1000.0).max(response_start);

    let mut request = request(&entry, start, request_end)?;
    let server = server(&request, entry.server_ip_address.as_deref());
    let client = ClientConn::new(unspecified(), unspecified(), start);
    request.timestamp_end = Some(request_end);
    let mut flow = HttpFlow::new(client, server, request, start);
    flow.response = response(&entry.response, response_start, end);
    if flow.response.is_none() {
        let msg = entry.response.error.clone().unwrap_or_default();
        flow.error = (!msg.is_empty()).then_some(FlowError {
            msg,
            timestamp: end,
        });
    }
    flow.websocket = entry.web_socket_messages.as_deref().map(websocket);
    flow.saved_in_progress = entry.in_progress.unwrap_or(false);
    if let (Some(ws), Some(omitted)) = (&mut flow.websocket, entry.omitted) {
        ws.messages.restore_omitted(mitmora_model::Omitted {
            messages: omitted.messages,
            bytes: omitted.bytes,
        });
    }
    flow.comment = entry.comment.unwrap_or_default();
    flow.live = false;
    Some(flow)
}

fn request(entry: &Entry, start: f64, end: f64) -> Option<Request> {
    let har = &entry.request;
    let http_version = http_version(&har.http_version);
    let mut request = Request {
        host: String::new(),
        port: 0,
        method: Bytes::from(har.method.clone()),
        scheme: Bytes::from_static(b"https"),
        authority: Bytes::new(),
        path: Bytes::from_static(b"/"),
        http_version,
        headers: headers(&har.headers),
        body: Body::Empty,
        trailers: None,
        stream: false,
        timestamp_start: Some(start),
        timestamp_end: Some(end),
    };
    request.set_url(&har.url).ok()?;
    if request.is_http2() && !request.headers.contains("host") {
        request.authority = host_port(&request.scheme, &request.host, request.port).into();
    }
    if let Some(post) = &har.post_data {
        let bytes = text_body(&post.text, post.encoding.as_deref());
        if let Some(total) = post.truncated_size {
            request.body = Body::Truncated {
                prefix: bytes,
                size: total,
            };
        } else if !post.text.is_empty() {
            request.set_body(bytes);
        }
    }
    Some(request)
}

/// The response, or `None` for an entry without one (status 0, as browsers and mitmproxy
/// write failed requests).
fn response(har: &HarResponse, start: f64, end: f64) -> Option<Response> {
    if har.status == 0 {
        return None;
    }
    let content = &har.content;
    let body_bytes = content.text.as_deref().map_or(Bytes::new(), |text| {
        text_body(text, content.encoding.as_deref())
    });
    let mut response = Response::new(har.status, headers(&har.headers), body_bytes.clone());
    if let Some(total) = content.truncated_size {
        response.body = Body::Truncated {
            prefix: body_bytes,
            size: total,
        };
    }
    if !har.status_text.is_empty() {
        response.reason = Bytes::from(har.status_text.clone());
    }
    response.http_version = http_version(&har.http_version);
    response.timestamp_start = Some(start);
    response.timestamp_end = Some(end);
    Some(response)
}

/// Headers as recorded, without HTTP/2 pseudo-headers (`:method`, `:path`, ... which browsers
/// list as headers) and without `Content-Encoding`: HAR bodies are stored decoded.
fn headers(list: &[NameValue]) -> Headers {
    let mut headers = Headers::new();
    for NameValue { name, value } in list {
        if !name.starts_with(':') && !name.eq_ignore_ascii_case("content-encoding") {
            headers.append(name.clone(), value.clone());
        }
    }
    headers
}

/// A HAR body: base64 if `encoding` says so (invalid base64 is kept as text), text otherwise.
fn text_body(text: &str, encoding: Option<&str>) -> Bytes {
    if encoding.is_some_and(|encoding| encoding.eq_ignore_ascii_case("base64"))
        && let Ok(bytes) = BASE64.decode(text)
    {
        return bytes.into();
    }
    Bytes::from(text.to_owned())
}

/// The version as Mitmora writes it (mitmproxy `io/har.py` maps the same spellings).
fn http_version(version: &str) -> Bytes {
    match version.to_ascii_uppercase().as_str() {
        "HTTP/2" | "HTTP/2.0" | "H2" => Bytes::from_static(HTTP_2),
        "HTTP/3" | "HTTP/3.0" | "H3" => Bytes::from_static(b"HTTP/3"),
        "HTTP/1.0" => Bytes::from_static(b"HTTP/1.0"),
        _ => Bytes::from_static(b"HTTP/1.1"),
    }
}

fn server(request: &Request, ip: Option<&str>) -> ServerConn {
    let mut server = ServerConn::new(Some((request.host.clone(), request.port)));
    server.peername = ip
        .map(|ip| ip.trim_start_matches('[').trim_end_matches(']'))
        .and_then(|ip| ip.parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, request.port));
    server
}

fn websocket(messages: &[WebSocketEntry]) -> WebSocketData {
    let mut data = WebSocketData::default();
    for message in messages {
        let (kind, content) = match message.opcode {
            1 => (MessageKind::Text, Bytes::from(message.data.clone())),
            2 => (
                MessageKind::Binary,
                text_body(&message.data, Some("base64")),
            ),
            // Control frames (ping, pong, close) are not WebSocket messages.
            _ => continue,
        };
        let from_client = message.kind == "send";
        data.messages.push(WebSocketMessage::new(
            kind,
            from_client,
            content,
            message.time,
        ));
    }
    data
}

fn positive(millis: f64) -> f64 {
    if millis.is_finite() {
        millis.max(0.0)
    } else {
        0.0
    }
}

fn unspecified() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
}
