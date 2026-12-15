//! HTTP and WebSocket flow state from mitmproxy `http.py` and `websocket.py` (v12.2.3).

use std::io;

use bytes::Bytes;
use mitmora_model::{
    Body, Headers, MessageKind, Request, Response, WebSocketData, WebSocketMessage,
};

use super::tnetstring::{Fields, Map, Value, invalid, map};

pub(super) fn request_state(
    request: &Request,
    fallback_time: f64,
    body_bytes: &impl Fn(&Body) -> io::Result<Bytes>,
) -> io::Result<Value> {
    let mut state = message_state(
        &request.headers,
        &request.body,
        &request.http_version,
        request.trailers.as_ref(),
        request.timestamp_start.unwrap_or(fallback_time),
        request.timestamp_end,
        body_bytes,
    )?;
    state.extend(map([
        ("host", request.host.clone().into()),
        ("port", request.port.into()),
        ("method", request.method.clone().into()),
        ("scheme", request.scheme.clone().into()),
        ("authority", request.authority.clone().into()),
        ("path", request.path.clone().into()),
    ]));
    Ok(state.into())
}

pub(super) fn response_state(
    response: &Response,
    fallback_time: f64,
    body_bytes: &impl Fn(&Body) -> io::Result<Bytes>,
) -> io::Result<Value> {
    let mut state = message_state(
        &response.headers,
        &response.body,
        &response.http_version,
        response.trailers.as_ref(),
        response.timestamp_start.unwrap_or(fallback_time),
        response.timestamp_end,
        body_bytes,
    )?;
    state.extend(map([
        ("status_code", response.status_code.into()),
        ("reason", response.reason.clone().into()),
    ]));
    Ok(state.into())
}

fn message_state(
    headers: &Headers,
    body: &Body,
    version: &Bytes,
    trailers: Option<&Headers>,
    timestamp_start: f64,
    timestamp_end: Option<f64>,
    body_bytes: &impl Fn(&Body) -> io::Result<Bytes>,
) -> io::Result<Map> {
    let mut out = map([
        ("http_version", version.clone().into()),
        ("headers", headers_state(headers)),
        ("content", body_bytes(body)?.into()),
        ("trailers", trailers.map(headers_state).into()),
        ("timestamp_start", timestamp_start.into()),
        ("timestamp_end", timestamp_end.into()),
    ]);
    if let Body::Truncated { size, .. } = body
        && let Ok(size) = i64::try_from(*size)
    {
        out.insert("mitmora_body_truncated_size".to_owned(), size.into());
    }
    Ok(out)
}

fn headers_state(headers: &Headers) -> Value {
    headers
        .iter()
        .map(|(name, value)| {
            vec![
                Bytes::copy_from_slice(name).into(),
                Bytes::copy_from_slice(value).into(),
            ]
            .into()
        })
        .collect::<Vec<Value>>()
        .into()
}

fn read_headers(value: Value) -> io::Result<Headers> {
    value
        .list()?
        .into_iter()
        .map(|entry| {
            let [name, value] = entry.tuple()?;
            Ok((name.bytes()?, value.bytes()?))
        })
        .collect()
}

pub(super) fn read_request(value: Value) -> io::Result<Request> {
    let mut state = value.map()?;
    let content = state.optional("content", Value::bytes)?.unwrap_or_default();
    let truncated_size: Option<i64> =
        state.optional("mitmora_body_truncated_size", Value::integer)?;
    let body = match truncated_size.and_then(|n| u64::try_from(n).ok()) {
        Some(size) => Body::Truncated {
            prefix: content,
            size,
        },
        None => content.into(),
    };
    Ok(Request {
        host: state.field("host")?.text()?,
        port: state.field("port")?.integer()?,
        method: state.field("method")?.bytes()?,
        scheme: state.field("scheme")?.bytes()?,
        authority: state.field("authority")?.bytes()?,
        path: state.field("path")?.bytes()?,
        http_version: state.field("http_version")?.bytes()?,
        headers: read_headers(state.field("headers")?)?,
        body,
        trailers: state.optional("trailers", read_headers)?,
        stream: false,
        timestamp_start: state.optional("timestamp_start", Value::time)?,
        timestamp_end: state.optional("timestamp_end", Value::time)?,
    })
}

pub(super) fn read_response(value: Value) -> io::Result<Response> {
    let mut state = value.map()?;
    let content = state.optional("content", Value::bytes)?.unwrap_or_default();
    let truncated_size: Option<i64> =
        state.optional("mitmora_body_truncated_size", Value::integer)?;
    let body = match truncated_size.and_then(|n| u64::try_from(n).ok()) {
        Some(size) => Body::Truncated {
            prefix: content,
            size,
        },
        None => content.into(),
    };
    Ok(Response {
        http_version: state.field("http_version")?.bytes()?,
        status_code: state.field("status_code")?.integer()?,
        reason: state.field("reason")?.bytes()?,
        headers: read_headers(state.field("headers")?)?,
        body,
        trailers: state.optional("trailers", read_headers)?,
        stream: false,
        timestamp_start: state.optional("timestamp_start", Value::time)?,
        timestamp_end: state.optional("timestamp_end", Value::time)?,
    })
}

pub(super) fn websocket_state(websocket: &WebSocketData) -> Value {
    let messages: Vec<Value> = websocket
        .messages
        .iter()
        .map(|message| {
            let opcode = match message.kind {
                MessageKind::Text => 1_i64,
                MessageKind::Binary => 2,
            };
            vec![
                opcode.into(),
                message.from_client.into(),
                message.content.clone().into(),
                message.timestamp.into(),
                message.dropped.into(),
                message.injected.into(),
            ]
            .into()
        })
        .collect();
    map([
        ("messages", messages.into()),
        ("closed_by_client", websocket.closed_by_client.into()),
        ("close_code", websocket.close_code.into()),
        ("close_reason", websocket.close_reason.clone().into()),
        ("timestamp_end", websocket.timestamp_end.into()),
    ])
    .into()
}

pub(super) fn read_websocket(value: Value) -> io::Result<WebSocketData> {
    let mut state = value.map()?;
    let mut websocket = WebSocketData {
        closed_by_client: state.optional("closed_by_client", Value::boolean)?,
        close_code: state.optional("close_code", Value::integer)?,
        close_reason: state.optional("close_reason", Value::text)?,
        timestamp_end: state.optional("timestamp_end", Value::time)?,
        ..WebSocketData::default()
    };
    for message in state.field("messages")?.list()? {
        let [opcode, from_client, content, timestamp, dropped, injected] = message.tuple()?;
        let kind = match opcode.integer::<u8>()? {
            1 => MessageKind::Text,
            2 => MessageKind::Binary,
            _ => return Err(invalid("unsupported WebSocket message opcode")),
        };
        websocket.messages.push(WebSocketMessage {
            kind,
            from_client: from_client.boolean()?,
            content: content.bytes()?,
            timestamp: timestamp.time()?,
            dropped: dropped.boolean()?,
            injected: injected.boolean()?,
        });
    }
    Ok(websocket)
}
