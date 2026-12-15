//! How flows are shown to agents: one-line summaries for lists and details for `get_flow`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use mitmora_model::{Body, Flow, Headers, HttpFlow, Response, TransportFlow};
use mitmora_runtime::{FlowService as _, Runtime, decode_dns, dns_message_summary};
use serde_json::{Value, json};

/// Most bytes of a message body included in a detail.
const MAX_BODY_BYTES: usize = 64 * 1024;
/// Most TCP/UDP/DNS messages included in a detail.
const MAX_MESSAGES: usize = 200;
/// Most bytes of each TCP/UDP message included in a detail.
const MAX_MESSAGE_BYTES: usize = 4 * 1024;

/// A short description of `flow` for lists.
pub(crate) fn summarize_flow(flow: &Flow) -> Value {
    match flow {
        Flow::Http(http) => summarize_http(http),
        Flow::Tcp(transport) | Flow::Udp(transport) | Flow::Dns(transport) => {
            let mut summary = json!({
                "id": transport.id.to_string(),
                "type": flow.protocol(),
                "server": transport.server_conn.address.as_ref().map(|(h, p)| format!("{h}:{p}")),
                "messages": transport.messages.len(),
                "live": transport.live,
                "marked": transport.marked,
                "comment": transport.comment,
                "error": transport.error.as_ref().map(|e| &e.msg),
                "timestamp_created": transport.timestamp_created,
            });
            if matches!(flow, Flow::Dns(_)) {
                let question = transport
                    .messages
                    .iter()
                    .next()
                    .and_then(|message| dns_message_summary(&message.content));
                summary["query"] = json!(question);
            }
            summary
        }
        _ => json!({ "id": flow.id().to_string(), "type": "unknown" }),
    }
}

fn summarize_http(http: &HttpFlow) -> Value {
    json!({
        "id": http.id.to_string(),
        "type": "http",
        "method": http.request.method_str(),
        "url": http.request.pretty_url(),
        "status_code": http.response.as_ref().map(|r| r.status_code),
        "content_type": http.response.as_ref().and_then(|r| r.headers.get_str("content-type")),
        "request_size": http.request.body.size(),
        "response_size": http.response.as_ref().map(|r| r.body.size()),
        "intercepted": http.intercepted,
        "live": http.live,
        "marked": http.marked,
        "comment": http.comment,
        "error": http.error.as_ref().map(|e| &e.msg),
        "websocket_messages": http.websocket.as_ref().map(|ws| ws.messages.len()),
        "timestamp_created": http.timestamp_created,
    })
}

/// Everything about `flow`: headers and (decoded, capped) bodies, or transport messages.
pub(crate) fn detail_flow(runtime: &Runtime, flow: &Flow, include_body: bool) -> Value {
    match flow {
        Flow::Http(http) => detail_http(runtime, http, include_body),
        Flow::Tcp(transport) | Flow::Udp(transport) | Flow::Dns(transport) => {
            let mut detail = summarize_flow(flow);
            let dns = matches!(flow, Flow::Dns(_));
            detail["messages"] = transport_messages(transport, dns, include_body);
            detail["truncated"] = json!(transport.messages.len() > MAX_MESSAGES);
            detail
        }
        other => summarize_flow(other),
    }
}

fn detail_http(runtime: &Runtime, http: &HttpFlow, include_body: bool) -> Value {
    let request = &http.request;
    let body =
        |headers: &Headers, body: &Body| include_body.then(|| decoded_body(runtime, headers, body));
    let response = http.response.as_ref().map(|response: &Response| {
        json!({
            "http_version": String::from_utf8_lossy(&response.http_version),
            "status_code": response.status_code,
            "reason": response.reason_str(),
            "headers": header_pairs(&response.headers),
            "body_size": response.body.size(),
            "body": body(&response.headers, &response.body),
        })
    });
    let websocket = http.websocket.as_ref().map(|ws| {
        let messages: Vec<Value> = ws
            .messages
            .iter()
            .take(MAX_MESSAGES)
            .map(|msg| {
                let mut entry = json!({
                    "from_client": msg.from_client,
                    "type": if msg.is_text() { "text" } else { "binary" },
                    "timestamp": msg.timestamp,
                    "size": msg.content.len(),
                    "dropped": msg.dropped,
                });
                if include_body {
                    let content = &msg.content[..msg.content.len().min(MAX_MESSAGE_BYTES)];
                    if msg.is_text() {
                        entry["text"] = json!(String::from_utf8_lossy(content));
                    } else {
                        entry["base64"] = json!(STANDARD.encode(content));
                    }
                }
                entry
            })
            .collect();
        json!({
            "messages": messages,
            "total_messages": ws.messages.len(),
            "truncated": ws.messages.len() > MAX_MESSAGES,
            "closed_by_client": ws.closed_by_client,
            "close_code": ws.close_code,
            "close_reason": ws.close_reason,
        })
    });
    json!({
        "id": http.id.to_string(),
        "type": "http",
        "intercepted": http.intercepted,
        "live": http.live,
        "marked": http.marked,
        "comment": http.comment,
        "error": http.error.as_ref().map(|e| &e.msg),
        "request": {
            "method": request.method_str(),
            "url": request.pretty_url(),
            "http_version": String::from_utf8_lossy(&request.http_version),
            "headers": header_pairs(&request.headers),
            "body_size": request.body.size(),
            "body": body(&request.headers, &request.body),
        },
        "response": response,
        "websocket": websocket,
    })
}

fn header_pairs(headers: &Headers) -> Vec<[String; 2]> {
    headers
        .iter()
        .map(|(name, value)| {
            [
                String::from_utf8_lossy(name).into_owned(),
                String::from_utf8_lossy(value).into_owned(),
            ]
        })
        .collect()
}

/// The body after content decoding, as text, cut at [`MAX_BODY_BYTES`].
fn decoded_body(runtime: &Runtime, headers: &Headers, body: &Body) -> Option<String> {
    let bytes = runtime.decode_body(headers, body).ok()?;
    Some(String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_BODY_BYTES)]).into_owned())
}

/// The first [`MAX_MESSAGES`] messages: DNS packets decoded, other payloads as UTF-8 text or,
/// when binary, base64 (each cut at [`MAX_MESSAGE_BYTES`]).
fn transport_messages(flow: &TransportFlow, dns: bool, include_body: bool) -> Value {
    let messages = flow.messages.iter().take(MAX_MESSAGES).map(|message| {
        let mut entry = json!({
            "from_client": message.from_client,
            "timestamp": message.timestamp,
            "size": message.content.len(),
        });
        if dns {
            entry["dns"] = json!(decode_dns(&message.content));
        }
        if include_body && !dns {
            let content = &message.content[..message.content.len().min(MAX_MESSAGE_BYTES)];
            match std::str::from_utf8(content) {
                Ok(text) => entry["text"] = json!(text),
                Err(_) => entry["base64"] = json!(STANDARD.encode(content)),
            }
        }
        entry
    });
    Value::Array(messages.collect())
}
