use std::borrow::Cow;
use std::net::SocketAddr;

use bytes::Bytes;
use mitmora_model::{
    Body, ClientConn, FlowError, Headers, HttpFlow, MessageKind, Request, Response, ServerConn,
    TlsInfo, WebSocketData, WebSocketMessage,
};
use serde_json::{Value, json};

use super::*;

const T0: f64 = 1_765_000_000.0;

fn request(method: &str, url: &str) -> Request {
    let mut request = Request {
        host: String::new(),
        port: 0,
        method: Bytes::from(method.to_owned()),
        scheme: Bytes::from_static(b"https"),
        authority: Bytes::new(),
        path: Bytes::from_static(b"/"),
        http_version: Bytes::from_static(b"HTTP/1.1"),
        headers: Headers::new(),
        body: Body::Empty,
        trailers: None,
        stream: false,
        timestamp_start: Some(T0),
        timestamp_end: Some(T0 + 0.010),
    };
    request.set_url(url).unwrap();
    request
}

/// A POST over a fresh TLS connection: 30 ms TCP, 20 ms TLS, 10 ms send, 100 ms wait, 40 ms
/// receive.
fn sample_flow() -> HttpFlow {
    let mut request = request(
        "POST",
        "https://api.mitmora.com/v1/items?q=%E4%B8%AD+1&page=2",
    );
    request.headers.append("Host", "api.mitmora.com");
    request.headers.append("Cookie", "sid=abc; theme=dark");
    request
        .headers
        .append("Content-Type", "application/x-www-form-urlencoded");
    request.set_body(Bytes::from_static(b"name=a+b&n=1"));

    let mut server = ServerConn::new(Some(("api.mitmora.com".into(), 443)));
    server.peername = Some(SocketAddr::from(([93, 184, 216, 34], 443)));
    server.timestamp_start = Some(T0 - 0.050);
    server.timestamp_tcp_setup = Some(T0 - 0.020);
    server.tls = Some(TlsInfo {
        timestamp_tls_setup: Some(T0),
        ..TlsInfo::default()
    });
    let client = SocketAddr::from(([127, 0, 0, 1], 50000));
    let mut flow = HttpFlow::new(ClientConn::new(client, client, T0), server, request, T0);

    let mut headers = Headers::new();
    headers.append("Content-Type", "application/json");
    headers.append(
        "Set-Cookie",
        "sid=new; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT; HttpOnly",
    );
    headers.append("Location", "/v1/items/7");
    let mut response = Response::new(201, headers, r#"{"id":7}"#);
    response.timestamp_start = Some(T0 + 0.110);
    response.timestamp_end = Some(T0 + 0.150);
    flow.response = Some(response);
    flow.comment = "checked".into();
    flow.live = false;
    flow
}

fn export(flows: &[HttpFlow]) -> Value {
    let bytes = to_har(flows, ("Mitmora", "test"), &RawBodies).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn export_matches_the_snapshot() {
    let har = export(&[sample_flow()]);
    insta::assert_json_snapshot!(har);
}

#[test]
fn connect_time_includes_tls_and_is_counted_once_per_server_connection() {
    let first = sample_flow();
    let mut second = sample_flow();
    second.server_conn = first.server_conn.clone();
    let har = export(&[first, second]);
    let timings = |index: usize| har["log"]["entries"][index]["timings"].clone();
    assert_eq!(timings(0)["connect"], json!(50.0));
    assert_eq!(timings(0)["ssl"], json!(20.0));
    assert_eq!(har["log"]["entries"][0]["time"], json!(200.0));
    assert_eq!(timings(1)["connect"], json!(-1.0));
    assert_eq!(har["log"]["entries"][1]["time"], json!(150.0));
}

#[test]
fn export_then_import_keeps_the_exchange() {
    let original = sample_flow();
    let bytes = to_har([&original], ("Mitmora", "test"), &RawBodies).unwrap();
    let import = from_har(&bytes).unwrap();
    assert_eq!(import.skipped, 0);
    let [flow] = import.flows.as_slice() else {
        panic!("one flow expected");
    };
    assert_eq!(flow.request.pretty_url(), original.request.pretty_url());
    assert_eq!(flow.request.method, original.request.method);
    assert_eq!(flow.request.body, original.request.body);
    assert_eq!(flow.request.headers, original.request.headers);
    assert_eq!(flow.server_conn.peername, original.server_conn.peername);
    let (response, expected) = (flow.response.as_ref().unwrap(), original.response.unwrap());
    assert_eq!(response.status_code, 201);
    assert_eq!(response.body, expected.body);
    assert_eq!(response.headers, expected.headers);
    assert_eq!(flow.comment, "checked");
    let start = flow.request.timestamp_start.unwrap();
    assert!((start - T0).abs() < 0.001);
    assert!((flow.request.timestamp_end.unwrap() - (T0 + 0.010)).abs() < 0.001);
    assert!((response.timestamp_start.unwrap() - (T0 + 0.110)).abs() < 0.001);
}

#[test]
fn bodies_come_from_the_reader_and_binary_ones_are_base64() {
    struct Upper;
    impl BodyReader for Upper {
        fn decoded<'a>(&self, _headers: &Headers, body: &'a Body) -> Cow<'a, [u8]> {
            Cow::Owned(body.as_bytes().to_ascii_uppercase())
        }
    }
    let mut flow = sample_flow();
    flow.request
        .set_body(Bytes::from_static(&[0, 159, 146, 150]));
    let bytes = to_har([&flow], ("Mitmora", "test"), &Upper).unwrap();
    let har: Value = serde_json::from_slice(&bytes).unwrap();
    let entry = &har["log"]["entries"][0];
    assert_eq!(entry["response"]["content"]["text"], json!(r#"{"ID":7}"#));
    assert_eq!(entry["request"]["postData"]["encoding"], json!("base64"));
    assert_eq!(entry["request"]["postData"]["text"], json!("AJ+Slg=="));

    let imported = from_har(&bytes).unwrap().flows.remove(0);
    assert_eq!(imported.request.body.as_bytes(), [0, 159, 146, 150]);
}

#[test]
fn truncated_bodies_say_how_much_was_recorded() {
    let mut flow = sample_flow();
    if let Some(response) = flow.response.as_mut() {
        response.body = Body::Truncated {
            prefix: Bytes::from_static(b"abc"),
            size: 1000,
        };
    }
    let content = export(&[flow])["log"]["entries"][0]["response"]["content"].clone();
    assert_eq!(content["size"], json!(1000));
    assert_eq!(content["text"], json!("abc"));
    assert_eq!(
        content["comment"],
        json!("Only the first 3 of 1000 bytes were recorded.")
    );
}

#[test]
fn failed_flows_have_status_zero_and_their_error() {
    let mut flow = sample_flow();
    flow.response = None;
    flow.error = Some(FlowError {
        msg: "Server connection failed".into(),
        timestamp: T0,
    });
    let bytes = to_har([&flow], ("Mitmora", "test"), &RawBodies).unwrap();
    let har: Value = serde_json::from_slice(&bytes).unwrap();
    let response = &har["log"]["entries"][0]["response"];
    assert_eq!(response["status"], json!(0));
    assert_eq!(response["_error"], json!("Server connection failed"));

    let imported = from_har(&bytes).unwrap().flows.remove(0);
    assert!(imported.response.is_none());
    assert_eq!(imported.error.unwrap().msg, "Server connection failed");
}

#[test]
fn websocket_messages_round_trip() {
    let mut flow = sample_flow();
    let mut websocket = WebSocketData::default();
    let text = WebSocketMessage::new(MessageKind::Text, true, Bytes::from_static(b"hi"), T0);
    let binary = WebSocketMessage::new(MessageKind::Binary, false, Bytes::from_static(&[1, 2]), T0);
    websocket.messages.push(text);
    websocket.messages.push(binary.clone());
    websocket.messages.push(binary);
    websocket.messages.omit_last();
    flow.websocket = Some(websocket);
    flow.live = true;
    let bytes = to_har([&flow], ("Mitmora", "test"), &RawBodies).unwrap();
    let imported = from_har(&bytes).unwrap().flows.remove(0);
    assert!(imported.saved_in_progress && !imported.live);
    assert_eq!(
        imported.websocket.as_ref().unwrap().messages.omitted(),
        mitmora_model::Omitted {
            messages: 1,
            bytes: 2,
        }
    );
    let messages: Vec<_> = imported
        .websocket
        .unwrap()
        .messages
        .iter()
        .cloned()
        .collect();
    assert_eq!(messages.len(), 2);
    assert!(messages[0].from_client && messages[0].is_text());
    assert_eq!(messages[0].content, Bytes::from_static(b"hi"));
    assert!(!messages[1].from_client && !messages[1].is_text());
    assert_eq!(messages[1].content, Bytes::from_static(&[1, 2]));
}

/// A browser-style file: HTTP/2 pseudo-headers, `[name, value]` pairs, a base64 image, missing
/// optional fields, and entries that cannot be read.
#[test]
fn import_tolerates_files_from_other_tools() {
    let file = json!({"log": {"entries": [
        {
            "startedDateTime": "2026-12-10T08:00:00.000+08:00",
            "time": 50,
            "request": {
                "method": "GET",
                "url": "https://cdn.mitmora.com/a.png",
                "httpVersion": "http/2.0",
                "headers": [
                    {"name": ":authority", "value": "cdn.mitmora.com"},
                    {"name": ":method", "value": "GET"},
                    ["accept", "image/*"]
                ]
            },
            "response": {
                "status": 200,
                "httpVersion": "h2",
                "headers": [
                    {"name": "content-type", "value": "image/png"},
                    {"name": "content-encoding", "value": "br"}
                ],
                "content": {"size": 3, "mimeType": "image/png", "text": "iVBO", "encoding": "base64"}
            },
            "timings": {"send": 1, "wait": 40, "receive": 9}
        },
        {"startedDateTime": "not a date", "request": {"url": "https://x.test/"}},
        {"startedDateTime": "2026-12-10T00:00:00Z", "request": {"url": "not a url"}},
        {"startedDateTime": "2026-12-10T00:00:00Z", "request": "wrong type"}
    ]}});
    let import = from_har(file.to_string().as_bytes()).unwrap();
    assert_eq!(import.skipped, 3);
    let flow = &import.flows[0];
    let names: Vec<_> = flow
        .request
        .headers
        .iter()
        .map(|(name, _)| name.to_vec())
        .collect();
    assert_eq!(names, [b"accept".to_vec()]);
    assert!(flow.request.is_http2());
    assert_eq!(flow.request.pretty_host(), "cdn.mitmora.com");
    let response = flow.response.as_ref().unwrap();
    assert_eq!(response.body.as_bytes(), [0x89, 0x50, 0x4e]);
    assert!(!response.headers.contains("content-encoding"));
    assert_eq!(response.reason, Bytes::from_static(b"OK"));
    let start = flow.request.timestamp_start.unwrap();
    assert!((start - parse_time("2026-12-10T00:00:00Z").unwrap()).abs() < 0.001);
}

#[test]
fn non_har_data_is_an_error() {
    assert!(matches!(from_har(b"[1, 2]"), Err(Error::Import(_))));
    assert!(matches!(from_har(b"<html>"), Err(Error::Import(_))));
}

#[test]
fn times_are_rfc3339_with_milliseconds() {
    assert_eq!(format_time(T0 + 0.25), "2025-12-06T05:46:40.25Z");
    assert_eq!(parse_time("2025-12-06T05:46:40.25Z"), Some(T0 + 0.25));
}

#[test]
fn extreme_timestamps_and_missing_phases_export_valid_values() {
    let mut flow = request_only_flow(1e30);
    flow.response = None;
    let har = export(&[flow]);
    let entry = &har["log"]["entries"][0];
    assert_eq!(entry["startedDateTime"], "1970-01-01T00:00:00Z");
    let time = entry["time"].as_f64().unwrap();
    assert!(time == 0.0 && time.is_sign_positive(), "{time}");
    assert!(!serde_json::to_string(entry).unwrap().contains("-0.0"));
}

fn request_only_flow(timestamp: f64) -> HttpFlow {
    let request = request("GET", "http://far.test/");
    let client = SocketAddr::from(([127, 0, 0, 1], 50000));
    let server = ServerConn::new(Some(("far.test".into(), 80)));
    let mut flow = HttpFlow::new(
        ClientConn::new(client, client, timestamp),
        server,
        request,
        timestamp,
    );
    flow.request.timestamp_start = Some(timestamp);
    flow.request.timestamp_end = None;
    flow.live = false;
    flow
}
