#![allow(
    clippy::unwrap_used,
    reason = "integration tests and their helpers fail by panicking"
)]

use std::net::SocketAddr;

use bytes::Bytes;
use mitmora_formats::{ExportFormat, export};
use mitmora_model::{Body, ClientConn, Headers, HttpFlow, Request, Response, ServerConn};

fn sample_flow() -> HttpFlow {
    let addr = SocketAddr::from(([127, 0, 0, 1], 50000));
    let mut headers = Headers::new();
    headers.append("Host", "api.mitmora.com");
    headers.append("Accept-Encoding", "gzip, br");
    headers.append("Content-Type", "application/json");
    headers.append("X-Token", "abc 123");
    headers.append("Content-Length", "13");

    let request = Request {
        host: "api.mitmora.com".into(),
        port: 443,
        method: Bytes::from_static(b"POST"),
        scheme: Bytes::from_static(b"https"),
        authority: Bytes::new(),
        path: Bytes::from_static(b"/v1/items?a=1"),
        http_version: Bytes::from_static(b"HTTP/1.1"),
        headers,
        body: Body::from(r#"{"name":"ok"}"#),
        trailers: None,
        stream: false,
        timestamp_start: Some(1.0),
        timestamp_end: Some(1.1),
    };
    let mut flow = HttpFlow::new(
        ClientConn::new(addr, addr, 1.0),
        ServerConn::new(Some(("api.mitmora.com".into(), 443))),
        request,
        1.0,
    );
    let mut resp_headers = Headers::new();
    resp_headers.append("Content-Type", "application/json");
    flow.response = Some(Response::new(201, resp_headers, r#"{"id":7}"#));
    flow
}

#[test]
fn exports_curl_command() {
    let flow = sample_flow();
    let out = export(ExportFormat::Curl, &flow, None, None).expect("curl export");
    insta::assert_snapshot!(
        out,
        @r#"curl --compressed -H 'Content-Type: application/json' -H 'X-Token: abc 123' -X POST 'https://api.mitmora.com/v1/items?a=1' -d '{"name":"ok"}'"#
    );
}

#[test]
fn exports_raw_http_preserving_header_case_and_order() {
    let flow = sample_flow();
    let out = export(ExportFormat::RawHttp, &flow, None, None).expect("raw http export");
    assert!(out.starts_with("POST /v1/items?a=1 HTTP/1.1\r\nHost: api.mitmora.com\r\n"));
    assert!(out.contains("\r\n\r\n{\"name\":\"ok\"}\r\n\r\nHTTP/1.1 201 Created\r\n"));
    assert!(out.ends_with("{\"id\":7}"));
}

#[test]
fn exports_fetch_and_python_requests() {
    let flow = sample_flow();
    let js = export(ExportFormat::Fetch, &flow, None, None).expect("fetch export");
    insta::assert_snapshot!(js, @r#"
    fetch("https://api.mitmora.com/v1/items?a=1", {
      method: "POST",
      headers: {
        "Accept-Encoding": "gzip, br",
        "Content-Type": "application/json",
        "X-Token": "abc 123",
      },
      body: "{\"name\":\"ok\"}",
    });
    "#);

    let py = export(ExportFormat::PythonRequests, &flow, None, None).expect("python export");
    insta::assert_snapshot!(py, @r#"
    import requests

    response = requests.request(
        "POST",
        "https://api.mitmora.com/v1/items?a=1",
        headers={
            "Accept-Encoding": "gzip, br",
            "Content-Type": "application/json",
            "X-Token": "abc 123",
        },
        data="{\"name\":\"ok\"}".encode("utf-8"),
    )
    print(response.status_code, response.text)
    "#);
}

#[test]
fn curl_body_with_control_characters_sends_the_exact_bytes() {
    let mut flow = sample_flow();
    flow.request
        .set_body(Bytes::from_static(b"100%s off\\n\x01'x'\n"));
    let out = export(ExportFormat::Curl, &flow, None, None).expect("curl export");
    let word = out
        .split(" --data-binary ")
        .nth(1)
        .expect("control characters use --data-binary");
    assert_eq!(word, r"$'100%s off\\n\x01\'x\'\x0a'");
    // When a POSIX-like shell is around, check it really yields the original bytes.
    // The script goes through a file: Windows command-line quoting would mangle backslashes.
    let script = std::env::temp_dir().join(format!("mitmora-curl-body-{}.sh", std::process::id()));
    std::fs::write(&script, format!("printf '%s' {word}")).expect("write script");
    let ran = std::process::Command::new("bash").arg(&script).output();
    let _ = std::fs::remove_file(&script);
    if let Ok(output) = ran
        && output.status.success()
    {
        assert_eq!(output.stdout, b"100%s off\\n\x01'x'\n");
    }
}
