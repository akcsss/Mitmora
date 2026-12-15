//! Export HTTP flows as runnable commands or raw wire messages (FR-VIEW-010).
//!
//! cURL and raw HTTP formatting follow mitmproxy `addons/export.py` (v12.2.3, MIT).

use std::fmt::Write as _;

use mitmora_model::{HttpFlow, Request, Response};

use crate::Error;

/// Supported "Copy as …" export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExportFormat {
    /// A POSIX shell `curl` command.
    Curl,
    /// Raw HTTP request + response (or whichever is present).
    RawHttp,
    /// Raw HTTP request only.
    RawRequest,
    /// Raw HTTP response only.
    RawResponse,
    /// JavaScript `fetch(...)` call.
    Fetch,
    /// Python `requests` call.
    PythonRequests,
}

impl ExportFormat {
    /// All built-in export formats in display order.
    pub const ALL: &'static [Self] = &[
        Self::Curl,
        Self::RawHttp,
        Self::RawRequest,
        Self::RawResponse,
        Self::Fetch,
        Self::PythonRequests,
    ];

    /// Stable identifier (used by MCP and plugin actions).
    pub fn id(self) -> &'static str {
        match self {
            Self::Curl => "curl",
            Self::RawHttp => "raw",
            Self::RawRequest => "raw_request",
            Self::RawResponse => "raw_response",
            Self::Fetch => "fetch",
            Self::PythonRequests => "python_requests",
        }
    }

    /// Looks up a format by its stable identifier.
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|fmt| fmt.id() == id)
    }
}

/// Exports `flow` in the requested format.
///
/// Pass `decoded_request_body` / `decoded_response_body` when the caller has already decoded
/// `Content-Encoding`; otherwise the raw stored body bytes are used.
pub fn export(
    format: ExportFormat,
    flow: &HttpFlow,
    decoded_request_body: Option<&[u8]>,
    decoded_response_body: Option<&[u8]>,
) -> Result<String, Error> {
    let req_body = decoded_request_body.unwrap_or_else(|| flow.request.body.as_bytes());
    let resp_body = decoded_response_body.or_else(|| {
        flow.response
            .as_ref()
            .map(|response| response.body.as_bytes())
    });

    match format {
        ExportFormat::Curl => curl_command(&flow.request, req_body),
        ExportFormat::RawRequest => Ok(raw_request(&flow.request, req_body)),
        ExportFormat::RawResponse => {
            let response = flow
                .response
                .as_ref()
                .ok_or_else(|| Error::Export("cannot export flow with no response".into()))?;
            Ok(raw_response(response, resp_body.unwrap_or(&[])))
        }
        ExportFormat::RawHttp => {
            let mut out = raw_request(&flow.request, req_body);
            if let Some(response) = &flow.response {
                out.push_str("\r\n\r\n");
                out.push_str(&raw_response(response, resp_body.unwrap_or(&[])));
            }
            Ok(out)
        }
        ExportFormat::Fetch => fetch_snippet(&flow.request, req_body),
        ExportFormat::PythonRequests => python_requests_snippet(&flow.request, req_body),
    }
}

fn filtered_headers(request: &Request) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (name, value) in request.headers.iter() {
        let name_str = String::from_utf8_lossy(name);
        let value_str = String::from_utf8_lossy(value);
        if name_str.eq_ignore_ascii_case("content-length") {
            continue;
        }
        if (name_str.eq_ignore_ascii_case("host") || name_str.eq_ignore_ascii_case(":authority"))
            && value_str == request.host
        {
            continue;
        }
        out.push((name_str.into_owned(), value_str.into_owned()));
    }
    out
}

fn curl_command(request: &Request, body: &[u8]) -> Result<String, Error> {
    let mut args = vec!["curl".to_owned()];
    for (name, value) in filtered_headers(request) {
        if name.eq_ignore_ascii_case("accept-encoding") {
            args.push("--compressed".to_owned());
        } else {
            args.push("-H".to_owned());
            args.push(format!("{name}: {value}"));
        }
    }

    let method = request.method_str();
    if method != "GET" {
        if body.is_empty() {
            args.push("-H".to_owned());
            args.push("content-length: 0".to_owned());
        }
        args.push("-X".to_owned());
        args.push(method.into_owned());
    }
    args.push(request.pretty_url());

    let mut command = args
        .iter()
        .map(|arg| shell_quote(arg))
        .collect::<Vec<_>>()
        .join(" ");

    if !body.is_empty() {
        let (flag, quoted) = body_for_shell(body)?;
        let _ = write!(command, " {flag} {quoted}");
    }
    Ok(command)
}

/// The curl option and the shell word for a body. A body with control characters is written
/// as a bash `$'...'` string and sent with `--data-binary`, so the command sends exactly the
/// recorded bytes: `-d` would strip newlines, and a `printf` format string would reinterpret
/// `%` and `\` in the body.
fn body_for_shell(body: &[u8]) -> Result<(&'static str, String), Error> {
    let text = std::str::from_utf8(body)
        .map_err(|_| Error::Export("request body must be valid UTF-8 for shell export".into()))?;
    if !text.bytes().any(|b| b < 32 || b == 127) {
        return Ok(("-d", shell_quote(text)));
    }
    let mut escaped = String::with_capacity(text.len() * 2 + 3);
    escaped.push_str("$'");
    for ch in text.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '\'' => escaped.push_str("\\'"),
            ch if (ch as u32) < 32 || ch as u32 == 127 => {
                let _ = write!(escaped, "\\x{:02x}", ch as u32);
            }
            ch => escaped.push(ch),
        }
    }
    escaped.push('\'');
    Ok(("--data-binary", escaped))
}

fn shell_quote(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_owned();
    }
    let safe = arg.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'@' | b'%' | b'+' | b'=' | b':' | b',' | b'.' | b'/' | b'-' | b'_'
            )
    });
    if safe {
        arg.to_owned()
    } else {
        format!("'{}'", arg.replace('\'', "'\"'\"'"))
    }
}

fn raw_request(request: &Request, body: &[u8]) -> String {
    let mut out = String::new();
    let target = if request.path.is_empty() {
        String::from_utf8_lossy(&request.authority).into_owned()
    } else {
        String::from_utf8_lossy(&request.path).into_owned()
    };
    let _ = write!(
        out,
        "{} {} {}\r\n",
        request.method_str(),
        target,
        String::from_utf8_lossy(&request.http_version)
    );
    for (name, value) in request.headers.iter() {
        let _ = write!(
            out,
            "{}: {}\r\n",
            String::from_utf8_lossy(name),
            String::from_utf8_lossy(value)
        );
    }
    out.push_str("\r\n");
    if !body.is_empty() {
        out.push_str(&String::from_utf8_lossy(body));
    }
    out
}

fn raw_response(response: &Response, body: &[u8]) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "{} {} {}\r\n",
        String::from_utf8_lossy(&response.http_version),
        response.status_code,
        response.reason_str()
    );
    for (name, value) in response.headers.iter() {
        let _ = write!(
            out,
            "{}: {}\r\n",
            String::from_utf8_lossy(name),
            String::from_utf8_lossy(value)
        );
    }
    out.push_str("\r\n");
    if !body.is_empty() {
        out.push_str(&String::from_utf8_lossy(body));
    }
    out
}

fn fetch_snippet(request: &Request, body: &[u8]) -> Result<String, Error> {
    let url = serde_json::to_string(&request.pretty_url())
        .map_err(|err| Error::Export(err.to_string()))?;
    let method = serde_json::to_string(request.method_str().as_ref())
        .map_err(|err| Error::Export(err.to_string()))?;
    let headers = filtered_headers(request);

    let mut out = String::new();
    let _ = writeln!(out, "fetch({url}, {{");
    let _ = writeln!(out, "  method: {method},");
    if !headers.is_empty() {
        out.push_str("  headers: {\n");
        for (k, v) in &headers {
            let ek = serde_json::to_string(k).map_err(|err| Error::Export(err.to_string()))?;
            let ev = serde_json::to_string(v).map_err(|err| Error::Export(err.to_string()))?;
            let _ = writeln!(out, "    {ek}: {ev},");
        }
        out.push_str("  },\n");
    }
    if !body.is_empty() {
        let text = String::from_utf8_lossy(body);
        let eb =
            serde_json::to_string(text.as_ref()).map_err(|err| Error::Export(err.to_string()))?;
        let _ = writeln!(out, "  body: {eb},");
    }
    out.push_str("});");
    Ok(out)
}

fn python_requests_snippet(request: &Request, body: &[u8]) -> Result<String, Error> {
    let url = serde_json::to_string(&request.pretty_url())
        .map_err(|err| Error::Export(err.to_string()))?;
    let method = serde_json::to_string(request.method_str().as_ref())
        .map_err(|err| Error::Export(err.to_string()))?;
    let headers = filtered_headers(request);

    let mut out = String::from("import requests\n\nresponse = requests.request(\n");
    let _ = writeln!(out, "    {method},");
    let _ = writeln!(out, "    {url},");
    if !headers.is_empty() {
        out.push_str("    headers={\n");
        for (k, v) in &headers {
            let ek = serde_json::to_string(k).map_err(|err| Error::Export(err.to_string()))?;
            let ev = serde_json::to_string(v).map_err(|err| Error::Export(err.to_string()))?;
            let _ = writeln!(out, "        {ek}: {ev},");
        }
        out.push_str("    },\n");
    }
    if !body.is_empty() {
        let text = String::from_utf8_lossy(body);
        let eb =
            serde_json::to_string(text.as_ref()).map_err(|err| Error::Export(err.to_string()))?;
        let _ = writeln!(out, "    data={eb}.encode(\"utf-8\"),");
    }
    out.push_str(")\nprint(response.status_code, response.text)");
    Ok(out)
}
