//! Prints a summary of every finished flow, like mitmdump.
//!
//! Behaviour ported from mitmproxy `addons/dumper.py` and `utils/human.py` `pretty_size`
//! (v12.2.3, MIT). Output goes to a writer supplied by the application (stdout for the CLI);
//! the addon never opens the terminal itself. Filter expressions arrive with M4.

use std::io::Write;
use std::sync::{Mutex, PoisonError};

use async_trait::async_trait;
use mitmora_filter::Filter;
use mitmora_model::{
    Body, Flow, Headers, HttpFlow, ServerConn, TcpFlow, format_address, utf8_prefix,
};
use mitmora_proto::encoding;
use mitmora_proxy::Addon;

use crate::decoding::matches;

mod tcp;
mod websocket;

/// Settings for [`ConsoleDump`], named after the mitmproxy options.
#[derive(Debug, Clone)]
pub struct DumpOptions {
    /// 0: nothing; 1: one line per request and response; 2: plus headers; 3: plus bodies
    /// (truncated).
    pub flow_detail: u8,
    /// Use the `Host` header instead of the connection address in URLs.
    pub showhost: bool,
    /// Emit ANSI colours.
    pub color: bool,
    /// Optional mitmproxy filter expression; only matching flows are printed (`dumper_filter`).
    pub filter: Option<Filter>,
}

impl Default for DumpOptions {
    fn default() -> Self {
        Self {
            flow_detail: 1,
            showhost: false,
            color: false,
            filter: None,
        }
    }
}

/// Longest body excerpt printed at `flow_detail` 3.
const BODY_EXCERPT: usize = 2048;
/// Largest decoded body the console decodes for display.
const MAX_DECODED: usize = 64 * 1024 * 1024;

/// The console dump addon.
pub struct ConsoleDump {
    options: DumpOptions,
    out: Mutex<Box<dyn Write + Send>>,
}

impl std::fmt::Debug for ConsoleDump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsoleDump")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl Addon for ConsoleDump {
    fn name(&self) -> &str {
        "console_dump"
    }

    async fn response(&self, flow: &mut HttpFlow) {
        self.echo_flow(flow);
    }

    async fn error(&self, flow: &mut HttpFlow) {
        self.echo_flow(flow);
    }

    async fn websocket_message(&self, flow: &mut HttpFlow) {
        if self.options.flow_detail > 0 && self.matches_http(flow) {
            self.echo(&self.format_websocket_message(flow));
        }
    }

    async fn websocket_end(&self, flow: &mut HttpFlow) {
        if self.options.flow_detail > 0 && self.matches_http(flow) {
            self.echo(&self.format_websocket_end(flow));
        }
    }

    async fn tcp_message(&self, flow: &mut TcpFlow) {
        if self.options.flow_detail > 0 && self.matches_tcp(flow) {
            self.echo(&self.format_tcp_message(flow));
        }
    }

    async fn tcp_error(&self, flow: &mut TcpFlow) {
        if self.options.flow_detail > 0 && self.matches_tcp(flow) {
            self.echo(&self.format_tcp_error(flow));
        }
    }
}

impl ConsoleDump {
    /// Creates the addon writing to `out`.
    pub fn new(options: DumpOptions, out: Box<dyn Write + Send>) -> Self {
        Self {
            options,
            out: Mutex::new(out),
        }
    }

    fn matches_http(&self, flow: &HttpFlow) -> bool {
        matches(self.options.filter.as_ref(), flow)
    }

    fn matches_tcp(&self, flow: &TcpFlow) -> bool {
        matches(self.options.filter.as_ref(), flow)
    }

    /// Writes the lines describing `flow`.
    pub fn echo_flow(&self, flow: &HttpFlow) {
        if self.options.flow_detail == 0 || !self.matches_http(flow) {
            return;
        }
        self.echo(&self.format_flow(flow));
    }

    /// Prints an already recorded flow without running proxy hooks.
    pub fn echo_saved(&self, flow: &Flow) {
        if self.options.flow_detail == 0 {
            return;
        }
        match flow {
            Flow::Http(flow) => self.echo_flow(flow),
            Flow::Tcp(transport) | Flow::Udp(transport) | Flow::Dns(transport) => {
                self.echo(&[format!(
                    "{} {} → {} · {} messages, {}",
                    flow.protocol().to_uppercase(),
                    format_address(&transport.client_conn.peername),
                    transport.server_conn.address.as_ref().map_or_else(
                        || "?".into(),
                        |(host, port)| format!("{}:{port}", escape(host)),
                    ),
                    transport.messages.len(),
                    pretty_size(transport.messages.content_len() as u64),
                )]);
            }
            _ => (),
        }
    }

    fn echo(&self, lines: &[String]) {
        let mut out = self.out.lock().unwrap_or_else(PoisonError::into_inner);
        let written = lines.iter().try_for_each(|line| writeln!(out, "{line}"));
        if let Err(error) = written.and_then(|()| out.flush()) {
            tracing::debug!(%error, "console output failed");
        }
    }

    /// Formats `flow` into output lines (without trailing newlines).
    pub fn format_flow(&self, flow: &HttpFlow) -> Vec<String> {
        let detail = self.options.flow_detail;
        let mut lines = vec![self.request_line(flow)];
        if detail >= 2 {
            self.push_headers(&mut lines, &flow.request.headers);
        }
        if detail >= 3 {
            push_body(&mut lines, &flow.request.headers, &flow.request.body);
        }
        if let Some(response) = &flow.response {
            lines.push(self.response_line(flow, response));
            if detail >= 2 {
                self.push_headers(&mut lines, &response.headers);
            }
            if detail >= 3 {
                push_body(&mut lines, &response.headers, &response.body);
            }
        }
        if let Some(error) = &flow.error {
            lines.push(self.style(&format!(" << {}", escape(&error.msg)), Some(RED), true));
        }
        lines
    }

    fn request_line(&self, flow: &HttpFlow) -> String {
        let request = &flow.request;
        let client = format_address(&flow.client_conn.peername);
        let method = request.method_str();
        let color = match method.to_ascii_uppercase().as_str() {
            "GET" => GREEN,
            "DELETE" => RED,
            _ => MAGENTA,
        };
        let url = if self.options.showhost {
            request.pretty_url()
        } else {
            request.url()
        };
        let response_version = flow.response.as_ref().map(|r| &r.http_version[..]);
        let version = if !(request.is_http10() || request.is_http11())
            || response_version.is_some_and(|v| v != &request.http_version[..])
        {
            format!(" {}", String::from_utf8_lossy(&request.http_version))
        } else {
            String::new()
        };
        format!(
            "{client}: {} {}{version}",
            self.style(&escape(&method), Some(color), true),
            self.style(&escape(&url), None, true)
        )
    }

    fn response_line(&self, flow: &HttpFlow, response: &mitmora_model::Response) -> String {
        let code = response.status_code;
        let color = match code {
            200..=299 => Some(GREEN),
            300..=399 => Some(MAGENTA),
            400..=599 => Some(RED),
            _ => None,
        };
        let version = if !(response.is_http10() || response.is_http11())
            || flow.request.http_version != response.http_version
        {
            format!("{} ", String::from_utf8_lossy(&response.http_version))
        } else {
            String::new()
        };
        let mut arrows = self.style(" <<", None, true);
        if self.options.flow_detail == 1 {
            // Align the status code with the request method.
            let client = format_address(&flow.client_conn.peername);
            let pad = client.len().saturating_sub(2 + version.len());
            arrows = format!("{}{arrows}", " ".repeat(pad));
        }
        let reason = response.reason_str();
        let reason = if reason.is_empty() {
            mitmora_model::status::reason_phrase(code)
        } else {
            reason.as_ref()
        };
        format!(
            "{arrows} {version}{} {} {}",
            self.style(&code.to_string(), color, true),
            self.style(&escape(reason), color, true),
            self.style(&pretty_size(response.body.size()), None, true)
        )
    }

    fn push_headers(&self, lines: &mut Vec<String>, headers: &Headers) {
        for (name, value) in headers.iter() {
            let name = self.style(&escape(&String::from_utf8_lossy(name)), Some(BLUE), false);
            lines.push(format!(
                "    {name}: {}",
                escape(&String::from_utf8_lossy(value))
            ));
        }
    }

    fn style(&self, text: &str, color: Option<&str>, bold: bool) -> String {
        if !self.options.color || (color.is_none() && !bold) {
            return text.to_owned();
        }
        let color = color.unwrap_or_default();
        let bold = if bold { "\x1b[1m" } else { "" };
        format!("{color}{bold}{text}\x1b[0m")
    }
}

const RED: &str = "\x1b[31m";
const GREEN: &str = "\x1b[32m";
const MAGENTA: &str = "\x1b[35m";
const BLUE: &str = "\x1b[34m";

/// Pushes the body, decoded according to `Content-Encoding` like mitmdump shows it.
///
/// A streamed body only kept its beginning, which cannot be decoded on its own.
fn push_body(lines: &mut Vec<String>, headers: &Headers, body: &Body) {
    if body.is_truncated() {
        lines.push(format!(
            "    (streamed, {} total)",
            pretty_size(body.size())
        ));
        return;
    }
    let body = body.as_bytes();
    if body.is_empty() {
        return;
    }
    let decoded = headers
        .get("content-encoding")
        .map(|coding| encoding::decode(body, &String::from_utf8_lossy(coding), MAX_DECODED));
    let body = match &decoded {
        None => body,
        Some(Ok(decoded)) => decoded,
        Some(Err(error)) => {
            lines.push(format!("    (cannot decode: {error})"));
            body
        }
    };
    push_content(lines, body);
}

/// Pushes the start of `content` as text lines, or a note for binary data.
fn push_content(lines: &mut Vec<String>, body: &[u8]) {
    let shown = utf8_prefix(body, BODY_EXCERPT);
    match std::str::from_utf8(shown) {
        Ok(text) => lines.extend(text.lines().map(|line| format!("    {}", escape(line)))),
        Err(_) => lines.push(format!(
            "    (binary data, {})",
            pretty_size(body.len() as u64)
        )),
    }
    if body.len() > BODY_EXCERPT {
        lines.push(format!(
            "    (truncated, {} total)",
            pretty_size(body.len() as u64)
        ));
    }
}

/// The server address as `host:port`, with IPv6 hosts in brackets.
fn server_address(server: &ServerConn) -> String {
    match &server.address {
        Some((host, port)) if host.contains(':') => format!("[{host}]:{port}"),
        Some((host, port)) => format!("{host}:{port}"),
        None => String::new(),
    }
}

/// Replaces control characters (other than tab) so untrusted data cannot drive the terminal.
fn escape(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() && c != '\t' {
                char::REPLACEMENT_CHARACTER
            } else {
                c
            }
        })
        .collect()
}

/// Human-readable size of at most five characters, like mitmproxy `pretty_size`.
pub fn pretty_size(size: u64) -> String {
    if size < 1024 {
        return format!("{size}b");
    }
    // Precision loss above 2^53 bytes is irrelevant for display.
    #[expect(clippy::cast_precision_loss, reason = "display only")]
    let mut value = size as f64;
    for suffix in ["k", "m", "g", "t"] {
        value /= 1024.0;
        if value < 99.95 {
            return format!("{value:.1}{suffix}");
        }
        if value < 1024.0 || suffix == "t" {
            return format!("{value:.0}{suffix}");
        }
    }
    format!("{value:.0}t")
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use mitmora_model::{ClientConn, FlowError, Response, ServerConn};

    use super::*;

    pub(super) fn flow(response: Option<Response>) -> HttpFlow {
        let peer: SocketAddr = "127.0.0.1:59519".parse().unwrap();
        let request = mitmora_model::Request {
            host: "mitmora.com".into(),
            port: 80,
            method: "GET".into(),
            scheme: "http".into(),
            authority: "".into(),
            path: "/".into(),
            http_version: "HTTP/1.1".into(),
            headers: [("Host", "mitmora.com")].into_iter().collect(),
            body: Default::default(),
            trailers: None,
            stream: false,
            timestamp_start: None,
            timestamp_end: None,
        };
        let mut flow = HttpFlow::new(
            ClientConn::new(peer, peer, 0.0),
            ServerConn::new(None),
            request,
            0.0,
        );
        flow.response = response;
        flow
    }

    pub(super) fn dump(flow_detail: u8) -> ConsoleDump {
        let options = DumpOptions {
            flow_detail,
            ..DumpOptions::default()
        };
        ConsoleDump::new(options, Box::new(std::io::sink()))
    }

    #[test]
    fn summary_aligns_status_code_with_method_like_mitmdump() {
        let response = Response::new(304, Headers::new(), "");
        let lines = dump(1).format_flow(&flow(Some(response)));
        assert_eq!(
            lines,
            [
                "127.0.0.1:59519: GET http://mitmora.com/",
                "              << 304 Not Modified 0b"
            ]
        );
    }

    #[test]
    fn errors_and_headers_are_printed() {
        let mut failed = flow(None);
        failed.error = Some(FlowError {
            msg: "boom\x1b[2J".into(),
            timestamp: 0.0,
        });
        let lines = dump(2).format_flow(&failed);
        assert_eq!(
            lines,
            [
                "127.0.0.1:59519: GET http://mitmora.com/",
                "    Host: mitmora.com",
                " << boom\u{fffd}[2J"
            ]
        );
    }

    #[test]
    fn encoded_bodies_are_shown_decoded() {
        let mut headers = Headers::new();
        headers.append("Content-Encoding", "gzip");
        let gzipped = encoding::encode(b"plain text", "gzip").unwrap();
        let response = Response::new(200, headers, gzipped);
        let lines = dump(3).format_flow(&flow(Some(response)));
        assert!(lines.contains(&"    plain text".to_owned()), "{lines:?}");

        let mut headers = Headers::new();
        headers.append("Content-Encoding", "br");
        let broken = Response::new(200, headers, "not brotli");
        let lines = dump(3).format_flow(&flow(Some(broken)));
        assert!(
            lines
                .iter()
                .any(|line| line.starts_with("    (cannot decode: ")),
            "{lines:?}"
        );
    }

    #[test]
    fn bodies_are_truncated_at_detail_three() {
        let mut response = Response::new(200, Headers::new(), "");
        response.set_body(vec![b'a'; 3000]);
        let lines = dump(3).format_flow(&flow(Some(response)));
        assert!(
            lines
                .iter()
                .any(|line| line == "    (truncated, 2.9k total)")
        );
    }

    #[test]
    fn excerpts_end_between_characters() {
        for padding in 0..3 {
            let text = format!("{}{}", "a".repeat(padding), "中文".repeat(600));
            let mut response = Response::new(200, Headers::new(), "");
            response.set_body(text.clone().into_bytes());
            let lines = dump(3).format_flow(&flow(Some(response)));
            let excerpt = lines.iter().find(|line| line.contains('中')).unwrap();
            assert!(text.starts_with(excerpt.trim()), "{excerpt}");
            assert!(lines.last().unwrap().contains("truncated"));
        }
    }

    #[test]
    fn body_filters_see_decoded_content() {
        let mut headers = Headers::new();
        headers.append("Content-Encoding", "gzip");
        let gzipped = encoding::encode(b"needle in gzip", "gzip").unwrap();
        let encoded = flow(Some(Response::new(200, headers, gzipped)));
        for (filter, expected) in [("~b needle", true), ("~b haystack", false)] {
            let options = DumpOptions {
                filter: Some(Filter::parse(filter).unwrap()),
                ..DumpOptions::default()
            };
            let dump = ConsoleDump::new(options, Box::new(std::io::sink()));
            assert_eq!(dump.matches_http(&encoded), expected, "{filter}");
        }
    }

    #[test]
    fn streamed_bodies_show_their_full_size_only() {
        let mut response = Response::new(200, Headers::new(), "");
        response.body = Body::Truncated {
            prefix: "partial".into(),
            size: 3 * 1024 * 1024,
        };
        let lines = dump(3).format_flow(&flow(Some(response)));
        assert!(lines.contains(&" << 200 OK 3.0m".to_owned()), "{lines:?}");
        assert_eq!(lines.last().unwrap(), "    (streamed, 3.0m total)");
    }

    #[test]
    fn colors_wrap_styled_parts() {
        let options = DumpOptions {
            color: true,
            ..DumpOptions::default()
        };
        let line = ConsoleDump::new(options, Box::new(std::io::sink())).format_flow(&flow(None))[0]
            .clone();
        assert!(line.contains("\x1b[32m\x1b[1mGET\x1b[0m"));
    }

    #[test]
    fn pretty_size_matches_mitmproxy() {
        let cases = [
            (0, "0b"),
            (1023, "1023b"),
            (1024, "1.0k"),
            (102_400, "100k"),
            (1_048_576, "1.0m"),
        ];
        for (size, expected) in cases {
            assert_eq!(pretty_size(size), expected);
        }
    }
}
