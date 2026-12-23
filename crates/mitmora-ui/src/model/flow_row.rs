//! Pre-computed table row projection for fast virtual scrolling, filtering and sorting.

use mitmora_model::{Flow, FlowId};

/// Quick filter pill categories.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Deserialize, serde::Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum QuickFilter {
    /// Show every flow.
    #[default]
    All,
    /// JSON / XHR / API payloads.
    Xhr,
    /// JavaScript responses.
    JavaScript,
    /// CSS stylesheets.
    Css,
    /// Image resources.
    Image,
    /// WebSocket connections.
    WebSocket,
    /// 4xx / 5xx responses or flow errors.
    Errors,
}

impl QuickFilter {
    /// All quick filter categories in toolbar order.
    pub const ALL: &'static [Self] = &[
        Self::All,
        Self::Xhr,
        Self::JavaScript,
        Self::Css,
        Self::Image,
        Self::WebSocket,
        Self::Errors,
    ];

    /// Fluent i18n label key.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::All => "quick-all",
            Self::Xhr => "quick-xhr",
            Self::JavaScript => "quick-js",
            Self::Css => "quick-css",
            Self::Image => "quick-img",
            Self::WebSocket => "quick-ws",
            Self::Errors => "quick-err",
        }
    }
}

/// Sort direction for table columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortDirection {
    /// Ascending order.
    #[default]
    Asc,
    /// Descending order.
    Desc,
}

impl SortDirection {
    /// Flips ascending/descending.
    pub fn flip(self) -> Self {
        match self {
            Self::Asc => Self::Desc,
            Self::Desc => Self::Asc,
        }
    }
}

/// Lightweight row projection kept in contiguous memory for 100k-flow responsiveness.
#[derive(Debug, Clone)]
pub struct FlowRow {
    /// 1-based display sequence number.
    pub index: usize,
    /// Flow identifier.
    pub id: FlowId,
    /// User marker.
    pub mark: String,
    /// HTTP method or `"TCP"`.
    pub method: String,
    /// Display host, for a DNS flow the name asked for.
    pub host: String,
    /// Request path, or the record type and result of a DNS flow.
    pub path: String,
    /// HTTP status code, if received.
    pub status: Option<u16>,
    /// Short MIME type label (e.g. `"json"`, `"html"`, `"ws"`).
    pub content_type: String,
    /// Response body size (or TCP byte count).
    pub size: u64,
    /// Duration in milliseconds, if known.
    pub duration_ms: Option<u64>,
    /// Unix creation timestamp in seconds.
    pub timestamp_created: f64,
    /// Whether the flow is currently paused at an interception breakpoint.
    pub intercepted: bool,
    /// Whether the flow ended with an error.
    pub has_error: bool,
    /// Whether this flow upgraded to WebSocket.
    pub is_websocket: bool,
    /// The WebSocket is still connected to this running proxy.
    pub websocket_active: bool,
    /// Client address observed on the listener, without the ephemeral port.
    pub source: Option<std::net::IpAddr>,
    /// Whether this flow is an HTTP flow (eligible for HAR export).
    pub is_http: bool,
    /// Message count for transport (TCP/UDP/DNS) or WebSocket flows, formatted via i18n in views.
    pub message_count: Option<usize>,
    /// Pre-lowercased haystack (`host + path`) for instant substring search.
    pub search_haystack: String,
    /// Executable name of the client process (local process capture), else empty.
    pub process: String,
    /// Client process id (local process capture).
    pub pid: Option<u32>,
}

impl FlowRow {
    /// Builds a [`FlowRow`] from a stored [`Flow`] snapshot.
    pub fn from_flow(index: usize, flow: &Flow) -> Self {
        match flow {
            Flow::Http(http) => {
                let method = http.request.method_str().into_owned();
                let pretty_host = http.request.pretty_host();
                let default_port = if http.request.scheme.eq_ignore_ascii_case(b"https") {
                    443
                } else {
                    80
                };
                let host = if http.request.port != default_port && !pretty_host.contains(':') {
                    format!("{pretty_host}:{}", http.request.port)
                } else {
                    pretty_host.into_owned()
                };
                let path = String::from_utf8_lossy(&http.request.path).into_owned();
                let status = http.response.as_ref().map(|r| r.status_code);
                let raw_ct = http
                    .response
                    .as_ref()
                    .and_then(|r| r.headers.get_str("content-type"))
                    .unwrap_or("");
                let is_websocket = http.websocket.is_some();
                let message_count = http.websocket.as_ref().map(|ws| ws.messages.len());
                let content_type = if is_websocket {
                    "websocket".to_owned()
                } else {
                    short_mime(raw_ct)
                };
                let size = http
                    .response
                    .as_ref()
                    .map_or_else(|| http.request.body.size(), |r| r.body.size());
                let duration_ms = match (
                    http.request.timestamp_start,
                    http.response.as_ref().and_then(|r| r.timestamp_end),
                ) {
                    (Some(start), Some(end)) if end >= start => {
                        Some(((end - start) * 1000.0) as u64)
                    }
                    _ => None,
                };
                let search_haystack = format!("{host}{path}").to_ascii_lowercase();
                Self {
                    index,
                    id: http.id,
                    mark: http.marked.clone(),
                    method,
                    host,
                    path,
                    status,
                    content_type,
                    size,
                    duration_ms,
                    timestamp_created: http.timestamp_created,
                    intercepted: http.intercepted,
                    has_error: http.error.is_some(),
                    is_websocket,
                    websocket_active: http.live
                        && http
                            .websocket
                            .as_ref()
                            .is_some_and(|ws| ws.timestamp_end.is_none()),
                    source: Some(flow.client_ip()),
                    is_http: true,
                    message_count,
                    search_haystack,
                    process: process_name(http.client_conn.process.as_ref()),
                    pid: http.client_conn.process.as_ref().and_then(|p| p.pid),
                }
            }
            Flow::Tcp(tcp) | Flow::Udp(tcp) | Flow::Dns(tcp) => {
                let dns = match (flow, tcp.messages.last()) {
                    (Flow::Dns(_), Some(message)) => mitmora_runtime::decode_dns(&message.content),
                    _ => None,
                };
                let failed = dns.as_ref().is_some_and(|packet| packet.failed());
                // A DNS flow is listed under the name it asks for, where users look for it, and
                // not under the DNS server, which is the same for all of them.
                let (host, path) = match dns {
                    Some(packet) => {
                        let result = packet.response_code.map(|code| format!(" · {code}"));
                        (
                            packet.name.trim_end_matches('.').to_owned(),
                            format!(" {}{}", packet.query_type, result.unwrap_or_default()),
                        )
                    }
                    None => {
                        let address = tcp.server_conn.address.as_ref();
                        let host = address.map_or_else(
                            || flow.protocol().to_owned(),
                            |(h, p)| format!("{h}:{p}"),
                        );
                        (host, String::new())
                    }
                };
                let search_haystack = format!("{host}{path}").to_ascii_lowercase();
                Self {
                    index,
                    id: tcp.id,
                    mark: tcp.marked.clone(),
                    method: flow.protocol().to_ascii_uppercase(),
                    host,
                    path,
                    status: None,
                    content_type: flow.protocol().to_owned(),
                    size: tcp.messages.content_len() as u64,
                    duration_ms: None,
                    timestamp_created: tcp.timestamp_created,
                    intercepted: false,
                    has_error: failed || tcp.error.is_some(),
                    is_websocket: false,
                    websocket_active: false,
                    source: Some(flow.client_ip()),
                    is_http: false,
                    message_count: Some(tcp.messages.len()),
                    search_haystack,
                    process: process_name(tcp.client_conn.process.as_ref()),
                    pid: tcp.client_conn.process.as_ref().and_then(|p| p.pid),
                }
            }
            _ => Self {
                index,
                id: flow.id(),
                mark: String::new(),
                method: "?".to_owned(),
                host: String::new(),
                path: String::new(),
                status: None,
                content_type: String::new(),
                size: 0,
                duration_ms: None,
                timestamp_created: 0.0,
                intercepted: false,
                has_error: false,
                is_websocket: false,
                websocket_active: false,
                source: None,
                is_http: false,
                message_count: None,
                search_haystack: String::new(),
                process: String::new(),
                pid: None,
            },
        }
    }

    /// Evaluates whether this row matches a [`QuickFilter`] without allocations.
    pub fn matches_quick(&self, quick: QuickFilter) -> bool {
        match quick {
            QuickFilter::All => true,
            QuickFilter::Xhr => {
                self.content_type.contains("json")
                    || self.content_type.contains("xml")
                    || self.content_type.contains("grpc")
                    || self.content_type.contains("protobuf")
            }
            QuickFilter::JavaScript => {
                self.content_type.contains("javascript") || self.content_type == "js"
            }
            QuickFilter::Css => self.content_type.contains("css"),
            QuickFilter::Image => self.content_type.starts_with("image/"),
            QuickFilter::WebSocket => self.is_websocket,
            QuickFilter::Errors => self.has_error || self.status.is_some_and(|code| code >= 400),
        }
    }
}

fn process_name(process: Option<&mitmora_model::ProcessInfo>) -> String {
    process
        .and_then(mitmora_model::ProcessInfo::file_name)
        .map(str::to_owned)
        .unwrap_or_default()
}

/// Formats byte sizes concisely (`512 B`, `12.4 KB`, `1.8 MB`).
pub fn format_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

/// Formats elapsed milliseconds concisely (`12 ms`, `1.24 s`).
pub fn format_duration(ms: Option<u64>) -> String {
    match ms {
        Some(ms) if ms < 1000 => format!("{ms} ms"),
        Some(ms) => format!("{:.2} s", ms as f64 / 1000.0),
        None => "-".to_owned(),
    }
}

fn short_mime(content_type: &str) -> String {
    let media = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media.is_empty() {
        return String::new();
    }
    if media.starts_with("image/") {
        // Before the text formats: SVG is an image although it is XML.
        media
    } else if media.contains("json") {
        "json".into()
    } else if media.contains("javascript") {
        "js".into()
    } else if media == "text/css" {
        "css".into()
    } else if media == "text/html" {
        "html".into()
    } else if media.contains("xml") {
        "xml".into()
    } else if media.contains("grpc") {
        "grpc".into()
    } else if media.contains("protobuf") {
        "protobuf".into()
    } else if media == "text/plain" {
        "text".into()
    } else {
        media
    }
}
