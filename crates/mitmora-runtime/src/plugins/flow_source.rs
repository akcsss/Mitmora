//! The flow store as scripts see it through `mitmora.flows`.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use mitmora_filter::Filter;
use mitmora_model::{
    Body, ClientConn, Flow, FlowId, Headers, HttpFlow, Request, Response, RuleOutcome, RuleSource,
    RuleStage, ServerConn, TcpFlow, TlsInfo,
};
use mitmora_plugins::{
    FlowBodies, ImportedFlowSpec, MAX_SCRIPT_BODY_BYTES, PluginFlowSource, ScriptBody,
};
use mitmora_store::FlowStore;
use serde_json::{Value, json};

use crate::backend::flows::flow_matches_with_host;
use crate::plugins::PluginManager;
use crate::replay::Replayer;

/// Maximum WebSocket or TCP messages serialized into a single `mitmora.flows.get` response.
const MAX_SCRIPT_MESSAGES: usize = 2_000;
/// Maximum time `mitmora.flows.replay` waits for the replayed exchange to finish.
const REPLAY_WAIT_LIMIT: Duration = Duration::from_secs(8);

/// [`PluginFlowSource`] over the runtime's flow store.
pub(crate) struct RuntimeFlowSource {
    pub(crate) store: Arc<FlowStore>,
    pub(crate) replayer: Arc<OnceLock<Replayer>>,
    pub(crate) plugins: Arc<OnceLock<Arc<PluginManager>>>,
}

impl PluginFlowSource for RuntimeFlowSource {
    fn list(&self, filter: Option<&str>, limit: usize) -> Result<Vec<Value>, String> {
        let filter = filter
            .map(|expr| Filter::parse(expr).map_err(|error| error.to_string()))
            .transpose()?;
        // Never invoke synchronous plugin extensions while already executing on a script thread;
        // doing so would self-deadlock or cross-deadlock script runtimes and bypass call timeouts.
        let host = if mitmora_plugins::is_on_script_thread() {
            None
        } else {
            self.plugins.get().map(|mgr| mgr.host())
        };
        let mut flows: Vec<Value> = self
            .store
            .all()
            .iter()
            .rev()
            .filter(|flow| {
                filter
                    .as_ref()
                    .is_none_or(|f| flow_matches_with_host(&self.store, host.as_deref(), flow, f))
            })
            .take(limit)
            .map(|flow| summary(flow))
            .collect();
        flows.reverse();
        Ok(flows)
    }

    fn get(&self, id: &str, bodies: FlowBodies) -> Result<Option<Value>, String> {
        let Ok(id) = id.parse::<FlowId>() else {
            return Ok(None);
        };
        Ok(self
            .store
            .get(id)
            .map(|flow| flow_detail_json(&self.store, &flow, bodies)))
    }

    fn har(&self, ids: &[String]) -> Result<String, String> {
        /// Maximum serialized HAR size returned to a script plugin in one call (16 MiB).
        const MAX_PLUGIN_HAR_BYTES: usize = 16 * 1024 * 1024;
        struct BoundedWriter {
            buf: Vec<u8>,
            limit: usize,
        }
        impl std::io::Write for BoundedWriter {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                if self.buf.len().saturating_add(data.len()) > self.limit {
                    return Err(std::io::Error::other(format!(
                        "HAR export exceeds plugin limit ({} bytes)",
                        self.limit
                    )));
                }
                self.buf.extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let ids: Vec<FlowId> = ids.iter().filter_map(|id| id.parse().ok()).collect();
        let mut output = BoundedWriter {
            buf: Vec::new(),
            limit: MAX_PLUGIN_HAR_BYTES,
        };
        crate::backend::har::write_flows(&self.store, &ids, &mut output)
            .map_err(|error| error.to_string())?;
        String::from_utf8(output.buf).map_err(|error| error.to_string())
    }

    fn set_mark(&self, id: &str, mark: &str) -> Result<(), String> {
        let flow_id: FlowId = id.parse().map_err(|_| format!("invalid flow id `{id}`"))?;
        let owned = mark.to_owned();
        self.store
            .mutate(flow_id, move |flow| match flow {
                Flow::Http(http) => http.marked = owned.clone(),
                Flow::Tcp(tcp) | Flow::Udp(tcp) | Flow::Dns(tcp) => tcp.marked = owned.clone(),
                _ => {}
            })
            .map(|_| ())
            .ok_or_else(|| format!("flow `{id}` not found"))
    }

    fn set_comment(&self, id: &str, comment: &str) -> Result<(), String> {
        let flow_id: FlowId = id.parse().map_err(|_| format!("invalid flow id `{id}`"))?;
        let owned = comment.to_owned();
        self.store
            .mutate(flow_id, move |flow| match flow {
                Flow::Http(http) => http.comment = owned.clone(),
                Flow::Tcp(tcp) | Flow::Udp(tcp) | Flow::Dns(tcp) => tcp.comment = owned.clone(),
                _ => {}
            })
            .map(|_| ())
            .ok_or_else(|| format!("flow `{id}` not found"))
    }

    fn replay(&self, id: &str) -> Result<String, String> {
        if mitmora_plugins::is_in_flow_hook() {
            return Err(
                "`mitmora.flows.replay` cannot be called inside a hot-path flowHook".into(),
            );
        }
        let flow_id: FlowId = id.parse().map_err(|_| format!("invalid flow id `{id}`"))?;
        let Some(replayer) = self.replayer.get() else {
            return Err("replayer is not available yet".into());
        };
        let wait_limit = match mitmora_plugins::current_script_remaining_ms() {
            Some(0) => return Err("replay skipped: the handler's time budget is used up".into()),
            Some(left) => Duration::from_millis(left).min(REPLAY_WAIT_LIMIT),
            None => REPLAY_WAIT_LIMIT,
        };
        let Some(stored) = self.store.get(flow_id) else {
            return Err(format!("flow `{id}` not found"));
        };
        let fut = replayer.replay_copy(stored).map_err(|e| e.to_string())?;
        let run = move || -> Result<String, String> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("cannot start replay runtime: {e}"))?;
            rt.block_on(async move {
                let done = tokio::time::timeout(wait_limit, fut)
                    .await
                    .map_err(|_| "replay timed out".to_owned())?;
                Ok(done.id.to_string())
            })
        };
        if tokio::runtime::Handle::try_current().is_err() {
            return run();
        }
        std::thread::scope(|scope| {
            scope
                .spawn(run)
                .join()
                .unwrap_or_else(|_| Err("replay thread failed".to_owned()))
        })
    }
}

/// Summary JSON passed to `mitmora.flows.list` and `mitmora.filterPredicate`.
pub(crate) fn summary(flow: &Flow) -> Value {
    match flow {
        Flow::Http(http) => {
            let response = http.response.as_ref();
            json!({
                "id": http.id.to_string(),
                "clientIp": flow.client_ip(),
                "type": "http",
                "method": http.request.method_str(),
                "url": http.request.pretty_url(),
                "host": http.request.pretty_host(),
                "statusCode": response.map(|r| r.status_code),
                "contentType": response.and_then(|r| r.headers.get_str("content-type")),
                "size": response.map_or(http.request.body.size(), |r| r.body.size()),
                "timestamp": http.timestamp_created,
                "durationMs": http.request.timestamp_start.zip(response.and_then(|r| r.timestamp_end))
                    .map(|(start, end)| ((end - start) * 1000.0).max(0.0)),
                "mark": http.marked,
                "comment": http.comment,
                "error": http.error.as_ref().map(|e| &e.msg),
            })
        }
        Flow::Tcp(tcp) | Flow::Udp(tcp) | Flow::Dns(tcp) => json!({
            "id": tcp.id.to_string(),
            "clientIp": flow.client_ip(),
            "type": flow.protocol(),
            "timestamp": tcp.timestamp_created,
            "mark": tcp.marked,
            "comment": tcp.comment,
            "error": tcp.error.as_ref().map(|e| &e.msg),
        }),
        other => json!({
            "id": other.id().to_string(),
            "clientIp": other.client_ip(),
            "type": other.protocol(),
        }),
    }
}

/// Full flow detail JSON shared by `mitmora.flows.get` and `mitmora.codeGenerator`.
pub(crate) fn flow_detail_json(store: &FlowStore, flow: &Flow, bodies: FlowBodies) -> Value {
    match flow {
        Flow::Http(http) => http_flow_detail_json(store, http, bodies),
        Flow::Tcp(tcp) | Flow::Udp(tcp) | Flow::Dns(tcp) => {
            let mut detail = summary(flow);
            attach_transport_details(&mut detail, tcp);
            detail
        }
        other => summary(other),
    }
}

/// Serializes an [`HttpFlow`] (stored or edited draft) into the plugin `FlowDetail` shape.
pub(crate) fn http_flow_detail_json(
    store: &FlowStore,
    http: &HttpFlow,
    bodies: FlowBodies,
) -> Value {
    let response = http.response.as_ref();
    let mut detail = json!({
        "id": http.id.to_string(),
        "clientIp": http.client_conn.peername.ip().to_canonical(),
        "type": "http",
        "method": http.request.method_str(),
        "url": http.request.pretty_url(),
        "host": http.request.pretty_host(),
        "statusCode": response.map(|r| r.status_code),
        "contentType": response.and_then(|r| r.headers.get_str("content-type")),
        "size": response.map_or(http.request.body.size(), |r| r.body.size()),
        "timestamp": http.timestamp_created,
        "durationMs": http.request.timestamp_start.zip(response.and_then(|r| r.timestamp_end))
            .map(|(start, end)| ((end - start) * 1000.0).max(0.0)),
        "mark": http.marked,
        "comment": http.comment,
        "error": http.error.as_ref().map(|e| &e.msg),
    });
    detail["request"] = request_json(store, http, bodies != FlowBodies::None);
    detail["response"] = http.response.as_ref().map_or(Value::Null, |response| {
        let mut value = json!({
            "statusCode": response.status_code,
            "reason": response.reason_str(),
            "httpVersion": String::from_utf8_lossy(&response.http_version),
            "headers": header_pairs(&response.headers),
            "bodySize": response.body.size(),
        });
        if bodies == FlowBodies::All {
            attach_body(store, &mut value, &response.headers, &response.body);
        }
        value
    });
    detail["serverConn"] = server_conn_json(&http.server_conn);
    detail["tls"] = json!({
        "client": http.client_conn.tls.as_ref().map(tls_json),
        "server": http.server_conn.tls.as_ref().map(tls_json),
    });
    if let Some(ws) = &http.websocket {
        let total = ws.messages.len();
        let kept_omitted = total.saturating_sub(MAX_SCRIPT_MESSAGES) as u64;
        let messages: Vec<Value> = ws
            .messages
            .iter()
            .take(MAX_SCRIPT_MESSAGES)
            .map(|m| {
                let slice = &m.content[..m.content.len().min(MAX_SCRIPT_BODY_BYTES)];
                json!({
                    "fromClient": m.from_client,
                    "isText": m.is_text(),
                    "text": m.is_text().then(|| String::from_utf8_lossy(slice).into_owned()),
                    "base64": (!m.is_text()).then(|| STANDARD.encode(slice)),
                    "size": m.content.len(),
                    "truncated": m.content.len() > MAX_SCRIPT_BODY_BYTES,
                    "timestamp": m.timestamp,
                })
            })
            .collect();
        detail["websocketMessages"] = Value::Array(messages);
        detail["websocketOmitted"] = Value::from(ws.messages.omitted().messages + kept_omitted);
        detail["websocketOmittedBytes"] = Value::from(ws.messages.omitted().bytes);
    }
    if !http.rule_trace.steps().is_empty() || http.rule_trace.omitted() > 0 {
        let steps: Vec<Value> = http
            .rule_trace
            .steps()
            .iter()
            .map(|step| {
                json!({
                    "option": step.key.option,
                    "source": rule_source_label(&step.key.source),
                    "stage": rule_stage_label(step.stage),
                    "outcome": rule_outcome_label(step.outcome),
                })
            })
            .collect();
        detail["ruleTrace"] = json!({
            "steps": steps,
            "omitted": http.rule_trace.omitted(),
        });
    }
    detail
}

fn attach_transport_details(detail: &mut Value, tcp: &TcpFlow) {
    let total = tcp.messages.len();
    let kept_omitted = total.saturating_sub(MAX_SCRIPT_MESSAGES) as u64;
    let messages: Vec<Value> = tcp
        .messages
        .iter()
        .take(MAX_SCRIPT_MESSAGES)
        .map(|m| {
            let slice = &m.content[..m.content.len().min(MAX_SCRIPT_BODY_BYTES)];
            json!({
                "fromClient": m.from_client,
                "text": std::str::from_utf8(slice).ok(),
                "base64": STANDARD.encode(slice),
                "size": m.content.len(),
                "truncated": m.content.len() > MAX_SCRIPT_BODY_BYTES,
                "timestamp": m.timestamp,
            })
        })
        .collect();
    detail["tcpMessages"] = Value::Array(messages);
    detail["tcpOmitted"] = Value::from(tcp.messages.omitted().messages + kept_omitted);
    detail["tcpOmittedBytes"] = Value::from(tcp.messages.omitted().bytes);
    detail["serverConn"] = server_conn_json(&tcp.server_conn);
    detail["tls"] = json!({
        "client": tcp.client_conn.tls.as_ref().map(tls_json),
        "server": tcp.server_conn.tls.as_ref().map(tls_json),
    });
}

fn server_conn_json(conn: &ServerConn) -> Value {
    json!({
        "address": conn.address.as_ref().map(|(h, p)| format!("{h}:{p}")),
        "peername": conn.peername.map(|a| a.to_string()),
        "via": conn.via.as_deref(),
    })
}

fn tls_json(tls: &TlsInfo) -> Value {
    json!({
        "sni": tls.sni,
        "version": tls.tls_version,
        "cipher": tls.cipher,
        "alpn": tls.alpn.as_ref().map(|a| String::from_utf8_lossy(a).into_owned()),
    })
}

fn rule_source_label(source: &RuleSource) -> String {
    match source {
        RuleSource::Setting(idx) => format!("setting:{idx}"),
        RuleSource::Plugin(name) => format!("plugin:{name}"),
        RuleSource::Group { group, rule } => format!("group:{group}/{rule}"),
    }
}

fn rule_stage_label(stage: RuleStage) -> &'static str {
    match stage {
        RuleStage::RequestHeaders => "requestHeaders",
        RuleStage::Request => "request",
        RuleStage::ResponseHeaders => "responseHeaders",
        RuleStage::Response => "response",
    }
}

fn rule_outcome_label(outcome: RuleOutcome) -> &'static str {
    match outcome {
        RuleOutcome::Applied => "applied",
        RuleOutcome::Disabled => "disabled",
        RuleOutcome::FilterMismatch => "filterMismatch",
        RuleOutcome::PatternMismatch => "patternMismatch",
        RuleOutcome::Unchanged => "unchanged",
        RuleOutcome::Superseded => "superseded",
        RuleOutcome::Answered => "answered",
        RuleOutcome::Streamed => "streamed",
        RuleOutcome::Truncated => "truncated",
        RuleOutcome::EncodingFailed => "encodingFailed",
        RuleOutcome::FileUnavailable => "fileUnavailable",
        RuleOutcome::InvalidUrl => "invalidUrl",
        RuleOutcome::NoCookies => "noCookies",
        RuleOutcome::InvalidValue => "invalidValue",
    }
}

fn request_json(store: &FlowStore, http: &HttpFlow, include_body: bool) -> Value {
    let request = &http.request;
    let mut value = json!({
        "method": request.method_str(),
        "url": request.pretty_url(),
        "httpVersion": String::from_utf8_lossy(&request.http_version),
        "headers": header_pairs(&request.headers),
        "bodySize": request.body.size(),
    });
    if include_body {
        attach_body(store, &mut value, &request.headers, &request.body);
    }
    value
}

/// Adds `bodyText` or `bodyBase64`, reading a spilled body back from disk.
fn attach_body(store: &FlowStore, value: &mut Value, headers: &Headers, body: &Body) {
    let Ok(raw) = store.read_body(body) else {
        return;
    };
    let body = ScriptBody::new(headers, &raw);
    if let Some(text) = body.body_text {
        value["bodyText"] = Value::String(text);
    }
    if let Some(base64) = body.body_base64 {
        value["bodyBase64"] = Value::String(base64);
    }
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

/// Validates and constructs an [`HttpFlow`] from a `mitmora.importer` script specification.
pub(crate) fn build_imported_http_flow(spec: ImportedFlowSpec) -> Result<HttpFlow, String> {
    if !Headers::is_valid_name(spec.method.as_bytes()) {
        return Err(format!("invalid HTTP method `{}`", spec.method));
    }
    if !Headers::is_valid_value(spec.url.as_bytes()) {
        return Err("URL contains invalid control characters".into());
    }
    if let Some(ts) = spec.timestamp
        && (!ts.is_finite() || ts < 0.0)
    {
        return Err("timestamp must be a finite non-negative number".into());
    }
    let req_body = decode_imported_body(spec.request_body_text, spec.request_body_base64)?;
    let mut request = Request {
        host: String::new(),
        port: 80,
        method: bytes::Bytes::from(spec.method.into_bytes()),
        scheme: bytes::Bytes::from_static(b"http"),
        authority: bytes::Bytes::new(),
        path: bytes::Bytes::from_static(b"/"),
        http_version: bytes::Bytes::from_static(b"HTTP/1.1"),
        headers: build_imported_headers(&spec.request_headers)?,
        body: Body::Empty,
        trailers: None,
        stream: false,
        timestamp_start: spec.timestamp,
        timestamp_end: spec.timestamp,
    };
    request.set_url(&spec.url).map_err(|e| e.to_string())?;
    if !request.scheme.eq_ignore_ascii_case(b"http")
        && !request.scheme.eq_ignore_ascii_case(b"https")
    {
        return Err(format!(
            "unsupported URL scheme `{}` (only http and https are allowed)",
            String::from_utf8_lossy(&request.scheme)
        ));
    }
    if !req_body.is_empty() {
        request.set_body(req_body);
    }

    let now = spec.timestamp.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64())
    });
    let loopback = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
    let server = ServerConn::new(Some((request.host.clone(), request.port)));
    let mut flow = HttpFlow::new(
        ClientConn::new(loopback, loopback, now),
        server,
        request,
        now,
    );
    flow.live = false;
    if let Some(status) = spec.status_code {
        if !(100..=999).contains(&status) {
            return Err(format!("invalid status code {status}"));
        }
        let resp_headers = build_imported_headers(&spec.response_headers)?;
        let resp_body = decode_imported_body(spec.response_body_text, spec.response_body_base64)?;
        let mut response = Response::new(status, resp_headers, resp_body);
        if let Some(reason) = spec.reason {
            if !Headers::is_valid_value(reason.as_bytes()) {
                return Err("response reason contains invalid control characters".into());
            }
            response.reason = bytes::Bytes::from(reason.into_bytes());
        }
        response.timestamp_start = Some(now);
        response.timestamp_end = Some(now);
        flow.response = Some(response);
    }
    if let Some(mark) = spec.mark {
        flow.marked = mark;
    }
    if let Some(comment) = spec.comment {
        flow.comment = comment;
    }
    Ok(flow)
}

fn build_imported_headers(pairs: &[(String, String)]) -> Result<Headers, String> {
    let mut headers = Headers::new();
    for (k, v) in pairs {
        if !Headers::is_valid_name(k.as_bytes()) {
            return Err(format!("invalid header name `{k}`"));
        }
        if !Headers::is_valid_value(v.as_bytes()) {
            return Err(format!("invalid header value for `{k}`"));
        }
        headers.append(k.clone(), v.clone());
    }
    Ok(headers)
}

fn decode_imported_body(text: Option<String>, b64: Option<String>) -> Result<Vec<u8>, String> {
    match (text, b64) {
        (Some(_), Some(_)) => Err("give either bodyText or bodyBase64, not both".into()),
        (Some(text), None) => {
            if text.len() > MAX_SCRIPT_BODY_BYTES {
                return Err(format!(
                    "imported body is {} bytes, exceeding limit of {MAX_SCRIPT_BODY_BYTES} bytes",
                    text.len()
                ));
            }
            Ok(text.into_bytes())
        }
        (None, Some(b64)) => {
            let trimmed = b64.trim();
            if trimmed.len() / 4 * 3 > MAX_SCRIPT_BODY_BYTES + 4 {
                return Err(format!(
                    "imported base64 body exceeds limit of {MAX_SCRIPT_BODY_BYTES} bytes"
                ));
            }
            let decoded = STANDARD
                .decode(trimmed)
                .map_err(|e| format!("invalid base64 body: {e}"))?;
            if decoded.len() > MAX_SCRIPT_BODY_BYTES {
                return Err(format!(
                    "imported body is {} bytes, exceeding limit of {MAX_SCRIPT_BODY_BYTES} bytes",
                    decoded.len()
                ));
            }
            Ok(decoded)
        }
        (None, None) => Ok(Vec::new()),
    }
}
