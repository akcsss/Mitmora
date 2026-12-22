//! Bridge between QuickJS [`ScriptRuntime`] and [`FlowHookHandler`], converting HTTP/TCP flows
//! to JSON snapshots and applying validated mutations when `permissions.flows == Write`.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use mitmora_model::{FlowError, Headers, HttpFlow, Response, TcpFlow, utf8_prefix};
use mitmora_plugin_api::{FlowAccess, HookName, LocalId};
use mitmora_proxy::ClientHelloData;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::body::{MAX_SCRIPT_BODY_BYTES, ScriptBody};
use crate::builtin::FlowHookHandler;
use crate::script::ScriptRuntime;
use crate::storage::PluginLogLevel;

/// [`FlowHookHandler`] backed by a sandboxed QuickJS [`ScriptRuntime`].
pub(crate) struct ScriptFlowHook {
    pub(crate) activation: crate::PluginActivation,
    pub(crate) id: LocalId,
    pub(crate) runtime: Arc<ScriptRuntime>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct HttpFlowSnapshot {
    stage: String,
    id: String,
    client_ip: String,
    request: RequestSnapshot,
    response: Option<ResponseSnapshot>,
    mark: String,
    comment: String,
    intercepted: bool,
    websocket_message: Option<MessageSnapshot>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct RequestSnapshot {
    method: String,
    scheme: String,
    host: String,
    port: u16,
    path: String,
    url: String,
    headers: Vec<(String, String)>,
    #[serde(flatten)]
    body: ScriptBody,
    body_size: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ResponseSnapshot {
    status_code: u16,
    reason: String,
    headers: Vec<(String, String)>,
    #[serde(flatten)]
    body: ScriptBody,
    body_size: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct MessageSnapshot {
    from_client: bool,
    text: String,
    size: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TcpFlowSnapshot {
    stage: String,
    id: String,
    client_ip: String,
    server_host: Option<String>,
    server_port: Option<u16>,
    message: Option<MessageSnapshot>,
}

/// Optional mutation object returned by a script `mitmora.flowHook` handler.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FlowHookPatch {
    #[serde(default)]
    request: Option<RequestPatch>,
    #[serde(default)]
    response: Option<ResponsePatch>,
    /// Synthetic response short-circuiting upstream (e.g. API mock plugin).
    #[serde(default)]
    respond: Option<SyntheticResponse>,
    #[serde(default)]
    kill: bool,
    #[serde(default)]
    intercept: bool,
    #[serde(default)]
    mark: Option<String>,
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    drop_message: bool,
    #[serde(default)]
    message_text: Option<String>,
}

impl FlowHookPatch {
    /// Whether the patch attempts traffic mutations that require `flows: write`.
    fn has_write_mutations(&self) -> bool {
        self.request.is_some()
            || self.response.is_some()
            || self.respond.is_some()
            || self.kill
            || self.intercept
            || self.drop_message
            || self.message_text.is_some()
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RequestPatch {
    method: Option<String>,
    url: Option<String>,
    #[serde(default)]
    set_headers: Vec<(String, String)>,
    #[serde(default)]
    remove_headers: Vec<String>,
    body_text: Option<String>,
    body_base64: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ResponsePatch {
    status_code: Option<u16>,
    reason: Option<String>,
    #[serde(default)]
    set_headers: Vec<(String, String)>,
    #[serde(default)]
    remove_headers: Vec<String>,
    body_text: Option<String>,
    body_base64: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SyntheticResponse {
    status_code: u16,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body_text: Option<String>,
    body_base64: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TlsClientHelloPatch {
    ignore: Option<bool>,
}

#[async_trait]
impl FlowHookHandler for ScriptFlowHook {
    async fn http(&self, stage: HookName, flow: &mut HttpFlow) {
        let access = self.runtime.permissions().flows;
        if access == FlowAccess::None {
            return;
        }
        let snapshot = snapshot_http(stage, flow);
        let Ok(payload) = serde_json::to_value(snapshot) else {
            return;
        };
        if access < FlowAccess::Annotate {
            // The call is made for what the script does itself, such as counting.
            let _ = self.call(&payload).await;
            return;
        }
        let Some(patch) = self.patch::<FlowHookPatch>(&payload).await else {
            return;
        };
        if access == FlowAccess::Annotate {
            if patch.has_write_mutations() {
                self.warn("ignored traffic mutations because `flows` permission is `annotate`");
            }
            if let Some(mark) = patch.mark {
                flow.marked = mark;
            }
            if let Some(comment) = patch.comment {
                flow.comment = comment;
            }
            return;
        }
        if matches!(stage, HookName::Request | HookName::RequestHeaders)
            && patch.response.is_some()
            && flow.response.is_none()
        {
            self.warn(
                "returned `response` during request stage before an upstream response exists; \
                 use `respond` to send a synthetic response",
            );
        }
        if let Err(reason) = apply_http_patch(flow, patch) {
            self.warn(format_args!(
                "returned a patch that was not applied: {reason}"
            ));
        }
    }

    async fn tcp(&self, stage: HookName, flow: &mut TcpFlow) {
        let access = self.runtime.permissions().flows;
        if access == FlowAccess::None {
            return;
        }
        let last_msg = flow.messages.iter().next_back().map(|m| MessageSnapshot {
            from_client: m.from_client,
            text: message_text(&m.content),
            size: m.content.len(),
        });
        let snapshot = TcpFlowSnapshot {
            stage: stage_name(stage).to_owned(),
            id: flow.id.to_string(),
            client_ip: flow.client_conn.peername.ip().to_canonical().to_string(),
            server_host: flow.server_conn.address.as_ref().map(|(h, _)| h.clone()),
            server_port: flow.server_conn.address.as_ref().map(|(_, p)| *p),
            message: last_msg,
        };
        let Ok(payload) = serde_json::to_value(snapshot) else {
            return;
        };
        if access < FlowAccess::Annotate {
            let _ = self.call(&payload).await;
            return;
        }
        let Some(patch) = self.patch::<FlowHookPatch>(&payload).await else {
            return;
        };
        let mutates = patch.has_write_mutations();
        if let Some(mark) = patch.mark {
            flow.marked = mark;
        }
        if let Some(comment) = patch.comment {
            flow.comment = comment;
        }
        if access == FlowAccess::Annotate {
            if mutates {
                self.warn("ignored TCP mutations because `flows` permission is `annotate`");
            }
            return;
        }
        if patch.kill {
            flow.error = Some(FlowError::killed(now_secs()));
        }
        if let Some(last) = flow.messages.last_mut() {
            if patch.drop_message {
                last.content = Bytes::new();
            } else if let Some(text) = patch.message_text {
                last.content = Bytes::from(text.into_bytes());
            }
        }
    }

    async fn tls_clienthello(&self, data: &mut ClientHelloData) {
        let access = self.runtime.permissions().flows;
        if access == FlowAccess::None {
            return;
        }
        let payload = serde_json::json!({
            "stage": "tlsClienthello",
            "sni": data.client_hello.server_name,
            "alpn": data.client_hello.alpn_protocols.iter().map(|a| String::from_utf8_lossy(a).into_owned()).collect::<Vec<_>>(),
            "server": data.server.address.as_ref().map(|(h, p)| format!("{h}:{p}")),
        });
        if access < FlowAccess::Write {
            let _ = self.call(&payload).await;
        } else if let Some(patch) = self.patch::<TlsClientHelloPatch>(&payload).await
            && let Some(ignore) = patch.ignore
        {
            data.ignore_connection = ignore;
        }
    }
}

impl ScriptFlowHook {
    /// Runs the hook. Nothing of a call that failed or timed out, or whose plugin was stopped
    /// meanwhile, is applied.
    async fn call(&self, payload: &serde_json::Value) -> Option<serde_json::Value> {
        let called = self
            .runtime
            .call("flowHook", self.id.as_str(), payload)
            .await;
        called.ok().filter(|_| self.activation.is_active())
    }

    /// Runs the hook and reads the patch it returns, if any.
    async fn patch<T: DeserializeOwned>(&self, payload: &serde_json::Value) -> Option<T> {
        let value = self.call(payload).await.filter(|value| !value.is_null())?;
        serde_json::from_value(value)
            .inspect_err(|error| self.warn(format_args!("returned invalid patch: {error}")))
            .ok()
    }

    /// Tells the author of the plugin why something it asked for did not happen.
    fn warn(&self, problem: impl std::fmt::Display) {
        let message = format!("flow hook `{}` {problem}", self.id);
        tracing::warn!(plugin = %self.runtime.plugin_id(), "{message}");
        self.runtime.logs().push(PluginLogLevel::Warn, message);
    }
}

/// The text of a WebSocket or TCP message, up to the limit for bodies.
fn message_text(content: &[u8]) -> String {
    String::from_utf8_lossy(utf8_prefix(content, MAX_SCRIPT_BODY_BYTES)).into_owned()
}

fn snapshot_http(stage: HookName, flow: &HttpFlow) -> HttpFlowSnapshot {
    let req_body = ScriptBody::new(&flow.request.headers, flow.request.body.as_bytes());
    let resp_snap = flow.response.as_ref().map(|resp| ResponseSnapshot {
        status_code: resp.status_code,
        reason: resp.reason_str().into_owned(),
        headers: headers_to_pairs(&resp.headers),
        body: ScriptBody::new(&resp.headers, resp.body.as_bytes()),
        body_size: resp.body.size(),
    });
    let ws_msg = flow
        .websocket
        .as_ref()
        .and_then(|ws| ws.messages.iter().next_back())
        .map(|m| MessageSnapshot {
            from_client: m.from_client,
            text: message_text(&m.content),
            size: m.content.len(),
        });

    HttpFlowSnapshot {
        stage: stage_name(stage).to_owned(),
        id: flow.id.to_string(),
        client_ip: flow.client_conn.peername.ip().to_canonical().to_string(),
        request: RequestSnapshot {
            method: flow.request.method_str().into_owned(),
            scheme: String::from_utf8_lossy(&flow.request.scheme).into_owned(),
            host: flow.request.host.clone(),
            port: flow.request.port,
            path: String::from_utf8_lossy(&flow.request.path).into_owned(),
            url: flow.request.pretty_url(),
            headers: headers_to_pairs(&flow.request.headers),
            body: req_body,
            body_size: flow.request.body.size(),
        },
        response: resp_snap,
        mark: flow.marked.clone(),
        comment: flow.comment.clone(),
        intercepted: flow.intercepted,
        websocket_message: ws_msg,
    }
}

fn apply_http_patch(flow: &mut HttpFlow, mut patch: FlowHookPatch) -> Result<(), &'static str> {
    use crate::body::replacement;
    // Decode first: an invalid response must not leave an already modified request behind.
    let request = if let Some(req) = &mut patch.request {
        replacement(req.body_text.take(), req.body_base64.take())?
    } else {
        None
    };
    let synth_body = match &mut patch.respond {
        Some(synth) => replacement(synth.body_text.take(), synth.body_base64.take())?,
        None => None,
    };
    let response = match &mut patch.response {
        Some(resp) if patch.respond.is_none() => {
            replacement(resp.body_text.take(), resp.body_base64.take())?
        }
        _ => None,
    };
    if request.is_some() && (flow.request.stream || flow.request.body.is_truncated())
        || response.is_some()
            && flow
                .response
                .as_ref()
                .is_some_and(|r| r.stream || r.body.is_truncated())
    {
        return Err("a streamed or partial body cannot be replaced");
    }
    if let Some(url) = patch.request.as_mut().and_then(|req| req.url.take()) {
        let request = &mut flow.request;
        request.set_url(&url).map_err(|_| "invalid request url")?;
    }
    if patch.kill {
        flow.error = Some(FlowError::killed(now_secs()));
    }
    if patch.intercept {
        flow.intercept();
    }
    if let Some(mark) = patch.mark {
        flow.marked = mark;
    }
    if let Some(comment) = patch.comment {
        flow.comment = comment;
    }
    if let Some(req) = patch.request {
        if let Some(method) = req.method {
            flow.request.method = Bytes::from(method.into_bytes());
        }
        for name in req.remove_headers {
            flow.request.headers.remove(&name);
        }
        for (k, v) in req.set_headers {
            flow.request.headers.set(&k, v.into_bytes());
        }
        if let Some(bytes) = request {
            flow.request.headers.remove("Transfer-Encoding");
            flow.request.headers.remove("Content-Encoding");
            flow.request.set_body(bytes);
        }
    }
    if let Some(synth) = patch.respond {
        let mut headers = Headers::new();
        for (k, v) in synth.headers {
            headers.append(k.into_bytes(), v.into_bytes());
        }
        headers.remove("Transfer-Encoding");
        let mut resp = Response::new(synth.status_code, headers, synth_body.unwrap_or_default());
        if let Some(reason) = synth.reason {
            resp.reason = Bytes::from(reason.into_bytes());
        }
        flow.response = Some(resp);
    } else if let Some(resp_patch) = patch.response
        && let Some(resp) = flow.response.as_mut()
    {
        if let Some(code) = resp_patch.status_code {
            resp.status_code = code;
        }
        if let Some(reason) = resp_patch.reason {
            resp.reason = Bytes::from(reason.into_bytes());
        }
        for name in resp_patch.remove_headers {
            resp.headers.remove(&name);
        }
        for (k, v) in resp_patch.set_headers {
            resp.headers.set(&k, v.into_bytes());
        }
        if let Some(bytes) = response {
            resp.headers.remove("Transfer-Encoding");
            resp.headers.remove("Content-Encoding");
            resp.set_body(bytes);
        }
    }
    if let Some(ws) = flow.websocket.as_mut()
        && let Some(last) = ws.messages.last_mut()
    {
        if patch.drop_message {
            last.dropped = true;
        } else if let Some(text) = patch.message_text {
            last.content = Bytes::from(text.into_bytes());
        }
    }
    Ok(())
}

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn headers_to_pairs(headers: &Headers) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            (
                String::from_utf8_lossy(k).into_owned(),
                String::from_utf8_lossy(v).into_owned(),
            )
        })
        .collect()
}

fn stage_name(stage: HookName) -> &'static str {
    match stage {
        HookName::HttpConnect => "httpConnect",
        HookName::TlsClienthello => "tlsClienthello",
        HookName::RequestHeaders => "requestHeaders",
        HookName::Request => "request",
        HookName::ResponseHeaders => "responseHeaders",
        HookName::Response => "response",
        HookName::Error => "error",
        HookName::WebsocketStart => "websocketStart",
        HookName::WebsocketMessage => "websocketMessage",
        HookName::WebsocketEnd => "websocketEnd",
        HookName::TcpStart => "tcpStart",
        HookName::TcpMessage => "tcpMessage",
        HookName::TcpEnd => "tcpEnd",
        HookName::TcpError => "tcpError",
    }
}

#[cfg(test)]
mod sdk_contract {
    use super::*;

    const SDK: &str = include_str!("../../../plugins/sdk/mitmora-plugin.d.ts");

    /// The SDK declares, by name, every field the host sends to a flow hook.
    fn assert_declared(value: &serde_json::Value, interface: &str) {
        let start = SDK
            .find(&format!("interface {interface} {{"))
            .unwrap_or_else(|| panic!("`{interface}` is missing from the SDK"));
        let body = &SDK[start..start + SDK[start..].find('}').unwrap_or(0)];
        for key in value.as_object().into_iter().flat_map(|map| map.keys()) {
            assert!(
                body.contains(&format!("{key}:")) || body.contains(&format!("{key}?:")),
                "`{interface}.{key}` is sent by the host but not declared in the SDK"
            );
        }
    }

    #[test]
    fn a_patch_with_an_invalid_url_changes_nothing_and_says_so() {
        let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 1));
        let head = b"GET http://a.test/x HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let request = mitmora_proto::http1::parse_request_head(head).unwrap();
        let client = mitmora_model::ClientConn::new(peer, peer, 0.0);
        let server = mitmora_model::ServerConn::new(None);
        let mut flow = HttpFlow::new(client, server, request, 0.0);
        let before = flow.clone();
        let patch = |url: &str| -> FlowHookPatch {
            serde_json::from_value(serde_json::json!({
                "mark": "seen", "request": { "url": url, "bodyText": "new" },
            }))
            .unwrap()
        };
        let refused = apply_http_patch(&mut flow, patch("not a url"));
        assert_eq!(refused, Err("invalid request url"));
        assert_eq!(flow, before);
        assert_eq!(
            apply_http_patch(&mut flow, patch("https://b.test/y")),
            Ok(())
        );
        assert_eq!(flow.request.url(), "https://b.test/y");
        assert_eq!(flow.marked, "seen");
    }

    #[test]
    fn tcp_and_http_hook_payloads_match_the_sdk_declarations() {
        let tcp = TcpFlowSnapshot {
            stage: "tcpMessage".into(),
            id: "1".into(),
            client_ip: "192.0.2.1".into(),
            server_host: Some("h".into()),
            server_port: Some(1),
            message: Some(MessageSnapshot {
                from_client: true,
                text: "x".into(),
                size: 1,
            }),
        };
        let tcp = serde_json::to_value(tcp).unwrap();
        assert_declared(&tcp, "TcpFlowSnapshot");
        assert_declared(&tcp["message"], "MessageSnapshot");
        assert!(SDK.contains("interface TlsClientHelloPatch"));
        for key in ["sni", "alpn", "server"] {
            assert!(SDK.contains(&format!("  {key}:")), "{key}");
        }
    }
}
