//! `FlowService` implementation on [`Runtime`].

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use mitmora_contentview::Metadata as ViewMetadata;
use mitmora_filter::{ContentDecoder, Filter, FlowRef};
use mitmora_formats::ExportFormat;
use mitmora_model::{Body, Flow, FlowId, Headers, HttpFlow, Response};
use mitmora_plugins::{BusEvent, PluginHost, PluginLogLevel};

use crate::Runtime;
use crate::service::{
    ContentViewInfo, ContentViewOutput, FlowDiff, FlowFileImportSummary, FlowPatch, FlowService,
    HeaderDiff, MessagePatch, ServiceError,
};

/// Upper bound on decoded body size when filtering, searching or rendering (16 MiB).
const MAX_DECODED_BYTES: usize = 16 << 20;

/// Inspection can fall back to raw bytes. The editor must never re-encode that fallback.
#[derive(Clone, Debug, Default)]
pub struct InspectedBody {
    /// Bytes used by content views and search.
    pub bytes: Bytes,
    /// Whether these are decoded bytes that can be safely edited.
    pub decoded: bool,
}

impl Runtime {
    /// Decode once for the inspector, retaining the original if the codec or size limit fails.
    ///
    /// Runs built-in `Content-Encoding` decoders first and then gives active `mitmora.bodyCodec`
    /// plugins a chance to decode custom encodings or content types for inspection and search.
    pub fn inspect_body(
        &self,
        headers: &Headers,
        body: &Body,
    ) -> Result<InspectedBody, ServiceError> {
        let raw = self.read_body(body)?;
        if raw.is_empty() {
            return Ok(InspectedBody {
                bytes: raw,
                decoded: true,
            });
        }
        let encoding = headers
            .get_str("content-encoding")
            .map(str::trim)
            .filter(|e| !e.is_empty() && !e.eq_ignore_ascii_case("identity"));
        let (stage_bytes, stage_decoded, encoding_consumed) = match encoding {
            Some(enc) => match mitmora_proto::encoding::decode(&raw, enc, MAX_DECODED_BYTES) {
                Ok(bytes) => (Bytes::from(bytes), true, true),
                Err(_) => (raw, false, false),
            },
            None => (raw, true, false),
        };
        let host = self.plugins.host();
        let codec_encoding = if encoding_consumed { None } else { encoding };
        if let Some(plugin_bytes) =
            try_plugin_body_codecs(&host, headers, codec_encoding, &stage_bytes)
        {
            return Ok(InspectedBody {
                bytes: Bytes::from(plugin_bytes),
                // Custom plugin codecs are inspect-only; keep original bytes immutable in editor.
                decoded: false,
            });
        }
        Ok(InspectedBody {
            bytes: stage_bytes,
            decoded: stage_decoded,
        })
    }

    /// Applies edits to a private copy for clipboard and file export. No store events are emitted.
    pub fn preview_edits(&self, id: FlowId, patch: &FlowPatch) -> Result<HttpFlow, ServiceError> {
        let stored = self
            .store
            .get(id)
            .ok_or_else(|| ServiceError::flow_not_found(id))?;
        let Flow::Http(http) = stored.as_ref() else {
            return Err(ServiceError::new(
                "not_http_flow",
                "only HTTP flows can be edited",
            ));
        };
        let mut edited = http.clone();
        apply_patch(&mut edited, patch)?;
        Ok(edited)
    }

    pub(crate) fn compare_http(
        &self,
        l: &HttpFlow,
        r: &HttpFlow,
    ) -> Result<FlowDiff, ServiceError> {
        let l_method = l.request.method_str().into_owned();
        let r_method = r.request.method_str().into_owned();
        let l_url = l.request.pretty_url();
        let r_url = r.request.pretty_url();
        let l_status = l.response.as_ref().map(|resp| resp.status_code);
        let r_status = r.response.as_ref().map(|resp| resp.status_code);

        let l_req_body = self.decode_body(&l.request.headers, &l.request.body)?;
        let r_req_body = self.decode_body(&r.request.headers, &r.request.body)?;
        let l_resp_body = match &l.response {
            Some(resp) => self.decode_body(&resp.headers, &resp.body)?,
            None => Bytes::new(),
        };
        let r_resp_body = match &r.response {
            Some(resp) => self.decode_body(&resp.headers, &resp.body)?,
            None => Bytes::new(),
        };
        let empty = Headers::new();
        let l_resp_headers = l.response.as_ref().map_or(&empty, |resp| &resp.headers);
        let r_resp_headers = r.response.as_ref().map_or(&empty, |resp| &resp.headers);

        Ok(FlowDiff {
            left_id: l.id.to_string(),
            right_id: r.id.to_string(),
            method: (l_method != r_method).then_some((l_method, r_method)),
            url: (l_url != r_url).then_some((l_url, r_url)),
            status_code: (l_status != r_status).then_some((l_status, r_status)),
            request_headers: diff_headers(&l.request.headers, &r.request.headers),
            response_headers: diff_headers(l_resp_headers, r_resp_headers),
            request_body_diff: diff_text_lines(&l_req_body, &r_req_body),
            response_body_diff: diff_text_lines(&l_resp_body, &r_resp_body),
        })
    }
}

/// Runs matching active `mitmora.bodyCodec` plugins on `data`, returning the first decoded output.
///
/// `effective_encoding` is `None` when a built-in decoder already stripped `Content-Encoding`,
/// preventing codecs registered for standard encodings from double-decoding plain bytes.
fn try_plugin_body_codecs(
    host: &PluginHost,
    headers: &Headers,
    effective_encoding: Option<&str>,
    data: &[u8],
) -> Option<Vec<u8>> {
    if data.is_empty() {
        return None;
    }
    let content_type = headers.get_str("content-type").map(str::trim);
    let codecs = host.find_body_codecs(effective_encoding, content_type);
    for (plugin_id, codec_id) in codecs {
        match host.invoke_body_codec_blocking(
            &plugin_id,
            &codec_id,
            effective_encoding,
            content_type,
            data,
        ) {
            Ok(Some(decoded)) => return Some(decoded),
            Ok(None) => {}
            Err(err) => {
                tracing::debug!(plugin = %plugin_id, codec = %codec_id, %err, "bodyCodec skipped");
            }
        }
    }
    None
}

/// Decoder passed to `mitmora-filter` so `~b` matches decoded bodies (including spilled bodies
/// and plugin `mitmora.bodyCodec` decoders) and `~ext` evaluates `mitmora.filterPredicate`.
struct ProtoDecoder<'s> {
    store: &'s mitmora_store::FlowStore,
    host: Option<&'s PluginHost>,
}

impl ContentDecoder for ProtoDecoder<'_> {
    fn decode<'a>(&self, encoding: &str, body: &'a [u8]) -> Option<std::borrow::Cow<'a, [u8]>> {
        mitmora_proto::encoding::decode(body, encoding, MAX_DECODED_BYTES)
            .ok()
            .map(std::borrow::Cow::Owned)
    }

    fn decode_body<'a>(
        &self,
        headers: &Headers,
        body: &'a [u8],
    ) -> Option<std::borrow::Cow<'a, [u8]>> {
        let encoding = headers
            .get_str("content-encoding")
            .map(str::trim)
            .filter(|e| !e.is_empty() && !e.eq_ignore_ascii_case("identity"));
        let standard = encoding.and_then(|enc| self.decode(enc, body));
        if let Some(host) = self.host {
            let input: &[u8] = standard.as_deref().unwrap_or(body);
            let codec_encoding = if standard.is_some() { None } else { encoding };
            if let Some(plugin_decoded) =
                try_plugin_body_codecs(host, headers, codec_encoding, input)
            {
                return Some(std::borrow::Cow::Owned(plugin_decoded));
            }
        }
        standard
    }

    fn load(&self, body: &Body) -> Option<Vec<u8>> {
        self.store.read_body(body).ok().map(|bytes| bytes.to_vec())
    }

    fn eval_extension(&self, name: &str, arg: Option<&str>, flow: FlowRef<'_>) -> bool {
        let Some(host) = self.host else {
            return false;
        };
        let Some((plugin_id, pred_id, effective_arg)) = host.resolve_filter_predicate(name, arg)
        else {
            return false;
        };
        let flow_json = match flow {
            FlowRef::Http(http) => crate::plugins::flow_source::http_flow_detail_json(
                self.store,
                http,
                mitmora_plugins::FlowBodies::None,
            ),
            FlowRef::Tcp(tcp) => serde_json::json!({
                "id": tcp.id.to_string(),
                "type": "tcp",
                "clientIp": tcp.client_conn.peername.ip().to_canonical(),
                "mark": tcp.marked,
                "comment": tcp.comment,
            }),
            FlowRef::Udp(udp) => serde_json::json!({
                "id": udp.id.to_string(),
                "type": "udp",
                "clientIp": udp.client_conn.peername.ip().to_canonical(),
                "mark": udp.marked,
                "comment": udp.comment,
            }),
            FlowRef::Dns(dns) => serde_json::json!({
                "id": dns.id.to_string(),
                "type": "dns",
                "clientIp": dns.client_conn.peername.ip().to_canonical(),
                "mark": dns.marked,
                "comment": dns.comment,
            }),
        };
        host.invoke_filter_predicate_blocking(&plugin_id, &pred_id, effective_arg, &flow_json)
            .unwrap_or(false)
    }
}

fn edit_rejection(runtime: &Runtime, id: FlowId) -> ServiceError {
    if runtime.store.get(id).is_some() {
        ServiceError::new(
            "flow_body_budget",
            "The edited flow and its undo snapshot exceed the flow store body budget",
        )
    } else {
        ServiceError::flow_not_found(id)
    }
}

pub(crate) fn materialize_http_flow(
    store: &mitmora_store::FlowStore,
    flow: &mut HttpFlow,
) -> Result<(), ServiceError> {
    if matches!(flow.request.body, Body::Spilled { .. }) {
        let bytes = store.read_body(&flow.request.body).map_err(|err| {
            ServiceError::new(
                "spilled_body_unavailable",
                format!("cannot read spilled request body: {err}"),
            )
        })?;
        flow.request.body = Body::from(bytes);
    }
    if let Some(resp) = &mut flow.response
        && matches!(resp.body, Body::Spilled { .. })
    {
        let bytes = store.read_body(&resp.body).map_err(|err| {
            ServiceError::new(
                "spilled_body_unavailable",
                format!("cannot read spilled response body: {err}"),
            )
        })?;
        resp.body = Body::from(bytes);
    }
    Ok(())
}

pub(crate) fn flow_matches_with_host(
    store: &mitmora_store::FlowStore,
    host: Option<&PluginHost>,
    flow: &Flow,
    filter: &Filter,
) -> bool {
    let decoder = ProtoDecoder { store, host };
    FlowRef::of(flow).is_some_and(|flow| filter.matches_with(flow, &decoder))
}

pub(crate) fn apply_patch(flow: &mut HttpFlow, patch: &FlowPatch) -> Result<(), ServiceError> {
    if let Some(req_patch) = &patch.request {
        apply_request_patch(flow, req_patch)?;
    }
    if let Some(resp_patch) = &patch.response {
        apply_response_patch(flow, resp_patch)?;
    }
    if let Some(marked) = &patch.marked {
        flow.marked = marked.clone();
    }
    if let Some(comment) = &patch.comment {
        flow.comment = comment.clone();
    }
    Ok(())
}

fn apply_request_patch(flow: &mut HttpFlow, patch: &MessagePatch) -> Result<(), ServiceError> {
    if let Some(method) = &patch.method {
        if !Headers::is_valid_name(method.as_bytes()) {
            return Err(ServiceError::new(
                "invalid_method",
                "HTTP method contains invalid characters",
            ));
        }
        flow.request.method = Bytes::copy_from_slice(method.as_bytes());
    }
    if let Some(url) = &patch.url {
        if !Headers::is_valid_value(url.as_bytes()) {
            return Err(ServiceError::new(
                "invalid_url",
                "URL must not contain CR, LF, or NUL",
            ));
        }
        flow.request
            .set_url(url)
            .map_err(|err| ServiceError::new("invalid_url", err.to_string()))?;
    }
    if let Some(headers) = &patch.headers {
        let built = build_headers(headers)?;
        flow.request.headers = built;
    }
    apply_header_edits(&mut flow.request.headers, patch)?;
    if let Some(body) = patch_body(&flow.request.headers, patch)? {
        flow.request.set_body(body);
    }
    Ok(())
}

/// The raw body a patch asks for: `decoded_body` re-encoded with the message's
/// `Content-Encoding`, or the raw `body` as given.
fn patch_body(headers: &Headers, patch: &MessagePatch) -> Result<Option<Vec<u8>>, ServiceError> {
    let Some(decoded) = &patch.decoded_body else {
        return Ok(patch.body.clone());
    };
    match headers.get_str("content-encoding") {
        Some(encoding) if !encoding.trim().is_empty() => {
            mitmora_proto::encoding::encode(decoded, encoding)
                .map(Some)
                .map_err(|err| {
                    ServiceError::new(
                        "invalid_body",
                        format!("cannot re-encode edited body as `{encoding}`: {err}"),
                    )
                })
        }
        _ => Ok(Some(decoded.clone())),
    }
}

fn apply_response_patch(flow: &mut HttpFlow, patch: &MessagePatch) -> Result<(), ServiceError> {
    if flow.response.is_none()
        && let Some(status) = patch.status_code
    {
        let headers = match &patch.headers {
            Some(pairs) => build_headers(pairs)?,
            None => Headers::new(),
        };
        // Status, reason and body are filled in below like for an existing response.
        flow.response = Some(Response::new(status, headers, Vec::new()));
    }
    if let Some(resp) = &mut flow.response {
        if let Some(status) = patch.status_code {
            resp.status_code = status;
        }
        if let Some(reason) = &patch.reason {
            if !Headers::is_valid_value(reason.as_bytes()) {
                return Err(ServiceError::new(
                    "invalid_reason",
                    "response reason phrase must not contain CR, LF, or NUL",
                ));
            }
            resp.reason = Bytes::copy_from_slice(reason.as_bytes());
        }
        if let Some(headers) = &patch.headers {
            resp.headers = build_headers(headers)?;
        }
        apply_header_edits(&mut resp.headers, patch)?;
        if let Some(body) = patch_body(&resp.headers, patch)? {
            resp.set_body(body);
        }
    }
    Ok(())
}

fn apply_header_edits(headers: &mut Headers, patch: &MessagePatch) -> Result<(), ServiceError> {
    if let Some(removals) = &patch.remove_headers {
        for name in removals {
            headers.remove(name);
        }
    }
    if let Some(updates) = &patch.set_headers {
        for (k, v) in updates {
            if !Headers::is_valid_name(k.as_bytes()) {
                return Err(ServiceError::new(
                    "invalid_header",
                    format!("invalid HTTP header name `{k}`"),
                ));
            }
            if !Headers::is_valid_value(v.as_bytes()) {
                return Err(ServiceError::new(
                    "invalid_header",
                    format!("HTTP header `{k}` value must not contain CR, LF, or NUL"),
                ));
            }
            headers.set(k, v.clone());
        }
    }
    Ok(())
}

fn build_headers(pairs: &[(String, String)]) -> Result<Headers, ServiceError> {
    let mut headers = Headers::new();
    for (k, v) in pairs {
        if !Headers::is_valid_name(k.as_bytes()) {
            return Err(ServiceError::new(
                "invalid_header",
                format!("invalid HTTP header name `{k}`"),
            ));
        }
        if !Headers::is_valid_value(v.as_bytes()) {
            return Err(ServiceError::new(
                "invalid_header",
                format!("HTTP header `{k}` value must not contain CR, LF, or NUL"),
            ));
        }
        headers.append(k.clone(), v.clone());
    }
    Ok(headers)
}

fn diff_headers(left: &Headers, right: &Headers) -> Vec<HeaderDiff> {
    let mut keys: BTreeMap<String, String> = BTreeMap::new();
    for (k, _) in left.iter().chain(right.iter()) {
        let name = String::from_utf8_lossy(k).into_owned();
        keys.entry(name.to_ascii_lowercase()).or_insert(name);
    }
    let collect = |headers: &Headers, lower: &str| -> Vec<String> {
        headers
            .iter()
            .filter(|(k, _)| String::from_utf8_lossy(k).eq_ignore_ascii_case(lower))
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
            .collect()
    };
    let mut out = Vec::new();
    for (lower, display_name) in keys {
        let l = collect(left, &lower);
        let r = collect(right, &lower);
        if l != r {
            out.push(HeaderDiff {
                name: display_name,
                left: l,
                right: r,
            });
        }
    }
    out
}

/// Computes a line-oriented diff using LCS (with prefix/suffix trimming and a DP table cap
/// for very large inputs) so insertions or deletions do not misalign all following lines.
fn diff_text_lines(left: &[u8], right: &[u8]) -> Vec<String> {
    if left == right {
        return Vec::new();
    }
    let l_text = String::from_utf8_lossy(left);
    let r_text = String::from_utf8_lossy(right);
    let l_all: Vec<&str> = l_text.lines().collect();
    let r_all: Vec<&str> = r_text.lines().collect();

    let mut prefix = 0;
    while prefix < l_all.len() && prefix < r_all.len() && l_all[prefix] == r_all[prefix] {
        prefix += 1;
    }
    let mut suffix = 0;
    while prefix + suffix < l_all.len()
        && prefix + suffix < r_all.len()
        && l_all[l_all.len() - 1 - suffix] == r_all[r_all.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let l_lines = &l_all[prefix..l_all.len() - suffix];
    let r_lines = &r_all[prefix..r_all.len() - suffix];
    let m = l_lines.len();
    let n = r_lines.len();
    const MAX_LCS_CELLS: usize = 2_000_000;
    if m.saturating_mul(n) > MAX_LCS_CELLS {
        let mut diff = Vec::with_capacity(m + n);
        for l in l_lines {
            diff.push(format!("- {l}"));
        }
        for r in r_lines {
            diff.push(format!("+ {r}"));
        }
        return diff;
    }

    let stride = n + 1;
    let mut dp = vec![0u32; (m + 1) * stride];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i * stride + j] = if l_lines[i] == r_lines[j] {
                dp[(i + 1) * stride + (j + 1)] + 1
            } else {
                dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
            };
        }
    }

    let mut diff = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < m && j < n {
        if l_lines[i] == r_lines[j] {
            i += 1;
            j += 1;
        } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
            diff.push(format!("- {}", l_lines[i]));
            i += 1;
        } else {
            diff.push(format!("+ {}", r_lines[j]));
            j += 1;
        }
    }
    while i < m {
        diff.push(format!("- {}", l_lines[i]));
        i += 1;
    }
    while j < n {
        diff.push(format!("+ {}", r_lines[j]));
        j += 1;
    }
    diff
}

#[async_trait]
impl FlowService for Runtime {
    fn list(
        &self,
        filter: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<Arc<Flow>>, ServiceError> {
        let compiled = match filter.map(str::trim).filter(|s| !s.is_empty()) {
            Some(expr) => {
                Some(Filter::parse(expr).map_err(|err| ServiceError::invalid_filter(&err))?)
            }
            None => None,
        };
        let Some(compiled) = compiled else {
            return Ok(self.store.list(offset, limit));
        };
        let host = self.plugins.host();
        let matched = self
            .store
            .all()
            .into_iter()
            .filter(|flow| flow_matches_with_host(&self.store, Some(&host), flow, &compiled))
            .skip(offset)
            .take(limit)
            .collect();
        Ok(matched)
    }

    fn count(&self, filter: Option<&str>) -> Result<usize, ServiceError> {
        let Some(expr) = filter.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(self.store.len());
        };
        let compiled = Filter::parse(expr).map_err(|err| ServiceError::invalid_filter(&err))?;
        let host = self.plugins.host();
        Ok(self
            .store
            .all()
            .iter()
            .filter(|flow| flow_matches_with_host(&self.store, Some(&host), flow, &compiled))
            .count())
    }

    fn all_flows(&self) -> Vec<Arc<Flow>> {
        self.store.all()
    }

    fn validate_filter(&self, expr: &str) -> Result<(), mitmora_filter::ParseError> {
        if expr.trim().is_empty() {
            return Ok(());
        }
        Filter::parse(expr).map(|_| ())
    }

    fn get(&self, id: FlowId) -> Option<Arc<Flow>> {
        self.store.get(id)
    }

    fn is_modified(&self, id: FlowId) -> bool {
        self.store.is_modified(id)
    }

    fn search(&self, query: &str, limit: usize) -> Vec<FlowId> {
        let needle = query.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return Vec::new();
        }
        self.store
            .all()
            .into_iter()
            .filter(|flow| self.matches_text(flow, &needle))
            .take(limit)
            .map(|flow| flow.id())
            .collect()
    }

    fn read_body(&self, body: &Body) -> Result<Bytes, ServiceError> {
        self.store
            .read_body(body)
            .map_err(|err| ServiceError::new("body_read_failed", err.to_string()))
    }

    fn decode_body(&self, headers: &Headers, body: &Body) -> Result<Bytes, ServiceError> {
        Ok(self.inspect_body(headers, body)?.bytes)
    }

    fn content_views(&self) -> Vec<ContentViewInfo> {
        self.content_views
            .views()
            .iter()
            .map(|view| ContentViewInfo {
                id: view.id().to_owned(),
                name: view.name().to_owned(),
            })
            .collect()
    }

    fn render_content(
        &self,
        view_id: Option<&str>,
        data: &[u8],
        content_type: Option<&str>,
        grpc_encoding: Option<&str>,
    ) -> Result<(String, ContentViewOutput), ServiceError> {
        let meta = ViewMetadata {
            content_type,
            grpc_encoding,
        };
        if let Some(id) = view_id.filter(|id| !id.is_empty() && *id != "auto") {
            let rendered = self
                .content_views
                .render_by_id(id, data, &meta)
                .map_err(|err| ServiceError::new("contentview_error", err.to_string()))?;
            Ok((id.to_owned(), rendered))
        } else {
            let (chosen, rendered) = self.content_views.render_auto(data, &meta);
            Ok((chosen.to_owned(), rendered))
        }
    }

    fn export_flow(&self, id: FlowId, format: ExportFormat) -> Result<String, ServiceError> {
        let flow = self
            .store
            .get(id)
            .ok_or_else(|| ServiceError::flow_not_found(id))?;
        let Flow::Http(http) = flow.as_ref() else {
            return Err(ServiceError::new(
                "not_http_flow",
                "only HTTP flows can be exported",
            ));
        };
        self.format_message(http, format)
    }

    fn prepare_export(&self, ids: Option<&[FlowId]>) -> crate::FlowBatch {
        crate::FlowBatch::new(Arc::clone(&self.store), ids)
    }

    fn export_har(&self, ids: &[FlowId], path: &std::path::Path) -> Result<usize, ServiceError> {
        self.prepare_export(Some(ids))
            .write(path, crate::BatchFormat::Har)
            .map(|r| r.count)
    }

    fn import_har(&self, path: &std::path::Path) -> Result<FlowFileImportSummary, ServiceError> {
        super::har::import(&self.store, &self.bus, path)
    }

    fn write_flow_file(
        &self,
        ids: &[FlowId],
        format: crate::FlowFileFormat,
        output: &mut dyn std::io::Write,
    ) -> Result<usize, ServiceError> {
        match format {
            crate::FlowFileFormat::Mitm => crate::flow_file::write(&self.store, ids, output),
            crate::FlowFileFormat::Har => super::har::write_flows(&self.store, ids, output),
        }
        .map_err(|error| ServiceError::new("flow_file_write_failed", error.to_string()))
    }

    fn read_flow_file(
        &self,
        format: crate::FlowFileFormat,
        input: &mut dyn std::io::Read,
    ) -> Result<FlowFileImportSummary, ServiceError> {
        match format {
            crate::FlowFileFormat::Mitm => crate::flow_file::read(&self.store, input),
            crate::FlowFileFormat::Har => super::har::read_flows(&self.store, &self.bus, input),
        }
    }

    fn diff_flows(&self, left: FlowId, right: FlowId) -> Result<FlowDiff, ServiceError> {
        let left_flow = self
            .store
            .get(left)
            .ok_or_else(|| ServiceError::flow_not_found(left))?;
        let right_flow = self
            .store
            .get(right)
            .ok_or_else(|| ServiceError::flow_not_found(right))?;
        let (Flow::Http(l), Flow::Http(r)) = (left_flow.as_ref(), right_flow.as_ref()) else {
            return Err(ServiceError::new(
                "not_http_flow",
                "both flows must be HTTP flows to diff",
            ));
        };

        self.compare_http(l, r)
    }

    fn set_mark(&self, id: FlowId, mark: String) -> Result<Arc<Flow>, ServiceError> {
        self.store
            .mutate(id, |flow| match flow {
                Flow::Http(http) => http.marked = mark.clone(),
                Flow::Tcp(tcp) | Flow::Udp(tcp) | Flow::Dns(tcp) => tcp.marked = mark.clone(),
                _ => {}
            })
            .ok_or_else(|| edit_rejection(self, id))
    }

    fn set_comment(&self, id: FlowId, comment: String) -> Result<Arc<Flow>, ServiceError> {
        self.store
            .mutate(id, |flow| match flow {
                Flow::Http(http) => http.comment = comment.clone(),
                Flow::Tcp(tcp) | Flow::Udp(tcp) | Flow::Dns(tcp) => tcp.comment = comment.clone(),
                _ => {}
            })
            .ok_or_else(|| edit_rejection(self, id))
    }

    fn update_flow(&self, id: FlowId, patch: FlowPatch) -> Result<Arc<Flow>, ServiceError> {
        // The patch is applied to a copy; a failing field leaves the stored flow, its undo
        // snapshot and the event stream untouched.
        let updated = self.store.try_mutate_with_events(id, |flow| match flow {
            Flow::Http(http) => apply_patch(http, &patch),
            _ => Err(ServiceError::new(
                "not_http_flow",
                "only HTTP flows support request/response patches",
            )),
        })?;
        updated
            .map(|(flow, _)| flow)
            .ok_or_else(|| edit_rejection(self, id))
    }

    fn duplicate(&self, id: FlowId) -> Result<Arc<Flow>, ServiceError> {
        self.store
            .duplicate(id)
            .ok_or_else(|| ServiceError::flow_not_found(id))
    }

    fn revert(&self, id: FlowId) -> Result<Arc<Flow>, ServiceError> {
        self.store.revert(id).ok_or_else(|| {
            if self.store.get(id).is_none() {
                ServiceError::flow_not_found(id)
            } else {
                ServiceError::new("flow_not_modified", "flow has no local edits to revert")
            }
        })
    }

    fn delete(&self, id: FlowId) -> bool {
        // Unblock any interception waiter before deleting the flow from the store.
        let _ = self.interception.kill(id);
        self.store.remove(id)
    }

    fn clear(&self) {
        for id in self.interception.intercepted() {
            let _ = self.interception.kill(id);
        }
        self.devices.clear();
        self.store.clear();
    }

    fn set_intercept_filter(&self, filter: Option<&str>) -> Result<(), ServiceError> {
        if filter.is_some() && !self.is_plugin_active(crate::INTERCEPT_PLUGIN_ID) {
            return Err(ServiceError::new(
                "plugin_inactive",
                "the interception plugin is inactive",
            ));
        }
        let normalized = filter.map(str::trim).filter(|s| !s.is_empty());
        self.interception
            .set_filter(normalized)
            .map_err(|err| ServiceError::invalid_filter(&err))?;
        self.plugins.push_log_str(
            crate::INTERCEPT_PLUGIN_ID,
            PluginLogLevel::Info,
            match normalized {
                Some(expr) => format!("Intercept filter set to `{expr}`"),
                None => "Intercept filter cleared".to_owned(),
            },
        );
        self.bus.publish(BusEvent::OptionChanged {
            name: "intercept".into(),
        });
        Ok(())
    }

    fn intercept_filter(&self) -> Option<String> {
        self.interception.filter()
    }

    fn set_intercept_active(&self, active: bool) {
        if active && !self.is_plugin_active(crate::INTERCEPT_PLUGIN_ID) {
            return;
        }
        self.interception.set_active(active);
        self.plugins.push_log_str(
            crate::INTERCEPT_PLUGIN_ID,
            PluginLogLevel::Info,
            if active {
                "Interception enabled"
            } else {
                "Interception paused"
            },
        );
        self.bus.publish(BusEvent::OptionChanged {
            name: "intercept_active".into(),
        });
    }

    fn is_intercept_active(&self) -> bool {
        self.is_plugin_active(crate::INTERCEPT_PLUGIN_ID) && self.interception.is_active()
    }

    fn intercepted_flows(&self) -> Vec<FlowId> {
        self.interception.intercepted()
    }

    fn resume_flow(&self, id: FlowId, patch: Option<FlowPatch>) -> Result<bool, ServiceError> {
        let edited = match patch {
            Some(patch) => {
                let stored = self
                    .store
                    .get(id)
                    .ok_or_else(|| ServiceError::flow_not_found(id))?;
                let Flow::Http(http) = stored.as_ref() else {
                    return Err(ServiceError::new(
                        "not_http_flow",
                        "only HTTP flows can be patched on resume",
                    ));
                };
                let mut cloned = http.clone();
                materialize_http_flow(&self.store, &mut cloned)?;
                apply_patch(&mut cloned, &patch)?;
                Some(cloned)
            }
            // If the caller edited the intercepted flow via `update_flow` before calling
            // `resume_flow` without an inline patch, forward the stored edits to the proxy.
            None if self.store.is_modified(id) => {
                if let Some(stored) = self.store.get(id)
                    && let Flow::Http(http) = stored.as_ref()
                {
                    let mut cloned = http.clone();
                    materialize_http_flow(&self.store, &mut cloned)?;
                    Some(cloned)
                } else {
                    None
                }
            }
            None => None,
        };
        let resumed = self.interception.resume(id, edited);
        if resumed && let Some(flow) = self.store.get(id) {
            self.bus.publish(BusEvent::FlowUpdated(flow));
        }
        Ok(resumed)
    }

    fn kill_flow(&self, id: FlowId) -> bool {
        self.interception.kill(id)
    }

    fn resume_all(&self) -> usize {
        let ids = self.interception.intercepted();
        let count = self.interception.resume_all();
        for id in ids {
            if let Some(flow) = self.store.get(id) {
                self.bus.publish(BusEvent::FlowUpdated(flow));
            }
        }
        count
    }

    async fn replay(
        &self,
        id: FlowId,
        patch: Option<FlowPatch>,
    ) -> Result<Arc<Flow>, ServiceError> {
        if let Some(patch) = patch {
            // Refuse before committing the edit, so a rejected replay leaves the flow as it was.
            let stored = self
                .store
                .get(id)
                .ok_or_else(|| ServiceError::flow_not_found(id))?;
            if let Flow::Http(http) = stored.as_ref() {
                let mut edited = http.clone();
                apply_patch(&mut edited, &patch)?;
                crate::replay::check_replayable(&edited)
                    .map_err(|err| ServiceError::new("replay_rejected", err.to_string()))?;
            }
            self.update_flow(id, patch)?;
        }
        let fut = self
            .replayer
            .replay(id)
            .map_err(|err| ServiceError::new("replay_rejected", err.to_string()))?;
        let final_flow = fut.await;
        let snapshot = self
            .store
            .get(id)
            .unwrap_or_else(|| Arc::new(Flow::Http(final_flow)));
        self.bus
            .publish(BusEvent::FlowUpdated(Arc::clone(&snapshot)));
        Ok(snapshot)
    }
}
