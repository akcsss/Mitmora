//! Editable flow draft and rendered detail cache for the flow inspector (FR-ACT-001/002).
//!
//! Kept separate from the main [`AppViewModel`](crate::model::AppViewModel) so validation,
//! diff-against-baseline patch generation and header parsing can be tested and evolved in
//! isolation.

use mitmora_model::{FlowId, Headers};
use mitmora_runtime::{ContentViewOutput, FlowPatch, MessagePatch};

/// Editable draft for an intercepted or stored HTTP flow (FR-ACT-001/002).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EditDraft {
    /// Flow id this draft belongs to.
    pub flow_id: Option<FlowId>,
    /// HTTP method.
    pub method: String,
    /// Full request URL.
    pub url: String,
    /// Request headers (`Name: Value` per line).
    pub req_headers: String,
    /// Request body text.
    pub req_body: String,
    /// Response status code text.
    pub status_code: String,
    /// Response headers (`Name: Value` per line).
    pub resp_headers: String,
    /// Response body text.
    pub resp_body: String,
    /// Marker text.
    pub mark: String,
    /// Comment text.
    pub comment: String,
    /// The values the draft was created from. Only fields that differ from it are sent, so an
    /// untouched body keeps its original raw (possibly compressed or binary) bytes.
    pub baseline: Option<Box<EditDraft>>,
}

impl EditDraft {
    /// Creates a draft whose baseline is its own initial content.
    pub fn with_baseline(mut self) -> Self {
        self.baseline = None;
        self.baseline = Some(Box::new(self.clone()));
        self
    }

    /// Converts this draft into a [`FlowPatch`] for resume, edit or edit-and-replay, rejecting
    /// malformed status codes or header lines with a user-facing error. Without a baseline every
    /// field counts as edited.
    pub fn try_to_patch(&self, include_response: bool) -> Result<FlowPatch, String> {
        let base = self.baseline.as_deref();
        let changed = |pick: fn(&EditDraft) -> &String| base.is_none_or(|b| pick(b) != pick(self));
        let trimmed = |text: &str| (!text.trim().is_empty()).then(|| text.trim().to_owned());
        let req_headers = if changed(|d| &d.req_headers) {
            Some(parse_headers_text_strict(&self.req_headers)?)
        } else {
            None
        };
        let request = MessagePatch {
            method: changed(|d| &d.method)
                .then(|| trimmed(&self.method))
                .flatten(),
            url: changed(|d| &d.url).then(|| trimmed(&self.url)).flatten(),
            headers: req_headers,
            decoded_body: changed(|d| &d.req_body).then(|| self.req_body.as_bytes().to_vec()),
            ..Default::default()
        };
        let response = if include_response {
            let status_code = if changed(|d| &d.status_code) {
                let raw = self.status_code.trim();
                if raw.is_empty() {
                    None
                } else {
                    let code: u16 = raw
                        .parse()
                        .map_err(|_| format!("invalid HTTP status code `{raw}`"))?;
                    if !(100..=599).contains(&code) {
                        return Err(format!(
                            "HTTP status code `{code}` must be between 100 and 599"
                        ));
                    }
                    Some(code)
                }
            } else {
                None
            };
            let resp_headers = if changed(|d| &d.resp_headers) {
                Some(parse_headers_text_strict(&self.resp_headers)?)
            } else {
                None
            };
            Some(MessagePatch {
                status_code,
                headers: resp_headers,
                decoded_body: changed(|d| &d.resp_body).then(|| self.resp_body.as_bytes().to_vec()),
                ..Default::default()
            })
        } else {
            None
        };
        let keep = |patch: MessagePatch| (patch != MessagePatch::default()).then_some(patch);
        Ok(FlowPatch {
            request: keep(request),
            response: response.and_then(keep),
            marked: changed(|d| &d.mark).then(|| self.mark.clone()),
            comment: changed(|d| &d.comment).then(|| self.comment.clone()),
        })
    }

    /// Best-effort conversion kept for compatibility in tests; ignores malformed lines.
    pub fn to_patch(&self, include_response: bool) -> FlowPatch {
        let base = self.baseline.as_deref();
        let changed = |pick: fn(&EditDraft) -> &String| base.is_none_or(|b| pick(b) != pick(self));
        let trimmed = |text: &str| (!text.trim().is_empty()).then(|| text.trim().to_owned());
        let request = MessagePatch {
            method: changed(|d| &d.method)
                .then(|| trimmed(&self.method))
                .flatten(),
            url: changed(|d| &d.url).then(|| trimmed(&self.url)).flatten(),
            headers: changed(|d| &d.req_headers).then(|| parse_headers_text(&self.req_headers)),
            decoded_body: changed(|d| &d.req_body).then(|| self.req_body.as_bytes().to_vec()),
            ..Default::default()
        };
        let response = include_response.then(|| MessagePatch {
            status_code: changed(|d| &d.status_code)
                .then(|| self.status_code.trim().parse::<u16>().ok())
                .flatten(),
            headers: changed(|d| &d.resp_headers).then(|| parse_headers_text(&self.resp_headers)),
            decoded_body: changed(|d| &d.resp_body).then(|| self.resp_body.as_bytes().to_vec()),
            ..Default::default()
        });
        let keep = |patch: MessagePatch| (patch != MessagePatch::default()).then_some(patch);
        FlowPatch {
            request: keep(request),
            response: response.and_then(keep),
            marked: changed(|d| &d.mark).then(|| self.mark.clone()),
            comment: changed(|d| &d.comment).then(|| self.comment.clone()),
        }
    }
}

/// Cached decoded & rendered detail for the currently selected flow.
#[derive(Debug, Default, Clone)]
pub struct DetailCache {
    /// Flow id that produced this cache.
    pub flow_id: Option<FlowId>,
    /// Selected content view id (`"auto"` or explicit id) for request body.
    pub req_view_id: String,
    /// Chosen content view id and rendered lines for request body.
    pub req_rendered: Option<(String, ContentViewOutput)>,
    /// Selected content view id (`"auto"` or explicit id) for response body.
    pub resp_view_id: String,
    /// Chosen content view id and rendered lines for response body.
    pub resp_rendered: Option<(String, ContentViewOutput)>,
}

/// Formats HTTP headers as `Name: Value` lines for the detail editor.
pub(crate) fn format_headers_text(headers: &Headers) -> String {
    headers
        .iter()
        .map(|(k, v)| {
            format!(
                "{}: {}",
                String::from_utf8_lossy(k),
                String::from_utf8_lossy(v)
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_headers_text_strict(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut headers = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(format!(
                "invalid header on line {}: expected `Name: Value`",
                idx + 1
            ));
        };
        let k = k.trim();
        if k.is_empty() {
            return Err(format!("empty header name on line {}", idx + 1));
        }
        headers.push((k.to_owned(), v.trim().to_owned()));
    }
    Ok(headers)
}

fn parse_headers_text(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            let k = k.trim();
            if k.is_empty() {
                return None;
            }
            Some((k.to_owned(), v.trim().to_owned()))
        })
        .collect()
}
