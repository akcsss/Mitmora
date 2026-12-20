//! HTTP editing. Every send and export validates and diffs the same draft.

mod body;
mod error;
mod multipart;
mod raw;
pub use body::{DraftBody, MAX_EDIT_BYTES, ReadOnly};
pub use error::DraftError;

use std::{borrow::Cow, sync::Arc};

use mitmora_model::{FlowId, Headers, HttpFlow};
use mitmora_runtime::{ContentViewOutput, FlowPatch, InspectedBody, MessagePatch};
use serde::{Deserialize, Serialize};

use super::templates::Variables;

/// Editable fields. The immutable baseline keeps untouched wire bytes out of patches.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditDraft {
    /// Selection identity, rebound on recovery.
    #[serde(skip)]
    pub flow_id: Option<FlowId>,
    /// HTTP method.
    pub method: String,
    /// Full request URL.
    pub url: String,
    /// Request headers in order.
    pub req_headers: String,
    /// Decoded request.
    pub req_body: DraftBody,
    /// Response status.
    pub status_code: String,
    /// Response reason phrase.
    pub reason: String,
    /// Response headers in order.
    pub resp_headers: String,
    /// Decoded response.
    pub resp_body: DraftBody,
    /// Marker.
    pub mark: String,
    /// Comment.
    pub comment: String,
    /// HTTP versions belong to the connection, not the editable payload.
    pub versions: [String; 2],
    /// Editable upload headers. Payloads and delimiters stay in the original decoded body.
    pub parts: Option<Vec<String>>,
    /// A raw buffer is authoritative until switched back to fields.
    pub raw: [Option<String>; 2],
    /// Explicit opt-in. Captured braces are otherwise literal.
    pub expand_variables: bool,
    /// Initial fields. Session recovery reuses the restored flow's own baseline.
    #[serde(skip)]
    pub baseline: Option<Arc<EditDraft>>,
}

impl EditDraft {
    pub(super) fn from_http(http: &HttpFlow, bodies: &[InspectedBody; 2]) -> Self {
        let req = &http.request;
        let mut draft = Self {
            flow_id: Some(http.id),
            method: req.method_str().into_owned(),
            url: req.pretty_url(),
            req_headers: format_headers_text(&req.headers),
            req_body: DraftBody::inspect(&req.body, req.stream, &bodies[0]),
            mark: http.marked.clone(),
            comment: http.comment.clone(),
            ..Self::default()
        };
        draft.versions[0] = String::from_utf8_lossy(&req.http_version).into_owned();
        if let Some(resp) = &http.response {
            draft.status_code = resp.status_code.to_string();
            draft.reason = resp.reason_str().into_owned();
            draft.versions[1] = String::from_utf8_lossy(&resp.http_version).into_owned();
            draft.resp_headers = format_headers_text(&resp.headers);
            draft.resp_body = DraftBody::inspect(&resp.body, resp.stream, &bodies[1]);
        }
        draft.with_baseline()
    }

    /// Snapshot the starting state once, even when switching between representations.
    pub fn with_baseline(mut self) -> Self {
        self.baseline = None;
        self.baseline = Some(Arc::new(self.clone()));
        self
    }

    /// Editable body for one side of the exchange.
    pub fn body_mut(&mut self, response: bool) -> &mut DraftBody {
        if response {
            &mut self.resp_body
        } else {
            &mut self.req_body
        }
    }

    /// Normalize transient raw buffers without altering visible edits on error.
    pub(super) fn structured(&self, response: bool) -> Result<Cow<'_, Self>, DraftError> {
        let mut result = Cow::Borrowed(self);
        if self.parts.is_some() {
            result.to_mut().finish_parts()?;
        }
        for side in [false, true].into_iter().take(1 + usize::from(response)) {
            if self.raw[usize::from(side)].is_some() {
                result.to_mut().finish_raw(side)?;
            }
        }
        Ok(result)
    }

    /// Validate edits without user-defined variable bindings.
    pub fn try_to_patch(&self, include_response: bool) -> Result<FlowPatch, DraftError> {
        self.patch_with_variables(include_response, "")
    }

    /// Produce a patch for replay, resume or an independent export preview.
    pub fn patch_with_variables(
        &self,
        include_response: bool,
        vars: &str,
    ) -> Result<FlowPatch, DraftError> {
        let mut draft = self.structured(include_response)?;
        if self.expand_variables {
            let vars = Variables::parse(vars)?;
            let d = draft.to_mut();
            for field in [&mut d.method, &mut d.url, &mut d.req_headers] {
                vars.render(field)?;
            }
            if !d.req_body.hex {
                vars.render(&mut d.req_body.text)?;
            }
            if include_response {
                for field in [&mut d.status_code, &mut d.reason, &mut d.resp_headers] {
                    vars.render(field)?;
                }
                if !d.resp_body.hex {
                    vars.render(&mut d.resp_body.text)?;
                }
            }
        }
        draft.diff(include_response)
    }

    fn diff(&self, include_response: bool) -> Result<FlowPatch, DraftError> {
        let base = self.baseline.as_deref();
        let changed = |pick: fn(&Self) -> &String| base.is_none_or(|b| pick(b) != pick(self));
        let mut request = message(
            &self.req_headers,
            &self.req_body,
            base.map(|b| (&b.req_headers, &b.req_body)),
        )?;
        if changed(|d| &d.method) {
            if !Headers::is_valid_name(self.method.trim().as_bytes()) {
                return Err(DraftError::InvalidMethod);
            }
            request.method = Some(self.method.trim().to_owned());
        }
        if changed(|d| &d.url) {
            let url = self.url.trim();
            if url.is_empty() || url.contains(char::is_whitespace) {
                return Err(DraftError::InvalidUrl);
            }
            request.url = Some(url.into());
        }
        let keep = |p| (p != MessagePatch::default()).then_some(p);
        let response = if include_response {
            let mut patch = message(
                &self.resp_headers,
                &self.resp_body,
                base.map(|b| (&b.resp_headers, &b.resp_body)),
            )?;
            if changed(|d| &d.status_code) {
                let code = self
                    .status_code
                    .trim()
                    .parse::<u16>()
                    .ok()
                    .filter(|c| (100..=599).contains(c))
                    .ok_or(DraftError::InvalidStatusCode)?;
                patch.status_code = Some(code);
            }
            patch.reason = changed(|d| &d.reason).then(|| self.reason.clone());
            keep(patch)
        } else {
            None
        };
        Ok(FlowPatch {
            request: keep(request),
            response,
            marked: changed(|d| &d.mark).then(|| self.mark.clone()),
            comment: changed(|d| &d.comment).then(|| self.comment.clone()),
        })
    }
}

fn message(
    headers: &str,
    body: &DraftBody,
    base: Option<(&String, &DraftBody)>,
) -> Result<MessagePatch, DraftError> {
    let mut patch = MessagePatch::default();
    let mut recode = false;
    if base.is_none_or(|(s, _)| s != headers) {
        patch.headers = Some(parse_headers_text(headers)?);
        recode = base.is_some_and(|(s, _)| encoding(s) != encoding(headers));
    }
    if recode || base.is_none_or(|(_, b)| b != body) {
        let bytes = body.bytes()?;
        if recode || base.is_none_or(|(_, b)| b.bytes().as_deref() != Ok(&bytes[..])) {
            patch.decoded_body = Some(bytes);
        }
    }
    Ok(patch)
}

fn encoding(headers: &str) -> Option<&str> {
    headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.trim().eq_ignore_ascii_case("content-encoding"))
        .map(|(_, value)| value.trim())
}

/// Cached decoded & rendered detail for the currently selected flow.
#[derive(Debug, Default, Clone)]
pub struct DetailCache {
    /// Actual captured bytes used by search independent of editing mode.
    pub(crate) captured: [bytes::Bytes; 2],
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

pub(crate) fn parse_headers_text(text: &str) -> Result<Vec<(String, String)>, DraftError> {
    let mut headers = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(DraftError::HeaderMissingColon(idx + 1));
        };
        let k = k.trim();
        if !Headers::is_valid_name(k.as_bytes()) || !Headers::is_valid_value(v.as_bytes()) {
            return Err(DraftError::InvalidHeader(idx + 1));
        }
        headers.push((k.to_owned(), v.trim().to_owned()));
    }
    Ok(headers)
}
