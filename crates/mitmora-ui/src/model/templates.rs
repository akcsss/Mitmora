//! Named, explicitly saved templates and one-pass, opt-in variables.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::draft::{DraftBody, DraftError, EditDraft, parse_headers_text};

/// User-saved headers, optionally including the request line and body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Template {
    headers: String,
    request: Option<(String, String, DraftBody)>,
}

/// Shared so unchanged preferences cost no payload copies during a frame.
pub type Library = Arc<BTreeMap<String, Template>>;

/// Editor preferences. Variable values deliberately live only in memory.
#[derive(Debug, Default)]
pub struct Templates {
    /// Saved entries.
    pub saved: Library,
    /// Name for a new entry.
    pub name: String,
    /// Local key=value assignments.
    pub variables: String,
}

impl Templates {
    /// Snapshot the unexpanded template so dynamic variables are evaluated on use.
    pub fn save(&mut self, draft: &EditDraft, headers_only: bool) -> Result<(), DraftError> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err(DraftError::EmptyTemplateName);
        }
        let draft = draft.structured(false)?;
        let mut size = draft.req_headers.len();
        if !headers_only {
            size += draft.method.len() + draft.url.len() + draft.req_body.text.len();
        }
        if size > 128 << 10 {
            return Err(DraftError::TemplateTooLarge);
        }
        parse_headers_text(&draft.req_headers)?;
        let request = if headers_only {
            None
        } else {
            draft.req_body.bytes()?;
            Some((
                draft.method.clone(),
                draft.url.clone(),
                draft.req_body.clone(),
            ))
        };
        Arc::make_mut(&mut self.saved).insert(
            name.into(),
            Template {
                headers: draft.req_headers.clone(),
                request,
            },
        );
        Ok(())
    }
}

impl Template {
    /// Apply to the draft only. Header templates replace matching names and retain other headers.
    pub fn apply(&self, draft: &mut EditDraft) -> Result<(), DraftError> {
        if self.request.is_some() && draft.req_body.locked.is_some() {
            return Err(DraftError::ReadOnlyReplace);
        }
        draft.finish_raw(false)?;
        draft.finish_parts()?;
        if let Some((method, url, body)) = &self.request {
            draft.method.clone_from(method);
            draft.url.clone_from(url);
            draft.req_body.clone_from(body);
            draft.req_headers.clone_from(&self.headers);
        } else {
            let incoming = parse_headers_text(&self.headers)?;
            let mut headers = parse_headers_text(&draft.req_headers)?;
            headers.retain(|(name, _)| {
                !incoming
                    .iter()
                    .any(|(key, _)| key.eq_ignore_ascii_case(name))
            });
            headers.extend(incoming);
            draft.req_headers = headers
                .into_iter()
                .map(|(k, v)| format!("{k}: {v}"))
                .collect::<Vec<_>>()
                .join("\n");
        }
        Ok(())
    }
}

/// One clock sample per send, resume or export. No environment or shell access.
pub(super) struct Variables<'a> {
    values: BTreeMap<&'a str, &'a str>,
    now_ms: i128,
}

impl<'a> Variables<'a> {
    pub(super) fn parse(text: &'a str) -> Result<Self, DraftError> {
        let mut values = BTreeMap::new();
        for line in text.lines().map(str::trim).filter(|s| !s.is_empty()) {
            let (key, value) = line
                .split_once('=')
                .ok_or(DraftError::InvalidVariableLine)?;
            let key = key.trim();
            if key.is_empty()
                || matches!(key, "timestamp" | "timestamp_ms")
                || values.insert(key, value).is_some()
            {
                return Err(DraftError::InvalidOrRepeatedVariable(key.to_owned()));
            }
        }
        Ok(Self {
            values,
            now_ms: time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000,
        })
    }

    pub(super) fn render(&self, text: &mut String) -> Result<(), DraftError> {
        if !text.contains("{{") {
            return Ok(());
        }
        let mut out = String::new();
        let mut rest = text.as_str();
        while let Some((prefix, tail)) = rest.split_once("{{") {
            out.push_str(prefix);
            let (key, next) = tail.split_once("}}").ok_or(DraftError::UnclosedVariable)?;
            match key.trim() {
                "timestamp" => out.push_str(&(self.now_ms / 1000).to_string()),
                "timestamp_ms" => out.push_str(&self.now_ms.to_string()),
                name => out.push_str(
                    self.values
                        .get(name)
                        .ok_or_else(|| DraftError::UnknownVariable(name.to_owned()))?,
                ),
            }
            if out.len() > super::draft::MAX_EDIT_BYTES {
                return Err(DraftError::ExpandedTemplateTooLarge);
            }
            rest = next;
        }
        if out.len().saturating_add(rest.len()) > super::draft::MAX_EDIT_BYTES {
            return Err(DraftError::ExpandedTemplateTooLarge);
        }
        out.push_str(rest);
        *text = out;
        Ok(())
    }
}
