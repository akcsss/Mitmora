//! File names and immutable capture snapshots passed to the file worker.

use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use mitmora_model::{Flow, Headers};
use mitmora_runtime::{HttpPart, Runtime, ServiceError};

use super::{AppViewModel, clock::file_stamp};

#[derive(Debug)]
pub(super) enum SaveData {
    Bytes(Bytes),
    Http {
        flow: Arc<Flow>,
        response: bool,
        part: HttpPart,
    },
}

impl SaveData {
    pub(super) fn write(self, runtime: &Runtime, path: &Path) -> Result<String, ServiceError> {
        let bytes = match self {
            Self::Bytes(bytes) => bytes,
            Self::Http {
                flow,
                response,
                part,
            } => {
                let Flow::Http(http) = flow.as_ref() else {
                    return Err(ServiceError::new(
                        "not_http_flow",
                        "expected an HTTP exchange",
                    ));
                };
                runtime.http_payload(http, response, part)?
            }
        };
        mitmora_runtime::save_bytes(path, &bytes)
            .map_err(|e| ServiceError::new("file_write_failed", e.to_string()))?;
        Ok(path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned())
    }
}

impl AppViewModel {
    /// Render the same validated draft that would be resumed or replayed, leaving the store alone.
    pub fn preview_draft(&self, response: bool) -> Result<mitmora_model::HttpFlow, String> {
        let id = self
            .selected_flow
            .filter(|id| Some(*id) == self.draft.flow_id)
            .ok_or_else(|| self.i18n.t("edit-stale-file"))?;
        let patch = self
            .draft
            .patch_with_variables(response, &self.templates.variables)
            .map_err(|err| err.localize(&self.i18n))?;
        self.runtime()
            .preview_edits(id, &patch)
            .map_err(|e| e.message)
    }

    /// Formats an edited command without mutating the original flow.
    pub fn export_draft(&self, format: mitmora_runtime::ExportFormat) -> Result<String, String> {
        use mitmora_runtime::ExportFormat::{RawHttp, RawResponse};
        let http = self.preview_draft(
            matches!(format, RawHttp | RawResponse) && !self.draft.status_code.is_empty(),
        )?;
        self.runtime()
            .format_message(&http, format)
            .map_err(|e| e.message)
    }

    pub(crate) fn save_draft_message(&mut self, response: bool) {
        match self.preview_draft(response) {
            Ok(http) => self.save_data(
                "draft.http".into(),
                SaveData::Http {
                    flow: Arc::new(Flow::Http(http)),
                    response,
                    part: HttpPart::Message,
                },
            ),
            Err(err) => self.notify_error(err),
        }
    }

    /// Freezes the current exchange before the user changes the selection in the dialog.
    pub fn save_http_part(&mut self, response: bool, part: HttpPart) {
        let Some(flow) = self.selected_flow_data() else {
            return;
        };
        let Flow::Http(http) = flow.as_ref() else {
            return;
        };
        let (side, headers, body) = match (response, &http.response) {
            (true, Some(resp)) => ("response", &resp.headers, &resp.body),
            _ => ("request", &http.request.headers, &http.request.body),
        };
        let (side, ext, partial) = match part {
            HttpPart::Exchange => (
                "exchange",
                "http",
                http.request.body.is_truncated()
                    || http
                        .response
                        .as_ref()
                        .is_some_and(|r| r.body.is_truncated()),
            ),
            HttpPart::Message => (side, "http", body.is_truncated()),
            _ => (side, extension(headers, part), body.is_truncated()),
        };
        let suffix = if partial { "-partial" } else { "" };
        let name = format!(
            "mitmora-{}-{side}{suffix}.{ext}",
            file_stamp(http.timestamp_created)
        );
        self.save_data(
            name,
            SaveData::Http {
                flow,
                response,
                part,
            },
        );
    }

    pub(crate) fn save_bytes(&mut self, name: String, bytes: Bytes) {
        self.save_data(name, SaveData::Bytes(bytes));
    }
}

pub(super) fn extension(headers: &Headers, part: HttpPart) -> &'static str {
    if part == HttpPart::Stored
        && let Some(value) = headers.get_str("content-encoding")
    {
        return match value.trim().to_ascii_lowercase().as_str() {
            "gzip" => "gz",
            "br" => "br",
            "zstd" => "zst",
            _ => "bin",
        };
    }
    let mime = headers
        .get_str("content-type")
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    match mime.as_str() {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "image/bmp" => "bmp",
        "image/svg+xml" => "svg",
        "image/avif" => "avif",
        "image/x-icon" | "image/vnd.microsoft.icon" => "ico",
        "application/json" => "json",
        "application/protobuf" | "application/x-protobuf" => "pb",
        "text/plain" | "text/event-stream" => "txt",
        _ => "bin",
    }
}

/// Normalizes a file name suggested by a plugin or a server into a safe single file name
/// component, without path traversal, control characters and reserved Windows device names.
pub(crate) fn safe_file_name(raw: &str) -> Option<String> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let cleaned: String = base
        .chars()
        .filter(|&c| {
            !c.is_control() && !matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        })
        .take(128)
        .collect();
    let cleaned = cleaned.trim().trim_end_matches(['.', ' ']).to_owned();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return None;
    }
    let stem = cleaned.split('.').next().unwrap_or(&cleaned);
    let upper = stem.to_ascii_uppercase();
    let reserved = matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if reserved {
        Some(format!("_{cleaned}"))
    } else {
        Some(cleaned)
    }
}

/// Multiple Cookie fields are semicolon-separated, including repeated keys and empty values.
pub(crate) fn cookie_header(headers: &Headers) -> String {
    headers
        .get_all("cookie")
        .map(String::from_utf8_lossy)
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_cookie_preserves_every_pair_in_header_order() {
        let fields = [
            ("Cookie", "a=1; b="),
            ("Other", "c=3"),
            ("cookie", "a=2; token=x=y"),
        ];
        assert_eq!(
            cookie_header(&fields.into_iter().collect()),
            "a=1; b=; a=2; token=x=y"
        );
    }
}
