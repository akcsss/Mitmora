//! Byte-preserving file exports. Decoding failures must never produce a mislabeled file.

use std::io::Write;
use std::path::Path;

use bytes::Bytes;
use mitmora_formats::ExportFormat;
use mitmora_model::{Body, Headers, HttpFlow};
use mitmora_store::FlowStore;

use crate::{FlowService, Runtime, ServiceError};

/// Which portion of an HTTP exchange to save.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpPart {
    /// Retained body bytes, including any content encoding.
    Stored,
    /// Body after applying Content-Encoding decoders.
    Decoded,
    /// A single HTTP message, with the recorded headers and stored body.
    Message,
    /// Request followed by response when one was received.
    Exchange,
}

impl Runtime {
    /// Decodes the entire retained payload or reports the decoding error.
    pub fn decoded_payload(&self, headers: &Headers, body: &Body) -> Result<Bytes, ServiceError> {
        decode(self.read_body(body)?, headers)
    }

    /// Format a single recorded message or an edited copy. Binary HTTP data needs a file.
    pub fn format_message(
        &self,
        http: &HttpFlow,
        format: ExportFormat,
    ) -> Result<String, ServiceError> {
        let (response, part) = match format {
            ExportFormat::RawRequest => (false, HttpPart::Message),
            ExportFormat::RawResponse => (true, HttpPart::Message),
            ExportFormat::RawHttp => (false, HttpPart::Exchange),
            _ => return command(&self.store, http, format),
        };
        let bytes = self.http_payload(http, response, part)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            ServiceError::new(
                "export_binary",
                "This HTTP message contains binary data. Save it as a file.",
            )
        })?;
        Ok(text.to_owned())
    }

    /// Reads only the bodies required by this export. The caller holds the reviewed snapshot.
    pub fn http_payload(
        &self,
        flow: &HttpFlow,
        response: bool,
        part: HttpPart,
    ) -> Result<Bytes, ServiceError> {
        if matches!(part, HttpPart::Stored | HttpPart::Decoded) {
            let (headers, body) = if response {
                let msg = flow
                    .response
                    .as_ref()
                    .ok_or_else(|| ServiceError::new("no_response", "no response available"))?;
                (&msg.headers, &msg.body)
            } else {
                (&flow.request.headers, &flow.request.body)
            };
            return if part == HttpPart::Stored {
                self.read_body(body)
            } else {
                self.decoded_payload(headers, body)
            };
        }
        let format = match (part, response) {
            (HttpPart::Exchange, _) => ExportFormat::RawHttp,
            (_, true) => ExportFormat::RawResponse,
            (_, false) => ExportFormat::RawRequest,
        };
        let req = (format != ExportFormat::RawResponse)
            .then(|| self.read_body(&flow.request.body))
            .transpose()?
            .unwrap_or_default();
        let resp = flow
            .response
            .as_ref()
            .filter(|_| format != ExportFormat::RawRequest)
            .map(|r| self.read_body(&r.body))
            .transpose()?;
        mitmora_formats::export::raw_http(flow, format, &req, resp.as_deref())
            .map(Bytes::from)
            .map_err(|e| ServiceError::new("export_failed", e.to_string()))
    }
}

fn decode(raw: Bytes, headers: &Headers) -> Result<Bytes, ServiceError> {
    let Some(encoding) = headers
        .get_str("content-encoding")
        .filter(|_| !raw.is_empty())
    else {
        return Ok(raw);
    };
    mitmora_proto::encoding::decode(&raw, encoding, super::har::MAX_EXPORT_DECODED)
        .map(Bytes::from)
        .map_err(|e| ServiceError::new("decode_failed", e.to_string()))
}

/// Command formats need a complete decoded request, never the response.
pub(super) fn command(
    store: &FlowStore,
    http: &HttpFlow,
    format: ExportFormat,
) -> Result<String, ServiceError> {
    let request = &http.request;
    if request.body.is_truncated() {
        return Err(ServiceError::new(
            "export_partial",
            "Cannot generate a command from a partial request body",
        ));
    }
    let raw = store
        .read_body(&request.body)
        .map_err(|err| ServiceError::new("body_read_failed", err.to_string()))?;
    let body = decode(raw, &request.headers)?;
    mitmora_formats::export(format, http, Some(&body), None)
        .map_err(|err| ServiceError::new("export_failed", err.to_string()))
}

/// Publishes a complete file in one rename, leaving existing data alone on write errors.
pub fn save_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_file(path, |out| out.write_all(bytes)).map(|_| ())
}

/// Both streaming and in-memory writers share atomic replacement and byte accounting.
pub(crate) fn write_file<T>(
    path: &Path,
    write: impl FnOnce(&mut dyn Write) -> std::io::Result<T>,
) -> std::io::Result<(T, u64)> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    let result = {
        let mut writer = std::io::BufWriter::new(&mut file);
        let result = write(&mut writer)?;
        writer.flush()?;
        result
    };
    file.as_file().sync_all()?;
    let bytes = file.as_file().metadata()?.len();
    file.persist(path)?;
    Ok((result, bytes))
}
