//! Replace only the selected MIME headers, never round-trip binary file content through text.

use std::ops::Range;

use super::{DraftError, EditDraft, parse_headers_text};

impl EditDraft {
    fn upload_type(&self) -> Option<&str> {
        self.req_headers
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(key, _)| key.trim().eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| value.trim())
            .filter(|s| {
                s.get(..10)
                    .is_some_and(|p| p.eq_ignore_ascii_case("multipart/"))
            })
    }

    /// Whether the upload exposes individual file headers.
    pub fn multipart(&self) -> bool {
        self.upload_type().is_some()
    }

    fn upload_ranges(&self, bytes: &[u8]) -> Result<Vec<Range<usize>>, DraftError> {
        let ranges =
            mitmora_runtime::multipart_header_ranges(bytes, self.upload_type().unwrap_or_default());
        if ranges.is_empty() || ranges.len() > 256 {
            return Err(DraftError::MultipartRange);
        }
        Ok(ranges)
    }

    /// Open the header fields while keeping file bytes outside the editable buffer.
    pub fn start_parts(&mut self) -> Result<(), DraftError> {
        self.finish_raw(false)?;
        let bytes = self.req_body.bytes()?;
        let fields = self
            .upload_ranges(&bytes)?
            .into_iter()
            .map(|r| {
                std::str::from_utf8(&bytes[r])
                    .map(|s| s.replace("\r\n", "\n"))
                    .map_err(|_| DraftError::NonUtf8MimeHeaders)
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.parts = Some(fields);
        Ok(())
    }

    /// Reassemble in one pass and preserve every unchanged header and binary segment.
    pub fn finish_parts(&mut self) -> Result<(), DraftError> {
        let Some(fields) = &self.parts else {
            return Ok(());
        };
        let bytes = self.req_body.bytes()?;
        let ranges = self.upload_ranges(&bytes)?;
        if fields.len() != ranges.len() {
            return Err(DraftError::MultipartBoundaryChanged);
        }
        let mut out = Vec::with_capacity(bytes.len());
        let mut offset = 0;
        for (r, field) in ranges.into_iter().zip(fields) {
            out.extend_from_slice(&bytes[offset..r.start]);
            if field.lines().any(|s| s.trim().is_empty()) {
                return Err(DraftError::BlankLineInMimeHeaders);
            }
            parse_headers_text(field)?;
            let sep = if bytes[r.end..].starts_with(b"\r\n") {
                "\r\n"
            } else {
                "\n"
            };
            out.extend_from_slice(field.lines().collect::<Vec<_>>().join(sep).as_bytes());
            offset = r.end;
        }
        out.extend_from_slice(&bytes[offset..]);
        if bytes != out {
            self.req_body.load(&out)?;
        }
        self.parts = None;
        Ok(())
    }
}
