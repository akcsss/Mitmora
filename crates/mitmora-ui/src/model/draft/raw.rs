//! Raw HTTP editing retains the transport version and does not normalize the payload's newlines.

use super::{DraftError, EditDraft, parse_headers_text};

impl EditDraft {
    /// Start an editable HTTP buffer. The payload uses the current text or hex representation.
    pub fn start_raw(&mut self, response: bool) -> Result<(), DraftError> {
        let side = usize::from(response);
        if self.raw[side].is_some() {
            return Ok(());
        }
        if !response {
            self.finish_parts()?;
        }
        let version = &self.versions[side];
        let (line, headers, body) = if response {
            (
                format!("{version} {} {}", self.status_code, self.reason),
                &self.resp_headers,
                &self.resp_body,
            )
        } else {
            (
                format!("{} {} {version}", self.method, self.url),
                &self.req_headers,
                &self.req_body,
            )
        };
        if body.locked.is_some() || version.is_empty() {
            return Err(DraftError::RawRequiresCompleteMessage);
        }
        let mut raw = line;
        if !headers.is_empty() {
            raw.push('\n');
            raw.push_str(headers.trim_end_matches(['\r', '\n']));
        }
        raw.push_str("\n\n");
        raw.push_str(&body.text);
        self.raw[side] = Some(raw);
        Ok(())
    }

    /// Commit only after the start line and headers have been parsed successfully.
    pub fn finish_raw(&mut self, response: bool) -> Result<(), DraftError> {
        let side = usize::from(response);
        let Some(raw) = &self.raw[side] else {
            return Ok(());
        };
        let (head, body) = split_message(raw)?;
        let (line, headers) = head.split_once('\n').unwrap_or((&head, ""));
        parse_headers_text(headers)?;
        let mut words = line.splitn(3, ' ');
        let first = words.next().unwrap_or_default();
        let second = words
            .next()
            .filter(|s| !s.is_empty())
            .ok_or(DraftError::InvalidStartLine)?;
        let last = words.next().unwrap_or_default();
        if (if response { first } else { last }) != self.versions[side] {
            return Err(DraftError::HttpVersionLocked);
        }
        if response {
            self.status_code = second.to_owned();
            self.reason = last.to_owned();
            self.resp_headers = headers.into();
            self.resp_body.text = body.into();
        } else {
            self.url = if second.starts_with('/') {
                let (scheme, rest) = self
                    .url
                    .split_once("://")
                    .ok_or(DraftError::MissingRequestOrigin)?;
                let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
                format!("{scheme}://{authority}{second}")
            } else {
                second.to_owned()
            };
            self.method = first.into();
            self.req_headers = headers.into();
            self.req_body.text = body.into();
        }
        self.raw[side] = None;
        Ok(())
    }
}

fn split_message(raw: &str) -> Result<(String, &str), DraftError> {
    let mut rest = raw;
    let mut head = Vec::new();
    while let Some((line, tail)) = rest.split_once('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            return Ok((head.join("\n"), tail));
        }
        head.push(line);
        rest = tail;
    }
    Err(DraftError::MissingBlankLine)
}
