//! Order- and case-preserving HTTP header fields.
//!
//! Behaviour ported from mitmproxy `http.py` `Headers` (v12.2.3, MIT): lookups are
//! case-insensitive, but names keep their original spelling and fields keep their order so that
//! messages are forwarded exactly as received (FR-PROTO-002).

use bytes::Bytes;

/// HTTP header fields, preserving order, duplicates and the original case of names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Headers {
    fields: Vec<(Bytes, Bytes)>,
}

fn name_matches(field_name: &[u8], name: &str) -> bool {
    field_name.eq_ignore_ascii_case(name.as_bytes())
}

impl Headers {
    /// Creates an empty header list.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates headers from raw `(name, value)` pairs, keeping their order.
    pub fn from_fields(fields: Vec<(Bytes, Bytes)>) -> Self {
        Self { fields }
    }

    /// All fields in their original order.
    pub fn fields(&self) -> &[(Bytes, Bytes)] {
        &self.fields
    }

    /// Number of header fields (duplicates count separately).
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// Whether there are no header fields.
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    /// Iterates over `(name, value)` pairs in their original order.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.fields.iter().map(|(n, v)| (n.as_ref(), v.as_ref()))
    }

    /// The value of the first field named `name` (case-insensitive).
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.fields
            .iter()
            .find(|(n, _)| name_matches(n, name))
            .map(|(_, v)| v.as_ref())
    }

    /// Like [`Headers::get`], but only if the value is valid UTF-8.
    pub fn get_str(&self, name: &str) -> Option<&str> {
        self.get(name).and_then(|v| std::str::from_utf8(v).ok())
    }

    /// The values of all fields named `name` (case-insensitive), in order.
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.fields
            .iter()
            .filter(move |(n, _)| name_matches(n, name))
            .map(|(_, v)| v.as_ref())
    }

    /// Whether at least one field named `name` exists (case-insensitive).
    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// Whether the comma-separated tokens of any `name` field contain `token` (case-insensitive),
    /// e.g. `has_token("connection", "close")`.
    pub fn has_token(&self, name: &str, token: &str) -> bool {
        self.get_all(name).any(|value| {
            value
                .split(|b| *b == b',')
                .any(|t| t.trim_ascii().eq_ignore_ascii_case(token.as_bytes()))
        })
    }

    /// Appends a field at the end.
    pub fn append(&mut self, name: impl Into<Bytes>, value: impl Into<Bytes>) {
        self.fields.push((name.into(), value.into()));
    }

    /// Inserts a field at `index` (clamped to the end).
    pub fn insert(&mut self, index: usize, name: impl Into<Bytes>, value: impl Into<Bytes>) {
        let index = index.min(self.fields.len());
        self.fields.insert(index, (name.into(), value.into()));
    }

    /// Sets `name` to a single value: the first existing field keeps its position and spelling,
    /// later duplicates are removed; if there is none, the field is appended.
    pub fn set(&mut self, name: &str, value: impl Into<Bytes>) {
        let value = value.into();
        match self.fields.iter().position(|(n, _)| name_matches(n, name)) {
            Some(first) => {
                self.fields[first].1 = value;
                let mut index = 0;
                self.fields.retain(|(n, _)| {
                    let keep = index <= first || !name_matches(n, name);
                    index += 1;
                    keep
                });
            }
            None => self.append(Bytes::copy_from_slice(name.as_bytes()), value),
        }
    }

    /// Removes every field named `name`; returns how many were removed.
    pub fn remove(&mut self, name: &str) -> usize {
        let before = self.fields.len();
        self.fields.retain(|(n, _)| !name_matches(n, name));
        before - self.fields.len()
    }

    /// Returns `true` if `name` is a non-empty RFC 9110 header field-name token (no CR/LF/NUL,
    /// whitespace, or colon).
    pub fn is_valid_name(name: &[u8]) -> bool {
        !name.is_empty() && name.iter().all(|&b| is_tchar(b))
    }

    /// Returns `true` if `value` contains no CR, LF, or NUL bytes that could split HTTP/1 lines.
    pub fn is_valid_value(value: &[u8]) -> bool {
        !value.iter().any(|&b| matches!(b, b'\r' | b'\n' | b'\0'))
    }

    /// Validates that every header field name and value is safe for HTTP/1 serialization.
    pub fn validate(&self) -> Result<(), &'static str> {
        for (name, value) in &self.fields {
            if !Self::is_valid_name(name) {
                return Err("header name contains invalid characters");
            }
            if !Self::is_valid_value(value) {
                return Err("header value contains CR, LF, or NUL");
            }
        }
        Ok(())
    }

    /// Serializes the fields as HTTP/1 header lines (`name: value\r\n` each).
    ///
    /// Strips any stray CR, LF, or NUL bytes defensively so callers cannot inject extra lines
    /// on the wire even if they bypassed [`Headers::validate`].
    pub fn encode(&self, out: &mut Vec<u8>) {
        for (name, value) in &self.fields {
            encode_line_part(name, out);
            out.extend_from_slice(b": ");
            encode_line_part(value, out);
            out.extend_from_slice(b"\r\n");
        }
    }
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Appends part of an HTTP/1 line, without any CR, LF or NUL that would end it early.
pub fn encode_line_part(bytes: &[u8], out: &mut Vec<u8>) {
    if bytes.iter().any(|&b| matches!(b, b'\r' | b'\n' | b'\0')) {
        out.extend(
            bytes
                .iter()
                .copied()
                .filter(|&b| !matches!(b, b'\r' | b'\n' | b'\0')),
        );
    } else {
        out.extend_from_slice(bytes);
    }
}

impl<N: Into<Bytes>, V: Into<Bytes>> FromIterator<(N, V)> for Headers {
    fn from_iter<I: IntoIterator<Item = (N, V)>>(iter: I) -> Self {
        Self::from_fields(
            iter.into_iter()
                .map(|(n, v)| (n.into(), v.into()))
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Headers {
        [
            ("Host", "mitmora.com"),
            ("X-Dup", "1"),
            ("accept", "*/*"),
            ("x-dup", "2"),
        ]
        .into_iter()
        .collect()
    }

    #[test]
    fn lookups_are_case_insensitive_and_keep_order() {
        let headers = sample();
        assert_eq!(headers.get("HOST"), Some(&b"mitmora.com"[..]));
        assert_eq!(
            headers.get_all("x-dup").collect::<Vec<_>>(),
            [&b"1"[..], b"2"]
        );
        assert!(headers.contains("Accept"));
        assert!(!headers.contains("cookie"));
    }

    #[test]
    fn set_replaces_first_in_place_and_drops_duplicates() {
        let mut headers = sample();
        headers.set("x-dup", "3");
        let names: Vec<_> = headers.iter().map(|(n, _)| n).collect();
        assert_eq!(names, [&b"Host"[..], b"X-Dup", b"accept"]);
        assert_eq!(headers.get("x-dup"), Some(&b"3"[..]));
    }

    #[test]
    fn set_appends_missing_field() {
        let mut headers = sample();
        headers.set("Content-Length", "5");
        assert_eq!(
            headers.fields().last().map(|(n, _)| n.as_ref()),
            Some(&b"Content-Length"[..])
        );
    }

    #[test]
    fn remove_deletes_all_occurrences() {
        let mut headers = sample();
        assert_eq!(headers.remove("X-DUP"), 2);
        assert_eq!(headers.len(), 2);
    }

    #[test]
    fn has_token_splits_comma_separated_values() {
        let headers: Headers = [("Connection", "keep-alive, Upgrade")]
            .into_iter()
            .collect();
        assert!(headers.has_token("connection", "upgrade"));
        assert!(!headers.has_token("connection", "close"));
    }

    #[test]
    fn encode_preserves_original_spelling() {
        let mut out = Vec::new();
        sample().encode(&mut out);
        assert_eq!(
            out,
            b"Host: mitmora.com\r\nX-Dup: 1\r\naccept: */*\r\nx-dup: 2\r\n"
        );
    }

    #[test]
    fn validate_and_encode_block_crlf_injection() {
        let injected: Headers = [("X-Test", "ok\r\nTransfer-Encoding: chunked")]
            .into_iter()
            .collect();
        assert!(injected.validate().is_err());
        let mut out = Vec::new();
        injected.encode(&mut out);
        assert_eq!(out, b"X-Test: okTransfer-Encoding: chunked\r\n");

        let bad_name: Headers = [("Bad Name", "1")].into_iter().collect();
        assert!(bad_name.validate().is_err());
    }
}
