//! Locating and parsing HTTP/1 message heads (start line + header fields).
//!
//! Behaviour ported from mitmproxy `net/http/http1/read.py` (v12.2.3, MIT) and the line
//! extraction of h11's `ReceiveBuffer`: leading empty lines are ignored, lines may end in CRLF or
//! a bare LF, obsolete line folding is joined into the previous value.

use bytes::Bytes;
use mitmora_model::authority::{default_port, parse_authority};
use mitmora_model::{Body, Headers, Request, Response};

use crate::error::{Error, excerpt};

/// Default upper bound for a message head, in bytes.
pub const DEFAULT_MAX_HEAD_SIZE: usize = 64 * 1024;

/// Outcome of scanning a receive buffer for a complete head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadScan {
    /// Not enough data yet.
    Incomplete,
    /// A complete head occupies `buf[start..end]` (`start` skips leading empty lines).
    Complete {
        /// Offset of the first byte of the start line.
        start: usize,
        /// Offset just past the terminating empty line.
        end: usize,
    },
}

/// Scans `buf` for a complete head, enforcing `max_head_size`.
pub fn scan_head(buf: &[u8], max_head_size: usize) -> Result<HeadScan, Error> {
    let start = buf
        .iter()
        .take_while(|b| matches!(b, b'\r' | b'\n'))
        .count();
    if start > max_head_size {
        return Err(Error::HeadTooLarge {
            limit: max_head_size,
        });
    }
    let head = &buf[start..];
    for newline in memchr::memchr_iter(b'\n', head) {
        let terminator = match head.get(newline + 1..) {
            Some([b'\n', ..]) => Some(newline + 2),
            Some([b'\r', b'\n', ..]) => Some(newline + 3),
            _ => None,
        };
        if let Some(len) = terminator {
            if start + len > max_head_size {
                return Err(Error::HeadTooLarge {
                    limit: max_head_size,
                });
            }
            return Ok(HeadScan::Complete {
                start,
                end: start + len,
            });
        }
    }
    if buf.len() > max_head_size {
        return Err(Error::HeadTooLarge {
            limit: max_head_size,
        });
    }
    Ok(HeadScan::Incomplete)
}

/// Splits a complete head into lines without line terminators, dropping the final empty line.
fn lines(head: &[u8]) -> impl Iterator<Item = &[u8]> {
    head.split(|b| *b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter(|line| !line.is_empty())
}

/// Parses a complete request head (as located by [`scan_head`]).
///
/// The body is left empty; the caller decodes it according to
/// [`expected_body_size`](super::expected_body_size).
pub fn parse_request_head(head: &[u8]) -> Result<Request, Error> {
    let mut lines = lines(head);
    let first = lines.next().unwrap_or_default();
    let line = parse_request_line(first).ok_or_else(|| Error::BadRequestLine(excerpt(first)))?;
    Ok(Request {
        host: line.host,
        port: line.port,
        method: Bytes::copy_from_slice(line.method),
        scheme: line.scheme,
        authority: Bytes::copy_from_slice(line.authority),
        path: line.path,
        http_version: Bytes::copy_from_slice(line.http_version),
        headers: parse_headers(lines)?,
        body: Body::Empty,
        trailers: None,
        stream: false,
        timestamp_start: None,
        timestamp_end: None,
    })
}

/// Parses a complete response head (as located by [`scan_head`]).
pub fn parse_response_head(head: &[u8]) -> Result<Response, Error> {
    let mut lines = lines(head);
    let first = lines.next().unwrap_or_default();
    let (http_version, status_code, reason) =
        parse_response_line(first).ok_or_else(|| Error::BadResponseLine(excerpt(first)))?;
    Ok(Response {
        http_version: Bytes::copy_from_slice(http_version),
        status_code,
        reason: Bytes::copy_from_slice(reason),
        headers: parse_headers(lines)?,
        body: Body::Empty,
        trailers: None,
        stream: false,
        timestamp_start: None,
        timestamp_end: None,
    })
}

struct RequestLine<'a> {
    method: &'a [u8],
    host: String,
    port: u16,
    scheme: Bytes,
    authority: &'a [u8],
    path: Bytes,
    http_version: &'a [u8],
}

fn parse_request_line(line: &[u8]) -> Option<RequestLine<'_>> {
    let mut parts = line
        .split(u8::is_ascii_whitespace)
        .filter(|p| !p.is_empty());
    let (method, target, http_version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || !is_http_version(http_version) {
        return None;
    }
    let mut request = RequestLine {
        method,
        host: String::new(),
        port: 0,
        scheme: Bytes::new(),
        authority: b"",
        path: Bytes::copy_from_slice(target),
        http_version,
    };
    if target == b"*" || target.starts_with(b"/") {
        // origin-form / asterisk-form: destination comes from the Host header later.
    } else if method == b"CONNECT" {
        let (host, port) = parse_authority(target).ok()?;
        (request.host, request.port) = (host, port?);
        request.authority = target;
        request.path = Bytes::new();
    } else {
        parse_absolute_form(target, &mut request)?;
    }
    Some(request)
}

fn parse_absolute_form<'a>(target: &'a [u8], request: &mut RequestLine<'a>) -> Option<()> {
    let separator = memchr::memmem::find(target, b"://")?;
    let scheme = target[..separator].to_ascii_lowercase();
    let rest = &target[separator + 3..];
    let (authority, path) = match memchr::memchr(b'/', rest) {
        Some(slash) => (&rest[..slash], &rest[slash..]),
        None => (rest, &b"/"[..]),
    };
    let (host, port) = parse_authority(authority).ok()?;
    request.port = port.or_else(|| default_port(&scheme))?;
    request.host = host;
    request.scheme = Bytes::from(scheme);
    request.authority = authority;
    request.path = Bytes::copy_from_slice(path);
    Some(())
}

/// `^HTTP/\d\.\d$`
fn is_http_version(version: &[u8]) -> bool {
    matches!(version, [b'H', b'T', b'T', b'P', b'/', major, b'.', minor]
        if major.is_ascii_digit() && minor.is_ascii_digit())
}

fn parse_response_line(line: &[u8]) -> Option<(&[u8], u16, &[u8])> {
    let line = line.trim_ascii_start();
    let version_end = line
        .iter()
        .position(u8::is_ascii_whitespace)
        .unwrap_or(line.len());
    let (http_version, rest) = line.split_at(version_end);
    let rest = rest.trim_ascii_start();
    let code_end = rest
        .iter()
        .position(u8::is_ascii_whitespace)
        .unwrap_or(rest.len());
    let (code, reason) = rest.split_at(code_end);
    if !is_http_version(http_version) || code.is_empty() || !code.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let status_code = std::str::from_utf8(code).ok()?.parse().ok()?;
    Some((http_version, status_code, reason.trim_ascii_start()))
}

/// Parses header lines; continuation lines (starting with space or tab) are folded into the
/// previous value with `\r\n `, as mitmproxy does.
pub(crate) fn parse_headers<'a>(lines: impl Iterator<Item = &'a [u8]>) -> Result<Headers, Error> {
    let mut fields: Vec<(Bytes, Bytes)> = Vec::new();
    for line in lines {
        if matches!(line.first(), Some(b' ' | b'\t')) {
            let (_, value) = fields
                .last_mut()
                .ok_or_else(|| Error::BadHeaderLine(excerpt(line)))?;
            let mut folded = Vec::with_capacity(value.len() + line.len() + 3);
            folded.extend_from_slice(value);
            folded.extend_from_slice(b"\r\n ");
            folded.extend_from_slice(line.trim_ascii());
            *value = Bytes::from(folded);
            continue;
        }
        let colon =
            memchr::memchr(b':', line).ok_or_else(|| Error::BadHeaderLine(excerpt(line)))?;
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        if name.is_empty() {
            return Err(Error::BadHeaderLine(excerpt(line)));
        }
        fields.push((
            Bytes::copy_from_slice(name),
            Bytes::copy_from_slice(value.trim_ascii()),
        ));
    }
    Ok(Headers::from_fields(fields))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_skips_leading_newlines_and_accepts_bare_lf() {
        let buf = b"\r\nGET / HTTP/1.1\nHost: a\n\nbody";
        assert_eq!(
            scan_head(buf, 1024),
            Ok(HeadScan::Complete { start: 2, end: 26 })
        );
        assert_eq!(&buf[26..], b"body");
    }

    #[test]
    fn scan_reports_incomplete_and_too_large() {
        assert_eq!(
            scan_head(b"GET / HTTP/1.1\r\nHost: a\r\n", 1024),
            Ok(HeadScan::Incomplete)
        );
        assert_eq!(
            scan_head(&[b'a'; 20], 10),
            Err(Error::HeadTooLarge { limit: 10 })
        );
        assert_eq!(
            scan_head(b"GET / HTTP/1.1\r\n\r\n", 5),
            Err(Error::HeadTooLarge { limit: 5 })
        );
    }

    #[test]
    fn absolute_form_without_path_gets_root_path() {
        let req = parse_request_head(b"GET HTTP://Mitmora.com:81 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!((req.host.as_str(), req.port), ("Mitmora.com", 81));
        assert_eq!((&req.scheme[..], &req.path[..]), (&b"http"[..], &b"/"[..]));
    }

    #[test]
    fn rejects_bad_request_lines() {
        for line in [
            "GET /\r\n\r\n",
            "GET / HTTP/1.1 x\r\n\r\n",
            "GET / HTTP/11\r\n\r\n",
            "CONNECT mitmora.com HTTP/1.1\r\n\r\n",
            "GET ftp://mitmora.com/ HTTP/1.1\r\n\r\n",
        ] {
            assert!(parse_request_head(line.as_bytes()).is_err(), "{line:?}");
        }
    }

    #[test]
    fn response_line_without_reason_is_accepted() {
        let resp = parse_response_head(b"HTTP/1.1 204\r\n\r\n").unwrap();
        assert_eq!((resp.status_code, &resp.reason[..]), (204, &b""[..]));
    }

    #[test]
    fn continuation_without_previous_header_is_rejected() {
        let err = parse_request_head(b"GET / HTTP/1.1\r\n folded\r\n\r\n").unwrap_err();
        assert!(matches!(err, Error::BadHeaderLine(_)));
    }

    #[test]
    fn leading_newlines_count_toward_head_size_limit() {
        let padding = vec![b'\n'; 64];
        assert_eq!(
            scan_head(&padding, 32),
            Err(Error::HeadTooLarge { limit: 32 })
        );
        let mut head = vec![b'\r'; 20];
        head.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
        assert_eq!(scan_head(&head, 30), Err(Error::HeadTooLarge { limit: 30 }));
    }
}
