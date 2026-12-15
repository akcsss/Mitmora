//! Message framing decisions: body length, header validation, connection persistence.
//!
//! Behaviour ported from mitmproxy `net/http/http1/read.py` (`expected_http_body_size`,
//! `connection_close`) and `net/http/validate.py` (v12.2.3, MIT), which implement RFC 9112 §6
//! with deliberately strict request-smuggling checks.

use mitmora_model::{Headers, Request, Response};

use crate::error::{Error, excerpt};

/// How the length of a message body is determined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodySize {
    /// Exactly this many bytes (`0` means no body).
    Known(u64),
    /// Chunked transfer coding.
    Chunked,
    /// Everything until the peer closes the connection.
    UntilEof,
}

/// The transfer codings mitmproxy accepts (anything else is rejected).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferEncoding {
    /// `chunked`, optionally preceded by `compress`, `deflate` or `gzip`.
    Chunked,
    /// `compress`, `deflate` or `gzip` without `chunked` (responses only).
    CompressedUntilEof,
    /// `identity`.
    Identity,
}

/// Parses a `Content-Length` value: `0` or digits without a leading zero.
pub fn parse_content_length(value: &[u8]) -> Result<u64, Error> {
    let invalid = || {
        Error::InvalidHeaders(format!(
            "invalid content-length header: {:?}",
            excerpt(value)
        ))
    };
    let valid = matches!(value, [b'0'] | [b'1'..=b'9', ..]) && value.iter().all(u8::is_ascii_digit);
    if !valid {
        return Err(invalid());
    }
    std::str::from_utf8(value)
        .ok()
        .and_then(|v| v.parse().ok())
        .ok_or_else(invalid)
}

/// Parses a `Transfer-Encoding` value (case-insensitive, whitespace around commas ignored).
pub fn parse_transfer_encoding(value: &[u8]) -> Result<TransferEncoding, Error> {
    let normalized: Vec<String> = value
        .split(|b| *b == b',')
        .map(|t| String::from_utf8_lossy(t.trim_ascii()).to_ascii_lowercase())
        .collect();
    let normalized: Vec<&str> = normalized.iter().map(String::as_str).collect();
    match normalized.as_slice() {
        ["chunked"] | ["compress" | "deflate" | "gzip", "chunked"] => Ok(TransferEncoding::Chunked),
        ["compress" | "deflate" | "gzip"] => Ok(TransferEncoding::CompressedUntilEof),
        ["identity"] => Ok(TransferEncoding::Identity),
        _ => Err(Error::InvalidHeaders(format!(
            "unknown transfer-encoding header: {:?}",
            excerpt(value)
        ))),
    }
}

/// Which side of the exchange a message is, for [`validate_headers`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    /// A request.
    Request,
    /// A response with this status code.
    Response(u16),
}

/// Rejects header combinations that enable request smuggling (mitmproxy `validate_headers`).
pub fn validate_headers(
    headers: &Headers,
    http_version: &[u8],
    kind: MessageKind,
) -> Result<(), Error> {
    let mut transfer_encodings = Vec::new();
    let mut content_lengths = Vec::new();
    for (name, value) in headers.iter() {
        if !is_token(name) {
            return Err(Error::InvalidHeaders(format!(
                "invalid header name: {:?}",
                excerpt(name)
            )));
        }
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            transfer_encodings.push(value);
        } else if name.eq_ignore_ascii_case(b"content-length") {
            content_lengths.push(value);
        }
    }
    let invalid = |msg: String| Err(Error::InvalidHeaders(msg));
    match (transfer_encodings.as_slice(), content_lengths.as_slice()) {
        ([], []) => Ok(()),
        ([_, ..], [_, ..]) => {
            invalid("message with both transfer-encoding and content-length headers".into())
        }
        ([te], []) => validate_transfer_encoding(te, http_version, kind),
        ([_, _, ..], []) => invalid("multiple transfer-encoding headers".into()),
        ([], [cl]) => parse_content_length(cl).map(drop),
        ([], [_, _, ..]) => invalid("multiple content-length headers".into()),
    }
}

fn validate_transfer_encoding(
    te: &[u8],
    http_version: &[u8],
    kind: MessageKind,
) -> Result<(), Error> {
    let shown = excerpt(te);
    if http_version != b"HTTP/1.1" {
        let version = excerpt(http_version);
        return Err(Error::InvalidHeaders(format!(
            "unexpected HTTP transfer-encoding {shown:?} for {version}"
        )));
    }
    if let MessageKind::Response(status) = kind
        && ((100..=199).contains(&status) || status == 204)
    {
        return Err(Error::InvalidHeaders(format!(
            "unexpected HTTP transfer-encoding {shown:?} for response with status code {status}"
        )));
    }
    match (parse_transfer_encoding(te)?, kind) {
        (TransferEncoding::Chunked, _) | (_, MessageKind::Response(_)) => Ok(()),
        (_, MessageKind::Request) => Err(Error::InvalidHeaders(format!(
            "unexpected HTTP transfer-encoding {shown:?} for request"
        ))),
    }
}

/// RFC 9110 token characters, as accepted for header names.
fn is_token(name: &[u8]) -> bool {
    !name.is_empty()
        && name
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b))
}

/// The expected body length of `request`, or of `response` to `request` (RFC 9112 §6.3).
pub fn expected_body_size(
    request: &Request,
    response: Option<&Response>,
) -> Result<BodySize, Error> {
    let headers = match response {
        None => &request.headers,
        Some(response) => {
            let status = response.status_code;
            if request.is_method("HEAD")
                || (100..=199).contains(&status)
                || matches!(status, 204 | 304)
            {
                return Ok(BodySize::Known(0));
            }
            if (200..=299).contains(&status) && request.is_method("CONNECT") {
                return Ok(BodySize::Known(0));
            }
            &response.headers
        }
    };
    if let Some(te) = headers.get("transfer-encoding") {
        match parse_transfer_encoding(te)? {
            TransferEncoding::Chunked => return Ok(BodySize::Chunked),
            TransferEncoding::CompressedUntilEof | TransferEncoding::Identity
                if response.is_some() =>
            {
                return Ok(BodySize::UntilEof);
            }
            TransferEncoding::CompressedUntilEof if !headers.contains("content-length") => {
                return Ok(BodySize::UntilEof);
            }
            _ => {}
        }
    }
    if let Some(cl) = headers.get("content-length") {
        return parse_content_length(cl).map(BodySize::Known);
    }
    Ok(if response.is_none() {
        BodySize::Known(0)
    } else {
        BodySize::UntilEof
    })
}

/// Whether the connection must be closed after this message (RFC 9112 §9.3).
pub fn connection_close(http_version: &[u8], headers: &Headers) -> bool {
    if headers.has_token("connection", "close") {
        return true;
    }
    if headers.has_token("connection", "keep-alive") {
        return false;
    }
    !matches!(http_version, b"HTTP/1.1" | b"HTTP/2.0")
}

/// Whether the connection turns into a raw tunnel after this exchange
/// (`101 Switching Protocols`, or a successful CONNECT).
pub fn becomes_tunnel(request: &Request, response: &Response) -> bool {
    response.status_code == 101 || (response.status_code == 200 && request.is_method("CONNECT"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http1::{parse_request_head, parse_response_head};

    fn req(head: &str) -> Request {
        parse_request_head(head.as_bytes()).unwrap()
    }

    fn resp(head: &str) -> Response {
        parse_response_head(head.as_bytes()).unwrap()
    }

    #[test]
    fn request_body_size() {
        let get = req("GET / HTTP/1.1\r\n\r\n");
        assert_eq!(expected_body_size(&get, None), Ok(BodySize::Known(0)));
        let post = req("POST / HTTP/1.1\r\nContent-Length: 12\r\n\r\n");
        assert_eq!(expected_body_size(&post, None), Ok(BodySize::Known(12)));
        let chunked = req("POST / HTTP/1.1\r\nTransfer-Encoding: gzip, Chunked\r\n\r\n");
        assert_eq!(expected_body_size(&chunked, None), Ok(BodySize::Chunked));
    }

    #[test]
    fn response_body_size() {
        let get = req("GET / HTTP/1.1\r\n\r\n");
        let head = req("HEAD / HTTP/1.1\r\n\r\n");
        let ok = resp("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n");
        assert_eq!(expected_body_size(&get, Some(&ok)), Ok(BodySize::Known(5)));
        assert_eq!(expected_body_size(&head, Some(&ok)), Ok(BodySize::Known(0)));
        let no_length = resp("HTTP/1.0 200 OK\r\n\r\n");
        assert_eq!(
            expected_body_size(&get, Some(&no_length)),
            Ok(BodySize::UntilEof)
        );
        let not_modified = resp("HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n");
        assert_eq!(
            expected_body_size(&get, Some(&not_modified)),
            Ok(BodySize::Known(0))
        );
    }

    #[test]
    fn content_length_must_be_canonical_digits() {
        assert_eq!(parse_content_length(b"0"), Ok(0));
        assert_eq!(parse_content_length(b"42"), Ok(42));
        for bad in [
            &b""[..],
            b"01",
            b"+1",
            b"-1",
            b"1 ",
            b"1,1",
            b"99999999999999999999999",
        ] {
            assert!(parse_content_length(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn smuggling_combinations_are_rejected() {
        let both =
            req("POST / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n");
        let two_cl = req("POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n");
        let te_http10 = req("POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n");
        let gzip_request = req("POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n");
        let bad_name = req("GET / HTTP/1.1\r\nHost : a\r\n\r\n");
        for r in [both, two_cl, te_http10, gzip_request, bad_name] {
            assert!(validate_headers(&r.headers, &r.http_version, MessageKind::Request).is_err());
        }
        let ok = req("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n");
        assert_eq!(
            validate_headers(&ok.headers, &ok.http_version, MessageKind::Request),
            Ok(())
        );
    }

    #[test]
    fn persistence_follows_version_and_connection_header() {
        let h = |s: &str| -> Headers { [("Connection", s.to_owned())].into_iter().collect() };
        assert!(!connection_close(b"HTTP/1.1", &Headers::new()));
        assert!(connection_close(b"HTTP/1.0", &Headers::new()));
        assert!(!connection_close(b"HTTP/1.0", &h("Keep-Alive")));
        assert!(connection_close(b"HTTP/1.1", &h("keep-alive, close")));
    }
}
