//! Errors of the protocol codecs.

use thiserror::Error;

/// A protocol violation or a limit exceeded while decoding.
///
/// Every variant is a property of untrusted input; none of them indicates a bug.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum Error {
    /// The request or response head exceeds the configured size limit.
    #[error("message head exceeds {limit} bytes")]
    HeadTooLarge {
        /// The limit that was exceeded.
        limit: usize,
    },
    /// A SOCKS client spoke another protocol version (or not SOCKS at all).
    #[error(
        "{}Invalid SOCKS version. Expected 0x05, got 0x{version:x}",
        if *looks_like_http { "Probably not a SOCKS request but a regular HTTP request. " } else { "" }
    )]
    SocksVersion {
        /// The version byte received.
        version: u8,
        /// Whether the data starts like an HTTP request line.
        looks_like_http: bool,
    },
    /// A SOCKS request other than `CONNECT` (shown as Python bytes, like mitmproxy).
    #[error("Unsupported SOCKS5 request: {0}")]
    SocksUnsupportedRequest(String),
    /// A SOCKS request with an unknown address type.
    #[error("Unknown address type: {0}")]
    SocksAddressType(u8),
    /// The peer's CONNECT reply was malformed or rejected the request.
    #[error("SOCKS5 CONNECT failed: {0}")]
    SocksReply(&'static str),
    /// A SOCKS5 field cannot fit in its one-octet length prefix.
    #[error("SOCKS5 {0} must contain 1 to 255 bytes")]
    SocksFieldLength(&'static str),
    /// The request line is malformed.
    #[error("bad HTTP request line: {0:?}")]
    BadRequestLine(String),
    /// The status line is malformed.
    #[error("bad HTTP response line: {0:?}")]
    BadResponseLine(String),
    /// A header line is malformed.
    #[error("invalid header line: {0:?}")]
    BadHeaderLine(String),
    /// Header fields are syntactically valid but unsafe or contradictory (request smuggling).
    #[error("{0}")]
    InvalidHeaders(String),
    /// Chunked transfer coding is malformed.
    #[error("invalid chunked encoding: {0}")]
    BadChunk(String),
    /// The peer closed the connection before the body was complete.
    #[error("connection closed before the message body was complete")]
    IncompleteBody,
    /// The `Content-Encoding` names a coding that is not supported.
    #[error("unknown content encoding: {0:?}")]
    UnknownContentEncoding(String),
    /// The body is not valid data for its content coding.
    #[error("invalid {coding} data: {message}")]
    BadContentEncoding {
        /// The coding that failed.
        coding: &'static str,
        /// What went wrong.
        message: String,
    },
    /// A WebSocket peer broke the protocol; the connection must be closed with `code`.
    #[error("WebSocket error: {message}")]
    WebSocket {
        /// The close code to send (RFC 6455 section 7.4.1).
        code: u16,
        /// What went wrong.
        message: &'static str,
    },
    /// A message cannot be represented in HTTP/2.
    #[error("cannot convert message for HTTP/2: {0}")]
    Http2(String),
    /// The decoded body would exceed the size limit.
    #[error("decoded body exceeds {limit} bytes")]
    DecodedBodyTooLarge {
        /// The limit that was exceeded.
        limit: usize,
    },
}

/// Lossy, length-capped rendering of untrusted bytes for error messages.
pub(crate) fn excerpt(bytes: &[u8]) -> String {
    const MAX: usize = 100;
    let shown = &bytes[..bytes.len().min(MAX)];
    let mut text = String::from_utf8_lossy(shown).into_owned();
    if bytes.len() > MAX {
        text.push('…');
    }
    text
}
