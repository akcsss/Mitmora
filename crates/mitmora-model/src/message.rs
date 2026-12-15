//! HTTP requests and responses.
//!
//! Behaviour ported from mitmproxy `http.py` `Request`/`Response` (v12.2.3, MIT). Byte fields
//! keep exactly what was on the wire; string views are lossy conveniences.

use std::borrow::Cow;

use bytes::Bytes;

use crate::authority::{InvalidUrl, host_port, parse_url, split_host_port};
use crate::cookies::{SetCookie, parse_cookie_header, parse_set_cookie_header};
use crate::{Body, Headers, urlencoded};

/// An HTTP request.
#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    /// Target host (from the request target or the `Host` header).
    pub host: String,
    /// Target port.
    pub port: u16,
    /// Request method, e.g. `GET`.
    pub method: Bytes,
    /// `http`, `https`, or empty for origin-form requests not yet resolved.
    pub scheme: Bytes,
    /// Authority of absolute-form and CONNECT requests; empty for origin-form.
    pub authority: Bytes,
    /// Path including the query string; empty for CONNECT.
    pub path: Bytes,
    /// HTTP version, e.g. `HTTP/1.1`.
    pub http_version: Bytes,
    /// Header fields.
    pub headers: Headers,
    /// Raw body.
    pub body: Body,
    /// Trailer fields, if any were sent.
    pub trailers: Option<Headers>,
    /// Forward the body as it arrives instead of buffering it. Set by the proxy for bodies
    /// above `stream_large_bodies`, or by an addon in the `request_headers` hook (mitmproxy
    /// `Message.stream`).
    pub stream: bool,
    /// When the first byte of the request was received (seconds since the Unix epoch).
    pub timestamp_start: Option<f64>,
    /// When the last byte of the request was received.
    pub timestamp_end: Option<f64>,
}

/// An HTTP response.
#[derive(Clone, Debug, PartialEq)]
pub struct Response {
    /// HTTP version, e.g. `HTTP/1.1`.
    pub http_version: Bytes,
    /// Status code.
    pub status_code: u16,
    /// Reason phrase as sent by the server.
    pub reason: Bytes,
    /// Header fields.
    pub headers: Headers,
    /// Raw body.
    pub body: Body,
    /// Trailer fields, if any were sent.
    pub trailers: Option<Headers>,
    /// Forward the body as it arrives instead of buffering it; see [`Request::stream`].
    pub stream: bool,
    /// When the first byte of the response was received (seconds since the Unix epoch).
    pub timestamp_start: Option<f64>,
    /// When the last byte of the response was received.
    pub timestamp_end: Option<f64>,
}

/// The version mitmproxy records for HTTP/2 messages.
pub const HTTP_2: &[u8] = b"HTTP/2.0";

fn is_version(version: &[u8], expected: &[u8]) -> bool {
    version == expected
}

/// Replaces the body and keeps `Content-Length` consistent, as mitmproxy's `set_content` does:
/// the header is (re)written unless a `Transfer-Encoding` header is present.
fn replace_body(headers: &mut Headers, body: &mut Body, new_body: Body) {
    if !headers.contains("transfer-encoding") {
        headers.set("content-length", new_body.len().to_string());
    }
    *body = new_body;
}

impl Request {
    /// The method as text (lossy for non-UTF-8 bytes).
    pub fn method_str(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.method)
    }

    /// Whether the method equals `method`, ignoring ASCII case.
    pub fn is_method(&self, method: &str) -> bool {
        self.method.eq_ignore_ascii_case(method.as_bytes())
    }

    /// Whether this is an HTTP/1.0 request.
    pub fn is_http10(&self) -> bool {
        is_version(&self.http_version, b"HTTP/1.0")
    }

    /// Whether this is an HTTP/1.1 request.
    pub fn is_http11(&self) -> bool {
        is_version(&self.http_version, b"HTTP/1.1")
    }

    /// Whether this is an HTTP/2 request.
    pub fn is_http2(&self) -> bool {
        is_version(&self.http_version, HTTP_2)
    }

    /// The `Host` header value, or for HTTP/2 the `:authority` pseudo-header when present
    /// (mitmproxy `Request.host_header`).
    pub fn host_header(&self) -> Option<&[u8]> {
        if self.is_http2() && !self.authority.is_empty() {
            return Some(&self.authority);
        }
        self.headers.get("host")
    }

    /// The host named by the `Host` header (or `:authority`), else [`Request::host`]
    /// (mitmproxy `Request.pretty_host`). A header that is not a valid authority is used as it
    /// is, as mitmproxy does.
    pub fn pretty_host(&self) -> Cow<'_, str> {
        let Some(authority) = self.host_header().filter(|authority| !authority.is_empty()) else {
            return Cow::Borrowed(&self.host);
        };
        let host = std::str::from_utf8(authority)
            .ok()
            .and_then(split_host_port)
            .map(|(host, _)| {
                host.strip_prefix('[')
                    .and_then(|host| host.strip_suffix(']'))
                    .unwrap_or(host)
            });
        match host {
            Some(host) => Cow::Borrowed(host),
            None => String::from_utf8_lossy(authority),
        }
    }

    /// The full URL built from scheme, host, port and path (mitmproxy `Request.url`).
    pub fn url(&self) -> String {
        if self.is_method("CONNECT") {
            return format!("{}:{}", self.host, self.port);
        }
        let scheme = String::from_utf8_lossy(&self.scheme);
        let authority = host_port(&self.scheme, &self.host, self.port);
        format!(
            "{scheme}://{authority}{}",
            String::from_utf8_lossy(&self.path)
        )
    }

    /// Like [`Request::url`], but using the `Host` header as the host when present
    /// (mitmproxy `Request.pretty_url`).
    pub fn pretty_url(&self) -> String {
        let Some(host_header) = self.host_header() else {
            return self.url();
        };
        if self.is_method("CONNECT") {
            return String::from_utf8_lossy(host_header).into_owned();
        }
        format!(
            "{}://{}{}",
            String::from_utf8_lossy(&self.scheme),
            String::from_utf8_lossy(host_header),
            String::from_utf8_lossy(&self.path)
        )
    }

    /// Points the request at another URL: sets scheme, host, port and path, and rewrites the
    /// `Host` header and the authority if the request has them (mitmproxy `Request.url`
    /// setter).
    pub fn set_url(&mut self, url: &str) -> Result<(), InvalidUrl> {
        let parts = parse_url(url)?;
        self.scheme = parts.scheme.into();
        self.host = parts.host;
        self.port = parts.port;
        self.path = parts.path.into();
        let host = host_port(&self.scheme, &self.host, self.port);
        if !self.authority.is_empty() {
            self.authority = host.clone().into();
        }
        if self.headers.contains("host") {
            self.headers.set("host", host);
        }
        Ok(())
    }

    /// Replaces the raw body and updates `Content-Length` (see [`Response::set_body`]).
    pub fn set_body(&mut self, body: impl Into<Body>) {
        replace_body(&mut self.headers, &mut self.body, body.into());
    }

    /// The decoded query parameters of the path, in order (mitmproxy `Request.query`).
    pub fn query(&self) -> Vec<(String, String)> {
        let path = String::from_utf8_lossy(&self.path);
        urlencoded::query_of(&path).map_or_else(Vec::new, urlencoded::parse_pairs)
    }

    /// The cookies of every `Cookie` header, in order (mitmproxy `Request.cookies`).
    pub fn cookies(&self) -> Vec<(String, String)> {
        header_values(&self.headers, b"cookie")
            .flat_map(|line| parse_cookie_header(&line))
            .collect()
    }
}

impl Response {
    /// Creates a response with the standard reason phrase, the given headers and body.
    /// `Content-Length` is set from the body unless `Transfer-Encoding` is present.
    pub fn new(status_code: u16, headers: Headers, body: impl Into<Body>) -> Self {
        let mut response = Response {
            http_version: Bytes::from_static(b"HTTP/1.1"),
            status_code,
            reason: Bytes::from_static(crate::status::reason_phrase(status_code).as_bytes()),
            headers,
            body: Body::Empty,
            trailers: None,
            stream: false,
            timestamp_start: None,
            timestamp_end: None,
        };
        response.set_body(body);
        response
    }

    /// The reason phrase as text (lossy for non-UTF-8 bytes).
    pub fn reason_str(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.reason)
    }

    /// The cookies of every `Set-Cookie` header, one per header (mitmproxy `Response.cookies`,
    /// see [`crate::cookies`] for how commas are handled).
    pub fn set_cookies(&self) -> Vec<SetCookie> {
        header_values(&self.headers, b"set-cookie")
            .filter_map(|line| parse_set_cookie_header(&line))
            .collect()
    }

    /// Whether this is an HTTP/1.0 response.
    pub fn is_http10(&self) -> bool {
        is_version(&self.http_version, b"HTTP/1.0")
    }

    /// Whether this is an HTTP/2 response.
    pub fn is_http2(&self) -> bool {
        is_version(&self.http_version, HTTP_2)
    }

    /// Whether this is an HTTP/1.1 response.
    pub fn is_http11(&self) -> bool {
        is_version(&self.http_version, b"HTTP/1.1")
    }

    /// Replaces the raw body and keeps `Content-Length` consistent: the header is (re)written
    /// unless `Transfer-Encoding` is present (mitmproxy `Message.set_content`, without
    /// re-applying `Content-Encoding`, which arrives with content decoding in M3).
    pub fn set_body(&mut self, body: impl Into<Body>) {
        replace_body(&mut self.headers, &mut self.body, body.into());
    }
}

/// The values of every header named `name` (ASCII case-insensitive), as lossy text.
fn header_values<'a>(headers: &'a Headers, name: &'a [u8]) -> impl Iterator<Item = Cow<'a, str>> {
    headers
        .iter()
        .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| String::from_utf8_lossy(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Request {
        Request {
            host: "mitmora.com".into(),
            port: 8080,
            method: Bytes::from_static(b"GET"),
            scheme: Bytes::from_static(b"http"),
            authority: Bytes::new(),
            path: Bytes::from_static(b"/a?b=1"),
            http_version: Bytes::from_static(b"HTTP/1.1"),
            headers: [("Host", "alias.test")].into_iter().collect(),
            body: Body::Empty,
            trailers: None,
            stream: false,
            timestamp_start: None,
            timestamp_end: None,
        }
    }

    #[test]
    fn set_url_moves_the_request_and_its_host_header() {
        let mut request = request();
        request.set_url("https://new.test/x?y").unwrap();
        assert_eq!(request.url(), "https://new.test/x?y");
        assert_eq!(request.headers.get_str("Host"), Some("new.test"));
        assert!(
            request.authority.is_empty(),
            "origin-form requests stay origin-form"
        );

        let mut h2 = self::request();
        h2.authority = Bytes::from_static(b"mitmora.com:8080");
        h2.headers.remove("host");
        h2.set_url("http://other.test:81/").unwrap();
        assert_eq!(&h2.authority[..], b"other.test:81");
        assert!(!h2.headers.contains("host"), "no Host header is added");
        assert!(h2.set_url("not a url").is_err());
        assert_eq!(h2.host, "other.test", "a failed set_url changes nothing");
    }

    #[test]
    fn query_and_cookies_are_decoded_from_every_header() {
        let mut request = request();
        request.path = Bytes::from_static(b"/s?q=%E4%B8%AD+1&x#frag");
        request.headers.append("Cookie", "a=1; b=2");
        request.headers.append("cookie", "c=3");
        let pairs = |list: &[(&str, &str)]| -> Vec<(String, String)> {
            list.iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect()
        };
        assert_eq!(request.query(), pairs(&[("q", "中 1"), ("x", "")]));
        assert_eq!(
            request.cookies(),
            pairs(&[("a", "1"), ("b", "2"), ("c", "3")])
        );

        let mut headers = Headers::new();
        headers.append("Set-Cookie", "sid=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT");
        headers.append("set-cookie", "theme=dark; Path=/");
        let names: Vec<_> = Response::new(200, headers, "")
            .set_cookies()
            .into_iter()
            .map(|cookie| cookie.name)
            .collect();
        assert_eq!(names, ["sid", "theme"]);
    }

    #[test]
    fn url_uses_host_and_non_default_port() {
        assert_eq!(request().url(), "http://mitmora.com:8080/a?b=1");
        assert_eq!(request().pretty_url(), "http://alias.test/a?b=1");
    }

    #[test]
    fn pretty_host_prefers_the_host_header_without_its_port() {
        let host = |header: &str| {
            let mut request = request();
            request.headers.set("host", header.to_owned());
            request.pretty_host().into_owned()
        };
        assert_eq!(host("alias.test:8443"), "alias.test");
        assert_eq!(host("[::1]:80"), "::1");
        assert_eq!(
            host("bad:port"),
            "bad:port",
            "used as it is, like mitmproxy"
        );
        assert_eq!(host(""), "mitmora.com");
        let mut no_header = request();
        no_header.headers.remove("host");
        assert_eq!(no_header.pretty_host(), "mitmora.com");
    }

    #[test]
    fn http2_requests_use_the_authority_as_host_header() {
        let mut h2 = request();
        h2.http_version = Bytes::from_static(HTTP_2);
        h2.authority = Bytes::from_static(b"h2.test");
        assert!(h2.is_http2());
        assert_eq!(h2.pretty_url(), "http://h2.test/a?b=1");
        h2.authority = Bytes::new();
        assert_eq!(h2.host_header(), Some(&b"alias.test"[..]));
    }

    #[test]
    fn set_body_updates_content_length_unless_chunked() {
        let mut req = request();
        req.set_body("hello");
        assert_eq!(req.headers.get("content-length"), Some(&b"5"[..]));

        let mut chunked = request();
        chunked.headers.append("Transfer-Encoding", "chunked");
        chunked.set_body("hello");
        assert!(!chunked.headers.contains("content-length"));
    }

    #[test]
    fn new_response_uses_standard_reason() {
        let response = Response::new(404, Headers::new(), "nope");
        assert_eq!(response.reason_str(), "Not Found");
        assert_eq!(response.headers.get("content-length"), Some(&b"4"[..]));
    }
}
