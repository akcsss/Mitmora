//! Conversions between Mitmora's messages and the `http` types the `h2` crate works with, and
//! between HTTP/2 and HTTP/1 requests.
//!
//! Behaviour ported from mitmproxy `proxy/layers/http/_http2.py` (`parse_h2_request_headers`,
//! `format_h2_request_headers`, `format_h2_response_headers`, `normalize_h1_headers`) and
//! `proxy/layers/http/_http1.py` (`Http1Client`, the HTTP/2 to HTTP/1 conversion), v12.2.3, MIT.
//!
//! `h2` carries the pseudo-headers in the URI and the status code, and header names in
//! lowercase. Converting to it lowercases names and drops the connection-specific headers
//! HTTP/2 forbids (RFC 9113 section 8.2.2), which messages from HTTP/1 peers routinely carry.
//! Only conversion lives here; `mitmora-proxy` drives the `h2` connections.

use bytes::Bytes;
use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::uri::{Authority, PathAndQuery, Scheme, Uri};
use http::{Method, StatusCode};
use mitmora_model::authority::{default_port, host_port, parse_authority};
use mitmora_model::{Body, HTTP_2, Headers, Request, Response};

use crate::Error;

/// The ALPN protocol id of HTTP/2.
pub const ALPN_H2: &[u8] = b"h2";

/// Headers that only make sense on an HTTP/1 connection (RFC 9113 section 8.2.2).
const CONNECTION_SPECIFIC: [&str; 5] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

/// Converts a request received over HTTP/2. Host and port come from `:authority`; without
/// one they stay empty for the caller to fill in.
pub fn request_from_h2(parts: &http::request::Parts) -> Result<Request, Error> {
    let scheme = Bytes::copy_from_slice(parts.uri.scheme_str().unwrap_or_default().as_bytes());
    let authority = parts
        .uri
        .authority()
        .map(|authority| Bytes::copy_from_slice(authority.as_str().as_bytes()))
        .unwrap_or_default();
    let (host, port) = if authority.is_empty() {
        (String::new(), 0)
    } else {
        let (host, port) = parse_authority(&authority)
            .map_err(|_| Error::Http2(format!("invalid :authority {:?}", parts.uri)))?;
        (host, port.or_else(|| default_port(&scheme)).unwrap_or(443))
    };
    let path = parts
        .uri
        .path_and_query()
        .map(|path| Bytes::copy_from_slice(path.as_str().as_bytes()))
        .unwrap_or_default();
    Ok(Request {
        host,
        port,
        method: Bytes::copy_from_slice(parts.method.as_str().as_bytes()),
        scheme,
        authority,
        path,
        http_version: Bytes::from_static(HTTP_2),
        headers: headers_from_h2(&parts.headers),
        body: Body::Empty,
        trailers: None,
        stream: false,
        timestamp_start: None,
        timestamp_end: None,
    })
}

/// Converts a request for sending over HTTP/2. `:authority` is the request's authority, else
/// its `Host` header (which is then left out), else its host and port.
pub fn request_to_h2(request: &Request) -> Result<http::Request<()>, Error> {
    let method = Method::from_bytes(&request.method)
        .map_err(|_| Error::Http2(format!("invalid method {:?}", request.method_str())))?;
    let mut headers = request.headers.clone();
    let authority = if !request.authority.is_empty() {
        request.authority.clone()
    } else if let Some(host) = request.headers.get("host") {
        let host = Bytes::copy_from_slice(host);
        headers.remove("host");
        host
    } else {
        Bytes::from(host_port(&request.scheme, &request.host, request.port))
    };
    let scheme = if request.scheme.is_empty() {
        Scheme::HTTPS
    } else {
        Scheme::try_from(&request.scheme[..])
            .map_err(|_| Error::Http2("invalid :scheme".to_owned()))?
    };
    let authority = Authority::try_from(&authority[..])
        .map_err(|_| Error::Http2(format!("invalid :authority {authority:?}")))?;
    let path = if request.path.is_empty() {
        PathAndQuery::from_static("/")
    } else {
        PathAndQuery::try_from(&request.path[..])
            .map_err(|_| Error::Http2(format!("invalid :path {:?}", request.path)))?
    };
    let uri = Uri::builder()
        .scheme(scheme)
        .authority(authority)
        .path_and_query(path)
        .build()
        .map_err(|error| Error::Http2(format!("invalid request target: {error}")))?;
    let mut converted = http::Request::new(());
    *converted.method_mut() = method;
    *converted.uri_mut() = uri;
    *converted.version_mut() = http::Version::HTTP_2;
    *converted.headers_mut() = headers_to_h2(&headers)?;
    Ok(converted)
}

/// Converts a response received over HTTP/2. HTTP/2 has no reason phrase.
pub fn response_from_h2(parts: &http::response::Parts) -> Response {
    Response {
        http_version: Bytes::from_static(HTTP_2),
        status_code: parts.status.as_u16(),
        reason: Bytes::new(),
        headers: headers_from_h2(&parts.headers),
        body: Body::Empty,
        trailers: None,
        stream: false,
        timestamp_start: None,
        timestamp_end: None,
    }
}

/// Converts a response of any HTTP version for sending over HTTP/2.
pub fn response_to_h2(response: &Response) -> Result<http::Response<()>, Error> {
    let status = StatusCode::from_u16(response.status_code)
        .map_err(|_| Error::Http2(format!("invalid status code {}", response.status_code)))?;
    let mut converted = http::Response::new(());
    *converted.status_mut() = status;
    *converted.version_mut() = http::Version::HTTP_2;
    *converted.headers_mut() = headers_to_h2(&response.headers)?;
    Ok(converted)
}

/// Header fields of an `h2` message, in the order the map yields them.
pub fn headers_from_h2(map: &HeaderMap) -> Headers {
    map.iter()
        .map(|(name, value)| {
            (
                Bytes::copy_from_slice(name.as_str().as_bytes()),
                Bytes::copy_from_slice(value.as_bytes()),
            )
        })
        .collect()
}

/// Header fields for an `h2` message: names lowercased, connection-specific fields dropped
/// (`TE` is kept only as `trailers`).
pub fn headers_to_h2(headers: &Headers) -> Result<HeaderMap, Error> {
    let mut map = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers.iter() {
        let forbidden = CONNECTION_SPECIFIC
            .iter()
            .any(|forbidden| name.eq_ignore_ascii_case(forbidden.as_bytes()));
        let bad_te = name.eq_ignore_ascii_case(b"te") && !value.eq_ignore_ascii_case(b"trailers");
        if forbidden || bad_te {
            continue;
        }
        let invalid = || Error::Http2(format!("invalid header {:?}", excerpt_field(name, value)));
        let name = HeaderName::from_bytes(name).map_err(|_| invalid())?;
        let value = HeaderValue::from_bytes(value).map_err(|_| invalid())?;
        map.append(name, value);
    }
    Ok(map)
}

fn excerpt_field(name: &[u8], value: &[u8]) -> String {
    let mut field = name.to_vec();
    field.extend_from_slice(b": ");
    field.extend_from_slice(value);
    crate::error::excerpt(&field)
}

/// The HTTP/1.1 request to send upstream for an HTTP/2 request: `:authority` becomes the
/// `Host` header, several `Cookie` fields are joined into one (RFC 9113 section 8.2.3) and a
/// body without length gets framing: `Content-Length` when `body_length` is known, chunked
/// otherwise (mitmproxy sends such bodies unframed).
pub fn downgrade_request(request: &Request, body_length: Option<u64>) -> Request {
    let mut downgraded = request.clone();
    downgraded.http_version = Bytes::from_static(b"HTTP/1.1");
    let headers = &mut downgraded.headers;
    if !headers.contains("host") && !request.authority.is_empty() {
        headers.insert(0, "Host", request.authority.clone());
    }
    downgraded.authority = Bytes::new();
    let cookies: Vec<&[u8]> = request.headers.get_all("cookie").collect();
    if cookies.len() > 1 {
        headers.set("cookie", cookies.join(&b"; "[..]));
    }
    let framed = headers.contains("content-length") || headers.contains("transfer-encoding");
    if !framed {
        match body_length {
            Some(0) if !expects_body(request) => {}
            Some(length) => headers.append("content-length", length.to_string()),
            None => headers.append("transfer-encoding", "chunked"),
        }
    }
    downgraded
}

/// Whether servers expect a length on requests with this method even when the body is empty.
fn expects_body(request: &Request) -> bool {
    ["POST", "PUT", "PATCH"]
        .iter()
        .any(|method| request.is_method(method))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h2_request(uri: &str, headers: &[(&str, &str)]) -> http::request::Parts {
        let mut builder = http::Request::builder().method("POST").uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(()).unwrap().into_parts().0
    }

    #[test]
    fn received_requests_take_host_and_port_from_the_authority() {
        let parts = h2_request("https://mitmora.com/a?b=1", &[("cookie", "a=1")]);
        let request = request_from_h2(&parts).unwrap();
        assert_eq!((request.host.as_str(), request.port), ("mitmora.com", 443));
        assert_eq!(&request.authority[..], b"mitmora.com");
        assert_eq!(&request.path[..], b"/a?b=1");
        assert!(request.is_http2());
        assert_eq!(request.url(), "https://mitmora.com/a?b=1");
        assert_eq!(request.headers.get("cookie"), Some(&b"a=1"[..]));

        let explicit = request_from_h2(&h2_request("http://mitmora.com:8080/", &[])).unwrap();
        assert_eq!(explicit.port, 8080);
    }

    #[test]
    fn requests_from_http1_move_the_host_header_into_the_authority() {
        let mut request = request_from_h2(&h2_request("https://a.test/x", &[])).unwrap();
        request.authority = Bytes::new();
        request.headers = [
            ("Host", "b.test"),
            ("Connection", "keep-alive"),
            ("X-A", "1"),
        ]
        .into_iter()
        .collect();
        let converted = request_to_h2(&request).unwrap();
        assert_eq!(converted.uri(), "https://b.test/x");
        let names: Vec<_> = converted.headers().keys().map(HeaderName::as_str).collect();
        assert_eq!(names, ["x-a"]);
    }

    #[test]
    fn responses_lose_connection_specific_headers_and_keep_te_trailers() {
        let headers = [
            ("Content-Type", "text/plain"),
            ("Transfer-Encoding", "chunked"),
            ("TE", "gzip"),
            ("Set-Cookie", "a=1"),
            ("Set-Cookie", "b=2"),
        ];
        let response = Response::new(200, headers.into_iter().collect(), Body::Empty);
        let converted = response_to_h2(&response).unwrap();
        let fields: Vec<_> = converted
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str(), value.to_str().unwrap()))
            .collect();
        assert_eq!(
            fields,
            [
                ("content-type", "text/plain"),
                ("set-cookie", "a=1"),
                ("set-cookie", "b=2")
            ]
        );
        let back = response_from_h2(&converted.into_parts().0);
        assert!(back.is_http2() && back.reason.is_empty());

        let te: Headers = [("te", "trailers")].into_iter().collect();
        assert_eq!(headers_to_h2(&te).unwrap().len(), 1);
        let bad: Headers = [("x-bad", "a\nb")].into_iter().collect();
        assert!(headers_to_h2(&bad).is_err());
    }

    #[test]
    fn downgraded_requests_get_a_host_header_one_cookie_and_framing() {
        let parts = h2_request(
            "https://mitmora.com/",
            &[("cookie", "a=1"), ("cookie", "b=2")],
        );
        let request = request_from_h2(&parts).unwrap();

        let buffered = downgrade_request(&request, Some(5));
        assert!(buffered.is_http11() && buffered.authority.is_empty());
        let fields: Vec<_> = buffered.headers.iter().collect();
        assert_eq!(
            fields,
            [
                (&b"Host"[..], &b"mitmora.com"[..]),
                (b"cookie", b"a=1; b=2"),
                (b"content-length", b"5"),
            ]
        );
        let streamed = downgrade_request(&request, None);
        assert_eq!(
            streamed.headers.get("transfer-encoding"),
            Some(&b"chunked"[..])
        );

        let mut get = request_from_h2(&h2_request("https://mitmora.com/", &[])).unwrap();
        get.method = Bytes::from_static(b"GET");
        assert!(
            !downgrade_request(&get, Some(0))
                .headers
                .contains("content-length")
        );
    }
}
