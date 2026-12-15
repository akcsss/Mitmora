//! Parsing of `host[:port]` authorities and URL helpers.
//!
//! Behaviour ported from mitmproxy `net/http/url.py` (`parse`, `parse_authority`, `hostport`,
//! `default_port`) and `net/check.py` (`is_valid_host`) (v12.2.3, MIT). Internationalised
//! (non-ASCII) host names are rejected; they arrive punycode-encoded in practice.

use std::net::IpAddr;

use thiserror::Error;

/// A malformed authority (`Host` header, CONNECT target or absolute-form URL host).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid authority: {0:?}")]
pub struct InvalidAuthority(pub String);

/// Splits `host[:port]` (IPv6 hosts in brackets) and validates both parts.
///
/// Returns the host without brackets and the port, if one was given.
pub fn parse_authority(authority: &[u8]) -> Result<(String, Option<u16>), InvalidAuthority> {
    let invalid = || InvalidAuthority(String::from_utf8_lossy(authority).into_owned());
    let text = std::str::from_utf8(authority).map_err(|_| invalid())?;
    let (host, port) = split_host_port(text).ok_or_else(invalid)?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if !is_valid_host(host) {
        return Err(invalid());
    }
    let port = match port {
        Some(digits) => Some(digits.parse::<u16>().map_err(|_| invalid())?),
        None => None,
    };
    Ok((host.to_owned(), port))
}

/// Mirrors `^(?P<host>[^:]+|\[.+\])(?::(?P<port>\d+))?$`.
pub(crate) fn split_host_port(text: &str) -> Option<(&str, Option<&str>)> {
    let (host, rest) = if text.starts_with('[') {
        let end = text.rfind(']')?;
        let (host, rest) = text.split_at(end + 1);
        if host.len() <= 2 {
            return None;
        }
        (host, rest)
    } else {
        match text.find(':') {
            Some(colon) => text.split_at(colon),
            None => (text, ""),
        }
    };
    if host.is_empty() {
        return None;
    }
    if rest.is_empty() {
        return Some((host, None));
    }
    let port = rest.strip_prefix(':')?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((host, Some(port)))
}

/// Whether `host` is a valid DNS name (labels of `[A-Za-z0-9_-]{1,63}`) or an IP address.
pub fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 255 {
        return false;
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    let labels_valid = name.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    labels_valid || host.parse::<IpAddr>().is_ok()
}

/// The default port of `http` (80) and `https` (443); `None` for other schemes.
pub fn default_port(scheme: &[u8]) -> Option<u16> {
    if scheme.eq_ignore_ascii_case(b"http") {
        Some(80)
    } else if scheme.eq_ignore_ascii_case(b"https") {
        Some(443)
    } else {
        None
    }
}

/// `host` or `host:port`, omitting the port when it is the scheme's default. IPv6 hosts are
/// bracketed.
pub fn host_port(scheme: &[u8], host: &str, port: u16) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if default_port(scheme) == Some(port) {
        host
    } else {
        format!("{host}:{port}")
    }
}

/// A URL that is not `scheme://[userinfo@]host[:port][path]`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid URL: {0:?}")]
pub struct InvalidUrl(pub String);

/// The parts of an absolute URL that a request is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlParts {
    /// The scheme, lowercased.
    pub scheme: String,
    /// The host, lowercased and without brackets.
    pub host: String,
    /// The port; the scheme's default (80 for unknown schemes) when the URL has none.
    pub port: u16,
    /// Path and query, starting with `/`.
    pub path: String,
}

/// Splits an absolute URL into scheme, host, port and path (mitmproxy `url.parse`).
///
/// Unlike mitmproxy, the fragment is dropped (it is never sent to servers) and only bytes that
/// cannot appear in a request target (non-ASCII, controls, space) are percent-encoded.
pub fn parse_url(url: &str) -> Result<UrlParts, InvalidUrl> {
    let invalid = || InvalidUrl(url.to_owned());
    let (scheme, rest) = url.split_once("://").ok_or_else(invalid)?;
    let scheme_valid = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    if !scheme_valid {
        return Err(invalid());
    }
    let (authority, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let (host, port) = parse_authority(authority.as_bytes()).map_err(|_| invalid())?;
    let scheme = scheme.to_ascii_lowercase();
    let port = port
        .filter(|&port| port != 0)
        .or_else(|| default_port(scheme.as_bytes()))
        .unwrap_or(80);
    let path = path.split('#').next().unwrap_or_default();
    let mut target = String::with_capacity(path.len() + 1);
    if !path.starts_with('/') {
        target.push('/');
    }
    for byte in path.bytes() {
        if byte.is_ascii_graphic() {
            target.push(char::from(byte));
        } else {
            target.push_str(&format!("%{byte:02X}"));
        }
    }
    Ok(UrlParts {
        scheme,
        host: host.to_ascii_lowercase(),
        port,
        path: target,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(input: &str) -> Result<(String, Option<u16>), InvalidAuthority> {
        parse_authority(input.as_bytes())
    }

    #[test]
    fn parses_host_with_and_without_port() {
        assert_eq!(parse("mitmora.com"), Ok(("mitmora.com".into(), None)));
        assert_eq!(
            parse("mitmora.com:8080"),
            Ok(("mitmora.com".into(), Some(8080)))
        );
        assert_eq!(parse("127.0.0.1:80"), Ok(("127.0.0.1".into(), Some(80))));
    }

    #[test]
    fn parses_bracketed_ipv6() {
        assert_eq!(parse("[::1]:443"), Ok(("::1".into(), Some(443))));
        assert_eq!(parse("[::1]"), Ok(("::1".into(), None)));
    }

    #[test]
    fn rejects_malformed_authorities() {
        for bad in [
            "",
            ":80",
            "a:b",
            "a:",
            "exa mple.com",
            "a:70000",
            "[]:1",
            "a:1:2",
            "[::1]x",
        ] {
            assert!(parse(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn host_port_omits_default_ports() {
        assert_eq!(host_port(b"http", "a.com", 80), "a.com");
        assert_eq!(host_port(b"https", "a.com", 80), "a.com:80");
        assert_eq!(host_port(b"http", "::1", 8080), "[::1]:8080");
    }

    #[test]
    fn parses_absolute_urls() {
        let parts = parse_url("HTTPS://user:pw@Mitmora.COM:8443/a/b?q=1#frag").unwrap();
        assert_eq!(
            parts,
            UrlParts {
                scheme: "https".into(),
                host: "mitmora.com".into(),
                port: 8443,
                path: "/a/b?q=1".into(),
            }
        );
        let parts = parse_url("http://[::1]?x").unwrap();
        assert_eq!((parts.host.as_str(), parts.port), ("::1", 80));
        assert_eq!(parts.path, "/?x");
        assert_eq!(parse_url("https://a.com").unwrap().port, 443);
        assert_eq!(parse_url("http://a.com/ä b").unwrap().path, "/%C3%A4%20b");
    }

    #[test]
    fn rejects_relative_and_malformed_urls() {
        for bad in [
            "/path",
            "a.com/x",
            "://a.com",
            "1http://a.com",
            "http://",
            "http://a b/",
        ] {
            assert!(parse_url(bad).is_err(), "{bad:?} should be rejected");
        }
    }
}
