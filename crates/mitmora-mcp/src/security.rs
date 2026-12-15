//! Security guards for the local MCP HTTP endpoint (FR-MCP-005, NFR-SEC-001).
//!
//! Enforces:
//! - Loopback-only `Host` header (DNS rebinding protection).
//! - Loopback-only `Origin` header when present (CSRF protection).
//! - Bearer access token check using constant-time comparison (enabled by default).

use http::{HeaderMap, StatusCode};
use uuid::Uuid;

/// Generates a random bearer token (`mitmora_` + 64 hex characters from two UUID v4 values).
pub fn generate_token() -> String {
    format!(
        "mitmora_{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    )
}

/// Builds a ready-to-paste MCP client JSON configuration snippet (FR-MCP-001).
pub fn client_config_json(url: &str, token: Option<&str>) -> String {
    let entry = match token {
        Some(token) => serde_json::json!({
            "type": "streamable-http",
            "url": url,
            "headers": {
                "Authorization": format!("Bearer {token}")
            }
        }),
        None => serde_json::json!({
            "type": "streamable-http",
            "url": url
        }),
    };
    let root = serde_json::json!({
        "mcpServers": {
            "mitmora": entry
        }
    });
    serde_json::to_string_pretty(&root).unwrap_or_default()
}

/// Result of checking inbound HTTP headers before handing a request to `rmcp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SecurityRejection {
    pub(crate) status: StatusCode,
    pub(crate) message: &'static str,
}

/// Validates `Host`, `Origin` and optional Bearer token headers.
pub(crate) fn validate_request(
    headers: &HeaderMap,
    expected_token: Option<&str>,
) -> Result<(), SecurityRejection> {
    if let Some(host) = headers.get(http::header::HOST) {
        let host_str = host.to_str().map_err(|_| SecurityRejection {
            status: StatusCode::BAD_REQUEST,
            message: "invalid Host header",
        })?;
        if !is_loopback_host(host_str) {
            return Err(SecurityRejection {
                status: StatusCode::FORBIDDEN,
                message: "forbidden Host header: only loopback hosts are allowed",
            });
        }
    } else {
        return Err(SecurityRejection {
            status: StatusCode::BAD_REQUEST,
            message: "missing Host header",
        });
    }

    if let Some(origin) = headers.get(http::header::ORIGIN) {
        let origin_str = origin.to_str().map_err(|_| SecurityRejection {
            status: StatusCode::FORBIDDEN,
            message: "invalid Origin header",
        })?;
        if !is_loopback_origin(origin_str) {
            return Err(SecurityRejection {
                status: StatusCode::FORBIDDEN,
                message: "forbidden Origin header: only loopback origins are allowed",
            });
        }
    }

    if let Some(expected) = expected_token {
        let Some(auth) = headers.get(http::header::AUTHORIZATION) else {
            return Err(SecurityRejection {
                status: StatusCode::UNAUTHORIZED,
                message: "missing Authorization bearer token",
            });
        };
        let auth_str = auth.to_str().map_err(|_| SecurityRejection {
            status: StatusCode::UNAUTHORIZED,
            message: "invalid Authorization header",
        })?;
        let Some(provided) = auth_str
            .strip_prefix("Bearer ")
            .or_else(|| auth_str.strip_prefix("bearer "))
        else {
            return Err(SecurityRejection {
                status: StatusCode::UNAUTHORIZED,
                message: "Authorization header must use Bearer scheme",
            });
        };
        if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
            return Err(SecurityRejection {
                status: StatusCode::UNAUTHORIZED,
                message: "invalid bearer token",
            });
        }
    }

    Ok(())
}

/// Checks whether a `Host` header value refers to a loopback address (`127.0.0.1`, `localhost`,
/// `[::1]`) with an optional port.
pub(crate) fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return false;
        };
        if addr != "::1" {
            return false;
        }
        return after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()));
    }
    let name = match trimmed.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
        Some(_) => return false,
        None => trimmed,
    };
    name.eq_ignore_ascii_case("localhost") || name == "127.0.0.1"
}

/// Checks whether an `Origin` header refers to a loopback HTTP/HTTPS origin.
pub(crate) fn is_loopback_origin(origin: &str) -> bool {
    let rest = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"));
    let Some(authority) = rest else {
        return false;
    };
    if authority.contains('/') || authority.contains('@') {
        return false;
    }
    is_loopback_host(authority)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    #[test]
    fn loopback_host_and_origin_validation() {
        assert!(is_loopback_host("127.0.0.1:8000"));
        assert!(is_loopback_host("localhost:8000"));
        assert!(is_loopback_host("[::1]:8000"));
        assert!(!is_loopback_host("evil.mitmora:8000"));
        assert!(!is_loopback_host("127.0.0.1.evil.com"));

        assert!(is_loopback_origin("http://127.0.0.1:8000"));
        assert!(is_loopback_origin("http://localhost:3000"));
        assert!(!is_loopback_origin("https://evil.mitmora"));
        assert!(!is_loopback_origin("null"));
    }

    #[test]
    fn validates_bearer_token_host_and_origin() {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::HOST,
            HeaderValue::from_static("127.0.0.1:8000"),
        );
        assert_eq!(
            validate_request(&headers, Some("secret"))
                .unwrap_err()
                .status,
            StatusCode::UNAUTHORIZED
        );

        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer secret"),
        );
        assert!(validate_request(&headers, Some("secret")).is_ok());

        headers.insert(
            http::header::ORIGIN,
            HeaderValue::from_static("https://attacker.test"),
        );
        assert_eq!(
            validate_request(&headers, Some("secret"))
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );
    }
}
