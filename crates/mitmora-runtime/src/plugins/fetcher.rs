//! Lightweight HTTP/HTTPS client for permission-checked `mitmora.fetch` and explicit manual
//! plugin repository index checks (ADR-0010 §4, FR-PLUG-008, FR-PLUG-014).
//!
//! Uses only `tokio`, `tokio-rustls`, `rustls` and `http` (already in the runtime stack) so no
//! extra HTTP client dependency is pulled into release binaries.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use mitmora_plugins::{PluginFetchRequest, PluginFetchResponse, PluginFetcher};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Hard cap on response bytes read from a single plugin fetch or repository index (2 MiB).
const MAX_FETCH_BYTES: usize = 2 << 20;
/// Hard timeout for a single plugin fetch or repository check (8 seconds).
const FETCH_TIMEOUT: Duration = Duration::from_secs(8);
/// Hard timeout for one plugin archive download (60 seconds).
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);
/// Redirects followed by [`RuntimePluginFetcher::get_bytes`].
const MAX_REDIRECTS: usize = 5;

/// Sync [`PluginFetcher`] implementation backed by an internal single-purpose Tokio runtime
/// handle (safe to call from dedicated QuickJS threads).
pub(crate) struct RuntimePluginFetcher {
    tls_config: Arc<rustls::ClientConfig>,
}

impl std::fmt::Debug for RuntimePluginFetcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimePluginFetcher").finish()
    }
}

impl RuntimePluginFetcher {
    /// Creates a fetcher trusting the operating system / Mozilla root certificates.
    pub(crate) fn new() -> Self {
        let roots = mitmora_tls::trusted_roots();
        let tls_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Self {
            tls_config: Arc::new(tls_config),
        }
    }

    /// Performs a synchronous GET of `url` (used for manual repository index checks).
    pub(crate) fn get_text(&self, url: &str) -> Result<String, String> {
        let resp = self.fetch(PluginFetchRequest {
            url: url.to_owned(),
            method: "GET".to_owned(),
            headers: BTreeMap::new(),
            body: None,
            body_base64: None,
            budget: None,
        })?;
        if !(200..300).contains(&resp.status) {
            return Err(format!("HTTP {}", resp.status));
        }
        Ok(resp.body)
    }
}

impl PluginFetcher for RuntimePluginFetcher {
    fn fetch(&self, req: PluginFetchRequest) -> Result<PluginFetchResponse, String> {
        // A fetch from a flow hook must end within that hook's budget.
        let timeout = req
            .budget
            .map_or(FETCH_TIMEOUT, |left| left.min(FETCH_TIMEOUT));
        let response = self.request(req, MAX_FETCH_BYTES, timeout)?;
        // Avoid doubling large responses in the 16 MiB QuickJS heap: keep both fields for
        // small payloads, omit redundant base64 for large valid UTF-8, and omit 3x-expanded
        // lossy UTF-8 for large binary payloads.
        const DUAL_REPRESENTATION_LIMIT: usize = 512 << 10;
        let (body, body_base64) = match String::from_utf8(response.body) {
            Ok(text) => {
                let b64 = (text.len() <= DUAL_REPRESENTATION_LIMIT)
                    .then(|| STANDARD.encode(text.as_bytes()));
                (text, b64)
            }
            Err(err) => {
                let raw = err.into_bytes();
                let b64 = Some(STANDARD.encode(&raw));
                let lossy = if raw.len() <= DUAL_REPRESENTATION_LIMIT {
                    String::from_utf8_lossy(&raw).into_owned()
                } else {
                    String::new()
                };
                (lossy, b64)
            }
        };
        Ok(PluginFetchResponse {
            status: response.status,
            headers: response.headers,
            body,
            body_base64,
        })
    }
}

impl RuntimePluginFetcher {
    /// Downloads `url` as bytes, following up to [`MAX_REDIRECTS`] redirects (release assets
    /// are served from a CDN), and fails on non-2xx answers or bodies above `limit` bytes.
    pub(crate) fn get_bytes(&self, url: &str, limit: usize) -> Result<Vec<u8>, String> {
        self.download(url, limit, false, DOWNLOAD_TIMEOUT)
    }

    /// Downloads an application update over HTTPS, including every CDN redirect.
    pub(crate) fn get_https_bytes(&self, url: &str, limit: usize) -> Result<Vec<u8>, String> {
        self.download(url, limit, true, Duration::from_secs(300))
    }

    fn download(
        &self,
        url: &str,
        limit: usize,
        https_only: bool,
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        let mut url = url.to_owned();
        for _ in 0..=MAX_REDIRECTS {
            if https_only && !url.starts_with("https://") {
                return Err("update download requires HTTPS".to_owned());
            }
            let response = self.request(
                PluginFetchRequest {
                    url: url.clone(),
                    method: "GET".to_owned(),
                    headers: BTreeMap::new(),
                    body: None,
                    body_base64: None,
                    budget: None,
                },
                limit,
                timeout,
            )?;
            match response.status {
                200..=299 => return Ok(response.body),
                301 | 302 | 303 | 307 | 308 => {
                    url = response
                        .headers
                        .get("location")
                        .filter(|next| next.starts_with("https://") || next.starts_with("http://"))
                        .ok_or_else(|| {
                            format!("HTTP {} without an absolute Location", response.status)
                        })?
                        .clone();
                }
                status => return Err(format!("HTTP {status}")),
            }
        }
        Err(format!("more than {MAX_REDIRECTS} redirects"))
    }

    /// Performs one request on a private current-thread runtime.
    fn request(
        &self,
        req: PluginFetchRequest,
        limit: usize,
        timeout: Duration,
    ) -> Result<RawResponse, String> {
        let tls = Arc::clone(&self.tls_config);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("cannot start fetch runtime: {e}"))?;
        let run = move || {
            rt.block_on(async move {
                tokio::time::timeout(timeout, perform_fetch(req, tls, limit))
                    .await
                    .map_err(|_| "fetch timed out".to_owned())?
            })
        };
        // A runtime cannot block inside another one, so a caller on a Tokio worker gets a
        // short-lived thread instead of a panic.
        if tokio::runtime::Handle::try_current().is_err() {
            return run();
        }
        std::thread::scope(|scope| {
            scope
                .spawn(run)
                .join()
                .unwrap_or_else(|_| Err("fetch thread failed".to_owned()))
        })
    }
}

async fn perform_fetch(
    req: PluginFetchRequest,
    tls_config: Arc<rustls::ClientConfig>,
    limit: usize,
) -> Result<RawResponse, String> {
    let uri: http::Uri = req
        .url
        .parse()
        .map_err(|e| format!("invalid URL `{}`: {e}", req.url))?;
    let scheme = uri.scheme_str().unwrap_or("http");
    let use_tls = match scheme {
        "http" => false,
        "https" => true,
        other => return Err(format!("unsupported fetch scheme `{other}`")),
    };
    let host = uri
        .host()
        .ok_or_else(|| format!("URL `{}` has no host", req.url))?
        .to_owned();
    let port = uri.port_u16().unwrap_or(if use_tls { 443 } else { 80 });
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());

    let raw_req = build_http1_request(&req, &host, port, use_tls, &path_and_query)?;
    let tcp = TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|e| format!("connect {host}:{port} failed: {e}"))?;

    let raw_resp = if use_tls {
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| format!("invalid TLS server name `{host}`"))?;
        let connector = TlsConnector::from(tls_config);
        let mut tls_stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("TLS handshake with {host}:{port} failed: {e}"))?;
        send_and_read(&mut tls_stream, &raw_req, limit).await?
    } else {
        let mut tcp = tcp;
        send_and_read(&mut tcp, &raw_req, limit).await?
    };

    parse_http1_response(&raw_resp)
}

/// Assembles the request bytes. The method, target and headers come from a plugin, so they
/// are checked to be valid HTTP tokens and values: a CR or LF would let a plugin smuggle extra
/// headers or a second request to the host.
fn build_http1_request(
    req: &PluginFetchRequest,
    host: &str,
    port: u16,
    use_tls: bool,
    path_and_query: &str,
) -> Result<Vec<u8>, String> {
    http::Method::from_bytes(req.method.as_bytes())
        .map_err(|_| format!("invalid HTTP method `{}`", req.method.escape_debug()))?;
    if path_and_query.is_empty()
        || path_and_query
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ' || !b.is_ascii())
    {
        return Err("invalid request target".to_owned());
    }
    for (k, v) in &req.headers {
        http::HeaderName::from_bytes(k.as_bytes())
            .map_err(|_| format!("invalid header name `{}`", k.escape_debug()))?;
        http::HeaderValue::from_str(v).map_err(|_| format!("invalid value for header `{k}`"))?;
    }
    let default_port = if use_tls { 443 } else { 80 };
    let host_hdr = if port == default_port {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };
    let decoded_body: Vec<u8> = match (&req.body, &req.body_base64) {
        (Some(_), Some(_)) => {
            return Err("fetch request cannot specify both `body` and `bodyBase64`".to_owned());
        }
        (None, Some(b64)) => STANDARD
            .decode(b64.trim())
            .map_err(|e| format!("invalid fetch `bodyBase64`: {e}"))?,
        (Some(text), None) => text.as_bytes().to_vec(),
        (None, None) => Vec::new(),
    };
    let body_bytes = decoded_body.as_slice();
    let mut out = format!(
        "{} {} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\nUser-Agent: Mitmora/1.0\r\n",
        req.method, path_and_query
    );
    for (k, v) in &req.headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "connection" | "content-length" | "transfer-encoding"
        ) {
            continue;
        }
        out.push_str(k);
        out.push_str(": ");
        out.push_str(v);
        out.push_str("\r\n");
    }
    if !body_bytes.is_empty() {
        out.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body_bytes);
    Ok(bytes)
}

async fn send_and_read<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    request: &[u8],
    limit: usize,
) -> Result<Vec<u8>, String> {
    stream
        .write_all(request)
        .await
        .map_err(|e| format!("write request failed: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("flush request failed: {e}"))?;

    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("read response failed: {e}"))?;
        if n == 0 {
            break;
        }
        if buf.len().saturating_add(n) > limit {
            return Err(format!("response exceeded {limit} byte limit"));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

/// A response with its body as bytes.
pub(crate) struct RawResponse {
    pub(crate) status: u16,
    pub(crate) headers: BTreeMap<String, String>,
    pub(crate) body: Vec<u8>,
}

fn parse_http1_response(raw: &[u8]) -> Result<RawResponse, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response (missing header terminator)".to_owned())?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "empty HTTP response".to_owned())?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid HTTP status line `{status_line}`"))?;

    let mut headers = BTreeMap::new();
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            headers.insert(key, val);
        }
    }

    let body_slice = &raw[split + 4..];
    let body_bytes = if is_chunked {
        decode_chunked(body_slice)
    } else {
        body_slice.to_vec()
    };

    Ok(RawResponse {
        status,
        headers,
        body: body_bytes,
    })
}

fn decode_chunked(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") {
        let size_line = String::from_utf8_lossy(&input[..crlf]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        input = &input[crlf + 2..];
        if size == 0 || input.len() < size {
            break;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: &str, headers: &[(&str, &str)]) -> PluginFetchRequest {
        PluginFetchRequest {
            url: "http://api.test/".into(),
            method: method.into(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            body: None,
            body_base64: None,
            budget: None,
        }
    }

    #[test]
    fn crlf_in_method_header_name_or_value_is_rejected() {
        let build = |req: &PluginFetchRequest| build_http1_request(req, "api.test", 80, false, "/");
        assert!(build(&request("GET", &[("X-Ok", "1")])).is_ok());
        assert!(build(&request("GET /x HTTP/1.1\r\nX-Evil: 1\r\n\r\nGET", &[])).is_err());
        assert!(build(&request("GET", &[("X-A\r\nX-Evil", "1")])).is_err());
        assert!(build(&request("GET", &[("X-A", "1\r\nX-Evil: 1")])).is_err());
        let smuggled = request("GET", &[("Transfer-Encoding", "chunked")]);
        let bytes = build(&smuggled).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("Transfer-Encoding"));
        assert!(
            build_http1_request(&request("GET", &[]), "api.test", 80, false, "/a\r\nb").is_err()
        );
    }
}
