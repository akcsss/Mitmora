//! Streamable HTTP MCP server backed by `rmcp` and `hyper` (FR-MCP-001, NFR-SEC-001).

use std::convert::Infallible;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Body as _;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use mitmora_runtime::Runtime;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::security::{client_config_json, generate_token, validate_request};
use crate::tools::MitmoraMcpHandler;
use crate::{Error, MCP_ENDPOINT_PATH, McpPlugin};

// The file tools carry at most 16 MiB decoded. Allow for Base64 expansion and JSON framing.
const MAX_REQUEST_BYTES: usize = 24 * 1024 * 1024;

/// Configuration for the embedded MCP server.
#[derive(Clone)]
pub struct McpConfig {
    /// Listen address; defaults to `127.0.0.1:8000` (FR-MCP-001).
    pub listen_addr: SocketAddr,
    /// When `true`, only query tools are exposed and mutations are rejected (FR-MCP-003).
    pub read_only: bool,
    /// When `true` (default), requests must carry `Authorization: Bearer <token>` (FR-MCP-005).
    pub require_token: bool,
    /// Access token; auto-generated if `None` and `require_token` is `true`.
    pub token: Option<String>,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8000),
            read_only: false,
            require_token: true,
            token: None,
        }
    }
}

impl fmt::Debug for McpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpConfig")
            .field("listen_addr", &self.listen_addr)
            .field("read_only", &self.read_only)
            .field("require_token", &self.require_token)
            .finish_non_exhaustive()
    }
}

/// Handle to a running MCP Streamable HTTP server. Dropping the handle signals shutdown.
pub struct RunningMcpServer {
    local_addr: SocketAddr,
    token: Option<String>,
    read_only: bool,
    shutdown: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl Drop for RunningMcpServer {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

impl fmt::Debug for RunningMcpServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunningMcpServer")
            .field("local_addr", &self.local_addr)
            .field("read_only", &self.read_only)
            .finish_non_exhaustive()
    }
}

impl RunningMcpServer {
    /// Actual bound socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Full Streamable HTTP endpoint URL (e.g. `http://127.0.0.1:8000/mcp`).
    pub fn endpoint_url(&self) -> String {
        format!("http://{}{}", self.local_addr, MCP_ENDPOINT_PATH)
    }

    /// Active bearer token, or `None` when token authentication was explicitly disabled.
    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    /// Whether the server is running in read-only mode.
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Ready-to-paste JSON configuration for MCP clients (FR-MCP-001).
    pub fn client_config_json(&self) -> String {
        client_config_json(&self.endpoint_url(), self.token())
    }

    /// Stops accepting new connections and shuts down active MCP sessions.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

/// Starts the MCP Streamable HTTP server for `runtime`.
pub async fn start_server(
    runtime: Arc<Runtime>,
    config: McpConfig,
) -> Result<RunningMcpServer, Error> {
    if !config.listen_addr.ip().is_loopback() {
        return Err(Error::NonLoopback(config.listen_addr));
    }
    let token = if config.require_token {
        Some(config.token.unwrap_or_else(generate_token))
    } else {
        None
    };

    let listener = TcpListener::bind(config.listen_addr)
        .await
        .map_err(|source| Error::Bind {
            addr: config.listen_addr,
            source,
        })?;
    let local_addr = listener.local_addr().map_err(|source| Error::Bind {
        addr: config.listen_addr,
        source,
    })?;

    let read_only = config.read_only;
    let session_manager = Arc::new(session_manager());
    let mut rmcp_config = StreamableHttpServerConfig::default();
    rmcp_config.json_response = true;
    let ct = rmcp_config.cancellation_token.clone();

    let runtime_for_factory = Arc::clone(&runtime);
    let mcp_service = Arc::new(StreamableHttpService::new(
        move || {
            Ok(MitmoraMcpHandler::new(
                Arc::clone(&runtime_for_factory),
                read_only,
            ))
        },
        session_manager,
        rmcp_config,
    ));

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let expected_token = token.clone().map(Arc::<str>::from);

    let runtime_for_shutdown = Arc::clone(&runtime);
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        ct.cancel();
                        break;
                    }
                }
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
                accepted = listener.accept() => {
                    let (stream, _peer) = match accepted {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!(%err, "MCP accept failed");
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let svc = Arc::clone(&mcp_service);
                    let expected = expected_token.clone();
                    connections.spawn(async move {
                        let io = TokioIo::new(stream);
                        let handler = service_fn(move |req: Request<Incoming>| {
                            let svc = Arc::clone(&svc);
                            let expected = expected.clone();
                            async move { Ok::<_, Infallible>(handle_http(req, svc, expected).await) }
                        });
                        if let Err(err) = http1::Builder::new().serve_connection(io, handler).await {
                            tracing::debug!(%err, "MCP HTTP connection ended");
                        }
                    });
                }
            }
        }
        connections.shutdown().await;
        runtime_for_shutdown.push_plugin_log(
            McpPlugin::ID,
            mitmora_runtime::PluginLogLevel::Info,
            format!("MCP server stopped (was http://{local_addr}{MCP_ENDPOINT_PATH})"),
        );
    });

    runtime.push_plugin_log(
        McpPlugin::ID,
        mitmora_runtime::PluginLogLevel::Info,
        format!(
            "MCP server listening on http://{local_addr}{MCP_ENDPOINT_PATH} ({})",
            if read_only { "read-only" } else { "read-write" }
        ),
    );

    tracing::info!(
        url = %format!("http://{local_addr}{MCP_ENDPOINT_PATH}"),
        read_only,
        token_required = token.is_some(),
        "MCP server listening"
    );

    Ok(RunningMcpServer {
        local_addr,
        token,
        read_only,
        shutdown: shutdown_tx,
        task: Some(task),
    })
}

async fn handle_http(
    request: Request<Incoming>,
    mcp_service: Arc<StreamableHttpService<MitmoraMcpHandler, LocalSessionManager>>,
    expected_token: Option<Arc<str>>,
) -> Response<BoxBody<Bytes, Infallible>> {
    if request.uri().path() != MCP_ENDPOINT_PATH {
        return text_response(StatusCode::NOT_FOUND, "not found; MCP endpoint is /mcp");
    }
    if let Err(rejection) = validate_request(request.headers(), expected_token.as_deref()) {
        return text_response(rejection.status, rejection.message);
    }
    if request.body().size_hint().lower() > MAX_REQUEST_BYTES as u64 {
        return text_response(StatusCode::PAYLOAD_TOO_LARGE, "MCP request exceeds 24 MiB");
    }
    mcp_service
        .handle(request.map(|body| Limited::new(body, MAX_REQUEST_BYTES)))
        .await
}

fn text_response(status: StatusCode, body: &'static str) -> Response<BoxBody<Bytes, Infallible>> {
    let body = Full::new(Bytes::from_static(body.as_bytes())).boxed();
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(body)
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).boxed()))
}

/// Sessions never expire while the server runs. Agents often sit idle for long stretches
/// between calls (the person is reading or thinking), and a client that does not re-initialize
/// on `404` would then fail every later call. The server only listens on loopback behind a
/// token, and every session ends when the server stops.
fn session_manager() -> LocalSessionManager {
    let mut manager = LocalSessionManager::default();
    manager.session_config.keep_alive = None;
    manager
}

#[cfg(test)]
mod tests {
    #[test]
    fn idle_sessions_never_expire() {
        assert_eq!(super::session_manager().session_config.keep_alive, None);
    }
}
