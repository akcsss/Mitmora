//! Embedded MCP server for Mitmora (layer L5, ADR-0009, ADR-0010).
//!
//! Streamable HTTP server built on the official `rmcp` SDK (the only crate permitted to depend
//! on `rmcp`). Talks to the backend solely through `mitmora-runtime` services and registers
//! itself as the bundled `mitmora.mcp` plugin.
//!
//! Default security posture (NFR-SEC-001, FR-MCP-005):
//! - Binds to `127.0.0.1` only.
//! - Requires a Bearer access token by default.
//! - Validates `Host` and `Origin` against loopback addresses.
//! - Rejects high-risk options in `set_option` (FR-MCP-004).
//!
//! See `docs/ARCHITECTURE.md` for the layering rules this crate follows.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod flow_json;
mod patch;
mod security;
mod server;
mod tools;

use std::net::SocketAddr;

use mitmora_runtime::BuiltinPlugin;

pub use security::{client_config_json, generate_token};
pub use server::{McpConfig, RunningMcpServer, start_server};

/// HTTP path of the Streamable HTTP MCP endpoint.
pub const MCP_ENDPOINT_PATH: &str = "/mcp";

/// Errors starting or serving the MCP server.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The management endpoint was configured with a non-loopback IP.
    #[error("MCP must listen on loopback, got {0}")]
    NonLoopback(SocketAddr),
    /// Failed to bind the MCP HTTP listener.
    #[error("cannot bind MCP server to {addr}: {source}")]
    Bind {
        /// Requested bind address.
        addr: SocketAddr,
        /// Underlying IO error.
        source: std::io::Error,
    },
}

/// The bundled `mitmora.mcp` plugin descriptor (ADR-0010, FR-PLUG-004).
#[derive(Debug, Default, Clone, Copy)]
pub struct McpPlugin;

impl McpPlugin {
    /// ID of the bundled server plugin.
    pub const ID: &str = "mitmora.mcp";
}

impl BuiltinPlugin for McpPlugin {
    fn descriptor(&self) -> &str {
        include_str!("plugin.json")
    }
}
