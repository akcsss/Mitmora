//! Packet sources for Mitmora (layer L2).
//!
//! The only crate allowed to depend on mitmproxy_rs. Adapts its WireGuard and local process
//! capture sources into plain async streams with Mitmora-owned types.
//!
//! Unsafe code is permitted here only inside small, documented modules with `// SAFETY:`
//! comments (see `docs/ARCHITECTURE.md` §6).
//!
//! See `docs/ARCHITECTURE.md` for the layering rules this crate follows.
#![warn(missing_docs)]

mod local;
mod source;
mod stream;
mod wireguard;

pub use local::{CaptureProcess, capture_processes, local_capture_available};
pub use source::{CaptureServer, CapturedConnection, CapturedProcess, system_dns_endpoint};
pub use stream::CapturedStream;
pub use wireguard::{WireGuardKeys, is_wireguard_dns};

/// A failure while configuring or running a capture source.
#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    /// Error from a packet source or its transport.
    #[error("{0}")]
    Source(String),
    /// Invalid WireGuard keys, with the reason but without any key material.
    #[error("invalid WireGuard keys: {0}")]
    Keys(&'static str),
}
