//! The Mitmora proxy engine (layer L2).
//!
//! Proxy modes, per-connection layers (mode, TLS, next-layer, HTTP/1, HTTP/2, WebSocket, TCP),
//! the [`Addon`] hook trait, options and interception control. Knows nothing about storage,
//! user interfaces or the operating system.
//!
//! Current scope: regular-mode HTTP/1 proxying with keep-alive and upstream connection reuse,
//! `CONNECT` tunnels with TLS interception, HTTP/2 inside intercepted TLS, WebSocket, and
//! `ignore_hosts`/`allow_hosts` passthrough.
//! Each client connection runs in its own tokio task; protocol parsing is delegated to the
//! sans-IO codecs in `mitmora-proto`, certificates and TLS settings to `mitmora-tls`.
//!
//! See `docs/ARCHITECTURE.md` for the layering rules this crate follows.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod body;
mod clock;
mod closing;
mod control;
mod error;
mod hooks;
mod http1;
mod http2;
mod ignore;
mod mode;
mod network;
mod options;
mod replay;
mod route;
mod server;
mod stream;
mod tcp;
mod tls;

pub use closing::{Closer, Closing, closing};
pub use control::FlowControl;
pub use error::Error;
pub use hooks::{Addon, AddonChain, ClientHelloData, TlsFailedData, TunnelEvent};
pub use mode::{Mode, ModeError, ModeSpec, Scheme, ServerSpec, Transport};
pub use options::{Options, parse_size};
pub use server::{ProcessLookup, Proxy, RunningProxy, RunningServer};
pub use tls::TlsSettings;

/// Address of proxy-local virtual hosts such as the certificate page (RFC 2544 benchmarking
/// range, never routed on the internet). A captured connection to it is never dialed: plain
/// HTTP is matched by its `Host` header and TLS by its SNI, and a request no addon answers gets
/// `502 Bad Gateway` instead of being forwarded anywhere.
pub const VIRTUAL_HOST_IP: std::net::IpAddr =
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 18, 0, 1));
