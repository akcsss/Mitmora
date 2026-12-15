//! TLS building blocks for Mitmora (layer L1).
//!
//! mitmproxy-compatible certificate authority, per-host certificate issuing with caching,
//! ClientHello parsing and rustls configuration. Interception policy lives in the engine.
//! Nothing here touches the network or the file system; [`trusted_roots`] reads the operating
//! system's certificate store.
//!
//! See `docs/ARCHITECTURE.md` for the layering rules this crate follows.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod authority;
mod cert_store;
mod client_hello;
mod config;
mod error;
mod leaf_spec;

pub use authority::CertificateAuthority;
pub use cert_store::CertStore;
pub use client_hello::{
    ClientHello, InvalidClientHello, parse_client_hello, starts_like_tls_record,
};
pub use config::{UpstreamTls, server_config, trusted_roots};
pub use error::Error;
pub use leaf_spec::{AltName, ConnectionNames, LeafSpec};
