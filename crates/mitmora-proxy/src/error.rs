//! Errors of the proxy engine.

use std::io;
use std::net::SocketAddr;

use thiserror::Error;

/// An error configuring or starting the proxy.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// The option name is not known.
    #[error("unknown option: {0}")]
    UnknownOption(String),
    /// The option value cannot be parsed or is out of range.
    #[error("invalid value for option {name}: {reason}")]
    InvalidOption {
        /// Option name.
        name: String,
        /// Why the value was rejected.
        reason: String,
    },
    /// A `mode` value is not a valid mode specification.
    #[error("Invalid proxy mode specification: {spec} ({source})")]
    InvalidMode {
        /// The specification as given.
        spec: String,
        /// What is wrong with it.
        source: crate::ModeError,
    },
    /// Two modes would listen on the same address.
    #[error("Cannot spawn multiple servers on the same address: {0}")]
    DuplicateListenAddress(String),
    /// The proxy mode is not supported (yet).
    #[error("unsupported proxy mode: {0}")]
    UnsupportedMode(String),
    /// The listen address could not be resolved.
    #[error("cannot resolve listen address {address}: {source}")]
    Resolve {
        /// The address that failed to resolve.
        address: String,
        /// Underlying error.
        source: io::Error,
    },
    /// The TLS configuration could not be built.
    #[error(transparent)]
    Tls(#[from] mitmora_tls::Error),
    /// Binding the listen socket failed.
    #[error("cannot listen on {address}: {source}")]
    Bind {
        /// The address that could not be bound.
        address: SocketAddr,
        /// Underlying error.
        source: io::Error,
    },
}
