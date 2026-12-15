//! Protocol codecs for Mitmora (layer L1).
//!
//! Sans-IO parsers and serializers: bytes in, events and bytes out. Never owns a socket.
//! Modules: [`http1`], [`http2`] (conversions for the `h2` crate), [`encoding`], [`websocket`],
//! [`socks5`];
//! planned: `dns`.
//!
//! See `docs/ARCHITECTURE.md` for the layering rules this crate follows.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod encoding;
mod error;
pub mod http1;
pub mod http2;
pub mod socks5;
pub mod websocket;

pub use error::Error;
