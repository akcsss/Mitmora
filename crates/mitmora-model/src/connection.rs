//! Client and server connection metadata.
//!
//! Behaviour ported from mitmproxy `connection.py` (v12.2.3, MIT). Process information is
//! added with local capture (M8).

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use uuid::Uuid;

/// Unique identifier of a client or server connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnectionId(Uuid);

impl ConnectionId {
    /// Creates a new random identifier.
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for ConnectionId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::str::FromStr for ConnectionId {
    type Err = uuid::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(s).map(Self)
    }
}

/// The connection between a client and the proxy.
#[derive(Clone, Debug, PartialEq)]
pub struct ClientConn {
    /// Identifier.
    pub id: ConnectionId,
    /// The client's address.
    pub peername: SocketAddr,
    /// The proxy's local address the client connected to.
    pub sockname: SocketAddr,
    /// When the connection was accepted (seconds since the Unix epoch).
    pub timestamp_start: f64,
    /// When the connection was closed.
    pub timestamp_end: Option<f64>,
    /// TLS details once the client started a TLS handshake.
    pub tls: Option<TlsInfo>,
    /// Origin process of a locally captured connection, when known.
    pub process: Option<ProcessInfo>,
}

impl ClientConn {
    /// Creates metadata for a freshly accepted connection.
    pub fn new(peername: SocketAddr, sockname: SocketAddr, timestamp_start: f64) -> Self {
        Self {
            id: ConnectionId::new(),
            peername,
            sockname,
            timestamp_start,
            timestamp_end: None,
            tls: None,
            process: None,
        }
    }
}

/// Origin process attached to a locally captured connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessInfo {
    /// Operating system process identifier.
    pub pid: Option<u32>,
    /// Process image or executable path.
    pub name: Option<String>,
}

impl ProcessInfo {
    /// The executable's file name (`chrome.exe`), without the directory of a reported path.
    pub fn file_name(&self) -> Option<&str> {
        let name = self.name.as_deref()?;
        name.rsplit(['\\', '/'])
            .next()
            .filter(|name| !name.is_empty())
    }
}

/// The connection between the proxy and an upstream server.
#[derive(Clone, Debug, PartialEq)]
pub struct ServerConn {
    /// Identifier.
    pub id: ConnectionId,
    /// The `(host, port)` the proxy connects (or connected) to.
    pub address: Option<(String, u16)>,
    /// Credential-free URL of the actual proxy hop, if the connection was chained.
    pub via: Option<Arc<str>>,
    /// The resolved remote address once connected.
    pub peername: Option<SocketAddr>,
    /// The proxy's local address of the connection.
    pub sockname: Option<SocketAddr>,
    /// When connecting started (seconds since the Unix epoch).
    pub timestamp_start: Option<f64>,
    /// When the TCP handshake completed.
    pub timestamp_tcp_setup: Option<f64>,
    /// When the connection was closed.
    pub timestamp_end: Option<f64>,
    /// TLS details once the proxy started a TLS handshake with the server.
    pub tls: Option<TlsInfo>,
}

impl ServerConn {
    /// Creates metadata for a connection that is not established yet.
    pub fn new(address: Option<(String, u16)>) -> Self {
        Self {
            id: ConnectionId::new(),
            address,
            via: None,
            peername: None,
            sockname: None,
            timestamp_start: None,
            timestamp_tcp_setup: None,
            timestamp_end: None,
            tls: None,
        }
    }
}

/// TLS details of a connection (mitmproxy `Connection.sni`, `alpn`, `tls_version`, ...).
///
/// Offers (`alpn_offers`, `cipher_list`) are what the client sent in its ClientHello; on a
/// server connection they are what the proxy offered.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TlsInfo {
    /// The server name indication.
    pub sni: Option<String>,
    /// Application protocols offered via ALPN.
    pub alpn_offers: Vec<Bytes>,
    /// Cipher suites offered, e.g. `TLS13_AES_128_GCM_SHA256`; unknown ones as `0x1a1a`.
    pub cipher_list: Vec<String>,
    /// The negotiated application protocol.
    pub alpn: Option<Bytes>,
    /// The negotiated protocol version, e.g. `TLSv1.3`.
    pub tls_version: Option<String>,
    /// The negotiated cipher suite.
    pub cipher: Option<String>,
    /// The peer's certificate chain in DER, leaf first.
    pub certificate_list: Vec<Bytes>,
    /// When the handshake completed; `None` while it runs or after it failed.
    pub timestamp_tls_setup: Option<f64>,
}

impl TlsInfo {
    /// Whether the handshake completed.
    pub fn established(&self) -> bool {
        self.timestamp_tls_setup.is_some()
    }
}

/// Formats a socket address the way mitmproxy's `human.format_address` does: IPv4-mapped IPv6
/// addresses are shown as IPv4, other IPv6 addresses in brackets, unspecified hosts as `*`.
pub fn format_address(address: &SocketAddr) -> String {
    let ip = address.ip().to_canonical();
    if ip.is_unspecified() {
        return format!("*:{}", address.port());
    }
    match ip {
        std::net::IpAddr::V4(v4) => format!("{v4}:{}", address.port()),
        std::net::IpAddr::V6(v6) => format!("[{v6}]:{}", address.port()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_address_matches_mitmproxy() {
        let parse = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert_eq!(format_address(&parse("127.0.0.1:8080")), "127.0.0.1:8080");
        assert_eq!(format_address(&parse("[::ffff:10.0.0.1]:1")), "10.0.0.1:1");
        assert_eq!(format_address(&parse("[::1]:2")), "[::1]:2");
        assert_eq!(format_address(&parse("0.0.0.0:3")), "*:3");
    }
}
