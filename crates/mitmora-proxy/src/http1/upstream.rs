//! Connections to upstream servers.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use mitmora_model::{Request, ServerConn, TlsInfo};
use mitmora_proto::http1::{BodySize, encode_request_head, expected_body_size};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use tokio::net::{TcpStream, lookup_host};
use tokio_rustls::TlsConnector;

use super::transfer::write_body;
use super::wire::Conn;
use crate::clock::now;
use crate::route::UpstreamProxy;
use crate::server::ListenerRegistry;
use crate::stream::BoxStream;
use crate::tls::record_handshake;

/// How long establishing a TCP connection to the upstream server may take.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Resolves a destination once, checking exactly the addresses we will connect to.
pub(crate) async fn resolve_checked(
    address: &(String, u16),
    listeners: Option<&ListenerRegistry>,
    deadline: tokio::time::Instant,
) -> Result<Vec<std::net::SocketAddr>, String> {
    let (host, port) = address;
    let target = display_address(host, *port);
    let resolved: Vec<std::net::SocketAddr> =
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
            vec![std::net::SocketAddr::new(ip, *port)]
        } else {
            match tokio::time::timeout_at(deadline, lookup_host((host.as_str(), *port))).await {
                Ok(Ok(addrs)) => addrs.collect(),
                Ok(Err(error)) => {
                    return Err(format!("Server connection to {target} failed: {error}"));
                }
                Err(_) => return Err(format!("Server connection to {target} timed out")),
            }
        };
    if resolved.is_empty() {
        return Err(format!(
            "Server connection to {target} failed: could not resolve address"
        ));
    }
    if let Some(registry) = listeners
        && resolved.iter().any(|&addr| registry.is_self(addr))
    {
        return Err(format!(
            "Request destination unknown: refusing to connect to proxy's own listening address {target}"
        ));
    }
    Ok(resolved)
}

/// An open connection to an upstream server.
pub(crate) struct Upstream {
    pub(crate) conn: Conn<BoxStream>,
    pub(crate) info: ServerConn,
    /// Whether TLS has been completed with the target server itself (distinct from any outer
    /// TLS transport to an `https://` upstream proxy).
    pub(crate) target_tls: bool,
    /// Set on a connection to an upstream proxy that plain HTTP requests are forwarded to.
    pub(crate) forwarding: Option<Arc<UpstreamProxy>>,
}

impl Upstream {
    /// Opens a TCP connection to `address`, rejecting targets that resolve to one of the
    /// proxy's own listening sockets in `listeners` to prevent self-connect loops.
    pub(crate) async fn connect_checked(
        address: &(String, u16),
        listeners: Option<&ListenerRegistry>,
    ) -> Result<Self, String> {
        let (host, port) = address;
        let mut info = ServerConn::new(Some(address.clone()));
        info.timestamp_start = Some(now());
        let target = display_address(host, *port);
        let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;

        let resolved = resolve_checked(address, listeners, deadline).await?;

        let mut last_error: Option<io::Error> = None;
        let mut connected = None;
        for addr in resolved {
            match tokio::time::timeout_at(deadline, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => {
                    connected = Some(stream);
                    break;
                }
                Ok(Err(error)) => last_error = Some(error),
                Err(_) => return Err(format!("Server connection to {target} timed out")),
            }
        }
        let stream = match connected {
            Some(stream) => stream,
            None => {
                let error = last_error
                    .map_or_else(|| "connection failed".to_owned(), |error| error.to_string());
                return Err(format!("Server connection to {target} failed: {error}"));
            }
        };
        let peername = stream.peer_addr().ok();
        let sockname = stream.local_addr().ok();
        if let Some(peer) = peername
            && (sockname == Some(peer) || listeners.is_some_and(|registry| registry.is_self(peer)))
        {
            return Err(format!(
                "Request destination unknown: refusing to connect to proxy's own listening address {target}"
            ));
        }
        if let Err(error) = stream.set_nodelay(true) {
            tracing::debug!(%error, "cannot disable Nagle's algorithm");
        }
        info.peername = peername;
        info.sockname = sockname;
        info.timestamp_tcp_setup = Some(now());
        Ok(Self {
            conn: Conn::new(Box::new(stream)),
            info,
            target_tls: false,
            forwarding: None,
        })
    }

    /// Performs the TLS handshake with the target server; records target TLS info and marks
    /// `target_tls = true`.
    pub(crate) async fn start_tls(
        self,
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
    ) -> Result<Self, String> {
        self.start_tls_inner(config, server_name, true).await
    }

    /// Performs the outer TLS handshake with an `https://` upstream proxy without marking the
    /// target server itself as TLS-established.
    pub(crate) async fn start_proxy_tls(
        self,
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
    ) -> Result<Self, String> {
        self.start_tls_inner(config, server_name, false).await
    }

    async fn start_tls_inner(
        self,
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
        is_target: bool,
    ) -> Result<Self, String> {
        let Self {
            conn,
            mut info,
            target_tls,
            forwarding,
        } = self;
        let (stream, pending) = conn.into_parts();
        if !pending.is_empty() {
            return Err("Server sent data before the TLS handshake.".to_owned());
        }
        let mut tls = TlsInfo {
            sni: match &server_name {
                ServerName::DnsName(name) => Some(name.as_ref().to_owned()),
                _ => None,
            },
            alpn_offers: config
                .alpn_protocols
                .iter()
                .cloned()
                .map(Bytes::from)
                .collect(),
            ..TlsInfo::default()
        };
        let stream = match tokio::time::timeout(
            Duration::from_secs(30),
            TlsConnector::from(config).connect(server_name, stream),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                return Err(format!(
                    "TLS handshake with the server failed: {}",
                    describe_tls_error(&error)
                ));
            }
            Err(_) => return Err("TLS handshake with the server timed out".to_owned()),
        };
        if is_target {
            record_handshake(&mut tls, stream.get_ref().1);
            info.tls = Some(tls);
        }
        Ok(Self {
            conn: Conn::new(Box::new(stream)),
            info,
            target_tls: target_tls || is_target,
            forwarding,
        })
    }

    /// Sends the request head (not flushed); the body follows separately.
    pub(crate) async fn send_head(&mut self, request: &Request) -> io::Result<()> {
        let mut head = Vec::new();
        let outbound = sanitize_outbound_request(request, self.forwarding.as_deref());
        encode_request_head(&outbound, &mut head);
        self.conn.write(&head).await
    }

    /// Sends the request head and body.
    pub(crate) async fn send_request(&mut self, request: &Request) -> io::Result<()> {
        self.send_head(request).await?;
        let size =
            expected_body_size(request, None).unwrap_or(BodySize::Known(request.body.len() as u64));
        write_body(
            &mut self.conn,
            size,
            request.body.as_bytes(),
            request.trailers.as_ref(),
        )
        .await?;
        self.conn.flush().await
    }
}

/// Prepares a request for transmission to the next hop without mutating the recorded client
/// flow: strips client-supplied hop-by-hop proxy headers (`Proxy-Connection`,
/// `Proxy-Authorization`) so credentials never leak to origin servers or unrelated proxies,
/// and applies this proxy's own `upstream_auth` when forwarding through an upstream proxy.
pub(crate) fn sanitize_outbound_request<'a>(
    request: &'a Request,
    forwarding: Option<&UpstreamProxy>,
) -> std::borrow::Cow<'a, Request> {
    if let Some(proxy) = forwarding {
        return std::borrow::Cow::Owned(proxy.forwarded(request));
    }
    if request.headers.get("proxy-connection").is_some()
        || request.headers.get("proxy-authorization").is_some()
    {
        let mut outbound = request.clone();
        outbound.headers.remove("proxy-connection");
        outbound.headers.remove("proxy-authorization");
        std::borrow::Cow::Owned(outbound)
    } else {
        std::borrow::Cow::Borrowed(request)
    }
}

fn display_address(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Formats rustls handshake errors into concise, user-facing descriptions instead of exposing
/// internal `Debug` wrappers like `Other(OtherError(CaUsedAsEndEntity))`.
fn describe_tls_error(error: &io::Error) -> String {
    let Some(tls_err) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    else {
        return error.to_string();
    };
    match tls_err {
        rustls::Error::InvalidCertificate(cert_err) => match cert_err {
            rustls::CertificateError::UnknownIssuer => {
                "untrusted server certificate (unknown issuer)".to_owned()
            }
            rustls::CertificateError::Expired => "server certificate has expired".to_owned(),
            rustls::CertificateError::NotValidYet => {
                "server certificate is not valid yet".to_owned()
            }
            rustls::CertificateError::NotValidForName
            | rustls::CertificateError::NotValidForNameContext { .. } => {
                "server certificate hostname mismatch".to_owned()
            }
            rustls::CertificateError::Revoked => "server certificate has been revoked".to_owned(),
            rustls::CertificateError::BadEncoding => {
                "malformed server certificate encoding".to_owned()
            }
            rustls::CertificateError::BadSignature => {
                "invalid server certificate signature".to_owned()
            }
            rustls::CertificateError::Other(other) => {
                let raw = other.to_string();
                if raw.contains("CaUsedAsEndEntity") {
                    "server certificate is a CA certificate and cannot be used as an end-entity certificate".to_owned()
                } else if raw.contains("EndEntityUsedAsCa") {
                    "certificate chain contains an end-entity certificate used as a CA".to_owned()
                } else if raw.contains("SelfSigned") {
                    "self-signed server certificate is not trusted".to_owned()
                } else {
                    format!("invalid server certificate ({raw})")
                }
            }
            other => format!("invalid server certificate ({other:?})"),
        },
        rustls::Error::AlertReceived(alert) => format!("server sent TLS alert ({alert:?})"),
        other => other.to_string(),
    }
}
