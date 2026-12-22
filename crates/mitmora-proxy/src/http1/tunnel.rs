//! What runs inside a `CONNECT` tunnel or an intercepted TLS connection.
//!
//! Behaviour ported from mitmproxy `addons/next_layer.py` (`_next_layer`, `_ignore_connection`,
//! `_get_host_header`, v12.2.3, MIT). The proxy waits for the first bytes:
//!
//! - a TLS ClientHello is intercepted ([`super::intercept`]) unless `ignore_hosts`/`allow_hosts`
//!   or the `tls_clienthello` hook say otherwise;
//! - HTTP continues as requests on the same connection, unless the destination is ignored
//!   (judged by address, resolved IP and `Host` header) or listed in `tcp_hosts`;
//! - anything else, or a server that speaks first, is raw TCP ([`crate::tcp`]): recorded as a
//!   TCP flow (`rawtcp`), while ignored connections are only recorded with
//!   `show_ignored_hosts`.
//!
//! Unlike mitmproxy, a request line split across reads is waited for instead of being taken for
//! raw TCP, and the `Host` header is read with the HTTP parser once the head is complete rather
//! than by searching the bytes again after every read.

use mitmora_model::{ServerConn, TcpFlow};
use mitmora_proto::http1::{DEFAULT_MAX_HEAD_SIZE, HeadScan, parse_request_head, scan_head};
use mitmora_tls::{ClientHello, parse_client_hello, starts_like_tls_record};

use super::upstream::Upstream;
use super::wire::Conn;
use super::{Destination, Next, Session};
use crate::clock::now;
use crate::hooks::TunnelEvent;
use crate::stream::{BoxStream, Prefixed};
use crate::tcp;

/// What the first bytes of a connection are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Sniffed {
    Tls,
    Http,
    /// Not HTTP, or the server spoke first.
    Raw,
    Closed,
}

/// Why a connection is relayed as raw bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Raw {
    /// Excluded by `ignore_hosts`/`allow_hosts` or an addon.
    Ignored,
    /// Not HTTP.
    Unknown,
    /// Raw TCP by configuration: listed in `tcp_hosts`, or a reverse proxy to a `tcp`/`tls`
    /// server.
    Tcp,
}

/// The outcome of reading a ClientHello.
pub(super) enum Hello {
    Parsed(ClientHello),
    Unparsable,
    Closed,
}

/// Longest HTTP method the sniffer waits for.
const MAX_METHOD: usize = 20;
/// Maximum time allowed for initial protocol sniffing, ClientHello, or Host peeking.
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// An established tunnel. Virtual hosts have no upstream socket.
pub(super) struct Tunnel {
    address: (String, u16),
    upstream: Option<Upstream>,
}

impl Session {
    pub(super) fn report_tunnel(&self, host: &str, port: u16, event: TunnelEvent<'_>) {
        self.context
            .addons
            .tunnel_event(&self.client_info, host, port, event);
    }

    /// The HTTP, SOCKS and transparent entry points share transport policy and reporting.
    pub(super) async fn open_tunnel(&mut self, address: (String, u16)) -> Result<Tunnel, String> {
        let (host, port) = &address;
        self.report_tunnel(host, *port, TunnelEvent::Requested);
        let upstream = if *port == 443 && self.context.addons.is_virtual_host(host) {
            None
        } else {
            let opening = self.route.tunnel(&self.context, &address);
            let opened = self
                .client
                .while_open(opening)
                .await
                .ok_or_else(|| "Client disconnected.".to_owned())?;
            Some(opened.inspect_err(|err| {
                self.report_tunnel(host, *port, TunnelEvent::UpstreamFailed(err));
            })?)
        };
        Ok(Tunnel { address, upstream })
    }

    /// Runs the normal tunnel protocol detection for a captured connection without CONNECT.
    pub(super) async fn serve_transparent(&mut self, target: std::net::SocketAddr) -> Next {
        if target.ip() == crate::VIRTUAL_HOST_IP {
            return self.serve_virtual(target.port(), None).await;
        }
        match self
            .open_tunnel((target.ip().to_string(), target.port()))
            .await
        {
            Ok(tunnel) => self.serve_tunnel(tunnel).await,
            Err(message) => {
                tracing::debug!(%message, %target, "cannot connect to captured destination");
                Next::Close
            }
        }
    }

    /// A DNS-routed virtual host can serve HTTP or TLS. An explicit HTTPS tunnel must
    /// negotiate TLS with the name it requested and can never fall back to a network dial.
    async fn serve_virtual(&mut self, port: u16, expected: Option<&str>) -> Next {
        self.virtual_target = Some((crate::VIRTUAL_HOST_IP, port).into());
        match self.sniff(None).await {
            Sniffed::Http if expected.is_none() => Next::KeepAlive,
            Sniffed::Tls => {
                let Hello::Parsed(hello) = self.read_client_hello().await else {
                    return Next::Close;
                };
                if let Some(host) = expected
                    && !hello
                        .server_name
                        .as_deref()
                        .is_some_and(|sni| host.eq_ignore_ascii_case(sni))
                {
                    return Next::Close;
                }
                self.intercept_virtual_tls(port, hello).await
            }
            _ => Next::Close,
        }
    }

    /// Serves what the client sends through an established tunnel.
    pub(super) async fn serve_tunnel(&mut self, tunnel: Tunnel) -> Next {
        let Tunnel { address, upstream } = tunnel;
        let Some(mut upstream) = upstream else {
            return self.serve_virtual(address.1, Some(&address.0)).await;
        };
        let sniffed = self.sniff(Some(&mut upstream.conn)).await;
        let raw = match sniffed {
            Sniffed::Closed => return Next::Close,
            Sniffed::Tls => match self.read_client_hello().await {
                Hello::Parsed(hello) => return self.intercept_tls(address, upstream, hello).await,
                Hello::Unparsable => Raw::Unknown,
                Hello::Closed => return Next::Close,
            },
            _ if self.forces_tcp(&address.0, None) => Raw::Tcp,
            Sniffed::Http => {
                let host = self.read_host_header().await;
                if self.ignores(&upstream.info, None, host.as_deref()) {
                    Raw::Ignored
                } else {
                    self.tunnel = Some(Destination {
                        address,
                        server_name: None,
                    });
                    self.upstream = Some(upstream);
                    return Next::KeepAlive;
                }
            }
            Sniffed::Raw if self.ignores(&upstream.info, None, None) => Raw::Ignored,
            Sniffed::Raw => Raw::Unknown,
        };
        self.relay_raw(upstream, raw).await;
        Next::Close
    }

    /// Waits for the first bytes from the client, or from the server if it can be watched.
    pub(super) async fn sniff(&mut self, mut server: Option<&mut Conn<BoxStream>>) -> Sniffed {
        let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
        loop {
            if server.as_ref().is_some_and(|server| !server.buf.is_empty()) {
                return Sniffed::Raw;
            }
            if let Some(sniffed) = sniff_client(&self.client.buf) {
                return sniffed;
            }
            let more = match server.as_deref_mut() {
                Some(server) => {
                    tokio::time::timeout_at(deadline, async {
                        tokio::select! {
                            read = self.client.fill() => read,
                            read = server.fill() => read,
                        }
                    })
                    .await
                }
                None => tokio::time::timeout_at(deadline, self.client.fill()).await,
            };
            if !matches!(more, Ok(Ok(true))) {
                return Sniffed::Closed;
            }
        }
    }

    pub(super) async fn read_client_hello(&mut self) -> Hello {
        let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
        loop {
            match parse_client_hello(&self.client.buf) {
                Ok(Some(hello)) => return Hello::Parsed(hello),
                Ok(None) => {}
                Err(error) => {
                    tracing::debug!(%error, "passing through unparsable TLS");
                    return Hello::Unparsable;
                }
            }
            if !matches!(
                tokio::time::timeout_at(deadline, self.client.fill()).await,
                Ok(Ok(true))
            ) {
                return Hello::Closed;
            }
        }
    }

    /// The `Host` header of the first request, read only if `ignore_hosts`/`allow_hosts`
    /// need it. `None` if there is none or the head is malformed (the HTTP layer reports that).
    async fn read_host_header(&mut self) -> Option<String> {
        let active = self
            .context
            .hosts
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_active();
        if !active {
            return None;
        }
        let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
        loop {
            match scan_head(&self.client.buf, DEFAULT_MAX_HEAD_SIZE).ok()? {
                HeadScan::Complete { start, end } => {
                    let request = parse_request_head(&self.client.buf[start..end]).ok()?;
                    let host = request.host_header()?;
                    return Some(String::from_utf8_lossy(host).into_owned());
                }
                HeadScan::Incomplete => {}
            }
            if !matches!(
                tokio::time::timeout_at(deadline, self.client.fill()).await,
                Ok(Ok(true))
            ) {
                return None;
            }
        }
    }

    /// Relays the connection to `upstream` as raw bytes, recorded as a TCP flow unless options
    /// say otherwise.
    pub(super) async fn relay_raw(&mut self, upstream: Upstream, raw: Raw) {
        let options = &self.context.options;
        if matches!(raw, Raw::Ignored | Raw::Tcp)
            && let Some((host, port)) = &upstream.info.address
        {
            let name = self
                .client_info
                .tls
                .as_ref()
                .and_then(|tls| tls.sni.as_deref())
                .unwrap_or(host);
            self.report_tunnel(name, *port, TunnelEvent::PassedThrough);
        }
        let record = match raw {
            Raw::Ignored => options.show_ignored_hosts,
            Raw::Unknown => options.rawtcp,
            Raw::Tcp => true,
        };
        if !record {
            self.pipe(upstream).await;
            return;
        }
        let flow = TcpFlow::new(self.client_info.clone(), upstream.info, now());
        let (stream, pending) = upstream.conn.into_parts();
        let server = Prefixed::new(pending, stream);
        let context = &self.context;
        tcp::relay(&context.addons, options, self.client.take(), server, flow).await;
    }

    /// Whether `ignore_hosts`/`allow_hosts` exclude the connection from interception.
    pub(super) fn ignores(
        &self,
        server: &ServerConn,
        sni: Option<&str>,
        host_header: Option<&str>,
    ) -> bool {
        let Some((host, port)) = &server.address else {
            return false;
        };
        let peer = server
            .peername
            .map(|peer| format!("{}:{}", peer.ip(), peer.port()));
        let host_header = host_header.map(|header| {
            if has_port(header) {
                header.to_owned()
            } else {
                format!("{header}:{port}")
            }
        });
        let destinations = [
            peer,
            Some(format!("{host}:{port}")),
            sni.map(|sni| format!("{sni}:{port}")),
            host_header,
        ];
        self.context
            .hosts
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ignores(destinations.iter().flatten().map(String::as_str))
    }

    /// Whether `ignore_hosts`/`allow_hosts` or `tcp_hosts` would pass a plain HTTP request on
    /// the virtual host through, judged by the address and its `Host` header; there is no
    /// server to pass it to, so it is refused. Checked per request, since a kept-alive
    /// connection may switch hosts. TLS connections are judged once, by their SNI and the
    /// `tls_clienthello` hook, like any other intercepted connection.
    pub(super) fn refuses_virtual_request(&self, request: &mitmora_model::Request) -> bool {
        let Some(target) = self.virtual_target.filter(|_| self.tunnel.is_none()) else {
            return false;
        };
        let host = request
            .host_header()
            .map(|value| String::from_utf8_lossy(value));
        let ip = target.ip().to_string();
        let server = ServerConn::new(Some((ip.clone(), target.port())));
        self.ignores(&server, None, host.as_deref())
            || self.forces_tcp(&ip, host.as_deref().map(strip_port))
    }

    /// Whether `tcp_hosts` lists the server host or the client's SNI.
    pub(super) fn forces_tcp(&self, host: &str, sni: Option<&str>) -> bool {
        self.context
            .hosts
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .forces_tcp([host].into_iter().chain(sni))
    }
}

/// What the client's first bytes are; `None` while that is still open.
fn sniff_client(data: &[u8]) -> Option<Sniffed> {
    match data {
        [] | [0x16] | [0x16, 0x03] => return None,
        _ if starts_like_tls_record(data) => return Some(Sniffed::Tls),
        _ => {}
    }
    // An HTTP request line starts with a method of letters and a space (mitmproxy's
    // `probably_no_http`, which also rejects `SSH-` greetings: `-` is not a space).
    let method = data
        .iter()
        .take_while(|byte| byte.is_ascii_alphabetic())
        .count();
    match data.get(method) {
        None if method <= MAX_METHOD => None,
        Some(b' ') if (3..=MAX_METHOD).contains(&method) => Some(Sniffed::Http),
        _ => Some(Sniffed::Raw),
    }
}

/// Whether a `Host` header value ends with a port.
fn has_port(host: &str) -> bool {
    host.rsplit_once(':')
        .is_some_and(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
}

/// `host` without a trailing `:port`, IPv6 brackets kept.
fn strip_port(host: &str) -> &str {
    match host.rsplit_once(':') {
        Some((name, port)) if !name.ends_with(':') && port.bytes().all(|b| b.is_ascii_digit()) => {
            name
        }
        _ => host,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_lines_are_http_even_when_split() {
        assert_eq!(sniff_client(b"GET / HTTP/1.1\r\n"), Some(Sniffed::Http));
        assert_eq!(sniff_client(b"OPTIONS "), Some(Sniffed::Http));
        assert_eq!(
            sniff_client(b"GE"),
            None,
            "waits for the rest of the method"
        );
        assert_eq!(
            sniff_client(b"\x16"),
            None,
            "waits for the TLS record header"
        );
        assert_eq!(sniff_client(b"\x16\x03\x01"), Some(Sniffed::Tls));
    }

    #[test]
    fn other_protocols_are_raw() {
        assert_eq!(sniff_client(b"SSH-2.0-OpenSSH\r\n"), Some(Sniffed::Raw));
        assert_eq!(sniff_client(b"\x00\x01 abc"), Some(Sniffed::Raw));
        assert_eq!(sniff_client(b"GE\r\nT /"), Some(Sniffed::Raw));
        assert_eq!(sniff_client(&[b'a'; MAX_METHOD + 1]), Some(Sniffed::Raw));
    }

    #[test]
    fn host_headers_get_the_server_port_unless_they_have_one() {
        assert!(has_port("mitmora.com:8080"));
        assert!(has_port("[::1]:80"));
        assert!(!has_port("mitmora.com"));
        assert!(!has_port("[::1]"));
    }
}
