//! TLS interception inside a tunnel and what runs inside the decrypted connection.
//!
//! Behaviour ported from mitmproxy `addons/tlsconfig.py` (`alpn_select_callback`,
//! `tls_start_server`) and `addons/next_layer.py` (v12.2.3, MIT). With `upstream_cert` the
//! proxy completes TLS with the server first, so the certificate shown to the client can carry
//! the server's names.
//!
//! The protocol is chosen with ALPN: the server's choice when the server connection is already
//! up, otherwise the client's preferred protocol among `h2` (unless the `http2` option is off)
//! and `http/1.1`. Then `h2` goes to [`crate::http2`], hosts in `tcp_hosts` are raw TCP, and a
//! connection without ALPN is sniffed like a tunnel: HTTP, or raw TCP otherwise.

use std::sync::Arc;

use mitmora_model::ServerConn;
use mitmora_proto::http2::ALPN_H2;
use mitmora_tls::{ClientHello, ConnectionNames, LeafSpec, server_config};
use rustls_pki_types::{CertificateDer, ServerName};
use tokio_rustls::TlsAcceptor;

use super::reverse::{self, carries_http};
use super::tunnel::{Raw, Sniffed};
use super::upstream::Upstream;
use super::{Destination, HTTP_1_1, Next, Session};
use crate::clock::now;
use crate::hooks::{ClientHelloData, TlsFailedData, TunnelEvent};
use crate::http2;
use crate::route::Route;
use crate::server::Context;
use crate::tls::{offered, record_handshake};

impl Session {
    /// Intercepts the TLS connection the client starts with `hello`, unless it is ignored.
    pub(super) async fn intercept_tls(
        &mut self,
        address: (String, u16),
        upstream: Upstream,
        hello: ClientHello,
    ) -> Next {
        self.client_info.tls = Some(offered(&hello));
        let sni = hello.server_name.clone();
        let mut data = ClientHelloData {
            client: self.client_info.clone(),
            server: upstream.info.clone(),
            ignore_connection: self.ignores(&upstream.info, sni.as_deref(), None),
            client_hello: hello,
        };
        self.context.addons.tls_clienthello(&mut data).await;
        if data.ignore_connection {
            self.relay_raw(upstream, Raw::Ignored).await;
            return Next::Close;
        }
        // A `tcp_hosts` match is decided before any protocol is negotiated, so it also holds
        // for clients that would pick HTTP/2. Such a connection is relayed raw,
        // which needs both sides to agree: HTTP/2 is then not offered on either side.
        let forced_tcp = self.forces_tcp(&address.0, sni.as_deref());
        let Some(server_name) = self.server_name(&address.0, sni) else {
            return Next::Close;
        };
        // Without `upstream_cert`, TLS with the server starts with the first request.
        let mut upstream = if let (true, Some(server_name)) =
            (self.context.options.upstream_cert, &server_name)
        {
            // Like mitmproxy, mirror the client: offer the server HTTP/2 only if the client
            // offered it, so both sides end up with the same protocol.
            let offers_h2 =
                self.context.options.http2 && !forced_tcp && offers(&data.client_hello, ALPN_H2);
            let config = self.context.upstream_tls.offering(offers_h2);
            let handshake = upstream.start_tls(config, server_name.clone());
            match self.client.while_open(handshake).await {
                None => return Next::Close,
                Some(Ok(upstream)) => Some(upstream),
                Some(Err(message)) => {
                    let host = data
                        .client_hello
                        .server_name
                        .as_deref()
                        .unwrap_or(&address.0);
                    self.report_tunnel(host, address.1, TunnelEvent::UpstreamFailed(&message));
                    // Requests reconnect and report the error to the client.
                    tracing::debug!(%message, "server TLS failed before the client handshake");
                    None
                }
            }
        } else {
            Some(upstream)
        };
        if !self
            .accept_client_tls(
                &address.0,
                address.1,
                upstream.as_ref().map(|upstream| &upstream.info),
                &data.client_hello,
                self.context.options.http2 && !forced_tcp,
            )
            .await
        {
            return Next::Close;
        }
        let destination = Destination {
            address,
            server_name,
        };
        let reverse_raw = self
            .reverse_target()
            .is_some_and(|target| !carries_http(target));
        let negotiated = self
            .client_info
            .tls
            .as_ref()
            .and_then(|tls| tls.alpn.as_deref());
        let (speaks_h2, no_alpn) = (negotiated == Some(ALPN_H2), negotiated.is_none());
        if speaks_h2 && !reverse_raw && !forced_tcp {
            let stream = Box::new(self.client.take());
            let client = self.client_info.clone();
            let context = Arc::clone(&self.context);
            let target = (destination, self.route.clone(), self.reverse_host_header());
            let closing = self.closing.clone();
            http2::serve(context, stream, client, target, upstream, closing).await;
            return Next::Close;
        }
        let raw = if reverse_raw || forced_tcp {
            Some(Raw::Tcp)
        } else if no_alpn {
            // Look at the decrypted bytes, and at the server's once TLS with it is up.
            let server = upstream
                .as_mut()
                .filter(|upstream| upstream.target_tls)
                .map(|upstream| &mut upstream.conn);
            match self.sniff(server).await {
                Sniffed::Closed => return Next::Close,
                Sniffed::Http => None,
                Sniffed::Tls | Sniffed::Raw => Some(Raw::Unknown),
            }
        } else {
            None
        };
        if let Some(raw) = raw {
            let secured = secure_upstream(&self.context, &self.route, upstream, &destination);
            if let Some(upstream) = secured.await {
                self.relay_raw(upstream, raw).await;
            }
            return Next::Close;
        }
        self.tunnel = Some(destination);
        self.upstream = upstream;
        Next::KeepAlive
    }

    /// Intercepts TLS sent to [`crate::VIRTUAL_HOST_IP`]: the client's SNI names the server,
    /// whose certificate is minted without contacting it. `ignore_hosts`/`allow_hosts`,
    /// `tcp_hosts` and the `tls_clienthello` hook still apply; a connection they would pass
    /// through is refused instead, since there is no server to pass it to.
    pub(super) async fn intercept_virtual_tls(&mut self, port: u16, hello: ClientHello) -> Next {
        self.client_info.tls = Some(offered(&hello));
        let Some(host) = hello.server_name.clone() else {
            return Next::Close;
        };
        let Ok(server_name) = ServerName::try_from(host.clone()) else {
            return Next::Close;
        };
        let address = crate::VIRTUAL_HOST_IP.to_string();
        let server = ServerConn::new(Some((address.clone(), port)));
        let mut data = ClientHelloData {
            client: self.client_info.clone(),
            ignore_connection: self.ignores(&server, Some(&host), None),
            server,
            client_hello: hello,
        };
        self.context.addons.tls_clienthello(&mut data).await;
        // Passing through needs a real server, which the virtual host does not have. The hook
        // may override `ignore_hosts` as anywhere else, but not `tcp_hosts`.
        if data.ignore_connection || self.forces_tcp(&address, Some(&host)) {
            self.report_tunnel(&host, port, TunnelEvent::Excluded);
            return Next::Close;
        }
        let hello = data.client_hello;
        if !self
            .accept_client_tls(&host, port, None, &hello, false)
            .await
        {
            return Next::Close;
        }
        self.tunnel = Some(Destination {
            address: (host, port),
            server_name: Some(server_name),
        });
        Next::KeepAlive
    }

    /// The name the server's certificate must match: the target's in reverse mode (`None` for
    /// a plain server), else the client's SNI or the destination host. `None` if it is not a
    /// valid name.
    fn server_name(&self, host: &str, sni: Option<String>) -> Option<Option<ServerName<'static>>> {
        if let Some(target) = self.reverse_target() {
            return reverse::destination(target).map(|destination| destination.server_name);
        }
        match ServerName::try_from(sni.unwrap_or_else(|| host.to_owned())) {
            Ok(name) => Some(Some(name)),
            Err(_) => {
                tracing::debug!(%host, "no valid server name for TLS");
                None
            }
        }
    }

    /// Completes the client's handshake with a certificate for the server's names.
    async fn accept_client_tls(
        &mut self,
        server_host: &str,
        server_port: u16,
        server: Option<&ServerConn>,
        hello: &ClientHello,
        http2: bool,
    ) -> bool {
        let server_tls = server.and_then(|server| server.tls.as_ref());
        let upstream_certificate = server_tls
            .and_then(|tls| tls.certificate_list.first())
            .map(|der| CertificateDer::from(der.as_ref()));
        let spec = LeafSpec::for_connection(&ConnectionNames {
            upstream_certificate: upstream_certificate.as_ref(),
            sni: hello.server_name.as_deref(),
            local_ip: self.client_info.sockname.ip(),
            server_host: Some(server_host),
        });
        let server_alpn = server_tls.map(|tls| tls.alpn.as_deref());
        let alpn = select_alpn(hello, server_alpn, http2);
        let config = self
            .context
            .certificates
            .certificate(&spec)
            .and_then(|certificate| server_config(certificate, alpn));
        let config = match config {
            Ok(config) => config,
            Err(error) => {
                tracing::warn!(%error, "cannot create a certificate for {server_host}");
                return false;
            }
        };
        let accepted = match tokio::time::timeout(
            std::time::Duration::from_secs(30),
            TlsAcceptor::from(config).accept(self.client.take()),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "client TLS handshake timed out",
            )),
        };
        match accepted {
            Ok(stream) => {
                if let Some(tls) = &mut self.client_info.tls {
                    record_handshake(tls, stream.get_ref().1);
                }
                self.client.stream = Box::new(stream);
                true
            }
            Err(_) if self.closing.is_requested() => false,
            Err(error) => {
                // Usually certificate pinning or a client that does not trust the CA.
                tracing::info!(
                    client = %self.client_info.peername,
                    sni = hello.server_name.as_deref().unwrap_or_default(),
                    %error,
                    "client TLS handshake failed"
                );
                let data = TlsFailedData {
                    client: self.client_info.clone(),
                    host: server_host.to_owned(),
                    port: server_port,
                    sni: hello.server_name.clone(),
                    error: error.to_string(),
                    timestamp: now(),
                };
                self.context.addons.tls_failed_client(&data).await;
                false
            }
        }
    }
}

/// The server connection with TLS, started now if it is still plain TCP or missing.
pub(super) async fn secure_upstream(
    context: &Context,
    route: &Route,
    upstream: Option<Upstream>,
    destination: &Destination,
) -> Option<Upstream> {
    let upstream = match upstream {
        Some(upstream) if upstream.target_tls => return Some(upstream),
        Some(upstream) => upstream,
        None => route
            .tunnel(context, &destination.address)
            .await
            .inspect_err(|message| tracing::debug!(%message, "cannot connect to the server"))
            .ok()?,
    };
    let Some(name) = destination.server_name.clone() else {
        return Some(upstream);
    };
    let config = context.upstream_tls.offering(false);
    upstream
        .start_tls(config, name)
        .await
        .inspect_err(|message| tracing::debug!(%message, "server TLS failed"))
        .ok()
}

fn offers(hello: &ClientHello, protocol: &[u8]) -> bool {
    hello.alpn_protocols.iter().any(|offer| offer == protocol)
}

/// The protocol to select in the client handshake (mitmproxy `alpn_select_callback`).
/// `server_alpn` is what the server connection negotiated, if it is already up.
fn select_alpn(
    hello: &ClientHello,
    server_alpn: Option<Option<&[u8]>>,
    http2: bool,
) -> Option<Vec<u8>> {
    match server_alpn {
        // The server was only offered protocols the client offered too.
        Some(Some(protocol)) => offers(hello, protocol).then(|| protocol.to_vec()),
        // Mirror a server that negotiated nothing.
        Some(None) => None,
        None => hello
            .alpn_protocols
            .iter()
            .find(|offer| offer[..] == *HTTP_1_1 || (http2 && offer[..] == *ALPN_H2))
            .cloned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(offers: &[&[u8]]) -> ClientHello {
        ClientHello {
            legacy_version: 0x0303,
            cipher_suites: Vec::new(),
            server_name: None,
            alpn_protocols: offers.iter().map(|offer| offer.to_vec()).collect(),
            supported_versions: Vec::new(),
        }
    }

    #[test]
    fn the_client_gets_its_preferred_protocol_or_the_servers() {
        let browser = hello(&[b"h2", b"http/1.1"]);
        assert_eq!(
            select_alpn(&browser, None, true).as_deref(),
            Some(&b"h2"[..])
        );
        assert_eq!(
            select_alpn(&browser, None, false).as_deref(),
            Some(HTTP_1_1)
        );
        let server_http1 = Some(Some(HTTP_1_1));
        assert_eq!(
            select_alpn(&browser, server_http1, true).as_deref(),
            Some(HTTP_1_1)
        );
        assert_eq!(select_alpn(&browser, Some(None), true), None);
        assert_eq!(select_alpn(&hello(&[b"spdy/3"]), None, true), None);
    }
}
