//! Reverse proxy mode: every connection goes to one configured server (FR-MODE-005).
//!
//! Behaviour ported from mitmproxy `proxy/layers/modes.py` (`ReverseProxy`) and
//! `addons/next_layer.py` (`_setup_reverse_proxy`, v12.2.3, MIT). The scheme of the target
//! decides what runs: `http`/`https` carry HTTP, `tcp`/`tls` raw TCP; `https`/`tls` servers are
//! always reached over TLS (with the target's host as SNI), and the client may or may not use
//! TLS, which is told from its first bytes. Requests get the target as their `Host` (mitmproxy
//! without `keep_host_header`). UDP-based targets are not supported yet.

use bytes::Bytes;
use mitmora_model::Request;
use mitmora_model::authority::host_port;
use rustls_pki_types::ServerName;

use super::intercept::secure_upstream;
use super::tunnel::{Hello, Raw, Sniffed};
use super::{Destination, Next, Session};
use crate::mode::{Mode, Scheme, ServerSpec};

impl Session {
    /// The target server in reverse mode.
    pub(super) fn reverse_target(&self) -> Option<&ServerSpec> {
        match self.mode.mode() {
            Mode::Reverse(target) => Some(target),
            _ => None,
        }
    }

    /// The `Host` reverse mode gives every request; `None` in other modes.
    pub(super) fn reverse_host_header(&self) -> Option<Bytes> {
        self.reverse_target().map(host_header)
    }

    /// Connects to the target and serves what the client sends there.
    pub(super) async fn serve_reverse(&mut self, target: ServerSpec) -> Next {
        let address = (target.host.clone(), target.port);
        let opening = self.route.tunnel(&self.context, &address);
        let mut upstream = match self.client.while_open(opening).await {
            None => return Next::Close,
            Some(Ok(upstream)) => upstream,
            Some(Err(message)) => {
                tracing::debug!(%message, "cannot connect to the reverse proxy target");
                return Next::Close;
            }
        };
        match self.sniff(Some(&mut upstream.conn)).await {
            Sniffed::Closed => return Next::Close,
            Sniffed::Tls => match self.read_client_hello().await {
                Hello::Parsed(hello) => return self.intercept_tls(address, upstream, hello).await,
                Hello::Closed => return Next::Close,
                Hello::Unparsable => self.relay_raw(upstream, Raw::Unknown).await,
            },
            Sniffed::Http | Sniffed::Raw => {
                if self.ignores(&upstream.info, None, None) {
                    self.relay_raw(upstream, Raw::Ignored).await;
                    return Next::Close;
                }
                let Some(destination) = destination(&target) else {
                    return Next::Close;
                };
                if carries_http(&target) {
                    // Defer upstream TLS to the HTTP layer so handshake failures (e.g. untrusted
                    // certificates without `-k`) produce a recorded flow error and a 502 response.
                    self.tunnel = Some(destination);
                    self.upstream = Some(upstream);
                    return Next::KeepAlive;
                }
                let route = &self.route;
                let secured = secure_upstream(&self.context, route, Some(upstream), &destination);
                let Some(upstream) = secured.await else {
                    return Next::Close;
                };
                self.relay_raw(upstream, Raw::Tcp).await;
                return Next::Close;
            }
        }
        Next::Close
    }
}

/// Where requests to `target` go; `None` if its host cannot be a TLS server name.
pub(super) fn destination(target: &ServerSpec) -> Option<Destination> {
    let server_name = match server_tls(target) {
        false => None,
        true => match ServerName::try_from(target.host.clone()) {
            Ok(name) => Some(name),
            Err(_) => {
                tracing::debug!(host = %target.host, "no valid server name for TLS");
                return None;
            }
        },
    };
    Some(Destination {
        address: (target.host.clone(), target.port),
        server_name,
    })
}

/// Whether the target is reached over TLS.
fn server_tls(target: &ServerSpec) -> bool {
    matches!(target.scheme, Scheme::Https | Scheme::Tls)
}

/// Whether the target speaks HTTP (rather than raw TCP).
pub(super) fn carries_http(target: &ServerSpec) -> bool {
    matches!(target.scheme, Scheme::Http | Scheme::Https)
}

fn host_header(target: &ServerSpec) -> Bytes {
    let scheme: &[u8] = if server_tls(target) {
        b"https"
    } else {
        b"http"
    };
    host_port(scheme, &target.host, target.port).into()
}

/// Sets the host a request names: the authority of an HTTP/2 request, the `Host` header
/// otherwise (and wherever it is present).
pub(crate) fn set_host_header(request: &mut Request, value: Bytes) {
    if request.authority.is_empty() || request.headers.contains("host") {
        request.headers.set("host", value.clone());
    }
    if !request.authority.is_empty() {
        request.authority = value;
    }
}
