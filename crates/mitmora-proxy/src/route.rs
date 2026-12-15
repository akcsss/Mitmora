//! How the proxy reaches servers: directly, or through an upstream HTTP(S) proxy (upstream
//! mode, FR-MODE-003).
//!
//! Behaviour ported from mitmproxy `proxy/layers/http/_upstream_proxy.py` and
//! `addons/upstream_auth.py` (v12.2.3, MIT). TLS destinations and tunnels are reached with
//! `CONNECT` through the upstream proxy; plain HTTP requests are sent to it in absolute form,
//! all on one connection. Unlike mitmproxy, the `upstream_auth` credentials are added on the
//! wire only and never show up in recorded flows.

use std::sync::Arc;

use bytes::Bytes;
use mitmora_model::authority::host_port;
use mitmora_model::{Headers, Request};
use mitmora_proto::http1::parse_response_head;
use rustls_pki_types::ServerName;

use crate::http1::Upstream;
use crate::mode::{Mode, Scheme, ServerSpec};
use crate::server::Context;

/// How connections to servers are opened.
#[derive(Debug, Clone, Default)]
pub(crate) enum Route {
    /// Straight to the server.
    #[default]
    Direct,
    /// Through an upstream proxy.
    Via(Arc<UpstreamProxy>),
}

/// An upstream HTTP(S) proxy.
#[derive(Debug)]
pub(crate) struct UpstreamProxy {
    server: ServerSpec,
    /// The `Proxy-Authorization` value from the `upstream_auth` option.
    authorization: Option<Bytes>,
}

impl UpstreamProxy {
    /// The request as the upstream proxy receives it: absolute form, with client proxy headers
    /// stripped and replaced by this proxy's configured `upstream_auth` (if any).
    pub(crate) fn forwarded(&self, request: &Request) -> Request {
        let mut forwarded = request.clone();
        forwarded.authority = host_port(&request.scheme, &request.host, request.port).into();
        forwarded.headers.remove("proxy-connection");
        forwarded.headers.remove("proxy-authorization");
        self.authorize(&mut forwarded.headers);
        forwarded
    }

    fn authorize(&self, headers: &mut Headers) {
        if let Some(authorization) = &self.authorization {
            headers.set("proxy-authorization", authorization.clone());
        }
    }

    fn display_address(&self) -> String {
        host_port(b"", &self.server.host, self.server.port)
    }

    /// A connection to the proxy itself, with TLS for an `https` proxy.
    async fn connect(&self, context: &Context) -> Result<Upstream, String> {
        let upstream = Upstream::connect_checked(
            &(self.server.host.clone(), self.server.port),
            Some(&context.listeners),
        )
        .await?;
        if self.server.scheme != Scheme::Https {
            return Ok(upstream);
        }
        let name = ServerName::try_from(self.server.host.clone())
            .map_err(|_| format!("Invalid upstream proxy host: {}", self.server.host))?;
        upstream
            .start_proxy_tls(context.upstream_tls.offering(false), name)
            .await
    }

    /// Opens a `CONNECT` tunnel to `address` through the proxy.
    async fn tunnel(&self, context: &Context, address: &(String, u16)) -> Result<Upstream, String> {
        let mut upstream = self.connect(context).await?;
        let authority = host_port(b"", &address.0, address.1);
        let mut headers = Headers::new();
        headers.append("Host", authority.clone());
        self.authorize(&mut headers);
        let mut head = format!("CONNECT {authority} HTTP/1.1\r\n").into_bytes();
        headers.encode(&mut head);
        head.extend_from_slice(b"\r\n");
        let proxy = self.display_address();
        let failed =
            |error: &dyn std::fmt::Display| format!("Error connecting to {proxy}: {error}");
        let sent = async {
            upstream.conn.write(&head).await?;
            upstream.conn.flush().await
        };
        sent.await.map_err(|error| failed(&error))?;
        let head = match upstream.conn.read_head().await {
            Ok(Some(head)) => head,
            Ok(None) => return Err(failed(&"connection closed")),
            Err(error) => return Err(failed(&error)),
        };
        let response = parse_response_head(&head).map_err(|error| failed(&error))?;
        if !(200..300).contains(&response.status_code) {
            let reason = String::from_utf8_lossy(&response.reason);
            return Err(format!(
                "Upstream proxy {proxy} refused HTTP CONNECT request: {} {reason}",
                response.status_code
            ));
        }
        upstream.info.address = Some(address.clone());
        Ok(upstream)
    }
}

impl Route {
    /// The route of a server running `mode`.
    pub(crate) fn for_mode(mode: &Mode, upstream_auth: Option<&str>) -> Self {
        match mode {
            Mode::Upstream(server) => Self::Via(Arc::new(UpstreamProxy {
                server: server.clone(),
                authorization: upstream_auth.map(basic_authorization),
            })),
            _ => Self::Direct,
        }
    }

    /// Resolves the outbound route from active proxy `options` (used by replay so replayed
    /// requests follow the same upstream proxy & authentication policy as live traffic).
    pub(crate) fn for_options(options: &crate::options::Options) -> Self {
        for raw in &options.mode {
            if let Ok(spec) = crate::mode::ModeSpec::parse(raw)
                && matches!(spec.mode(), Mode::Upstream(_))
            {
                return Self::for_mode(spec.mode(), options.upstream_auth.as_deref());
            }
        }
        Self::Direct
    }

    /// A connection carrying bytes to `address`: TCP, or a tunnel through the upstream proxy.
    pub(crate) async fn tunnel(
        &self,
        context: &Context,
        address: &(String, u16),
    ) -> Result<Upstream, String> {
        match self {
            Self::Direct => Upstream::connect_checked(address, Some(&context.listeners)).await,
            Self::Via(proxy) => proxy.tunnel(context, address).await,
        }
    }

    /// A connection for plain HTTP requests to `address`: to the server, or to the upstream
    /// proxy, which then gets every plain request.
    pub(crate) async fn plain_http(
        &self,
        context: &Context,
        address: &(String, u16),
    ) -> Result<Upstream, String> {
        match self {
            Self::Direct => Upstream::connect_checked(address, Some(&context.listeners)).await,
            Self::Via(proxy) => {
                let mut upstream = proxy.connect(context).await?;
                upstream.forwarding = Some(Arc::clone(proxy));
                Ok(upstream)
            }
        }
    }
}

/// `Basic` credentials for `user:password` (mitmproxy `parse_upstream_auth`).
fn basic_authorization(credentials: &str) -> Bytes {
    let mut value = String::from("Basic ");
    value.push_str(&base64(credentials.as_bytes()));
    value.into()
}

/// Standard base64 with padding (RFC 4648 section 4).
fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let bytes = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let group = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]);
        for (index, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if index <= chunk.len() {
                encoded.push(char::from(ALPHABET[(group >> shift & 0x3f) as usize]));
            } else {
                encoded.push('=');
            }
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_are_base64_encoded() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(&basic_authorization("user:pass")[..], b"Basic dXNlcjpwYXNz");
    }
}
