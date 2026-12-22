//! Addon hooks: the engine's extension interface.
//!
//! Hook names follow mitmproxy events (`requestheaders` → [`Addon::request_headers`] …).
//! Hooks run sequentially in registration order and may modify the flow; setting
//! `flow.response` in [`Addon::request`] answers the request without contacting the upstream
//! server (how map-local and blocking work, as in mitmproxy). Killing the flow
//! ([`HttpFlow::kill`](mitmora_model::HttpFlow::kill)) in any HTTP hook from `request_headers`
//! to `response` stops it: nothing more is forwarded, the `error` hook runs and the client
//! connection is closed (an HTTP/2 stream is reset). Intercepting it
//! ([`HttpFlow::intercept`](mitmora_model::HttpFlow::intercept)) in `request` or `response`
//! holds it after the hook, once every addon ran, until the chain's [`FlowControl`] resumes or
//! kills it.

use std::sync::Arc;

use async_trait::async_trait;
use mitmora_model::{Body, ClientConn, HttpFlow, ServerConn, TcpFlow};
use mitmora_tls::ClientHello;

use crate::control::FlowControl;

/// Data of the [`Addon::tls_clienthello`] hook.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ClientHelloData {
    /// The client connection; `tls` holds the offers of the ClientHello.
    pub client: ClientConn,
    /// The server connection the client wants to reach.
    pub server: ServerConn,
    /// The parsed ClientHello.
    pub client_hello: ClientHello,
    /// Pass the connection through without interception. Preset from `ignore_hosts` and
    /// `allow_hosts`; addons may change it.
    pub ignore_connection: bool,
}

/// Data of the [`Addon::tls_failed_client`] hook (FR-TLS-006).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TlsFailedData {
    /// The client connection whose handshake failed.
    pub client: ClientConn,
    /// Target destination host.
    pub host: String,
    /// Target destination port.
    pub port: u16,
    /// SNI offered by the client, if any.
    pub sni: Option<String>,
    /// Failure description (e.g. unknown CA or certificate pinning alert).
    pub error: String,
    /// When the failure happened (seconds since the Unix epoch).
    pub timestamp: f64,
}

/// Tunnel decisions that may never produce an HTTP flow. No traffic content is included.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum TunnelEvent<'a> {
    /// A tunnel was requested, with no inner protocol identified yet.
    Requested,
    /// The connection is being relayed without HTTP interception.
    PassedThrough,
    /// Host rules prevent serving a local, virtual destination.
    Excluded,
    /// The upstream connection or its TLS handshake failed.
    UpstreamFailed(&'a str),
}

/// An engine extension. Every hook has an empty default implementation.
#[async_trait]
pub trait Addon: Send + Sync + 'static {
    /// Short name used in logs.
    fn name(&self) -> &str;

    /// A client connected to the proxy.
    async fn client_connected(&self, _client: &ClientConn) {}

    /// A client connection was closed.
    async fn client_disconnected(&self, _client: &ClientConn) {}

    /// A `CONNECT` request was received. Setting `flow.response` answers it instead of
    /// connecting to the server; a non-2xx response refuses the tunnel.
    async fn http_connect(&self, _flow: &mut HttpFlow) {}

    /// Reports a transport decision even when no flow will be stored.
    fn tunnel_event(&self, _client: &ClientConn, _host: &str, _port: u16, _event: TunnelEvent<'_>) {
    }

    /// A client started a TLS handshake inside a tunnel; decides whether to intercept it.
    async fn tls_clienthello(&self, _data: &mut ClientHelloData) {}

    /// The client's TLS handshake with Mitmora failed (often certificate pinning or an
    /// untrusted CA, FR-TLS-006).
    async fn tls_failed_client(&self, _data: &TlsFailedData) {}

    /// The request head was read; the body has not been read yet. The first hook of every HTTP
    /// flow, replays included; the last one is `response`, `error` or `websocket_end`.
    async fn request_headers(&self, _flow: &mut HttpFlow) {}

    /// The full request was read.
    async fn request(&self, _flow: &mut HttpFlow) {}

    /// The response head was read; the body has not been read yet. Giving the response a body
    /// here answers in place of the server, whose own body is discarded.
    async fn response_headers(&self, _flow: &mut HttpFlow) {}

    /// Receives a bounded prefix of a live response. Called on the forwarding path.
    fn response_body_progress(&self, _flow: &HttpFlow, _body: Body) {}

    /// The full response is available and about to be sent to the client.
    /// `flow.live` is already `false`.
    async fn response(&self, _flow: &mut HttpFlow) {}

    /// The flow failed; `flow.error` is set and `flow.live` is `false`.
    async fn error(&self, _flow: &mut HttpFlow) {}

    /// A WebSocket connection has started; `flow.websocket` is set.
    async fn websocket_start(&self, _flow: &mut HttpFlow) {}

    /// A WebSocket message arrived; it is the last of `flow.websocket.messages` and may be
    /// modified or dropped before it is forwarded.
    async fn websocket_message(&self, _flow: &mut HttpFlow) {}

    /// A WebSocket connection has ended; `flow.websocket.close_code` tells why.
    async fn websocket_end(&self, _flow: &mut HttpFlow) {}

    /// A raw TCP connection has started.
    async fn tcp_start(&self, _flow: &mut TcpFlow) {}

    /// Bytes arrived on a TCP connection; they are the last of `flow.messages` and may be
    /// changed (emptied to forward nothing) before they are forwarded.
    async fn tcp_message(&self, _flow: &mut TcpFlow) {}

    /// A TCP connection has closed. Every TCP flow ends with either this or `tcp_error`.
    async fn tcp_end(&self, _flow: &mut TcpFlow) {}

    /// A TCP connection failed; `flow.error` is set.
    async fn tcp_error(&self, _flow: &mut TcpFlow) {}
}

/// A shared addon is an addon, so one instance can be registered and still be configured.
#[async_trait]
impl<A: Addon + ?Sized> Addon for Arc<A> {
    fn name(&self) -> &str {
        (**self).name()
    }
    async fn client_connected(&self, client: &ClientConn) {
        (**self).client_connected(client).await;
    }
    async fn client_disconnected(&self, client: &ClientConn) {
        (**self).client_disconnected(client).await;
    }
    async fn http_connect(&self, flow: &mut HttpFlow) {
        (**self).http_connect(flow).await;
    }
    fn tunnel_event(&self, client: &ClientConn, host: &str, port: u16, event: TunnelEvent<'_>) {
        (**self).tunnel_event(client, host, port, event);
    }
    async fn tls_clienthello(&self, data: &mut ClientHelloData) {
        (**self).tls_clienthello(data).await;
    }
    async fn tls_failed_client(&self, data: &TlsFailedData) {
        (**self).tls_failed_client(data).await;
    }
    async fn request_headers(&self, flow: &mut HttpFlow) {
        (**self).request_headers(flow).await;
    }
    async fn request(&self, flow: &mut HttpFlow) {
        (**self).request(flow).await;
    }
    async fn response_headers(&self, flow: &mut HttpFlow) {
        (**self).response_headers(flow).await;
    }
    fn response_body_progress(&self, flow: &HttpFlow, body: Body) {
        (**self).response_body_progress(flow, body);
    }
    async fn response(&self, flow: &mut HttpFlow) {
        (**self).response(flow).await;
    }
    async fn error(&self, flow: &mut HttpFlow) {
        (**self).error(flow).await;
    }
    async fn websocket_start(&self, flow: &mut HttpFlow) {
        (**self).websocket_start(flow).await;
    }
    async fn websocket_message(&self, flow: &mut HttpFlow) {
        (**self).websocket_message(flow).await;
    }
    async fn websocket_end(&self, flow: &mut HttpFlow) {
        (**self).websocket_end(flow).await;
    }
    async fn tcp_start(&self, flow: &mut TcpFlow) {
        (**self).tcp_start(flow).await;
    }
    async fn tcp_message(&self, flow: &mut TcpFlow) {
        (**self).tcp_message(flow).await;
    }
    async fn tcp_end(&self, flow: &mut TcpFlow) {
        (**self).tcp_end(flow).await;
    }
    async fn tcp_error(&self, flow: &mut TcpFlow) {
        (**self).tcp_error(flow).await;
    }
}

type VirtualHostMatcher = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// The ordered list of addons the engine calls.
#[derive(Clone, Default)]
pub struct AddonChain {
    addons: Arc<[Arc<dyn Addon>]>,
    control: FlowControl,
    virtual_host: Option<VirtualHostMatcher>,
}

impl std::fmt::Debug for AddonChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.addons.iter().map(|addon| addon.name()))
            .finish()
    }
}

impl AddonChain {
    pub(crate) fn response_body_progress(&self, flow: &HttpFlow, body: Body) {
        for addon in self.addons.iter() {
            addon.response_body_progress(flow, body.clone());
        }
    }

    /// Creates a chain calling `addons` in the given order.
    pub fn new(addons: Vec<Arc<dyn Addon>>) -> Self {
        Self {
            addons: addons.into(),
            ..Self::default()
        }
    }

    /// Decides at tunnel creation whether a local addon will serve this HTTPS name.
    pub fn with_virtual_hosts(
        mut self,
        matches: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.virtual_host = Some(Arc::new(matches));
        self
    }

    pub(crate) fn is_virtual_host(&self, host: &str) -> bool {
        self.virtual_host
            .as_ref()
            .is_some_and(|matches| matches(host))
    }

    pub(crate) fn tunnel_event(
        &self,
        client: &ClientConn,
        host: &str,
        port: u16,
        event: TunnelEvent<'_>,
    ) {
        for addon in self.addons.iter() {
            addon.tunnel_event(client, host, port, event);
        }
    }

    /// The handle for resuming and killing the flows addons intercept.
    pub fn flow_control(&self) -> &FlowControl {
        &self.control
    }

    /// Number of addons in the chain.
    pub fn len(&self) -> usize {
        self.addons.len()
    }

    /// Whether the chain has no addons.
    pub fn is_empty(&self) -> bool {
        self.addons.is_empty()
    }

    pub(crate) async fn client_connected(&self, client: &ClientConn) {
        for addon in self.addons.iter() {
            addon.client_connected(client).await;
        }
    }

    pub(crate) async fn client_disconnected(&self, client: &ClientConn) {
        for addon in self.addons.iter() {
            addon.client_disconnected(client).await;
        }
    }

    pub(crate) async fn http_connect(&self, flow: &mut HttpFlow) {
        for addon in self.addons.iter() {
            addon.http_connect(flow).await;
        }
    }

    pub(crate) async fn tls_clienthello(&self, data: &mut ClientHelloData) {
        for addon in self.addons.iter() {
            addon.tls_clienthello(data).await;
        }
    }

    pub(crate) async fn tls_failed_client(&self, data: &TlsFailedData) {
        for addon in self.addons.iter() {
            addon.tls_failed_client(data).await;
        }
    }

    pub(crate) async fn request_headers(&self, flow: &mut HttpFlow) {
        for addon in self.addons.iter() {
            addon.request_headers(flow).await;
        }
    }

    pub(crate) async fn request(&self, flow: &mut HttpFlow) {
        for addon in self.addons.iter() {
            addon.request(flow).await;
        }
        self.control.hold(flow).await;
    }

    pub(crate) async fn response_headers(&self, flow: &mut HttpFlow) {
        for addon in self.addons.iter() {
            addon.response_headers(flow).await;
        }
    }

    pub(crate) async fn response(&self, flow: &mut HttpFlow) {
        for addon in self.addons.iter() {
            addon.response(flow).await;
        }
        self.control.hold(flow).await;
    }

    pub(crate) async fn error(&self, flow: &mut HttpFlow) {
        for addon in self.addons.iter() {
            addon.error(flow).await;
        }
    }

    pub(crate) async fn websocket_start(&self, flow: &mut HttpFlow) {
        for addon in self.addons.iter() {
            addon.websocket_start(flow).await;
        }
    }

    pub(crate) async fn websocket_message(&self, flow: &mut HttpFlow) {
        for addon in self.addons.iter() {
            addon.websocket_message(flow).await;
        }
    }

    pub(crate) async fn websocket_end(&self, flow: &mut HttpFlow) {
        for addon in self.addons.iter() {
            addon.websocket_end(flow).await;
        }
    }

    pub(crate) async fn tcp_start(&self, flow: &mut TcpFlow) {
        for addon in self.addons.iter() {
            addon.tcp_start(flow).await;
        }
    }

    pub(crate) async fn tcp_message(&self, flow: &mut TcpFlow) {
        for addon in self.addons.iter() {
            addon.tcp_message(flow).await;
        }
    }

    pub(crate) async fn tcp_end(&self, flow: &mut TcpFlow) {
        for addon in self.addons.iter() {
            addon.tcp_end(flow).await;
        }
    }

    pub(crate) async fn tcp_error(&self, flow: &mut TcpFlow) {
        for addon in self.addons.iter() {
            addon.tcp_error(flow).await;
        }
    }
}
