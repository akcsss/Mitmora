//! What a bundled (Rust) plugin implements.

use std::borrow::Cow;
use std::sync::Arc;

use async_trait::async_trait;
use mitmora_filter::ContentDecoder;
use mitmora_model::{HttpFlow, TcpFlow};
use mitmora_plugin_api::HookName;
use mitmora_proxy::{Addon, ClientHelloData};

/// A plugin compiled into Mitmora, registered by the application (ADR-0010 §2).
///
/// It is described by a `plugin.json` like every other plugin; its code provides the
/// implementations the descriptor's extensions refer to by id.
pub trait BuiltinPlugin: Send + Sync {
    /// The `plugin.json` text, usually `include_str!("plugin.json")`.
    fn descriptor(&self) -> &str;

    /// The implementation of the `mitmora.flowHook` extension with this id.
    fn flow_hook(&self, _id: &str) -> Option<Arc<dyn FlowHookHandler>> {
        None
    }
}

/// The code behind a `mitmora.flowHook` extension. The host calls it only at the stages the
/// extension lists and only for flows its `match` filter selects.
#[async_trait]
pub trait FlowHookHandler: Send + Sync {
    /// An HTTP or WebSocket stage (`httpConnect`, `requestHeaders` … `websocketEnd`).
    async fn http(&self, _stage: HookName, _flow: &mut HttpFlow) {}

    /// A raw TCP stage (`tcpStart` … `tcpError`).
    async fn tcp(&self, _stage: HookName, _flow: &mut TcpFlow) {}

    /// `tlsClienthello`: may decide whether to intercept. The `match` filter sees the
    /// connection as a TCP flow, so `~src`, `~dst` and `~all` are the useful filters here.
    async fn tls_clienthello(&self, _data: &mut ClientHelloData) {}
}

/// Runs an engine [`Addon`] as a flow hook: each stage calls the addon hook of the same name.
/// Bundled features written as addons become plugins this way, with their stages and `match`
/// declared in the plugin's descriptor.
#[derive(Debug)]
pub struct AddonHandler<A>(pub A);

#[async_trait]
impl<A: Addon> FlowHookHandler for AddonHandler<A> {
    async fn http(&self, stage: HookName, flow: &mut HttpFlow) {
        let addon = &self.0;
        match stage {
            HookName::HttpConnect => addon.http_connect(flow).await,
            HookName::RequestHeaders => addon.request_headers(flow).await,
            HookName::Request => addon.request(flow).await,
            HookName::ResponseHeaders => addon.response_headers(flow).await,
            HookName::Response => addon.response(flow).await,
            HookName::Error => addon.error(flow).await,
            HookName::WebsocketStart => addon.websocket_start(flow).await,
            HookName::WebsocketMessage => addon.websocket_message(flow).await,
            HookName::WebsocketEnd => addon.websocket_end(flow).await,
            HookName::TlsClienthello
            | HookName::TcpStart
            | HookName::TcpMessage
            | HookName::TcpEnd
            | HookName::TcpError => {}
        }
    }

    async fn tcp(&self, stage: HookName, flow: &mut TcpFlow) {
        let addon = &self.0;
        match stage {
            HookName::TcpStart => addon.tcp_start(flow).await,
            HookName::TcpMessage => addon.tcp_message(flow).await,
            HookName::TcpEnd => addon.tcp_end(flow).await,
            HookName::TcpError => addon.tcp_error(flow).await,
            _ => {}
        }
    }

    async fn tls_clienthello(&self, data: &mut ClientHelloData) {
        self.0.tls_clienthello(data).await;
    }
}

/// Decodes bodies for `match` filters with the engine's codecs, up to a size limit.
#[derive(Clone, Copy, Debug)]
pub struct EncodingDecoder {
    limit: usize,
}

impl EncodingDecoder {
    /// Decodes bodies whose content is at most `limit` bytes; larger ones are searched as
    /// transferred.
    pub fn new(limit: usize) -> Self {
        Self { limit }
    }
}

impl ContentDecoder for EncodingDecoder {
    fn decode<'a>(&self, content_encoding: &str, body: &'a [u8]) -> Option<Cow<'a, [u8]>> {
        mitmora_proto::encoding::decode(body, content_encoding, self.limit)
            .ok()
            .map(Cow::Owned)
    }
}
