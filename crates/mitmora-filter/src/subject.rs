//! The flow a filter is evaluated against, with the derived values the filters need.
//!
//! Decoded bodies and serialized header blocks are computed at most once per evaluation and
//! only when a filter asks, so `~b a | ~b b` decodes each body once, and `~d x & ~b y` never
//! decodes a body of another domain. (mitmproxy decodes again for every `~b`.)

use std::borrow::Cow;
use std::cell::OnceCell;
use std::net::SocketAddr;

use mitmora_model::{Body, Headers, HttpFlow, TcpFlow};

use crate::FlowRef;

/// Undoes `Content-Encoding` so body filters see the content, like mitmproxy's
/// `get_content(strict=False)`. Implemented by the layers that own the codecs.
pub trait ContentDecoder {
    /// The decoded `body`, or `None` to search it as it is (unknown coding, corrupt data,
    /// over a size limit).
    fn decode<'a>(&self, content_encoding: &str, body: &'a [u8]) -> Option<Cow<'a, [u8]>>;

    /// Decodes `body` using full HTTP `headers` (both `Content-Encoding` and optional
    /// plugin `mitmora.bodyCodec` decoders).
    ///
    /// By default this forwards non-identity `Content-Encoding` values to [`Self::decode`].
    fn decode_body<'a>(&self, headers: &Headers, body: &'a [u8]) -> Option<Cow<'a, [u8]>> {
        let coding = headers.get_str("content-encoding").map(str::trim)?;
        if coding.is_empty() || coding.eq_ignore_ascii_case("identity") {
            return None;
        }
        self.decode(coding, body)
    }

    /// The bytes of a body kept outside memory ([`Body::Spilled`]), or `None` when they
    /// cannot be loaded. This crate does no IO; a decoder with access to the store loads
    /// them, so `~b` also searches spilled bodies.
    fn load(&self, _body: &Body) -> Option<Vec<u8>> {
        None
    }

    /// Evaluates a plugin-provided `mitmora.filterPredicate` (`~ext name` or `~ext name:arg`).
    fn eval_extension(&self, _name: &str, _arg: Option<&str>, _flow: FlowRef<'_>) -> bool {
        false
    }
}

/// Searches bodies as they were transferred.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoDecoding;

impl ContentDecoder for NoDecoding {
    fn decode<'a>(&self, _content_encoding: &str, _body: &'a [u8]) -> Option<Cow<'a, [u8]>> {
        None
    }
}

/// The request or the response of an HTTP flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Side {
    Request,
    Response,
}

pub(crate) struct Subject<'a> {
    flow: FlowRef<'a>,
    decoder: &'a dyn ContentDecoder,
    content: [OnceCell<Option<Cow<'a, [u8]>>>; 2],
    header_blocks: [OnceCell<Option<Vec<u8>>>; 2],
}

impl<'a> Subject<'a> {
    pub(crate) fn new(flow: FlowRef<'a>, decoder: &'a dyn ContentDecoder) -> Self {
        Self {
            flow,
            decoder,
            content: Default::default(),
            header_blocks: Default::default(),
        }
    }

    pub(crate) fn http(&self) -> Option<&'a HttpFlow> {
        match self.flow {
            FlowRef::Http(flow) => Some(flow),
            FlowRef::Tcp(_) | FlowRef::Udp(_) | FlowRef::Dns(_) => None,
        }
    }

    pub(crate) fn tcp(&self) -> Option<&'a TcpFlow> {
        match self.flow {
            FlowRef::Tcp(flow) | FlowRef::Udp(flow) | FlowRef::Dns(flow) => Some(flow),
            FlowRef::Http(_) => None,
        }
    }

    pub(crate) fn flow_kind(&self) -> FlowRef<'_> {
        self.flow
    }

    pub(crate) fn eval_extension(&self, name: &str, arg: Option<&str>) -> bool {
        self.decoder.eval_extension(name, arg, self.flow)
    }

    pub(crate) fn error(&self) -> bool {
        match self.flow {
            FlowRef::Http(flow) => flow.error.is_some(),
            FlowRef::Tcp(flow) | FlowRef::Udp(flow) | FlowRef::Dns(flow) => flow.error.is_some(),
        }
    }

    pub(crate) fn marked(&self) -> &'a str {
        match self.flow {
            FlowRef::Http(flow) => &flow.marked,
            FlowRef::Tcp(flow) | FlowRef::Udp(flow) | FlowRef::Dns(flow) => &flow.marked,
        }
    }

    pub(crate) fn comment(&self) -> &'a str {
        match self.flow {
            FlowRef::Http(flow) => &flow.comment,
            FlowRef::Tcp(flow) | FlowRef::Udp(flow) | FlowRef::Dns(flow) => &flow.comment,
        }
    }

    /// The client address as `ip:port`, IPv6 without brackets as mitmproxy prints it.
    pub(crate) fn source(&self) -> String {
        let peer: SocketAddr = match self.flow {
            FlowRef::Http(flow) => flow.client_conn.peername,
            FlowRef::Tcp(flow) | FlowRef::Udp(flow) | FlowRef::Dns(flow) => {
                flow.client_conn.peername
            }
        };
        format!("{}:{}", peer.ip(), peer.port())
    }

    /// The client process, known for flows from local process capture.
    pub(crate) fn process(&self) -> Option<&'a mitmora_model::ProcessInfo> {
        match self.flow {
            FlowRef::Http(flow) => flow.client_conn.process.as_ref(),
            FlowRef::Tcp(flow) | FlowRef::Udp(flow) | FlowRef::Dns(flow) => {
                flow.client_conn.process.as_ref()
            }
        }
    }

    /// The server address as `host:port`, if known.
    pub(crate) fn destination(&self) -> Option<String> {
        let address = match self.flow {
            FlowRef::Http(flow) => flow.server_conn.address.as_ref(),
            FlowRef::Tcp(flow) | FlowRef::Udp(flow) | FlowRef::Dns(flow) => {
                flow.server_conn.address.as_ref()
            }
        };
        address.map(|(host, port)| format!("{host}:{port}"))
    }

    pub(crate) fn headers(&self, side: Side) -> Option<&'a Headers> {
        let flow = self.http()?;
        match side {
            Side::Request => Some(&flow.request.headers),
            Side::Response => flow.response.as_ref().map(|response| &response.headers),
        }
    }

    /// The headers of one side as `name: value\r\n` lines.
    pub(crate) fn header_block(&self, side: Side) -> Option<&[u8]> {
        self.header_blocks[side as usize]
            .get_or_init(|| {
                self.headers(side).map(|headers| {
                    let mut block = Vec::new();
                    headers.encode(&mut block);
                    block
                })
            })
            .as_deref()
    }

    /// The decoded body of one side.
    pub(crate) fn content(&self, side: Side) -> Option<&[u8]> {
        self.content[side as usize]
            .get_or_init(|| {
                let flow = self.http()?;
                let (headers, body) = match side {
                    Side::Request => (&flow.request.headers, &flow.request.body),
                    Side::Response => {
                        let response = flow.response.as_ref()?;
                        (&response.headers, &response.body)
                    }
                };
                Some(self.decode(headers, body))
            })
            .as_deref()
    }

    fn decode(&self, headers: &Headers, body: &'a Body) -> Cow<'a, [u8]> {
        if body.spilled_path().is_some() {
            let Some(raw) = self.decoder.load(body) else {
                return Cow::Borrowed(&[]);
            };
            return match self.decoder.decode_body(headers, &raw) {
                Some(decoded) => Cow::Owned(decoded.into_owned()),
                None => Cow::Owned(raw),
            };
        }
        let raw = body.as_bytes();
        self.decoder
            .decode_body(headers, raw)
            .unwrap_or(Cow::Borrowed(raw))
    }

    /// WebSocket or TCP messages: whether each came from the client, and its content.
    pub(crate) fn messages(&self) -> impl Iterator<Item = (bool, &'a [u8])> + 'a {
        let websocket = self.http().and_then(|flow| flow.websocket.as_ref());
        let websocket = websocket.into_iter().flat_map(|websocket| {
            let messages = websocket.messages.iter();
            messages.map(|message| (message.from_client, &message.content[..]))
        });
        let tcp = self.tcp().into_iter().flat_map(|flow| {
            let messages = flow.messages.iter();
            messages.map(|message| (message.from_client, &message.content[..]))
        });
        websocket.chain(tcp)
    }
}
