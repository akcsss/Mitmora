//! Relaying raw TCP connections and recording them as TCP flows (FR-PROTO-006).
//!
//! Behaviour ported from mitmproxy `proxy/layers/tcp.py` (v12.2.3, MIT): `tcp_start`, then
//! `tcp_message` for every read (an addon may change the bytes before they are forwarded),
//! and `tcp_end` once both directions are closed (a half-close is passed on).
//!
//! Where this deliberately differs from mitmproxy:
//!
//! - The two directions are relayed concurrently, so a peer that does not read while it writes
//!   cannot stall the other direction; they only take turns while hooks run.
//! - A flow keeps the first 1 MiB of content in at most 10 000 messages (everything with
//!   `store_streamed_bodies`); later messages still go through the hooks and are counted, but
//!   are not kept, so a connection that runs for hours does not grow without bound.
//! - A failing connection ends the flow with `tcp_error` and the reason (mitmproxy reports only
//!   failures to connect). A peer closing TLS without `close_notify` is a normal close.

use std::io;

use bytes::{Bytes, BytesMut};
use mitmora_model::{FlowError, TcpFlow, TcpMessage};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;

use crate::clock::now;
use crate::hooks::AddonChain;
use crate::options::Options;

const READ_CHUNK: usize = 16 * 1024;

/// Relays `client` and `server` until both directions are closed, recording `flow`.
pub(crate) async fn relay(
    addons: &AddonChain,
    options: &Options,
    client: impl AsyncRead + AsyncWrite,
    server: impl AsyncRead + AsyncWrite,
    mut flow: TcpFlow,
) {
    addons.tcp_start(&mut flow).await;
    let recording = Recording {
        addons,
        keep: options.kept_connection_content(),
        flow: Mutex::new(flow),
    };
    let (client_read, client_write) = tokio::io::split(client);
    let (server_read, server_write) = tokio::io::split(server);
    let relayed = tokio::try_join!(
        recording.pump(Side::Client, client_read, server_write),
        recording.pump(Side::Server, server_read, client_write),
    );
    let mut flow = recording.flow.into_inner();
    flow.live = false;
    match relayed {
        Ok(_) => addons.tcp_end(&mut flow).await,
        Err(msg) => {
            tracing::debug!(error = %msg, "TCP connection failed");
            flow.error = Some(FlowError {
                msg,
                timestamp: now(),
            });
            addons.tcp_error(&mut flow).await;
        }
    }
}

/// The peer bytes come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Client,
    Server,
}

impl Side {
    fn failed(self, error: &io::Error) -> String {
        match self {
            Self::Client => format!("Client connection failed: {error}"),
            Self::Server => format!("Server connection failed: {error}"),
        }
    }

    fn other(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }
}

struct Recording<'a> {
    addons: &'a AddonChain,
    /// How much content the flow keeps; `None` keeps everything.
    keep: Option<usize>,
    flow: Mutex<TcpFlow>,
}

impl Recording<'_> {
    /// Forwards what `from` sends to `to` until `from` closes, then half-closes `to`.
    async fn pump(
        &self,
        side: Side,
        mut from: impl AsyncRead + Unpin,
        mut to: impl AsyncWrite + Unpin,
    ) -> Result<(), String> {
        let mut buf = BytesMut::with_capacity(READ_CHUNK);
        loop {
            buf.clear();
            match from.read_buf(&mut buf).await {
                Ok(0) => break,
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(error) => return Err(side.failed(&error)),
            }
            // A copy of the exact size: a message sharing the read buffer would keep all of it
            // in memory for as long as the flow exists, however few bytes it has.
            let content = Bytes::copy_from_slice(&buf);
            let content = self.record(side, content).await;
            if content.is_empty() {
                continue;
            }
            let written = async {
                to.write_all(&content).await?;
                to.flush().await
            };
            written.await.map_err(|error| side.other().failed(&error))?;
        }
        // The peer may be gone already; the other direction reports that.
        let _ = to.shutdown().await;
        Ok(())
    }

    /// Adds a message to the flow, runs `tcp_message` and returns the bytes to forward.
    async fn record(&self, side: Side, content: Bytes) -> Bytes {
        let mut flow = self.flow.lock().await;
        let index = flow.messages.len();
        flow.messages.push(TcpMessage {
            from_client: side == Side::Client,
            content,
            timestamp: now(),
        });
        self.addons.tcp_message(&mut flow).await;
        // An addon could have removed the message; then nothing is forwarded.
        let content = flow
            .messages
            .get(index)
            .map(|message| message.content.clone())
            .unwrap_or_default();
        if let Some(limit) = self.keep {
            flow.messages.limit_last(index, limit);
        }
        content
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use mitmora_model::{ClientConn, ServerConn};
    use tokio::io::duplex;

    use super::*;

    fn flow() -> TcpFlow {
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        let client = ClientConn::new(address, address, 0.0);
        TcpFlow::new(client, ServerConn::new(None), 0.0)
    }

    /// Records the final flow.
    #[derive(Default)]
    struct Last(std::sync::Mutex<Option<TcpFlow>>);

    #[async_trait::async_trait]
    impl crate::Addon for Last {
        fn name(&self) -> &str {
            "last"
        }
        async fn tcp_message(&self, flow: &mut TcpFlow) {
            if let Some(message) = flow.messages.last_mut()
                && &message.content[..] == b"secret"
            {
                message.content = Bytes::from_static(b"******");
            }
        }
        async fn tcp_end(&self, flow: &mut TcpFlow) {
            *self.0.lock().unwrap() = Some(flow.clone());
        }
    }

    #[tokio::test]
    async fn both_directions_are_relayed_recorded_and_open_to_addons() {
        let (client, mut client_peer) = duplex(64);
        let (server, mut server_peer) = duplex(64);
        let last = std::sync::Arc::new(Last::default());
        let addons = AddonChain::new(vec![last.clone()]);
        let options = Options::default();
        let relaying = relay(&addons, &options, client, server, flow());
        // Moves the peers in, so the client's side closes when they are done.
        let peers = async move {
            client_peer.write_all(b"secret").await.unwrap();
            let mut forwarded = [0; 6];
            server_peer.read_exact(&mut forwarded).await.unwrap();
            assert_eq!(&forwarded, b"******");
            server_peer.write_all(b"pong").await.unwrap();
            drop(server_peer);
            let mut answer = Vec::new();
            client_peer.read_to_end(&mut answer).await.unwrap();
            assert_eq!(answer, b"pong");
        };
        tokio::join!(relaying, peers);

        let flow = last.0.lock().unwrap().take().unwrap();
        let messages: Vec<_> = flow
            .messages
            .iter()
            .map(|message| (message.from_client, &message.content[..]))
            .collect();
        assert_eq!(messages, [(true, &b"******"[..]), (false, b"pong")]);
        assert!(!flow.live && flow.error.is_none());
    }

    #[tokio::test]
    async fn content_beyond_the_limit_is_forwarded_but_only_counted() {
        let (client, mut client_peer) = duplex(64);
        let (server, mut server_peer) = duplex(64);
        let addons = AddonChain::default();
        let recording = Recording {
            addons: &addons,
            keep: Some(4),
            flow: Mutex::new(flow()),
        };
        let (client_read, _client_write) = tokio::io::split(client);
        let (_server_read, server_write) = tokio::io::split(server);
        let pumping = recording.pump(Side::Client, client_read, server_write);
        let peers = async {
            for piece in [&b"abcd"[..], b"efgh", b"ij"] {
                client_peer.write_all(piece).await.unwrap();
                let mut forwarded = vec![0; piece.len()];
                server_peer.read_exact(&mut forwarded).await.unwrap();
            }
            drop(client_peer);
        };
        let (pumped, ()) = tokio::join!(pumping, peers);
        assert!(pumped.is_ok());

        let mut flow = recording.flow.into_inner();
        assert_eq!(flow.messages.len(), 1);
        let omitted = flow.messages.omitted();
        assert_eq!((omitted.messages, omitted.bytes), (2, 6));
        let kept = flow.messages.pop().unwrap().content.try_into_mut();
        let kept = kept.expect("a message does not share the read buffer");
        assert_eq!((kept.len(), kept.capacity()), (4, 4));
    }
}
