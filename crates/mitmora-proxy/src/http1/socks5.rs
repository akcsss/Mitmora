//! SOCKS5 mode: the handshake that tells the proxy where a connection goes.
//!
//! Behaviour ported from mitmproxy `proxy/layers/modes.py` (`Socks5Proxy`, v12.2.3, MIT).
//! After the client's greeting and `CONNECT` request the proxy connects to the destination
//! (mitmproxy's default `connection_strategy=eager`), replies, and serves the connection like a
//! `CONNECT` tunnel ([`super::tunnel`]): TLS is intercepted, HTTP becomes flows, anything else is
//! raw TCP. No flow is recorded for the handshake itself.

use bytes::Buf;
use mitmora_proto::Error;
use mitmora_proto::socks5::{
    ConnectRequest, METHOD_NO_ACCEPTABLE, METHOD_NO_AUTHENTICATION, Reply, method_selection,
    parse_connect, parse_greeting,
};

use super::{Next, Session};

impl Session {
    /// Performs the SOCKS5 handshake and serves the connection to the requested destination.
    pub(super) async fn serve_socks5(&mut self) -> Next {
        let Some(greeting) = self.read_socks(parse_greeting).await else {
            return Next::Close;
        };
        self.client.buf.advance(greeting.len);
        if !greeting.offers(METHOD_NO_AUTHENTICATION) {
            tracing::debug!("Client does not support SOCKS5 with no authentication.");
            self.send_socks(&method_selection(METHOD_NO_ACCEPTABLE))
                .await;
            return Next::Close;
        }
        if !self
            .send_socks(&method_selection(METHOD_NO_AUTHENTICATION))
            .await
        {
            return Next::Close;
        }
        let Some(ConnectRequest { host, port, len }) = self.read_socks(parse_connect).await else {
            return Next::Close;
        };
        self.client.buf.advance(len);
        let address = (host, port);
        let upstream = match self.route.tunnel(&self.context, &address).await {
            Ok(upstream) => upstream,
            Err(message) => {
                tracing::debug!(%message, "cannot open SOCKS5 connection");
                self.send_socks(&Reply::HostUnreachable.encode()).await;
                return Next::Close;
            }
        };
        if !self.send_socks(&Reply::Succeeded.encode()).await {
            return Next::Close;
        }
        self.serve_tunnel(address, upstream).await
    }

    /// Reads until `parse` finds a complete message. On a protocol error the reply it calls for
    /// is sent; `None` means the handshake is over.
    async fn read_socks<T>(&mut self, parse: fn(&[u8]) -> Result<Option<T>, Error>) -> Option<T> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            match parse(&self.client.buf) {
                Ok(Some(message)) => return Some(message),
                Ok(None) => {}
                Err(error) => {
                    tracing::debug!(client = %self.client_info.peername, %error, "SOCKS5 error");
                    if let Some(reply) = Reply::for_error(&error) {
                        self.send_socks(&reply.encode()).await;
                    }
                    return None;
                }
            }
            if !matches!(
                tokio::time::timeout_at(deadline, self.client.fill()).await,
                Ok(Ok(true))
            ) {
                if !self.client.buf.is_empty() {
                    tracing::debug!(
                        received = self.client.buf.len(),
                        "Client closed connection before completing SOCKS5 handshake"
                    );
                }
                return None;
            }
        }
    }

    /// Sends a handshake message; `false` if the client is gone.
    async fn send_socks(&mut self, message: &[u8]) -> bool {
        let sent = async {
            self.client.write(message).await?;
            self.client.flush().await
        };
        sent.await.is_ok()
    }
}
