//! Ending the connections of a server that stops.
//!
//! Connections are not aborted. The stream to the client fails instead ([`Closable`]), so every
//! protocol layer ends the way it does when the client leaves and every flow gets its final
//! hook. A flow that does not wait for its client (held by interception, inside a slow hook) is
//! given up after [`GRACE`], also through its final hook.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::task::JoinSet;

/// What flows cut off by a stopping server report.
pub(crate) const STOPPED: &str = "Proxy stopped.";

/// How long a flow may take to notice that its client stream is gone.
const GRACE: Duration = Duration::from_millis(500);
/// How long connections may take to end before they are aborted.
const TIMEOUT: Duration = Duration::from_secs(5);

/// Ends the connections that hold the matching [`Closing`], when closed or dropped.
#[derive(Debug)]
pub struct Closer(watch::Sender<bool>);

/// Tells a connection when to end; see [`Proxy::serve_captured`](crate::Proxy::serve_captured).
#[derive(Debug, Clone)]
pub struct Closing(watch::Receiver<bool>);

/// A signal for ending a group of connections.
pub fn closing() -> (Closer, Closing) {
    let (closer, closing) = watch::channel(false);
    (Closer(closer), Closing(closing))
}

impl Closer {
    /// Ends the connections; they still run the final hooks of their flows.
    pub fn close(&self) {
        self.0.send_replace(true);
    }
}

impl Closing {
    /// Resolves once the connections are to end.
    pub async fn requested(&self) {
        // An error means that the closer is gone, which ends the connections as well.
        let _ = self.0.clone().wait_for(|closing| *closing).await;
    }

    /// Waits until the connections are to end and have done so. Aborts those that take too long.
    pub async fn join(&self, mut connections: JoinSet<()>) {
        self.requested().await;
        let ended = async { while connections.join_next().await.is_some() {} };
        if tokio::time::timeout(TIMEOUT, ended).await.is_err() {
            tracing::warn!(
                left = connections.len(),
                "aborting connections that do not end"
            );
            connections.shutdown().await;
        }
    }

    pub(crate) fn is_requested(&self) -> bool {
        *self.0.borrow() || self.0.has_changed().is_err()
    }

    /// Resolves once a flow had its chance to end by itself.
    pub(crate) async fn overdue(&self) {
        self.requested().await;
        tokio::time::sleep(GRACE).await;
    }
}

/// A stream that fails once its connection is to end.
pub(crate) struct Closable<S> {
    inner: S,
    requested: Pin<Box<dyn Future<Output = ()> + Send>>,
    closed: bool,
}

impl<S> Closable<S> {
    pub(crate) fn new(inner: S, closing: Closing) -> Self {
        Self {
            inner,
            requested: Box::pin(async move { closing.requested().await }),
            closed: false,
        }
    }

    fn check(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        self.closed = self.closed || self.requested.as_mut().poll(cx).is_ready();
        match self.closed {
            true => Err(io::Error::new(io::ErrorKind::ConnectionAborted, STOPPED)),
            false => Ok(()),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Closable<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.check(cx)?;
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Closable<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check(cx)?;
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check(cx)?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    /// Still possible after the end, so the peer sees an orderly close.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    #[tokio::test]
    async fn a_waiting_stream_fails_when_the_server_closes() {
        let (closer, closing) = closing();
        let (stream, mut peer) = duplex(64);
        let mut stream = Closable::new(stream, closing.clone());
        peer.write_all(b"hi").await.unwrap();
        let mut buf = [0; 2];
        stream.read_exact(&mut buf).await.unwrap();
        assert!(!closing.is_requested());

        let (read, ()) = tokio::join!(stream.read(&mut buf), async { closer.close() });
        let error = read.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(error.to_string(), STOPPED);
        assert!(stream.write_all(b"x").await.is_err());
        assert!(closing.is_requested());
    }

    #[tokio::test]
    async fn dropping_the_closer_ends_the_connections_too() {
        let (closer, closing) = closing();
        drop(closer);
        closing.requested().await;
        assert!(closing.is_requested());
    }
}
