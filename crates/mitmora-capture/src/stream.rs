use std::future::Future as _;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use mitmproxy::messages::{ConnectionId, TransportCommand};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};

/// An accepted transport from the userspace network stack.
pub struct CapturedStream {
    id: ConnectionId,
    commands: mpsc::UnboundedSender<TransportCommand>,
    read: Option<oneshot::Receiver<Vec<u8>>>,
    drain: Option<oneshot::Receiver<()>>,
    pending: io::Cursor<Vec<u8>>,
    write_closed: bool,
}

impl CapturedStream {
    pub(crate) fn new(id: ConnectionId, commands: mpsc::UnboundedSender<TransportCommand>) -> Self {
        Self {
            id,
            commands,
            read: None,
            drain: None,
            pending: io::Cursor::default(),
            write_closed: false,
        }
    }

    /// Whether this is a TCP byte stream. UDP callers must use the datagram APIs.
    pub fn is_tcp(&self) -> bool {
        self.id.is_tcp()
    }

    /// Receives one UDP datagram, or `None` when the source has closed.
    pub async fn recv_packet(&mut self) -> Option<Vec<u8>> {
        std::future::poll_fn(|cx| self.poll_data(cx, 65535)).await
    }

    /// Sends one UDP datagram.
    pub fn send_packet(&self, data: Vec<u8>) -> io::Result<()> {
        self.command(TransportCommand::WriteData(self.id, data))
    }

    fn command(&self, command: TransportCommand) -> io::Result<()> {
        self.commands
            .send(command)
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    fn poll_data(&mut self, cx: &mut Context<'_>, size: u32) -> Poll<Option<Vec<u8>>> {
        if self.read.is_none() {
            let (tx, rx) = oneshot::channel();
            if self
                .command(TransportCommand::ReadData(self.id, size, tx))
                .is_err()
            {
                return Poll::Ready(None);
            }
            self.read = Some(rx);
        }
        let Some(read) = &mut self.read else {
            return Poll::Ready(None);
        };
        let result = ready!(Pin::new(read).poll(cx));
        self.read = None;
        Poll::Ready(result.ok())
    }
}

impl AsyncRead for CapturedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        use std::io::BufRead as _;

        let size = out.remaining().min(65535);
        if size == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.pending.fill_buf()?.is_empty() {
            let Some(data) = ready!(self.poll_data(cx, size as u32)) else {
                return Poll::Ready(Ok(()));
            };
            self.pending = io::Cursor::new(data);
        }
        let data = self.pending.fill_buf()?;
        let len = data.len().min(size);
        out.put_slice(&data[..len]);
        self.pending.consume(len);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for CapturedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if self.drain.is_some() {
            ready!(self.as_mut().poll_flush(cx))?;
        }
        let len = data.len().min(65535);
        if len != 0 {
            self.command(TransportCommand::WriteData(self.id, data[..len].to_vec()))?;
            self.start_drain()?;
        }
        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(drain) = &mut self.drain else {
            return Poll::Ready(Ok(()));
        };
        let result = ready!(Pin::new(drain).poll(cx));
        self.drain = None;
        Poll::Ready(result.map_err(|_| io::ErrorKind::BrokenPipe.into()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        if !self.write_closed {
            self.command(TransportCommand::CloseConnection(self.id, true))?;
            self.write_closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl CapturedStream {
    fn start_drain(&mut self) -> io::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.command(TransportCommand::DrainWriter(self.id, tx))?;
        self.drain = Some(rx);
        Ok(())
    }
}

impl Drop for CapturedStream {
    fn drop(&mut self) {
        let _ = self
            .commands
            .send(TransportCommand::CloseConnection(self.id, false));
    }
}
