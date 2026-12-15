//! Buffered reading of HTTP/1 messages from an async stream, using the sans-IO codecs.

use std::io;

use bytes::{Bytes, BytesMut};
use mitmora_proto::http1::{BodyDecoder, BodyEvent, DEFAULT_MAX_HEAD_SIZE, HeadScan, scan_head};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::body::ReadError;
use crate::stream::{BoxStream, Prefixed};

const READ_CHUNK: usize = 16 * 1024;
const STREAM_READ_CHUNK: usize = 256 * 1024;

/// A stream plus the bytes read from it but not consumed yet.
#[derive(Debug)]
pub(crate) struct Conn<S> {
    pub(crate) stream: S,
    pub(crate) buf: BytesMut,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Conn<S> {
    pub(crate) fn new(stream: S) -> Self {
        Self {
            stream,
            buf: BytesMut::new(),
        }
    }

    /// The stream and the bytes read from it but not consumed.
    pub(crate) fn into_parts(self) -> (S, Bytes) {
        (self.stream, self.buf.freeze())
    }

    /// Reads more bytes into the buffer; `false` on end of stream.
    pub(crate) async fn fill(&mut self) -> io::Result<bool> {
        self.fill_with(READ_CHUNK).await
    }

    async fn fill_with(&mut self, minimum: usize) -> io::Result<bool> {
        self.buf.reserve(minimum);
        Ok(self.stream.read_buf(&mut self.buf).await? > 0)
    }

    /// Reads the next message head (start line, headers, empty line).
    ///
    /// Returns `None` if the peer closed the connection between messages.
    pub(crate) async fn read_head(&mut self) -> Result<Option<Bytes>, ReadError> {
        loop {
            if let HeadScan::Complete { start, end } = scan_head(&self.buf, DEFAULT_MAX_HEAD_SIZE)?
            {
                return Ok(Some(self.buf.split_to(end).freeze().slice(start..)));
            }
            if !self.fill().await? {
                let only_newlines = self.buf.iter().all(|b| matches!(b, b'\r' | b'\n'));
                return if only_newlines {
                    Ok(None)
                } else {
                    Err(ReadError::Closed)
                };
            }
        }
    }

    /// Reads the next piece of a body. Must not be called again after [`BodyEvent::End`].
    pub(crate) async fn next_body_event(
        &mut self,
        decoder: &mut BodyDecoder,
        streaming: bool,
    ) -> Result<BodyEvent, ReadError> {
        loop {
            if let Some(event) = decoder.decode(&mut self.buf)? {
                return Ok(event);
            }
            let chunk = if streaming {
                STREAM_READ_CHUNK
            } else {
                READ_CHUNK
            };
            if !self.fill_with(chunk).await? {
                return decoder.finish_eof()?.ok_or(ReadError::Closed);
            }
        }
    }

    /// Writes all of `data` (not flushed).
    pub(crate) async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        self.stream.write_all(data).await
    }

    /// Flushes buffered writes.
    pub(crate) async fn flush(&mut self) -> io::Result<()> {
        self.stream.flush().await
    }
}

impl Conn<BoxStream> {
    /// Takes the stream out, with the unread bytes in front of it, e.g. to wrap it in TLS.
    /// The connection is left closed until a new stream is put in.
    pub(crate) fn take(&mut self) -> Prefixed<BoxStream> {
        let stream = std::mem::replace(&mut self.stream, Box::new(tokio::io::empty()));
        Prefixed::new(self.buf.split().freeze(), stream)
    }
}

#[cfg(test)]
mod tests {
    use mitmora_proto::http1::BodySize;

    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn reads_head_then_body_across_partial_writes() {
        let (client, mut server) = duplex(64);
        let writer = tokio::spawn(async move {
            for part in [
                &b"POST / HTTP/1.1\r\nContent-"[..],
                b"Length: 3\r\n\r\nab",
                b"c",
            ] {
                server.write_all(part).await.unwrap();
            }
            server
        });
        let mut conn = Conn::new(client);
        let head = conn.read_head().await.unwrap().unwrap();
        assert!(head.ends_with(b"Length: 3\r\n\r\n"));
        let mut decoder = BodyDecoder::new(BodySize::Known(3));
        let mut body = Vec::new();
        while let BodyEvent::Data(data) = conn.next_body_event(&mut decoder, false).await.unwrap() {
            body.extend_from_slice(&data);
        }
        assert_eq!(body, b"abc");
        drop(writer.await.unwrap());
        assert!(conn.read_head().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn eof_inside_head_is_an_error() {
        let (client, mut server) = duplex(64);
        server.write_all(b"GET / HT").await.unwrap();
        drop(server);
        assert!(matches!(
            Conn::new(client).read_head().await,
            Err(ReadError::Closed)
        ));
    }
}
