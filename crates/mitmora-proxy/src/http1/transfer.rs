//! HTTP/1 bodies: reading them through their framing and writing them in it. The buffering and
//! streaming decisions are in [`crate::body`].

use std::io;

use bytes::Bytes;
use mitmora_model::Headers;
use mitmora_proto::http1::{BodyDecoder, BodyEvent, BodySize, encode_chunk, encode_last_chunk};

use super::wire::Conn;
use crate::body::{BodySink, BodySource, Piece, ReadError};
use crate::stream::BoxStream;

/// A body read from an HTTP/1 connection. The decoder belongs to the caller, so the connection
/// can be borrowed for other things between reading the start of a body and relaying the rest.
pub(crate) struct Http1Body<'a> {
    pub(crate) conn: &'a mut Conn<BoxStream>,
    pub(crate) decoder: &'a mut BodyDecoder,
    pub(crate) streaming: bool,
}

impl BodySource for Http1Body<'_> {
    async fn next_piece(&mut self) -> Result<Piece, ReadError> {
        Ok(
            match self
                .conn
                .next_body_event(self.decoder, self.streaming)
                .await?
            {
                BodyEvent::Data(data) => Piece::Data(data),
                BodyEvent::End { trailers } => Piece::End(trailers),
            },
        )
    }
}

/// A body written to an HTTP/1 connection in the framing given by `size`.
pub(crate) struct Http1Sink<'a> {
    pub(crate) conn: &'a mut Conn<BoxStream>,
    pub(crate) size: BodySize,
}

impl BodySink for Http1Sink<'_> {
    async fn send_data(&mut self, data: Bytes) -> io::Result<()> {
        write_data(self.conn, self.size, &data).await?;
        self.conn.flush().await
    }

    async fn finish(&mut self, trailers: Option<&Headers>) -> io::Result<()> {
        write_end(self.conn, self.size, trailers).await?;
        self.conn.flush().await
    }

    async fn closed(&mut self) {
        self.conn.closed().await;
    }
}

/// The length a body framed as `size` announces.
pub(crate) fn announced_length(size: BodySize) -> Option<u64> {
    match size {
        BodySize::Known(length) => Some(length),
        BodySize::Chunked | BodySize::UntilEof => None,
    }
}

/// Writes a whole body in the framing given by `size` (not flushed).
pub(crate) async fn write_body(
    conn: &mut Conn<BoxStream>,
    size: BodySize,
    body: &[u8],
    trailers: Option<&Headers>,
) -> io::Result<()> {
    write_data(conn, size, body).await?;
    write_end(conn, size, trailers).await
}

/// Writes a part of a body in the framing given by `size`.
///
/// `Known(0)` writes nothing even if there is data: responses to HEAD, 1xx, 204 and 304 never
/// carry a body, and the peer would take it for the next message. Other `Known` sizes and
/// `UntilEof` write the data as is.
async fn write_data(conn: &mut Conn<BoxStream>, size: BodySize, data: &[u8]) -> io::Result<()> {
    match size {
        BodySize::Known(0) => Ok(()),
        BodySize::Chunked => {
            let mut chunk = Vec::with_capacity(data.len() + 16);
            encode_chunk(data, &mut chunk);
            conn.write(&chunk).await
        }
        BodySize::Known(_) | BodySize::UntilEof => conn.write(data).await,
    }
}

async fn write_end(
    conn: &mut Conn<BoxStream>,
    size: BodySize,
    trailers: Option<&Headers>,
) -> io::Result<()> {
    if size != BodySize::Chunked {
        return Ok(());
    }
    let mut last = Vec::new();
    encode_last_chunk(trailers, &mut last);
    conn.write(&last).await
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;
    use crate::body::{BodyLimits, Received, receive};
    use crate::options::Options;

    fn conn_with(data: &'static [u8]) -> Conn<BoxStream> {
        let (client, mut server) = duplex(1024);
        tokio::spawn(async move { server.write_all(data).await });
        Conn::new(Box::new(client))
    }

    #[tokio::test]
    async fn chunked_bodies_are_read_with_their_trailers() {
        let mut conn = conn_with(b"5\r\nhello\r\n0\r\nX-T: 1\r\n\r\n");
        let mut decoder = BodyDecoder::new(BodySize::Chunked);
        let mut source = Http1Body {
            conn: &mut conn,
            decoder: &mut decoder,
            streaming: false,
        };
        let limits = BodyLimits::new(&Options::default());
        let Ok(Received::Complete { body, trailers }) =
            receive(&mut source, None, false, limits).await
        else {
            panic!("expected a complete body");
        };
        assert_eq!(&body[..], b"hello");
        assert!(trailers.is_some());
    }

    #[tokio::test]
    async fn streamed_bodies_keep_their_framing() {
        let mut from = conn_with(b"3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n");
        let (to, mut peer) = duplex(1024);
        let mut to: Conn<BoxStream> = Conn::new(Box::new(to));
        let mut decoder = BodyDecoder::new(BodySize::Chunked);
        let mut source = Http1Body {
            conn: &mut from,
            decoder: &mut decoder,
            streaming: true,
        };
        let mut sink = Http1Sink {
            conn: &mut to,
            size: BodySize::Chunked,
        };
        let limits = BodyLimits::new(&Options::default());
        let Ok(Received::Streaming(pending)) = receive(&mut source, None, true, limits).await
        else {
            panic!("expected streaming");
        };
        let relayed = pending.relay(&mut source, &mut sink, limits).await;
        assert!(relayed.interrupted.is_none());
        drop(to);

        let mut forwarded = Vec::new();
        peer.read_to_end(&mut forwarded).await.unwrap();
        assert_eq!(forwarded, b"3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n");
    }
}
