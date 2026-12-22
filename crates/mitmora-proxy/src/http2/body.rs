//! HTTP/2 stream bodies as [`BodySource`] and [`BodySink`], with flow control: received data
//! opens the window again once it is handed on, and data is only sent as the peer's window
//! allows, so a slow side holds up the other instead of filling memory.

use std::future::poll_fn;
use std::io;

use bytes::Bytes;
use h2::{RecvStream, SendStream};
use mitmora_model::Headers;
use mitmora_proto::http2::{headers_from_h2, headers_to_h2};

use crate::body::{BodySink, BodySource, Piece, ReadError};

/// The body of a received HTTP/2 message.
pub(crate) struct H2Body {
    stream: RecvStream,
    data_done: bool,
}

impl H2Body {
    pub(crate) fn new(stream: RecvStream) -> Self {
        Self {
            stream,
            data_done: false,
        }
    }
}

impl BodySource for H2Body {
    async fn next_piece(&mut self) -> Result<Piece, ReadError> {
        if !self.data_done {
            match self.stream.data().await {
                Some(Ok(data)) => {
                    // Fails only if the stream is gone, which the next read reports.
                    let _ = self.stream.flow_control().release_capacity(data.len());
                    return Ok(Piece::Data(data));
                }
                Some(Err(error)) => return Err(ReadError::Io(stream_error(error))),
                None => self.data_done = true,
            }
        }
        let trailers = self.stream.trailers().await.map_err(stream_error)?;
        Ok(Piece::End(trailers.as_ref().map(headers_from_h2)))
    }
}

/// The body of an HTTP/2 message being sent.
pub(crate) struct H2Sink {
    stream: SendStream<Bytes>,
}

impl H2Sink {
    pub(crate) fn new(stream: SendStream<Bytes>) -> Self {
        Self { stream }
    }
}

impl BodySink for H2Sink {
    async fn send_data(&mut self, mut data: Bytes) -> io::Result<()> {
        while !data.is_empty() {
            self.stream.reserve_capacity(data.len());
            let granted = poll_fn(|cx| self.stream.poll_capacity(cx))
                .await
                .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?
                .map_err(stream_error)?;
            let piece = data.split_to(granted.min(data.len()));
            self.stream.send_data(piece, false).map_err(stream_error)?;
        }
        Ok(())
    }

    async fn finish(&mut self, trailers: Option<&Headers>) -> io::Result<()> {
        let sent = match trailers {
            Some(trailers) => {
                let trailers = headers_to_h2(trailers)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                self.stream.send_trailers(trailers)
            }
            None => self.stream.send_data(Bytes::new(), true),
        };
        sent.map_err(stream_error)
    }

    async fn closed(&mut self) {
        // Either the peer reset the stream or its connection failed.
        let _ = poll_fn(|cx| self.stream.poll_reset(cx)).await;
    }
}

/// An HTTP/2 stream or connection error as an I/O error.
pub(crate) fn stream_error(error: h2::Error) -> io::Error {
    if error.is_io() {
        return error
            .into_io()
            .unwrap_or_else(|| io::Error::other("HTTP/2 connection failed"));
    }
    io::Error::other(error)
}
