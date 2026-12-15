//! Moving message bodies from one peer to the other, whatever the protocol: buffered whole, or
//! streamed once they are larger than `stream_large_bodies` (FR-PROTO-008).
//!
//! Behaviour ported from mitmproxy `proxy/layers/http/__init__.py` (`check_body_size`, v12.2.3,
//! MIT): the decision is made from the announced length before reading, or as soon as the bytes
//! read so far exceed the threshold. `body_size_limit` is checked first and applies only to what
//! is buffered. A streamed body is forwarded piece by piece; the flow keeps its first bytes (all
//! of it with `store_streamed_bodies`).
//!
//! Protocols plug in through [`BodySource`] (HTTP/1 framing, an HTTP/2 stream) and
//! [`BodySink`].

use std::io;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use mitmora_model::{Body, Headers};

use crate::hooks::AddonChain;
use crate::options::Options;
use mitmora_model::HttpFlow;
use tokio::time::Instant;

/// How much of a streamed body the flow keeps unless `store_streamed_bodies` is set.
const STREAMED_PREFIX: usize = 64 * 1024;
const PREVIEW_INTERVAL: Duration = Duration::from_millis(50);

/// Publishes the finite preview of a response whose records are useful while it is open.
pub(crate) struct LiveResponse<'a> {
    flow: HttpFlow,
    addons: &'a AddonChain,
}

impl<'a> LiveResponse<'a> {
    pub(crate) fn new(flow: &HttpFlow, addons: &'a AddonChain) -> Option<Self> {
        let media = flow
            .response
            .as_ref()?
            .headers
            .get_str("content-type")?
            .split(';')
            .next()?
            .trim();
        [
            "text/event-stream",
            "application/x-ndjson",
            "application/ndjson",
            "application/jsonl",
        ]
        .iter()
        .any(|kind| media.eq_ignore_ascii_case(kind))
        .then(|| Self {
            flow: flow.clone(),
            addons,
        })
    }

    fn publish(&self, kept: &Kept) {
        let prefix = Bytes::copy_from_slice(&kept.bytes[..kept.bytes.len().min(STREAMED_PREFIX)]);
        let body = if prefix.len() as u64 == kept.size {
            Body::from(prefix)
        } else {
            Body::Truncated {
                prefix,
                size: kept.size,
            }
        };
        self.addons.response_body_progress(&self.flow, body);
    }
}
/// Replay has no downstream stream, so it must bound the response it retains.
const DEFAULT_REPLAY_BODY_LIMIT: u64 = 64 * 1024 * 1024;

/// Why reading a message failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ReadError {
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("{0}")]
    Protocol(#[from] mitmora_proto::Error),
    #[error("connection closed in the middle of a message")]
    Closed,
    #[error("body exceeds the body_size_limit option")]
    TooLarge,
}

struct PreviewProgress<'a, 'b> {
    target: &'a LiveResponse<'b>,
    published: usize,
    next: Instant,
}

impl PreviewProgress<'_, '_> {
    async fn observe<F: Future>(&mut self, kept: &Kept, transfer: F) -> F::Output {
        let size = kept.bytes.len().min(STREAMED_PREFIX);
        if size == self.published {
            return transfer.await;
        }
        if Instant::now() >= self.next {
            self.publish(kept, size);
            return transfer.await;
        }
        tokio::pin!(transfer);
        tokio::select! {
            result = &mut transfer => result,
            () = tokio::time::sleep_until(self.next) => {
                self.publish(kept, size);
                transfer.await
            }
        }
    }

    fn publish(&mut self, kept: &Kept, size: usize) {
        self.target.publish(kept);
        self.published = size;
        self.next = Instant::now() + PREVIEW_INTERVAL;
    }
}

/// The next part of a body.
#[derive(Debug)]
pub(crate) enum Piece {
    Data(Bytes),
    /// The body is complete; trailers if the peer sent any.
    End(Option<Headers>),
}

/// A body arriving from a peer. Must not be read again after [`Piece::End`].
pub(crate) trait BodySource {
    async fn next_piece(&mut self) -> Result<Piece, ReadError>;
}

/// A body going to a peer, in the framing its head announced.
pub(crate) trait BodySink {
    /// Sends `data` on its way (flushed: a streamed piece must not wait for the next one).
    async fn send_data(&mut self, data: Bytes) -> io::Result<()>;
    /// Ends the body.
    async fn finish(&mut self, trailers: Option<&Headers>) -> io::Result<()>;
}

/// Size limits for bodies, from the options.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BodyLimits {
    /// Stream bodies larger than this (`stream_large_bodies`).
    stream_above: Option<u64>,
    /// Refuse buffered bodies larger than this (`body_size_limit`).
    max: Option<u64>,
    /// How many bytes of a streamed body to keep; `None` keeps everything.
    keep_streamed: Option<usize>,
}

impl BodyLimits {
    pub(crate) fn new(options: &Options) -> Self {
        Self {
            stream_above: options.stream_large_bodies,
            max: options.body_size_limit,
            keep_streamed: (!options.store_streamed_bodies).then_some(STREAMED_PREFIX),
        }
    }

    /// Like [`BodyLimits::new`] but never streaming, for bodies nobody waits for (replay).
    pub(crate) fn buffered(options: &Options) -> Self {
        Self {
            stream_above: None,
            max: options.body_size_limit.or(Some(DEFAULT_REPLAY_BODY_LIMIT)),
            ..Self::new(options)
        }
    }
}

/// A body read from a peer.
pub(crate) enum Received {
    /// The whole body.
    Complete {
        body: Bytes,
        trailers: Option<Headers>,
    },
    /// The body is to be streamed; the rest of it is still to be read from the source.
    Streaming(PendingBody),
}

/// The part of a body still to be relayed.
pub(crate) struct PendingBody {
    /// Bytes read before the decision to stream.
    read: Bytes,
}

/// A relayed body, as the flow records it.
pub(crate) struct Relayed {
    pub(crate) body: Body,
    pub(crate) trailers: Option<Headers>,
}

/// Why relaying a body failed.
pub(crate) enum RelayError {
    /// Reading from the sending side failed.
    Read(ReadError),
    /// Writing to the receiving side failed.
    Write(io::Error),
}

/// Reads a body of `length` (if announced), buffering it unless `stream` is set or it is larger
/// than the streaming threshold.
pub(crate) async fn receive(
    source: &mut impl BodySource,
    length: Option<u64>,
    stream: bool,
    limits: BodyLimits,
) -> Result<Received, ReadError> {
    let exceeds = |limit: Option<u64>, length: u64| limit.is_some_and(|limit| length > limit);
    if length.is_some_and(|length| exceeds(limits.max, length)) {
        return Err(ReadError::TooLarge);
    }
    let known_large = length.is_some_and(|length| exceeds(limits.stream_above, length));
    if stream || known_large {
        return Ok(Received::Streaming(PendingBody { read: Bytes::new() }));
    }
    let mut body = BytesMut::new();
    loop {
        match source.next_piece().await? {
            Piece::Data(data) => {
                body.extend_from_slice(&data);
                let length = body.len() as u64;
                if exceeds(limits.max, length) {
                    return Err(ReadError::TooLarge);
                }
                if exceeds(limits.stream_above, length) {
                    let read = body.freeze();
                    return Ok(Received::Streaming(PendingBody { read }));
                }
            }
            Piece::End(trailers) => {
                return Ok(Received::Complete {
                    body: body.freeze(),
                    trailers,
                });
            }
        }
    }
}

impl PendingBody {
    /// Forwards the rest of the body from `source` to `sink`.
    ///
    /// Writing a piece and reading the next one run concurrently, so a slow write does not
    /// leave the sending side idle (one piece in flight, which bounds memory).
    pub(crate) async fn relay(
        self,
        source: &mut impl BodySource,
        sink: &mut impl BodySink,
        limits: BodyLimits,
    ) -> Result<Relayed, RelayError> {
        self.relay_response(source, sink, limits, None).await
    }

    pub(crate) async fn relay_response(
        self,
        source: &mut impl BodySource,
        sink: &mut impl BodySink,
        limits: BodyLimits,
        preview: Option<&LiveResponse<'_>>,
    ) -> Result<Relayed, RelayError> {
        let mut kept = Kept::new(limits.keep_streamed);
        let mut preview = preview.map(|target| PreviewProgress {
            target,
            published: 0,
            next: Instant::now(),
        });
        let mut piece = self.read;
        let trailers = loop {
            let next = if piece.is_empty() {
                source.next_piece().await.map_err(RelayError::Read)?
            } else {
                kept.push(&piece);
                // Either side failing ends the transfer at once instead of waiting for the
                // other side, which may never complete.
                let transfer = async {
                    tokio::try_join!(
                        async { sink.send_data(piece).await.map_err(RelayError::Write) },
                        async { source.next_piece().await.map_err(RelayError::Read) },
                    )
                };
                let ((), next) = match &mut preview {
                    Some(preview) => preview.observe(&kept, transfer).await,
                    None => transfer.await,
                }?;
                next
            };
            match next {
                Piece::Data(data) => piece = data,
                Piece::End(trailers) => break trailers,
            }
        };
        sink.finish(trailers.as_ref())
            .await
            .map_err(RelayError::Write)?;
        Ok(Relayed {
            body: kept.into_body(),
            trailers,
        })
    }
}

/// The beginning of a streamed body, up to a limit.
struct Kept {
    bytes: BytesMut,
    limit: Option<usize>,
    size: u64,
}

impl Kept {
    fn new(limit: Option<usize>) -> Self {
        Self {
            bytes: BytesMut::new(),
            limit,
            size: 0,
        }
    }

    fn push(&mut self, data: &[u8]) {
        self.size += data.len() as u64;
        let room = self
            .limit
            .map_or(data.len(), |limit| limit.saturating_sub(self.bytes.len()));
        self.bytes.extend_from_slice(&data[..room.min(data.len())]);
    }

    fn into_body(self) -> Body {
        let prefix = self.bytes.freeze();
        if prefix.len() as u64 == self.size {
            Body::from(prefix)
        } else {
            Body::Truncated {
                prefix,
                size: self.size,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;

    /// A body given as pieces.
    struct Pieces(VecDeque<Piece>);

    impl Pieces {
        fn new(data: &[&'static [u8]]) -> Self {
            let mut pieces: VecDeque<_> = data
                .iter()
                .map(|piece| Piece::Data(Bytes::from_static(piece)))
                .collect();
            pieces.push_back(Piece::End(None));
            Self(pieces)
        }
    }

    impl BodySource for Pieces {
        async fn next_piece(&mut self) -> Result<Piece, ReadError> {
            self.0.pop_front().ok_or(ReadError::Closed)
        }
    }

    #[derive(Default)]
    struct Collected {
        data: Vec<Bytes>,
        finished: bool,
    }

    impl BodySink for Collected {
        async fn send_data(&mut self, data: Bytes) -> io::Result<()> {
            self.data.push(data);
            Ok(())
        }
        async fn finish(&mut self, _trailers: Option<&Headers>) -> io::Result<()> {
            self.finished = true;
            Ok(())
        }
    }

    fn limits(stream_above: Option<u64>, max: Option<u64>) -> BodyLimits {
        BodyLimits {
            stream_above,
            max,
            keep_streamed: Some(4),
        }
    }

    #[tokio::test]
    async fn small_bodies_are_buffered() {
        let mut source = Pieces::new(&[b"hel", b"lo"]);
        let received = receive(&mut source, None, false, limits(Some(10), None)).await;
        let Ok(Received::Complete { body, .. }) = received else {
            panic!("expected a complete body");
        };
        assert_eq!(&body[..], b"hello");
    }

    #[tokio::test]
    async fn body_size_limit_is_enforced_before_streaming() {
        let mut source = Pieces::new(&[b"hello"]);
        let read = receive(&mut source, None, false, limits(None, Some(4))).await;
        assert!(matches!(read, Err(ReadError::TooLarge)));
        let announced = receive(&mut source, Some(10), true, limits(Some(1), Some(4))).await;
        assert!(matches!(announced, Err(ReadError::TooLarge)));
    }

    #[tokio::test]
    async fn bodies_above_the_threshold_are_relayed_piece_by_piece() {
        let mut source = Pieces::new(&[b"abc", b"def"]);
        let limits = limits(Some(2), None);
        let Ok(Received::Streaming(pending)) = receive(&mut source, None, false, limits).await
        else {
            panic!("expected streaming");
        };
        let mut sink = Collected::default();
        let relayed = pending
            .relay(&mut source, &mut sink, limits)
            .await
            .ok()
            .unwrap();
        assert_eq!(sink.data, ["abc", "def"]);
        assert!(sink.finished);
        let prefix = Bytes::from_static(b"abcd");
        assert_eq!(relayed.body, Body::Truncated { prefix, size: 6 });
    }

    #[tokio::test]
    async fn announced_large_bodies_stream_without_reading() {
        let mut source = Pieces::new(&[b"0123456789"]);
        let received = receive(&mut source, Some(10), false, limits(Some(5), None)).await;
        assert!(matches!(received, Ok(Received::Streaming(_))));
        assert_eq!(source.0.len(), 2, "nothing was read");
    }

    /// A source whose next piece never arrives, like a client that stopped sending.
    struct Stalled;

    impl BodySource for Stalled {
        async fn next_piece(&mut self) -> Result<Piece, ReadError> {
            std::future::pending().await
        }
    }

    /// A sink whose peer went away.
    struct Broken;

    impl BodySink for Broken {
        async fn send_data(&mut self, _data: Bytes) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        async fn finish(&mut self, _trailers: Option<&Headers>) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    /// A sink that never accepts data.
    struct Blocked;

    impl BodySink for Blocked {
        async fn send_data(&mut self, _data: Bytes) -> io::Result<()> {
            std::future::pending().await
        }
        async fn finish(&mut self, _trailers: Option<&Headers>) -> io::Result<()> {
            std::future::pending().await
        }
    }

    /// A source that fails right after the first piece.
    struct Failing;

    impl BodySource for Failing {
        async fn next_piece(&mut self) -> Result<Piece, ReadError> {
            Err(ReadError::Closed)
        }
    }

    fn pending_with(data: &'static [u8]) -> PendingBody {
        PendingBody {
            read: Bytes::from_static(data),
        }
    }

    #[tokio::test]
    async fn failed_write_ends_the_relay_while_the_source_is_still_pending() {
        let (mut source, mut sink) = (Stalled, Broken);
        let relay = pending_with(b"abc").relay(&mut source, &mut sink, limits(None, None));
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), relay)
            .await
            .expect("the relay must not wait for the stalled source");
        assert!(matches!(result, Err(RelayError::Write(_))));
    }

    #[tokio::test]
    async fn failed_read_ends_the_relay_while_the_sink_is_still_pending() {
        let (mut source, mut sink) = (Failing, Blocked);
        let relay = pending_with(b"abc").relay(&mut source, &mut sink, limits(None, None));
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), relay)
            .await
            .expect("the relay must not wait for the blocked sink");
        assert!(matches!(result, Err(RelayError::Read(_))));
    }
}
