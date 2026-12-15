//! Sans-IO decoding of HTTP/1 message bodies.
//!
//! Behaviour follows h11's `ContentLengthReader`, `ChunkedReader` and `Http10Reader`, which
//! mitmproxy `proxy/layers/http/_http1.py` (v12.2.3, MIT) uses. Unlike mitmproxy, trailers are
//! parsed and returned instead of raising "not implemented". Chunk-size lines and trailer
//! sections are size-limited so that malicious input cannot cause unbounded buffering.

use bytes::{Buf, Bytes, BytesMut};
use mitmora_model::Headers;

use super::framing::BodySize;
use super::head::parse_headers;
use crate::error::{Error, excerpt};

/// Longest accepted chunk-size line (size, extensions and CRLF).
const MAX_CHUNK_LINE: usize = 4 * 1024;
/// Largest accepted trailer section.
const MAX_TRAILERS: usize = 64 * 1024;

/// Something decoded from the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyEvent {
    /// A piece of body data (already de-chunked).
    Data(Bytes),
    /// The body is complete; `trailers` holds chunked trailer fields, if any were sent.
    End {
        /// Trailer fields.
        trailers: Option<Headers>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    Length { remaining: u64 },
    UntilEof,
    ChunkSize,
    ChunkData { remaining: u64 },
    ChunkDataEnd,
    Trailers,
    Done,
}

/// Incremental body decoder. Feed it the bytes following the head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyDecoder {
    state: State,
}

impl BodyDecoder {
    /// Creates a decoder for a body framed as `size`.
    pub fn new(size: BodySize) -> Self {
        let state = match size {
            BodySize::Known(remaining) => State::Length { remaining },
            BodySize::Chunked => State::ChunkSize,
            BodySize::UntilEof => State::UntilEof,
        };
        Self { state }
    }

    /// Whether the body has been completely decoded.
    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// Decodes the next event from `buf`, consuming the bytes it used.
    ///
    /// Returns `Ok(None)` when more input is needed. Bytes after the end of the body are left in
    /// `buf` (the next message on a persistent connection).
    pub fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<BodyEvent>, Error> {
        loop {
            match self.state {
                State::Done => return Ok(None),
                State::Length { remaining: 0 } => return Ok(Some(self.finish_with(None))),
                State::Length { remaining } | State::ChunkData { remaining } => {
                    return Ok(self.take_data(buf, remaining));
                }
                State::UntilEof => {
                    return Ok((!buf.is_empty()).then(|| BodyEvent::Data(buf.split().freeze())));
                }
                State::ChunkSize => {
                    let Some(size) = read_chunk_size(buf)? else {
                        return Ok(None);
                    };
                    self.state = if size == 0 {
                        State::Trailers
                    } else {
                        State::ChunkData { remaining: size }
                    };
                }
                State::ChunkDataEnd => {
                    if !consume_line_end(buf)? {
                        return Ok(None);
                    }
                    self.state = State::ChunkSize;
                }
                State::Trailers => {
                    let Some(trailers) = read_trailers(buf)? else {
                        return Ok(None);
                    };
                    return Ok(Some(self.finish_with(trailers)));
                }
            }
        }
    }

    /// Signals that the peer closed the connection; completes read-until-EOF bodies.
    pub fn finish_eof(&mut self) -> Result<Option<BodyEvent>, Error> {
        match self.state {
            State::Done => Ok(None),
            State::UntilEof | State::Length { remaining: 0 } => Ok(Some(self.finish_with(None))),
            _ => Err(Error::IncompleteBody),
        }
    }

    fn finish_with(&mut self, trailers: Option<Headers>) -> BodyEvent {
        self.state = State::Done;
        BodyEvent::End { trailers }
    }

    fn take_data(&mut self, buf: &mut BytesMut, remaining: u64) -> Option<BodyEvent> {
        if buf.is_empty() {
            return None;
        }
        let available = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        let take = remaining.min(available);
        // `take <= buf.len()`, so the conversion back cannot fail.
        let data = buf
            .split_to(usize::try_from(take).unwrap_or(buf.len()))
            .freeze();
        let left = remaining - take;
        self.state = match self.state {
            State::ChunkData { .. } if left == 0 => State::ChunkDataEnd,
            State::ChunkData { .. } => State::ChunkData { remaining: left },
            _ => State::Length { remaining: left },
        };
        Some(BodyEvent::Data(data))
    }
}

/// Reads `<hex-size>[ws][;extensions]CRLF`; returns `None` if the line is incomplete.
fn read_chunk_size(buf: &mut BytesMut) -> Result<Option<u64>, Error> {
    let Some(newline) = memchr::memchr(b'\n', &buf[..buf.len().min(MAX_CHUNK_LINE)]) else {
        if buf.len() >= MAX_CHUNK_LINE {
            return Err(Error::BadChunk("chunk size line too long".into()));
        }
        return Ok(None);
    };
    let line = buf.split_to(newline + 1);
    let line = line.strip_suffix(b"\n").unwrap_or(&line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let digits = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    let (size, rest) = line.split_at(digits);
    let rest = rest.trim_ascii_start();
    if size.is_empty() || size.len() > 16 || !(rest.is_empty() || rest.starts_with(b";")) {
        return Err(Error::BadChunk(format!(
            "bad chunk size line {:?}",
            excerpt(line)
        )));
    }
    let size = std::str::from_utf8(size)
        .ok()
        .and_then(|s| u64::from_str_radix(s, 16).ok())
        .ok_or_else(|| Error::BadChunk(format!("bad chunk size {:?}", excerpt(size))))?;
    Ok(Some(size))
}

/// Consumes the CRLF (or bare LF) that ends chunk data.
fn consume_line_end(buf: &mut BytesMut) -> Result<bool, Error> {
    match buf.as_ref() {
        [] | [b'\r'] => Ok(false),
        [b'\r', b'\n', ..] => {
            buf.advance(2);
            Ok(true)
        }
        [b'\n', ..] => {
            buf.advance(1);
            Ok(true)
        }
        other => Err(Error::BadChunk(format!(
            "missing CRLF after chunk data, found {:?}",
            excerpt(other)
        ))),
    }
}

/// Reads the trailer section up to and including the empty line.
fn read_trailers(buf: &mut BytesMut) -> Result<Option<Option<Headers>>, Error> {
    if let Some(rest) = buf
        .strip_prefix(b"\r\n")
        .or_else(|| buf.strip_prefix(b"\n"))
    {
        let consumed = buf.len() - rest.len();
        buf.advance(consumed);
        return Ok(Some(None));
    }
    let window = &buf[..buf.len().min(MAX_TRAILERS)];
    let end = memchr::memmem::find(window, b"\n\r\n")
        .map(|i| i + 3)
        .into_iter()
        .chain(memchr::memmem::find(window, b"\n\n").map(|i| i + 2))
        .min();
    let Some(end) = end else {
        if buf.len() >= MAX_TRAILERS {
            return Err(Error::BadChunk("trailer section too large".into()));
        }
        return Ok(None);
    };
    let section = buf.split_to(end);
    let lines = section[..]
        .split(|b| *b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .filter(|l| !l.is_empty());
    Ok(Some(Some(parse_headers(lines)?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decoded body, trailers and the bytes left after the body.
    type Decoded = (Vec<u8>, Option<Headers>, Vec<u8>);

    /// Feeds `input` one byte at a time and collects the decoded body and trailers.
    fn decode_bytewise(size: BodySize, input: &[u8]) -> Result<Decoded, Error> {
        let mut decoder = BodyDecoder::new(size);
        let mut buf = BytesMut::new();
        let mut body = Vec::new();
        for (index, byte) in input.iter().enumerate() {
            buf.extend_from_slice(&[*byte]);
            while let Some(event) = decoder.decode(&mut buf)? {
                match event {
                    BodyEvent::Data(data) => body.extend_from_slice(&data),
                    BodyEvent::End { trailers } => {
                        buf.extend_from_slice(&input[index + 1..]);
                        return Ok((body, trailers, buf.to_vec()));
                    }
                }
            }
        }
        match decoder.finish_eof()? {
            Some(BodyEvent::End { trailers }) => Ok((body, trailers, buf.to_vec())),
            _ => Err(Error::IncompleteBody),
        }
    }

    #[test]
    fn content_length_body_leaves_following_bytes() {
        let (body, _, rest) = decode_bytewise(BodySize::Known(5), b"helloGET").unwrap();
        assert_eq!(
            (body.as_slice(), rest.as_slice()),
            (&b"hello"[..], &b"GET"[..])
        );
    }

    #[test]
    fn zero_length_body_ends_immediately() {
        let mut decoder = BodyDecoder::new(BodySize::Known(0));
        let event = decoder.decode(&mut BytesMut::new()).unwrap();
        assert_eq!(event, Some(BodyEvent::End { trailers: None }));
    }

    #[test]
    fn chunked_body_with_extensions_and_trailers() {
        let input = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Sum: 1\r\n\r\nNEXT";
        let (body, trailers, rest) = decode_bytewise(BodySize::Chunked, input).unwrap();
        assert_eq!(body, b"hello world");
        assert_eq!(
            trailers.and_then(|t| t.get("x-sum").map(<[u8]>::to_vec)),
            Some(b"1".to_vec())
        );
        assert_eq!(rest, b"NEXT");
    }

    #[test]
    fn chunked_body_without_trailers() {
        let (body, trailers, _) =
            decode_bytewise(BodySize::Chunked, b"3\r\nabc\r\n0\r\n\r\n").unwrap();
        assert_eq!((body.as_slice(), trailers), (&b"abc"[..], None));
    }

    #[test]
    fn until_eof_body_completes_on_close() {
        let (body, _, _) = decode_bytewise(BodySize::UntilEof, b"all of it").unwrap();
        assert_eq!(body, b"all of it");
    }

    #[test]
    fn truncated_bodies_are_errors() {
        assert_eq!(
            decode_bytewise(BodySize::Known(10), b"short"),
            Err(Error::IncompleteBody)
        );
        assert_eq!(
            decode_bytewise(BodySize::Chunked, b"5\r\nab"),
            Err(Error::IncompleteBody)
        );
    }

    #[test]
    fn malformed_chunks_are_errors() {
        for input in [
            &b"zz\r\n"[..],
            b"5\r\nhelloX",
            b"11111111111111111\r\n",
            b"5 x\r\n",
        ] {
            assert!(
                matches!(
                    decode_bytewise(BodySize::Chunked, input),
                    Err(Error::BadChunk(_))
                ),
                "{input:?}"
            );
        }
    }

    #[test]
    fn oversized_chunk_line_is_rejected_without_newline() {
        let input = vec![b'1'; MAX_CHUNK_LINE + 1];
        assert!(matches!(
            decode_bytewise(BodySize::Chunked, &input),
            Err(Error::BadChunk(_))
        ));
    }
}
