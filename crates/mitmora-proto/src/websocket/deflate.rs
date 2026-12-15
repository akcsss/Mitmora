//! The `permessage-deflate` extension (RFC 7692).
//!
//! Only the parameters agreed in the server's handshake response matter to a proxy, which
//! reads and writes on both sides: each direction has its own context-takeover and window
//! parameters. Inflating always uses the largest window, which accepts data compressed with
//! any smaller one. Compressing needs the peer's window; when that is smaller than the
//! default, messages are sent uncompressed, which RFC 7692 always allows.

use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};

use super::close_code;
use crate::Error;

/// The extension name in `Sec-WebSocket-Extensions`.
pub const EXTENSION_NAME: &str = "permessage-deflate";
/// The bytes every message ends with after a sync flush, removed on the wire.
const TAIL: [u8; 4] = [0x00, 0x00, 0xFF, 0xFF];
/// The default and largest LZ77 window.
const DEFAULT_WINDOW_BITS: u8 = 15;
/// Output buffer growth step.
const CHUNK: usize = 32 * 1024;

/// Negotiated parameters for the messages one endpoint sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeflateParams {
    /// The sender resets its compression context after every message.
    pub no_context_takeover: bool,
    /// The sender's LZ77 window size (8 to 15).
    pub max_window_bits: u8,
}

impl Default for DeflateParams {
    fn default() -> Self {
        Self {
            no_context_takeover: false,
            max_window_bits: DEFAULT_WINDOW_BITS,
        }
    }
}

/// `permessage-deflate` as agreed by the server: parameters for each sender.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Deflate {
    /// Parameters for messages sent by the client.
    pub client: DeflateParams,
    /// Parameters for messages sent by the server.
    pub server: DeflateParams,
}

impl Deflate {
    /// Finds `permessage-deflate` in the server's `Sec-WebSocket-Extensions` header value.
    ///
    /// Other extensions are ignored, as mitmproxy does.
    pub fn from_response_header(value: &str) -> Option<Self> {
        value.split(',').find_map(|extension| {
            let mut parts = extension.split(';').map(str::trim);
            if !parts.next()?.eq_ignore_ascii_case(EXTENSION_NAME) {
                return None;
            }
            let mut deflate = Deflate::default();
            for part in parts {
                let (name, value) = part.split_once('=').unwrap_or((part, ""));
                let bits = value.trim().trim_matches('"').parse::<u8>().ok();
                let bits = bits.filter(|bits| (8..=DEFAULT_WINDOW_BITS).contains(bits));
                match name.trim().to_ascii_lowercase().as_str() {
                    "client_no_context_takeover" => deflate.client.no_context_takeover = true,
                    "server_no_context_takeover" => deflate.server.no_context_takeover = true,
                    "client_max_window_bits" => {
                        deflate.client.max_window_bits = bits.unwrap_or(DEFAULT_WINDOW_BITS);
                    }
                    "server_max_window_bits" => {
                        deflate.server.max_window_bits = bits.unwrap_or(DEFAULT_WINDOW_BITS);
                    }
                    _ => {}
                }
            }
            Some(deflate)
        })
    }
}

/// Decompresses the messages of one sender.
#[derive(Debug)]
pub(super) struct Inflater {
    inflate: Decompress,
}

impl Default for Inflater {
    fn default() -> Self {
        Self {
            inflate: Decompress::new(false),
        }
    }
}

impl Inflater {
    /// Inflates one frame's payload of a compressed message into `out`.
    ///
    /// `last` marks the message's final frame. `out` may grow to at most `limit` bytes.
    pub(super) fn inflate(
        &mut self,
        payload: &[u8],
        last: bool,
        out: &mut Vec<u8>,
        limit: usize,
    ) -> Result<(), Error> {
        let ended = self.inflate_all(payload, out, limit)?;
        if last {
            if !ended {
                self.inflate_all(&TAIL, out, limit)?;
            }
            // A sender may end a message with a final block; the next one starts afresh.
            if ended {
                self.inflate.reset(false);
            }
        }
        Ok(())
    }

    /// Returns whether the deflate stream ended (a final block).
    fn inflate_all(
        &mut self,
        mut input: &[u8],
        out: &mut Vec<u8>,
        limit: usize,
    ) -> Result<bool, Error> {
        loop {
            out.reserve(CHUNK.min(limit.saturating_sub(out.len()).saturating_add(1)));
            let (read, written) = (self.inflate.total_in(), self.inflate.total_out());
            let status = self
                .inflate
                .decompress_vec(input, out, FlushDecompress::Sync)
                .map_err(|_| Error::WebSocket {
                    code: close_code::INVALID_PAYLOAD,
                    message: "invalid permessage-deflate data",
                })?;
            if out.len() > limit {
                return Err(Error::WebSocket {
                    code: close_code::MESSAGE_TOO_BIG,
                    message: "message is too large",
                });
            }
            let consumed = (self.inflate.total_in() - read) as usize;
            input = &input[consumed..];
            if status == Status::StreamEnd {
                return Ok(true);
            }
            if consumed == 0 && self.inflate.total_out() == written {
                return Ok(false);
            }
        }
    }
}

/// Compresses the messages sent to one peer.
#[derive(Debug)]
pub(super) struct Deflater {
    deflate: Compress,
    no_context_takeover: bool,
}

impl Deflater {
    /// A compressor honouring `params`, or `None` if messages must be sent uncompressed
    /// because the peer accepts only a window smaller than this implementation's.
    pub(super) fn new(params: DeflateParams) -> Option<Self> {
        (params.max_window_bits == DEFAULT_WINDOW_BITS).then(|| Self {
            deflate: Compress::new(Compression::fast(), false),
            no_context_takeover: params.no_context_takeover,
        })
    }

    /// Compresses one frame's part of a message; `last` marks the message's final frame.
    pub(super) fn deflate(&mut self, mut input: &[u8], last: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len() / 2 + 16);
        loop {
            out.reserve(CHUNK);
            let read = self.deflate.total_in();
            // Compressing into a growing buffer cannot fail; there is no error to report.
            let _ = self
                .deflate
                .compress_vec(input, &mut out, FlushCompress::Sync);
            input = &input[(self.deflate.total_in() - read) as usize..];
            if input.is_empty() && out.len() < out.capacity() {
                break;
            }
        }
        if last {
            if out.ends_with(&TAIL) {
                out.truncate(out.len() - TAIL.len());
            }
            if self.no_context_takeover {
                self.deflate.reset();
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deflate_message(deflater: &mut Deflater, parts: &[&[u8]]) -> Vec<Vec<u8>> {
        let last = parts.len() - 1;
        parts
            .iter()
            .enumerate()
            .map(|(index, part)| deflater.deflate(part, index == last))
            .collect()
    }

    fn inflate_message(inflater: &mut Inflater, frames: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        let last = frames.len() - 1;
        for (index, frame) in frames.iter().enumerate() {
            inflater
                .inflate(frame, index == last, &mut out, usize::MAX)
                .unwrap();
        }
        out
    }

    #[test]
    fn negotiated_parameters_are_parsed_per_sender() {
        let header = "x-other, permessage-deflate; client_max_window_bits=10; \
                      server_no_context_takeover; server_max_window_bits=\"15\"";
        let deflate = Deflate::from_response_header(header).unwrap();
        assert_eq!(
            deflate.client,
            DeflateParams {
                no_context_takeover: false,
                max_window_bits: 10
            }
        );
        assert!(deflate.server.no_context_takeover);
        assert_eq!(deflate.server.max_window_bits, 15);
        assert_eq!(
            Deflate::from_response_header("x-webkit-deflate-frame"),
            None
        );
    }

    #[test]
    fn messages_roundtrip_with_and_without_context_takeover() {
        for no_context_takeover in [false, true] {
            let params = DeflateParams {
                no_context_takeover,
                ..DeflateParams::default()
            };
            let mut deflater = Deflater::new(params).unwrap();
            let mut inflater = Inflater::default();
            for _ in 0..3 {
                let frames = deflate_message(&mut deflater, &[b"hello ", b"", b"hello world"]);
                assert!(!frames.last().unwrap().ends_with(&TAIL));
                assert_eq!(
                    inflate_message(&mut inflater, &frames),
                    b"hello hello world"
                );
            }
        }
    }

    #[test]
    fn rfc_7692_example_inflates() {
        // "Hello" compressed in a single frame (RFC 7692 section 7.2.3.1).
        let frame = vec![0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00];
        let mut inflater = Inflater::default();
        assert_eq!(inflate_message(&mut inflater, &[frame]), b"Hello");
        // Its second message reuses the context (section 7.2.3.2).
        let shared = vec![0xf2, 0x00, 0x11, 0x00, 0x00];
        assert_eq!(inflate_message(&mut inflater, &[shared]), b"Hello");
    }

    #[test]
    fn small_peer_windows_disable_compression() {
        let params = DeflateParams {
            max_window_bits: 10,
            ..DeflateParams::default()
        };
        assert!(Deflater::new(params).is_none());
    }

    #[test]
    fn inflating_stops_at_the_limit_and_rejects_garbage() {
        let mut deflater = Deflater::new(DeflateParams::default()).unwrap();
        let frame = deflater.deflate(&[0; 10_000], true);
        let error = Inflater::default().inflate(&frame, true, &mut Vec::new(), 1000);
        assert!(matches!(
            error,
            Err(Error::WebSocket {
                code: close_code::MESSAGE_TOO_BIG,
                ..
            })
        ));
        let error = Inflater::default().inflate(&[0xFF; 8], true, &mut Vec::new(), 1000);
        assert!(matches!(
            error,
            Err(Error::WebSocket {
                code: close_code::INVALID_PAYLOAD,
                ..
            })
        ));
    }
}
