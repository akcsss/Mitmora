//! Content codings (`Content-Encoding`): decoding bodies for display and encoding them again
//! after an edit. Forwarded bodies keep their original encoding.
//!
//! Behaviour ported from mitmproxy `net/encoding.py` (v12.2.3, MIT): `gzip` also accepts zlib
//! data, `deflate` also accepts raw deflate without the zlib wrapper, and encoding uses the
//! fastest compression level. Unlike mitmproxy, a header listing several codings
//! (`gzip, br`) is decoded in reverse order as RFC 9110 §8.4 specifies, and decoding stops at a
//! size limit so that a compression bomb cannot exhaust memory.

use std::io::{self, Read, Write};

use flate2::Compression;
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use flate2::write::{GzEncoder, ZlibEncoder};

use crate::error::Error;

/// A content coding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentCoding {
    /// No transformation (`identity`, `none`).
    Identity,
    /// `gzip` (or zlib data labelled as gzip).
    Gzip,
    /// `deflate`: zlib-wrapped, or raw deflate as some servers send.
    Deflate,
    /// `br`.
    Brotli,
    /// `zstd`.
    Zstd,
}

impl ContentCoding {
    /// Parses one coding name, case-insensitively.
    pub fn parse(name: &str) -> Option<Self> {
        let coding = match name.trim().to_ascii_lowercase().as_str() {
            "identity" | "none" => Self::Identity,
            "gzip" | "x-gzip" => Self::Gzip,
            "deflate" | "deflateraw" => Self::Deflate,
            "br" => Self::Brotli,
            "zstd" => Self::Zstd,
            _ => return None,
        };
        Some(coding)
    }

    /// The canonical name, as used in `Content-Encoding`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Brotli => "br",
            Self::Zstd => "zstd",
        }
    }

    fn decode(self, data: &[u8], limit: usize) -> Result<Vec<u8>, Error> {
        let result = match self {
            Self::Identity => Ok(data.to_vec()),
            Self::Gzip if !data.starts_with(&GZIP_MAGIC) => {
                read_limited(ZlibDecoder::new(data), limit)
            }
            Self::Gzip => read_limited(MultiGzDecoder::new(data), limit),
            Self::Deflate => match read_limited(ZlibDecoder::new(data), limit) {
                Ok(decoded) => Ok(decoded),
                Err(err) if err.kind() == io::ErrorKind::FileTooLarge => Err(err),
                Err(_) => read_limited(DeflateDecoder::new(data), limit),
            },
            Self::Brotli => read_limited(brotli::Decompressor::new(data, BUFFER_SIZE), limit),
            Self::Zstd => zstd::stream::read::Decoder::new(data)
                .and_then(|decoder| read_limited(decoder, limit)),
        };
        result.map_err(|error| self.error(error, limit))
    }

    fn encode(self, data: &[u8]) -> Result<Vec<u8>, Error> {
        let fastest = Compression::fast();
        let result = match self {
            Self::Identity => Ok(data.to_vec()),
            Self::Gzip => compress(GzEncoder::new(Vec::new(), fastest), data, GzEncoder::finish),
            Self::Deflate => compress(
                ZlibEncoder::new(Vec::new(), fastest),
                data,
                ZlibEncoder::finish,
            ),
            Self::Brotli => {
                let mut writer = brotli::CompressorWriter::new(Vec::new(), BUFFER_SIZE, 0, 22);
                writer.write_all(data).map(|()| writer.into_inner())
            }
            Self::Zstd => zstd::encode_all(data, 1),
        };
        result.map_err(|error| self.error(error, usize::MAX))
    }

    fn error(self, error: io::Error, limit: usize) -> Error {
        if error.kind() == io::ErrorKind::FileTooLarge {
            return Error::DecodedBodyTooLarge { limit };
        }
        Error::BadContentEncoding {
            coding: self.name(),
            message: error.to_string(),
        }
    }
}

const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
const BUFFER_SIZE: usize = 4096;

/// Decodes `body` according to a `Content-Encoding` value. Codings are listed in the order
/// they were applied, so they are removed in reverse. Fails if the result would exceed
/// `limit` bytes.
pub fn decode(body: &[u8], content_encoding: &str, limit: usize) -> Result<Vec<u8>, Error> {
    let mut data = body.to_vec();
    for coding in parse_codings(content_encoding)?.into_iter().rev() {
        if data.is_empty() {
            break;
        }
        data = coding.decode(&data, limit)?;
    }
    Ok(data)
}

/// Encodes `body` according to a `Content-Encoding` value (the inverse of [`decode`]).
pub fn encode(body: &[u8], content_encoding: &str) -> Result<Vec<u8>, Error> {
    let mut data = body.to_vec();
    for coding in parse_codings(content_encoding)? {
        data = coding.encode(&data)?;
    }
    Ok(data)
}

fn parse_codings(content_encoding: &str) -> Result<Vec<ContentCoding>, Error> {
    content_encoding
        .split(',')
        .filter(|name| !name.trim().is_empty())
        .map(|name| {
            ContentCoding::parse(name)
                .ok_or_else(|| Error::UnknownContentEncoding(name.trim().to_owned()))
        })
        .collect()
}

fn read_limited(reader: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    reader.take(cap).read_to_end(&mut output)?;
    if output.len() > limit {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    Ok(output)
}

fn compress<W: Write>(
    mut writer: W,
    data: &[u8],
    finish: impl FnOnce(W) -> io::Result<Vec<u8>>,
) -> io::Result<Vec<u8>> {
    writer.write_all(data)?;
    finish(writer)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &[u8] = b"Hello, Mitmora! Hello, Mitmora! Hello, Mitmora!";
    const LIMIT: usize = 1 << 20;

    #[test]
    fn every_coding_round_trips() {
        for name in [
            "identity", "gzip", "deflate", "br", "zstd", "gzip, br", "GZIP",
        ] {
            let encoded = encode(TEXT, name).unwrap();
            assert_eq!(decode(&encoded, name, LIMIT).unwrap(), TEXT, "{name}");
        }
    }

    #[test]
    fn lenient_inputs_decode_like_mitmproxy() {
        let zlib = encode(TEXT, "deflate").unwrap();
        assert_eq!(
            decode(&zlib, "gzip", LIMIT).unwrap(),
            TEXT,
            "zlib labelled gzip"
        );

        let mut raw = flate2::write::DeflateEncoder::new(Vec::new(), Compression::fast());
        raw.write_all(TEXT).unwrap();
        let raw = raw.finish().unwrap();
        assert_eq!(decode(&raw, "deflate", LIMIT).unwrap(), TEXT, "raw deflate");

        assert_eq!(decode(b"", "br", LIMIT).unwrap(), b"");
    }

    #[test]
    fn gzip_output_is_deterministic() {
        assert_eq!(encode(TEXT, "gzip").unwrap(), encode(TEXT, "gzip").unwrap());
    }

    #[test]
    fn bad_input_is_an_error() {
        assert_eq!(
            decode(TEXT, "compress", LIMIT),
            Err(Error::UnknownContentEncoding("compress".to_owned()))
        );
        assert!(matches!(
            decode(TEXT, "gzip", LIMIT),
            Err(Error::BadContentEncoding { coding: "gzip", .. })
        ));
    }

    #[test]
    fn decoding_stops_at_the_limit() {
        let bomb = encode(&vec![0; 100_000], "zstd").unwrap();
        assert_eq!(
            decode(&bomb, "zstd", 1000),
            Err(Error::DecodedBodyTooLarge { limit: 1000 })
        );
        assert_eq!(decode(&bomb, "zstd", 100_000).unwrap().len(), 100_000);

        let deflate_bomb = encode(&vec![0; 100_000], "deflate").unwrap();
        assert_eq!(
            decode(&deflate_bomb, "deflate", 1000),
            Err(Error::DecodedBodyTooLarge { limit: 1000 })
        );
    }
}
