//! Zero-I/O encoding, compression and hashing primitives exposed to sandboxed script plugins.
//!
//! Every decompression path enforces [`MAX_CODEC_BYTES`] to defend the host against zip bombs.

use std::io::{Read, Write};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use flate2::Compression;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use flate2::write::{DeflateEncoder, GzEncoder};
use sha2::{Digest, Sha256};

/// Maximum byte length produced by any plugin encoding or decompression primitive (4 MiB).
pub const MAX_CODEC_BYTES: usize = 4 << 20;

/// Encodes `bytes` as standard Base64.
pub(crate) fn base64_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Encodes `bytes` as standard Base64, ensuring the encoded output stays within [`MAX_CODEC_BYTES`].
pub(crate) fn base64_encode_bounded(bytes: &[u8]) -> Result<String, String> {
    let max_input = MAX_CODEC_BYTES / 4 * 3;
    if bytes.len() > max_input {
        return Err(format!(
            "base64 input is {} bytes; encoded output would exceed limit of {MAX_CODEC_BYTES} bytes",
            bytes.len()
        ));
    }
    Ok(STANDARD.encode(bytes))
}

/// Decodes standard Base64, enforcing [`MAX_CODEC_BYTES`].
pub(crate) fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    base64_decode_limit(input, MAX_CODEC_BYTES)
}

/// Decodes standard Base64, enforcing an explicit `max_bytes` ceiling.
pub(crate) fn base64_decode_limit(input: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    // Standard Base64 expands 3 bytes into 4 chars; reject obviously oversized payloads early.
    if trimmed.len() / 4 * 3 > max_bytes.saturating_add(4) {
        return Err(format!("base64 payload exceeds limit of {max_bytes} bytes"));
    }
    let decoded = STANDARD
        .decode(trimmed)
        .map_err(|e| format!("invalid base64: {e}"))?;
    if decoded.len() > max_bytes {
        return Err(format!(
            "decoded base64 is {} bytes, exceeding limit of {max_bytes} bytes",
            decoded.len()
        ));
    }
    Ok(decoded)
}

/// Compresses `bytes` with gzip.
pub(crate) fn gzip_compress(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() > MAX_CODEC_BYTES {
        return Err(format!(
            "input exceeds compression limit of {MAX_CODEC_BYTES} bytes"
        ));
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(bytes)
        .map_err(|e| format!("gzip compress failed: {e}"))?;
    encoder
        .finish()
        .map_err(|e| format!("gzip finish failed: {e}"))
}

/// Decompresses gzip bytes with a hard [`MAX_CODEC_BYTES`] limit.
pub(crate) fn gzip_decompress(bytes: &[u8]) -> Result<Vec<u8>, String> {
    read_bounded(GzDecoder::new(bytes), "gzip")
}

/// Compresses `bytes` with raw deflate.
pub(crate) fn deflate_compress(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() > MAX_CODEC_BYTES {
        return Err(format!(
            "input exceeds compression limit of {MAX_CODEC_BYTES} bytes"
        ));
    }
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(bytes)
        .map_err(|e| format!("deflate compress failed: {e}"))?;
    encoder
        .finish()
        .map_err(|e| format!("deflate finish failed: {e}"))
}

/// Decompresses raw deflate bytes with a hard [`MAX_CODEC_BYTES`] limit.
pub(crate) fn deflate_decompress(bytes: &[u8]) -> Result<Vec<u8>, String> {
    read_bounded(DeflateDecoder::new(bytes), "deflate")
}

/// Decompresses zlib-wrapped deflate bytes with a hard [`MAX_CODEC_BYTES`] limit.
pub(crate) fn zlib_decompress(bytes: &[u8]) -> Result<Vec<u8>, String> {
    read_bounded(ZlibDecoder::new(bytes), "zlib")
}

fn read_bounded(reader: impl Read, label: &str) -> Result<Vec<u8>, String> {
    let mut limited = reader.take((MAX_CODEC_BYTES + 1) as u64);
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| format!("{label} decompress failed: {e}"))?;
    if out.len() > MAX_CODEC_BYTES {
        return Err(format!(
            "{label} output exceeds decompression limit of {MAX_CODEC_BYTES} bytes"
        ));
    }
    Ok(out)
}

/// Computes SHA-256 digest bytes.
pub(crate) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Computes lowercase hex SHA-256 digest.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex_lower(&sha256_bytes(data))
}

/// Computes standard Base64 SHA-256 digest.
pub(crate) fn sha256_base64(data: &[u8]) -> String {
    STANDARD.encode(sha256_bytes(data))
}

/// Computes RFC 2104 HMAC-SHA256 digest bytes.
pub(crate) fn hmac_sha256_bytes(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = sha256_bytes(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

/// Computes lowercase hex HMAC-SHA256.
pub(crate) fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    hex_lower(&hmac_sha256_bytes(key, data))
}

/// Computes standard Base64 HMAC-SHA256.
pub(crate) fn hmac_sha256_base64(key: &[u8], data: &[u8]) -> String {
    STANDARD.encode(hmac_sha256_bytes(key, data))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_and_rfc4231_hmac_vectors_match() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // RFC 4231 test case 2: key = "Jefe", data = "what do ya want for nothing?"
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Long key (> 64 bytes) exercises the key-hashing branch.
        let long_key = [0xaau8; 131];
        assert_eq!(
            hmac_sha256_hex(
                &long_key,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn gzip_and_deflate_round_trip_and_block_bombs() {
        let sample = b"hello mitmora plugin codecs!".repeat(100);
        let gz = gzip_compress(&sample).unwrap();
        assert_eq!(gzip_decompress(&gz).unwrap(), sample);

        let df = deflate_compress(&sample).unwrap();
        assert_eq!(deflate_decompress(&df).unwrap(), sample);

        // Compress a 5 MiB zero buffer (> MAX_CODEC_BYTES) directly with flate2.
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder
            .write_all(&vec![0u8; MAX_CODEC_BYTES + 4096])
            .unwrap();
        let bomb = encoder.finish().unwrap();
        let err = gzip_decompress(&bomb).unwrap_err();
        assert!(err.contains("exceeds decompression limit"), "{err}");
    }
}
