//! Fuzzes content decoding: every coding must fail cleanly on garbage and respect the limit.
#![no_main]

use libfuzzer_sys::fuzz_target;
use mitmora_proto::encoding::decode;

const LIMIT: usize = 1 << 20;

fuzz_target!(|data: &[u8]| {
    for coding in ["gzip", "deflate", "br", "zstd"] {
        if let Ok(decoded) = decode(data, coding, LIMIT) {
            assert!(decoded.len() <= LIMIT);
        }
    }
});
