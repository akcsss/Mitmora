//! Fuzzes the chunked body decoder; the first byte chooses how input is split.
#![no_main]

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use mitmora_proto::http1::{BodyDecoder, BodyEvent, BodySize};

fuzz_target!(|data: &[u8]| {
    let Some((&step, input)) = data.split_first() else { return };
    let step = usize::from(step).max(1);
    let mut decoder = BodyDecoder::new(BodySize::Chunked);
    let mut buf = BytesMut::new();
    for piece in input.chunks(step) {
        buf.extend_from_slice(piece);
        loop {
            match decoder.decode(&mut buf) {
                Ok(Some(BodyEvent::Data(_))) => {}
                Ok(Some(BodyEvent::End { .. })) | Err(_) => return,
                Ok(None) => break,
            }
        }
    }
    let _ = decoder.finish_eof();
});
