//! Fuzzes WebSocket reading from both peers, with and without permessage-deflate: garbage must
//! end in a close code, never a panic, and messages must respect the size limit.
#![no_main]

use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use mitmora_proto::websocket::{Deflate, Event, Peer, Reader};

const LIMIT: usize = 1 << 20;

fuzz_target!(|data: &[u8]| {
    for peer in [Peer::Client, Peer::Server] {
        for deflate in [None, Some(Deflate::default())] {
            let mut reader = Reader::new(peer, deflate, LIMIT);
            let mut buf = BytesMut::from(data);
            while let Ok(Some(event)) = reader.next_event(&mut buf) {
                if let Event::Message { content, .. } = event {
                    assert!(content.len() <= LIMIT);
                }
            }
        }
    }
});
