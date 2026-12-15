//! Property and snapshot tests for the HTTP/1 codec.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests and their helpers fail by panicking"
)]

use bytes::BytesMut;
use mitmora_proto::http1::{
    BodyDecoder, BodyEvent, BodySize, HeadScan, encode_chunk, encode_last_chunk,
    expected_body_size, parse_request_head, parse_response_head, scan_head,
};
use proptest::prelude::*;

/// Decodes `input` fed in pieces of the given sizes; returns the body and leftover bytes.
fn decode_in_pieces(size: BodySize, input: &[u8], pieces: &[usize]) -> (Vec<u8>, Vec<u8>) {
    let mut decoder = BodyDecoder::new(size);
    let mut buf = BytesMut::new();
    let mut body = Vec::new();
    let mut offset = 0;
    let mut sizes = pieces
        .iter()
        .copied()
        .chain(std::iter::repeat(input.len().max(1)));
    while offset < input.len() || !buf.is_empty() {
        let take = sizes.next().unwrap_or(1).max(1).min(input.len() - offset);
        buf.extend_from_slice(&input[offset..offset + take]);
        offset += take;
        while let Some(event) = decoder.decode(&mut buf).unwrap() {
            match event {
                BodyEvent::Data(data) => body.extend_from_slice(&data),
                BodyEvent::End { .. } => {
                    buf.extend_from_slice(&input[offset..]);
                    return (body, buf.to_vec());
                }
            }
        }
        if take == 0 {
            break;
        }
    }
    panic!("body did not end");
}

proptest! {
    #[test]
    fn chunked_round_trip_with_arbitrary_splits(
        chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..64), 0..8),
        pieces in prop::collection::vec(1usize..16, 0..32),
    ) {
        let mut encoded = Vec::new();
        for chunk in &chunks {
            encode_chunk(chunk, &mut encoded);
        }
        encode_last_chunk(None, &mut encoded);
        encoded.extend_from_slice(b"NEXT");
        let (body, rest) = decode_in_pieces(BodySize::Chunked, &encoded, &pieces);
        prop_assert_eq!(body, chunks.concat());
        prop_assert_eq!(rest, b"NEXT".to_vec());
    }

    #[test]
    fn content_length_round_trip_with_arbitrary_splits(
        data in prop::collection::vec(any::<u8>(), 0..256),
        pieces in prop::collection::vec(1usize..16, 0..32),
    ) {
        let mut input = data.clone();
        input.extend_from_slice(b"NEXT");
        let size = BodySize::Known(data.len() as u64);
        let (body, rest) = decode_in_pieces(size, &input, &pieces);
        prop_assert_eq!(body, data);
        prop_assert_eq!(rest, b"NEXT".to_vec());
    }

    #[test]
    fn parsers_never_panic(input in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = scan_head(&input, 256);
        let _ = parse_request_head(&input);
        let _ = parse_response_head(&input);
        let mut decoder = BodyDecoder::new(BodySize::Chunked);
        let mut buf = BytesMut::from(&input[..]);
        while let Ok(Some(BodyEvent::Data(_))) = decoder.decode(&mut buf) {}
    }
}

#[test]
fn proxy_request_head_snapshot() {
    let raw = b"POST http://mitmora.com:8080/api?q=1 HTTP/1.1\r\n\
        Host: mitmora.com:8080\r\n\
        Content-Length: 4\r\n\
        X-Folded: a\r\n b\r\n\r\nbody";
    let HeadScan::Complete { start, end } = scan_head(raw, 1024).unwrap() else {
        panic!("head should be complete");
    };
    let request = parse_request_head(&raw[start..end]).unwrap();
    let size = expected_body_size(&request, None).unwrap();
    insta::assert_debug_snapshot!((request.url(), &request.headers, size));
}

#[test]
fn response_head_snapshot() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n";
    let request = parse_request_head(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let response = parse_response_head(raw).unwrap();
    let size = expected_body_size(&request, Some(&response)).unwrap();
    insta::assert_debug_snapshot!((response.status_code, &response.headers, size));
}
