//! HTTP/1.x codec: head parsing, framing rules, body decoding and serialization.
//!
//! Everything here works on byte buffers only; the proxy drives it from its connection tasks.

mod assemble;
mod body;
mod framing;
mod head;

pub use assemble::{
    encode_chunk, encode_last_chunk, encode_request_head, encode_response_head, error_response,
    is_chunked, make_error_response,
};
pub use body::{BodyDecoder, BodyEvent};
pub use framing::{
    BodySize, MessageKind, TransferEncoding, becomes_tunnel, connection_close, expected_body_size,
    parse_content_length, parse_transfer_encoding, validate_headers,
};
pub use head::{
    DEFAULT_MAX_HEAD_SIZE, HeadScan, parse_request_head, parse_response_head, scan_head,
};
