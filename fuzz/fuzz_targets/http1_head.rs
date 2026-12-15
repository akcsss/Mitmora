//! Fuzzes HTTP/1 head scanning, parsing and framing decisions.
#![no_main]

use libfuzzer_sys::fuzz_target;
use mitmora_proto::http1::{
    HeadScan, MessageKind, expected_body_size, parse_request_head, parse_response_head, scan_head,
    validate_headers,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(HeadScan::Complete { start, end }) = scan_head(data, 64 * 1024) {
        let head = &data[start..end];
        if let Ok(request) = parse_request_head(head) {
            let _ = validate_headers(&request.headers, &request.http_version, MessageKind::Request);
            let _ = expected_body_size(&request, None);
        }
        let _ = parse_response_head(head);
    }
});
