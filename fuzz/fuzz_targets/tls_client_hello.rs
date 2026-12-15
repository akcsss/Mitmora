//! Fuzzes the ClientHello parser used to peek at TLS connections.
#![no_main]

use libfuzzer_sys::fuzz_target;
use mitmora_tls::parse_client_hello;

fuzz_target!(|data: &[u8]| {
    let _ = parse_client_hello(data);
});
