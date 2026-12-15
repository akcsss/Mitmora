#![no_main]

use libfuzzer_sys::fuzz_target;
use mitmora_formats::mitm::read_flow;

fuzz_target!(|data: &[u8]| {
    let mut input = data;
    while matches!(read_flow(&mut input), Ok(Some(_))) {}
});
