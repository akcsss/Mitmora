//! Fuzzes filter expressions: parsing must fail cleanly on anything, and a parsed filter must
//! evaluate against a flow without panicking.
#![no_main]

use std::net::{Ipv4Addr, SocketAddr};

use libfuzzer_sys::fuzz_target;
use mitmora_filter::Filter;
use mitmora_model::{ClientConn, HttpFlow, Request, Response, ServerConn};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(filter) = Filter::parse(text) else {
        return;
    };
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
    let request = Request {
        host: "mitmora.com".into(),
        port: 80,
        method: "GET".into(),
        scheme: "http".into(),
        authority: Default::default(),
        path: "/".into(),
        http_version: "HTTP/1.1".into(),
        headers: [("Host", "mitmora.com")].into_iter().collect(),
        body: Default::default(),
        trailers: None,
        stream: false,
        timestamp_start: None,
        timestamp_end: None,
    };
    let server = ServerConn::new(Some(("mitmora.com".into(), 80)));
    let mut flow = HttpFlow::new(ClientConn::new(peer, peer, 0.0), server, request, 0.0);
    flow.response = Some(Response::new(200, Default::default(), "body"));
    let _ = filter.matches(&flow);
});
