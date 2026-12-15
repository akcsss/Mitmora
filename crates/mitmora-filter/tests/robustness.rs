//! Any input parses or fails cleanly, and parsed filters evaluate without panicking.
#![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

use std::net::{Ipv4Addr, SocketAddr};

use mitmora_filter::Filter;
use mitmora_model::{ClientConn, HttpFlow, Request, ServerConn};
use proptest::prelude::*;

fn flow() -> HttpFlow {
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
    HttpFlow::new(ClientConn::new(peer, peer, 0.0), server, request, 0.0)
}

/// Fragments that exercise every grammar rule, joined at random.
const PIECES: &[&str] = &[
    "~q", "~s", "~d", "~c", "~b", "~h", "~all", "~x", "~", "!", "&", "|", "(", ")", " ", "\t",
    "\"", "'", "\\", "200", "a", ".*", "[", "中", "\n", "~c 2", "~d a", "'x y'",
];

proptest! {
    #[test]
    fn parsing_never_panics(indices in proptest::collection::vec(0..PIECES.len(), 0..40)) {
        let text: String = indices.iter().map(|&i| PIECES[i]).collect();
        match Filter::parse(&text) {
            Ok(filter) => {
                let _ = filter.matches(&flow());
            }
            Err(error) => {
                prop_assert!(error.offset <= text.len());
                prop_assert!(text.is_char_boundary(error.offset));
            }
        }
    }

    #[test]
    fn arbitrary_text_never_panics(text in "\\PC{0,64}") {
        let _ = Filter::parse(&text).map(|filter| filter.matches(&flow()));
    }
}
