//! Both fixtures are validated by mitmproxy's own reader/writer using
//! `tests/fixtures/mitmproxy/generate_mitm.py`.

use std::io::{self, Cursor};

use mitmora_formats::mitm::{read_flow, write_flow};
use mitmora_model::{Flow, MessageKind, Replay};

const MITMPROXY_CAPTURE: &[u8] =
    include_bytes!("../../../tests/fixtures/mitmproxy/mitmproxy_export.mitm");

fn load(bytes: &[u8]) -> io::Result<Vec<Flow>> {
    let mut input = Cursor::new(bytes);
    let mut flows = Vec::new();
    while let Some(flow) = read_flow(&mut input)? {
        flows.push(flow);
    }
    Ok(flows)
}

#[test]
fn reads_mitmproxy_http_websocket_tcp_udp_and_dns() {
    let flows = load(MITMPROXY_CAPTURE).unwrap();
    let [
        Flow::Http(http),
        Flow::Http(failed),
        Flow::Http(ws),
        Flow::Tcp(tcp),
        Flow::Udp(udp),
        Flow::Dns(dns),
    ] = flows.as_slice()
    else {
        panic!("unexpected kinds in the mitmproxy fixture");
    };
    assert_eq!(http.request.body.as_bytes(), b"\x00\xff\x01");
    let names = http.request.headers.iter().take(2).collect::<Vec<_>>();
    assert_eq!(
        names,
        vec![
            (&b"X-Test"[..], &b"\xff"[..]),
            (&b"x-Test"[..], &b"two"[..])
        ]
    );
    assert_eq!(
        http.request.trailers.as_ref().unwrap().get_str("x-sum"),
        Some("trailer")
    );
    let response = http.response.as_ref().unwrap();
    assert_eq!(response.headers.get_str("content-encoding"), Some("gzip"));
    assert_eq!(&response.body.as_bytes()[..2], b"\x1f\x8b");
    assert_eq!(http.comment, "二进制请求");
    assert_eq!(http.marked, ":star:");
    assert_eq!(http.is_replay, Some(Replay::Request));
    assert!(!http.live);
    let tls = http.server_conn.tls.as_ref().unwrap();
    assert_eq!(tls.alpn.as_deref(), Some(&b"h2"[..]));
    assert_eq!(tls.certificate_list.len(), 1);
    assert!(failed.response.is_none());
    assert_eq!(failed.error.as_ref().unwrap().msg, "upstream closed");
    let ws = ws.websocket.as_ref().unwrap();
    let last = ws.messages.iter().next_back().unwrap();
    assert_eq!(last.kind, MessageKind::Binary);
    assert_eq!(last.content, b"\x00\xff"[..]);
    assert!(last.dropped);
    assert_eq!(ws.close_code, Some(1000));
    assert_eq!(tcp.messages.iter().next().unwrap().content, b"\x00TCP"[..]);
    assert_eq!(udp.messages.len(), 2);
    assert_eq!(dns.messages.len(), 2);
    assert!(
        dns.messages
            .iter()
            .next_back()
            .unwrap()
            .content
            .ends_with(&[192, 0, 2, 1])
    );
}

#[test]
fn mitmora_encoding_matches_the_capture_read_back_by_mitmproxy() {
    let mut written = Vec::new();
    for flow in load(MITMPROXY_CAPTURE).unwrap() {
        write_flow(&mut written, &flow, |body| Ok(body.to_bytes())).unwrap();
    }
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/mitmproxy/mitmora_export.mitm");
    if std::env::var_os("MITMORA_UPDATE_FIXTURES").is_some() {
        std::fs::write(&path, &written).unwrap();
    }
    assert_eq!(std::fs::read(path).unwrap(), written);
    assert_eq!(load(&written).unwrap(), load(MITMPROXY_CAPTURE).unwrap());
}

#[test]
fn native_reader_distinguishes_eof_from_truncated_or_oversize_records() {
    assert!(read_flow(&mut &b""[..]).unwrap().is_none());
    for malformed in [&b"19"[..], &b"3:abc"[..], &b"268435457:"[..], &b"1:~}"[..]] {
        assert!(read_flow(&mut Cursor::new(malformed)).is_err());
    }
}

#[test]
fn saved_live_websocket_keeps_loss_counters_but_does_not_reopen_the_connection() {
    let mut flow = load(MITMPROXY_CAPTURE).unwrap().remove(2);
    let Flow::Http(http) = &mut flow else {
        unreachable!()
    };
    http.live = true;
    let messages = &mut http.websocket.as_mut().unwrap().messages;
    messages.omit_last();
    let omitted = messages.omitted();
    assert_eq!(omitted.messages, 1);
    let mut output = Vec::new();
    write_flow(&mut output, &flow, |body| Ok(body.to_bytes())).unwrap();
    let Flow::Http(snapshot) = load(&output).unwrap().remove(0) else {
        unreachable!()
    };
    assert!(!snapshot.live && snapshot.saved_in_progress);
    assert_eq!(snapshot.websocket.unwrap().messages.omitted(), omitted);
}
