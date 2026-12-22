//! WebSocket connections through the proxy: messages are relayed, recorded and open to addons.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail by panicking"
)]

mod common;

use std::sync::Arc;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use common::{Client, Recorder, read_head, start_proxy};
use futures_util::{SinkExt, StreamExt};
use mitmora_model::{HttpFlow, MessageKind, WebSocketMessage};
use mitmora_proto::websocket::{
    Deflate, Event, Frame, Opcode, Peer, Reader, decode_frame, encode_frame,
};
use mitmora_proxy::{Addon, Options, RunningProxy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

/// A WebSocket server that echoes text with an `echo: ` prefix and binary data unchanged, and
/// drops the connection without a close frame when it receives `vanish`.
async fn echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                while let Some(Ok(message)) = ws.next().await {
                    let reply = match message {
                        Message::Text(text) if text.as_str() == "vanish" => return,
                        Message::Text(text) => Message::text(format!("echo: {text}")),
                        Message::Binary(data) => Message::Binary(data),
                        _ => continue,
                    };
                    if ws.send(reply).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

/// Opens a WebSocket connection to `port` through a `CONNECT` tunnel of the proxy.
async fn connect(proxy: &RunningProxy, port: u16) -> WebSocketStream<TcpStream> {
    let client = Client::tunnel(proxy, &format!("127.0.0.1:{port}")).await;
    let url = format!("ws://127.0.0.1:{port}/chat");
    tokio_tungstenite::client_async(url, client.stream)
        .await
        .unwrap()
        .0
}

async fn next_message(ws: &mut WebSocketStream<TcpStream>) -> Message {
    ws.next().await.expect("a message").expect("no error")
}

fn summary(message: &WebSocketMessage) -> (bool, MessageKind, &[u8]) {
    (message.from_client, message.kind, &message.content[..])
}

#[tokio::test]
async fn messages_are_relayed_and_recorded_until_the_client_closes() {
    let port = echo_server().await;
    let recorder = Arc::new(Recorder::default());
    let proxy = start_proxy(Options::default(), vec![recorder.clone()]).await;
    let mut ws = connect(&proxy, port).await;

    ws.send(Message::text("hello")).await.unwrap();
    assert_eq!(next_message(&mut ws).await, Message::text("echo: hello"));
    ws.send(Message::binary(vec![1, 2, 3])).await.unwrap();
    assert_eq!(next_message(&mut ws).await, Message::binary(vec![1, 2, 3]));
    ws.send(Message::Ping(Bytes::from_static(b"p")))
        .await
        .unwrap();
    assert_eq!(
        next_message(&mut ws).await,
        Message::Pong(Bytes::from_static(b"p"))
    );
    let close = CloseFrame {
        code: CloseCode::Normal,
        reason: "done".into(),
    };
    ws.close(Some(close)).await.unwrap();

    let flow = recorder.wait_for_flows(2).await;
    let at_response = recorder.flows.lock().unwrap()[0].clone();
    assert!(at_response.websocket.is_some() && at_response.live);
    let websocket = flow.websocket.unwrap();
    let messages: Vec<_> = websocket.messages.iter().map(summary).collect();
    assert_eq!(
        messages,
        [
            (true, MessageKind::Text, &b"hello"[..]),
            (false, MessageKind::Text, b"echo: hello"),
            (true, MessageKind::Binary, &[1, 2, 3]),
            (false, MessageKind::Binary, &[1, 2, 3]),
        ]
    );
    assert_eq!(websocket.close_code, Some(1000));
    assert_eq!(websocket.close_reason.as_deref(), Some("done"));
    assert_eq!(websocket.closed_by_client, Some(true));
    assert!(websocket.timestamp_end.is_some() && !flow.live);
    let events = recorder.events.lock().unwrap().clone();
    let tail = &events[events.len() - 7..];
    assert_eq!(tail[..2], ["response", "websocket_start"]);
    assert_eq!(tail[6], "websocket_end");
    proxy.shutdown().await;
}

/// Exchanges two 600 KiB binary messages each way and returns the recorded flow.
async fn exchange_large_messages(options: Options) -> HttpFlow {
    let port = echo_server().await;
    let recorder = Arc::new(Recorder::default());
    let proxy = start_proxy(options, vec![recorder.clone()]).await;
    let mut ws = connect(&proxy, port).await;
    let large = vec![7; 600 * 1024];
    for _ in 0..2 {
        ws.send(Message::binary(large.clone())).await.unwrap();
        assert_eq!(next_message(&mut ws).await, Message::binary(large.clone()));
    }
    ws.close(None).await.unwrap();
    let flow = recorder.wait_for_flows(2).await;
    proxy.shutdown().await;
    flow
}

#[tokio::test]
async fn messages_past_one_mebibyte_are_relayed_but_only_counted() {
    let websocket = exchange_large_messages(Options::default())
        .await
        .websocket
        .unwrap();
    assert_eq!(websocket.messages.len(), 2, "the first 1 MiB is kept");
    let omitted = websocket.messages.omitted();
    assert_eq!((omitted.messages, omitted.bytes), (2, 2 * 600 * 1024));

    let options = Options {
        store_streamed_bodies: true,
        ..Options::default()
    };
    let websocket = exchange_large_messages(options).await.websocket.unwrap();
    assert_eq!(websocket.messages.len(), 4);
}

/// Drops client messages saying `drop` and shouts every other one.
struct Shout;

#[async_trait]
impl Addon for Shout {
    fn name(&self) -> &str {
        "shout"
    }
    async fn websocket_message(&self, flow: &mut HttpFlow) {
        let Some(message) = flow
            .websocket
            .as_mut()
            .and_then(|ws| ws.messages.last_mut())
        else {
            return;
        };
        if !message.from_client {
            return;
        }
        if &message.content[..] == b"drop" {
            message.drop_message();
        } else {
            message.content = message.content.to_ascii_uppercase().into();
        }
    }
}

#[tokio::test]
async fn addons_can_modify_and_drop_messages() {
    let port = echo_server().await;
    let recorder = Arc::new(Recorder::default());
    let addons: Vec<Arc<dyn Addon>> = vec![Arc::new(Shout), recorder.clone()];
    let proxy = start_proxy(Options::default(), addons).await;
    let mut ws = connect(&proxy, port).await;

    ws.send(Message::text("drop")).await.unwrap();
    ws.send(Message::text("hi")).await.unwrap();
    assert_eq!(next_message(&mut ws).await, Message::text("echo: HI"));
    ws.close(None).await.unwrap();

    let websocket = recorder.wait_for_flows(2).await.websocket.unwrap();
    let dropped: Vec<_> = websocket.messages.iter().map(|m| m.dropped).collect();
    assert_eq!(dropped, [true, false, false]);
    assert_eq!(&websocket.messages.get(1).unwrap().content[..], b"HI");
    assert_eq!(
        websocket.close_code,
        Some(1005),
        "a close frame without a code"
    );
    proxy.shutdown().await;
}

#[tokio::test]
async fn a_vanished_server_ends_the_connection_abnormally() {
    let port = echo_server().await;
    let recorder = Arc::new(Recorder::default());
    let proxy = start_proxy(Options::default(), vec![recorder.clone()]).await;
    let mut ws = connect(&proxy, port).await;

    ws.send(Message::text("vanish")).await.unwrap();
    assert!(matches!(next_message(&mut ws).await, Message::Close(None)));

    let websocket = recorder.wait_for_flows(2).await.websocket.unwrap();
    assert_eq!(websocket.close_code, Some(1006));
    assert_eq!(websocket.closed_by_client, Some(false));
    proxy.shutdown().await;
}

#[tokio::test]
async fn disabled_websocket_support_passes_upgrades_through() {
    let port = echo_server().await;
    let recorder = Arc::new(Recorder::default());
    let options = Options {
        websocket: false,
        ..Options::default()
    };
    let proxy = start_proxy(options, vec![recorder.clone()]).await;
    let mut ws = connect(&proxy, port).await;

    ws.send(Message::text("raw")).await.unwrap();
    assert_eq!(next_message(&mut ws).await, Message::text("echo: raw"));

    let flow = recorder.wait_for_flows(1).await;
    assert!(flow.websocket.is_none() && !flow.live);
    assert!(
        !recorder
            .events
            .lock()
            .unwrap()
            .contains(&"websocket_start".to_owned())
    );
    proxy.shutdown().await;
}

/// A server that accepts `permessage-deflate` and returns the first frame it receives.
async fn deflate_server() -> (u16, tokio::sync::oneshot::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sender, receiver) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = BytesMut::new();
        read_head(&mut stream, &mut buf).await.unwrap();
        let accept = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                      Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
                      Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n";
        stream.write_all(accept.as_bytes()).await.unwrap();
        while decode_frame(&mut buf.clone(), true, usize::MAX)
            .unwrap()
            .is_none()
        {
            stream.read_buf(&mut buf).await.unwrap();
        }
        sender.send(buf.to_vec()).unwrap();
    });
    (port, receiver)
}

#[tokio::test]
async fn compressed_messages_are_recorded_decompressed_and_recompressed() {
    let (port, first_frame) = deflate_server().await;
    let recorder = Arc::new(Recorder::default());
    let proxy = start_proxy(Options::default(), vec![recorder.clone()]).await;
    let mut client = Client::tunnel(&proxy, &format!("127.0.0.1:{port}")).await;
    client
        .send(
            b"GET /chat HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
              Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
        )
        .await;
    assert_eq!(client.response("GET").await.status_code, 101);

    // "Hello", compressed as in RFC 7692 section 7.2.3.1.
    let hello = Frame {
        compressed: true,
        ..Frame::new(
            Opcode::Text,
            &[0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00][..],
        )
    };
    let mut wire = Vec::new();
    encode_frame(&hello, Some([1, 2, 3, 4]), &mut wire);
    client.send(&wire).await;

    let relayed = first_frame.await.unwrap();
    assert_eq!(
        relayed[0] & 0x40,
        0x40,
        "the proxy compresses for the server too"
    );
    let mut reader = Reader::new(Peer::Client, Some(Deflate::default()), usize::MAX);
    let event = reader
        .next_event(&mut BytesMut::from(&relayed[..]))
        .unwrap();
    assert!(matches!(event, Some(Event::Message { content, .. }) if &content[..] == b"Hello"));

    let websocket = recorder.wait_for_flows(2).await.websocket.unwrap();
    assert_eq!(&websocket.messages.get(0).unwrap().content[..], b"Hello");
    assert_eq!(
        websocket.closed_by_client,
        Some(false),
        "the server went away"
    );
    proxy.shutdown().await;
}

/// The echo server does not read while its answer is not taken, and the client sends on all the
/// same: only a proxy that passes on both directions at once gets them past each other.
#[tokio::test]
async fn heavy_traffic_in_both_directions_does_not_stall() {
    const MESSAGES: usize = 200;
    const SIZE: usize = 256 * 1024;
    let port = echo_server().await;
    let proxy = start_proxy(Options::default(), Vec::new()).await;
    let (mut send, mut receive) = connect(&proxy, port).await.split();
    let sending = async {
        for _ in 0..MESSAGES {
            send.send(Message::binary(vec![2; SIZE])).await.unwrap();
        }
    };
    let receiving = async {
        for _ in 0..MESSAGES {
            assert_eq!(receive.next().await.unwrap().unwrap().len(), SIZE);
        }
    };
    let exchange = async { tokio::join!(sending, receiving) };
    let done = tokio::time::timeout(std::time::Duration::from_secs(20), exchange).await;
    assert!(done.is_ok(), "the relay stalled");
    proxy.shutdown().await;
}

#[tokio::test]
async fn stopping_the_proxy_ends_the_connection_with_its_messages() {
    let port = echo_server().await;
    let recorder = Arc::new(Recorder::default());
    let proxy = start_proxy(Options::default(), vec![recorder.clone()]).await;
    let mut ws = connect(&proxy, port).await;
    ws.send(Message::text("hello")).await.unwrap();
    assert_eq!(next_message(&mut ws).await, Message::text("echo: hello"));

    proxy.shutdown().await;

    let flow = recorder.flows.lock().unwrap().last().unwrap().clone();
    assert!(!flow.live);
    assert_eq!(flow.websocket.unwrap().messages.len(), 2);
    let events = recorder.events.lock().unwrap().clone();
    assert_eq!(events.last().unwrap(), "websocket_end");
}
