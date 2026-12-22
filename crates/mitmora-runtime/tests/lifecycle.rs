//! What becomes of flows in progress when the user edits or deletes them, when a listener
//! changes and when the proxy stops.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration tests and their helpers fail by panicking"
)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use mitmora_model::{Flow, FlowId, HttpFlow};
use mitmora_runtime::{
    BusEvent, EventService, FlowRecording, FlowService, ModeService, OptionService, Options,
    Runtime, RuntimeConfig, read_mitm_flow,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const EVENTS: &str = "data: one\n\ndata: two\n\n";

/// A server that starts an event stream on every connection and leaves it open.
async fn event_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0; 1024];
                let _ = stream.read(&mut buf).await;
                let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n";
                let _ = stream.write_all(format!("{head}{EVENTS}").as_bytes()).await;
                while matches!(stream.read(&mut buf).await, Ok(read) if read > 0) {}
            });
        }
    });
    port
}

fn runtime(config: RuntimeConfig) -> Runtime {
    Runtime::build(RuntimeConfig {
        options: Options {
            mode: vec!["regular@127.0.0.1:0".into()],
            ..Options::default()
        },
        ..config
    })
    .unwrap()
}

/// Starts the proxy and an event stream through it; returns once its events are recorded.
async fn stream_events(runtime: &Runtime) -> (TcpStream, FlowId) {
    let port = event_server().await;
    let address = runtime.start_managed_modes().await[0].listen_addr.unwrap();
    let mut client = TcpStream::connect(address).await.unwrap();
    let request = format!("GET http://127.0.0.1:{port}/events HTTP/1.1\r\nHost: a\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    for _ in 0..200 {
        if let Some(flow) = runtime.store().all().first()
            && let Flow::Http(http) = flow.as_ref()
            && body(http) == EVENTS.as_bytes()
        {
            return (client, flow.id());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the stream was not recorded");
}

fn body(flow: &HttpFlow) -> &[u8] {
    let response = flow.response.as_ref();
    response.map_or(&[], |response| response.body.as_bytes())
}

fn stored(runtime: &Runtime, id: FlowId) -> HttpFlow {
    match runtime.get(id).unwrap().as_ref() {
        Flow::Http(http) => http.clone(),
        other => panic!("{other:?}"),
    }
}

fn assert_stopped(flow: &HttpFlow) {
    assert!(!flow.live);
    assert_eq!(flow.error.as_ref().unwrap().msg, "Proxy stopped.");
    assert_eq!(body(flow), EVENTS.as_bytes());
}

#[tokio::test]
async fn changing_the_port_ends_flows_on_the_old_one() {
    let runtime = runtime(RuntimeConfig::default());
    let (_client, id) = stream_events(&runtime).await;
    assert!(stored(&runtime, id).live);

    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    runtime.set_proxy_port(port).await.unwrap();

    assert_stopped(&stored(&runtime, id));
    assert!(Runtime::replay(&runtime, id).is_ok());
    runtime.stop_all_modes().await;
}

#[tokio::test]
async fn a_listener_changed_in_place_serves_while_the_old_connections_end() {
    let runtime = runtime(RuntimeConfig {
        intercept: Some("~all".into()),
        ..RuntimeConfig::default()
    });
    let address = runtime.start_managed_modes().await[0].listen_addr.unwrap();
    // Nobody releases this request, so its connection takes a moment to end.
    let mut client = TcpStream::connect(address).await.unwrap();
    let request = b"GET http://127.0.0.1:9/held HTTP/1.1\r\nHost: a\r\n\r\n";
    client.write_all(request).await.unwrap();
    let mut events = runtime.subscribe();
    let id = loop {
        if let Some(flow) = runtime.store().all().first()
            && matches!(flow.as_ref(), Flow::Http(http) if http.intercepted)
        {
            break flow.id();
        }
        events.recv().await.unwrap();
    };

    let changed = async {
        while !matches!(events.recv().await.unwrap(), BusEvent::ModeChanged { .. }) {}
        assert_eq!(runtime.modes()[0].listen_addr, Some(address));
        assert!(stored(&runtime, id).live);
        TcpStream::connect(address).await.unwrap();
    };
    let (status, ()) = tokio::join!(runtime.set_proxy_lan(false), changed);
    assert_eq!(status.unwrap().listen_addr, Some(address));
    let flow = stored(&runtime, id);
    assert!(!flow.live);
    assert_eq!(flow.error.unwrap().msg, "Proxy stopped.");
    runtime.stop_all_modes().await;
}

#[tokio::test]
async fn stopping_one_mode_ends_its_flows_while_another_runs() {
    let runtime = runtime(RuntimeConfig::default());
    let (_client, id) = stream_events(&runtime).await;
    runtime.start_mode("socks5@127.0.0.1:0").await.unwrap();
    let http = runtime
        .modes()
        .into_iter()
        .find(|mode| mode.listen_addr.is_some() && mode.spec.starts_with("regular"));
    runtime.stop_mode(&http.unwrap().spec).await.unwrap();
    assert_stopped(&stored(&runtime, id));
    runtime.stop_all_modes().await;
}

#[tokio::test]
async fn recordings_include_what_was_in_progress_at_the_end() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("capture.mitm");
    let recording = Arc::new(FlowRecording::create(&path).unwrap());
    let runtime = runtime(RuntimeConfig {
        recording: Some(Arc::clone(&recording)),
        ..RuntimeConfig::default()
    });
    let (_client, _) = stream_events(&runtime).await;
    runtime.stop_all_modes().await;
    recording.finish().unwrap();

    let file = std::fs::read(&path).unwrap();
    let mut input = file.as_slice();
    let Some(Flow::Http(flow)) = read_mitm_flow(&mut input).unwrap() else {
        panic!("the flow in progress is missing");
    };
    assert_stopped(&flow);
    assert!(read_mitm_flow(&mut input).unwrap().is_none());
}

#[tokio::test]
async fn a_flow_in_progress_keeps_what_the_user_wrote() {
    let runtime = runtime(RuntimeConfig::default());
    let (client, id) = stream_events(&runtime).await;
    runtime.set_mark(id, "red".into()).unwrap();
    runtime.set_comment(id, "look here".into()).unwrap();
    // The end of the connection updates the flow once more.
    drop(client);
    for _ in 0..200 {
        if !stored(&runtime, id).live {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let flow = stored(&runtime, id);
    assert!(!flow.live);
    assert_eq!((&*flow.marked, &*flow.comment), ("red", "look here"));
    runtime.stop_all_modes().await;
}

#[tokio::test]
async fn a_removed_flow_in_progress_does_not_come_back() {
    let runtime = runtime(RuntimeConfig::default());
    let (deleted, id) = stream_events(&runtime).await;
    assert!(runtime.delete(id));
    let (cleared, _) = stream_events(&runtime).await;
    FlowService::clear(&runtime);
    drop((deleted, cleared));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(runtime.store().is_empty());
    runtime.stop_all_modes().await;
}

#[tokio::test]
async fn datagram_modes_listen_where_the_options_say_now() {
    let free = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address: SocketAddr = free.local_addr().unwrap();
    drop(free);
    let runtime = runtime(RuntimeConfig::default());
    runtime
        .set_option("listen_host", vec!["127.0.0.1".into()], false)
        .unwrap();
    runtime
        .set_option("listen_port", vec![address.port().to_string()], false)
        .unwrap();
    let status = runtime
        .start_mode("reverse:udp://127.0.0.1:9")
        .await
        .unwrap();
    assert_eq!(status.listen_addr, Some(address));
    runtime.stop_all_modes().await;
}
