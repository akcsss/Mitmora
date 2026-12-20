//! Replaying stored flows through the runtime.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration tests fail by panicking"
)]

use std::time::Duration;

use mitmora_model::{Flow, FlowId, HttpFlow, Replay};
use mitmora_runtime::{Options, ReplayError, Runtime, RuntimeConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A server answering every request with `hit <n>`, n counting its connections.
async fn counting_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut hits = 0;
        while let Ok((mut stream, _)) = listener.accept().await {
            hits += 1;
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0u8; 1];
                if stream.read(&mut byte).await.unwrap() == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            let body = format!("hit {hits}");
            let reply = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    port
}

fn stored(runtime: &Runtime, id: FlowId) -> HttpFlow {
    match runtime.store().get(id).unwrap().as_ref() {
        Flow::Http(flow) => flow.clone(),
        other => panic!("{other:?}"),
    }
}

/// Waits for the one stored flow to finish and returns its id.
async fn finished(runtime: &Runtime) -> FlowId {
    for _ in 0..200 {
        if let [flow] = &runtime.store().list(0, 10)[..]
            && let Flow::Http(flow) = flow.as_ref()
            && !flow.live
        {
            return flow.id;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no flow finished");
}

#[tokio::test]
async fn stored_flows_are_replayed_without_interception() {
    let port = counting_server().await;
    let runtime = Runtime::build(RuntimeConfig {
        options: Options {
            listen_port: Some(0),
            ..Options::default()
        },
        ..RuntimeConfig::default()
    })
    .unwrap();
    let proxy = runtime.start().await.unwrap();
    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let request = format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: x\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let id = finished(&runtime).await;
    runtime.interception().set_filter(Some("~all")).unwrap();

    let replay = runtime.replay(id).unwrap();
    assert!(
        stored(&runtime, id).live,
        "the store shows the replay at once"
    );
    assert_eq!(runtime.replay(id).err(), Some(ReplayError::Live));
    let replayed = replay.await;

    assert_eq!(replayed.is_replay, Some(Replay::Request));
    let body = replayed.response.unwrap().body.to_bytes();
    assert_eq!(&body[..], b"hit 2", "replays are not intercepted");
    let stored = stored(&runtime, id);
    assert!(!stored.live && stored.response.is_some());
    assert_eq!(
        runtime.replay(FlowId::new()).err(),
        Some(ReplayError::NotFound)
    );
    proxy.shutdown().await;
}

#[tokio::test]
async fn dropping_an_unpolled_replay_settles_the_flow_and_releases_the_claim() {
    let port = counting_server().await;
    let runtime = Runtime::build(RuntimeConfig {
        options: Options {
            listen_port: Some(0),
            ..Options::default()
        },
        ..RuntimeConfig::default()
    })
    .unwrap();
    let proxy = runtime.start().await.unwrap();
    let mut client = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let request = format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: x\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let id = finished(&runtime).await;

    let replay = runtime.replay(id).unwrap();
    assert!(stored(&runtime, id).live);
    drop(replay);
    let settled = stored(&runtime, id);
    assert!(!settled.live, "a cancelled replay must not stay live");
    assert!(settled.error.is_some());

    // The claim is released: the flow can be replayed again and completes.
    let replayed = runtime.replay(id).unwrap().await;
    assert!(replayed.response.is_some());
    proxy.shutdown().await;
}

async fn get(proxy: std::net::SocketAddr, port: u16, path: &str) -> String {
    let mut client = TcpStream::connect(proxy).await.unwrap();
    let request = format!(
        "GET http://127.0.0.1:{port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let mut out = String::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_string(&mut out))
        .await
        .unwrap()
        .unwrap();
    out
}

#[tokio::test]
async fn server_replay_prefers_the_newest_complete_response_and_never_captures_client_replay() {
    use mitmora_runtime::{FlowService, sessions::SaveAs};

    let dir = tempfile::tempdir().unwrap();
    let runtime = Runtime::build(RuntimeConfig {
        data_dir: Some(dir.path().into()),
        options: Options {
            listen_port: Some(0),
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    let proxy = runtime.start().await.unwrap();
    let port = counting_server().await;
    let addr = proxy.local_addr();
    assert!(get(addr, port, "/one?x=1").await.ends_with("hit 1"));
    let id = finished(&runtime).await;
    let mut newest = stored(&runtime, id);
    newest.id = FlowId::new();
    newest.timestamp_created += 10.;
    newest.response.as_mut().unwrap().set_body("from disk");
    let mut partial = newest.clone();
    partial.id = FlowId::new();
    partial.timestamp_created += 10.;
    partial.response.as_mut().unwrap().body = mitmora_model::Body::Truncated {
        size: 50,
        prefix: "partial".into(),
    };
    let mut unfinished = newest.clone();
    unfinished.id = FlowId::new();
    unfinished.timestamp_created += 20.;
    unfinished.live = true;
    unfinished
        .response
        .as_mut()
        .unwrap()
        .set_body("still receiving");
    runtime.store().upsert(Flow::Http(newest));
    runtime.store().upsert(Flow::Http(partial));
    runtime.store().upsert(Flow::Http(unfinished));
    let entry = runtime
        .save_session(SaveAs::Named("mock".into()), &runtime.prepare_export(None))
        .unwrap();
    assert_eq!(runtime.use_mock_session(&entry.id).unwrap(), 1);
    assert!(get(addr, port, "/one?x=1").await.ends_with("from disk"));
    assert!(
        runtime
            .all_flows()
            .iter()
            .any(|f| matches!(f.as_ref(), Flow::Http(h) if h.is_replay == Some(Replay::Response)))
    );
    // The match caused no upstream request. Even a query change misses.
    assert!(get(addr, port, "/one?x=2").await.ends_with("hit 2"));
    let replay = runtime.replay(id).unwrap().await;
    assert_eq!(replay.response.unwrap().body.as_bytes(), b"hit 3");
    runtime.delete_session(&entry.id).unwrap();
    assert!(runtime.mock_session().is_none());
    assert!(get(addr, port, "/one?x=1").await.ends_with("hit 4"));
    proxy.shutdown().await;
}

#[tokio::test]
async fn replay_queue_keeps_originals_order_and_per_entry_results_and_cancels_before_sending() {
    use mitmora_runtime::{FlowService, ReplayEvent, ReplaySchedule};
    use std::time::{Instant, SystemTime};

    let port = counting_server().await;
    let runtime = Runtime::build(RuntimeConfig {
        options: Options {
            listen_port: Some(0),
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    let proxy = runtime.start().await.unwrap();
    let addr = proxy.local_addr();
    get(addr, port, "/one").await;
    let first = finished(&runtime).await;
    get(addr, port, "/two").await;
    let second = runtime
        .all_flows()
        .iter()
        .find(|f| f.id() != first)
        .unwrap()
        .id();
    let mut invalid = stored(&runtime, first);
    invalid.id = FlowId::new();
    invalid.request.body = mitmora_model::Body::Truncated {
        size: 9,
        prefix: "x".into(),
    };
    let missing = invalid.id;
    runtime.store().upsert(Flow::Http(invalid));
    let plan = ReplaySchedule {
        start: Some(SystemTime::now() + Duration::from_millis(120)),
        repeats: 2,
        interval: Duration::from_millis(15),
    };
    let start = Instant::now();
    let mut queue = runtime
        .start_replay_queue(
            &runtime.prepare_export(Some(&[second, missing, first])),
            plan,
        )
        .unwrap();
    let mut results = Vec::new();
    while let Some(event) = queue.next_event().await {
        if let ReplayEvent::Finished(result) = event {
            results.push(result);
        }
    }
    assert!(start.elapsed() >= Duration::from_millis(180));
    assert_eq!(
        results.iter().map(|s| s.source).collect::<Vec<_>>(),
        [second, missing, first, second, missing, first]
    );
    for step in &results {
        if step.source == missing {
            assert!(step.error.is_some() && step.result.is_none());
        } else {
            assert_eq!(step.status, Some(200));
            assert_ne!(step.result.unwrap(), step.source);
        }
    }
    assert_eq!(
        stored(&runtime, first).response.unwrap().body.as_bytes(),
        b"hit 1"
    );
    let future = ReplaySchedule {
        start: Some(SystemTime::now() + Duration::from_secs(60)),
        repeats: 1,
        interval: Duration::ZERO,
    };
    let mut queue = runtime
        .start_replay_queue(&runtime.prepare_export(Some(&[first])), future)
        .unwrap();
    queue.cancel();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), queue.next_event())
            .await
            .unwrap()
            .is_none()
    );
    assert!(get(addr, port, "/check").await.ends_with("hit 7"));
    proxy.shutdown().await;
}

#[tokio::test]
async fn scheduled_replay_materializes_spilled_request_bodies_before_clear() {
    use mitmora_runtime::{FlowService, ReplayEvent, ReplaySchedule, SpillConfig};

    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let received_bg = std::sync::Arc::clone(&received);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0u8; 1];
                if stream.read(&mut byte).await.unwrap() == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            let head_str = String::from_utf8_lossy(&head);
            let len: usize = head_str
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())?
                })
                .unwrap_or(0);
            let mut body = vec![0u8; len];
            stream.read_exact(&mut body).await.unwrap();
            received_bg.lock().unwrap().push(body);
            let reply = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";
            stream.write_all(reply).await.unwrap();
        }
    });

    let runtime = Runtime::build(RuntimeConfig {
        options: Options {
            listen_port: Some(0),
            ..Default::default()
        },
        spill: Some(SpillConfig {
            dir: dir.path().join("spill"),
            threshold_bytes: 4,
        }),
        ..Default::default()
    })
    .unwrap();
    let proxy = runtime.start().await.unwrap();
    let addr = proxy.local_addr();
    let mut client = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST http://127.0.0.1:{port}/spilled HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 16\r\nConnection: close\r\n\r\n0123456789abcdef"
    );
    client.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    client.read_to_string(&mut out).await.unwrap();
    let id = finished(&runtime).await;
    assert!(stored(&runtime, id).request.body.spilled_path().is_some());

    let batch = runtime.prepare_export(Some(&[id]));
    let schedule = ReplaySchedule {
        start: Some(std::time::SystemTime::now() + Duration::from_millis(60)),
        repeats: 1,
        interval: Duration::ZERO,
    };
    let mut queue = runtime.start_replay_queue(&batch, schedule).unwrap();
    // Clearing the store deletes the original spill file while the queue is waiting.
    runtime.clear();
    let mut results = Vec::new();
    while let Some(event) = queue.next_event().await {
        if let ReplayEvent::Finished(step) = event {
            results.push(step);
        }
    }
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].error, None);
    assert_eq!(results[0].status, Some(200));
    let bodies = received.lock().unwrap().clone();
    assert_eq!(
        bodies,
        vec![b"0123456789abcdef".to_vec(), b"0123456789abcdef".to_vec()]
    );
    proxy.shutdown().await;
}
