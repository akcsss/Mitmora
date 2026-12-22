//! The addon that records flow snapshots into the store and forwards events to the bus
//! (ADR-0006, FR-TLS-006).

use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use mitmora_model::{Body, Flow, HttpFlow, TcpFlow};
use mitmora_plugins::{BusEvent, MessageBus};
use mitmora_proxy::{Addon, TlsFailedData};
use mitmora_store::{FlowStore, StoreEvent};

use crate::{FlowRecording, service::TlsFailureRecord};

/// Maximum number of recent TLS client handshake failures kept in memory.
const MAX_TLS_FAILURES: usize = 64;

/// Shared bounded list of recent client TLS handshake failures (FR-TLS-006).
#[derive(Debug, Default)]
pub(crate) struct TlsFailureLog {
    records: Mutex<Vec<TlsFailureRecord>>,
}

impl TlsFailureLog {
    pub(crate) fn push(&self, record: TlsFailureRecord) {
        let mut guard = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(position) = guard.iter().position(|item| {
            item.source == record.source && item.host == record.host && item.port == record.port
        }) {
            guard.remove(position);
        }
        guard.push(record);
        if guard.len() > MAX_TLS_FAILURES {
            guard.remove(0);
        }
    }

    pub(crate) fn list(&self) -> Vec<TlsFailureRecord> {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn mark_ignored(&self, host: &str, port: u16) {
        let mut guard = self.records.lock().unwrap_or_else(PoisonError::into_inner);
        for item in guard.iter_mut() {
            if item.host.eq_ignore_ascii_case(host) && item.port == port {
                item.ignored = true;
            }
        }
    }
}

/// Bridges a single [`StoreEvent`] onto the [`MessageBus`].
pub(crate) fn publish_store_event(bus: &MessageBus, event: StoreEvent) {
    let bus_event = match event {
        StoreEvent::Added(flow) => BusEvent::FlowAdded(flow),
        StoreEvent::Updated(flow) => BusEvent::FlowUpdated(flow),
        StoreEvent::Removed(id) => BusEvent::FlowRemoved(id),
        StoreEvent::Cleared => BusEvent::FlowsCleared,
    };
    bus.publish(bus_event);
}

/// Writes a snapshot of the flow into the store at every stage that changes what users see.
/// Must be the last addon in the chain so it records the result of all other addons.
#[derive(Debug)]
pub(crate) struct StoreRecorder {
    store: Arc<FlowStore>,
    bus: MessageBus,
    tls_failures: Arc<TlsFailureLog>,
    recording: Option<Arc<FlowRecording>>,
}

impl StoreRecorder {
    pub(crate) fn new(
        store: Arc<FlowStore>,
        bus: MessageBus,
        tls_failures: Arc<TlsFailureLog>,
    ) -> Self {
        Self {
            store,
            bus,
            tls_failures,
            recording: None,
        }
    }

    pub(crate) fn with_recording(mut self, recording: Option<Arc<FlowRecording>>) -> Self {
        self.recording = recording;
        self
    }

    fn http(&self, flow: &mut HttpFlow, stage: Stage) {
        if flow.record {
            self.record(Flow::Http(flow.clone()), stage);
        }
        if flow.intercepted && (!flow.record || self.store.get(flow.id).is_none()) {
            flow.intercepted = false;
        }
    }

    fn tcp(&self, flow: &TcpFlow, stage: Stage) {
        if flow.record {
            self.record(Flow::Tcp(flow.clone()), stage);
        }
    }

    fn record(&self, flow: Flow, stage: Stage) {
        if let Some(recording) = self.recording.as_ref().filter(|_| stage == Stage::Finished) {
            // The recording logs a failure and reports it when it is finished.
            let _ = recording.add(&flow);
        }
        // A kill only settles a previously recorded exchange. The store lock makes
        // this atomic with deleting or clearing it while the proxy wakes up.
        if stage == Stage::Finished
            && let Flow::Http(http) = &flow
            && let Some(error) = http.error.as_ref().filter(|err| err.is_kill())
        {
            self.store.update_runtime_state(http.id, |stored| {
                if let Flow::Http(stored) = stored {
                    stored.kill(error.timestamp);
                }
            });
        } else if stage == Stage::Started && self.store.get(flow.id()).is_none() {
            self.store.upsert(flow);
        } else {
            // Also a replay, which starts over in a flow that is there already.
            self.store.refresh(flow);
        }
    }
}

/// How far the proxy has got with a flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Started,
    Ongoing,
    Finished,
}

#[async_trait]
impl Addon for StoreRecorder {
    fn name(&self) -> &str {
        "store_recorder"
    }

    async fn tls_failed_client(&self, data: &TlsFailedData) {
        let host = data.sni.clone().unwrap_or_else(|| data.host.clone());
        self.tls_failures.push(TlsFailureRecord {
            source: Some(data.client.peername.ip().to_canonical()),
            host: host.clone(),
            port: data.port,
            sni: data.sni.clone(),
            error: data.error.clone(),
            timestamp: data.timestamp,
            ignored: false,
        });
        self.bus.publish(BusEvent::TlsHandshakeFailed {
            host,
            port: data.port,
            sni: data.sni.clone(),
            error: data.error.clone(),
            timestamp: data.timestamp,
        });
    }

    async fn request_headers(&self, flow: &mut HttpFlow) {
        self.http(flow, Stage::Started);
    }

    async fn request(&self, flow: &mut HttpFlow) {
        self.http(flow, Stage::Ongoing);
    }

    /// Recorded so a streamed download shows its status and headers while the body is
    /// still arriving, not only once it is complete.
    async fn response_headers(&self, flow: &mut HttpFlow) {
        self.http(flow, Stage::Ongoing);
    }

    fn response_body_progress(&self, flow: &HttpFlow, body: Body) {
        if !flow.record {
            return;
        }
        let mut snapshot = flow.clone();
        if let Some(response) = &mut snapshot.response {
            response.stream = true;
            response.body = body;
        }
        self.record(Flow::Http(snapshot), Stage::Ongoing);
    }

    async fn response(&self, flow: &mut HttpFlow) {
        let stage = match flow.websocket {
            Some(_) => Stage::Ongoing,
            None => Stage::Finished,
        };
        self.http(flow, stage);
    }

    async fn error(&self, flow: &mut HttpFlow) {
        self.http(flow, Stage::Finished);
    }

    async fn websocket_message(&self, flow: &mut HttpFlow) {
        self.http(flow, Stage::Ongoing);
    }

    async fn websocket_end(&self, flow: &mut HttpFlow) {
        self.http(flow, Stage::Finished);
    }

    async fn tcp_start(&self, flow: &mut TcpFlow) {
        self.tcp(flow, Stage::Started);
    }

    async fn tcp_message(&self, flow: &mut TcpFlow) {
        self.tcp(flow, Stage::Ongoing);
    }

    async fn tcp_end(&self, flow: &mut TcpFlow) {
        self.tcp(flow, Stage::Finished);
    }

    async fn tcp_error(&self, flow: &mut TcpFlow) {
        self.tcp(flow, Stage::Finished);
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use bytes::Bytes;
    use mitmora_model::{Body, ClientConn, Headers, Request, Response, ServerConn, TcpMessage};
    use mitmora_store::StoreLimits;

    use super::*;

    #[tokio::test]
    async fn tcp_flows_are_stored_as_they_progress() {
        let store = Arc::new(FlowStore::new(StoreLimits::default()));
        let bus = MessageBus::new();
        let failures = Arc::new(TlsFailureLog::default());
        let recorder = StoreRecorder::new(Arc::clone(&store), bus, failures);
        let address = SocketAddr::from(([127, 0, 0, 1], 1));
        let client = ClientConn::new(address, address, 0.0);
        let mut flow = TcpFlow::new(client, ServerConn::new(None), 0.0);

        recorder.tcp_start(&mut flow).await;
        flow.messages.push(TcpMessage {
            from_client: true,
            content: "hi".into(),
            timestamp: 0.0,
        });
        recorder.tcp_message(&mut flow).await;

        assert_eq!(store.len(), 1);
        let stored = store.get(flow.id).unwrap();
        assert!(matches!(&*stored, Flow::Tcp(tcp) if tcp.messages.len() == 1));
    }

    #[tokio::test]
    async fn a_response_head_is_stored_before_its_body_arrives() {
        let store = Arc::new(FlowStore::new(StoreLimits::default()));
        let failures = Arc::new(TlsFailureLog::default());
        let recorder = StoreRecorder::new(Arc::clone(&store), MessageBus::new(), failures);
        let address = SocketAddr::from(([127, 0, 0, 1], 1));
        let request = Request {
            host: "downloads.mitmora.com".into(),
            port: 443,
            method: Bytes::from_static(b"GET"),
            scheme: Bytes::from_static(b"https"),
            authority: Bytes::new(),
            path: Bytes::from_static(b"/large.bin"),
            http_version: Bytes::from_static(b"HTTP/2.0"),
            headers: Headers::new(),
            body: Body::Empty,
            trailers: None,
            stream: false,
            timestamp_start: Some(0.0),
            timestamp_end: Some(0.0),
        };
        let client = ClientConn::new(address, address, 0.0);
        let mut flow = HttpFlow::new(client, ServerConn::new(None), request, 0.0);
        recorder.request_headers(&mut flow).await;
        flow.response = Some(Response::new(206, Headers::new(), Body::Empty));
        recorder.response_headers(&mut flow).await;

        let stored = store.get(flow.id).unwrap();
        let Flow::Http(stored) = &*stored else {
            panic!("expected an HTTP flow");
        };
        assert!(stored.live);
        assert_eq!(stored.response.as_ref().map(|r| r.status_code), Some(206));
    }

    #[tokio::test]
    async fn recording_keeps_completed_flows_after_the_store_evicts_them() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("capture.mitm");
        let recording = Arc::new(FlowRecording::create(&path).unwrap());
        let store = Arc::new(FlowStore::new(StoreLimits {
            max_flows: 1,
            ..StoreLimits::default()
        }));
        let recorder = StoreRecorder::new(
            Arc::clone(&store),
            MessageBus::new(),
            Arc::new(TlsFailureLog::default()),
        )
        .with_recording(Some(Arc::clone(&recording)));
        let address = SocketAddr::from(([127, 0, 0, 1], 1));
        let mut ids = Vec::new();
        for payload in ["first", "second"] {
            let client = ClientConn::new(address, address, 0.0);
            let mut flow = TcpFlow::new(client, ServerConn::new(None), 0.0);
            ids.push(flow.id);
            recorder.tcp_start(&mut flow).await;
            flow.messages.push(TcpMessage {
                from_client: true,
                content: payload.into(),
                timestamp: 0.0,
            });
            recorder.tcp_message(&mut flow).await;
            flow.live = false;
            recorder.tcp_end(&mut flow).await;
        }
        assert_eq!(store.len(), 1);
        recording.finish().unwrap();
        let data = std::fs::read(path).unwrap();
        let mut input = data.as_slice();
        for id in ids {
            let flow = crate::read_mitm_flow(&mut input).unwrap().unwrap();
            assert_eq!(flow.id(), id);
            assert!(matches!(flow, Flow::Tcp(flow) if flow.messages.len() == 1));
        }
        assert!(crate::read_mitm_flow(&mut input).unwrap().is_none());
    }
}
