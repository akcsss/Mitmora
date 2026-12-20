//! Local server replay is an explicit, in-memory source, independent of client replay.

use std::{
    collections::HashMap,
    sync::{PoisonError, RwLock},
};

use async_trait::async_trait;
use bytes::Bytes;
use mitmora_formats::mitm::read_flow;
use mitmora_model::{Flow, HttpFlow, Replay, Request, Response};
use mitmora_proxy::Addon;

use super::{Kind, Runtime, ServiceError, SessionScope, error};

#[derive(Hash, PartialEq, Eq)]
struct Key {
    method: Bytes,
    scheme: Bytes,
    host: String,
    port: u16,
    target: Bytes,
}

impl From<&Request> for Key {
    fn from(r: &Request) -> Self {
        Self {
            method: r.method.clone(),
            scheme: r.scheme.clone(),
            host: r.host.to_ascii_lowercase(),
            port: r.port,
            target: r.path.clone(),
        }
    }
}

struct Source {
    id: String,
    name: String,
    responses: HashMap<Key, (f64, Response)>,
}

/// Shared by proxy connections. No lock is held while loading a file.
#[derive(Default)]
pub(crate) struct MockResponses(RwLock<Option<Source>>);

impl MockResponses {
    pub(super) fn remove(&self, id: &str) {
        let mut active = self.0.write().unwrap_or_else(PoisonError::into_inner);
        if active.as_ref().is_some_and(|s| s.id == id) {
            *active = None;
        }
    }
}

impl Runtime {
    /// Activate one named capture. Newest capture time wins, then the last file entry.
    pub fn use_mock_session(&self, id: &str) -> Result<usize, ServiceError> {
        let mut archive = self.session(id, SessionScope::Desktop)?;
        if archive.info.kind != Kind::Named {
            return Err(error("Choose a named session as a mock source"));
        }
        let mut responses = HashMap::<Key, (f64, Response)>::new();
        let mut entries = 0;
        while let Some(flow) = read_flow(&mut archive.input).map_err(error)? {
            entries += 1;
            let Flow::Http(h) = flow else { continue };
            let Some(mut response) = h.response else {
                continue;
            };
            if h.saved_in_progress
                || h.error.is_some()
                || h.websocket.is_some()
                || h.request.is_method("CONNECT")
                || response.body.is_truncated()
                || response.status_code < 200
            {
                continue;
            }
            let key = Key::from(&h.request);
            if responses
                .get(&key)
                .is_some_and(|(ts, _)| *ts > h.timestamp_created)
            {
                continue;
            }
            // Connection framing belongs to the current client, not the archived connection.
            for header in [
                "connection",
                "proxy-connection",
                "keep-alive",
                "transfer-encoding",
                "upgrade",
                "trailer",
            ] {
                response.headers.remove(header);
            }
            if !h.request.is_method("HEAD") && !matches!(response.status_code, 204 | 304) {
                response
                    .headers
                    .set("content-length", response.body.size().to_string());
            }
            response.trailers = None;
            responses.insert(key, (h.timestamp_created, response));
        }
        archive.check_count(entries)?;
        if responses.is_empty() {
            return Err(error("No complete HTTP responses in this capture"));
        }
        let count = responses.len();
        let source = Source {
            id: id.into(),
            name: archive.info.name,
            responses,
        };
        *self
            .mock_responses
            .0
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(source);
        Ok(count)
    }

    /// Id, display name and distinct request count of the current source, if enabled.
    pub fn mock_session(&self) -> Option<(String, String, usize)> {
        self.mock_responses
            .0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|s| (s.id.clone(), s.name.clone(), s.responses.len()))
    }

    /// Stop serving saved responses for new requests.
    pub fn stop_mock_session(&self) {
        *self
            .mock_responses
            .0
            .write()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }
}

#[async_trait]
impl Addon for MockResponses {
    fn name(&self) -> &str {
        "saved_responses"
    }

    async fn request_headers(&self, flow: &mut HttpFlow) {
        // Decide before any streaming upload could contact the server.
        if flow.is_replay.is_some()
            || flow.response.is_some()
            || flow.error.is_some()
            || flow.request.headers.contains("upgrade")
        {
            return;
        }
        let active = self.0.read().unwrap_or_else(PoisonError::into_inner);
        let Some(source) = &*active else { return };
        if let Some((_, response)) = source.responses.get(&Key::from(&flow.request)) {
            let mut response = response.clone();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs_f64();
            response.timestamp_start = Some(now);
            response.timestamp_end = Some(now);
            response.http_version.clone_from(&flow.request.http_version);
            flow.is_replay = Some(Replay::Response);
            flow.response = Some(response);
        }
    }
}
