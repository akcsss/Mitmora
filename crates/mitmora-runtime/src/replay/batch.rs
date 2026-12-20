//! A finite in-memory sequence of replay copies. Dropping the queue cancels waits and
//! sends through the same claim guard as an individual replay.

use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use mitmora_model::{Flow, FlowId};
use tokio::{sync::mpsc, task::JoinHandle};

use crate::{FlowBatch, Runtime, ServiceError};

/// Execution settings. Intervals are measured from completion to the next attempt.
#[derive(Clone, Debug)]
pub struct ReplaySchedule {
    /// Optional absolute time. No wall-clock or time-zone conversion inside the proxy.
    pub start: Option<SystemTime>,
    /// Number of passes over the reviewed selection.
    pub repeats: u32,
    /// Pause between attempts, including the gap between passes.
    pub interval: Duration,
}

/// Outcome of one attempted request.
#[derive(Clone, Debug)]
pub struct ReplayStep {
    /// Identity of the original request.
    pub source: FlowId,
    /// New entry, absent if validation rejected the source.
    pub result: Option<FlowId>,
    /// HTTP status when the peer sent a response.
    pub status: Option<u16>,
    /// Rejection or transport error, if any.
    pub error: Option<String>,
}

/// Ordered events for progress and per-request diagnostics.
#[derive(Debug)]
pub enum ReplayEvent {
    /// A request is ready to run.
    Started,
    /// One result. Failures do not discard later entries.
    Finished(ReplayStep),
}

/// Dropping the handle releases the remaining scheduled requests.
#[derive(Debug)]
pub struct ReplayQueue {
    task: JoinHandle<()>,
    events: mpsc::UnboundedReceiver<ReplayEvent>,
}

impl ReplayQueue {
    /// Stop a pending timer, in-flight exchange and any remaining work.
    pub fn cancel(&self) {
        self.task.abort();
    }

    /// Receive progress asynchronously until the queue is exhausted.
    pub async fn next_event(&mut self) -> Option<ReplayEvent> {
        self.events.recv().await
    }

    /// Drain a ready result without blocking a desktop frame.
    pub fn poll_event(&mut self) -> Result<ReplayEvent, mpsc::error::TryRecvError> {
        self.events.try_recv()
    }
}

impl Drop for ReplayQueue {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl FlowBatch {
    /// Request descriptions in exactly the order used by the queue.
    pub fn replay_labels(&self) -> Vec<String> {
        self.flows
            .iter()
            .map(|source| match source.as_ref() {
                Flow::Http(h) => format!("{} {}", h.request.method_str(), h.request.pretty_url())
                    .chars()
                    .take(320)
                    .collect(),
                _ => source.id().to_string(),
            })
            .collect()
    }
}

impl Runtime {
    /// Schedule independent replay copies, preserving the original rows and their annotations.
    /// Spilled request bodies are materialized upfront so later store clears or evictions cannot
    /// invalidate a long-waiting scheduled queue.
    pub fn start_replay_queue(
        &self,
        batch: &FlowBatch,
        schedule: ReplaySchedule,
    ) -> Result<ReplayQueue, ServiceError> {
        let total = batch.flows.len().saturating_mul(schedule.repeats as usize);
        if !(1..=10_000).contains(&total) || schedule.interval > Duration::from_secs(86_400) {
            return Err(ServiceError::new(
                "replay_limit",
                "Select 1–10,000 attempts with at most 24 hours between attempts",
            ));
        }
        let start = schedule
            .start
            .map(|time| time.duration_since(SystemTime::now()))
            .transpose()
            .map_err(|_| ServiceError::new("replay_time", "Scheduled time is in the past"))?;
        let handle = tokio::runtime::Handle::try_current().map_err(|_| {
            ServiceError::new("replay_unavailable", "Replay requires the desktop runtime")
        })?;
        // Detach spilled request bodies before waiting so clear/evict cannot delete them.
        let frozen: Vec<Arc<Flow>> = batch
            .flows
            .iter()
            .map(|flow| {
                if let Flow::Http(http) = flow.as_ref()
                    && matches!(http.request.body, mitmora_model::Body::Spilled { .. })
                    && let Ok(bytes) = self.store.read_body(&http.request.body)
                {
                    let mut detached = http.clone();
                    detached.request.body = mitmora_model::Body::from(bytes);
                    return Arc::new(Flow::Http(detached));
                }
                Arc::clone(flow)
            })
            .collect();
        let (tx, events) = mpsc::unbounded_channel();
        let replayer = self.replayer.clone();
        let task = handle.spawn(async move {
            if let Some(delay) = start {
                tokio::time::sleep(delay).await;
            }
            for (index, source) in frozen.iter().cycle().take(total).enumerate() {
                if index != 0 && !schedule.interval.is_zero() {
                    tokio::time::sleep(schedule.interval).await;
                }
                if tx.send(ReplayEvent::Started).is_err() {
                    return;
                }
                let result = replayer.copy(Arc::clone(source)).await;
                if tx.send(ReplayEvent::Finished(result)).is_err() {
                    return;
                }
                tokio::task::yield_now().await;
            }
        });
        Ok(ReplayQueue { task, events })
    }
}

impl super::Replayer {
    async fn copy(&self, snapshot: Arc<Flow>) -> ReplayStep {
        let source = snapshot.id();
        let replay = self.clone();
        // Loading a spilled request and inserting its new record can both touch disk.
        let prepared =
            tokio::task::spawn_blocking(move || replay.start(FlowId::new(), Some(snapshot))).await;
        let request = prepared
            .map_err(|err| err.to_string())
            .and_then(|r| r.map_err(|err| err.to_string()));
        match request {
            Err(error) => ReplayStep {
                source,
                result: None,
                status: None,
                error: Some(error),
            },
            Ok(send) => {
                let flow = send.await;
                ReplayStep {
                    source,
                    result: Some(flow.id),
                    status: flow.response.map(|r| r.status_code),
                    error: flow.error.map(|e| e.msg),
                }
            }
        }
    }
}
