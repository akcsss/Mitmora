//! Client replay (FR-ACT-002): sending recorded requests again.
//!
//! Behaviour ported from mitmproxy `addons/clientplayback.py` (v12.2.3, MIT): the same checks
//! decide whether a flow can be replayed, and replays run one after another so that replaying
//! many flows does not flood their servers. Unlike mitmproxy there is no global queue task: a
//! replay is a future the caller runs, and the futures take turns.

pub(crate) mod batch;

use std::collections::HashSet;
use std::future::Future;
use std::sync::{Arc, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use mitmora_model::{Flow, FlowError, FlowId, HttpFlow};
use mitmora_proxy::Proxy;
use mitmora_store::FlowStore;
use tokio::sync::Mutex;

/// Why a flow cannot be replayed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReplayError {
    /// The store holds no flow with this id.
    #[error("no flow with this id")]
    NotFound,
    /// Only HTTP flows can be replayed.
    #[error("Can only replay HTTP flows.")]
    NotHttp,
    /// The flow is still in progress (or already being replayed).
    #[error("Can't replay live flow.")]
    Live,
    /// The flow is held by interception.
    #[error("Can't replay intercepted flow.")]
    Intercepted,
    /// WebSocket flows cannot be replayed.
    #[error("Can't replay WebSocket flows.")]
    WebSocket,
    /// The request body was streamed and only its beginning was kept.
    #[error("Can't replay flow with missing content.")]
    MissingContent,
}

/// Replays stored flows through the proxy engine.
#[derive(Debug, Clone)]
pub(crate) struct Replayer {
    proxy: Proxy,
    store: Arc<FlowStore>,
    /// Held by the replay that is running; fair, so replays run in the order they start.
    turn: Arc<Mutex<()>>,
    /// Flows with a replay claimed but not settled. Checking and claiming happen under this
    /// lock, so two callers cannot both start a replay from the same snapshot.
    claims: Arc<std::sync::Mutex<HashSet<FlowId>>>,
}

impl Replayer {
    pub(crate) fn new(proxy: Proxy, store: Arc<FlowStore>) -> Self {
        Self {
            proxy,
            store,
            turn: Arc::default(),
            claims: Arc::default(),
        }
    }

    /// Checks the flow and marks it as replaying in the store; the returned future sends it
    /// and yields the flow as it ended. The store follows its progress through the hooks.
    pub(crate) fn replay(
        &self,
        id: FlowId,
    ) -> Result<impl Future<Output = HttpFlow> + Send + 'static, ReplayError> {
        self.start(id, None)
    }

    /// Replays a cloned snapshot under a brand-new [`FlowId`], leaving the original flow untouched.
    pub(crate) fn replay_copy(
        &self,
        source: Arc<Flow>,
    ) -> Result<impl Future<Output = HttpFlow> + Send + 'static + use<>, ReplayError> {
        self.start(FlowId::new(), Some(source))
    }

    /// A batch supplies a frozen snapshot and fresh id, otherwise claim the live store entry.
    fn start(
        &self,
        id: FlowId,
        snapshot: Option<Arc<Flow>>,
    ) -> Result<impl Future<Output = HttpFlow> + Send + 'static + use<>, ReplayError> {
        let live_in_place = snapshot.is_none();
        // Materialize any spilled request body before taking the global claims lock.
        let stored = snapshot
            .or_else(|| self.store.get(id))
            .ok_or(ReplayError::NotFound)?;
        let Flow::Http(flow) = stored.as_ref() else {
            return Err(ReplayError::NotHttp);
        };
        check(flow)?;
        let mut flow = flow.clone();
        if flow.id != id {
            flow.id = id;
            flow.timestamp_created = now();
        }
        if matches!(flow.request.body, mitmora_model::Body::Spilled { .. }) {
            let bytes = self
                .store
                .read_body(&flow.request.body)
                .map_err(|_| ReplayError::MissingContent)?;
            flow.request.body = mitmora_model::Body::from(bytes);
        }
        {
            let mut claims = self.claims.lock().unwrap_or_else(PoisonError::into_inner);
            if claims.contains(&id) {
                return Err(ReplayError::Live);
            }
            // Re-check store state under the lock for live in-place replays.
            if live_in_place
                && let Some(current) = self.store.get(id)
                && let Flow::Http(current) = current.as_ref()
            {
                check(current)?;
            }
            flow.start_replay(now());
            claims.insert(id);
            self.store.upsert(Flow::Http(flow.clone()));
        }
        let claim = Claim {
            id,
            store: Arc::clone(&self.store),
            claims: Arc::clone(&self.claims),
            settled: false,
        };
        let (proxy, turn) = (self.proxy.clone(), Arc::clone(&self.turn));
        Ok(async move {
            // Move the whole guard in, not just the field (edition 2024 disjoint captures).
            let mut claim = claim;
            let _turn = turn.lock().await;
            let finished = proxy.replay(flow).await;
            claim.settled = true;
            finished
        })
    }
}

/// A started replay. Dropping it before the replay finished (the future was cancelled or never
/// polled) settles the stored flow as failed instead of leaving it live forever.
struct Claim {
    id: FlowId,
    store: Arc<FlowStore>,
    claims: Arc<std::sync::Mutex<HashSet<FlowId>>>,
    settled: bool,
}

impl Drop for Claim {
    fn drop(&mut self) {
        if !self.settled {
            self.store.update_runtime_state(self.id, |flow| {
                if let Flow::Http(http) = flow
                    && http.live
                {
                    http.live = false;
                    http.error = Some(FlowError {
                        msg: "Replay cancelled.".to_owned(),
                        timestamp: now(),
                    });
                }
            });
        }
        self.claims
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
    }
}

/// Checks whether a (possibly edited) flow can be replayed, without starting anything.
pub(crate) fn check_replayable(flow: &HttpFlow) -> Result<(), ReplayError> {
    check(flow)
}

fn check(flow: &HttpFlow) -> Result<(), ReplayError> {
    if flow.intercepted {
        Err(ReplayError::Intercepted)
    } else if flow.live {
        Err(ReplayError::Live)
    } else if flow.websocket.is_some() {
        Err(ReplayError::WebSocket)
    } else if flow.request.body.is_truncated() {
        Err(ReplayError::MissingContent)
    } else {
        Ok(())
    }
}

/// Seconds since the Unix epoch.
fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |elapsed| elapsed.as_secs_f64())
}
