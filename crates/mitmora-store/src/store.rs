//! The in-memory flow store with optional body spilling to disk.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::Bytes;
use mitmora_model::{Body, Flow, FlowId};
use tokio::sync::broadcast;

/// Capacity of the event channel; slower subscribers receive `Lagged` and reload.
const EVENT_CAPACITY: usize = 4096;

/// When the store starts evicting the oldest flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreLimits {
    /// Maximum number of flows kept.
    pub max_flows: usize,
    /// Maximum total size of all message bodies held in memory, in bytes.
    pub max_body_bytes: usize,
}

impl Default for StoreLimits {
    /// 50 000 flows or 1 GiB of bodies (NFR-PERF-006).
    fn default() -> Self {
        Self {
            max_flows: 50_000,
            max_body_bytes: 1 << 30,
        }
    }
}

/// One consistent snapshot of current capacity and losses since the last clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreUsage {
    /// Capacity applied to subsequent inserts.
    pub limits: StoreLimits,
    /// Currently retained flows.
    pub flows: usize,
    /// Resident body bytes, including undo snapshots.
    pub body_bytes: usize,
    /// Flows removed by the count or memory budget, excluding user deletes.
    pub evicted: u64,
}

/// An accepted edit: the new snapshot and the events published for it.
type Committed = (Arc<Flow>, Vec<StoreEvent>);

/// Configuration for spilling large in-memory bodies to temporary files (ADR-0006).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpillConfig {
    /// Directory where spilled body files are written (created on demand).
    pub dir: PathBuf,
    /// Bodies strictly larger than this many bytes are written to disk.
    pub threshold_bytes: usize,
}

/// A change to the store.
#[derive(Debug, Clone)]
pub enum StoreEvent {
    /// A new flow was added.
    Added(Arc<Flow>),
    /// An existing flow was replaced by a newer snapshot.
    Updated(Arc<Flow>),
    /// A flow was removed (explicitly or by eviction).
    Removed(FlowId),
    /// All flows were removed.
    Cleared,
}

#[derive(Debug, Default)]
struct Inner {
    limits: StoreLimits,
    evicted: u64,
    /// Creation order: sequence number → id.
    order: BTreeMap<u64, FlowId>,
    /// id → (sequence number, snapshot).
    flows: HashMap<FlowId, (u64, Arc<Flow>)>,
    /// Pre-edit snapshots so user edits can be reverted (FR-ACT-003).
    originals: HashMap<FlowId, Arc<Flow>>,
    /// Reference count for spilled body files so shared originals/duplicates are kept alive.
    spill_refs: HashMap<PathBuf, usize>,
    next_seq: u64,
    body_bytes: usize,
}

/// Synchronous callback invoked whenever the store mutates.
pub type EventSink = Arc<dyn Fn(StoreEvent) + Send + Sync>;

/// Thread-safe flow store. Share it with `Arc`.
pub struct FlowStore {
    spill: Option<SpillConfig>,
    next_spill_id: AtomicU64,
    inner: Mutex<Inner>,
    events: broadcast::Sender<StoreEvent>,
    sink: Option<EventSink>,
}

impl std::fmt::Debug for FlowStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowStore")
            .field("limits", &self.usage().limits)
            .field("spill", &self.spill)
            .field("has_sink", &self.sink.is_some())
            .finish()
    }
}

impl Default for FlowStore {
    fn default() -> Self {
        Self::new(StoreLimits::default())
    }
}

impl Drop for FlowStore {
    fn drop(&mut self) {
        let inner = self.lock();
        for path in inner.spill_refs.keys() {
            let _ = fs::remove_file(path);
        }
    }
}

enum CommitOutcome {
    Committed(Committed),
    Conflict,
    Rejected,
}

impl FlowStore {
    /// Creates an empty in-memory store without body spilling.
    pub fn new(limits: StoreLimits) -> Self {
        Self::with_spill(limits, None)
    }

    /// Creates an empty store that optionally spills large bodies to `spill.dir`.
    pub fn with_spill(limits: StoreLimits, spill: Option<SpillConfig>) -> Self {
        Self::with_spill_and_sink(limits, spill, None)
    }

    /// Creates an empty store with optional disk spilling and a synchronous event sink invoked
    /// for every mutation (add, update, eviction, remove, clear) outside the store lock.
    pub fn with_spill_and_sink(
        limits: StoreLimits,
        spill: Option<SpillConfig>,
        sink: Option<EventSink>,
    ) -> Self {
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        Self {
            spill,
            next_spill_id: AtomicU64::new(1),
            inner: Mutex::new(Inner {
                limits,
                ..Inner::default()
            }),
            events,
            sink,
        }
    }

    /// Subscribes to change events. A receiver that falls behind gets
    /// `RecvError::Lagged` and should reload with [`FlowStore::list`].
    pub fn subscribe(&self) -> broadcast::Receiver<StoreEvent> {
        self.events.subscribe()
    }

    /// Reads the raw bytes of `body`, loading from disk if it was spilled.
    pub fn read_body(&self, body: &Body) -> io::Result<Bytes> {
        match body {
            Body::Spilled { path, .. } => fs::read(path).map(Bytes::from),
            other => Ok(other.to_bytes()),
        }
    }

    /// Adds a flow, or replaces the stored snapshot with the same id, then evicts the oldest
    /// flows while the limits are exceeded.
    pub fn upsert(&self, flow: Flow) {
        let _ = self.upsert_with_events(flow);
    }

    /// Like [`FlowStore::upsert`], also returning the exact events emitted (including any
    /// evictions) so callers can bridge them onto another bus synchronously.
    pub fn upsert_with_events(&self, mut flow: Flow) -> Vec<StoreEvent> {
        self.maybe_spill_flow(&mut flow);
        let flow = Arc::new(flow);
        let id = flow.id();
        let mut events = Vec::new();
        let mut to_delete = Vec::new();
        {
            let mut inner = self.lock();
            retain_spills(&mut inner, &flow);
            let original_bytes = inner
                .originals
                .get(&id)
                .map_or(0, |original| original.body_size());
            if inner.limits.max_flows == 0
                || flow.body_size().saturating_add(original_bytes) > inner.limits.max_body_bytes
            {
                if Self::remove_locked(&mut inner, id, &mut to_delete) {
                    inner.evicted += 1;
                    events.push(StoreEvent::Removed(id));
                }
                release_spills(&mut inner, &flow, &mut to_delete);
            } else {
                inner.body_bytes += flow.body_size();
                if let Some((seq, old)) = inner.flows.get(&id).cloned() {
                    inner.body_bytes -= old.body_size();
                    release_spills(&mut inner, &old, &mut to_delete);
                    inner.flows.insert(id, (seq, Arc::clone(&flow)));
                    events.push(StoreEvent::Updated(flow));
                } else {
                    let seq = inner.next_seq;
                    inner.next_seq += 1;
                    inner.order.insert(seq, id);
                    inner.flows.insert(id, (seq, Arc::clone(&flow)));
                    events.push(StoreEvent::Added(flow));
                }
                Self::evict(&mut inner, &mut events, &mut to_delete);
            }
        }
        delete_files(to_delete);
        self.publish(events.clone());
        events
    }

    /// Applies an in-place user edit to a stored flow, saving the pre-edit snapshot on the
    /// first edit so [`FlowStore::revert`] can undo it.
    pub fn mutate(&self, id: FlowId, edit: impl FnMut(&mut Flow)) -> Option<Arc<Flow>> {
        self.mutate_with_events(id, edit).map(|(flow, _)| flow)
    }

    /// Applies `edit` to flow `id` using optimistic concurrency (`Arc::ptr_eq` CAS retry up to
    /// 4 attempts) so concurrent recorder or UI updates are never silently overwritten by a
    /// stale snapshot. Returns the updated flow and store events, or `None` if the flow does not
    /// exist, exceeded the body budget, or remained contended.
    pub fn mutate_with_events(
        &self,
        id: FlowId,
        mut edit: impl FnMut(&mut Flow),
    ) -> Option<(Arc<Flow>, Vec<StoreEvent>)> {
        let outcome: Result<_, std::convert::Infallible> =
            self.try_mutate_with_events(id, |flow| {
                edit(flow);
                Ok(())
            });
        match outcome {
            Ok(result) => result,
        }
    }

    /// Like [`FlowStore::mutate_with_events`], but the edit may fail: on `Err` nothing is
    /// committed, no undo snapshot is taken and no event is published.
    pub fn try_mutate_with_events<E>(
        &self,
        id: FlowId,
        mut edit: impl FnMut(&mut Flow) -> Result<(), E>,
    ) -> Result<Option<Committed>, E> {
        const MAX_CAS_RETRIES: usize = 4;
        for _ in 0..MAX_CAS_RETRIES {
            let Some(base) = ({
                let inner = self.lock();
                inner.flows.get(&id).map(|(_, f)| Arc::clone(f))
            }) else {
                return Ok(None);
            };
            let mut updated = (*base).clone();
            edit(&mut updated)?;
            match self.commit_edit_if_unchanged(id, &base, updated) {
                CommitOutcome::Committed(committed) => return Ok(Some(committed)),
                CommitOutcome::Conflict => continue,
                CommitOutcome::Rejected => return Ok(None),
            }
        }
        Ok(None)
    }

    /// Updates runtime lifecycle state (e.g. cancelling a replay or settling flows when a mode
    /// stops) without creating or altering the user's undo snapshot (`originals`).
    pub fn update_runtime_state(
        &self,
        id: FlowId,
        update: impl FnOnce(&mut Flow),
    ) -> Option<Arc<Flow>> {
        let mut to_delete = Vec::new();
        let updated = {
            let mut inner = self.lock();
            let (seq, old) = inner.flows.get(&id).cloned()?;
            let mut next = (*old).clone();
            update(&mut next);
            let next = Arc::new(next);
            retain_spills(&mut inner, &next);
            inner.body_bytes += next.body_size();
            inner.body_bytes -= old.body_size();
            release_spills(&mut inner, &old, &mut to_delete);
            inner.flows.insert(id, (seq, Arc::clone(&next)));
            next
        };
        delete_files(to_delete);
        self.publish(vec![StoreEvent::Updated(Arc::clone(&updated))]);
        Some(updated)
    }

    fn commit_edit_if_unchanged(
        &self,
        id: FlowId,
        expected: &Arc<Flow>,
        mut updated: Flow,
    ) -> CommitOutcome {
        self.maybe_spill_flow(&mut updated);
        let updated = Arc::new(updated);

        let mut to_delete = Vec::new();
        let mut events = Vec::new();
        let outcome = {
            let mut inner = self.lock();
            retain_spills(&mut inner, &updated);
            let outcome = if let Some((seq, old)) = inner.flows.get(&id).cloned() {
                if !Arc::ptr_eq(&old, expected) {
                    CommitOutcome::Conflict
                } else {
                    let original = inner.originals.get(&id).unwrap_or(&old);
                    if original.body_size().saturating_add(updated.body_size())
                        > inner.limits.max_body_bytes
                    {
                        CommitOutcome::Rejected
                    } else {
                        if !inner.originals.contains_key(&id) {
                            retain_spills(&mut inner, &old);
                            inner.body_bytes += old.body_size();
                            inner.originals.insert(id, Arc::clone(&old));
                        }
                        inner.body_bytes += updated.body_size();
                        inner.body_bytes -= old.body_size();
                        release_spills(&mut inner, &old, &mut to_delete);
                        inner.flows.insert(id, (seq, Arc::clone(&updated)));
                        events.push(StoreEvent::Updated(Arc::clone(&updated)));
                        Self::evict(&mut inner, &mut events, &mut to_delete);
                        CommitOutcome::Committed((Arc::clone(&updated), events.clone()))
                    }
                }
            } else {
                CommitOutcome::Rejected
            };
            if !matches!(outcome, CommitOutcome::Committed(_)) {
                release_spills(&mut inner, &updated, &mut to_delete);
            }
            outcome
        };
        delete_files(to_delete);
        if matches!(outcome, CommitOutcome::Committed(_)) {
            self.publish(events);
        }
        outcome
    }

    /// Whether the flow has user edits that can be undone with [`FlowStore::revert`].
    pub fn is_modified(&self, id: FlowId) -> bool {
        self.lock().originals.contains_key(&id)
    }

    /// Restores a flow to its snapshot before the first [`FlowStore::mutate`] call, while
    /// preserving the current user-facing annotations (`marked` and `comment`).
    pub fn revert(&self, id: FlowId) -> Option<Arc<Flow>> {
        let mut to_delete = Vec::new();
        let restored = {
            let mut inner = self.lock();
            let original = inner.originals.remove(&id)?;
            let Some((seq, current)) = inner.flows.get(&id).cloned() else {
                release_spills(&mut inner, &original, &mut to_delete);
                return None;
            };
            let restored = preserve_annotations(&original, &current);
            inner.body_bytes -= current.body_size();
            release_spills(&mut inner, &current, &mut to_delete);
            inner.flows.insert(id, (seq, Arc::clone(&restored)));
            restored
        };
        delete_files(to_delete);
        self.publish(vec![StoreEvent::Updated(Arc::clone(&restored))]);
        Some(restored)
    }

    /// Duplicates a stored flow under a fresh [`FlowId`] (FR-ACT-003).
    pub fn duplicate(&self, id: FlowId) -> Option<Arc<Flow>> {
        self.duplicate_with_events(id).map(|(flow, _)| flow)
    }

    /// Duplicates a stored flow and returns the published store events.
    pub fn duplicate_with_events(&self, id: FlowId) -> Option<(Arc<Flow>, Vec<StoreEvent>)> {
        let mut copy = {
            let inner = self.lock();
            inner.flows.get(&id).map(|(_, f)| (**f).clone())?
        };
        match &mut copy {
            Flow::Http(http) => {
                http.id = FlowId::new();
                http.live = false;
                http.intercepted = false;
            }
            Flow::Tcp(tcp) | Flow::Udp(tcp) | Flow::Dns(tcp) => {
                tcp.id = FlowId::new();
                tcp.live = false;
            }
            _ => return None,
        }
        let copy = Arc::new(copy);
        let new_id = copy.id();
        let mut events = Vec::new();
        let mut to_delete = Vec::new();
        {
            let mut inner = self.lock();
            retain_spills(&mut inner, &copy);
            inner.body_bytes += copy.body_size();
            let seq = inner.next_seq;
            inner.next_seq += 1;
            inner.order.insert(seq, new_id);
            inner.flows.insert(new_id, (seq, Arc::clone(&copy)));
            events.push(StoreEvent::Added(Arc::clone(&copy)));
            Self::evict(&mut inner, &mut events, &mut to_delete);
        }
        delete_files(to_delete);
        self.publish(events.clone());
        Some((copy, events))
    }

    /// The flow with the given id.
    pub fn get(&self, id: FlowId) -> Option<Arc<Flow>> {
        self.lock().flows.get(&id).map(|(_, flow)| Arc::clone(flow))
    }

    /// Snapshot a selection under one lock, in the requested order, skipping missing ids.
    pub fn get_many(&self, ids: &[FlowId]) -> Vec<Arc<Flow>> {
        let inner = self.lock();
        ids.iter()
            .filter_map(|id| inner.flows.get(id).map(|(_, flow)| Arc::clone(flow)))
            .collect()
    }

    /// Up to `limit` flows in creation order, skipping the first `offset`.
    pub fn list(&self, offset: usize, limit: usize) -> Vec<Arc<Flow>> {
        let inner = self.lock();
        inner
            .order
            .values()
            .skip(offset)
            .take(limit)
            .filter_map(|id| inner.flows.get(id).map(|(_, flow)| Arc::clone(flow)))
            .collect()
    }

    /// All stored flows in creation order.
    pub fn all(&self) -> Vec<Arc<Flow>> {
        let inner = self.lock();
        inner
            .order
            .values()
            .filter_map(|id| inner.flows.get(id).map(|(_, flow)| Arc::clone(flow)))
            .collect()
    }

    /// Number of stored flows.
    pub fn len(&self) -> usize {
        self.lock().flows.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total size of stored bodies held in memory, in bytes.
    pub fn body_bytes(&self) -> usize {
        self.lock().body_bytes
    }

    /// Removes one flow; returns whether it existed.
    pub fn remove(&self, id: FlowId) -> bool {
        let mut to_delete = Vec::new();
        let removed = {
            let mut inner = self.lock();
            Self::remove_locked(&mut inner, id, &mut to_delete)
        };
        delete_files(to_delete);
        if removed {
            self.publish(vec![StoreEvent::Removed(id)]);
        }
        removed
    }

    /// Removes all flows.
    pub fn clear(&self) {
        let to_delete = {
            let mut inner = self.lock();
            let paths: Vec<PathBuf> = inner.spill_refs.keys().cloned().collect();
            *inner = Inner {
                limits: inner.limits,
                ..Inner::default()
            };
            paths
        };
        delete_files(to_delete);
        self.publish(vec![StoreEvent::Cleared]);
    }

    fn maybe_spill_flow(&self, flow: &mut Flow) {
        let Some(cfg) = &self.spill else { return };
        let Flow::Http(http) = flow else { return };
        self.maybe_spill_body(&mut http.request.body, cfg);
        if let Some(response) = &mut http.response {
            self.maybe_spill_body(&mut response.body, cfg);
        }
    }

    fn maybe_spill_body(&self, body: &mut Body, cfg: &SpillConfig) {
        let Body::Bytes(bytes) = body else { return };
        if bytes.len() <= cfg.threshold_bytes {
            return;
        }
        if let Err(err) = fs::create_dir_all(&cfg.dir) {
            tracing::warn!(dir = %cfg.dir.display(), %err, "cannot create spill directory");
            return;
        }
        let seq = self.next_spill_id.fetch_add(1, Ordering::Relaxed);
        let path = cfg
            .dir
            .join(format!("body-{}-{seq}.bin", std::process::id()));
        match fs::write(&path, bytes.as_ref()) {
            Ok(()) => {
                let size = bytes.len() as u64;
                *body = Body::Spilled { path, size };
            }
            Err(err) => {
                tracing::warn!(path = %path.display(), %err, "cannot spill body to disk");
            }
        }
    }

    /// Reads all counters under a single lock.
    pub fn usage(&self) -> StoreUsage {
        let inner = self.lock();
        StoreUsage {
            limits: inner.limits,
            flows: inner.flows.len(),
            body_bytes: inner.body_bytes,
            evicted: inner.evicted,
        }
    }

    /// Applies a new count limit immediately. File removal and notifications run after unlock.
    pub fn set_max_flows(&self, max_flows: usize) {
        let mut events = Vec::new();
        let mut to_delete = Vec::new();
        {
            let mut inner = self.lock();
            inner.limits.max_flows = max_flows;
            Self::evict(&mut inner, &mut events, &mut to_delete);
        }
        delete_files(to_delete);
        self.publish(events);
    }

    fn evict(inner: &mut Inner, events: &mut Vec<StoreEvent>, to_delete: &mut Vec<PathBuf>) {
        while inner.flows.len() > inner.limits.max_flows
            || inner.body_bytes > inner.limits.max_body_bytes
        {
            // A held request must remain actionable; never evict intercepted flows even if
            // all retained entries are currently held. A later resume/kill releases them.
            let Some(id) = inner.order.values().copied().find(|id| {
                !inner
                    .flows
                    .get(id)
                    .is_some_and(|(_, f)| matches!(f.as_ref(), Flow::Http(h) if h.intercepted))
            }) else {
                break;
            };
            Self::remove_locked(inner, id, to_delete);
            inner.evicted += 1;
            events.push(StoreEvent::Removed(id));
        }
    }

    fn remove_locked(inner: &mut Inner, id: FlowId, to_delete: &mut Vec<PathBuf>) -> bool {
        let Some((seq, flow)) = inner.flows.remove(&id) else {
            return false;
        };
        inner.order.remove(&seq);
        inner.body_bytes -= flow.body_size();
        release_spills(inner, &flow, to_delete);
        if let Some(orig) = inner.originals.remove(&id) {
            inner.body_bytes -= orig.body_size();
            release_spills(inner, &orig, to_delete);
        }
        true
    }

    fn publish(&self, events: Vec<StoreEvent>) {
        for event in events {
            if let Some(sink) = &self.sink {
                sink(event.clone());
            }
            // An error only means there are no subscribers right now.
            let _ = self.events.send(event);
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // The data stays consistent even if a holder panicked: every mutation completes
        // before the guard is released, so recovering from poisoning is safe.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn preserve_annotations(original: &Arc<Flow>, current: &Flow) -> Arc<Flow> {
    match (original.as_ref(), current) {
        (Flow::Http(orig), Flow::Http(curr))
            if orig.marked != curr.marked || orig.comment != curr.comment =>
        {
            let mut restored = orig.clone();
            restored.marked = curr.marked.clone();
            restored.comment = curr.comment.clone();
            Arc::new(Flow::Http(restored))
        }
        (Flow::Tcp(orig), Flow::Tcp(curr))
            if orig.marked != curr.marked || orig.comment != curr.comment =>
        {
            let mut restored = orig.clone();
            restored.marked = curr.marked.clone();
            restored.comment = curr.comment.clone();
            Arc::new(Flow::Tcp(restored))
        }
        (Flow::Udp(orig), Flow::Udp(curr))
            if orig.marked != curr.marked || orig.comment != curr.comment =>
        {
            let mut restored = orig.clone();
            restored.marked = curr.marked.clone();
            restored.comment = curr.comment.clone();
            Arc::new(Flow::Udp(restored))
        }
        (Flow::Dns(orig), Flow::Dns(curr))
            if orig.marked != curr.marked || orig.comment != curr.comment =>
        {
            let mut restored = orig.clone();
            restored.marked = curr.marked.clone();
            restored.comment = curr.comment.clone();
            Arc::new(Flow::Dns(restored))
        }
        _ => Arc::clone(original),
    }
}

fn spill_paths(flow: &Flow) -> Vec<&Path> {
    let mut paths = Vec::new();
    if let Flow::Http(http) = flow {
        if let Some(path) = http.request.body.spilled_path() {
            paths.push(path);
        }
        if let Some(path) = http
            .response
            .as_ref()
            .and_then(|resp| resp.body.spilled_path())
        {
            paths.push(path);
        }
    }
    paths
}

fn retain_spills(inner: &mut Inner, flow: &Flow) {
    for path in spill_paths(flow) {
        *inner.spill_refs.entry(path.to_path_buf()).or_insert(0) += 1;
    }
}

fn release_spills(inner: &mut Inner, flow: &Flow, to_delete: &mut Vec<PathBuf>) {
    for path in spill_paths(flow) {
        if let Some(count) = inner.spill_refs.get_mut(path) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                inner.spill_refs.remove(path);
                to_delete.push(path.to_path_buf());
            }
        }
    }
}

fn delete_files(paths: Vec<PathBuf>) {
    for path in paths {
        let _ = fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use mitmora_model::{ClientConn, HttpFlow, ServerConn};

    use super::*;

    fn flow(body: &'static str) -> Flow {
        let addr = SocketAddr::from(([127, 0, 0, 1], 1));
        let request = mitmora_model::Request {
            host: "a".into(),
            port: 80,
            method: "GET".into(),
            scheme: "http".into(),
            authority: "".into(),
            path: "/".into(),
            http_version: "HTTP/1.1".into(),
            headers: Default::default(),
            body: body.into(),
            trailers: None,
            stream: false,
            timestamp_start: None,
            timestamp_end: None,
        };
        Flow::Http(HttpFlow::new(
            ClientConn::new(addr, addr, 0.0),
            ServerConn::new(None),
            request,
            0.0,
        ))
    }

    #[test]
    fn resizing_protects_held_flows_and_preserves_the_limit_across_clear() {
        let store = FlowStore::default();
        let Flow::Http(mut first) = flow("held") else {
            unreachable!()
        };
        first.intercept();
        let id = first.id;
        store.upsert(Flow::Http(first));
        store.upsert(flow("second"));
        store.upsert(flow("third"));
        store.set_max_flows(1);
        assert_eq!(store.usage().evicted, 2);
        assert!(store.get(id).is_some());
        store.clear();
        assert_eq!(store.usage().limits.max_flows, 1);
        assert_eq!(store.usage().evicted, 0);
        store.upsert(flow("next"));
        assert_eq!(store.usage().body_bytes, 4);
    }

    #[test]
    fn upsert_adds_then_updates_in_place() {
        let store = FlowStore::default();
        let mut events = store.subscribe();
        let first = flow("ab");
        let id = first.id();
        store.upsert(first.clone());
        store.upsert(flow("c"));
        let Flow::Http(mut changed) = first else {
            unreachable!()
        };
        changed.comment = "edited".into();
        store.upsert(Flow::Http(changed));

        assert_eq!(store.len(), 2);
        assert_eq!(store.body_bytes(), 3);
        let listed: Vec<FlowId> = store.list(0, 10).iter().map(|f| f.id()).collect();
        assert_eq!(listed[0], id);
        assert!(matches!(events.try_recv(), Ok(StoreEvent::Added(_))));
        assert!(matches!(events.try_recv(), Ok(StoreEvent::Added(_))));
        assert!(matches!(events.try_recv(), Ok(StoreEvent::Updated(f)) if f.id() == id));
    }

    #[test]
    fn oldest_flows_are_evicted_by_count_and_body_size() {
        let store = FlowStore::new(StoreLimits {
            max_flows: 2,
            max_body_bytes: 5,
        });
        let ids: Vec<FlowId> = ["a", "b", "c"]
            .into_iter()
            .map(|body| {
                let flow = flow(body);
                let id = flow.id();
                store.upsert(flow);
                id
            })
            .collect();
        assert!(store.get(ids[0]).is_none());
        assert_eq!(store.len(), 2);

        store.upsert(flow("xxxxx"));
        assert_eq!(store.len(), 1, "body limit evicts until it fits");
        assert_eq!(store.body_bytes(), 5);
    }

    #[test]
    fn oversized_flow_does_not_evict_smaller_flows() {
        let store = FlowStore::new(StoreLimits {
            max_flows: 10,
            max_body_bytes: 1,
        });
        let small = flow("a");
        let id = small.id();
        store.upsert(small);
        store.upsert(flow("too big"));
        assert_eq!(store.len(), 1);
        assert_eq!(store.body_bytes(), 1);
        assert!(store.get(id).is_some());
    }

    #[test]
    fn remove_and_clear_emit_events() {
        let store = FlowStore::default();
        let item = flow("");
        let id = item.id();
        store.upsert(item);
        let mut events = store.subscribe();
        assert!(store.remove(id));
        assert!(!store.remove(id));
        store.clear();
        assert!(matches!(events.try_recv(), Ok(StoreEvent::Removed(removed)) if removed == id));
        assert!(matches!(events.try_recv(), Ok(StoreEvent::Cleared)));
        assert!(store.is_empty());
    }

    #[test]
    fn list_pages_in_creation_order() {
        let store = FlowStore::default();
        let ids: Vec<FlowId> = (0..5)
            .map(|_| {
                let item = flow("");
                let id = item.id();
                store.upsert(item);
                id
            })
            .collect();
        let page: Vec<FlowId> = store.list(1, 2).iter().map(|f| f.id()).collect();
        assert_eq!(page, ids[1..3]);
    }

    #[test]
    fn mutate_revert_and_duplicate_work() {
        let store = FlowStore::default();
        let item = flow("hello");
        let id = item.id();
        store.upsert(item);
        assert!(!store.is_modified(id));

        let edited = store
            .mutate(id, |f| {
                if let Flow::Http(http) = f {
                    http.request.method = Bytes::from_static(b"POST");
                    http.comment = "note".into();
                    http.marked = ":star:".into();
                }
            })
            .unwrap();
        assert!(store.is_modified(id));
        let Flow::Http(http) = edited.as_ref() else {
            unreachable!()
        };
        assert_eq!(http.request.method.as_ref(), b"POST");
        assert_eq!(http.comment, "note");

        let copy = store.duplicate(id).unwrap();
        assert_ne!(copy.id(), id);
        assert_eq!(store.len(), 2);

        let restored = store.revert(id).unwrap();
        assert!(!store.is_modified(id));
        let Flow::Http(http) = restored.as_ref() else {
            unreachable!()
        };
        assert_eq!(http.request.method.as_ref(), b"GET");
        assert_eq!(http.comment, "note");
        assert_eq!(http.marked, ":star:");
    }

    #[test]
    fn large_bodies_spill_to_disk_and_clean_up_on_remove() {
        let dir = std::env::temp_dir().join(format!("mitmora-spill-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = FlowStore::with_spill(
            StoreLimits::default(),
            Some(SpillConfig {
                dir: dir.clone(),
                threshold_bytes: 4,
            }),
        );
        let item = flow("0123456789");
        let id = item.id();
        store.upsert(item);

        assert_eq!(store.body_bytes(), 0, "spilled body takes no RAM budget");
        let stored = store.get(id).unwrap();
        let Flow::Http(http) = stored.as_ref() else {
            unreachable!()
        };
        assert!(http.request.body.is_spilled());
        assert_eq!(http.request.body.size(), 10);
        let path = http.request.body.spilled_path().unwrap().to_path_buf();
        assert!(path.is_file());
        assert_eq!(
            store.read_body(&http.request.body).unwrap(),
            Bytes::from_static(b"0123456789")
        );

        // Duplicate keeps the spilled file alive even after the original is removed.
        let dup = store.duplicate(id).unwrap();
        assert!(store.remove(id));
        assert!(path.is_file());
        assert!(store.remove(dup.id()));
        assert!(!path.exists(), "last reference deletes the spill file");
        let _ = fs::remove_dir_all(&dir);
    }
}
