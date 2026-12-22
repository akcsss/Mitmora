//! The in-memory flow store.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use mitmora_model::{Annotations, Flow, FlowId};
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
    flows: HashMap<FlowId, Entry>,
    /// Pre-edit snapshots so user edits can be reverted (FR-ACT-003).
    originals: HashMap<FlowId, Arc<Flow>>,
    next_seq: u64,
    body_bytes: usize,
}

#[derive(Debug)]
struct Entry {
    seq: u64,
    flow: Arc<Flow>,
    /// The annotations in the newest snapshot of the proxy, which tell a change made there (by
    /// a hook) from one made here (by the user).
    recorded: Annotations,
}

impl Inner {
    /// Replaces the snapshot of a stored flow, keeping its place.
    fn replace(&mut self, id: FlowId, flow: &Arc<Flow>) -> Option<Arc<Flow>> {
        let entry = self.flows.get_mut(&id)?;
        let old = std::mem::replace(&mut entry.flow, Arc::clone(flow));
        self.body_bytes += flow.body_size();
        self.body_bytes -= old.body_size();
        Some(old)
    }

    /// Adds a flow as the newest one.
    fn add(&mut self, flow: &Arc<Flow>) {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.body_bytes += flow.body_size();
        self.order.insert(seq, flow.id());
        let entry = Entry {
            seq,
            flow: Arc::clone(flow),
            recorded: flow.annotations(),
        };
        self.flows.insert(flow.id(), entry);
    }

    /// Whether `flow` can be kept next to its undo snapshot at all.
    fn fits(&self, flow: &Flow) -> bool {
        let original = self.originals.get(&flow.id());
        let original = original.map_or(0, |original| original.body_size());
        self.limits.max_flows > 0
            && flow.body_size().saturating_add(original) <= self.limits.max_body_bytes
    }

    fn remove(&mut self, id: FlowId) -> bool {
        let Some(entry) = self.flows.remove(&id) else {
            return false;
        };
        self.order.remove(&entry.seq);
        self.body_bytes -= entry.flow.body_size();
        if let Some(original) = self.originals.remove(&id) {
            self.body_bytes -= original.body_size();
        }
        true
    }

    /// Removes the oldest flows while the limits are exceeded.
    fn evict(&mut self, events: &mut Vec<StoreEvent>) {
        while self.flows.len() > self.limits.max_flows
            || self.body_bytes > self.limits.max_body_bytes
        {
            // A held request must remain actionable; never evict intercepted flows even if
            // all retained entries are currently held. A later resume/kill releases them.
            let Some(id) = self.order.values().copied().find(|id| {
                !self.flows.get(id).is_some_and(
                    |entry| matches!(entry.flow.as_ref(), Flow::Http(http) if http.intercepted),
                )
            }) else {
                break;
            };
            self.remove(id);
            self.evicted += 1;
            events.push(StoreEvent::Removed(id));
        }
    }

    /// Removes a flow that no longer fits.
    fn drop_oversized(&mut self, id: FlowId, events: &mut Vec<StoreEvent>) {
        if self.remove(id) {
            self.evicted += 1;
            events.push(StoreEvent::Removed(id));
        }
    }
}

/// Synchronous callback invoked whenever the store mutates.
pub type EventSink = Arc<dyn Fn(StoreEvent) + Send + Sync>;

/// Thread-safe flow store. Share it with `Arc`.
pub struct FlowStore {
    inner: Mutex<Inner>,
    events: broadcast::Sender<StoreEvent>,
    sink: Option<EventSink>,
}

impl std::fmt::Debug for FlowStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowStore")
            .field("limits", &self.usage().limits)
            .field("has_sink", &self.sink.is_some())
            .finish()
    }
}

impl Default for FlowStore {
    fn default() -> Self {
        Self::new(StoreLimits::default())
    }
}

enum CommitOutcome {
    Committed(Committed),
    Conflict,
    Rejected,
}

impl FlowStore {
    /// Creates an empty store.
    pub fn new(limits: StoreLimits) -> Self {
        Self::with_sink(limits, None)
    }

    /// Creates an empty store with a synchronous event sink invoked for every mutation (add,
    /// update, eviction, remove, clear) outside the store lock.
    pub fn with_sink(limits: StoreLimits, sink: Option<EventSink>) -> Self {
        let (events, _) = broadcast::channel(EVENT_CAPACITY);
        Self {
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

    /// Adds a flow, or replaces the stored snapshot with the same id, then evicts the oldest
    /// flows while the limits are exceeded.
    pub fn upsert(&self, flow: Flow) {
        let flow = Arc::new(flow);
        let id = flow.id();
        let mut events = Vec::new();
        {
            let mut inner = self.lock();
            if !inner.fits(&flow) {
                inner.drop_oversized(id, &mut events);
            } else {
                if inner.replace(id, &flow).is_some() {
                    events.push(StoreEvent::Updated(flow));
                } else {
                    inner.add(&flow);
                    events.push(StoreEvent::Added(flow));
                }
                inner.evict(&mut events);
            }
        }
        self.publish(events);
    }

    /// Records how a flow the proxy is still working on, or has just finished, has got on.
    /// Returns whether it is stored.
    ///
    /// The proxy works on a copy that knows nothing of what happened here since. Marks and
    /// comments set in the store therefore stay, unless a hook has changed them too, and a flow
    /// that was deleted, cleared or evicted does not come back.
    pub fn refresh(&self, mut flow: Flow) -> bool {
        let id = flow.id();
        let mut events = Vec::new();
        let stored = {
            let mut inner = self.lock();
            let Some(entry) = inner.flows.get_mut(&id) else {
                return false;
            };
            let recorded = flow.annotations();
            flow.set_annotations(
                recorded
                    .clone()
                    .unless_unchanged(&entry.recorded, entry.flow.annotations()),
            );
            entry.recorded = recorded;
            let flow = Arc::new(flow);
            let fits = inner.fits(&flow);
            if fits {
                inner.replace(id, &flow);
                events.push(StoreEvent::Updated(flow));
                inner.evict(&mut events);
            } else {
                inner.drop_oversized(id, &mut events);
            }
            fits
        };
        self.publish(events);
        stored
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
                inner.flows.get(&id).map(|entry| Arc::clone(&entry.flow))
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

    /// Updates runtime lifecycle state (a flow that is killed, a replay that is cancelled)
    /// without creating or altering the user's undo snapshot (`originals`).
    pub fn update_runtime_state(
        &self,
        id: FlowId,
        update: impl FnOnce(&mut Flow),
    ) -> Option<Arc<Flow>> {
        let updated = {
            let mut inner = self.lock();
            let mut next = inner.flows.get(&id)?.flow.as_ref().clone();
            update(&mut next);
            let next = Arc::new(next);
            inner.replace(id, &next);
            next
        };
        self.publish(vec![StoreEvent::Updated(Arc::clone(&updated))]);
        Some(updated)
    }

    fn commit_edit_if_unchanged(
        &self,
        id: FlowId,
        expected: &Arc<Flow>,
        updated: Flow,
    ) -> CommitOutcome {
        let updated = Arc::new(updated);
        let mut events = Vec::new();
        {
            let mut inner = self.lock();
            let Some(old) = inner.flows.get(&id).map(|entry| Arc::clone(&entry.flow)) else {
                return CommitOutcome::Rejected;
            };
            if !Arc::ptr_eq(&old, expected) {
                return CommitOutcome::Conflict;
            }
            let original = inner.originals.get(&id).unwrap_or(&old).body_size();
            if original.saturating_add(updated.body_size()) > inner.limits.max_body_bytes {
                return CommitOutcome::Rejected;
            }
            if !inner.originals.contains_key(&id) {
                inner.body_bytes += old.body_size();
                inner.originals.insert(id, old);
            }
            inner.replace(id, &updated);
            events.push(StoreEvent::Updated(Arc::clone(&updated)));
            inner.evict(&mut events);
        }
        self.publish(events.clone());
        CommitOutcome::Committed((updated, events))
    }

    /// Whether the flow has user edits that can be undone with [`FlowStore::revert`].
    pub fn is_modified(&self, id: FlowId) -> bool {
        self.lock().originals.contains_key(&id)
    }

    /// Restores a flow to its snapshot before the first [`FlowStore::mutate`] call, while
    /// preserving the current user-facing annotations (`marked` and `comment`).
    pub fn revert(&self, id: FlowId) -> Option<Arc<Flow>> {
        let restored = {
            let mut inner = self.lock();
            let original = inner.originals.remove(&id)?;
            inner.body_bytes -= original.body_size();
            let current = &inner.flows.get(&id)?.flow;
            let restored = if original.annotations() == current.annotations() {
                original
            } else {
                let mut restored = original.as_ref().clone();
                restored.set_annotations(current.annotations());
                Arc::new(restored)
            };
            inner.replace(id, &restored);
            restored
        };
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
            inner.flows.get(&id)?.flow.as_ref().clone()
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
        let mut events = vec![StoreEvent::Added(Arc::clone(&copy))];
        {
            let mut inner = self.lock();
            inner.add(&copy);
            inner.evict(&mut events);
        }
        self.publish(events.clone());
        Some((copy, events))
    }

    /// The flow with the given id.
    pub fn get(&self, id: FlowId) -> Option<Arc<Flow>> {
        self.lock()
            .flows
            .get(&id)
            .map(|entry| Arc::clone(&entry.flow))
    }

    /// Snapshot a selection under one lock, in the requested order, skipping missing ids.
    pub fn get_many(&self, ids: &[FlowId]) -> Vec<Arc<Flow>> {
        let inner = self.lock();
        ids.iter()
            .filter_map(|id| inner.flows.get(id).map(|entry| Arc::clone(&entry.flow)))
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
            .filter_map(|id| inner.flows.get(id).map(|entry| Arc::clone(&entry.flow)))
            .collect()
    }

    /// All stored flows in creation order.
    pub fn all(&self) -> Vec<Arc<Flow>> {
        let inner = self.lock();
        inner
            .order
            .values()
            .filter_map(|id| inner.flows.get(id).map(|entry| Arc::clone(&entry.flow)))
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
        let removed = self.lock().remove(id);
        if removed {
            self.publish(vec![StoreEvent::Removed(id)]);
        }
        removed
    }

    /// Removes all flows.
    pub fn clear(&self) {
        {
            let mut inner = self.lock();
            *inner = Inner {
                limits: inner.limits,
                ..Inner::default()
            };
        }
        self.publish(vec![StoreEvent::Cleared]);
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

    /// Applies a new count limit immediately. Notifications are sent after unlocking.
    pub fn set_max_flows(&self, max_flows: usize) {
        let mut events = Vec::new();
        {
            let mut inner = self.lock();
            inner.limits.max_flows = max_flows;
            inner.evict(&mut events);
        }
        self.publish(events);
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
                    http.request.method = "POST".into();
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

    fn annotate(store: &FlowStore, id: FlowId, marked: &str, comment: &str) {
        let annotated = store.mutate(id, |flow| {
            flow.set_annotations(Annotations {
                marked: marked.into(),
                comment: comment.into(),
            });
        });
        assert!(annotated.is_some());
    }

    #[test]
    fn progress_of_a_flow_keeps_what_the_user_wrote() {
        let store = FlowStore::default();
        let mut live = flow("a");
        let id = live.id();
        store.upsert(live.clone());
        annotate(&store, id, "red", "look here");

        assert!(store.refresh(live.clone()));
        let annotations = store.get(id).unwrap().annotations();
        assert_eq!(annotations.marked, "red");
        assert_eq!(annotations.comment, "look here");

        // A hook that marks the flow later has its say, but only on what it changed.
        live.set_annotations(Annotations {
            marked: "blue".into(),
            ..Annotations::default()
        });
        assert!(store.refresh(live.clone()));
        assert!(store.refresh(live.clone()));
        let annotations = store.get(id).unwrap().annotations();
        assert_eq!(annotations.marked, "blue");
        assert_eq!(annotations.comment, "look here");

        // And the user can change that again.
        annotate(&store, id, "", "");
        assert!(store.refresh(live));
        assert_eq!(store.get(id).unwrap().annotations(), Annotations::default());
    }

    #[test]
    fn progress_of_a_removed_flow_does_not_bring_it_back() {
        let store = FlowStore::default();
        let live = flow("a");
        store.upsert(live.clone());
        assert!(store.remove(live.id()));
        assert!(!store.refresh(live.clone()));
        store.upsert(live.clone());
        store.clear();
        assert!(!store.refresh(live));
        assert!(store.is_empty());
        assert_eq!(store.body_bytes(), 0);
    }

    #[test]
    fn a_flow_that_outgrows_the_limit_is_dropped() {
        let store = FlowStore::new(StoreLimits {
            max_flows: 10,
            max_body_bytes: 3,
        });
        let mut live = flow("a");
        let id = live.id();
        store.upsert(live.clone());
        let Flow::Http(http) = &mut live else {
            unreachable!()
        };
        http.request.body = "abcd".into();
        assert!(!store.refresh(live));
        assert!(store.get(id).is_none());
        assert_eq!((store.usage().evicted, store.body_bytes()), (1, 0));
    }

    #[test]
    fn reverting_gives_back_the_room_of_the_undo_snapshot() {
        let store = FlowStore::default();
        let item = flow("hello");
        let id = item.id();
        store.upsert(item);
        store.mutate(id, |flow| {
            if let Flow::Http(http) = flow {
                http.request.body = "hi".into();
            }
        });
        assert_eq!(store.body_bytes(), 7, "both versions are held");
        store.revert(id).unwrap();
        assert_eq!(store.body_bytes(), 5);
    }
}
