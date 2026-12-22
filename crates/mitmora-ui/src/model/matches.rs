//! Which flows match the search box.
//!
//! Judging a flow can mean decoding its bodies or asking a plugin, so a query over the whole
//! capture runs on a worker thread, and afterwards only flows that are new or have changed are
//! judged again: right away if that is quick, on the worker otherwise. Until every flow has been
//! judged for a new query the list keeps showing what matched before.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use mitmora_model::{Flow, FlowId};
use mitmora_runtime::{FlowMatcher, FlowService, Runtime};
use tokio::sync::oneshot::{self, error::TryRecvError};

use super::flow_row::FlowRow;
use super::worker;

/// How long judging flows may hold up a frame.
const FRAME_BUDGET: Duration = Duration::from_millis(3);
/// Largest flow judged on the UI thread, by the size of its stored bodies.
const MAX_QUICK_BYTES: usize = 64 << 10;

/// Decides whether a flow matches.
pub(super) enum Judge {
    /// A filter expression.
    Filter(FlowMatcher),
    /// Text searched in URLs, headers, bodies and messages, in ASCII lowercase.
    Text(String),
}

impl Judge {
    fn decide(&self, runtime: &Runtime, flow: &Flow) -> bool {
        match self {
            Self::Filter(matcher) => matcher.matches(flow),
            Self::Text(needle) => runtime.matches_text(flow, needle),
        }
    }

    /// The verdict, if the row alone tells.
    fn at_a_glance(&self, row: &FlowRow) -> bool {
        matches!(self, Self::Text(needle) if row.search_haystack.contains(needle))
    }

    /// Whether deciding can involve plugins, which may take their time.
    fn asks_plugins(&self, runtime: &Runtime) -> bool {
        match self {
            Self::Filter(matcher) => matcher.asks_plugins(),
            Self::Text(_) => runtime.plugins_decode_bodies(),
        }
    }
}

type Verdicts = HashMap<FlowId, bool>;

/// Flows being judged on a worker thread.
struct Work {
    verdicts: oneshot::Receiver<Vec<(FlowId, bool)>>,
    /// Flows that changed or left in the meantime, whose verdicts are out of date.
    outdated: HashSet<FlowId>,
    /// Keeps the worker going.
    _wanted: Arc<()>,
}

/// What the list shows until every flow has been judged for a new query.
enum Before {
    Everything,
    Matching(Verdicts),
}

/// The verdicts on all listed flows for one query.
#[derive(Default)]
pub(super) struct Matches {
    /// The query as text, to notice changes.
    query: String,
    judge: Option<Arc<Judge>>,
    verdicts: Verdicts,
    /// Flows to be judged, for the first time or again.
    pending: HashSet<FlowId>,
    work: Option<Work>,
    before: Option<Before>,
}

impl Matches {
    /// The query in effect or being worked on; empty when there is none.
    pub(super) fn query(&self) -> &str {
        &self.query
    }

    /// Whether flows are being judged on the worker thread.
    pub(super) fn is_working(&self) -> bool {
        self.work.is_some()
    }

    /// Whether the list shows the flow.
    pub(super) fn shows(&self, id: FlowId) -> bool {
        let verdicts = match &self.before {
            _ if self.judge.is_none() => return true,
            Some(Before::Everything) => return true,
            Some(Before::Matching(before)) => before,
            None => &self.verdicts,
        };
        verdicts.get(&id).copied().unwrap_or_default()
    }

    /// Starts over with a new query, or without one.
    pub(super) fn restart<'a>(
        &mut self,
        query: String,
        judge: Option<Judge>,
        rows: impl Iterator<Item = &'a FlowRow>,
    ) {
        let shown = match (self.before.take(), &self.judge) {
            (Some(before), _) => before,
            (None, Some(_)) => Before::Matching(std::mem::take(&mut self.verdicts)),
            (None, None) => Before::Everything,
        };
        *self = Self {
            query,
            before: judge.is_some().then_some(shown),
            judge: judge.map(Arc::new),
            ..Self::default()
        };
        rows.for_each(|row| self.note(row));
    }

    /// Judges all flows of a new set of rows for the same query. Until then those known keep
    /// their verdicts.
    pub(super) fn rejudge<'a>(
        &mut self,
        judge: Option<Judge>,
        rows: impl Iterator<Item = &'a FlowRow>,
    ) {
        self.work = None;
        self.pending.clear();
        self.judge = judge.map(Arc::new);
        let known = std::mem::take(&mut self.verdicts);
        for row in rows {
            if let Some(verdict) = known.get(&row.id) {
                self.verdicts.insert(row.id, *verdict);
            }
            self.note(row);
        }
    }

    /// Takes in a new or changed flow. A changed one keeps its verdict until the next.
    pub(super) fn note(&mut self, row: &FlowRow) {
        if let Some(work) = &mut self.work {
            work.outdated.insert(row.id);
        }
        match &self.judge {
            None => {}
            Some(judge) if judge.at_a_glance(row) => {
                self.pending.remove(&row.id);
                self.verdicts.insert(row.id, true);
            }
            Some(_) => {
                self.pending.insert(row.id);
            }
        }
    }

    /// Drops a flow that left the list.
    pub(super) fn forget(&mut self, id: FlowId) {
        if let Some(work) = &mut self.work {
            work.outdated.insert(id);
        }
        self.pending.remove(&id);
        self.verdicts.remove(&id);
        if let Some(Before::Matching(before)) = &mut self.before {
            before.remove(&id);
        }
    }

    /// Collects finished work and judges what is pending. Returns whether verdicts arrived.
    pub(super) fn advance(&mut self, runtime: &Arc<Runtime>) -> bool {
        let Some(judge) = self.judge.clone() else {
            return false;
        };
        let mut arrived = self.collect();
        if !judge.asks_plugins(runtime) {
            arrived |= self.judge_quick_ones(&judge, runtime);
        }
        if self.work.is_none() && !self.pending.is_empty() {
            self.work = Some(start(judge, runtime, std::mem::take(&mut self.pending)));
            // Without a Tokio runtime (in tests) the work is done already.
            arrived |= self.collect();
        }
        if self.work.is_none() && self.pending.is_empty() {
            arrived |= self.before.take().is_some();
        }
        arrived
    }

    fn collect(&mut self) -> bool {
        let Some(work) = &mut self.work else {
            return false;
        };
        let mut verdicts = match work.verdicts.try_recv() {
            Err(TryRecvError::Empty) => return false,
            Err(TryRecvError::Closed) => Vec::new(),
            Ok(verdicts) => verdicts,
        };
        verdicts.retain(|(id, _)| !work.outdated.contains(id));
        self.work = None;
        self.verdicts.extend(verdicts);
        true
    }

    fn judge_quick_ones(&mut self, judge: &Judge, runtime: &Runtime) -> bool {
        let started = Instant::now();
        let mut judged = Vec::new();
        for &id in &self.pending {
            if started.elapsed() > FRAME_BUDGET {
                break;
            }
            let verdict = match runtime.get(id) {
                Some(flow) if flow.body_size() > MAX_QUICK_BYTES => continue,
                flow => flow.is_some_and(|flow| judge.decide(runtime, &flow)),
            };
            judged.push((id, verdict));
        }
        for (id, _) in &judged {
            self.pending.remove(id);
        }
        let any = !judged.is_empty();
        self.verdicts.extend(judged);
        any
    }
}

/// Judges `ids` on a worker thread, for as long as the result is wanted.
fn start(judge: Arc<Judge>, runtime: &Arc<Runtime>, ids: HashSet<FlowId>) -> Work {
    let wanted = Arc::new(());
    let still_wanted: Weak<()> = Arc::downgrade(&wanted);
    let runtime = Arc::clone(runtime);
    let verdicts = worker::run(move || {
        ids.into_iter()
            .take_while(|_| still_wanted.strong_count() > 0)
            .map(|id| {
                let flow = runtime.get(id);
                (id, flow.is_some_and(|flow| judge.decide(&runtime, &flow)))
            })
            .collect()
    });
    Work {
        verdicts,
        outdated: HashSet::new(),
        _wanted: wanted,
    }
}
