//! Holding intercepted flows until someone resumes or kills them (FR-ACT-001).
//!
//! Behaviour ported from mitmproxy `flow.py` (`Flow.intercept`, `resume`, `wait_for_resume`)
//! and `addons/proxyserver.py` (waiting after each hook), v12.2.3, MIT. mitmproxy edits the
//! paused flow object in place; here the connection task owns the flow, so an edited copy is
//! handed back with the decision instead.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use mitmora_model::{FlowId, HttpFlow};
use tokio::sync::oneshot;

use crate::clock::now;

/// What happens to an intercepted flow.
#[derive(Debug)]
enum Decision {
    /// Continue, with the request, response, marker and comment of the edited flow if given.
    Resume(Option<Box<HttpFlow>>),
    /// Stop the flow as if an addon had killed it.
    Kill,
}

/// The handle for resuming and killing intercepted flows; cheap to clone.
#[derive(Clone, Debug, Default)]
pub struct FlowControl {
    held: Arc<Mutex<HashMap<FlowId, oneshot::Sender<Decision>>>>,
}

impl FlowControl {
    /// The flows the proxy currently holds.
    pub fn intercepted(&self) -> Vec<FlowId> {
        self.held().keys().copied().collect()
    }

    /// Lets a held flow continue, replaced by `edited` (its request, response, marker and
    /// comment) if given. Returns whether the flow was held.
    pub fn resume(&self, id: FlowId, edited: Option<HttpFlow>) -> bool {
        self.decide(id, Decision::Resume(edited.map(Box::new)))
    }

    /// Kills a held flow. Returns whether the flow was held.
    pub fn kill(&self, id: FlowId) -> bool {
        self.decide(id, Decision::Kill)
    }

    /// Resumes every held flow unchanged; returns how many there were.
    pub fn resume_all(&self) -> usize {
        let held: Vec<_> = self.held().drain().collect();
        let count = held.len();
        for (_, sender) in held {
            // A receiver that is gone belongs to a connection that closed meanwhile.
            let _ = sender.send(Decision::Resume(None));
        }
        count
    }

    fn decide(&self, id: FlowId, decision: Decision) -> bool {
        let Some(sender) = self.held().remove(&id) else {
            return false;
        };
        sender.send(decision).is_ok()
    }

    fn held(&self) -> MutexGuard<'_, HashMap<FlowId, oneshot::Sender<Decision>>> {
        // Holding the lock never panics, so a poisoned map is still consistent.
        self.held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Waits while `flow` is intercepted, then applies the decision.
    pub(crate) async fn hold(&self, flow: &mut HttpFlow) {
        if !flow.intercepted {
            return;
        }
        let (sender, receiver) = oneshot::channel();
        self.held().insert(flow.id, sender);
        let registration = Registration {
            control: self,
            id: flow.id,
        };
        tracing::debug!(url = %flow.request.url(), "flow intercepted");
        // A dropped sender (the control was cleared) resumes the flow.
        let decision = receiver.await.unwrap_or(Decision::Resume(None));
        drop(registration);
        flow.intercepted = false;
        match decision {
            Decision::Resume(None) => {}
            Decision::Resume(Some(edited)) => {
                let edited = *edited;
                flow.request = edited.request;
                flow.response = edited.response;
                flow.marked = edited.marked;
                flow.comment = edited.comment;
            }
            Decision::Kill => {
                flow.kill(now());
            }
        }
    }
}

/// Removes a held flow from the control when its connection stops waiting, also when the
/// connection task is cancelled.
struct Registration<'a> {
    control: &'a FlowControl,
    id: FlowId,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        self.control.held().remove(&self.id);
    }
}
