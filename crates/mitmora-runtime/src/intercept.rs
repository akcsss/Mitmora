//! Intercepting flows and deciding what happens to them (FR-ACT-001); the store is kept in
//! step so that views see a flow leave the intercepted state as soon as it is resumed.

use std::sync::Arc;

use mitmora_addons::Intercept;
use mitmora_filter::{Filter, ParseError};
use mitmora_model::{Flow, FlowId, HttpFlow};
use mitmora_proxy::FlowControl;
use mitmora_store::FlowStore;

/// Interception settings and the flows held by them.
#[derive(Debug, Clone)]
pub struct Interception {
    intercept: Arc<Intercept>,
    control: FlowControl,
    store: Arc<FlowStore>,
}

impl Interception {
    pub(crate) fn new(
        intercept: Arc<Intercept>,
        control: FlowControl,
        store: Arc<FlowStore>,
    ) -> Self {
        Self {
            intercept,
            control,
            store,
        }
    }

    /// Intercepts the flows `filter` selects (mitmproxy `intercept`); `None` stops
    /// intercepting. Setting a filter turns interception on.
    pub fn set_filter(&self, filter: Option<&str>) -> Result<(), ParseError> {
        let filter = filter.map(Filter::parse).transpose()?;
        self.intercept.set_filter(filter);
        Ok(())
    }

    /// The filter, as written.
    pub fn filter(&self) -> Option<String> {
        self.intercept.filter()
    }

    /// Pauses or resumes intercepting, keeping the filter (mitmproxy `intercept_active`).
    pub fn set_active(&self, active: bool) {
        self.intercept.set_active(active);
    }

    /// Whether flows are being intercepted.
    pub fn is_active(&self) -> bool {
        self.intercept.is_active()
    }

    /// The flows held now.
    pub fn intercepted(&self) -> Vec<FlowId> {
        self.control.intercepted()
    }

    /// Lets a held flow go on, with the request, response, marker and comment of `edited` if
    /// given. Returns whether the flow was held.
    pub fn resume(&self, id: FlowId, edited: Option<HttpFlow>) -> bool {
        if !self.control.intercepted().contains(&id) {
            return false;
        }
        self.record_resumed(id, edited.as_ref());
        self.control.resume(id, edited)
    }

    /// Kills a held flow; the proxy records how it ended. Returns whether the flow was held.
    pub fn kill(&self, id: FlowId) -> bool {
        self.control.kill(id)
    }

    /// Lets every held flow go on, applying any edits already saved in the store; returns how
    /// many there were.
    pub fn resume_all(&self) -> usize {
        let ids = self.control.intercepted();
        let mut count = 0;
        for id in ids {
            let edited = if self.store.is_modified(id) {
                self.store.get(id).and_then(|stored| {
                    if let Flow::Http(http) = stored.as_ref() {
                        let mut cloned = http.clone();
                        if crate::backend::flows::materialize_http_flow(&self.store, &mut cloned)
                            .is_ok()
                        {
                            Some(cloned)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                })
            } else {
                None
            };
            if self.resume(id, edited) {
                count += 1;
            }
        }
        count
    }

    /// Stores the flow as it continues, before the proxy can record anything newer.
    fn record_resumed(&self, id: FlowId, edited: Option<&HttpFlow>) {
        let Some(stored) = self.store.get(id) else {
            return;
        };
        let Flow::Http(stored) = stored.as_ref() else {
            return;
        };
        let mut flow = stored.clone();
        flow.intercepted = false;
        if let Some(edited) = edited {
            flow.request = edited.request.clone();
            flow.response = edited.response.clone();
            flow.marked = edited.marked.clone();
            flow.comment = edited.comment.clone();
        }
        self.store.upsert(Flow::Http(flow));
    }
}
