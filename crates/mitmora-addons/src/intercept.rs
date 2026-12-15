//! Intercepts flows a filter selects, so the user can inspect and edit them before they go on
//! (`intercept`, `intercept_active`, FR-ACT-001).
//!
//! Behaviour ported from mitmproxy `addons/intercept.py` (v12.2.3, MIT) for requests and
//! responses. The engine holds intercepted flows until its `FlowControl` resumes or kills
//! them.
//!
//! Unlike mitmproxy, a request or response whose body was streamed is not intercepted: its
//! hook runs after the bytes were forwarded, so editing or dropping it would have no effect.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{PoisonError, RwLock};

use async_trait::async_trait;
use mitmora_filter::Filter;
use mitmora_model::HttpFlow;
use mitmora_proxy::Addon;

/// The intercept addon; the filter and the toggle can change while the proxy runs.
#[derive(Debug, Default)]
pub struct Intercept {
    filter: RwLock<Option<Filter>>,
    active: AtomicBool,
}

impl Intercept {
    /// An addon intercepting the flows `filter` selects; `None` intercepts nothing.
    pub fn new(filter: Option<Filter>) -> Self {
        let intercept = Self::default();
        intercept.set_filter(filter);
        intercept
    }

    /// Replaces the filter. Like mitmproxy, setting a filter turns interception on and
    /// clearing it turns interception off.
    pub fn set_filter(&self, filter: Option<Filter>) {
        self.active.store(filter.is_some(), Ordering::Relaxed);
        *self.filter.write().unwrap_or_else(PoisonError::into_inner) = filter;
    }

    /// The filter, as written.
    pub fn filter(&self) -> Option<String> {
        let filter = self.filter.read().unwrap_or_else(PoisonError::into_inner);
        filter.as_ref().map(ToString::to_string)
    }

    /// Pauses or resumes intercepting without forgetting the filter (`intercept_active`).
    pub fn set_active(&self, active: bool) {
        self.active.store(active, Ordering::Relaxed);
    }

    /// Whether flows are being intercepted.
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    /// Like mitmproxy, replayed flows are never intercepted.
    fn process(&self, flow: &mut HttpFlow) {
        if !self.is_active() || flow.is_replay.is_some() {
            return;
        }
        let filter = self.filter.read().unwrap_or_else(PoisonError::into_inner);
        if filter.as_ref().is_some_and(|filter| filter.matches(&*flow)) {
            flow.intercept();
        }
    }
}

#[async_trait]
impl Addon for Intercept {
    fn name(&self) -> &str {
        "intercept"
    }

    async fn request(&self, flow: &mut HttpFlow) {
        // A streamed body is on its way to the server already: holding the flow now could not
        // stop or edit it, so the flow is not offered for editing.
        if !flow.request.stream {
            self.process(flow);
        }
    }

    async fn response(&self, flow: &mut HttpFlow) {
        if !flow
            .response
            .as_ref()
            .is_some_and(|response| response.stream)
        {
            self.process(flow);
        }
    }
}
