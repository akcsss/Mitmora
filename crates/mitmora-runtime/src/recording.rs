//! Recording admission is decided once, before any URL rewrite or breakpoint.
//! Existing streams settle normally when the next request's scope changes.

use std::sync::{PoisonError, RwLock};

use async_trait::async_trait;
use mitmora_filter::{Filter, FlowRef};
use mitmora_model::{HttpFlow, TcpFlow};
use mitmora_proxy::Addon;
use serde::{Deserialize, Serialize};

use crate::{Runtime, ServiceError};

/// Desktop recording preferences. This never changes listener or forwarding settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordingOptions {
    /// Whether new network flows enter the store.
    pub enabled: bool,
    /// An expression evaluated on request headers or at transport connection start.
    pub filter: String,
    /// Number of entries to retain in creation order.
    pub max_flows: usize,
}

struct Policy {
    options: RecordingOptions,
    filter: Option<Filter>,
}

impl Policy {
    fn compile(mut options: RecordingOptions) -> Result<Self, ServiceError> {
        options.filter = options.filter.trim().to_owned();
        let filter = (!options.filter.is_empty())
            .then(|| Filter::parse(&options.filter))
            .transpose()
            .map_err(|e| ServiceError::new("invalid_filter", e.to_string()))?;
        if filter.as_ref().is_some_and(Filter::needs_late_fields) {
            return Err(ServiceError::new(
                "recording_late_fields",
                "recording requires a filter available at request headers",
            ));
        }
        Ok(Self { options, filter })
    }
}

pub(crate) struct Admission(RwLock<Policy>);

impl Admission {
    pub(crate) fn new(saved: Option<RecordingOptions>, limit: usize) -> Self {
        let fallback = RecordingOptions {
            enabled: true,
            filter: String::new(),
            max_flows: limit,
        };
        let policy = match Policy::compile(saved.unwrap_or_else(|| fallback.clone())) {
            Ok(policy) => policy,
            Err(error) => {
                // An unreadable scope must not silently expand the set of recorded requests.
                tracing::warn!(%error, "recording paused because the saved scope is invalid");
                Policy {
                    options: RecordingOptions {
                        enabled: false,
                        ..fallback
                    },
                    filter: None,
                }
            }
        };
        Self(RwLock::new(policy))
    }

    pub(crate) fn options(&self) -> RecordingOptions {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .options
            .clone()
    }

    pub(crate) fn accepts(&self, flow: FlowRef<'_>) -> bool {
        let policy = self.0.read().unwrap_or_else(PoisonError::into_inner);
        policy.options.enabled
            && policy
                .filter
                .as_ref()
                .is_none_or(|filter| filter.matches(flow))
    }
}

#[async_trait]
impl Addon for Admission {
    fn name(&self) -> &str {
        "recording_scope"
    }

    async fn request_headers(&self, flow: &mut HttpFlow) {
        flow.record = flow.is_replay.is_some() || self.accepts(FlowRef::Http(flow));
    }

    async fn tcp_start(&self, flow: &mut TcpFlow) {
        flow.record = self.accepts(FlowRef::Tcp(flow));
    }
}

impl Runtime {
    /// Current policy for new connections. The desktop list may be independently frozen.
    pub fn recording_options(&self) -> RecordingOptions {
        self.admission.options()
    }

    /// Validates before changing the live policy or evicting any records.
    pub fn configure_recording(&self, options: RecordingOptions) -> Result<(), ServiceError> {
        if options.max_flows == 0 || options.max_flows < self.interception.intercepted().len() {
            return Err(ServiceError::new(
                "recording_limit",
                "the limit must be positive and cover every held request",
            ));
        }
        let policy = Policy::compile(options)?;
        let options = policy.options.clone();
        *self
            .admission
            .0
            .write()
            .unwrap_or_else(PoisonError::into_inner) = policy;
        self.store.set_max_flows(options.max_flows);
        self.settings
            .update(|s| s.recording = Some(options))
            .map_err(|err| ServiceError::new("settings_save_failed", err))
    }
}
