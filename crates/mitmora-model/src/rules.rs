//! Per-exchange rule decisions. The trace identifies a definition without copying its
//! replacement values, cookies or file contents into the flow.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;

/// Where a rule was defined.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RuleSource {
    /// Zero-based position within a settings option.
    Setting(usize),
    /// Qualified provider and rule name.
    Plugin(Arc<str>),
    /// Stable user-visible identity within a named desktop group.
    Group {
        /// Group name.
        group: Arc<str>,
        /// Unique rule name within this group.
        rule: Arc<str>,
    },
}

/// Identifies one particular version of a rule. Editing or reordering definitions must
/// not cause historical flows to link silently to a different rule at the same position.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RuleKey {
    /// Engine option, for example `map_remote`.
    pub option: &'static str,
    /// Defining option row or plugin.
    pub source: RuleSource,
    revision: u64,
}

impl RuleKey {
    /// Constructs an in-session lookup key for the supplied definition.
    pub fn new(option: &'static str, source: RuleSource, definition: &str) -> Self {
        let mut hash = DefaultHasher::new();
        definition.hash(&mut hash);
        Self {
            option,
            source,
            revision: hash.finish(),
        }
    }
}

/// Hook where a decision was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleStage {
    /// Before the request body is received.
    RequestHeaders,
    /// After reading or forwarding the request body.
    Request,
    /// Before reading the response body.
    ResponseHeaders,
    /// After reading or forwarding the response body.
    Response,
}

/// What happened when the engine reached a configured rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleOutcome {
    /// The rule took effect.
    Applied,
    /// Its provider was inactive.
    Disabled,
    /// Its flow filter did not select the exchange.
    FilterMismatch,
    /// The URL or body pattern did not match.
    PatternMismatch,
    /// The replacement or header operation made no change.
    Unchanged,
    /// Another matching block rule determined the response.
    Superseded,
    /// Another rule had already answered or killed the request.
    Answered,
    /// The body had already been forwarded.
    Streamed,
    /// Only a prefix of the body was retained.
    Truncated,
    /// Decoding or re-encoding the content failed.
    EncodingFailed,
    /// A replacement file was unavailable.
    FileUnavailable,
    /// The URL rewrite would have produced an invalid destination.
    InvalidUrl,
    /// There were no relevant cookies for this exchange.
    NoCookies,
    /// A structured input could not be parsed or a rendered value was invalid.
    InvalidValue,
}

/// Per-exchange network simulation, selected before the proxy starts forwarding.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkEffects {
    /// Hold a request for this many milliseconds.
    pub delay_ms: u64,
    /// Hold then end the connection without contacting the origin.
    pub timeout_ms: Option<u64>,
    /// Close after this many response payload bytes, or before forwarding when zero.
    pub disconnect_after: Option<u64>,
    /// Response throughput in bytes per second, zero for unlimited.
    pub bytes_per_second: u64,
}

/// One entry in the order in which rules were evaluated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleStep {
    /// Originating definition.
    pub key: Arc<RuleKey>,
    /// Engine hook.
    pub stage: RuleStage,
    /// Recorded decision.
    pub outcome: RuleOutcome,
}

/// Immutable snapshots share their entries. Flows without any rules allocate nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleTrace {
    steps: Option<Arc<Vec<RuleStep>>>,
    omitted: usize,
}

impl RuleTrace {
    /// Appends a decision, bounding the memory retained by very large rule sets.
    pub fn record(&mut self, key: &Arc<RuleKey>, stage: RuleStage, outcome: RuleOutcome) {
        const MAX_STEPS: usize = 512;
        let steps = self.steps.get_or_insert_with(Arc::default);
        if steps.len() >= MAX_STEPS {
            self.omitted += 1;
            return;
        }
        Arc::make_mut(steps).push(RuleStep {
            key: Arc::clone(key),
            stage,
            outcome,
        });
    }

    /// Recorded decisions, oldest first.
    pub fn steps(&self) -> &[RuleStep] {
        self.steps.as_deref().map_or(&[], Vec::as_slice)
    }

    /// Number of decisions beyond the per-flow limit.
    pub fn omitted(&self) -> usize {
        self.omitted
    }
}
