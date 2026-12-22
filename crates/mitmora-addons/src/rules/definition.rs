//! Compiled rule provenance shared between the settings catalog and the evaluator.

use std::sync::Arc;

use mitmora_filter::Filter;
use mitmora_model::{HttpFlow, RuleKey, RuleOutcome, RuleSource, RuleStage};

use super::{Replacement, Rule, RuleKind};
use crate::decoding::matches;

/// One configured rule as it appears in the local settings inspector.
#[derive(Debug, Clone)]
pub struct RuleDefinition {
    /// Identity recorded in matching flows.
    pub key: Arc<RuleKey>,
    /// Editable option line, or a readable description of the plugin declaration.
    pub text: Arc<str>,
    /// Whether the provider was enabled at the time of the snapshot.
    pub enabled: bool,
}

pub(super) type RuleGate = Arc<dyn Fn() -> bool + Send + Sync>;

pub(super) struct RuleMeta {
    key: Arc<RuleKey>,
    text: Arc<str>,
    gate: Option<RuleGate>,
}

impl std::fmt::Debug for RuleMeta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.key.fmt(f)
    }
}

impl RuleMeta {
    pub(super) fn setting(option: &'static str, index: usize, value: &str) -> Self {
        Self {
            key: Arc::new(RuleKey::new(option, RuleSource::Setting(index), value)),
            text: value.into(),
            gate: None,
        }
    }

    pub(super) fn grouped(option: &'static str, group: &str, name: &str, text: String) -> Self {
        let source = RuleSource::Group {
            group: group.into(),
            rule: name.into(),
        };
        Self {
            key: Arc::new(RuleKey::new(option, source, &text)),
            text: text.into(),
            gate: None,
        }
    }

    pub(super) fn plugin(rule: &Rule, gate: Option<RuleGate>) -> Self {
        let (option, action) = describe(&rule.kind);
        let text = match &rule.filter {
            Some(filter) => format!("{} · {action}", filter.pattern()),
            None => action,
        };
        let source = RuleSource::Plugin(rule.name.as_str().into());
        Self {
            key: Arc::new(RuleKey::new(option, source, &text)),
            text: text.into(),
            gate,
        }
    }

    pub(super) fn snapshot(&self) -> RuleDefinition {
        RuleDefinition {
            key: Arc::clone(&self.key),
            text: Arc::clone(&self.text),
            enabled: self.is_active(),
        }
    }

    pub(super) fn is_active(&self) -> bool {
        self.gate.as_ref().is_none_or(|active| active())
    }

    pub(super) fn check(
        &self,
        stage: RuleStage,
        filter: Option<&Filter>,
        flow: &HttpFlow,
    ) -> Result<(), RuleOutcome> {
        if matches!(stage, RuleStage::Request | RuleStage::RequestHeaders)
            && !super::request_pending(flow)
        {
            return Err(RuleOutcome::Answered);
        }
        if !self.is_active() {
            return Err(RuleOutcome::Disabled);
        }
        if !matches(filter, flow) {
            return Err(RuleOutcome::FilterMismatch);
        }
        Ok(())
    }

    pub(super) fn record(&self, flow: &mut HttpFlow, stage: RuleStage, outcome: RuleOutcome) {
        flow.rule_trace.record(&self.key, stage, outcome);
    }
}

/// The data and metadata are compiled together, so a live reload cannot re-label a decision.
#[derive(Debug)]
pub(super) struct Guarded<T> {
    pub(super) rule: T,
    pub(super) meta: RuleMeta,
}

fn replacement(value: &Replacement) -> String {
    match value {
        Replacement::Literal(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        Replacement::File(path) => format!("@{}", path.display()),
    }
}

fn describe(kind: &RuleKind) -> (&'static str, String) {
    match kind {
        RuleKind::MapLocal { url, path } => ("map_local", format!("{url} → {}", path.display())),
        RuleKind::MapRemote { url, replacement } => {
            ("map_remote", format!("{url} → {replacement}"))
        }
        RuleKind::ModifyHeaders { name, value } => (
            "modify_headers",
            format!(
                "{name} → {}",
                value.as_ref().map(replacement).unwrap_or_default()
            ),
        ),
        RuleKind::ModifyBody {
            pattern,
            replacement: value,
        } => ("modify_body", format!("{pattern} → {}", replacement(value))),
        RuleKind::Block { status } => ("block_list", status.to_string()),
    }
}

/// A filter that reads a body must wait for the request hook.
pub(super) fn request_stage(filter: Option<&Filter>) -> RuleStage {
    if filter.is_some_and(Filter::inspects_body) {
        RuleStage::Request
    } else {
        RuleStage::RequestHeaders
    }
}
