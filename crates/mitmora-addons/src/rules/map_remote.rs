//! Map Remote: sends requests to another URL (`map_remote`, FR-RULE-002).
//!
//! Behaviour ported from mitmproxy `addons/mapremote.py` (v12.2.3, MIT). The replacement is a
//! Python `re.sub` template (`\1`, `\g<name>`); group references are checked when the rule is
//! parsed instead of when it first matches.

use mitmora_filter::Filter;
use mitmora_model::{HttpFlow, RuleOutcome, RuleStage};
use regex::Regex;

use super::spec::{parse_spec, python_template};
use super::{Guarded, request_stage};

/// One `[/flow-filter]/url-regex/replacement` rule.
#[derive(Debug)]
pub(crate) struct MapRemote {
    filter: Option<Filter>,
    url: Regex,
    /// The replacement in `regex` template syntax.
    replacement: String,
}

impl MapRemote {
    pub(crate) fn parse(option: &str) -> Result<Self, String> {
        let spec = parse_spec(option)?;
        Self::new(spec.filter, spec.subject, spec.replacement)
    }

    pub(crate) fn new(filter: Option<Filter>, url: &str, template: &str) -> Result<Self, String> {
        let url = Regex::new(url)
            .map_err(|error| format!("Invalid regular expression {url:?} ({error})"))?;
        let replacement = python_template(template, &url)
            .map_err(|error| format!("Invalid replacement {template:?} ({error})"))?;
        Ok(Self {
            filter,
            url,
            replacement,
        })
    }

    fn rewrite(&self, flow: &mut HttpFlow) -> RuleOutcome {
        let url = flow.request.pretty_url();
        let mapped = self.url.replace_all(&url, self.replacement.as_str());
        if matches!(mapped, std::borrow::Cow::Borrowed(_)) {
            return RuleOutcome::PatternMismatch;
        }
        // Setting the URL also rewrites the Host header, so only do it on a change.
        if mapped == url {
            return RuleOutcome::Unchanged;
        }
        if let Err(error) = flow.request.set_url(&mapped) {
            tracing::warn!(%error, "map_remote produced an invalid URL");
            return RuleOutcome::InvalidUrl;
        }
        RuleOutcome::Applied
    }
}

/// Rewrites the URL with every matching rule in turn.
pub(crate) fn apply(rules: &[Guarded<MapRemote>], flow: &mut HttpFlow, stage: RuleStage) {
    for guarded in rules {
        let rule = &guarded.rule;
        if request_stage(rule.filter.as_ref()) != stage {
            continue;
        }
        let outcome = match guarded.meta.check(stage, rule.filter.as_ref(), flow) {
            Ok(()) => rule.rewrite(flow),
            Err(reason) => reason,
        };
        guarded.meta.record(flow, stage, outcome);
    }
}
