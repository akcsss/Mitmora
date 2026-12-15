//! Map Remote: sends requests to another URL (`map_remote`, FR-RULE-002).
//!
//! Behaviour ported from mitmproxy `addons/mapremote.py` (v12.2.3, MIT). The replacement is a
//! Python `re.sub` template (`\1`, `\g<name>`); group references are checked when the rule is
//! parsed instead of when it first matches.

use mitmora_filter::Filter;
use mitmora_model::HttpFlow;
use regex::Regex;

use super::spec::{parse_spec, python_template};
use super::{Guarded, matches};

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
}

/// Rewrites the URL with every matching rule in turn.
pub(crate) fn apply(rules: &[Guarded<MapRemote>], flow: &mut HttpFlow, body_stage: bool) {
    for rule in rules.iter().filter_map(Guarded::active) {
        if rule.filter.as_ref().is_some_and(Filter::inspects_body) != body_stage {
            continue;
        }
        if !matches(rule.filter.as_ref(), flow) {
            continue;
        }
        let url = flow.request.pretty_url();
        let mapped = rule.url.replace_all(&url, rule.replacement.as_str());
        // Setting the URL also rewrites the Host header, so only do it on a change.
        if mapped != url
            && let Err(error) = flow.request.set_url(&mapped)
        {
            tracing::warn!(%error, "map_remote produced an invalid URL");
        }
    }
}
