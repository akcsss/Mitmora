//! Modify Headers: sets or removes request and response headers (`modify_headers`,
//! FR-RULE-003).
//!
//! Behaviour ported from mitmproxy `addons/modifyheaders.py` (v12.2.3, MIT).

use mitmora_filter::Filter;
use mitmora_model::{Headers, HttpFlow, RuleOutcome, RuleStage};

use super::Guarded;
use super::spec::{Replacement, parse_spec, unescape};

/// One `[/flow-filter]/name/[@]value` rule; an empty value only removes the header.
#[derive(Debug)]
pub(crate) struct ModifyHeaders {
    filter: Option<Filter>,
    name: String,
    value: Replacement,
}

impl ModifyHeaders {
    pub(crate) fn parse(option: &str) -> Result<Self, String> {
        let spec = parse_spec(option)?;
        let name = String::from_utf8(unescape(spec.subject))
            .map_err(|_| format!("Invalid header name {:?}", spec.subject))?;
        Self::new(spec.filter, name, Replacement::parse(spec.replacement)?)
    }

    pub(crate) fn new(
        filter: Option<Filter>,
        name: String,
        value: Replacement,
    ) -> Result<Self, String> {
        if name.trim().is_empty() {
            return Err(format!("Invalid header name {name:?}"));
        }
        value.check()?;
        Ok(Self {
            filter,
            name,
            value,
        })
    }
}

/// Which headers of the flow to modify.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Side {
    Request,
    Response,
}

/// Every rule's filter sees the unmodified flow; then the headers of the matching rules are
/// removed, then their non-empty values added in rule order.
pub(crate) async fn apply(rules: &[Guarded<ModifyHeaders>], flow: &mut HttpFlow, side: Side) {
    let stage = match side {
        Side::Request => RuleStage::RequestHeaders,
        Side::Response => RuleStage::ResponseHeaders,
    };
    // Resolve every filter against the same input. Keep decisions in definition order,
    // including skipped rules, while waiting for replacement files.
    let mut decisions = Vec::with_capacity(rules.len());
    for guarded in rules {
        let rule = &guarded.rule;
        let value = match guarded.meta.check(stage, rule.filter.as_ref(), flow) {
            Ok(()) => rule.value.read().await.ok_or(RuleOutcome::FileUnavailable),
            Err(reason) => Err(reason),
        };
        decisions.push((guarded, value));
    }
    let Some(target) = headers(flow, side) else {
        return;
    };
    for (guarded, value) in &mut decisions {
        if value.is_ok() && !guarded.meta.is_active() {
            *value = Err(RuleOutcome::Disabled);
        }
        if let Ok(bytes) = value {
            let removed = target.remove(&guarded.rule.name);
            if removed == 0 && bytes.is_empty() {
                *value = Err(RuleOutcome::Unchanged);
            }
        }
    }
    for (guarded, value) in decisions {
        let outcome = match value {
            Err(reason) => reason,
            Ok(bytes) => {
                if !bytes.is_empty()
                    && let Some(headers) = headers(flow, side)
                {
                    headers.append(guarded.rule.name.clone(), bytes);
                }
                RuleOutcome::Applied
            }
        };
        guarded.meta.record(flow, stage, outcome);
    }
}

fn headers(flow: &mut HttpFlow, side: Side) -> Option<&mut Headers> {
    match side {
        Side::Request => Some(&mut flow.request.headers),
        Side::Response => flow.response.as_mut().map(|response| &mut response.headers),
    }
}
