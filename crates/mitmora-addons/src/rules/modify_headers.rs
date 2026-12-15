//! Modify Headers: sets or removes request and response headers (`modify_headers`,
//! FR-RULE-003).
//!
//! Behaviour ported from mitmproxy `addons/modifyheaders.py` (v12.2.3, MIT).

use mitmora_filter::Filter;
use mitmora_model::{Headers, HttpFlow};

use super::spec::{Replacement, parse_spec, unescape};
use super::{Guarded, matches};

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
    let matching: Vec<_> = rules
        .iter()
        .filter_map(|guarded| Some((guarded, guarded.active()?)))
        .filter(|(_, rule)| matches(rule.filter.as_ref(), flow))
        .collect();
    if matching.is_empty() {
        return;
    }
    let mut values = Vec::with_capacity(matching.len());
    for (guarded, rule) in matching {
        values.push((guarded, rule, rule.value.read().await));
    }
    values.retain(|(guarded, _, _)| guarded.is_active());
    let Some(headers) = headers(flow, side) else {
        return;
    };
    for (_, rule, _) in &values {
        headers.remove(&rule.name);
    }
    for (_, rule, value) in values {
        if let Some(value) = value.filter(|value| !value.is_empty()) {
            headers.append(rule.name.clone(), value);
        }
    }
}

fn headers(flow: &mut HttpFlow, side: Side) -> Option<&mut Headers> {
    match side {
        Side::Request => Some(&mut flow.request.headers),
        Side::Response => flow.response.as_mut().map(|response| &mut response.headers),
    }
}
