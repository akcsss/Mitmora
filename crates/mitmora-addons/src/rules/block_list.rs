//! Block List: answers matching requests with a fixed status, or kills them
//! (`block_list`, FR-RULE-005).
//!
//! Behaviour ported from mitmproxy `addons/blocklist.py` (v12.2.3, MIT).

use bytes::Bytes;
use mitmora_filter::Filter;
use mitmora_model::{Headers, HttpFlow, Response, RuleOutcome, RuleStage};

use super::spec::{parse_filter, split};
use super::{Guarded, SERVER, now, request_stage};

/// The status that closes the connection without a response (nginx's 444).
const NO_RESPONSE: u16 = 444;

/// One `/flow-filter/status-code` rule.
#[derive(Debug)]
pub(crate) struct Block {
    /// `None` blocks every request (only rule packs can say so).
    filter: Option<Filter>,
    status: u16,
}

impl Block {
    pub(crate) fn parse(option: &str) -> Result<Self, String> {
        let [filter, status] = split(option, 3)?[..] else {
            return Err("Invalid number of parameters (2 are expected)".to_owned());
        };
        let status = status
            .trim()
            .parse()
            .map_err(|_| format!("Invalid HTTP status code: {status}"))?;
        Self::new(Some(parse_filter(filter)?), status)
    }

    pub(crate) fn new(filter: Option<Filter>, status: u16) -> Result<Self, String> {
        if !(100..=999).contains(&status) {
            return Err(format!("Invalid HTTP status code: {status}"));
        }
        Ok(Self { filter, status })
    }
}

/// Blocks the request if a rule matches. As in mitmproxy, where every matching rule is
/// applied in turn, the last matching rule decides the status, but a 444 rule always kills.
pub(crate) fn apply(rules: &[Guarded<Block>], flow: &mut HttpFlow, stage: RuleStage) {
    let mut decisions = Vec::new();
    let mut winner = None;
    for guarded in rules {
        let rule = &guarded.rule;
        if request_stage(rule.filter.as_ref()) != stage {
            continue;
        }
        let decision = guarded.meta.check(stage, rule.filter.as_ref(), flow);
        if decision.is_ok() && !matches!(winner, Some((_, NO_RESPONSE))) {
            winner = Some((decisions.len(), rule.status));
        }
        decisions.push((&guarded.meta, decision));
    }
    for (index, (meta, decision)) in decisions.into_iter().enumerate() {
        let outcome = match decision {
            Err(reason) => reason,
            Ok(()) if winner.is_some_and(|(i, _)| i == index) => RuleOutcome::Applied,
            Ok(()) => RuleOutcome::Superseded,
        };
        meta.record(flow, stage, outcome);
    }
    let Some((_, status)) = winner else {
        return;
    };
    if status == NO_RESPONSE {
        flow.kill(now());
    } else {
        let headers: Headers = [("Server", SERVER)].into_iter().collect();
        flow.response = Some(Response::new(status, headers, Bytes::new()));
    }
}
