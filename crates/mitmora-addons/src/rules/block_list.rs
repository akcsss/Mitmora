//! Block List: answers matching requests with a fixed status, or kills them
//! (`block_list`, FR-RULE-005).
//!
//! Behaviour ported from mitmproxy `addons/blocklist.py` (v12.2.3, MIT).

use bytes::Bytes;
use mitmora_filter::Filter;
use mitmora_model::{Headers, HttpFlow, Response};

use super::spec::{parse_filter, split};
use super::{Guarded, SERVER, matches, now};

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
pub(crate) fn apply(rules: &[Guarded<Block>], flow: &mut HttpFlow, body_stage: bool) {
    let mut matching = rules
        .iter()
        .filter_map(Guarded::active)
        .filter(|rule| rule.filter.as_ref().is_some_and(Filter::inspects_body) == body_stage)
        .filter(|rule| matches(rule.filter.as_ref(), flow))
        .map(|rule| rule.status);
    let Some(last) = matching.next() else {
        return;
    };
    let mut status = last;
    for next in matching {
        if status != NO_RESPONSE {
            status = next;
        }
    }
    if status == NO_RESPONSE {
        flow.kill(now());
    } else {
        let headers: Headers = [("Server", SERVER)].into_iter().collect();
        flow.response = Some(Response::new(status, headers, Bytes::new()));
    }
}
