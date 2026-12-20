//! Modify Body: replaces parts of request and response bodies (`modify_body`, FR-RULE-004).
//!
//! Behaviour ported from mitmproxy `addons/modifybody.py` (v12.2.3, MIT): the pattern is a
//! bytes regex where `.` matches any byte (DOTALL), the replacement is inserted literally, and
//! the body is decoded (`Content-Encoding`) before and re-encoded after. Streamed bodies are
//! not modified.

use mitmora_filter::Filter;
use mitmora_model::{HttpFlow, RuleOutcome, RuleStage};
use regex::bytes::{NoExpand, Regex, RegexBuilder};

use super::Guarded;
use super::spec::{Replacement, bytes_pattern, parse_spec, unescape};

/// The largest decoded body that is modified.
const DECODE_LIMIT: usize = 64 << 20;

/// One `[/flow-filter]/regex/[@]replacement` rule.
#[derive(Debug)]
pub(crate) struct ModifyBody {
    filter: Option<Filter>,
    pattern: Regex,
    replacement: Replacement,
}

impl ModifyBody {
    pub(crate) fn parse(option: &str) -> Result<Self, String> {
        let spec = parse_spec(option)?;
        let pattern = bytes_pattern(&unescape(spec.subject));
        Self::new(spec.filter, &pattern, Replacement::parse(spec.replacement)?)
    }

    pub(crate) fn new(
        filter: Option<Filter>,
        pattern: &str,
        replacement: Replacement,
    ) -> Result<Self, String> {
        let regex = RegexBuilder::new(pattern)
            .unicode(false)
            .dot_matches_new_line(true)
            .build()
            .map_err(|error| format!("Invalid regular expression {pattern:?} ({error})"))?;
        replacement.check()?;
        Ok(Self {
            filter,
            pattern: regex,
            replacement,
        })
    }
}

/// Each pattern sees the previous replacement, including any encoding changes.
pub(crate) async fn apply(rules: &[Guarded<ModifyBody>], flow: &mut HttpFlow, stage: RuleStage) {
    for guarded in rules {
        let outcome = apply_one(guarded, flow, stage)
            .await
            .err()
            .unwrap_or(RuleOutcome::Applied);
        guarded.meta.record(flow, stage, outcome);
    }
}

async fn apply_one(
    guarded: &Guarded<ModifyBody>,
    flow: &mut HttpFlow,
    stage: RuleStage,
) -> Result<(), RuleOutcome> {
    let rule = &guarded.rule;
    guarded.meta.check(stage, rule.filter.as_ref(), flow)?;
    let (body, headers, stream) = match &flow.response {
        Some(response) => (&response.body, &response.headers, response.stream),
        None => (
            &flow.request.body,
            &flow.request.headers,
            flow.request.stream,
        ),
    };
    if stream {
        return Err(RuleOutcome::Streamed);
    }
    if body.is_truncated() {
        return Err(RuleOutcome::Truncated);
    }
    let replacement = rule
        .replacement
        .read()
        .await
        .ok_or(RuleOutcome::FileUnavailable)?;
    if !guarded.meta.is_active() {
        return Err(RuleOutcome::Disabled);
    }
    let encoding = headers.get_str("content-encoding").unwrap_or_default();
    let content = mitmora_proto::encoding::decode(body.as_bytes(), encoding, DECODE_LIMIT)
        .inspect_err(|error| tracing::warn!(%error, "cannot decode body for modify_body"))
        .map_err(|_| RuleOutcome::EncodingFailed)?;
    let modified = rule.pattern.replace_all(&content, NoExpand(&replacement));
    if matches!(modified, std::borrow::Cow::Borrowed(_)) {
        return Err(RuleOutcome::PatternMismatch);
    }
    if modified[..] == content[..] {
        return Err(RuleOutcome::Unchanged);
    }
    let bytes = mitmora_proto::encoding::encode(&modified, encoding)
        .inspect_err(|error| tracing::warn!(%error, "cannot encode body for modify_body"))
        .map_err(|_| RuleOutcome::EncodingFailed)?;
    match &mut flow.response {
        Some(response) => response.set_body(bytes),
        None => flow.request.set_body(bytes),
    }
    Ok(())
}
