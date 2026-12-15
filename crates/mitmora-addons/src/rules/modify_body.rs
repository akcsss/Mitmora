//! Modify Body: replaces parts of request and response bodies (`modify_body`, FR-RULE-004).
//!
//! Behaviour ported from mitmproxy `addons/modifybody.py` (v12.2.3, MIT): the pattern is a
//! bytes regex where `.` matches any byte (DOTALL), the replacement is inserted literally, and
//! the body is decoded (`Content-Encoding`) before and re-encoded after. Streamed bodies are
//! not modified.

use mitmora_filter::Filter;
use mitmora_model::{Body, HttpFlow};
use regex::bytes::{NoExpand, Regex, RegexBuilder};

use super::spec::{Replacement, bytes_pattern, parse_spec, unescape};
use super::{Guarded, matches};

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

/// Applies the matching rules to the response body if there is a response, else to the
/// request body.
pub(crate) async fn apply(rules: &[Guarded<ModifyBody>], flow: &mut HttpFlow) {
    for guarded in rules {
        let Some(rule) = guarded.active() else {
            continue;
        };
        if !matches(rule.filter.as_ref(), flow) {
            continue;
        }
        let Some(replacement) = rule.replacement.read().await else {
            continue;
        };
        if !guarded.is_active() {
            continue;
        }
        match flow.response.as_mut() {
            Some(response) if !response.stream => {
                let encoding = response.headers.get_str("content-encoding");
                if let Some(body) = replace(&response.body, encoding, &rule.pattern, &replacement) {
                    response.set_body(body);
                }
            }
            Some(_) => {}
            None if !flow.request.stream => {
                let request = &mut flow.request;
                let encoding = request.headers.get_str("content-encoding");
                if let Some(body) = replace(&request.body, encoding, &rule.pattern, &replacement) {
                    request.set_body(body);
                }
            }
            None => {}
        }
    }
}

/// The body with every match replaced, encoded like the original; `None` if nothing changed
/// or the body cannot be decoded.
fn replace(
    body: &Body,
    encoding: Option<&str>,
    pattern: &Regex,
    replacement: &[u8],
) -> Option<Vec<u8>> {
    if body.is_truncated() {
        return None;
    }
    let encoding = encoding.unwrap_or_default();
    let content = mitmora_proto::encoding::decode(body.as_bytes(), encoding, DECODE_LIMIT)
        .inspect_err(|error| tracing::warn!(%error, "cannot decode body for modify_body"))
        .ok()?;
    let modified = pattern.replace_all(&content, NoExpand(replacement));
    if modified[..] == content[..] {
        return None;
    }
    mitmora_proto::encoding::encode(&modified, encoding)
        .inspect_err(|error| tracing::warn!(%error, "cannot encode body for modify_body"))
        .ok()
}
