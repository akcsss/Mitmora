//! Resolve an existing pointer to a borrowed JSON token. Only its byte range is
//! replaced, preserving whitespace, number spellings and unrelated duplicate keys.

use std::collections::BTreeMap;

use mitmora_model::{Body, Headers, HttpFlow, RuleOutcome};
use mitmora_proto::encoding;
use serde_json::{Value, value::RawValue};

use super::MessageSide;

#[derive(Debug)]
pub(super) struct Pointer(Vec<String>);

pub(super) fn literal(text: &str) -> Result<Value, String> {
    serde_json::from_str(text).map_err(|e| format!("Invalid JSON literal: {e}"))
}

impl Pointer {
    pub(super) fn parse(path: &str) -> Result<Self, String> {
        let Some(parts) = path.strip_prefix('/') else {
            return Err("A JSON field pointer must start with /".into());
        };
        let mut tokens = Vec::new();
        for token in parts.split('/') {
            if tokens.len() >= 128 || token.split('~').skip(1).any(|s| !s.starts_with(['0', '1'])) {
                return Err("Invalid JSON pointer depth or escape".into());
            }
            tokens.push(token.replace("~1", "/").replace("~0", "~"));
        }
        Ok(Self(tokens))
    }

    fn resolve<'a>(&self, bytes: &'a [u8]) -> Result<&'a str, RuleOutcome> {
        let mut raw: &RawValue =
            serde_json::from_slice(bytes).map_err(|_| RuleOutcome::InvalidValue)?;
        for key in &self.0 {
            let text = raw.get();
            let child = match text.as_bytes().first() {
                Some(b'{') => {
                    let object: BTreeMap<String, &RawValue> =
                        serde_json::from_str(text).map_err(|_| RuleOutcome::InvalidValue)?;
                    object.get(key).copied()
                }
                Some(b'[') if !key.starts_with('+') && (!key.starts_with('0') || key == "0") => {
                    let values: Vec<&RawValue> =
                        serde_json::from_str(text).map_err(|_| RuleOutcome::InvalidValue)?;
                    key.parse::<usize>()
                        .ok()
                        .and_then(|i| values.get(i).copied())
                }
                _ => None,
            };
            raw = child.ok_or(RuleOutcome::PatternMismatch)?;
        }
        Ok(raw.get())
    }

    pub(super) fn value(&self, bytes: &[u8]) -> Result<Value, RuleOutcome> {
        serde_json::from_str(self.resolve(bytes)?).map_err(|_| RuleOutcome::InvalidValue)
    }
}

fn parts(flow: &HttpFlow, side: MessageSide) -> Result<(&Body, &Headers, bool), RuleOutcome> {
    match side {
        MessageSide::Request => Ok((
            &flow.request.body,
            &flow.request.headers,
            flow.request.stream,
        )),
        MessageSide::Response => flow
            .response
            .as_ref()
            .map(|r| (&r.body, &r.headers, r.stream))
            .ok_or(RuleOutcome::FilterMismatch),
    }
}

pub(super) fn decoded(flow: &HttpFlow, side: MessageSide) -> Result<Vec<u8>, RuleOutcome> {
    let (body, headers, stream) = parts(flow, side)?;
    if body.is_truncated() {
        return Err(RuleOutcome::Truncated);
    }
    if stream {
        return Err(RuleOutcome::Streamed);
    }
    let encoding = headers.get_str("content-encoding").unwrap_or_default();
    encoding::decode(
        body.as_bytes(),
        encoding,
        crate::decoding::MATCH_DECODE_LIMIT,
    )
    .map_err(|_| RuleOutcome::EncodingFailed)
}

pub(super) fn replace(
    flow: &mut HttpFlow,
    side: MessageSide,
    pointer: &Pointer,
    literal: &str,
    cached: Option<Vec<u8>>,
) -> Result<(), RuleOutcome> {
    let mut content = match cached {
        Some(bytes) => bytes,
        None => decoded(flow, side)?,
    };
    let token = pointer.resolve(&content)?;
    if token == literal {
        return Err(RuleOutcome::Unchanged);
    }
    // RawValue borrows from content. Computing the offset avoids matching equal values elsewhere.
    let start = token.as_ptr() as usize - content.as_ptr() as usize;
    content.splice(start..start + token.len(), literal.bytes());
    let (_, headers, _) = parts(flow, side)?;
    let encoding = headers.get_str("content-encoding").unwrap_or_default();
    let bytes = encoding::encode(&content, encoding).map_err(|_| RuleOutcome::EncodingFailed)?;
    match side {
        MessageSide::Request => flow.request.set_body(bytes),
        MessageSide::Response => flow
            .response
            .as_mut()
            .ok_or(RuleOutcome::FilterMismatch)?
            .set_body(bytes),
    }
    Ok(())
}
