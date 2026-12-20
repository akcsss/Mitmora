//! Structured edits. The compiler selects exactly one hook before any traffic is processed.

mod headers;
mod json;

use mitmora_filter::Filter;
use mitmora_model::{HttpFlow, RuleOutcome, RuleStage};
use serde::{Deserialize, Serialize};

use super::{Guarded, spec};
use json::Pointer;

/// Message being inspected or modified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageSide {
    /// Original client request.
    Request,
    /// Server response.
    Response,
}

/// A single named field, never a complete header replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    /// Set one header, preserving unrelated headers.
    Header,
    /// Replace matching Cookie pairs or Set-Cookie values, preserving attributes.
    Cookie,
    /// Replace a value at an existing RFC 6901 pointer.
    Json,
}

/// Typed equality on one JSON value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonCondition {
    /// Which message contains this value.
    pub side: MessageSide,
    /// RFC 6901 pointer.
    pub pointer: String,
    /// JSON literal, including quotes for strings.
    pub value: String,
}

/// A field edit and its targeting criteria.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldRule {
    /// Existing flow-filter syntax.
    pub filter: String,
    /// Optional field match in addition to the flow filter.
    pub condition: Option<JsonCondition>,
    /// Message to edit.
    pub side: MessageSide,
    /// Which field family to edit.
    pub field: FieldKind,
    /// Header name, cookie name or JSON pointer.
    pub name: String,
    /// Header template, literal cookie value or JSON literal.
    pub value: String,
}

#[derive(Debug)]
pub(super) struct CompiledField {
    filter: Filter,
    stage: RuleStage,
    side: MessageSide,
    condition: Option<(MessageSide, Pointer, serde_json::Value)>,
    edit: Edit,
}

#[derive(Debug)]
enum Edit {
    Header(String, headers::Template),
    Cookie(String, String),
    Json(Pointer, String),
}

impl CompiledField {
    pub(super) fn new(rule: &FieldRule) -> Result<Self, String> {
        use MessageSide::{Request, Response};
        let filter = spec::parse_filter(rule.filter.trim())?;
        let condition = match &rule.condition {
            Some(c) => Some((
                c.side,
                Pointer::parse(&c.pointer)?,
                json::literal(&c.value)?,
            )),
            None => None,
        };
        if rule.side == Request
            && (filter.references_response() || matches!(condition, Some((Response, ..))))
        {
            return Err(
                "A request edit cannot wait for a response. Choose a response action.".into(),
            );
        }
        let needs_body =
            filter.inspects_body() || rule.field == FieldKind::Json || condition.is_some();
        let stage = match (rule.side, needs_body) {
            (Request, false) => RuleStage::RequestHeaders,
            (Request, true) => RuleStage::Request,
            (Response, false) => RuleStage::ResponseHeaders,
            (Response, true) => RuleStage::Response,
        };
        let name = rule.name.as_str();
        if rule.field != FieldKind::Json && !mitmora_model::Headers::is_valid_name(name.as_bytes())
        {
            return Err("Invalid header or cookie name".into());
        }
        let edit = match rule.field {
            FieldKind::Header => Edit::Header(name.into(), headers::Template::parse(&rule.value)?),
            FieldKind::Cookie => {
                if rule
                    .value
                    .bytes()
                    .any(|b| b < 0x20 || b == 0x7f || b == b';')
                    || !mitmora_model::Headers::is_valid_value(rule.value.as_bytes())
                {
                    return Err("A cookie value cannot include a semicolon or control bytes".into());
                }
                Edit::Cookie(name.into(), rule.value.clone())
            }
            FieldKind::Json => {
                json::literal(&rule.value)?;
                Edit::Json(Pointer::parse(name)?, rule.value.trim().to_owned())
            }
        };
        Ok(Self {
            filter,
            stage,
            side: rule.side,
            condition,
            edit,
        })
    }

    fn update(&self, flow: &mut HttpFlow) -> Result<(), RuleOutcome> {
        let response = self.side == MessageSide::Response;
        let stream = if response {
            flow.response
                .as_ref()
                .ok_or(RuleOutcome::FilterMismatch)?
                .stream
        } else {
            flow.request.stream
        };
        if stream && matches!(self.stage, RuleStage::Request | RuleStage::Response) {
            return Err(RuleOutcome::Streamed);
        }
        let mut decoded = None;
        if let Some((side, pointer, expected)) = &self.condition {
            let bytes = json::decoded(flow, *side)?;
            if pointer.value(&bytes)? != *expected {
                return Err(RuleOutcome::FilterMismatch);
            }
            if *side == self.side {
                decoded = Some(bytes);
            }
        }
        match &self.edit {
            Edit::Json(pointer, value) => json::replace(flow, self.side, pointer, value, decoded),
            Edit::Header(name, template) => {
                let value = template.render(flow)?;
                let headers = headers::target(flow, response)?;
                if headers.get_all(name).eq(std::iter::once(value.as_bytes())) {
                    return Err(RuleOutcome::Unchanged);
                }
                headers.set(name, value);
                Ok(())
            }
            Edit::Cookie(name, value) => {
                headers::cookie(headers::target(flow, response)?, response, name, value)
            }
        }
    }
}

pub(super) fn apply(rules: &[Guarded<CompiledField>], flow: &mut HttpFlow, stage: RuleStage) {
    for guarded in rules.iter().filter(|r| r.rule.stage == stage) {
        let rule = &guarded.rule;
        let outcome = guarded
            .meta
            .check(stage, Some(&rule.filter), flow)
            .and_then(|()| rule.update(flow))
            .err()
            .unwrap_or(RuleOutcome::Applied);
        guarded.meta.record(flow, stage, outcome);
    }
}
