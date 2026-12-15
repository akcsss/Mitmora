//! Unified MCP `patch` JSON Schema, typed patch parsing, and plugin tool argument validation.
//!
//! Keeping schema generation and parsing in one module ensures advertised tool parameters and
//! runtime validation share the same field lists and constraints.

use mitmora_runtime::{FlowPatch, MessagePatch, ServiceError};
use serde_json::{Value, json};

const ALLOWED_PATCH_KEYS: &[&str] = &["request", "response", "marked", "comment"];
const ALLOWED_REQUEST_KEYS: &[&str] = &[
    "method",
    "url",
    "headers",
    "set_headers",
    "remove_headers",
    "body",
];
const ALLOWED_RESPONSE_KEYS: &[&str] = &[
    "status_code",
    "reason",
    "headers",
    "set_headers",
    "remove_headers",
    "body",
];

/// JSON Schema for the `patch` parameter of `update_flow`, `resume_flow` and `replay_flow`.
pub(crate) fn flow_patch_schema() -> Value {
    let header_pair = json!({
        "type": "array",
        "prefixItems": [{ "type": "string" }, { "type": "string" }],
        "items": { "type": "string" },
        "minItems": 2,
        "maxItems": 2
    });
    let message_patch = |is_request: bool| -> Value {
        let mut props = serde_json::Map::new();
        if is_request {
            props.insert(
                "method".into(),
                json!({ "type": "string", "description": "HTTP method (e.g. GET, POST)." }),
            );
            props.insert(
                "url".into(),
                json!({ "type": "string", "description": "Full request URL." }),
            );
        } else {
            props.insert(
                "status_code".into(),
                json!({
                    "type": "integer",
                    "minimum": 100,
                    "maximum": 999,
                    "description": "HTTP status code."
                }),
            );
            props.insert(
                "reason".into(),
                json!({ "type": "string", "description": "HTTP reason phrase." }),
            );
        }
        props.insert(
            "headers".into(),
            json!({
                "type": "array",
                "items": header_pair,
                "description": "Replace all headers with [name, value] pairs."
            }),
        );
        props.insert(
            "set_headers".into(),
            json!({
                "type": "array",
                "items": header_pair,
                "description": "Add or overwrite specific [name, value] headers."
            }),
        );
        props.insert(
            "remove_headers".into(),
            json!({
                "type": "array",
                "items": { "type": "string" },
                "description": "Header names to remove (case-insensitive)."
            }),
        );
        props.insert(
            "body".into(),
            json!({
                "type": "string",
                "description": "UTF-8 decoded body text (re-encoded if Content-Encoding is set)."
            }),
        );
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": props
        })
    };
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "request": message_patch(true),
            "response": message_patch(false),
            "marked": { "type": "string", "description": "Optional marker icon/label." },
            "comment": { "type": "string", "description": "Optional user comment." }
        }
    })
}

/// Validates plugin-contributed MCP tool arguments against the tool's declared `inputSchema`.
pub(crate) fn validate_plugin_tool_args(schema: &Value, args: &Value) -> Result<(), ServiceError> {
    let Some(schema_obj) = schema.as_object() else {
        return Ok(());
    };
    let Some(args_obj) = args.as_object() else {
        return Err(ServiceError::new(
            "invalid_params",
            "tool arguments must be a JSON object",
        ));
    };
    if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
        for field in required.iter().filter_map(Value::as_str) {
            if !args_obj.contains_key(field) {
                return Err(ServiceError::new(
                    "invalid_params",
                    format!("missing required parameter `{field}`"),
                ));
            }
        }
    }
    if let Some(properties) = schema_obj.get("properties").and_then(Value::as_object) {
        for (key, value) in args_obj {
            if let Some(prop_schema) = properties.get(key)
                && let Some(expected_type) = prop_schema.get("type").and_then(Value::as_str)
            {
                let matches = match expected_type {
                    "string" => value.is_string(),
                    "boolean" => value.is_boolean(),
                    "integer" => value.is_i64() || value.is_u64(),
                    "number" => value.is_number(),
                    "array" => value.is_array(),
                    "object" => value.is_object(),
                    "null" => value.is_null(),
                    _ => true,
                };
                if !matches {
                    return Err(ServiceError::new(
                        "invalid_params",
                        format!("parameter `{key}` must be of type `{expected_type}`"),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Parses a `patch` argument. Every field present must have the documented type and range;
/// anything else is rejected as `invalid_params` naming the field.
pub(crate) fn parse_patch(value: Option<&Value>) -> Result<FlowPatch, ServiceError> {
    let value =
        value.ok_or_else(|| ServiceError::new("invalid_params", "missing `patch` object"))?;
    let Some(map) = value.as_object() else {
        return Err(invalid("patch", "must be an object"));
    };
    for key in map.keys() {
        if !ALLOWED_PATCH_KEYS.contains(&key.as_str()) {
            return Err(invalid(&format!("patch.{key}"), "is not a supported field"));
        }
    }
    let request = map
        .get("request")
        .filter(|v| !v.is_null())
        .map(|obj| parse_message(obj, "patch.request", false))
        .transpose()?;
    let response = map
        .get("response")
        .filter(|v| !v.is_null())
        .map(|obj| parse_message(obj, "patch.response", true))
        .transpose()?;
    Ok(FlowPatch {
        request,
        response,
        marked: opt_string(value, "marked", "patch")?,
        comment: opt_string(value, "comment", "patch")?,
    })
}

pub(crate) fn invalid(field: &str, problem: &str) -> ServiceError {
    ServiceError::new("invalid_params", format!("`{field}` {problem}"))
}

fn opt_string(obj: &Value, key: &str, parent: &str) -> Result<Option<String>, ServiceError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(invalid(&format!("{parent}.{key}"), "must be a string")),
    }
}

fn parse_header_pairs(
    obj: &Value,
    key: &str,
    path: &str,
) -> Result<Option<Vec<(String, String)>>, ServiceError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => items
            .iter()
            .enumerate()
            .map(|(index, pair)| match pair.as_array().map(Vec::as_slice) {
                Some([Value::String(name), Value::String(value)]) if !name.is_empty() => {
                    Ok((name.clone(), value.clone()))
                }
                _ => Err(invalid(
                    &format!("{path}.{key}[{index}]"),
                    "must be a [name, value] pair of strings",
                )),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Some(_) => Err(invalid(&format!("{path}.{key}"), "must be an array")),
    }
}

fn parse_string_list(
    obj: &Value,
    key: &str,
    path: &str,
) -> Result<Option<Vec<String>>, ServiceError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => items
            .iter()
            .enumerate()
            .map(|(index, item)| match item.as_str() {
                Some(name) if !name.is_empty() => Ok(name.to_owned()),
                _ => Err(invalid(
                    &format!("{path}.{key}[{index}]"),
                    "must be a non-empty string",
                )),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Some(_) => Err(invalid(&format!("{path}.{key}"), "must be an array")),
    }
}

fn parse_message(obj: &Value, path: &str, is_response: bool) -> Result<MessagePatch, ServiceError> {
    let Some(map) = obj.as_object() else {
        return Err(invalid(path, "must be an object"));
    };
    let allowed = if is_response {
        ALLOWED_RESPONSE_KEYS
    } else {
        ALLOWED_REQUEST_KEYS
    };
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(invalid(
                &format!("{path}.{key}"),
                "is not a supported field",
            ));
        }
    }
    let headers = parse_header_pairs(obj, "headers", path)?;
    let set_headers = parse_header_pairs(obj, "set_headers", path)?;
    let remove_headers = parse_string_list(obj, "remove_headers", path)?;
    let status_code = match obj.get("status_code") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_u64()
                .and_then(|code| u16::try_from(code).ok())
                .filter(|code| (100..=999).contains(code))
                .ok_or_else(|| {
                    invalid(&format!("{path}.status_code"), "must be an integer 100-999")
                })?,
        ),
    };
    // MCP `get_flow` exposes decoded text, so `body` in MCP patches is decoded content and
    // is re-encoded to match `Content-Encoding` if present.
    let decoded_body = opt_string(obj, "body", path)?.map(String::into_bytes);
    Ok(MessagePatch {
        method: opt_string(obj, "method", path)?,
        url: opt_string(obj, "url", path)?,
        status_code,
        reason: opt_string(obj, "reason", path)?,
        headers,
        set_headers,
        remove_headers,
        body: None,
        decoded_body,
    })
}
