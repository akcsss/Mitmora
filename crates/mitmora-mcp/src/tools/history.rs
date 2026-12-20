//! Read-only saved-capture tools. Access is locked to `Runtime::mcp_sessions()` and rechecked
//! for every call, including detail lookups.

use mitmora_runtime::{Runtime, ServiceError};
use rmcp::model::Tool;
use serde_json::{Value, json};

use super::{detail_flow, invalid, req_str, ro_tool, schema_obj, schema_req};

pub(super) fn tools() -> [Tool; 3] {
    [
        ro_tool(
            "list_saved_sessions",
            "List named captures the user shared with MCP in Traffic → More → Sessions.",
            schema_obj(json!({
                "offset": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
            })),
        ),
        ro_tool(
            "search_saved_sessions",
            "Search the specified shared captures. Results use the original zero-based entry index. An empty query lists entries.",
            schema_req(
                json!({
                    "session_ids": { "type": "array", "items": { "type": "string" }, "minItems": 1, "maxItems": 16 },
                    "query": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                }),
                &["session_ids", "query"],
            ),
        ),
        ro_tool(
            "get_saved_flow",
            "Read a shared capture entry by session_id and index, without importing it.",
            schema_req(
                json!({
                    "session_id": { "type": "string" }, "index": { "type": "integer", "minimum": 0 },
                    "include_body": { "type": "boolean", "default": false }
                }),
                &["session_id", "index"],
            ),
        ),
    ]
}

pub(super) fn run(runtime: &Runtime, tool: &str, args: &Value) -> Result<Value, ServiceError> {
    let history = runtime.mcp_sessions();
    let limit = args["limit"].as_u64().unwrap_or(50).clamp(1, 200) as usize;
    match tool {
        "list_saved_sessions" => {
            let offset = args["offset"].as_u64().unwrap_or(0) as usize;
            let sessions = history.list()?;
            let page: Vec<_> = sessions.iter().skip(offset).take(limit).map(|s| json!({
                "session_id": s.id, "name": s.name, "created_ms": s.created, "count": s.count
            })).collect();
            Ok(json!({"sessions":page, "total":sessions.len()}))
        }
        "search_saved_sessions" => {
            let ids = args["session_ids"]
                .as_array()
                .filter(|v| (1..=16).contains(&v.len()))
                .ok_or_else(|| invalid("session_ids", "select 1 to 16 shared sessions"))?;
            let ids = ids
                .iter()
                .map(|s| {
                    s.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| invalid("session_ids", "expected session ids"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let query = args["query"]
                .as_str()
                .ok_or_else(|| invalid("query", "expected a string"))?;
            let hits = history.search(&ids, query, limit)?;
            Ok(json!({"hits": hits, "count":hits.len()}))
        }
        "get_saved_flow" => {
            let index = args["index"]
                .as_u64()
                .and_then(|i| usize::try_from(i).ok())
                .ok_or_else(|| invalid("index", "expected a non-negative integer"))?;
            let flow = history.flow(req_str(args, "session_id")?, index)?;
            Ok(detail_flow(
                runtime,
                &flow,
                args["include_body"].as_bool().unwrap_or(false),
            ))
        }
        _ => Err(invalid("tool", "unknown session tool")),
    }
}
