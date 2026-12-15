//! MCP tool definitions, plugin extension bridging and `ServerHandler` dispatch
//! (FR-MCP-002, FR-MCP-003, FR-MCP-004, FR-PLUG-009).

use std::io::{self, Write};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use mitmora_model::FlowId;
use mitmora_runtime::{
    ExportFormat, FlowFileFormat, FlowPatch, FlowService, MessagePatch, ModeService, OptionService,
    PluginService, Runtime, ServiceError,
};
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorData as McpError,
    GetPromptRequestParams, GetPromptResponse, GetPromptResult, Implementation, JsonObject,
    ListPromptsResult, ListResourcesResult, ListToolsResult, PaginatedRequestParams, Prompt,
    PromptMessage, ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult, Resource,
    ResourceContents, Role, ServerCapabilities, ServerConfig, Tool, ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer};
use serde_json::{Value, json};

use crate::flow_json::{detail_flow, summarize_flow};

const MAX_FLOW_FILE_BYTES: usize = 16 * 1024 * 1024;

/// `rmcp::ServerHandler` wired directly to the in-process Mitmora service layer.
#[derive(Clone)]
pub(crate) struct MitmoraMcpHandler {
    runtime: Arc<Runtime>,
    read_only: bool,
}

impl MitmoraMcpHandler {
    pub(crate) fn new(runtime: Arc<Runtime>, read_only: bool) -> Self {
        Self { runtime, read_only }
    }

    fn builtin_tools(&self) -> Vec<Tool> {
        let mut tools = vec![
            ro_tool(
                "export_flows",
                "Encode captured flows as a mitmproxy or HAR file and return up to 16 MiB as base64.",
                schema_req(
                    json!({
                        "format": { "enum": ["mitm", "har"] },
                        "flow_ids": { "type": "array", "items": { "type": "string" } },
                        "filter": { "type": "string", "description": "Used when no flow_ids are supplied." }
                    }),
                    &["format"],
                ),
            ),
            ro_tool(
                "export_with_plugin",
                "Export flows with a plugin's `mitmora.exporter` (named `<plugin id>.<exporter \
                 id>`); returns the text the exporter produced. Plugin exporters are listed by \
                 `list_exporters`.",
                schema_req(
                    json!({
                        "exporter": { "type": "string" },
                        "flow_ids": { "type": "array", "items": { "type": "string" } }
                    }),
                    &["exporter", "flow_ids"],
                ),
            ),
            ro_tool(
                "list_exporters",
                "List the export formats installed plugins add (`mitmora.exporter`).",
                schema_obj(json!({})),
            ),
            ro_tool(
                "list_flows",
                "List captured flows matching an optional mitmproxy filter expression.",
                schema_obj(json!({
                    "filter": { "type": "string", "description": "Optional mitmproxy filter expression." },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50 }
                })),
            ),
            ro_tool(
                "get_flow",
                "Get full details of one flow by id, including headers and decoded body preview.",
                schema_req(
                    json!({
                        "flow_id": { "type": "string", "description": "UUID of the flow." },
                        "include_body": { "type": "boolean", "default": true }
                    }),
                    &["flow_id"],
                ),
            ),
            ro_tool(
                "count_flows",
                "Count flows matching an optional mitmproxy filter expression.",
                schema_obj(json!({
                    "filter": { "type": "string" }
                })),
            ),
            ro_tool(
                "search_flows",
                "Full-text search across flow URLs, headers and cached bodies.",
                schema_req(
                    json!({
                        "query": { "type": "string" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 }
                    }),
                    &["query"],
                ),
            ),
            ro_tool(
                "diff_flows",
                "Compare two HTTP flows (method, URL, status, headers, decoded bodies).",
                schema_req(
                    json!({
                        "left_id": { "type": "string" },
                        "right_id": { "type": "string" }
                    }),
                    &["left_id", "right_id"],
                ),
            ),
            ro_tool(
                "export_flow",
                "Export an HTTP flow as curl, raw, raw_request, raw_response, fetch, or python_requests.",
                schema_req(
                    json!({
                        "flow_id": { "type": "string" },
                        "format": { "type": "string", "enum": ["curl", "raw", "raw_request", "raw_response", "fetch", "python_requests"] }
                    }),
                    &["flow_id", "format"],
                ),
            ),
            ro_tool(
                "list_intercepted",
                "List ids of flows currently paused at an interception breakpoint.",
                schema_obj(json!({})),
            ),
            ro_tool(
                "list_options",
                "List all Mitmora runtime options, values, defaults and MCP restrictions.",
                schema_obj(json!({})),
            ),
            ro_tool(
                "get_option",
                "Read one Mitmora runtime option by name.",
                schema_req(json!({ "name": { "type": "string" } }), &["name"]),
            ),
            ro_tool(
                "list_modes",
                "List configured proxy modes and their running status / bound address.",
                schema_obj(json!({})),
            ),
        ];

        if !self.read_only {
            tools.extend([
                rw_tool(
                    "import_flows",
                    "Import a mitmproxy or HAR file supplied as base64 (up to 16 MiB decoded).",
                    schema_req(json!({
                        "format": { "enum": ["mitm", "har"] },
                        "data_base64": { "type": "string" }
                    }), &["format", "data_base64"]),
                ),
                rw_tool(
                    "mark_flow",
                    "Set or clear the marker on a flow.",
                    schema_req(
                        json!({
                            "flow_id": { "type": "string" },
                            "mark": { "type": "string" }
                        }),
                        &["flow_id", "mark"],
                    ),
                ),
                rw_tool(
                    "comment_flow",
                    "Set or clear the comment on a flow.",
                    schema_req(
                        json!({
                            "flow_id": { "type": "string" },
                            "comment": { "type": "string" }
                        }),
                        &["flow_id", "comment"],
                    ),
                ),
                rw_tool(
                    "update_flow",
                    "Edit an HTTP flow's request/response fields (headers, body, method, URL, status_code).",
                    schema_req(
                        json!({
                            "flow_id": { "type": "string" },
                            "patch": flow_patch_schema()
                        }),
                        &["flow_id", "patch"],
                    ),
                ),
                rw_tool(
                    "set_intercept",
                    "Configure interception filter expression and active toggle.",
                    schema_obj(json!({
                        "filter": { "type": ["string", "null"] },
                        "active": { "type": "boolean" }
                    })),
                ),
                rw_tool(
                    "resume_flow",
                    "Resume a flow paused at an interception breakpoint, optionally applying edits.",
                    schema_req(
                        json!({
                            "flow_id": { "type": "string" },
                            "patch": flow_patch_schema()
                        }),
                        &["flow_id"],
                    ),
                ),
                rw_tool(
                    "kill_flow",
                    "Kill (drop) a flow paused at an interception breakpoint.",
                    schema_req(json!({ "flow_id": { "type": "string" } }), &["flow_id"]),
                ),
                rw_tool(
                    "resume_all_flows",
                    "Resume all currently intercepted flows unchanged.",
                    schema_obj(json!({})),
                ),
                rw_tool(
                    "replay_flow",
                    "Replay a stored HTTP flow, optionally applying edits before sending.",
                    schema_req(
                        json!({
                            "flow_id": { "type": "string" },
                            "patch": flow_patch_schema()
                        }),
                        &["flow_id"],
                    ),
                ),
                rw_tool(
                    "duplicate_flow",
                    "Duplicate a stored flow under a new flow id.",
                    schema_req(json!({ "flow_id": { "type": "string" } }), &["flow_id"]),
                ),
                rw_tool(
                    "revert_flow",
                    "Revert local edits made to a flow.",
                    schema_req(json!({ "flow_id": { "type": "string" } }), &["flow_id"]),
                ),
                rw_tool(
                    "delete_flow",
                    "Delete a single flow from the store.",
                    schema_req(json!({ "flow_id": { "type": "string" } }), &["flow_id"]),
                ),
                rw_tool(
                    "clear_flows",
                    "Clear all flows from the store.",
                    schema_obj(json!({})),
                ),
                rw_tool(
                    "set_option",
                    "Update a non-restricted runtime option (high-risk options are rejected).",
                    schema_req(
                        json!({
                            "name": { "type": "string" },
                            "values": { "type": "array", "items": { "type": "string" } }
                        }),
                        &["name", "values"],
                    ),
                ),
            ]);
        }

        // Expose plugin-contributed `mitmora.mcpTool` declarations (FR-PLUG-009).
        if let Ok(exts) = self.runtime.extensions("mitmora.mcpTool") {
            for (plugin_id, ext) in exts {
                let is_ro = self.plugin_tool_is_read_only(&plugin_id, &ext);
                if self.read_only && !is_ro {
                    continue;
                }
                let tool_name = ext
                    .get("name")
                    .and_then(Value::as_str)
                    .or_else(|| ext.get("id").and_then(Value::as_str));
                if let Some(name) = tool_name {
                    let desc = ext
                        .get("description")
                        .and_then(Value::as_str)
                        .unwrap_or("Plugin MCP tool");
                    let schema = ext
                        .get("inputSchema")
                        .and_then(Value::as_object)
                        .cloned()
                        .unwrap_or_else(|| schema_obj(json!({})));
                    tools.push(
                        Tool::new(
                            format!("{plugin_id}.{name}"),
                            desc.to_owned(),
                            Arc::new(schema),
                        )
                        .annotate(ToolAnnotations::new().read_only(is_ro)),
                    );
                }
            }
        }

        tools
    }

    /// Whether a plugin tool may run in a read-only session. The plugin's own `readOnly`
    /// claim is not enough: it must say so explicitly, and its permissions must
    /// leave it no way to change flows, its storage or the outside world.
    fn plugin_tool_is_read_only(
        &self,
        plugin_id: &mitmora_runtime::PluginId,
        ext: &JsonObject,
    ) -> bool {
        ext.get("readOnly").and_then(Value::as_bool) == Some(true)
            && self.plugin_is_side_effect_free(plugin_id)
    }

    /// Whether the plugin's permissions leave it no way to change flows, its storage or the
    /// outside world, so calling it cannot have side effects.
    fn plugin_is_side_effect_free(&self, plugin_id: &mitmora_runtime::PluginId) -> bool {
        self.runtime
            .plugins()
            .into_iter()
            .find(|plugin| &plugin.id == plugin_id)
            .is_some_and(|plugin| {
                let permissions = &plugin.permissions;
                permissions.flows != mitmora_runtime::FlowAccess::Write
                    && !permissions.storage
                    && !permissions.clipboard
                    && !permissions.notifications
                    && permissions.fetch.is_empty()
            })
    }

    /// Finds the plugin contribution of `point` whose public name is `name`
    /// (`<plugin id>.<name>`), with the handler id to call.
    fn plugin_contribution(
        &self,
        point: &str,
        key: &str,
        name: &str,
    ) -> Option<(mitmora_runtime::PluginId, String)> {
        let exts = self.runtime.extensions(point).ok()?;
        exts.into_iter().find_map(|(plugin_id, ext)| {
            let public = ext.get(key).and_then(Value::as_str)?;
            let full = if key == "uri" {
                public.to_owned()
            } else {
                format!("{plugin_id}.{public}")
            };
            (full == name).then(|| {
                let handler = ext.get("id").and_then(Value::as_str).unwrap_or(public);
                (plugin_id, handler.to_owned())
            })
        })
    }

    async fn dispatch(&self, name: &str, args: Value) -> Result<Value, ServiceError> {
        let is_write = matches!(
            name,
            "mark_flow"
                | "comment_flow"
                | "update_flow"
                | "set_intercept"
                | "resume_flow"
                | "kill_flow"
                | "resume_all_flows"
                | "replay_flow"
                | "duplicate_flow"
                | "revert_flow"
                | "delete_flow"
                | "clear_flows"
                | "set_option"
                | "import_flows"
        );
        if is_write && self.read_only {
            return Err(ServiceError::new(
                "read_only_mode",
                format!("tool `{name}` is disabled in read-only mode"),
            ));
        }

        match name {
            "export_flows" | "import_flows" => {
                let runtime = Arc::clone(&self.runtime);
                let importing = name == "import_flows";
                tokio::task::spawn_blocking(move || flow_file_tool(&runtime, &args, importing))
                    .await
                    .map_err(|error| {
                        ServiceError::new("flow_file_task_failed", error.to_string())
                    })?
            }
            "list_exporters" => {
                let exporters: Vec<Value> = self
                    .runtime
                    .extensions("mitmora.exporter")
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|(plugin_id, ext)| {
                        let id = ext.get("id").and_then(Value::as_str)?;
                        Some(json!({
                            "exporter": format!("{plugin_id}.{id}"),
                            "name": ext.get("name").cloned().unwrap_or(Value::Null),
                            "description": ext.get("description").cloned().unwrap_or(Value::Null),
                        }))
                    })
                    .collect();
                Ok(json!({ "exporters": exporters }))
            }
            "export_with_plugin" => {
                let exporter = req_str(&args, "exporter")?;
                let Some((plugin_id, handler)) =
                    self.plugin_contribution("mitmora.exporter", "id", exporter)
                else {
                    return Err(ServiceError::new(
                        "invalid_params",
                        format!("unknown exporter `{exporter}`"),
                    ));
                };
                if self.read_only && !self.plugin_is_side_effect_free(&plugin_id) {
                    return Err(ServiceError::new(
                        "read_only_mode",
                        format!("exporter `{exporter}` is disabled in read-only mode"),
                    ));
                }
                let ids: Vec<String> = args
                    .get("flow_ids")
                    .and_then(Value::as_array)
                    .ok_or_else(|| invalid("flow_ids", "must be an array of flow IDs"))?
                    .iter()
                    .map(|id| {
                        id.as_str()
                            .filter(|id| id.parse::<FlowId>().is_ok())
                            .map(str::to_owned)
                            .ok_or_else(|| invalid("flow_ids", "must contain valid flow IDs"))
                    })
                    .collect::<Result<_, _>>()?;
                let output = self
                    .runtime
                    .call_plugin_extension(
                        &plugin_id,
                        "exporter",
                        &handler,
                        &json!({ "flowIds": ids }),
                    )
                    .await?;
                let text = output.as_str().ok_or_else(|| {
                    ServiceError::new("plugin_script_error", "exporter must return a string")
                })?;
                Ok(json!({ "text": text }))
            }
            "list_flows" => {
                let filter = args.get("filter").and_then(Value::as_str);
                let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(50)
                    .min(500) as usize;
                let flows = self.runtime.list(filter, offset, limit)?;
                let summaries: Vec<Value> = flows.iter().map(|f| summarize_flow(f)).collect();
                Ok(json!({ "flows": summaries, "count": summaries.len() }))
            }
            "get_flow" => {
                let id = parse_flow_id(&args, "flow_id")?;
                let include_body = args
                    .get("include_body")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let flow = self
                    .runtime
                    .get(id)
                    .ok_or_else(|| ServiceError::flow_not_found(id))?;
                Ok(detail_flow(&self.runtime, &flow, include_body))
            }
            "count_flows" => {
                let filter = args.get("filter").and_then(Value::as_str);
                let count = self.runtime.count(filter)?;
                Ok(json!({ "count": count }))
            }
            "search_flows" => {
                let query = req_str(&args, "query")?;
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(50)
                    .min(200) as usize;
                let ids: Vec<String> = self
                    .runtime
                    .search(query, limit)
                    .into_iter()
                    .map(|id| id.to_string())
                    .collect();
                Ok(json!({ "flow_ids": ids, "count": ids.len() }))
            }
            "diff_flows" => {
                let left = parse_flow_id(&args, "left_id")?;
                let right = parse_flow_id(&args, "right_id")?;
                let diff = self.runtime.diff_flows(left, right)?;
                to_json_value(diff)
            }
            "export_flow" => {
                let id = parse_flow_id(&args, "flow_id")?;
                let fmt_name = req_str(&args, "format")?;
                let fmt = ExportFormat::from_id(fmt_name).ok_or_else(|| {
                    ServiceError::new("invalid_format", format!("unknown format `{fmt_name}`"))
                })?;
                let text = self.runtime.export_flow(id, fmt)?;
                Ok(json!({ "format": fmt.id(), "content": text }))
            }
            "list_intercepted" => {
                let ids: Vec<String> = self
                    .runtime
                    .intercepted_flows()
                    .into_iter()
                    .map(|id| id.to_string())
                    .collect();
                Ok(json!({
                    "active": self.runtime.is_intercept_active(),
                    "filter": self.runtime.intercept_filter(),
                    "flow_ids": ids,
                }))
            }
            "list_options" => to_json_value(self.runtime.list_options()),
            "get_option" => {
                let opt_name = req_str(&args, "name")?;
                to_json_value(self.runtime.get_option(opt_name)?)
            }
            "list_modes" => to_json_value(self.runtime.modes()),
            "mark_flow" => {
                let id = parse_flow_id(&args, "flow_id")?;
                let mark = req_str(&args, "mark")?.to_owned();
                let updated = self.runtime.set_mark(id, mark)?;
                Ok(summarize_flow(&updated))
            }
            "comment_flow" => {
                let id = parse_flow_id(&args, "flow_id")?;
                let comment = req_str(&args, "comment")?.to_owned();
                let updated = self.runtime.set_comment(id, comment)?;
                Ok(summarize_flow(&updated))
            }
            "update_flow" => {
                let id = parse_flow_id(&args, "flow_id")?;
                let patch = parse_patch(args.get("patch"))?;
                let updated = self.runtime.update_flow(id, patch)?;
                Ok(summarize_flow(&updated))
            }
            "set_intercept" => {
                if let Some(filter_val) = args.get("filter") {
                    let filter = filter_val.as_str();
                    self.runtime.set_intercept_filter(filter)?;
                }
                if let Some(active) = args.get("active").and_then(Value::as_bool) {
                    self.runtime.set_intercept_active(active);
                }
                Ok(json!({
                    "filter": self.runtime.intercept_filter(),
                    "active": self.runtime.is_intercept_active(),
                }))
            }
            "resume_flow" => {
                let id = parse_flow_id(&args, "flow_id")?;
                let patch = match args.get("patch") {
                    Some(v) if !v.is_null() => Some(parse_patch(Some(v))?),
                    _ => None,
                };
                let resumed = self.runtime.resume_flow(id, patch)?;
                Ok(json!({ "resumed": resumed }))
            }
            "kill_flow" => {
                let id = parse_flow_id(&args, "flow_id")?;
                Ok(json!({ "killed": self.runtime.kill_flow(id) }))
            }
            "resume_all_flows" => Ok(json!({ "resumed": self.runtime.resume_all() })),
            "replay_flow" => {
                let id = parse_flow_id(&args, "flow_id")?;
                let patch = match args.get("patch") {
                    Some(v) if !v.is_null() => Some(parse_patch(Some(v))?),
                    _ => None,
                };
                let replayed = FlowService::replay(self.runtime.as_ref(), id, patch).await?;
                Ok(summarize_flow(&replayed))
            }
            "duplicate_flow" => {
                let id = parse_flow_id(&args, "flow_id")?;
                let copy = self.runtime.duplicate(id)?;
                Ok(summarize_flow(&copy))
            }
            "revert_flow" => {
                let id = parse_flow_id(&args, "flow_id")?;
                let restored = self.runtime.revert(id)?;
                Ok(summarize_flow(&restored))
            }
            "delete_flow" => {
                let id = parse_flow_id(&args, "flow_id")?;
                Ok(json!({ "deleted": self.runtime.delete(id) }))
            }
            "clear_flows" => {
                self.runtime.clear();
                Ok(json!({ "cleared": true }))
            }
            "set_option" => {
                let opt_name = req_str(&args, "name")?;
                let values: Vec<String> = args
                    .get("values")
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        ServiceError::new("invalid_params", "`values` must be an array of strings")
                    })?
                    .iter()
                    .map(|value| {
                        value.as_str().map(str::to_owned).ok_or_else(|| {
                            ServiceError::new(
                                "invalid_params",
                                format!("`values` must contain only strings, got {value}"),
                            )
                        })
                    })
                    .collect::<Result<_, _>>()?;
                // Always enforce FR-MCP-004 restrictions on MCP calls.
                let updated = self.runtime.set_option(opt_name, values, true)?;
                to_json_value(updated)
            }
            other => {
                if let Ok(exts) = self.runtime.extensions("mitmora.mcpTool") {
                    for (plugin_id, ext) in exts {
                        let tool_name = ext
                            .get("name")
                            .and_then(Value::as_str)
                            .or_else(|| ext.get("id").and_then(Value::as_str));
                        let Some(tool_name) = tool_name else {
                            continue;
                        };
                        if format!("{plugin_id}.{tool_name}") == other {
                            let is_ro = self.plugin_tool_is_read_only(&plugin_id, &ext);
                            if self.read_only && !is_ro {
                                return Err(ServiceError::new(
                                    "read_only_mode",
                                    format!("tool `{other}` is disabled in read-only mode"),
                                ));
                            }
                            let handler_id =
                                ext.get("id").and_then(Value::as_str).unwrap_or(tool_name);
                            if let Some(schema) = ext.get("inputSchema") {
                                validate_plugin_tool_args(schema, &args)?;
                            }
                            return self
                                .runtime
                                .call_plugin_extension(&plugin_id, "mcpTool", handler_id, &args)
                                .await;
                        }
                    }
                }
                Err(ServiceError::new(
                    "unknown_tool",
                    format!("unknown MCP tool `{other}`"),
                ))
            }
        }
    }
}

impl ServerHandler for MitmoraMcpHandler {
    fn get_info(&self) -> ServerConfig {
        let mut caps = ServerCapabilities::builder().enable_tools().build();
        caps.prompts = Some(Default::default());
        caps.resources = Some(Default::default());
        ServerConfig::new(caps)
            .with_server_info(Implementation::new("mitmora", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "Mitmora HTTP/HTTPS debugging proxy MCP server. Inspect, filter, diff, intercept, \
                 edit and replay captured traffic.",
            )
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult {
            tools: self.builtin_tools(),
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let args = Value::Object(request.arguments.unwrap_or_default());
        let result = match self.dispatch(request.name.as_ref(), args).await {
            Ok(payload) => {
                let text = serde_json::to_string_pretty(&payload).unwrap_or_default();
                CallToolResult::success(vec![ContentBlock::text(text)])
            }
            Err(err) => {
                let text = serde_json::to_string(&json!({
                    "error": err.code,
                    "message": err.message,
                }))
                .unwrap_or(err.message);
                CallToolResult::error(vec![ContentBlock::text(text)])
            }
        };
        Ok(CallToolResponse::from(result))
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, McpError> {
        let mut prompts = Vec::new();
        if let Ok(exts) = self.runtime.extensions("mitmora.mcpPrompt") {
            for (plugin_id, ext) in exts {
                if let Some(name) = ext.get("name").and_then(Value::as_str) {
                    let desc = ext
                        .get("description")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    prompts.push(Prompt::new(format!("{plugin_id}.{name}"), desc, None));
                }
            }
        }
        Ok(ListPromptsResult {
            prompts,
            ..Default::default()
        })
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let mut resources = Vec::new();
        if let Ok(exts) = self.runtime.extensions("mitmora.mcpResource") {
            for (plugin_id, ext) in exts {
                if let Some(uri) = ext.get("uri").and_then(Value::as_str) {
                    let name = ext.get("name").and_then(Value::as_str).unwrap_or(uri);
                    resources.push(Resource::new(uri.to_owned(), format!("{plugin_id}:{name}")));
                }
            }
        }
        Ok(ListResourcesResult {
            resources,
            ..Default::default()
        })
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, McpError> {
        let Some((plugin_id, handler)) =
            self.plugin_contribution("mitmora.mcpPrompt", "name", &request.name)
        else {
            return Err(McpError::invalid_params(
                format!("unknown prompt `{}`", request.name),
                None,
            ));
        };
        if self.read_only && !self.plugin_is_side_effect_free(&plugin_id) {
            return Err(McpError::invalid_params(
                format!("prompt `{}` is disabled in read-only mode", request.name),
                None,
            ));
        }
        let args = Value::Object(request.arguments.unwrap_or_default());
        let output = self
            .runtime
            .call_plugin_extension(&plugin_id, "mcpPrompt", &handler, &args)
            .await
            .map_err(|err| McpError::internal_error(err.message, None))?;
        prompt_result(output)
            .map(GetPromptResponse::from)
            .map_err(|message| McpError::internal_error(message, None))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let Some((plugin_id, handler)) =
            self.plugin_contribution("mitmora.mcpResource", "uri", &request.uri)
        else {
            return Err(McpError::resource_not_found(
                format!("unknown resource `{}`", request.uri),
                None,
            ));
        };
        if self.read_only && !self.plugin_is_side_effect_free(&plugin_id) {
            return Err(McpError::invalid_params(
                format!("resource `{}` is disabled in read-only mode", request.uri),
                None,
            ));
        }
        let args = json!({ "uri": request.uri });
        let output = self
            .runtime
            .call_plugin_extension(&plugin_id, "mcpResource", &handler, &args)
            .await
            .map_err(|err| McpError::internal_error(err.message, None))?;
        resource_result(&request.uri, output)
            .map(ReadResourceResponse::from)
            .map_err(|message| McpError::internal_error(message, None))
    }
}

/// A plugin prompt handler returns a string (one user message) or
/// `{ description?, messages: [{ role: "user" | "assistant", text }] }`.
fn prompt_result(output: Value) -> Result<GetPromptResult, String> {
    if let Some(text) = output.as_str() {
        return Ok(GetPromptResult::new(vec![PromptMessage::new_text(
            Role::User,
            text,
        )]));
    }
    let messages = output
        .get("messages")
        .and_then(Value::as_array)
        .ok_or("prompt handler must return a string or `{ messages: [...] }`")?
        .iter()
        .map(|message| {
            let role = match message.get("role").and_then(Value::as_str) {
                Some("assistant") => Role::Assistant,
                Some("user") | None => Role::User,
                Some(other) => return Err(format!("unknown prompt role `{other}`")),
            };
            let text = message
                .get("text")
                .and_then(Value::as_str)
                .ok_or("every prompt message needs a `text` string")?;
            Ok(PromptMessage::new_text(role, text))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let result = GetPromptResult::new(messages);
    Ok(match output.get("description").and_then(Value::as_str) {
        Some(description) => result.with_description(description),
        None => result,
    })
}

/// A plugin resource handler returns the text, or `{ text, mimeType? }`.
fn resource_result(uri: &str, output: Value) -> Result<ReadResourceResult, String> {
    let (text, mime) = match &output {
        Value::String(text) => (text.clone(), None),
        Value::Object(map) => (
            map.get("text")
                .and_then(Value::as_str)
                .ok_or("resource handler must return a string or `{ text }`")?
                .to_owned(),
            map.get("mimeType").and_then(Value::as_str),
        ),
        _ => return Err("resource handler must return a string or `{ text }`".to_owned()),
    };
    let contents = ResourceContents::text(text, uri);
    let contents = match mime {
        Some(mime) => contents.with_mime_type(mime),
        None => contents,
    };
    Ok(ReadResourceResult::new(vec![contents]))
}

fn ro_tool(name: &'static str, description: &'static str, schema: JsonObject) -> Tool {
    Tool::new(name, description, Arc::new(schema)).annotate(ToolAnnotations::new().read_only(true))
}

fn rw_tool(name: &'static str, description: &'static str, schema: JsonObject) -> Tool {
    Tool::new(name, description, Arc::new(schema)).annotate(ToolAnnotations::new().read_only(false))
}

fn schema_obj(properties: Value) -> JsonObject {
    let mut map = JsonObject::new();
    map.insert("type".into(), json!("object"));
    map.insert("properties".into(), properties);
    map
}

fn schema_req(properties: Value, required: &[&str]) -> JsonObject {
    let mut map = schema_obj(properties);
    map.insert("required".into(), json!(required));
    map
}

fn flow_patch_schema() -> Value {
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
                json!({ "type": "integer", "minimum": 100, "maximum": 599, "description": "HTTP status code." }),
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
            json!({ "type": "string", "description": "UTF-8 decoded body text (re-encoded if Content-Encoding is set)." }),
        );
        props.insert(
            "body_base64".into(),
            json!({ "type": "string", "description": "Base64-encoded raw body bytes." }),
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

fn validate_plugin_tool_args(schema: &Value, args: &Value) -> Result<(), ServiceError> {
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

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, ServiceError> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| ServiceError::new("invalid_params", format!("missing string `{key}`")))
}

fn parse_flow_id(args: &Value, key: &str) -> Result<FlowId, ServiceError> {
    let raw = req_str(args, key)?;
    raw.parse::<FlowId>()
        .map_err(|err| ServiceError::new("invalid_flow_id", err.to_string()))
}

fn flow_file_tool(runtime: &Runtime, args: &Value, importing: bool) -> Result<Value, ServiceError> {
    let format = req_str(args, "format")?;
    let kind = match format {
        "mitm" => FlowFileFormat::Mitm,
        "har" => FlowFileFormat::Har,
        _ => {
            return Err(ServiceError::new(
                "invalid_argument",
                "format must be 'mitm' or 'har'",
            ));
        }
    };
    if importing {
        let data = req_str(args, "data_base64")?;
        if data.len() > MAX_FLOW_FILE_BYTES.div_ceil(3) * 4 {
            return Err(flow_file_limit());
        }
        let bytes = STANDARD.decode(data).map_err(|_| {
            ServiceError::new("invalid_argument", "data_base64 is not valid base64")
        })?;
        if bytes.len() > MAX_FLOW_FILE_BYTES {
            return Err(flow_file_limit());
        }
        let summary = runtime.read_flow_file(kind, &mut bytes.as_slice())?;
        return Ok(json!({ "imported": summary.imported, "skipped": summary.skipped }));
    }

    let ids = if let Some(ids) = args.get("flow_ids") {
        let ids = ids.as_array().ok_or_else(|| {
            ServiceError::new("invalid_argument", "flow_ids must be an array of flow IDs")
        })?;
        ids.iter()
            .map(|value| {
                value
                    .as_str()
                    .and_then(|id| id.parse().ok())
                    .ok_or_else(|| {
                        ServiceError::new(
                            "invalid_argument",
                            "flow_ids must contain valid flow IDs",
                        )
                    })
            })
            .collect::<Result<Vec<FlowId>, _>>()?
    } else {
        let filter = args.get("filter").and_then(Value::as_str);
        runtime
            .list(filter, 0, usize::MAX)?
            .iter()
            .map(|flow| flow.id())
            .collect()
    };
    let mut output = FlowFileBuffer::default();
    let result = runtime.write_flow_file(&ids, kind, &mut output);
    if output.exceeded {
        return Err(flow_file_limit());
    }
    Ok(json!({
        "format": format,
        "count": result?,
        "data_base64": STANDARD.encode(output.bytes),
    }))
}

fn flow_file_limit() -> ServiceError {
    ServiceError::new(
        "flow_file_too_large",
        "MCP flow files must be at most 16 MiB",
    )
}

#[derive(Default)]
struct FlowFileBuffer {
    bytes: Vec<u8>,
    exceeded: bool,
}

impl Write for FlowFileBuffer {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        if chunk.len() > MAX_FLOW_FILE_BYTES - self.bytes.len() {
            self.exceeded = true;
            return Err(io::Error::other("flow file exceeds MCP limit"));
        }
        self.bytes.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Parses a `patch` argument. Every field present must have the documented type and range;
/// anything else is rejected as `invalid_params` naming the field.
fn parse_patch(value: Option<&Value>) -> Result<FlowPatch, ServiceError> {
    let value =
        value.ok_or_else(|| ServiceError::new("invalid_params", "missing `patch` object"))?;
    let Some(map) = value.as_object() else {
        return Err(invalid("patch", "must be an object"));
    };
    const ALLOWED_PATCH_KEYS: &[&str] = &["request", "response", "marked", "comment"];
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

fn invalid(field: &str, problem: &str) -> ServiceError {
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
    let allowed: &[&str] = if is_response {
        &[
            "status_code",
            "reason",
            "headers",
            "set_headers",
            "remove_headers",
            "body",
        ]
    } else {
        &[
            "method",
            "url",
            "headers",
            "set_headers",
            "remove_headers",
            "body",
        ]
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

fn to_json_value<T: serde::Serialize>(value: T) -> Result<Value, ServiceError> {
    serde_json::to_value(value).map_err(|err| ServiceError::new("serialize_error", err.to_string()))
}
