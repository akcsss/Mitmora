//! Read access to captured flows for scripts (`mitmora.flows`, permission `flows: read`).
//!
//! The host implements [`PluginFlowSource`] over its flow store; this crate only exposes it to
//! scripts. Calls run on the plugin's thread inside the per-call time budget, so they must be
//! quick: listing is capped at [`MAX_LISTED_FLOWS`].

use serde_json::Value;

/// Most flows `mitmora.flows.list` returns in one call.
pub const MAX_LISTED_FLOWS: usize = 1000;
/// Most flows `mitmora.flows.har` exports in one call.
pub const MAX_EXPORTED_FLOWS: usize = 1000;

/// Which decoded message bodies to include in a flow snapshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FlowBodies {
    /// Include both request and response bodies.
    #[default]
    All,
    /// Include the request body.
    Request,
    /// Include metadata and headers only.
    None,
}

/// Captured flows as plugins see them.
pub trait PluginFlowSource: Send + Sync {
    /// Summaries (id, type, method, URL, status, content type, size, time) of the newest
    /// flows matching the mitmproxy `filter` (all flows if `None`), oldest first, at most
    /// `limit`.
    fn list(&self, filter: Option<&str>, limit: usize) -> Result<Vec<Value>, String>;

    /// One flow in full: request and response with headers and decoded bodies, or `None`
    /// if there is no flow with that id.
    fn get(&self, id: &str, bodies: FlowBodies) -> Result<Option<Value>, String>;

    /// The HTTP flows among `ids` as a HAR 1.2 document (decoded bodies).
    fn har(&self, ids: &[String]) -> Result<String, String>;

    /// Sets the marker string on a captured flow (requires `flows: annotate` or `flows: write`).
    fn set_mark(&self, _id: &str, _mark: &str) -> Result<(), String> {
        Err("annotating flows is not available in this host".into())
    }

    /// Sets the comment text on a captured flow (requires `flows: annotate` or `flows: write`).
    fn set_comment(&self, _id: &str, _comment: &str) -> Result<(), String> {
        Err("annotating flows is not available in this host".into())
    }

    /// Replays a captured HTTP flow and returns the new flow id (requires `flows: write`).
    fn replay(&self, _id: &str) -> Result<String, String> {
        Err("replaying flows is not available in this host".into())
    }
}

/// Installs `__host_flows(op, argsJson)`, which the bootstrap wraps as `mitmora.flows`.
/// Errors come back as `ERR:<message>`.
pub(crate) fn install_binding(
    ctx: &rquickjs::Ctx<'_>,
    permissions: &mitmora_plugin_api::Permissions,
    source: Option<std::sync::Arc<dyn PluginFlowSource>>,
) -> rquickjs::Result<()> {
    let access = permissions.flows;
    let binding = rquickjs::Function::new(ctx.clone(), move |op: String, args: String| {
        let required = match op.as_str() {
            "setMark" | "setComment" => mitmora_plugin_api::FlowAccess::Annotate,
            "replay" => mitmora_plugin_api::FlowAccess::Write,
            _ => mitmora_plugin_api::FlowAccess::Read,
        };
        if required > mitmora_plugin_api::FlowAccess::Read && crate::script::is_read_only_eval() {
            return format!(
                "ERR:permission denied: `mitmora.flows.{op}` is not allowed in read-only evaluation hooks"
            );
        }
        if access < required {
            let need = match required {
                mitmora_plugin_api::FlowAccess::Read => "flows: read",
                mitmora_plugin_api::FlowAccess::Annotate => "flows: annotate",
                mitmora_plugin_api::FlowAccess::Write => "flows: write",
                mitmora_plugin_api::FlowAccess::None => "flows",
            };
            return format!(
                "ERR:permission denied: `mitmora.flows.{op}` requires `{need}` permission"
            );
        }
        let Some(source) = &source else {
            return "ERR:flows are not available in this host".to_owned();
        };
        let args: Value = serde_json::from_str(&args).unwrap_or(Value::Null);
        match call(source.as_ref(), &op, &args) {
            Ok(value) => serde_json::to_string(&value)
                .unwrap_or_else(|error| format!("ERR:cannot serialize flows: {error}")),
            Err(error) => format!("ERR:{error}"),
        }
    })?;
    ctx.globals().set("__host_flows", binding)
}

fn call(source: &dyn PluginFlowSource, op: &str, args: &Value) -> Result<Value, String> {
    match op {
        "list" => {
            let filter = args
                .get("filter")
                .and_then(Value::as_str)
                .filter(|filter| !filter.trim().is_empty());
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map_or(MAX_LISTED_FLOWS, |n| {
                    usize::try_from(n).map_or(MAX_LISTED_FLOWS, |n| n.min(MAX_LISTED_FLOWS))
                });
            source.list(filter, limit).map(Value::from)
        }
        "get" => {
            let id = args.get("id").and_then(Value::as_str).unwrap_or_default();
            let bodies = match args.get("body").and_then(Value::as_str) {
                Some("none") => FlowBodies::None,
                Some("request") => FlowBodies::Request,
                _ => FlowBodies::All,
            };
            source.get(id, bodies).map(Option::unwrap_or_default)
        }
        "har" => {
            let ids: Vec<String> = args
                .get("ids")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|id| id.as_str().map(str::to_owned))
                .take(MAX_EXPORTED_FLOWS)
                .collect();
            source.har(&ids).map(Value::String)
        }
        "setMark" => {
            let id = args.get("id").and_then(Value::as_str).unwrap_or_default();
            let mark = args.get("mark").and_then(Value::as_str).unwrap_or_default();
            source.set_mark(id, mark).map(|()| Value::Bool(true))
        }
        "setComment" => {
            let id = args.get("id").and_then(Value::as_str).unwrap_or_default();
            let comment = args
                .get("comment")
                .and_then(Value::as_str)
                .unwrap_or_default();
            source.set_comment(id, comment).map(|()| Value::Bool(true))
        }
        "replay" => {
            let id = args.get("id").and_then(Value::as_str).unwrap_or_default();
            source.replay(id).map(Value::String)
        }
        other => Err(format!("unknown flows operation `{other}`")),
    }
}
