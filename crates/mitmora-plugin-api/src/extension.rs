//! Extension points and the extensions plugins put into them (ADR-0010 §3).
//!
//! The core defines the `mitmora.*` points ([`CORE_EXTENSION_POINTS`]); plugins may declare
//! their own, named after their id. An extension is a JSON object whose shape the point
//! defines. Points whose shape is settled have a typed form here ([`FlowHook`]); the others
//! are kept as JSON until the milestone that implements them defines it.

use serde::{Deserialize, Serialize};

use crate::id::{ExtensionPointName, LocalId};

/// A core extension point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorePoint {
    /// The full name, such as `mitmora.flowHook`.
    pub name: &'static str,
    /// Whether extensions are implemented by code (a bundled or script plugin) rather than
    /// being plain data that a resource plugin can provide.
    pub needs_code: bool,
}

const fn data(name: &'static str) -> CorePoint {
    CorePoint {
        name,
        needs_code: false,
    }
}

const fn code(name: &'static str) -> CorePoint {
    CorePoint {
        name,
        needs_code: true,
    }
}

/// The extension points of plugin API v1.
pub const CORE_EXTENSION_POINTS: &[CorePoint] = &[
    // Flows and data.
    code(FlowHook::POINT),
    data("mitmora.rule"),
    code("mitmora.ruleType"),
    code("mitmora.bodyCodec"),
    code("mitmora.contentView"),
    code("mitmora.filterPredicate"),
    code("mitmora.exporter"),
    code("mitmora.importer"),
    code("mitmora.codeGenerator"),
    // Interface.
    code("mitmora.toolWindow"),
    code("mitmora.flowDetailTab"),
    code("mitmora.flowColumn"),
    code("mitmora.statusBarWidget"),
    code("mitmora.settingsPage"),
    data("mitmora.notificationGroup"),
    data("mitmora.locale"),
    data("mitmora.theme"),
    data("mitmora.keymap"),
    // Integration.
    code("mitmora.mcpTool"),
    code("mitmora.mcpPrompt"),
    code("mitmora.mcpResource"),
    code("mitmora.cliCommand"),
    code("mitmora.listener"),
];

/// The core point called `name`, if there is one.
pub fn core_point(name: &ExtensionPointName) -> Option<&'static CorePoint> {
    CORE_EXTENSION_POINTS
        .iter()
        .find(|point| point.name == name.as_str())
}

/// An extension point a plugin declares for other plugins to extend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExtensionPointDecl {
    /// `<plugin id>.<camelCaseName>`.
    pub name: ExtensionPointName,
    /// What extensions provide.
    #[serde(default)]
    pub description: Option<String>,
}

/// One extension as written in the descriptor.
pub type RawExtension = serde_json::Map<String, serde_json::Value>;

/// A flow hook (`mitmora.flowHook`, FR-PLUG-003): code called at the chosen stages of the
/// flows that `match` selects.
///
/// The host evaluates `match` before calling the plugin, so a hook that matches few flows
/// costs nothing for the others (ADR-0010 "后果").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FlowHook {
    /// Binds the hook to its implementation: the Rust handler of a bundled plugin, or the
    /// handler a script exports under this id.
    pub id: LocalId,
    /// The stages to be called at.
    pub hooks: Vec<HookName>,
    /// A mitmproxy filter expression (such as `~d mitmora.com & ~m POST`); `~all` matches
    /// every flow.
    #[serde(rename = "match")]
    pub filter: String,
}

impl FlowHook {
    /// The extension point.
    pub const POINT: &'static str = "mitmora.flowHook";
}

/// A stage of a flow at which hooks run; the same stages as the engine's addon hooks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HookName {
    /// A `CONNECT` request arrived.
    HttpConnect,
    /// A TLS ClientHello arrived; the hook decides whether to intercept.
    TlsClienthello,
    /// Request headers were read.
    RequestHeaders,
    /// The whole request was read.
    Request,
    /// Response headers were read.
    ResponseHeaders,
    /// The whole response was read.
    Response,
    /// The flow failed.
    Error,
    /// A WebSocket connection was established.
    WebsocketStart,
    /// A WebSocket message arrived.
    WebsocketMessage,
    /// A WebSocket connection ended.
    WebsocketEnd,
    /// A raw TCP connection started.
    TcpStart,
    /// Raw TCP data arrived.
    TcpMessage,
    /// A raw TCP connection ended.
    TcpEnd,
    /// A raw TCP connection failed.
    TcpError,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_points_have_valid_unique_names() {
        let mut names: Vec<&str> = CORE_EXTENSION_POINTS.iter().map(|p| p.name).collect();
        for name in &names {
            let parsed: ExtensionPointName = name.parse().unwrap();
            assert!(parsed.is_core(), "{name}");
            assert_eq!(core_point(&parsed).map(|p| p.name), Some(*name));
        }
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), CORE_EXTENSION_POINTS.len());
    }

    #[test]
    fn flow_hooks_name_their_stages_and_filter() {
        let json = r#"{"id": "fake", "hooks": ["request", "tcpMessage"], "match": "~d a.com"}"#;
        let hook: FlowHook = serde_json::from_str(json).unwrap();
        assert_eq!(hook.hooks, [HookName::Request, HookName::TcpMessage]);
        assert_eq!(hook.filter, "~d a.com");
        let unknown = r#"{"id": "x", "hooks": ["clientConnected"], "match": "~all"}"#;
        assert!(serde_json::from_str::<FlowHook>(unknown).is_err());
        assert!(serde_json::from_str::<FlowHook>(r#"{"id": "x", "hooks": []}"#).is_err());
    }
}
