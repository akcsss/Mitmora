//! Option metadata, validation and runtime updates (`OptionService`, FR-UI-001, FR-MCP-004).

use serde::{Deserialize, Serialize};

use crate::service::ServiceError;

/// Options that MCP clients are forbidden from modifying (FR-MCP-004).
pub const MCP_RESTRICTED_OPTIONS: &[&str] = &[
    "mode",
    "listen_host",
    "listen_port",
    "confdir",
    "ignore_hosts",
    "allow_hosts",
    "upstream_proxy",
    "ssl_insecure",
    "upstream_auth",
    "validate_inbound_headers",
    "map_local",
];

/// Data type of an option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptionKind {
    /// Boolean flag.
    Bool,
    /// Single string.
    String,
    /// Optional port or size string.
    OptionalString,
    /// List of strings.
    StringList,
}

/// Settings page category for an option (FR-UI-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptionGroup {
    /// Proxy listen host/port and modes.
    Proxy,
    /// TLS and certificate verification options.
    Tls,
    /// Protocol toggles (HTTP/2, WebSocket, raw TCP, streaming).
    Protocol,
    /// Interception filter and toggle.
    Interception,
    /// Traffic rewrite and rule options.
    Rules,
    /// Host ignore/allow/tcp patterns.
    Hosts,
}

/// Typed value of an option.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OptionValue {
    /// Boolean value.
    Bool(bool),
    /// Single string value.
    String(String),
    /// Optional string value (`None` = unset).
    OptionalString(Option<String>),
    /// Sequence of strings.
    StringList(Vec<String>),
}

impl OptionValue {
    /// Formats the value as human-readable text.
    pub fn display_text(&self) -> String {
        match self {
            Self::Bool(b) => b.to_string(),
            Self::String(s) => s.clone(),
            Self::OptionalString(Some(s)) => s.clone(),
            Self::OptionalString(None) => String::new(),
            Self::StringList(list) => list.join(", "),
        }
    }
}

/// Description and current value of a single option.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptionMeta {
    /// Option name (compatible with mitmproxy `--set`).
    pub name: String,
    /// Category on the settings page.
    pub group: OptionGroup,
    /// Value type.
    pub kind: OptionKind,
    /// Current value.
    pub value: OptionValue,
    /// Default value.
    pub default: OptionValue,
    /// Short English description (used by MCP and as fallback).
    pub description: String,
    /// Whether MCP `set_option` is forbidden from modifying this option (FR-MCP-004).
    pub mcp_restricted: bool,
}

/// Reads and updates runtime options.
pub trait OptionService: Send + Sync {
    /// Lists every option with its metadata and current value.
    fn list_options(&self) -> Vec<OptionMeta>;

    /// Reads one option by name.
    fn get_option(&self, name: &str) -> Result<OptionMeta, ServiceError>;

    /// Updates an option from textual values (same semantics as `--set name=value`).
    ///
    /// When `enforce_mcp_restrictions` is `true`, high-risk options listed in
    /// [`MCP_RESTRICTED_OPTIONS`] are rejected (FR-MCP-004).
    fn set_option(
        &self,
        name: &str,
        values: Vec<String>,
        enforce_mcp_restrictions: bool,
    ) -> Result<OptionMeta, ServiceError>;

    /// Appends a regex pattern matching `host:port` to `ignore_hosts` and applies it
    /// immediately (FR-TLS-006 one-click ignore).
    fn add_ignore_host(&self, host: &str, port: u16) -> Result<String, ServiceError>;
}

/// Explain the local control without suggesting credentials in the tool arguments.
pub(crate) fn desktop_hint(name: &str) -> &'static str {
    match name {
        "upstream_auth" | "upstream_proxy" => {
            "Use Settings → Proxy → Outbound proxy / Upstream proxy auth. Enter credentials locally only."
        }
        "ignore_hosts" | "allow_hosts" => "Use Settings → Hosts on the desktop.",
        "ssl_insecure" => "Review certificate verification in Settings → TLS on the desktop.",
        "map_local" => "Use Settings → Rules → Map local on the desktop.",
        "confdir" => "Choose a profile directory when launching Mitmora locally.",
        "mode" => "Choose a listener on the desktop Capture page.",
        _ => "Review the listener or connection option in desktop Settings → Proxy.",
    }
}
