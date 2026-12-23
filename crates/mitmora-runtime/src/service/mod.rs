//! Service layer traits and shared DTOs for Mitmora (L4).
//!
//! The native UI (`mitmora-ui`), the MCP server (`mitmora-mcp`) and the CLI all talk to the
//! backend through these in-process service traits, so operations from any entry
//! point are immediately visible everywhere.

mod flows;
mod modes;
pub(crate) mod options;
mod system;

pub use flows::{
    ContentViewInfo, FlowDiff, FlowFileFormat, FlowFileImportSummary, FlowPatch, FlowService,
    HeaderDiff, MessagePatch,
};
pub use modes::{ModeService, ModeState, ModeStatus};
pub use options::{
    MCP_RESTRICTED_OPTIONS, OptionGroup, OptionKind, OptionMeta, OptionService, OptionValue,
};
pub use system::{
    EventService, PluginService, PluginSummary, SystemProxyStatus, SystemService, TlsFailureRecord,
};

// Re-export L1/L3 data types needed by L5 (`mitmora-ui` / `mitmora-mcp`), which may only depend
// on `mitmora-runtime` and `mitmora-model` (ARCHITECTURE.md §4).
pub use mitmora_contentview::{
    Line as ContentLine, Span as ContentSpan, TokenKind as ContentTokenKind,
    View as ContentViewOutput,
};
pub use mitmora_filter::{ErrorKind as FilterErrorKind, ParseError as FilterParseError};
pub use mitmora_formats::ExportFormat;
pub use mitmora_platform::CertTrustStatus;
pub use mitmora_plugin_api::{
    Action, ActionGroup, CORE_ACTION_GROUPS, CORE_EXTENSION_POINTS, Descriptor, ExtensionPointName,
    FlowAccess, HostPattern, KeymapDecl, KeymapFile, LocalId, LocaleDecl, PermissionDelta,
    Permissions, PluginId, PluginKind, PluginUpdate, RawExtension, RepositoryIndex,
    RepositoryPlugin, Shortcut, TabItem, Text, TextTone, ThemeDecl, Translation, Translations,
    UiNode,
};
pub use mitmora_plugins::{
    BusEvent, InstallPreview, LoadedKeymap, LoadedLocale, LoadedTheme, MessageBus,
    PluginExportData, PluginLogEntry, PluginLogLevel, PluginStatus, ScriptLimits,
};

/// Error returned by service operations, carrying a stable `snake_case` code for UI i18n
/// (ARCHITECTURE.md §8).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ServiceError {
    /// Stable error identifier (e.g. `"flow_not_found"`, `"invalid_filter"`).
    pub code: &'static str,
    /// Technical diagnostic message (English, used for logs and MCP errors).
    pub message: String,
}

impl ServiceError {
    /// Creates a new service error.
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Flow id does not exist in the store.
    pub fn flow_not_found(id: mitmora_model::FlowId) -> Self {
        Self::new("flow_not_found", format!("flow {id} not found"))
    }

    /// Filter expression syntax error.
    pub fn invalid_filter(err: &mitmora_filter::ParseError) -> Self {
        Self::new("invalid_filter", err.to_string())
    }
}
