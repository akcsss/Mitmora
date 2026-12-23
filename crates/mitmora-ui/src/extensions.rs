//! UI extension registry: actions, action groups, shortcuts, table columns, detail tabs,
//! tool windows, status bar widgets and settings pages.

use mitmora_runtime::{ExportFormat, PluginService};

/// Built-in UI actions registered into core action groups (`MainToolbar`, `FlowContextMenu`,
/// `FlowDetailToolbar`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UiActionId {
    /// Toggle interception active state (`Ctrl+I`).
    ToggleIntercept,
    /// Resume every paused flow.
    ResumeAll,
    /// Start or stop recording new flows (`Ctrl+B`).
    ToggleRecording,
    /// Freeze or resume additions to the list (`Ctrl+P`).
    TogglePauseCapture,
    /// Clear all stored flows (`Ctrl+K`).
    ClearFlows,
    /// Focus the filter / search bar (`Ctrl+F`).
    FocusSearch,
    /// Replay the selected HTTP flow (`Ctrl+R`).
    ReplayFlow,
    /// Duplicate the selected flow.
    DuplicateFlow,
    /// Revert edits on the selected flow.
    RevertFlow,
    /// Delete the selected flow (`Delete`).
    DeleteFlow,
    /// Pin the selected flow as the left side of a diff comparison.
    PinForDiff,
    /// Export the selected flow in the given format.
    CopyAs(ExportFormat),
    /// Toggle the Settings → MCP server category.
    ToggleMcpPanel,
    /// Toggle settings panel.
    ToggleSettingsPanel,
    /// Cycle theme preference.
    CycleTheme,
    /// Switch language.
    ToggleLocale,
}

/// Metadata for a registered action.
#[derive(Debug, Clone)]
pub struct ActionEntry {
    /// Action identifier.
    pub id: UiActionId,
    /// Fluent i18n message key.
    pub label_key: &'static str,
    /// Keyboard shortcut (`Ctrl`/`Cmd` + key). The app handles exactly these, so the table
    /// here is the only list of shortcuts.
    pub shortcut: Option<egui::Key>,
    /// Core action group id (`MainToolbar`, `FlowContextMenu`, `FlowDetailToolbar`).
    pub group: &'static str,
}

/// Flow list table columns (user can toggle visibility and sort).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlowColumnId {
    /// Sequence index, led by the marker or the "held" icon.
    Index,
    /// HTTP method or `TCP`.
    Method,
    /// HTTP status code or state.
    Status,
    /// Client process (local process capture).
    Process,
    /// Client address or user-defined source alias.
    Source,
    /// Host and path.
    Url,
    /// Content MIME type.
    ContentType,
    /// Response (or request) body size.
    Size,
    /// Request to response end.
    Duration,
    /// Local time the flow started.
    Time,
}

impl FlowColumnId {
    /// Every column, in display order.
    pub const ALL: &'static [Self] = &[
        Self::Index,
        Self::Method,
        Self::Status,
        Self::Process,
        Self::Source,
        Self::Url,
        Self::ContentType,
        Self::Size,
        Self::Duration,
        Self::Time,
    ];

    /// The default table reserves most of its width for URLs.
    pub const DEFAULT: &'static [Self] = &[Self::Method, Self::Status, Self::Url];

    /// Stable serialization key for UI preferences.
    pub fn key(self) -> &'static str {
        match self {
            Self::Index => "index",
            Self::Method => "method",
            Self::Status => "status",
            Self::Process => "process",
            Self::Source => "source",
            Self::Url => "url",
            Self::ContentType => "content_type",
            Self::Size => "size",
            Self::Duration => "duration",
            Self::Time => "time",
        }
    }

    /// Parses a serialized column key.
    pub fn from_key(key: &str) -> Option<Self> {
        match key {
            "index" => Some(Self::Index),
            "method" => Some(Self::Method),
            "status" => Some(Self::Status),
            "process" => Some(Self::Process),
            "source" => Some(Self::Source),
            "url" => Some(Self::Url),
            "content_type" => Some(Self::ContentType),
            "size" => Some(Self::Size),
            "duration" => Some(Self::Duration),
            "time" => Some(Self::Time),
            _ => None,
        }
    }

    /// Fluent i18n header key.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Index => "col-index",
            Self::Method => "col-method",
            Self::Status => "col-status",
            Self::Process => "col-process",
            Self::Source => "col-source",
            Self::Url => "col-url",
            Self::ContentType => "col-type",
            Self::Size => "col-size",
            Self::Duration => "col-duration",
            Self::Time => "col-time",
        }
    }

    /// Default pixel width.
    pub fn default_width(self) -> f32 {
        match self {
            Self::Index => 36.0,
            Self::Method => 62.0,
            Self::Status => 50.0,
            Self::Process => 110.0,
            Self::Source => 124.0,
            Self::Url => 320.0,
            Self::ContentType => 96.0,
            Self::Size => 64.0,
            Self::Duration => 62.0,
            Self::Time => 74.0,
        }
    }
}

/// Detail inspector tabs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DetailTabId {
    /// Summary, marker, comment and quick actions.
    Overview,
    /// Request headers + contentview body + edit mode.
    #[default]
    Request,
    /// Response headers + contentview body + edit mode.
    Response,
    /// Parsed request & response cookies.
    Cookies,
    /// Parsed URL query string parameters.
    Query,
    /// Timing waterfall (connect / TLS / TTFB / total).
    Timeline,
    /// Client/Server connection and TLS/ClientHello details.
    Tls,
    /// WebSocket / TCP messages.
    WebSocket,
    /// Rule decisions in hook order.
    Rules,
    /// Side-by-side flow diff.
    Diff,
    /// A plugin tab (`mitmora.flowDetailTab`): index into the plugin contributions.
    Plugin(u16),
}

/// Parts of a message, of which its detail tab shows one at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum MessagePart {
    /// Parameters in the URL of a request.
    Query,
    /// The body in a content view.
    Body,
    /// The header fields.
    Headers,
}

impl MessagePart {
    /// The part to show of a message that has URL parameters or a body, or not. Without a choice
    /// it is the body, unless there is nothing but parameters.
    pub(crate) fn on_display(chosen: Option<Self>, has_query: bool, has_body: bool) -> Self {
        match chosen {
            None | Some(Self::Query) if !has_query => Self::Body,
            Some(part) => part,
            None if has_body => Self::Body,
            None => Self::Query,
        }
    }
}

impl DetailTabId {
    /// All built-in detail tabs in display order.
    pub const ALL: &'static [Self] = &[
        Self::Request,
        Self::Response,
        Self::WebSocket,
        Self::Cookies,
        Self::Query,
        Self::Timeline,
        Self::Tls,
        Self::Rules,
        Self::Diff,
        Self::Overview,
    ];

    /// Fluent i18n label key.
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Overview => "detail-tab-overview",
            Self::Request => "detail-tab-request",
            Self::Response => "detail-tab-response",
            Self::Cookies => "detail-tab-cookies",
            Self::Query => "detail-tab-query",
            Self::Timeline => "detail-tab-timeline",
            Self::Tls => "detail-tab-tls",
            Self::WebSocket => "detail-tab-websocket",
            Self::Rules => "detail-tab-rules",
            Self::Diff => "detail-tab-diff",
            // Plugin tabs carry their own title.
            Self::Plugin(_) => "",
        }
    }
}

/// Summary of a plugin-contributed UI extension discovered via [`PluginService`].
#[derive(Debug, Clone)]
pub struct PluginUiExtension {
    /// Contributing plugin id.
    pub plugin_id: String,
    /// Extension id or title declared in `plugin.json`.
    pub title: String,
}

/// Aggregates built-in and plugin-contributed UI extensions.
#[derive(Debug, Clone)]
pub struct UiExtensionRegistry {
    /// Registered actions across all core action groups.
    pub actions: Vec<ActionEntry>,
    /// Plugin-contributed extra tool windows (`mitmora.toolWindow`).
    pub tool_windows: Vec<PluginUiExtension>,
    /// Plugin-contributed extra status bar widgets (`mitmora.statusBarWidget`).
    pub status_widgets: Vec<PluginUiExtension>,
    /// Plugin-contributed extra settings pages (`mitmora.settingsPage`).
    pub settings_pages: Vec<PluginUiExtension>,
}

impl UiExtensionRegistry {
    /// Builds the UI extension registry from core actions and loaded plugin extensions.
    pub fn from_plugins(plugins: &dyn PluginService) -> Self {
        let actions = vec![
            ActionEntry {
                id: UiActionId::ToggleIntercept,
                label_key: "toolbar-intercept",
                shortcut: Some(egui::Key::I),
                group: "MainToolbar",
            },
            ActionEntry {
                id: UiActionId::ResumeAll,
                label_key: "toolbar-resume-all",
                shortcut: None,
                group: "MainToolbar",
            },
            ActionEntry {
                id: UiActionId::ToggleRecording,
                label_key: "record-toggle",
                shortcut: Some(egui::Key::B),
                group: "MainToolbar",
            },
            ActionEntry {
                id: UiActionId::TogglePauseCapture,
                label_key: "toolbar-pause",
                shortcut: Some(egui::Key::P),
                group: "MainToolbar",
            },
            ActionEntry {
                id: UiActionId::ClearFlows,
                label_key: "toolbar-clear",
                shortcut: Some(egui::Key::K),
                group: "MainToolbar",
            },
            ActionEntry {
                id: UiActionId::FocusSearch,
                label_key: "toolbar-search-placeholder",
                shortcut: Some(egui::Key::F),
                group: "MainToolbar",
            },
            ActionEntry {
                id: UiActionId::ReplayFlow,
                label_key: "detail-replay",
                shortcut: Some(egui::Key::R),
                group: "FlowContextMenu",
            },
            ActionEntry {
                id: UiActionId::DuplicateFlow,
                label_key: "detail-duplicate",
                shortcut: None,
                group: "FlowContextMenu",
            },
            ActionEntry {
                id: UiActionId::RevertFlow,
                label_key: "detail-revert",
                shortcut: None,
                group: "FlowContextMenu",
            },
            ActionEntry {
                id: UiActionId::PinForDiff,
                label_key: "detail-compare",
                shortcut: None,
                group: "FlowContextMenu",
            },
            ActionEntry {
                id: UiActionId::DeleteFlow,
                label_key: "detail-delete",
                shortcut: None,
                group: "FlowContextMenu",
            },
        ];

        Self {
            actions,
            tool_windows: collect_ext(plugins, "mitmora.toolWindow"),
            status_widgets: collect_ext(plugins, "mitmora.statusBarWidget"),
            settings_pages: collect_ext(plugins, "mitmora.settingsPage"),
        }
    }

    /// Lists actions belonging to `group`.
    pub fn actions_in_group(&self, group: &str) -> impl Iterator<Item = &ActionEntry> {
        self.actions
            .iter()
            .filter(move |entry| entry.group == group)
    }
}

fn collect_ext(plugins: &dyn PluginService, point: &str) -> Vec<PluginUiExtension> {
    plugins
        .extensions(point)
        .unwrap_or_default()
        .into_iter()
        .map(|(plugin_id, ext)| {
            let title = ext
                .get("title")
                .or_else(|| ext.get("name"))
                .or_else(|| ext.get("id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("Extension")
                .to_owned();
            PluginUiExtension {
                plugin_id: plugin_id.to_string(),
                title,
            }
        })
        .collect()
}
