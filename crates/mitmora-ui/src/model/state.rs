//! Pure Rust application view-model (zero `egui` dependency, fully unit-testable).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use mitmora_model::{Flow, FlowId};
use mitmora_runtime::{
    BusEvent, ContentViewInfo, EventService, FilterParseError, FlowDiff, FlowService, ModeService,
    ModeStatus, OptionMeta, OptionService, PluginService, PluginSummary, Runtime, SystemService,
    TlsFailureRecord,
};
use tokio::sync::{broadcast, oneshot};

use crate::extensions::{DetailTabId, FlowColumnId, UiActionId, UiExtensionRegistry};
use crate::i18n::{I18n, Locale};
use crate::model::appearance::PluginTheme;
use crate::model::capture::CaptureState;
use crate::model::files::FileTasks;
use crate::model::flow_row::{FlowRow, QuickFilter, SortDirection};
use crate::model::hosts::HostList;
use crate::model::plugin_ext::{PLUGIN_VIEW_PREFIX, PluginContributions, PluginTasks};
use crate::model::plugins::PluginPage;
use crate::model::review::FlowReview;
use crate::model::selection::FlowSelection;
use crate::model::system::SystemState;
use crate::model::toast::Toasts;
use crate::theme::ThemePreference;

/// Snapshot of the embedded MCP server shown in the UI (FR-MCP-001/005).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpStatus {
    /// Whether the MCP server is currently running.
    pub running: bool,
    /// Configured TCP port on `127.0.0.1`.
    pub port: u16,
    /// Full Streamable HTTP endpoint URL when running.
    pub endpoint_url: String,
    /// Whether read-only mode is enabled.
    pub read_only: bool,
    /// Whether bearer token authentication is enabled.
    pub require_token: bool,
    /// Active access token, if any.
    pub token: Option<String>,
    /// Ready-to-paste client configuration JSON.
    pub client_config_json: String,
    /// Last startup error, if any.
    pub last_error: Option<String>,
}

impl Default for McpStatus {
    fn default() -> Self {
        Self {
            running: false,
            port: 8000,
            endpoint_url: "http://127.0.0.1:8000/mcp".into(),
            read_only: false,
            require_token: true,
            token: None,
            client_config_json: String::new(),
            last_error: None,
        }
    }
}

/// Controls the embedded MCP server without `mitmora-ui` depending on `mitmora-mcp`
/// (respects L5 layer isolation in `ARCHITECTURE.md` §4).
pub trait McpController: Send + Sync {
    /// Whether the host currently provides the MCP server.
    fn available(&self) -> bool;

    /// Current MCP server status.
    fn status(&self) -> McpStatus;
    /// Starts the MCP server with the given settings.
    fn start(&self, port: u16, read_only: bool, require_token: bool) -> McpStatus;
    /// Stops the MCP server.
    fn stop(&self) -> McpStatus;
}

/// No-op controller used when running the UI without an attached MCP server (e.g. unit tests).
#[derive(Debug, Default)]
pub struct NoopMcpController;

impl McpController for NoopMcpController {
    fn available(&self) -> bool {
        true
    }

    fn status(&self) -> McpStatus {
        McpStatus::default()
    }

    fn start(&self, port: u16, read_only: bool, require_token: bool) -> McpStatus {
        McpStatus {
            running: true,
            port,
            endpoint_url: format!("http://127.0.0.1:{port}/mcp"),
            read_only,
            require_token,
            token: require_token.then(|| "mitmora_preview_token".into()),
            client_config_json: format!(
                "{{\"mcpServers\":{{\"mitmora\":{{\"url\":\"http://127.0.0.1:{port}/mcp\"}}}}}}"
            ),
            last_error: None,
        }
    }

    fn stop(&self) -> McpStatus {
        McpStatus::default()
    }
}

pub(crate) use crate::model::draft::format_headers_text;
pub use crate::model::draft::{DetailCache, EditDraft};

/// Top-level workspace page shown in the main window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActivePage {
    /// Captured flows list and inspector.
    #[default]
    Flows,
    /// Configure WireGuard or local process capture.
    Capture,
    /// Plugin management and repositories.
    Plugins,
    /// A tool contributed by an enabled plugin.
    PluginTool,
    /// Grouped settings page including the embedded MCP server.
    Settings,
}

/// Left sidebar category inside the Settings page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsCategory {
    /// Show every section.
    #[default]
    All,
    /// Windows/desktop integration: system proxy, CA trust, LAN and environment.
    System,
    /// Proxy modes and listener options.
    Proxy,
    /// TLS and certificate onboarding.
    Tls,
    /// HTTP/2, WebSocket, TCP, streaming.
    Protocol,
    /// Interception breakpoints.
    Interception,
    /// Request and response rules and their providers.
    Rules,
    /// Host ignore/allow/tcp patterns.
    Hosts,
    /// Theme and interface language (including plugin themes and language packs).
    Appearance,
    /// Embedded MCP server status and configuration.
    Mcp,
    /// Application version and software updates.
    About,
}

/// Pure view-model driving the native Mitmora UI.
pub struct AppViewModel {
    pub(super) runtime: Arc<Runtime>,
    mcp: Arc<dyn McpController>,
    events: broadcast::Receiver<BusEvent>,
    /// Fluent localization catalogue.
    pub i18n: I18n,
    /// Theme preference (System / Light / Dark), used while no plugin theme is selected.
    pub theme_pref: ThemePreference,
    /// Selected plugin theme key ([`PluginTheme::key`]), overriding `theme_pref`.
    pub plugin_theme: Option<String>,
    /// Themes contributed by resource plugins (FR-PLUG-011).
    pub plugin_themes: Vec<PluginTheme>,
    /// Selected plugin keymap key ([`PluginKeymap::key`]), overriding built-in shortcuts.
    pub plugin_keymap: Option<String>,
    /// Keymaps contributed by resource plugins (`mitmora.keymap`).
    pub plugin_keymaps: Vec<super::PluginKeymap>,
    /// Plugins page state.
    pub plugin_page: PluginPage,
    /// Preferences as last saved, to write only changes.
    pub(crate) saved_preferences: super::preferences::UiPreferences,
    /// The last error saving the preferences, so it is reported once rather than every frame.
    pub(crate) preferences_save_error: Option<String>,
    /// About page state (version and update check).
    pub about: super::about::AboutPage,
    /// Active top-level workspace page.
    pub active_page: ActivePage,
    /// Selected category on the Settings page.
    pub settings_category: SettingsCategory,
    /// Aggregated UI extensions (actions, columns, tabs, plugin widgets).
    pub extensions: UiExtensionRegistry,

    /// All rows kept by the view in sequence order.
    pub rows: Vec<FlowRow>,
    pub(super) row_index_by_id: HashMap<FlowId, usize>,
    next_seq: usize,
    /// Indices into `rows` passing the current filter/quick/search and sort order.
    pub visible: Vec<usize>,
    /// When paused, incoming flow events are ignored by the table view.
    pub capture_paused: bool,

    /// The single search box: plain text searches, `~…` is a filter expression.
    pub query_text: String,
    /// Active mitmproxy filter expression input.
    pub filter_text: String,
    /// Parse error (with column offset) for `filter_text`, if invalid (FR-VIEW-005).
    pub filter_error: Option<FilterParseError>,
    /// Quick filter pill (FR-VIEW-006).
    pub quick_filter: QuickFilter,
    /// Current source selection and user-defined display names.
    pub sources: super::recording::Sources,
    pub(crate) recording_editor: Option<super::recording::RecordingEditor>,
    pub(crate) image_gallery: bool,
    pub(crate) active_sockets_only: bool,
    pub(crate) messages: super::websocket::Inspector,
    pub(crate) json_trees: [super::json_tree::Outline; 2],
    /// Full-text search input (FR-VIEW-007).
    pub search_text: String,
    pub(super) search_cache: super::search::SearchCache,
    /// Occurrences in the selected result.
    pub detail_matches: super::search::DetailMatches,
    /// Named filters available across restarts.
    pub saved_filters: Vec<super::search::SavedFilter>,
    pub(crate) filter_name: String,
    /// Column visibility flags (FR-VIEW-001).
    pub visible_columns: HashSet<FlowColumnId>,
    /// Active sort column and direction (FR-VIEW-001).
    pub sort_column: FlowColumnId,
    /// Sort direction.
    pub sort_direction: SortDirection,

    /// Flow shown in the detail panel (the most recently clicked selected row).
    pub selected_flow: Option<FlowId>,
    /// A flow opened from a plugin result, temporarily visible through filters.
    pub(super) revealed_flow: Option<FlowId>,
    pub(crate) scroll_to_flow: Option<FlowId>,
    /// Rows selected for bulk actions such as HAR export.
    pub selection: FlowSelection,
    /// Host sidebar counts and host filter.
    pub hosts: HostList,
    /// HAR export/import dialogs and background work.
    pub files: FileTasks,
    /// Saved captures and search results.
    pub sessions: super::sessions::SessionPanel,
    /// The reviewed batch or its currently running queue.
    pub replay_queue: super::replay::QueuePanel,
    /// In-flight single-flow replays awaiting status reporting back to the UI thread.
    pending_replays: Vec<oneshot::Receiver<(FlowId, Result<(), String>)>>,
    /// Independent capture and editor recovery preferences and work.
    pub recovery: super::recovery::Recovery,
    pub(crate) flow_review: Option<FlowReview>,
    /// Whether the detail panel fills the whole flows workspace.
    pub detail_maximized: bool,
    /// Active detail tab.
    pub detail_tab: DetailTabId,
    /// Cached rendered request/response views for the selected flow.
    pub detail_cache: DetailCache,
    pub(crate) show_request_headers: bool,
    pub(crate) show_response_headers: bool,
    /// Large bodies of the selected flow being decoded and rendered off the UI thread.
    pub detail_jobs: crate::model::detail_jobs::DetailJobs,
    /// Available content view descriptors.
    pub content_views: Vec<ContentViewInfo>,
    /// Editable draft for the selected flow.
    pub draft: EditDraft,
    /// Explicitly saved templates and session-local bindings.
    pub templates: super::templates::Templates,
    /// Whether the inline request/response editor is open.
    pub editing_selected: bool,

    /// Interception filter text input.
    pub intercept_filter_text: String,
    /// The interception filter in effect; `intercept_filter_text` is the user's draft and
    /// only replaces it when submitted.
    pub intercept_filter_applied: String,
    /// Last interception filter error, if any.
    pub intercept_error: Option<String>,

    /// Pinned baseline flow id for diff comparison (FR-VIEW-009).
    pub diff_left: Option<FlowId>,
    /// Computed diff between `diff_left` and `selected_flow`.
    pub diff_result: Option<FlowDiff>,

    /// Whether the Settings panel is visible.
    pub show_settings: bool,
    /// Search box inside the Settings panel (FR-UI-001).
    pub settings_search: String,
    /// Unsaved text per setting, retained when switching between editors.
    pub(crate) option_edits: HashMap<String, String>,
    /// Cached runtime options metadata.
    pub options: Vec<OptionMeta>,
    /// Live rule definitions shared by the inspector and settings.
    pub rules: super::rules::RuleCatalog,
    pub(crate) group_editor: Option<super::groups::RuleEditor>,
    /// Cached mode statuses.
    pub modes: Vec<ModeStatus>,
    /// Cached plugin summaries.
    pub plugins: Vec<PluginSummary>,
    /// Recent client TLS handshake failures (FR-TLS-006).
    pub tls_failures: Vec<TlsFailureRecord>,

    /// Current MCP server status.
    pub mcp_status: McpStatus,
    pub(crate) mcp_available: bool,
    /// Editable MCP port string in the panel.
    pub mcp_port_input: String,
    /// Editable MCP read-only toggle.
    pub mcp_read_only_input: bool,
    /// Editable MCP require-token toggle.
    pub mcp_require_token_input: bool,

    /// Notifications shown over the window (results of actions, errors).
    pub toasts: Toasts,
    /// Actions, detail tabs and content views added by plugins.
    pub plugin_contributions: PluginContributions,
    /// Plugin calls in flight and their results.
    pub plugin_tasks: PluginTasks,
    /// Last exported text snippet (for copy-to-clipboard and testing).
    pub last_exported: Option<String>,
    /// Whether the search/filter input should request focus on the next frame.
    pub focus_search_requested: bool,

    /// OS system proxy, certificate trust, LAN and environment snapshot.
    pub system: SystemState,
    /// Whether closing the main window hides it to the system tray instead of quitting.
    pub close_to_tray: bool,
    /// Whether this window can currently be hidden and restored through the tray.
    pub tray_available: bool,
    /// Whether the first-run setup guide overlay is visible (FR-UI-005).
    pub show_onboarding: bool,
    /// Settings → Capture: WireGuard and local process capture (FR-MODE-007..009).
    pub capture: CaptureState,
}

impl AppViewModel {
    /// Creates a new view-model bound to `runtime` and `mcp`.
    pub fn new(runtime: Arc<Runtime>, mcp: Arc<dyn McpController>) -> Self {
        let events = runtime.subscribe();
        let extensions = UiExtensionRegistry::from_plugins(runtime.as_ref());
        let content_views = runtime.content_views();
        let options = runtime.list_options();
        let rules = super::rules::RuleCatalog::new(&runtime);
        let modes = runtime.modes();
        let plugins = runtime.plugins();
        let tls_failures = runtime.tls_failures();
        let repositories = runtime.plugin_repositories();
        let intercept_filter_text = runtime.intercept_filter().unwrap_or_default();
        let mcp_status = mcp.status();
        let mcp_available = mcp.available();
        let mcp_port_input = mcp_status.port.to_string();
        let mcp_read_only_input = mcp_status.read_only;
        let mcp_require_token_input = mcp_status.require_token;
        let system = SystemState::snapshot(runtime.as_ref());
        let show_onboarding = runtime.needs_onboarding();
        let capture = CaptureState::new(runtime.as_ref());

        let mut vm = Self {
            runtime,
            mcp,
            events,
            i18n: I18n::new(Locale::ZhCn),
            theme_pref: ThemePreference::System,
            plugin_theme: None,
            plugin_themes: Vec::new(),
            plugin_keymap: None,
            plugin_keymaps: Vec::new(),
            plugin_page: PluginPage::with_repositories(repositories),
            about: super::about::AboutPage::default(),
            saved_preferences: super::preferences::UiPreferences::default(),
            preferences_save_error: None,
            active_page: ActivePage::Flows,
            settings_category: SettingsCategory::All,
            extensions,
            rows: Vec::new(),
            row_index_by_id: HashMap::new(),
            next_seq: 1,
            visible: Vec::new(),
            capture_paused: false,
            query_text: String::new(),
            filter_text: String::new(),
            filter_error: None,
            quick_filter: QuickFilter::All,
            sources: Default::default(),
            recording_editor: None,
            image_gallery: false,
            active_sockets_only: false,
            messages: Default::default(),
            json_trees: Default::default(),
            search_text: String::new(),
            search_cache: Default::default(),
            detail_matches: Default::default(),
            saved_filters: Vec::new(),
            filter_name: String::new(),
            visible_columns: FlowColumnId::DEFAULT.iter().copied().collect(),
            sort_column: FlowColumnId::Index,
            sort_direction: SortDirection::Asc,
            selected_flow: None,
            revealed_flow: None,
            scroll_to_flow: None,
            selection: FlowSelection::default(),
            hosts: HostList::default(),
            files: FileTasks::default(),
            sessions: Default::default(),
            replay_queue: Default::default(),
            pending_replays: Vec::new(),
            recovery: Default::default(),
            flow_review: None,
            detail_maximized: false,
            detail_tab: DetailTabId::default(),
            detail_jobs: crate::model::detail_jobs::DetailJobs::default(),
            detail_cache: DetailCache {
                req_view_id: "auto".into(),
                resp_view_id: "auto".into(),
                ..Default::default()
            },
            show_request_headers: false,
            show_response_headers: false,
            content_views,
            draft: EditDraft::default(),
            templates: Default::default(),
            editing_selected: false,
            intercept_filter_applied: intercept_filter_text.clone(),
            intercept_filter_text,
            intercept_error: None,
            diff_left: None,
            diff_result: None,
            show_settings: false,
            settings_search: String::new(),
            option_edits: HashMap::new(),
            options,
            rules,
            group_editor: None,
            modes,
            plugins,
            tls_failures,
            mcp_status,
            mcp_available,
            mcp_port_input,
            mcp_read_only_input,
            mcp_require_token_input,
            toasts: Toasts::default(),
            plugin_contributions: PluginContributions::default(),
            plugin_tasks: PluginTasks::default(),
            last_exported: None,
            focus_search_requested: false,
            system,
            close_to_tray: true,
            tray_available: false,
            show_onboarding,
            capture,
        };
        vm.reload_plugin_resources();
        vm.refresh_plugin_contributions();
        vm.restore_preferences();
        vm.reload_all_flows();
        vm
    }

    /// Underlying runtime handle.
    pub fn runtime(&self) -> &Arc<Runtime> {
        &self.runtime
    }

    /// Drains pending [`BusEvent`]s and updates view state incrementally. Returns `true` if any
    /// state changed and the UI should repaint.
    pub fn poll_events(&mut self) -> bool {
        let mut changed = false;
        let mut needs_refilter = false;
        let mut selected_changed = false;
        let mut needs_reload = false;
        let mut plugins_changed = false;

        loop {
            match self.events.try_recv() {
                Ok(event) => {
                    changed = true;
                    if matches!(
                        event,
                        BusEvent::FlowAdded(_)
                            | BusEvent::FlowUpdated(_)
                            | BusEvent::FlowRemoved(_)
                    ) {
                        self.recovery.changed = true;
                    }
                    match event {
                        // Events are notifications: the store holds the committed state.
                        // Reading it means an event published late can neither roll a row
                        // back nor bring back a flow deleted or cleared since.
                        BusEvent::FlowAdded(flow) | BusEvent::FlowUpdated(flow)
                            if self.runtime.get(flow.id()).is_none() =>
                        {
                            if self.selected_flow == Some(flow.id()) {
                                selected_changed = true;
                            }
                        }
                        BusEvent::FlowAdded(flow) => {
                            let flow = self.runtime.get(flow.id()).unwrap_or(flow);
                            if !self.capture_paused {
                                self.upsert_row(&flow);
                                needs_refilter = true;
                            }
                        }
                        BusEvent::FlowUpdated(flow) => {
                            let flow = self.runtime.get(flow.id()).unwrap_or(flow);
                            if self.selected_flow == Some(flow.id()) {
                                selected_changed = true;
                            }
                            // While paused, rows already listed keep updating but a flow that
                            // started during the pause does not appear.
                            if !self.capture_paused || self.row_index_by_id.contains_key(&flow.id())
                            {
                                self.upsert_row(&flow);
                                needs_refilter = true;
                            }
                        }
                        BusEvent::FlowRemoved(id) => {
                            if self.selected_flow == Some(id) {
                                self.selected_flow = None;
                                selected_changed = true;
                            }
                            if self.diff_left == Some(id) {
                                self.diff_left = None;
                                self.diff_result = None;
                            }
                            if self.revealed_flow == Some(id) {
                                self.revealed_flow = None;
                            }
                            if self.scroll_to_flow == Some(id) {
                                self.scroll_to_flow = None;
                            }
                            // Rebuilt once after the batch, so deleting many flows stays O(n).
                            needs_reload |= self.row_index_by_id.contains_key(&id);
                        }
                        BusEvent::FlowsCleared => self.forget_rows(),
                        BusEvent::OptionChanged { .. } => {
                            self.refresh_options();
                            self.tls_failures = self.runtime.tls_failures();
                            // Follow changes made elsewhere (MCP, another window), but never
                            // overwrite what the user is typing.
                            let applied = self.runtime.intercept_filter().unwrap_or_default();
                            if self.intercept_filter_text == self.intercept_filter_applied {
                                self.intercept_filter_text = applied.clone();
                            }
                            self.intercept_filter_applied = applied;
                        }
                        BusEvent::ModeChanged { .. } => {
                            self.modes = self.runtime.modes();
                        }
                        BusEvent::PluginChanged { .. } | BusEvent::PluginsReloaded => {
                            plugins_changed = true;
                        }
                        BusEvent::TlsHandshakeFailed { .. } => {
                            self.tls_failures = self.runtime.tls_failures();
                        }
                        BusEvent::PluginNotification { title, body, .. } => {
                            let text = if body.is_empty() {
                                title
                            } else {
                                format!("{title}: {body}")
                            };
                            self.notify(text);
                        }
                        BusEvent::ClipboardWrite { text, .. } => {
                            self.plugin_tasks.clipboard = Some(text);
                        }
                        _ => {}
                    }
                }
                Err(broadcast::error::TryRecvError::Lagged(_)) => {
                    plugins_changed = true;
                    if self.capture_paused {
                        self.reload_listed_flows();
                    } else {
                        self.reload_all_flows();
                    }
                    self.refresh_options();
                    self.modes = self.runtime.modes();
                    self.tls_failures = self.runtime.tls_failures();
                    changed = true;
                    needs_refilter = false;
                }
                Err(
                    broadcast::error::TryRecvError::Empty | broadcast::error::TryRecvError::Closed,
                ) => {
                    break;
                }
            }
        }

        if needs_reload {
            self.search_cache.invalidate_ext();
            if self.capture_paused {
                self.reload_listed_flows();
            } else {
                self.reload_all_flows();
            }
        } else if needs_refilter {
            self.search_cache.invalidate_ext();
            self.rebuild_visible();
        }
        if plugins_changed {
            self.search_cache.invalidate_ext();
            self.refresh_plugins();
        }
        if selected_changed {
            self.plugin_tasks.live_tab_dirty = true;
            self.refresh_selected_detail();
        }
        changed | self.poll_plugin_tasks() | self.poll_filter_tasks()
    }

    /// Replaces the local row table from the store's full snapshot list.
    pub fn reload_all_flows(&mut self) {
        self.plugin_tasks.columns.reset();
        self.rows.clear();
        self.row_index_by_id.clear();
        self.search_cache.rows.clear();
        self.search_cache.invalidate_ext();
        self.hosts.reset();
        self.next_seq = 1;
        for flow in self.runtime.all_flows() {
            self.upsert_row(&flow);
        }
        self.rebuild_visible();
        self.refresh_selected_detail();
    }

    /// Refreshes the rows already listed from the store, without adding flows that started
    /// while capture is paused.
    fn reload_listed_flows(&mut self) {
        let listed: HashSet<FlowId> = self.row_index_by_id.keys().copied().collect();
        self.plugin_tasks.columns.reset();
        self.rows.clear();
        self.row_index_by_id.clear();
        self.search_cache.rows.clear();
        self.hosts.reset();
        self.next_seq = 1;
        for flow in self.runtime.all_flows() {
            if listed.contains(&flow.id()) {
                self.upsert_row(&flow);
            }
        }
        self.rebuild_visible();
        self.refresh_selected_detail();
    }

    /// Loads synthetic rows directly for performance benchmarking (e.g. 100k flows, FR-VIEW-002).
    pub fn load_rows_for_benchmark(&mut self, rows: Vec<FlowRow>) {
        self.rows = rows;
        self.row_index_by_id.clear();
        self.search_cache.rows.clear();
        self.hosts.reset();
        for (idx, row) in self.rows.iter().enumerate() {
            self.row_index_by_id.insert(row.id, idx);
            self.hosts.observe(None, row);
        }
        self.next_seq = self.rows.len() + 1;
        self.rebuild_visible();
    }

    fn upsert_row(&mut self, flow: &Flow) {
        let id = flow.id();
        self.plugin_tasks.columns.invalidate(id);
        self.search_cache.rows.remove(&id);
        if let Some(&idx) = self.row_index_by_id.get(&id) {
            let row = FlowRow::from_flow(self.rows[idx].index, flow);
            self.hosts.observe(Some(&self.rows[idx]), &row);
            self.rows[idx] = row;
        } else {
            let seq = self.next_seq;
            self.next_seq += 1;
            let row = FlowRow::from_flow(seq, flow);
            self.hosts.observe(None, &row);
            self.row_index_by_id.insert(id, self.rows.len());
            self.rows.push(row);
        }
    }

    /// Drops every row after the store was cleared.
    pub(super) fn forget_rows(&mut self) {
        self.plugin_tasks.columns.reset();
        // Unlike a refilter or reload, a full clear should release the capture's peak capacity.
        self.rows = Vec::new();
        self.row_index_by_id = HashMap::new();
        self.search_cache = Default::default();
        self.visible = Vec::new();
        self.hosts.reset();
        self.selection = FlowSelection::default();
        self.selected_flow = None;
        self.revealed_flow = None;
        self.scroll_to_flow = None;
        self.editing_selected = false;
        self.messages = Default::default();
        self.json_trees = Default::default();
        self.clear_pending_plugin_view(false);
        self.clear_pending_plugin_view(true);
        self.plugin_tasks.tab_view = None;
        self.refresh_selected_detail();
        self.diff_left = None;
        self.diff_result = None;
    }

    /// Clears the pinned diff baseline and leaves the Diff tab if it is active.
    pub fn clear_diff_baseline(&mut self) {
        self.diff_left = None;
        self.diff_result = None;
        if self.detail_tab == DetailTabId::Diff {
            self.detail_tab = DetailTabId::Overview;
        }
    }

    /// Whether any modal overlay, command palette or inline alias editor currently owns input.
    pub fn has_active_modal(&self) -> bool {
        self.show_onboarding
            || self.flow_review.is_some()
            || self.recording_editor.is_some()
            || self.group_editor.is_some()
            || self.sessions.visible
            || self.replay_queue.visible
            || self.capture.diagnostics.is_some()
            || self.plugin_tasks.show_jobs
            || self.plugin_tasks.palette.is_some()
            || self.sources.editing.is_some()
    }

    /// Whether a single-flow replay is currently in flight.
    pub fn replay_pending(&self) -> bool {
        !self.pending_replays.is_empty()
    }

    /// Drains finished single-flow replays, closing edit mode only on success and surfacing errors.
    pub fn poll_replay_tasks(&mut self) -> bool {
        if self.pending_replays.is_empty() {
            return false;
        }
        let mut changed = false;
        let pending = std::mem::take(&mut self.pending_replays);
        let mut still_running = Vec::with_capacity(pending.len());
        let mut outcomes = Vec::new();
        for mut rx in pending {
            match rx.try_recv() {
                Ok(outcome) => {
                    changed = true;
                    outcomes.push(outcome);
                }
                Err(oneshot::error::TryRecvError::Empty) => still_running.push(rx),
                Err(oneshot::error::TryRecvError::Closed) => {
                    changed = true;
                    self.notify_error(self.i18n.t("worker-stopped"));
                }
            }
        }
        self.pending_replays = still_running;
        for (id, result) in outcomes {
            match result {
                Ok(()) => {
                    if self.selected_flow == Some(id) {
                        self.editing_selected = false;
                    }
                }
                Err(error) => {
                    self.notify_error(self.i18n.t_text("replay-failed", &[("error", &error)]));
                }
            }
        }
        changed
    }

    /// Shows `id` in the detail panel (selecting only it unless it already is selected) and
    /// refreshes its decoded detail cache and edit draft.
    pub fn select_flow(&mut self, id: Option<FlowId>) {
        if self.selected_flow == id && self.detail_cache.flow_id == id {
            self.focus_match();
            return;
        }
        self.queue_draft(false);
        self.recovery.reset_selection();
        self.selected_flow = id;
        self.messages = Default::default();
        self.json_trees = Default::default();
        self.detail_matches = Default::default();
        if let Some(id) = id
            && !self.selection.contains(id)
        {
            self.selection.select_only(id);
        }
        self.editing_selected = false;
        // Immediately discard any previous flow's draft so a background large-body render can
        // never let edits from an earlier flow leak onto the newly selected flow.
        if self.draft.flow_id != id {
            self.draft = EditDraft::default();
        }
        if self.detail_tab == DetailTabId::WebSocket {
            let is_ws = id
                .and_then(|fid| self.runtime.get(fid))
                .is_some_and(|f| matches!(f.as_ref(), Flow::Http(h) if h.websocket.is_some()));
            if !is_ws {
                self.detail_tab = DetailTabId::Overview;
            }
        }
        self.refresh_selected_detail();
        self.refresh_diff();
    }

    pub(crate) fn reveal_flow(&mut self, id: FlowId) {
        // An imported or recently captured flow may not have reached the table yet.
        if !self.row_index_by_id.contains_key(&id)
            && let Some(flow) = self.runtime.get(id)
        {
            self.upsert_row(&flow);
        }
        self.detail_maximized = false;
        self.select_flow(Some(id));
        self.revealed_flow = Some(id);
        self.scroll_to_flow = Some(id);
        self.rebuild_visible();
    }

    /// Returns the full [`Flow`] snapshot for the currently selected flow.
    pub fn selected_flow_data(&self) -> Option<Arc<Flow>> {
        self.selected_flow.and_then(|id| self.runtime.get(id))
    }

    /// A paused list can still show or filter a request that arrived before the pause.
    pub(crate) fn listed_flow_visible(&self, id: FlowId) -> Option<bool> {
        self.row_index_by_id
            .get(&id)
            .map(|row| self.visible.contains(row))
    }

    /// Recomputes cached ContentView output and edit draft for the selected flow.
    pub fn refresh_selected_detail(&mut self) {
        let Some(flow) = self.selected_flow_data() else {
            self.detail_matches = Default::default();
            self.detail_jobs.cancel();
            self.detail_cache.flow_id = None;
            self.detail_cache.captured = Default::default();
            self.detail_cache.req_rendered = None;
            self.detail_cache.resp_rendered = None;
            self.draft = EditDraft::default();
            return;
        };
        let id = flow.id();
        if self.detail_cache.flow_id != Some(id) {
            self.show_request_headers = false;
            self.show_response_headers = false;
            self.detail_cache.captured = Default::default();
            self.detail_cache.req_rendered = None;
            self.detail_cache.resp_rendered = None;
            self.draft = EditDraft::default();
        }
        self.detail_cache.flow_id = Some(id);
        let Flow::Http(http) = flow.as_ref() else {
            self.set_matches(mitmora_runtime::SearchMatches::collect(
                &flow,
                &self.search_text,
                &[],
                &[],
            ));
            self.detail_jobs.cancel();
            self.detail_cache.captured = Default::default();
            self.detail_cache.req_rendered = None;
            self.detail_cache.resp_rendered = None;
            self.draft = EditDraft::default();
            return;
        };

        if crate::model::detail_jobs::is_large(http) {
            // Keep a rendering of this flow on screen until the new one arrives.
            let views = [
                self.builtin_view(
                    false,
                    http.request.headers.get_str("content-type"),
                    !http.request.body.is_empty(),
                ),
                http.response.as_ref().and_then(|resp| {
                    self.builtin_view(
                        true,
                        resp.headers.get_str("content-type"),
                        !resp.body.is_empty(),
                    )
                }),
            ];
            if self.start_detail_job(Arc::clone(&flow), views) {
                return;
            }
        }
        self.detail_jobs.cancel();
        let bodies = super::detail_jobs::inspect(&self.runtime, http);
        self.set_matches(mitmora_runtime::SearchMatches::collect(
            &flow,
            &self.search_text,
            &bodies[0].bytes,
            &bodies[1].bytes,
        ));
        self.apply_detail(http, bodies, [None, None]);
    }

    /// The built-in view that renders one side, or `None` when a plugin view takes it.
    fn builtin_view(
        &self,
        for_response: bool,
        content_type: Option<&str>,
        has_body: bool,
    ) -> Option<String> {
        let chosen = if for_response {
            &self.detail_cache.resp_view_id
        } else {
            &self.detail_cache.req_view_id
        };
        let plugin = chosen.starts_with(PLUGIN_VIEW_PREFIX)
            || (chosen == "auto"
                && has_body
                && self
                    .plugin_contributions
                    .auto_content_view(content_type)
                    .is_some());
        (!plugin).then(|| chosen.clone())
    }

    /// Fills the detail cache and the edit draft from decoded bodies. `rendered` holds
    /// renderings made in the background; a side without one is rendered now.
    pub(crate) fn apply_detail(
        &mut self,
        http: &mitmora_model::HttpFlow,
        bodies: [mitmora_runtime::InspectedBody; 2],
        rendered: [Option<crate::model::detail_jobs::Rendered>; 2],
    ) {
        let id = http.id;
        let req_bytes = &bodies[0].bytes;
        let resp_bytes = http.response.as_ref().map(|_| bodies[1].bytes.as_ref());
        let [req_rendered, resp_rendered] = rendered;
        for tree in &mut self.json_trees {
            tree.invalidate();
        }
        let req_ct = http.request.headers.get_str("content-type");
        let req_grpc = http.request.headers.get_str("grpc-encoding");
        match req_rendered {
            Some(done) => {
                self.detail_cache.req_rendered = done;
                self.clear_pending_plugin_view(false);
            }
            None => self.render_body(false, req_bytes, req_ct, req_grpc),
        }
        match (&http.response, resp_bytes) {
            (Some(resp), Some(bytes)) => match resp_rendered {
                Some(done) => {
                    self.detail_cache.resp_rendered = done;
                    self.clear_pending_plugin_view(true);
                }
                None => {
                    let ct = resp.headers.get_str("content-type");
                    let grpc = resp.headers.get_str("grpc-encoding");
                    self.render_body(true, bytes, ct, grpc);
                }
            },
            _ => {
                self.detail_cache.resp_rendered = None;
                self.clear_pending_plugin_view(true);
            }
        }
        if self.draft.flow_id != Some(id) || !(self.editing_selected || http.intercepted) {
            self.draft = EditDraft::from_http(http, &bodies);
            self.apply_recovered_draft();
        }
        self.detail_cache.captured = bodies.map(|body| body.bytes);
    }

    /// Renders a decoded body with the chosen view. A plugin view (chosen, or picked
    /// automatically for the content type) renders in the background; built-in views render
    /// here.
    fn render_body(
        &mut self,
        for_response: bool,
        bytes: &[u8],
        content_type: Option<&str>,
        grpc: Option<&str>,
    ) {
        let chosen = if for_response {
            &self.detail_cache.resp_view_id
        } else {
            &self.detail_cache.req_view_id
        };
        let plugin_view = if chosen.starts_with(PLUGIN_VIEW_PREFIX) {
            Some(chosen.clone())
        } else if chosen == "auto" && !bytes.is_empty() {
            self.plugin_contributions
                .auto_content_view(content_type)
                .map(|view| view.key.clone())
        } else {
            None
        };
        let rendered = match plugin_view {
            Some(key) => {
                let slot = if for_response {
                    &mut self.detail_cache.resp_rendered
                } else {
                    &mut self.detail_cache.req_rendered
                };
                if slot.as_ref().is_some_and(|(view, _)| *view != key) {
                    *slot = None;
                }
                let content_type = content_type.unwrap_or_default().to_owned();
                self.render_plugin_view(for_response, key, bytes.to_vec(), content_type);
                return;
            }
            None => {
                let rendered = self
                    .runtime
                    .render_content(Some(chosen), bytes, content_type, grpc)
                    .ok();
                self.clear_pending_plugin_view(for_response);
                rendered
            }
        };
        if for_response {
            self.detail_cache.resp_rendered = rendered;
        } else {
            self.detail_cache.req_rendered = rendered;
        }
    }

    /// Switches the content view for request or response body and re-renders.
    pub fn set_content_view(&mut self, for_response: bool, view_id: String) {
        if for_response {
            self.detail_cache.resp_view_id = view_id;
        } else {
            self.detail_cache.req_view_id = view_id;
        }
        self.refresh_selected_detail();
    }

    /// Executes a registered [`UiActionId`] (from toolbar, context menu or keyboard shortcut).
    pub fn dispatch_action(&mut self, action: UiActionId) {
        match action {
            UiActionId::ToggleIntercept => {
                let active = !self.runtime.is_intercept_active();
                self.runtime.set_intercept_active(active);
            }
            UiActionId::ResumeAll => {
                let n = self.runtime.resume_all();
                self.notify(
                    self.i18n
                        .t_with("intercept-resumed-all", &[("count", n as i64)]),
                );
            }
            UiActionId::ToggleRecording => {
                let mut options = self.runtime.recording_options();
                options.enabled = !options.enabled;
                if let Err(error) = self.runtime.configure_recording(options) {
                    self.notify_error(error.message);
                }
            }
            UiActionId::TogglePauseCapture => {
                self.capture_paused = !self.capture_paused;
                if !self.capture_paused {
                    self.reload_all_flows();
                }
            }
            UiActionId::ClearFlows => self.request_clear(),
            UiActionId::FocusSearch => {
                self.focus_search_requested = true;
            }
            UiActionId::ReplayFlow => {
                if let Some(id) = self.selected_flow {
                    let patch = if self.editing_selected && self.draft.flow_id == Some(id) {
                        match self
                            .draft
                            .patch_with_variables(false, &self.templates.variables)
                        {
                            Ok(p) => Some(p),
                            Err(err) => {
                                self.notify_error(err.localize(&self.i18n));
                                return;
                            }
                        }
                    } else {
                        None
                    };
                    let rt = Arc::clone(&self.runtime);
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        let (tx, rx) = oneshot::channel();
                        self.pending_replays.push(rx);
                        handle.spawn(async move {
                            let res = FlowService::replay(rt.as_ref(), id, patch)
                                .await
                                .map(|_| ())
                                .map_err(|err| {
                                    tracing::warn!(%id, error = %err, "flow replay failed");
                                    err.message
                                });
                            let _ = tx.send((id, res));
                        });
                    } else {
                        self.notify_error(self.i18n.t("worker-stopped"));
                    }
                }
            }
            UiActionId::DuplicateFlow => {
                if let Some(id) = self.selected_flow {
                    match self.runtime.duplicate(id) {
                        Ok(copy) => {
                            self.poll_events();
                            self.select_flow(Some(copy.id()));
                        }
                        Err(err) => self.notify_error(err.message),
                    }
                }
            }
            UiActionId::RevertFlow => {
                if let Some(id) = self.selected_flow {
                    if let Err(err) = self.runtime.revert(id) {
                        self.notify_error(err.message);
                    }
                    self.poll_events();
                }
            }
            UiActionId::DeleteFlow => {
                if !self.selection.is_empty() || self.selected_flow.is_some() {
                    self.delete_selected();
                }
            }
            UiActionId::PinForDiff => {
                if let Some(id) = self.selected_flow {
                    self.diff_left = Some(id);
                    self.detail_tab = DetailTabId::Diff;
                    self.refresh_diff();
                }
            }
            UiActionId::CopyAs(fmt) => {
                // One copy per request: discard any earlier export before starting a new one.
                self.last_exported = None;
                if let Some(id) = self.selected_flow {
                    match self.runtime.export_flow(id, fmt) {
                        Ok(text) => {
                            self.last_exported = Some(text);
                            self.notify(self.i18n.t("mcp-copied"));
                        }
                        Err(err) => {
                            self.notify_error(err.message);
                        }
                    }
                }
            }
            UiActionId::ToggleMcpPanel => {
                let showing_mcp = self.active_page == ActivePage::Settings
                    && self.settings_category == SettingsCategory::Mcp;
                if showing_mcp {
                    self.set_active_page(ActivePage::Flows);
                } else {
                    self.open_mcp_settings();
                }
            }
            UiActionId::ToggleSettingsPanel => {
                let next = if self.active_page == ActivePage::Settings {
                    ActivePage::Flows
                } else {
                    ActivePage::Settings
                };
                self.set_active_page(next);
            }
            UiActionId::CycleTheme => self.cycle_theme(),
            UiActionId::ToggleLocale => {
                self.i18n.cycle_language();
                self.refresh_plugin_contributions();
            }
        }
    }

    /// Checks the draft filter while it is typed, without applying it.
    pub fn check_intercept_filter(&mut self) {
        let draft = self.intercept_filter_text.trim();
        self.intercept_error = if draft.is_empty() {
            None
        } else {
            self.runtime
                .validate_filter(draft)
                .err()
                .map(|err| err.to_string())
        };
    }

    /// Applies the draft interception filter (the user submitted it). Like mitmproxy, setting
    /// a filter turns interception on; submitting the filter already in effect changes
    /// nothing, so it never turns interception back on by itself.
    pub fn apply_intercept_filter(&mut self) {
        if self.intercept_filter_text.trim() == self.intercept_filter_applied.trim() {
            return;
        }
        match self
            .runtime
            .set_intercept_filter(Some(&self.intercept_filter_text))
        {
            Ok(()) => {
                self.intercept_error = None;
                self.intercept_filter_applied = self.intercept_filter_text.clone();
            }
            Err(err) => self.intercept_error = Some(err.message),
        }
    }

    /// Resumes the currently selected intercepted flow using the current draft edits.
    pub fn resume_selected(&mut self, with_edits: bool) {
        let Some(id) = self.selected_flow else { return };
        let patch = if with_edits && self.draft.flow_id == Some(id) {
            let has_resp = self
                .selected_flow_data()
                .is_some_and(|f| matches!(f.as_ref(), Flow::Http(h) if h.response.is_some()));
            match self
                .draft
                .patch_with_variables(has_resp, &self.templates.variables)
            {
                Ok(patch) => Some(patch),
                Err(err) => {
                    self.notify_error(err.localize(&self.i18n));
                    return;
                }
            }
        } else {
            None
        };
        if let Err(err) = self.runtime.resume_flow(id, patch) {
            self.notify_error(err.message);
        }
        self.editing_selected = false;
        self.poll_events();
    }

    /// Kills the currently selected intercepted flow.
    pub fn kill_selected(&mut self) {
        if let Some(id) = self.selected_flow {
            self.runtime.kill_flow(id);
            self.editing_selected = false;
            self.poll_events();
        }
    }

    /// Saves marker and comment edits for the selected flow.
    pub fn save_mark_and_comment(&mut self) {
        let Some(id) = self.selected_flow else { return };
        if self.draft.flow_id != Some(id) {
            return;
        }
        if let Err(err) = self.runtime.set_mark(id, self.draft.mark.clone()) {
            self.notify_error(err.message);
        }
        if let Err(err) = self.runtime.set_comment(id, self.draft.comment.clone()) {
            self.notify_error(err.message);
        }
        self.poll_events();
    }

    /// One-click ignores a host whose client TLS handshake failed (FR-TLS-006).
    pub fn ignore_tls_failure(&mut self, host: &str, port: u16) {
        match self.runtime.add_ignore_host(host, port) {
            Ok(pattern) => {
                self.tls_failures = self.runtime.tls_failures();
                self.refresh_options();
                self.notify(
                    self.i18n
                        .t_text("tls-fail-ignored", &[("pattern", &pattern)]),
                );
            }
            Err(err) => {
                self.notify_error(err.message);
            }
        }
    }

    /// Dismisses a TLS failure banner without modifying `ignore_hosts`.
    pub fn dismiss_tls_failure(&mut self, host: &str, port: u16) {
        self.runtime.dismiss_tls_failure(host, port);
        self.tls_failures = self.runtime.tls_failures();
    }

    /// Failures not yet ignored or dismissed, newest first.
    pub fn active_tls_failures(&self) -> Vec<&TlsFailureRecord> {
        let mut active: Vec<_> = self.tls_failures.iter().filter(|r| !r.ignored).collect();
        active.sort_by(|a, b| b.timestamp.total_cmp(&a.timestamp));
        active
    }

    /// Dismisses every TLS failure banner at once, without modifying `ignore_hosts`.
    pub fn dismiss_all_tls_failures(&mut self) {
        for record in std::mem::take(&mut self.tls_failures) {
            if !record.ignored {
                self.runtime.dismiss_tls_failure(&record.host, record.port);
            }
        }
        self.tls_failures = self.runtime.tls_failures();
    }

    /// Updates a runtime option from the settings page.
    pub fn set_option_from_ui(&mut self, name: &str, values: Vec<String>) {
        match self.runtime.set_option(name, values, false) {
            Ok(_) => {
                self.refresh_options();
                self.option_edits.remove(name);
                // In effect now, but it would not survive a restart.
                if let Some(error) = self.runtime.settings_save_error() {
                    self.notify_error(error);
                }
            }
            Err(err) => {
                self.notify_error(err.message);
            }
        }
    }

    /// Starts or stops the embedded MCP server via the injected [`McpController`].
    pub fn toggle_mcp(&mut self) {
        self.refresh_mcp_availability();
        if !self.mcp_available {
            return;
        }
        if self.mcp_status.running {
            self.mcp_status = self.mcp.stop();
        } else {
            let Ok(port) = self.mcp_port_input.trim().parse::<u16>() else {
                self.notify_error(self.i18n.t("mcp-invalid-port"));
                return;
            };
            let mut status =
                self.mcp
                    .start(port, self.mcp_read_only_input, self.mcp_require_token_input);
            if let Some(raw) = &status.last_error {
                let lower = raw.to_ascii_lowercase();
                if lower.contains("address already in use")
                    || lower.contains("os error 98")
                    || lower.contains("os error 48")
                    || lower.contains("os error 10048")
                {
                    status.last_error = Some(
                        self.i18n
                            .t_with("mcp-port-in-use", &[("port", i64::from(port))]),
                    );
                }
            }
            self.mcp_status = status;
        }
    }

    pub(crate) fn refresh_mcp_availability(&mut self) {
        self.mcp_available = self.mcp.available();
        if !self.mcp_available && self.mcp_status.running {
            self.mcp_status = self.mcp.stop();
        }
        if !self.settings_category_available(self.settings_category) {
            self.set_settings_category(SettingsCategory::All);
        }
    }

    /// Refreshes the diff between `diff_left` and `selected_flow`.
    pub fn refresh_diff(&mut self) {
        self.diff_result = match (self.diff_left, self.selected_flow) {
            (Some(left), Some(right)) => self.runtime.diff_flows(left, right).ok(),
            _ => None,
        };
    }

    /// Number of currently paused (intercepted) flows.
    pub fn intercepted_count(&self) -> usize {
        self.runtime.intercepted_flows().len()
    }

    /// The address of the running regular or upstream proxy, the one HTTP clients and the
    /// system proxy use. WireGuard, SOCKS and other modes do not count.
    pub fn running_proxy_addr(&self) -> Option<std::net::SocketAddr> {
        self.modes
            .iter()
            .filter(|m| {
                m.state == mitmora_runtime::ModeState::Running && is_http_proxy_spec(&m.spec)
            })
            .find_map(|m| m.listen_addr)
    }

    /// Address clients can use instead of a wildcard bind address.
    pub fn client_proxy_addr(&self, addr: std::net::SocketAddr) -> String {
        if addr.ip().is_unspecified() {
            let ip = self
                .system
                .lan_addresses
                .first()
                .copied()
                .unwrap_or(std::net::Ipv4Addr::LOCALHOST);
            return format!("{ip}:{}", addr.port());
        }
        addr.to_string()
    }

    /// Primary proxy address string (e.g. `127.0.0.1:8080`): the running HTTP proxy, or else
    /// the configured listen address.
    pub fn primary_proxy_addr(&self) -> String {
        if let Some(addr) = self.running_proxy_addr() {
            return self.client_proxy_addr(addr);
        }
        let (host, port) = self
            .runtime
            .configured_http_address()
            .unwrap_or_else(|| ("127.0.0.1".into(), 8080));
        let configured = format!("{host}:{port}");
        configured
            .parse()
            .map_or(configured, |addr| self.client_proxy_addr(addr))
    }

    /// Switches top-level workspace page, refreshing backing snapshots as needed.
    pub fn set_active_page(&mut self, page: ActivePage) {
        if page != ActivePage::PluginTool {
            self.close_plugin_tool();
        }
        let reopening_about = self.active_page != page
            && page == ActivePage::Settings
            && self.settings_category == SettingsCategory::About;
        self.active_page = page;
        self.show_settings = page == ActivePage::Settings;
        match page {
            ActivePage::Settings => {
                self.refresh_options();
                self.modes = self.runtime.modes();
                self.mcp_status = self.mcp.status();
                self.refresh_system_state();
            }
            ActivePage::Capture => {
                self.modes = self.runtime.modes();
                self.refresh_system_state();
            }
            ActivePage::Plugins => self.refresh_plugins(),
            ActivePage::Flows | ActivePage::PluginTool => {}
        }
        if reopening_about {
            self.check_for_update();
        }
    }

    /// Selects a Settings category and starts an update check when entering About.
    pub fn set_settings_category(&mut self, category: SettingsCategory) {
        if !self.settings_category_available(category) {
            return;
        }
        let entering_about = self.settings_category != category
            && category == SettingsCategory::About
            && self.active_page == ActivePage::Settings;
        self.settings_category = category;
        if entering_about {
            self.check_for_update();
        }
    }

    pub(crate) fn settings_category_available(&self, category: SettingsCategory) -> bool {
        match category {
            SettingsCategory::Mcp => self.mcp_available,
            SettingsCategory::Interception => self
                .runtime
                .is_plugin_active(mitmora_runtime::INTERCEPT_PLUGIN_ID),
            SettingsCategory::Hosts => self
                .runtime
                .is_plugin_active(mitmora_runtime::RULES_PLUGIN_ID),
            _ => true,
        }
    }

    /// Opens Settings → About (from the status bar update notice).
    pub fn open_about_settings(&mut self) {
        self.settings_search.clear();
        self.set_settings_category(SettingsCategory::About);
        self.set_active_page(ActivePage::Settings);
    }

    /// Opens Settings → MCP server (no-op when MCP is unavailable).
    pub fn open_mcp_settings(&mut self) {
        if !self.mcp_available {
            return;
        }
        self.settings_search.clear();
        self.set_settings_category(SettingsCategory::Mcp);
        self.set_active_page(ActivePage::Settings);
    }

    /// Localized title for a runtime option name.
    pub fn option_title(&self, name: &str) -> String {
        let key = format!("opt-{name}-title");
        let translated = self.i18n.t(&key);
        if translated == key {
            name.to_owned()
        } else {
            translated
        }
    }

    /// Localized description for a runtime option name.
    pub fn option_description(&self, name: &str, fallback: &str) -> String {
        let key = format!("opt-{name}-desc");
        let translated = self.i18n.t(&key);
        if translated == key {
            fallback.to_owned()
        } else {
            translated
        }
    }
}

/// Whether a mode specification is the regular or upstream HTTP proxy.
fn is_http_proxy_spec(spec: &str) -> bool {
    let kind = spec.split(['@', ':']).next().unwrap_or("");
    matches!(kind, "regular" | "upstream")
}
