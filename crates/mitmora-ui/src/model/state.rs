//! Pure Rust application view-model (zero `egui` dependency, fully unit-testable).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use mitmora_model::{Flow, FlowId, Headers};
use mitmora_runtime::{
    BusEvent, ContentViewInfo, ContentViewOutput, EventService, FilterParseError, FlowDiff,
    FlowPatch, FlowService, MessagePatch, ModeService, ModeStatus, OptionMeta, OptionService,
    PluginService, PluginSummary, Runtime, SystemService, TlsFailureRecord,
};
use tokio::sync::broadcast;

use crate::extensions::{DetailTabId, FlowColumnId, UiActionId, UiExtensionRegistry};
use crate::i18n::{I18n, Locale};
use crate::model::appearance::PluginTheme;
use crate::model::capture::CaptureState;
use crate::model::files::FileTasks;
use crate::model::flow_row::{FlowRow, QuickFilter, SortDirection};
use crate::model::hosts::HostList;
use crate::model::plugin_ext::{PLUGIN_VIEW_PREFIX, PluginContributions, PluginTasks};
use crate::model::plugins::PluginPage;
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

/// Editable draft for an intercepted or stored HTTP flow (FR-ACT-001/002).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EditDraft {
    /// Flow id this draft belongs to.
    pub flow_id: Option<FlowId>,
    /// HTTP method.
    pub method: String,
    /// Full request URL.
    pub url: String,
    /// Request headers (`Name: Value` per line).
    pub req_headers: String,
    /// Request body text.
    pub req_body: String,
    /// Response status code text.
    pub status_code: String,
    /// Response headers (`Name: Value` per line).
    pub resp_headers: String,
    /// Response body text.
    pub resp_body: String,
    /// Marker text.
    pub mark: String,
    /// Comment text.
    pub comment: String,
    /// The values the draft was created from. Only fields that differ from it are sent, so an
    /// untouched body keeps its original raw (possibly compressed or binary) bytes.
    pub baseline: Option<Box<EditDraft>>,
}

impl EditDraft {
    /// Creates a draft whose baseline is its own initial content.
    pub fn with_baseline(mut self) -> Self {
        self.baseline = None;
        self.baseline = Some(Box::new(self.clone()));
        self
    }

    /// Converts this draft into a [`FlowPatch`] for resume, edit or edit-and-replay. Without a
    /// baseline every field counts as edited.
    pub fn to_patch(&self, include_response: bool) -> FlowPatch {
        let base = self.baseline.as_deref();
        let changed = |pick: fn(&EditDraft) -> &String| base.is_none_or(|b| pick(b) != pick(self));
        let trimmed = |text: &str| (!text.trim().is_empty()).then(|| text.trim().to_owned());
        let request = MessagePatch {
            method: changed(|d| &d.method)
                .then(|| trimmed(&self.method))
                .flatten(),
            url: changed(|d| &d.url).then(|| trimmed(&self.url)).flatten(),
            headers: changed(|d| &d.req_headers).then(|| parse_headers_text(&self.req_headers)),
            decoded_body: changed(|d| &d.req_body).then(|| self.req_body.as_bytes().to_vec()),
            ..Default::default()
        };
        let response = include_response.then(|| MessagePatch {
            status_code: changed(|d| &d.status_code)
                .then(|| self.status_code.trim().parse::<u16>().ok())
                .flatten(),
            headers: changed(|d| &d.resp_headers).then(|| parse_headers_text(&self.resp_headers)),
            decoded_body: changed(|d| &d.resp_body).then(|| self.resp_body.as_bytes().to_vec()),
            ..Default::default()
        });
        let keep = |patch: MessagePatch| (patch != MessagePatch::default()).then_some(patch);
        FlowPatch {
            request: keep(request),
            response: response.and_then(keep),
            marked: changed(|d| &d.mark).then(|| self.mark.clone()),
            comment: changed(|d| &d.comment).then(|| self.comment.clone()),
        }
    }
}

/// Cached decoded & rendered detail for the currently selected flow.
#[derive(Debug, Default, Clone)]
pub struct DetailCache {
    /// Flow id that produced this cache.
    pub flow_id: Option<FlowId>,
    /// Selected content view id (`"auto"` or explicit id) for request body.
    pub req_view_id: String,
    /// Chosen content view id and rendered lines for request body.
    pub req_rendered: Option<(String, ContentViewOutput)>,
    /// Selected content view id (`"auto"` or explicit id) for response body.
    pub resp_view_id: String,
    /// Chosen content view id and rendered lines for response body.
    pub resp_rendered: Option<(String, ContentViewOutput)>,
}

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
    runtime: Arc<Runtime>,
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
    row_index_by_id: HashMap<FlowId, usize>,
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
    /// Full-text search input (FR-VIEW-007).
    pub search_text: String,
    /// Column visibility flags (FR-VIEW-001).
    pub visible_columns: HashSet<FlowColumnId>,
    /// Active sort column and direction (FR-VIEW-001).
    pub sort_column: FlowColumnId,
    /// Sort direction.
    pub sort_direction: SortDirection,

    /// Flow shown in the detail panel (the most recently clicked selected row).
    pub selected_flow: Option<FlowId>,
    /// A flow opened from a plugin result, temporarily visible through filters.
    revealed_flow: Option<FlowId>,
    pub(crate) scroll_to_flow: Option<FlowId>,
    /// Rows selected for bulk actions such as HAR export.
    pub selection: FlowSelection,
    /// Host sidebar counts and host filter.
    pub hosts: HostList,
    /// HAR export/import dialogs and background work.
    pub files: FileTasks,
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
    /// Cached runtime options metadata.
    pub options: Vec<OptionMeta>,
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
            search_text: String::new(),
            visible_columns: FlowColumnId::DEFAULT.iter().copied().collect(),
            sort_column: FlowColumnId::Index,
            sort_direction: SortDirection::Asc,
            selected_flow: None,
            revealed_flow: None,
            scroll_to_flow: None,
            selection: FlowSelection::default(),
            hosts: HostList::default(),
            files: FileTasks::default(),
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
            editing_selected: false,
            intercept_filter_applied: intercept_filter_text.clone(),
            intercept_filter_text,
            intercept_error: None,
            diff_left: None,
            diff_result: None,
            show_settings: false,
            settings_search: String::new(),
            options,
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
                            // Rebuilt once after the batch, so deleting many flows stays O(n).
                            needs_reload |= self.row_index_by_id.contains_key(&id);
                        }
                        BusEvent::FlowsCleared => {
                            self.forget_rows();
                            self.detail_cache.flow_id = None;
                            self.diff_result = None;
                        }
                        BusEvent::OptionChanged { .. } => {
                            self.options = self.runtime.list_options();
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
                    self.options = self.runtime.list_options();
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
            if self.capture_paused {
                self.reload_listed_flows();
            } else {
                self.reload_all_flows();
            }
        } else if needs_refilter {
            self.rebuild_visible();
        }
        if plugins_changed {
            self.refresh_plugins();
        }
        if selected_changed {
            self.plugin_tasks.live_tab_dirty = true;
            self.refresh_selected_detail();
        }
        changed | self.poll_plugin_tasks()
    }

    /// Replaces the local row table from the store's full snapshot list.
    pub fn reload_all_flows(&mut self) {
        self.plugin_tasks.columns.reset();
        self.rows.clear();
        self.row_index_by_id.clear();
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
    fn forget_rows(&mut self) {
        self.plugin_tasks.columns.reset();
        self.rows.clear();
        self.row_index_by_id.clear();
        self.visible.clear();
        self.hosts.reset();
        self.selection.clear();
        self.selected_flow = None;
    }

    /// Updates the search box. Text starting with `~`, `!` or `(` is a mitmproxy filter
    /// expression (FR-VIEW-005); anything else searches URLs, headers and bodies (FR-VIEW-007).
    pub fn set_query(&mut self, text: String) {
        self.revealed_flow = None;
        let expression = is_filter_expression(&text);
        self.query_text = text.clone();
        self.search_text = if expression {
            String::new()
        } else {
            text.clone()
        };
        self.filter_text = if expression { text } else { String::new() };
        self.filter_error = self.runtime.validate_filter(&self.filter_text).err();
        self.rebuild_visible();
    }

    /// Whether the search box currently holds a filter expression.
    pub fn query_is_expression(&self) -> bool {
        is_filter_expression(&self.query_text)
    }

    /// Updates the mitmproxy filter expression, validating syntax and rebuilding visible rows.
    pub fn set_filter_text(&mut self, expr: String) {
        self.filter_text = expr;
        self.filter_error = self.runtime.validate_filter(&self.filter_text).err();
        self.rebuild_visible();
    }

    /// Sets the quick filter pill and rebuilds visible rows.
    pub fn set_quick_filter(&mut self, quick: QuickFilter) {
        if self.quick_filter != quick {
            self.revealed_flow = None;
            self.quick_filter = quick;
            self.rebuild_visible();
        }
    }

    /// Updates the full-text search query and rebuilds visible rows.
    pub fn set_search_text(&mut self, query: String) {
        self.search_text = query;
        self.rebuild_visible();
    }

    /// Toggles sorting on `column` and re-sorts visible rows.
    pub fn toggle_sort(&mut self, column: FlowColumnId) {
        if self.sort_column == column {
            self.sort_direction = self.sort_direction.flip();
        } else {
            self.sort_column = column;
            self.sort_direction = SortDirection::Asc;
        }
        self.sort_visible();
    }

    /// Recomputes `self.visible` using quick filter, mitmproxy filter expression, search and sort.
    pub fn rebuild_visible(&mut self) {
        let filter_expr = self.filter_text.trim();
        let filter_match_set: Option<HashSet<FlowId>> =
            if !filter_expr.is_empty() && self.filter_error.is_none() {
                self.runtime
                    .list(Some(filter_expr), 0, usize::MAX)
                    .ok()
                    .map(|flows| flows.into_iter().map(|f| f.id()).collect())
            } else {
                None
            };

        let search_trimmed = self.search_text.trim().to_ascii_lowercase();
        let store_search_set: Option<HashSet<FlowId>> =
            if !search_trimmed.is_empty() && !self.runtime.all_flows().is_empty() {
                Some(
                    self.runtime
                        .search(&search_trimmed, self.rows.len().max(1000))
                        .into_iter()
                        .collect(),
                )
            } else {
                None
            };

        self.visible.clear();
        self.visible.reserve(self.rows.len());
        for (idx, row) in self.rows.iter().enumerate() {
            if Some(row.id) == self.revealed_flow && self.selected_flow == Some(row.id) {
                self.visible.push(idx);
                continue;
            }
            if !row.matches_quick(self.quick_filter) || !self.hosts.accepts(&row.host) {
                continue;
            }
            if let Some(set) = &filter_match_set
                && !set.contains(&row.id)
            {
                continue;
            }
            if !search_trimmed.is_empty() {
                let in_row = row.search_haystack.contains(&search_trimmed);
                let in_store = store_search_set
                    .as_ref()
                    .is_some_and(|set| set.contains(&row.id));
                if !in_row && !in_store {
                    continue;
                }
            }
            self.visible.push(idx);
        }
        self.plugin_tasks
            .columns
            .apply_filter(&self.rows, &mut self.visible);
        if let Some(id) = self.revealed_flow
            && self.selected_flow == Some(id)
            && let Some(&index) = self.row_index_by_id.get(&id)
            && !self.visible.contains(&index)
        {
            self.visible.push(index);
        }
        self.retain_visible_selection();
        self.sort_visible();
    }

    fn sort_visible(&mut self) {
        let col = self.sort_column;
        let dir = self.sort_direction;
        let rows = &self.rows;
        self.visible.sort_by(|&a, &b| {
            let ra = &rows[a];
            let rb = &rows[b];
            let ord = match col {
                FlowColumnId::Index => ra.index.cmp(&rb.index),
                FlowColumnId::Method => ra.method.cmp(&rb.method),
                FlowColumnId::Url => (&ra.host, &ra.path).cmp(&(&rb.host, &rb.path)),
                FlowColumnId::Status => ra.status.cmp(&rb.status),
                FlowColumnId::ContentType => ra.content_type.cmp(&rb.content_type),
                FlowColumnId::Size => ra.size.cmp(&rb.size),
                FlowColumnId::Duration => ra.duration_ms.cmp(&rb.duration_ms),
                FlowColumnId::Time => ra.timestamp_created.total_cmp(&rb.timestamp_created),
            };
            match dir {
                SortDirection::Asc => ord,
                SortDirection::Desc => ord.reverse(),
            }
        });
    }

    /// Shows `id` in the detail panel (selecting only it unless it already is selected) and
    /// refreshes its decoded detail cache and edit draft.
    pub fn select_flow(&mut self, id: Option<FlowId>) {
        if self.selected_flow == id && self.detail_cache.flow_id == id {
            return;
        }
        self.selected_flow = id;
        if let Some(id) = id
            && !self.selection.contains(id)
        {
            self.selection.select_only(id);
        }
        self.editing_selected = false;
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

    /// Recomputes cached ContentView output and edit draft for the selected flow.
    pub fn refresh_selected_detail(&mut self) {
        let Some(id) = self.selected_flow else {
            self.detail_cache.flow_id = None;
            self.detail_cache.req_rendered = None;
            self.detail_cache.resp_rendered = None;
            return;
        };
        let Some(flow) = self.runtime.get(id) else {
            return;
        };
        if self.detail_cache.flow_id != Some(id) {
            self.show_request_headers = false;
            self.show_response_headers = false;
            self.detail_cache.req_rendered = None;
            self.detail_cache.resp_rendered = None;
        }
        self.detail_cache.flow_id = Some(id);
        let Flow::Http(http) = flow.as_ref() else {
            self.detail_cache.req_rendered = None;
            self.detail_cache.resp_rendered = None;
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
        let req_bytes = self
            .runtime
            .decode_body(&http.request.headers, &http.request.body)
            .unwrap_or_default();
        let resp_bytes = http.response.as_ref().map(|resp| {
            self.runtime
                .decode_body(&resp.headers, &resp.body)
                .unwrap_or_default()
        });
        self.apply_detail(http, &req_bytes, resp_bytes.as_deref(), [None, None]);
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
        req_bytes: &[u8],
        resp_bytes: Option<&[u8]>,
        rendered: [Option<crate::model::detail_jobs::Rendered>; 2],
    ) {
        let id = http.id;
        let [req_rendered, resp_rendered] = rendered;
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
        let resp_bytes = resp_bytes.unwrap_or_default();

        if self.draft.flow_id != Some(id) || !(self.editing_selected || http.intercepted) {
            self.draft = EditDraft {
                flow_id: Some(id),
                method: http.request.method_str().into_owned(),
                url: http.request.pretty_url(),
                req_headers: format_headers_text(&http.request.headers),
                req_body: String::from_utf8_lossy(req_bytes).into_owned(),
                status_code: http
                    .response
                    .as_ref()
                    .map(|r| r.status_code.to_string())
                    .unwrap_or_default(),
                resp_headers: http
                    .response
                    .as_ref()
                    .map(|r| format_headers_text(&r.headers))
                    .unwrap_or_default(),
                resp_body: String::from_utf8_lossy(resp_bytes).into_owned(),
                mark: http.marked.clone(),
                comment: http.comment.clone(),
                baseline: None,
            }
            .with_baseline();
        }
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
            UiActionId::TogglePauseCapture => {
                self.capture_paused = !self.capture_paused;
            }
            UiActionId::ClearFlows => {
                self.runtime.clear();
                self.forget_rows();
            }
            UiActionId::FocusSearch => {
                self.focus_search_requested = true;
            }
            UiActionId::ReplayFlow => {
                if let Some(id) = self.selected_flow {
                    let rt = Arc::clone(&self.runtime);
                    let patch = self.editing_selected.then(|| self.draft.to_patch(false));
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        handle.spawn(async move {
                            let _ = FlowService::replay(rt.as_ref(), id, patch).await;
                        });
                    }
                    self.editing_selected = false;
                }
            }
            UiActionId::DuplicateFlow => {
                if let Some(id) = self.selected_flow
                    && let Ok(copy) = self.runtime.duplicate(id)
                {
                    self.poll_events();
                    self.select_flow(Some(copy.id()));
                }
            }
            UiActionId::RevertFlow => {
                if let Some(id) = self.selected_flow {
                    let _ = self.runtime.revert(id);
                    self.poll_events();
                }
            }
            UiActionId::DeleteFlow => {
                if let Some(id) = self.selected_flow {
                    self.runtime.delete(id);
                    self.poll_events();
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
            UiActionId::ToggleLocale => self.i18n.cycle_language(),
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
        let patch = if with_edits {
            let has_resp = self
                .selected_flow_data()
                .is_some_and(|f| matches!(f.as_ref(), Flow::Http(h) if h.response.is_some()));
            Some(self.draft.to_patch(has_resp))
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
        let _ = self.runtime.set_mark(id, self.draft.mark.clone());
        let _ = self.runtime.set_comment(id, self.draft.comment.clone());
        self.poll_events();
    }

    /// One-click ignores a host whose client TLS handshake failed (FR-TLS-006).
    pub fn ignore_tls_failure(&mut self, host: &str, port: u16) {
        match self.runtime.add_ignore_host(host, port) {
            Ok(pattern) => {
                self.tls_failures = self.runtime.tls_failures();
                self.options = self.runtime.list_options();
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
                self.options = self.runtime.list_options();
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

    /// Primary proxy address string (e.g. `127.0.0.1:8080`): the running HTTP proxy, or else
    /// the configured listen address.
    pub fn primary_proxy_addr(&self) -> String {
        if let Some(addr) = self.running_proxy_addr() {
            return addr.to_string();
        }
        let option = |name: &str| {
            self.options
                .iter()
                .find(|o| o.name == name)
                .map(|o| o.value.display_text())
        };
        let host = option("listen_host").filter(|h| !h.is_empty());
        let port = option("listen_port").filter(|p| !p.is_empty());
        format!(
            "{}:{}",
            host.as_deref().unwrap_or("127.0.0.1"),
            port.as_deref().unwrap_or("8080")
        )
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
                self.options = self.runtime.list_options();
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

    /// Opens the Settings page on the MCP server category (e.g. from the status bar).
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

pub(crate) fn format_headers_text(headers: &Headers) -> String {
    headers
        .iter()
        .map(|(k, v)| {
            format!(
                "{}: {}",
                String::from_utf8_lossy(k),
                String::from_utf8_lossy(v)
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_headers_text(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            let k = k.trim();
            if k.is_empty() {
                return None;
            }
            Some((k.to_owned(), v.trim().to_owned()))
        })
        .collect()
}

/// Whether a mode specification is the regular or upstream HTTP proxy.
fn is_http_proxy_spec(spec: &str) -> bool {
    let kind = spec.split(['@', ':']).next().unwrap_or("");
    matches!(kind, "regular" | "upstream")
}

/// Whether search box text is a filter expression rather than plain search text.
fn is_filter_expression(text: &str) -> bool {
    text.trim_start().starts_with(['~', '!', '('])
}
