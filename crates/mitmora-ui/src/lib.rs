//! Native graphical user interface for Mitmora (layer L5, ADR-0009, ADR-0010).
//!
//! The only crate permitted to depend on `egui`/`eframe`/`egui_extras`. Talks to the backend
//! solely through `mitmora-runtime` service traits and organizes menus, toolbars, columns,
//! detail tabs, Fluent language packs and theme tokens through Mitmora's plugin extension
//! model.
//!
//! See `docs/ARCHITECTURE.md` for the layering rules this crate follows.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod app;
pub mod extensions;
pub mod i18n;
pub mod icon;
pub mod model;
pub mod theme;
mod views;

pub use app::{
    DesktopHost, Error, HostCommand, MitmoraApp, NoopDesktopHost, UpdateOutcome, UpdateStaged,
    run_desktop, run_desktop_with_host,
};
pub use extensions::{
    ActionEntry, DetailTabId, FlowColumnId, PluginUiExtension, UiActionId, UiExtensionRegistry,
};
pub use i18n::{I18n, LanguageInfo, Locale};
pub use icon::{app_icon, app_icon_sized};
pub use model::{
    APP_VERSION, AboutPage, ActivePage, AppViewModel, CaptureKind, CaptureState, CatalogAction,
    ClickModifiers, DEFAULT_WIREGUARD_PORT, DetailCache, EditDraft, FileDialogRequest, FlowRow,
    FlowScope, FlowSelection, HostList, HostSort, InstallPathKind, McpController, McpStatus,
    NoopMcpController, PLUGIN_VIEW_PREFIX, PendingInstall, PickedFiles, PluginActionItem,
    PluginContentView, PluginContributions, PluginDetailTab, PluginNotice, PluginPage, PluginTab,
    PluginTask, PluginTheme, PluginTool, ProcessGroup, ProcessPicker, ProcessTarget, QuickFilter,
    SettingsCategory, SortDirection, SystemNotice, SystemState, ThemeChoice, Toast, ToastLevel,
    Toasts, UpdateState, WireGuardBind,
};
pub use theme::{DesignTokens, ThemePreference, apply_theme};
pub use views::plugin_ui::render_ui_node;
