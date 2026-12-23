//! Window-independent view-model types for `mitmora-ui`.

pub mod about;
pub mod appearance;
pub mod capture;
pub mod clock;
pub mod detail_jobs;
pub mod draft;
pub mod files;
pub mod flow_row;
pub(crate) mod groups;
pub mod hosts;
pub(crate) mod images;
pub(crate) mod json_tree;
mod matches;
pub(crate) mod payload;
pub mod plugin_catalog;
pub mod plugin_ext;
pub mod plugins;
pub mod preferences;
pub mod process_picker;
pub mod recording;
pub mod recovery;
pub mod replay;
pub mod review;
pub mod rows;
pub mod rules;
pub mod search;
pub mod selection;
pub mod sessions;
pub mod state;
pub mod system;
pub mod templates;
pub mod toast;
pub mod view_rows;
pub(crate) mod websocket;
pub(crate) mod worker;

pub use about::{APP_VERSION, AboutPage, UpdateState};
pub use appearance::{KeymapChoice, PluginKeymap, PluginTheme, ThemeChoice};
pub use capture::{CaptureKind, CaptureState, DEFAULT_WIREGUARD_PORT, QrMatrix, WireGuardBind};
pub use clock::format_clock;
pub use files::{FileDialogRequest, FileTasks, FlowScope, PickedFiles};
pub use hosts::{HostList, HostSort, HostStats};
pub use plugin_catalog::CatalogAction;
pub(crate) use plugin_ext::job::JobStatus;
pub use plugin_ext::{
    ActionEffects, PLUGIN_VIEW_PREFIX, PluginActionItem, PluginCodeGenerator, PluginContentView,
    PluginContributions, PluginDetailTab, PluginExporter, PluginImporter, PluginTabView,
    PluginTasks, PluginTool,
};
pub use plugins::{
    InstallPathKind, PendingInstall, PluginNotice, PluginPage, PluginTab, PluginTask, reorder,
    validate_repository_url,
};
pub use preferences::UiPreferences;
pub use process_picker::{ProcessGroup, ProcessPicker, ProcessTarget};
pub use rows::FlowRows;
pub use selection::{ClickModifiers, FlowSelection};

pub use draft::{DetailCache, EditDraft};
pub use flow_row::{FlowRow, QuickFilter, SortDirection, format_duration, format_size};
pub use state::{
    ActivePage, AppViewModel, McpController, McpStatus, NoopMcpController, SettingsCategory,
};
pub use system::{SystemNotice, SystemState};
pub use toast::{Toast, ToastLevel, Toasts};
pub use view_rows::RenderedBody;
