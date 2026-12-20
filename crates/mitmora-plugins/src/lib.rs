//! Plugin host for Mitmora (layer L3).
//!
//! Registry of built-in (Rust), resource and script (JavaScript) plugins, dependency resolution,
//! extension point registry, message bus, `match`-filtered flow hook dispatch wrapped as a
//! `mitmora-proxy` addon, the sandboxed QuickJS runtime and `.mitmora-plugin` package handling
//! (ADR-0010).
//!
//! See `docs/ARCHITECTURE.md` for the layering rules this crate follows.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod body;
mod builtin;
mod bus;
mod dispatch;
mod flows;
mod host;
mod lifecycle;
mod package;
mod resolve;
mod resources;
mod script;
mod script_flow;
mod storage;
mod util;
mod watch;

pub use body::{MAX_SCRIPT_BODY_BYTES, ScriptBody};
pub use builtin::{AddonHandler, BuiltinPlugin, EncodingDecoder, FlowHookHandler};
pub use bus::{BusEvent, MessageBus, pump_events};
pub use dispatch::FlowHookAddon;
pub use flows::{FlowBodies, MAX_EXPORTED_FLOWS, MAX_LISTED_FLOWS, PluginFlowSource};
pub use host::{
    ImportedFlowSpec, LoadedRule, MAX_EXPORT_BYTES, MAX_IMPORTED_FLOWS, NOT_YET_CONSUMED_POINTS,
    Plugin, PluginExportData, PluginHost, PluginHostBuilder, Rejected,
};
pub use lifecycle::PluginActivation;
pub use package::{
    InstallPreview, InstallTrust, InstalledPlugin, PackageError, inspect_archive,
    install_from_archive, install_from_dir, pack_plugin, uninstall_plugin,
};
pub use resolve::{LoadFailure, PluginStatus};
pub use resources::{
    LoadedKeymap, LoadedLocale, LoadedTheme, MAX_ASSET_BYTES, read_plugin_bytes, read_plugin_text,
    resolve_plugin_path,
};
pub use script::{
    DEFAULT_CALL_TIMEOUT, DEFAULT_MAX_CONSECUTIVE_FAILURES, DEFAULT_MEMORY_LIMIT_BYTES,
    DEFAULT_STACK_LIMIT_BYTES, DEFAULT_TASK_TIMEOUT, PluginFetchRequest, PluginFetchResponse,
    PluginFetcher, ScriptError, ScriptHostCallbacks, ScriptLimits, ScriptRuntime, UserFetchCheck,
    current_script_remaining_ms, is_in_flow_hook, is_on_script_thread,
};
pub use storage::{PluginKvStore, PluginLogBuffer, PluginLogEntry, PluginLogLevel};
pub use util::MAX_CODEC_BYTES;
pub use watch::{DirFingerprint, spawn_dev_watcher};
