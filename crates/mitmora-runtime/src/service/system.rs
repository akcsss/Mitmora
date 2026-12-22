//! System, event and plugin services (`SystemService`, `EventService`, `PluginService`).

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use mitmora_platform::{CertTrustStatus, FontFile};
use mitmora_plugin_api::{
    ExtensionPointName, HostPattern, PermissionDelta, Permissions, PluginId, PluginKind,
    PluginUpdate, RawExtension,
};
use mitmora_plugins::{
    BusEvent, InstallPreview, LoadedKeymap, LoadedLocale, LoadedTheme, PluginLogEntry, PluginStatus,
};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::plugins::catalog::{DownloadedArchive, PluginCatalog};
use crate::service::ServiceError;

/// Record of a client TLS handshake failure shown by the UI for one-click ignore (FR-TLS-006).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TlsFailureRecord {
    /// Source IP of the client. Older records did not include a source.
    #[serde(default)]
    pub source: Option<std::net::IpAddr>,
    /// Target destination host.
    pub host: String,
    /// Target destination port.
    pub port: u16,
    /// Client SNI, if offered.
    pub sni: Option<String>,
    /// Failure description.
    pub error: String,
    /// Unix timestamp in seconds.
    pub timestamp: f64,
    /// Whether the user has already ignored or dismissed this host.
    pub ignored: bool,
}

/// Summary of a plugin known to the host.
#[derive(Debug, Clone)]
pub struct PluginSummary {
    /// Plugin identifier.
    pub id: PluginId,
    /// Human-readable display name.
    pub name: String,
    /// Semantic version string.
    pub version: String,
    /// Description from `plugin.json`.
    pub description: String,
    /// Implementation kind (`Bundled`, `Script` or `Resource`).
    pub kind: PluginKind,
    /// Whether compiled into Mitmora (cannot be uninstalled, only disabled).
    pub bundled: bool,
    /// Whether currently enabled.
    pub enabled: bool,
    /// Whether a script plugin was automatically disabled after consecutive runtime errors.
    pub auto_disabled: bool,
    /// Whether this plugin currently contributes to the host, including dependency state.
    pub active: bool,
    /// Permissions declared by the plugin (empty for bundled/resource plugins).
    pub permissions: Permissions,
    /// On-disk directory for external plugins.
    pub root_dir: Option<PathBuf>,
    /// Current load status.
    pub status: PluginStatus,
    /// Non-fatal warnings recorded during load.
    pub warnings: Vec<String>,
}

impl PluginSummary {
    /// Whether the plugin is loaded and enabled.
    pub fn is_active(&self) -> bool {
        self.active
    }
}

/// Live status of the operating system proxy integration (FR-SYS-001/002, FR-MODE-004).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemProxyStatus {
    /// Whether this platform backend supports reading/changing system proxy settings.
    pub supported: bool,
    /// Whether the OS system proxy is currently enabled.
    pub enabled: bool,
    /// Whether Mitmora enabled the system proxy and holds an active recovery record.
    pub owned_by_mitmora: bool,
    /// Active OS proxy server string (e.g. `127.0.0.1:8080`).
    pub server: Option<String>,
    /// Pre-existing upstream proxy detected before Mitmora enabled its system proxy.
    pub detected_upstream: Option<String>,
}

/// System-level capabilities (certificates, fonts, recent TLS failures, system proxy, LAN info).
pub trait SystemService: Send + Sync {
    /// Desktop UI preferences saved in `settings.json` (`null` until first saved).
    fn ui_preferences(&self) -> serde_json::Value;

    /// Replaces the saved desktop UI preferences.
    /// Fails, keeping the preferences in effect, when they cannot be written to disk.
    fn set_ui_preferences(&self, preferences: serde_json::Value) -> Result<(), ServiceError>;

    /// Keeps a copy of the settings file before preferences that could not be read are lost
    /// with the next save. Returns where it is, if there is a settings file.
    fn keep_settings_copy(&self) -> Option<PathBuf>;

    /// Why the settings file is behind the settings in effect (a failed save), if it is.
    fn settings_save_error(&self) -> Option<String>;

    /// PEM-encoded CA certificate for client installation.
    fn ca_certificate_pem(&self) -> String;

    /// DER-encoded CA certificate bytes.
    fn ca_certificate_der(&self) -> Vec<u8>;

    /// PKCS#12 CA certificate bundle bytes (`mitmproxy-ca-cert.p12`, empty password).
    fn ca_certificate_p12(&self) -> Result<Vec<u8>, ServiceError>;

    /// Directory containing persisted CA files, if any.
    fn ca_dir(&self) -> Option<PathBuf>;

    /// Whether changes to certificate trust affect all users.
    fn cert_trust_is_system_wide(&self) -> bool;

    /// Whether the CA certificate is trusted by the platform certificate store.
    fn cert_trust_status(&self) -> CertTrustStatus;

    /// Installs the Mitmora CA into the platform trust store (system-wide on Linux).
    fn install_ca_cert(&self) -> Result<(), ServiceError>;

    /// Removes the Mitmora CA from the platform trust store (system-wide on Linux).
    fn uninstall_ca_cert(&self) -> Result<bool, ServiceError>;

    /// Current OS system proxy status.
    fn system_proxy_status(&self) -> SystemProxyStatus;

    /// Enables the OS system proxy pointing to Mitmora's primary listener (saving recovery state
    /// first) and detects any pre-existing upstream proxy.
    fn enable_system_proxy(&self) -> Result<SystemProxyStatus, ServiceError>;

    /// Restores the OS system proxy to its prior state and clears the recovery record.
    fn disable_system_proxy(&self) -> Result<bool, ServiceError>;

    /// Discovered local LAN IPv4 addresses for mobile/device proxy setup.
    fn lan_ipv4_addresses(&self) -> Vec<Ipv4Addr>;

    /// Whether the current process runs with elevated/administrator privileges.
    fn is_elevated(&self) -> bool;

    /// Directory holding Mitmora's data (CA, `wireguard.conf`, plugins); `None` when ephemeral.
    fn data_dir(&self) -> Option<PathBuf>;

    /// Whether first-run onboarding should be presented to the user (FR-UI-005).
    fn needs_onboarding(&self) -> bool;

    /// Marks first-run onboarding as completed so it will not reappear automatically.
    fn complete_onboarding(&self);

    /// Discovered CJK system fonts (from `mitmora-platform`), best first.
    fn cjk_fonts(&self) -> Vec<FontFile>;

    /// Recent client TLS handshake failures (newest last, capped).
    fn tls_failures(&self) -> Vec<TlsFailureRecord>;

    /// Dismisses a TLS failure notification without adding an ignore rule.
    fn dismiss_tls_failure(&self, host: &str, port: u16);

    /// Onboarding download URL (e.g. `http://c.mitmora.com/`).
    fn onboarding_url(&self) -> String;
}

/// Event subscription service backed by the plugin message bus.
pub trait EventService: Send + Sync {
    /// Subscribes to all runtime events (flow changes, option changes, TLS failures, logs).
    fn subscribe(&self) -> broadcast::Receiver<BusEvent>;

    /// Publishes an event onto the bus (e.g. UI or MCP notifications).
    fn publish(&self, event: BusEvent);
}

/// Full plugin inspection, resource query and dynamic lifecycle management (ADR-0010, FR-PLUG-*).
pub trait PluginService: Send + Sync {
    /// Lists every plugin known to the host.
    fn plugins(&self) -> Vec<PluginSummary>;

    /// Returns all active raw extensions registered for `point` in dependency load order.
    fn extensions(&self, point: &str) -> Result<Vec<(PluginId, RawExtension)>, ServiceError>;

    /// Returns all active extensions for a validated [`ExtensionPointName`].
    fn extensions_by_name(&self, point: &ExtensionPointName) -> Vec<(PluginId, RawExtension)>;

    /// Actions declared by loaded plugins (FR-PLUG-005), in load order.
    fn plugin_actions(&self) -> Vec<(PluginId, mitmora_plugin_api::Action)>;

    /// Loaded external Fluent locale packs (`mitmora.locale`).
    fn plugin_locales(&self) -> Vec<LoadedLocale>;

    /// Loaded external theme token packs (`mitmora.theme`).
    fn plugin_themes(&self) -> Vec<LoadedTheme>;

    /// Loaded external keymap schemes (`mitmora.keymap`).
    fn plugin_keymaps(&self) -> Vec<LoadedKeymap>;

    /// Recorded runtime logs for a plugin.
    fn plugin_logs(&self, id: &PluginId) -> Vec<PluginLogEntry>;

    /// Clears recorded runtime logs for a plugin.
    fn clear_plugin_logs(&self, id: &PluginId);

    /// Enables or disables a plugin dynamically without restarting the proxy.
    fn set_plugin_enabled(&self, id: &PluginId, enabled: bool) -> Result<(), ServiceError>;

    /// Sets preferred plugin load order (dependencies still always load before dependents).
    fn set_plugin_order(&self, order: Vec<PluginId>);

    /// Inspects a `.mitmora-plugin` archive before installation (permissions, filters, deps).
    fn inspect_plugin_archive(&self, path: &Path) -> Result<InstallPreview, ServiceError>;

    /// Privilege increases introduced by `preview` relative to an already-installed version of
    /// the same plugin (empty for fresh installs or non-escalating upgrades).
    fn permission_deltas_for_install(&self, preview: &InstallPreview) -> Vec<PermissionDelta>;

    /// User-granted extra outbound fetch hosts for a plugin declaring `fetchUserHosts: true`.
    fn plugin_fetch_hosts(&self, id: &PluginId) -> Vec<HostPattern>;

    /// Replaces user-granted extra outbound fetch hosts for `id` (desktop-only; never exposed to MCP).
    fn set_plugin_fetch_hosts(
        &self,
        id: &PluginId,
        hosts: Vec<HostPattern>,
    ) -> Result<(), ServiceError>;

    /// Installs a `.mitmora-plugin` archive and reloads plugins live.
    fn install_plugin_archive(&self, path: &Path) -> Result<PluginSummary, ServiceError>;

    /// Installs an external plugin directory into the managed plugins folder and reloads live.
    fn install_plugin_dir(&self, path: &Path) -> Result<PluginSummary, ServiceError>;

    /// Loads an external plugin directory in-place (development mode).
    fn add_dev_plugin_dir(&self, path: PathBuf) -> Result<(), ServiceError>;

    /// Uninstalls an external plugin (deletes its files & KV storage) and reloads live.
    fn uninstall_plugin(&self, id: &PluginId) -> Result<bool, ServiceError>;

    /// Reloads all external plugins from disk dynamically, restarting their scripts.
    fn reload_plugins(&self);

    /// Configured custom plugin repository index URLs (FR-PLUG-014).
    fn plugin_repositories(&self) -> Vec<String>;

    /// Updates the list of custom plugin repository index URLs.
    fn set_plugin_repositories(&self, urls: Vec<String>);

    /// Manually checks configured repositories for newer compatible plugin releases.
    fn check_plugin_updates(&self) -> Vec<PluginUpdate>;

    /// Lists the plugins offered by the official and custom repositories (network; blocking).
    fn browse_plugin_repositories(&self) -> PluginCatalog;

    /// Downloads plugin `id` listed by `repository`, verifies its checksum and returns the
    /// archive, ready for [`PluginService::inspect_plugin_archive`] and install (blocking).
    fn download_repository_plugin(
        &self,
        repository: &str,
        id: &PluginId,
    ) -> Result<DownloadedArchive, ServiceError>;
}
