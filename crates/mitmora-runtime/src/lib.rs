//! Runtime assembly and service layer for Mitmora (layer L4).
//!
//! Builds options, CA, store, bundled plugins, addons and proxy from configuration and exposes
//! the service traits ([`FlowService`], [`ModeService`], [`OptionService`], [`SystemService`],
//! [`EventService`], [`PluginService`]) used in-process by the native UI, the MCP server and
//! the CLI (ADR-0009, ADR-0010).
//!
//! See `docs/ARCHITECTURE.md` for the layering rules this crate follows.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod application_update;
mod backend;
mod ca;
mod capture;
mod diagnostics;
mod dns;
mod flow_file;
mod intercept;
mod local_pages;
mod plugins;
mod recorder;
mod recording;
mod replay;
mod rule_groups;
mod search;
mod selftest;
pub use rule_groups::RulePreview;
pub mod service;
pub mod sessions;
mod settings;

use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

pub use application_update::{
    ApplicationUpdate, PROJECT_URL, UpdateDownload, UpdatePackage, WindowsPackage,
    verify_update_digest,
};
pub use diagnostics::{ConnectionOutcome, ConnectionReport, DeviceReport};
pub use dns::{DnsAnswer, DnsPacket, decode_dns, dns_message_summary};
pub use flow_file::FlowRecording;
pub use mitmora_addons::rules::{
    Error as RuleError, FieldKind, FieldRule, GroupAction, JsonCondition, MessageSide, NamedRule,
    NetworkAction, NetworkRule, RuleDefinition, RuleGroup,
};
pub use mitmora_addons::{
    ConsoleDump, DEFAULT_ONBOARDING_HOST, DumpOptions, Onboarding, RuleOptions, Rules,
};
#[cfg(windows)]
pub use mitmora_platform::{
    WindowsInstallation, install_windows_msi, wait_for_update_process, windows_installation,
};
pub use mitmora_plugin_api::{Action as PluginAction, Text as PluginText, Version};
pub use mitmora_plugin_api::{ActionRow, FormControl, FormField};
pub use plugins::catalog::{CatalogPlugin, PluginCatalog, RepositoryFailure};
/// The official registry enabled by the desktop application.
pub const OFFICIAL_PLUGIN_REPOSITORY: &str =
    "https://raw.githubusercontent.com/nomukii/Mitmora-Plugins/main/index.json";
pub use mitmora_capture::CaptureProcess;
pub use mitmora_formats::mitm::read_flow as read_mitm_flow;
#[cfg(windows)]
pub use mitmora_platform::show_native_window;
pub use mitmora_platform::{
    CertTrust, CertTrustStatus, DEFAULT_PROXY_BYPASS, DataPaths, Elevation, FontDiscovery,
    ManagedSystemProxy, NetInfo, PlatformError, SingleInstanceGuard, SingleInstanceOutcome,
    SystemFonts, SystemNetInfo, SystemProxy, SystemProxySnapshot, UnsupportedCertTrust,
    UnsupportedElevation, UnsupportedSystemProxy, default_cert_trust, default_elevation,
    default_root, default_system_proxy, detect_existing_upstream, mitmproxy_dir, show_fatal_error,
};
pub use mitmora_plugins::{
    BuiltinPlugin, FlowHookHandler, InstallTrust, MAX_EXPORT_BYTES, MAX_EXPORTED_FLOWS,
    MAX_SCRIPT_BODY_BYTES, PackageError, PluginActivation, inspect_archive, install_from_archive,
    install_from_dir, pack_plugin, uninstall_plugin,
};
pub use mitmora_proxy::{Options, RunningProxy};
pub use mitmora_store::{FlowStore, SpillConfig, StoreEvent, StoreLimits, StoreUsage};

pub use crate::backend::batch::{BatchFormat, BatchReport, FlowBatch, HarSummary};
pub use crate::backend::flows::InspectedBody;
pub use crate::backend::payload::{HttpPart, save_bytes};
pub use crate::ca::CaSource;
pub use crate::intercept::Interception;
pub use crate::plugins::session::PluginSession;
pub use crate::plugins::{INTERCEPT_PLUGIN_ID, ONBOARDING_PLUGIN_ID, RULES_PLUGIN_ID};
pub use crate::recording::RecordingOptions;
pub use crate::replay::ReplayError;
pub use crate::replay::batch::{ReplayEvent, ReplayQueue, ReplaySchedule, ReplayStep};
pub use crate::search::{SearchHit, SearchMatches, SearchPart};
pub use crate::selftest::{SelftestCheck, SelftestReport, run_selftest};
pub use crate::service::{
    Action, ActionGroup, BusEvent, CORE_ACTION_GROUPS, CORE_EXTENSION_POINTS, ContentLine,
    ContentSpan, ContentTokenKind, ContentViewInfo, ContentViewOutput, Descriptor, EventService,
    ExportFormat, ExtensionPointName, FilterErrorKind, FilterParseError, FlowAccess, FlowDiff,
    FlowFileFormat, FlowFileImportSummary, FlowPatch, FlowService, HeaderDiff, HostPattern,
    InstallPreview, KeymapDecl, KeymapFile, LoadedKeymap, LoadedLocale, LoadedTheme, LocalId,
    LocaleDecl, MCP_RESTRICTED_OPTIONS, MessageBus, MessagePatch, ModeService, ModeState,
    ModeStatus, OptionGroup, OptionKind, OptionMeta, OptionService, OptionValue, PermissionDelta,
    Permissions, PluginExportData, PluginId, PluginKind, PluginLogEntry, PluginLogLevel,
    PluginService, PluginStatus, PluginSummary, PluginUpdate, RawExtension, RepositoryIndex,
    RepositoryPlugin, ScriptLimits, ServiceError, Shortcut, SystemProxyStatus, SystemService,
    TabItem, Text, TextTone, ThemeDecl, TlsFailureRecord, UiNode,
};
pub use mitmora_contentview::multipart_header_ranges;

use crate::backend::ModeTracker;
use crate::plugins::{PluginManager, PluginManagerConfig};
use crate::recorder::{StoreRecorder, TlsFailureLog};
use crate::replay::Replayer;
use mitmora_addons::Intercept;
use mitmora_contentview::Registry as ContentViewRegistry;
pub use mitmora_filter::Filter;
use mitmora_model::{FlowId, HttpFlow};
pub use mitmora_plugin_api::{Descriptor as PluginDescriptor, Origin as PluginOrigin};
use mitmora_proxy::{Addon, AddonChain, ModeSpec, Proxy, TlsSettings};
use mitmora_tls::CertStore;

/// An error building or starting the runtime.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The proxy engine rejected its configuration or could not start.
    #[error(transparent)]
    Proxy(#[from] mitmora_proxy::Error),
    /// Generating the certificate authority failed.
    #[error(transparent)]
    Tls(#[from] mitmora_tls::Error),
    /// A rule option is invalid.
    #[error(transparent)]
    Rules(#[from] RuleError),
    /// The intercept filter is invalid.
    #[error("invalid intercept filter: {0}")]
    Intercept(#[from] mitmora_filter::ParseError),
    /// A CA file could not be read or written.
    #[error("cannot access {}: {source}", path.display())]
    CaFile {
        /// The file or directory.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },
    /// A CA file exists but does not hold a usable key and certificate.
    #[error("invalid certificate authority in {}: {source}", path.display())]
    InvalidCa {
        /// The file.
        path: PathBuf,
        /// What is wrong with it.
        source: mitmora_tls::Error,
    },
}

/// Where and how to print flows on the console (mitmdump-style output).
pub struct ConsoleConfig {
    /// Formatting options.
    pub options: DumpOptions,
    /// Destination, usually standard output.
    pub output: Box<dyn Write + Send>,
}

impl std::fmt::Debug for ConsoleConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsoleConfig")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

/// Everything needed to build a [`Runtime`].
pub struct RuntimeConfig {
    /// Proxy options.
    pub options: Options,
    /// Rewrite rules (map local, map remote, …).
    pub rules: RuleOptions,
    /// The filter of flows to intercept (mitmproxy `intercept`); `None` intercepts nothing.
    pub intercept: Option<String>,
    /// Domain served by the CA certificate onboarding page (default `c.mitmora.com`, FR-TLS-010).
    pub onboarding_host: String,
    /// Bundled plugins the application adds to Mitmora's own.
    pub plugins: Vec<Arc<dyn BuiltinPlugin>>,
    /// Managed directory where installed external plugins live (`<dir>/<plugin_id>/`).
    pub plugins_dir: Option<PathBuf>,
    /// Directory where external plugins store private KV data (`<dir>/<plugin_id>.kv.json`).
    pub plugin_data_dir: Option<PathBuf>,
    /// An optional built-in plugin registry, checked only at the user's request.
    pub official_plugin_repository: Option<String>,
    /// Additional external plugin directories loaded in-place (development mode `--plugin <dir>`).
    pub dev_plugin_dirs: Vec<PathBuf>,
    /// Resource limits enforced on every QuickJS script plugin runtime.
    pub script_limits: ScriptLimits,
    /// Where the certificate authority for TLS interception comes from.
    pub ca: CaSource,
    /// Flow store capacity.
    pub store_limits: StoreLimits,
    /// Optional disk spilling configuration for large bodies (ADR-0006).
    pub spill: Option<SpillConfig>,
    /// System font discovery provider (injected by apps; defaults to [`SystemFonts`]).
    pub fonts: Arc<dyn FontDiscovery>,
    /// Optional OS system proxy backend + recovery file (disabled in default config so tests never
    /// modify host proxy settings).
    pub system_proxy: Option<(Box<dyn SystemProxy>, PathBuf)>,
    /// OS certificate trust store provider (defaults to [`UnsupportedCertTrust`] in tests).
    pub cert_trust: Box<dyn CertTrust>,
    /// LAN IP discovery provider.
    pub net_info: Arc<dyn NetInfo>,
    /// Process elevation provider.
    pub elevation: Arc<dyn Elevation>,
    /// Data directory shown to the user (CA, `wireguard.conf`, plugins); `None` when ephemeral.
    pub data_dir: Option<PathBuf>,
    /// Optional marker file tracking whether first-run onboarding has been completed.
    pub onboarding_marker: Option<PathBuf>,
    /// Console output; `None` disables it.
    pub console: Option<ConsoleConfig>,
    /// Optional recording that receives each completed flow independently of the store capacity.
    pub recording: Option<Arc<FlowRecording>>,
    /// Where user settings persist across restarts (`settings.json`); `None` keeps them in
    /// memory only.
    pub settings_file: Option<PathBuf>,
}

impl RuntimeConfig {
    /// Configure the persistent CA and managed plugins shared by both proxy frontends.
    /// Desktop settings and OS integrations remain opt-in.
    pub fn for_profile(paths: &DataPaths) -> Self {
        Self {
            ca: CaSource::for_profile(paths),
            data_dir: Some(paths.root.clone()),
            ..Self::for_plugins(paths)
        }
    }

    /// Load managed plugins without opening the profile's CA or settings.
    pub fn for_plugins(paths: &DataPaths) -> Self {
        Self {
            plugins_dir: Some(paths.plugins_dir.clone()),
            plugin_data_dir: Some(paths.plugin_data_dir.clone()),
            ..Self::default()
        }
    }
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            options: Options::default(),
            rules: RuleOptions::default(),
            intercept: None,
            onboarding_host: DEFAULT_ONBOARDING_HOST.to_owned(),
            plugins: Vec::new(),
            plugins_dir: None,
            plugin_data_dir: None,
            official_plugin_repository: None,
            dev_plugin_dirs: Vec::new(),
            script_limits: ScriptLimits::default(),
            ca: CaSource::default(),
            store_limits: StoreLimits::default(),
            spill: None,
            fonts: Arc::new(SystemFonts),
            system_proxy: None,
            cert_trust: Box::new(UnsupportedCertTrust),
            net_info: Arc::new(SystemNetInfo),
            elevation: Arc::new(UnsupportedElevation),
            data_dir: None,
            onboarding_marker: None,
            console: None,
            recording: None,
            settings_file: None,
        }
    }
}

impl std::fmt::Debug for RuntimeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeConfig")
            .field("options", &self.options)
            .field("rules", &self.rules)
            .field("intercept", &self.intercept)
            .field("onboarding_host", &self.onboarding_host)
            .field("plugins", &self.plugins.len())
            .field("ca", &self.ca)
            .field("store_limits", &self.store_limits)
            .field("spill", &self.spill)
            .field("console", &self.console)
            .field("recording", &self.recording.is_some())
            .finish()
    }
}

/// The assembled application backend implementing all service traits.
pub struct Runtime {
    proxy: Proxy,
    store: Arc<FlowStore>,
    recording: Option<Arc<FlowRecording>>,
    admission: Arc<recording::Admission>,
    mock_responses: Arc<sessions::mock::MockResponses>,
    interception: Interception,
    replayer: Replayer,
    plugins: Arc<PluginManager>,
    bus: MessageBus,
    tls_failures: Arc<TlsFailureLog>,
    devices: Arc<diagnostics::DeviceLog>,
    content_views: Arc<ContentViewRegistry>,
    options_state: Mutex<Options>,
    modes: Mutex<ModeTracker>,
    mode_changes: tokio::sync::Mutex<()>,
    /// Bus events dropped before plugin listeners received them.
    lost_plugin_events: std::sync::atomic::AtomicU64,
    ca_pem: String,
    ca_der: Vec<u8>,
    ca_p12: Result<Vec<u8>, String>,
    ca_dir: Option<PathBuf>,
    onboarding_host: String,
    /// Certificate page names and their live plugin state.
    local_pages: local_pages::LocalPages,
    fonts: Arc<dyn FontDiscovery>,
    system_proxy: Option<ManagedSystemProxy<Box<dyn SystemProxy>>>,
    /// The exact proxy listener address currently wired into the OS system proxy, if any.
    system_proxy_target_addr: Mutex<Option<std::net::SocketAddr>>,
    detected_upstream: Mutex<Option<String>>,
    cert_trust: Box<dyn CertTrust>,
    net_info: Arc<dyn NetInfo>,
    elevation: Arc<dyn Elevation>,
    data_dir: Option<PathBuf>,
    onboarding_marker: Option<PathBuf>,
    onboarding_done: Mutex<bool>,
    settings: settings::SettingsFile,
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runtime")
            .field("options", self.proxy.options())
            .field("onboarding_host", &self.onboarding_host)
            .finish_non_exhaustive()
    }
}

impl Runtime {
    /// Official plugin index used alongside user-configured repositories.
    pub fn official_plugin_repository(&self) -> Option<&str> {
        self.plugins.official_repository()
    }

    /// Verifies that an archive in the official `com.mitmora` namespace is listed in the
    /// official plugin index (`index_url`). Blocking; used by the CLI before installing.
    pub fn verify_official_plugin_archive(
        path: &Path,
        index_url: &str,
    ) -> Result<(), ServiceError> {
        let preview = inspect_archive(path)
            .map_err(|e| ServiceError::new("invalid_plugin_archive", e.to_string()))?;
        let fetcher = plugins::fetcher::RuntimePluginFetcher::new();
        plugins::official::verify(&fetcher, index_url, path, &preview)
    }

    /// Checks GitHub for a newer stable application release. Call from a blocking worker.
    pub fn check_application_update(
        &self,
        current: &str,
    ) -> Result<ApplicationUpdate, ServiceError> {
        application_update::check(self.plugins.fetcher(), current)
    }

    /// Downloads and verifies the matching desktop package from the latest stable release.
    /// Call from a blocking worker.
    pub fn download_application_update(
        &self,
        current: &str,
        version: &str,
        package: UpdatePackage,
    ) -> Result<UpdateDownload, ServiceError> {
        application_update::download(self.plugins.fetcher(), current, version, package)
    }

    /// Builds the engine, store, bundled plugins and built-in addons. Loads (or creates) the CA
    /// and reads the operating system's root certificates.
    pub fn build(config: RuntimeConfig) -> Result<Self, Error> {
        // Validate base rule options upfront before wiring the dynamic plugin manager.
        let mut rules = config.rules;
        let _ = Rules::new(&rules)?;
        let intercept_filter = config.intercept.as_deref().map(Filter::parse).transpose()?;
        let intercept = Arc::new(Intercept::new(intercept_filter));
        let settings = settings::SettingsFile::load(config.settings_file);
        let saved = settings.snapshot();
        if rules.groups.is_empty() {
            rules.groups = rule_groups::restored(saved.rule_groups);
            if let Err(error) = Rules::new(&rules) {
                tracing::error!(%error, "restored rule groups failed combined validation; dropping groups");
                rules.groups.clear();
            }
        }
        let options = settings::with_saved_options(config.options, &saved.options);
        let ca_dir = match &config.ca {
            CaSource::Directory { dir, .. } => Some(dir.clone()),
            CaSource::Ephemeral => None,
        };
        let ca = config.ca.load()?;
        let ca_pem = ca.certificate_pem();
        let ca_der = ca.certificate_der().as_ref().to_vec();
        let ca_p12 = ca.certificate_pkcs12("").map_err(|e| e.to_string());
        let onboarding = Onboarding::new(config.onboarding_host.clone(), ca_pem.clone());
        let virtual_hosts: Arc<[String]> = onboarding.hosts().into();
        let tls = TlsSettings {
            certificates: Arc::new(CertStore::new(ca)),
            trusted_roots: mitmora_tls::trusted_roots(),
        };
        let bus = MessageBus::new();
        let store_bus = bus.clone();
        let admission = Arc::new(recording::Admission::new(
            saved.recording,
            config.store_limits.max_flows,
        ));
        let store = Arc::new(FlowStore::with_spill_and_sink(
            StoreLimits {
                max_flows: admission.options().max_flows,
                ..config.store_limits
            },
            config.spill,
            Some(Arc::new(move |event| {
                recorder::publish_store_event(&store_bus, event);
            })),
        ));
        let tls_failures = Arc::new(TlsFailureLog::default());
        let flow_replayer = Arc::new(std::sync::OnceLock::new());
        let flow_plugins = Arc::new(std::sync::OnceLock::new());
        let plugins = Arc::new(PluginManager::new(PluginManagerConfig {
            onboarding,
            rule_options: rules,
            intercept: Arc::clone(&intercept),
            bundled_extras: config.plugins,
            plugins_dir: config.plugins_dir,
            data_dir: config.plugin_data_dir,
            official_repository: config.official_plugin_repository,
            saved: saved.plugins,
            dev_dirs: config.dev_plugin_dirs,
            script_limits: config.script_limits,
            bus: bus.clone(),
            flows: Arc::new(plugins::flow_source::RuntimeFlowSource {
                store: Arc::clone(&store),
                replayer: Arc::clone(&flow_replayer),
                plugins: Arc::clone(&flow_plugins),
            }),
        }));
        let _ = flow_plugins.set(Arc::clone(&plugins));
        let local_pages = local_pages::LocalPages::new(virtual_hosts, Arc::clone(&plugins));
        let devices = Arc::new(diagnostics::DeviceLog::new(local_pages.clone()));
        // Plugins change flows before the console and the store see them.
        let mock_responses = Arc::new(sessions::mock::MockResponses::default());
        let mut addons: Vec<Arc<dyn Addon>> = vec![
            admission.clone(),
            devices.clone(),
            plugins.flow_hooks(),
            mock_responses.clone(),
        ];
        if let Some(console) = config.console {
            addons.push(Arc::new(ConsoleDump::new(console.options, console.output)));
        }
        addons.push(Arc::new(
            StoreRecorder::new(Arc::clone(&store), bus.clone(), Arc::clone(&tls_failures))
                .with_recording(config.recording.clone()),
        ));
        let initial_modes = ModeTracker::with_configured(&options.mode);
        let options_state = Mutex::new(options.clone());
        let pages = local_pages.clone();
        let chain = AddonChain::new(addons).with_virtual_hosts(move |host| pages.serves(host));
        let proxy = Proxy::new(options, chain, tls)?;
        // Only Windows can tell which process opened a connection; the `client_process` option
        // switches the lookup on.
        #[cfg(windows)]
        let proxy =
            proxy.with_process_lookup(mitmora_proxy::ProcessLookup::new(|client, server| {
                mitmora_platform::tcp_client_process(client, server).map(|owner| {
                    mitmora_model::ProcessInfo {
                        pid: Some(owner.pid),
                        name: owner.path,
                    }
                })
            }));
        let control = proxy.flow_control().clone();
        let interception = Interception::new(intercept, control, Arc::clone(&store));
        let replayer = Replayer::new(proxy.clone(), Arc::clone(&store));
        let _ = flow_replayer.set(replayer.clone());
        let system_proxy = config.system_proxy.map(|(backend, restore)| {
            let mgr = ManagedSystemProxy::new(backend, restore);
            // Crash recovery (FR-SYS-002): restore any proxy left behind by an abnormal exit.
            match mgr.recover_if_dirty() {
                Ok(mitmora_platform::RestoreOutcome::Restored) => {
                    tracing::info!("recovered system proxy left behind by previous run");
                }
                Ok(mitmora_platform::RestoreOutcome::ChangedElsewhere) => tracing::info!(
                    "system proxy was changed by another program since the previous run; \
                     left as is"
                ),
                Ok(mitmora_platform::RestoreOutcome::NotOwned) => {}
                Err(err) => tracing::warn!(%err, "failed to recover previous system proxy"),
            }
            mgr
        });
        let onboarding_done = config
            .onboarding_marker
            .as_ref()
            .is_none_or(|p| p.is_file());
        Ok(Self {
            proxy,
            store,
            recording: config.recording,
            admission,
            mock_responses,
            interception,
            replayer,
            plugins,
            bus,
            tls_failures,
            devices,
            content_views: Arc::new(ContentViewRegistry::builtin()),
            options_state,
            modes: Mutex::new(initial_modes),
            mode_changes: tokio::sync::Mutex::new(()),
            lost_plugin_events: std::sync::atomic::AtomicU64::new(0),
            ca_pem,
            ca_der,
            ca_p12,
            ca_dir,
            onboarding_host: config.onboarding_host,
            local_pages,
            fonts: config.fonts,
            system_proxy,
            system_proxy_target_addr: Mutex::new(None),
            detected_upstream: Mutex::new(None),
            cert_trust: config.cert_trust,
            net_info: config.net_info,
            elevation: config.elevation,
            data_dir: config.data_dir,
            onboarding_marker: config.onboarding_marker,
            onboarding_done: Mutex::new(onboarding_done),
            settings,
        })
    }

    /// The running regular or upstream mode that clients (and the system proxy) point at.
    fn primary_proxy_mode(&self) -> Option<(ModeStatus, std::net::SocketAddr)> {
        ModeService::modes(self).into_iter().find_map(|mode| {
            let proxy = ModeSpec::parse(&mode.spec).is_ok_and(|spec| {
                matches!(
                    spec.mode(),
                    mitmora_proxy::Mode::Regular | mitmora_proxy::Mode::Upstream(_)
                )
            });
            let addr = mode
                .listen_addr
                .filter(|_| proxy && mode.state == ModeState::Running)?;
            Some((mode, addr))
        })
    }

    /// A lease that ends when the plugin, its dependency or its host generation stops.
    pub fn plugin_activation(&self, id: &PluginId) -> Option<PluginActivation> {
        self.plugins.host().activation(id)
    }

    /// Opens an invocation bound to the currently loaded plugin instance.
    pub fn plugin_session(&self, id: &PluginId) -> Option<PluginSession> {
        PluginSession::new(self.plugins.host(), id)
    }

    /// Atomically resolves a plugin-contributed `mitmora.mcpTool` by its `<plugin_id>.<tool>`
    /// name against a single [`PluginHost`] generation, returning the pinned [`PluginSession`],
    /// raw tool declaration and the plugin's [`Permissions`] from that same snapshot.
    pub fn resolve_mcp_tool(
        &self,
        full_name: &str,
    ) -> Option<(PluginSession, serde_json::Value, Permissions)> {
        let host = self.plugins.host();
        let point: ExtensionPointName = "mitmora.mcpTool".parse().ok()?;
        for (plugin, ext_map) in host.extensions(&point) {
            let tool_name = ext_map
                .get("name")
                .and_then(serde_json::Value::as_str)
                .or_else(|| ext_map.get("id").and_then(serde_json::Value::as_str))?;
            if format!("{plugin}.{tool_name}") == full_name {
                let perms = host
                    .loaded()
                    .find(|p| p.descriptor().id() == plugin)
                    .map(|p| p.descriptor().permissions().clone())?;
                let session = PluginSession::new(Arc::clone(&host), plugin)?;
                return Some((session, serde_json::Value::Object(ext_map.clone()), perms));
            }
        }
        None
    }

    /// Whether a plugin ID is loaded and can currently provide its capabilities.
    pub fn is_plugin_active(&self, id: &str) -> bool {
        self.plugins
            .host()
            .loaded()
            .any(|plugin| plugin.descriptor().id().as_str() == id)
    }

    /// Invokes a loaded script plugin's registered handler (e.g. `mcpTool`, `cliCommand`,
    /// `codeGenerator`, `exporter`, `importer`, `bodyCodec`, `filterPredicate`, `ruleType`).
    pub async fn call_plugin_extension(
        &self,
        plugin_id: &PluginId,
        category: &str,
        id: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, ServiceError> {
        let host = self.plugins.host();
        host.call_script_extension(plugin_id, category, id, payload)
            .await
            .map_err(|e| ServiceError::new("plugin_script_error", e.to_string()))
    }

    /// Invokes a script plugin's `mitmora.contentView` extension.
    pub async fn invoke_plugin_content_view(
        &self,
        plugin_id: &PluginId,
        id: &str,
        content_type: &str,
        body: &[u8],
    ) -> Result<ContentViewOutput, ServiceError> {
        let host = self.plugins.host();
        host.invoke_content_view(plugin_id, id, content_type, body)
            .await
            .map_err(|e| ServiceError::new("plugin_script_error", e.to_string()))
    }

    /// Runs a plugin action (FR-PLUG-005) with `context` (`{"flowIds": [...]}`). The handler may
    /// return `{"notify": text, "copy": text, "saveFile": {"name": file name, "text": content}}`
    /// for the interface to carry out.
    pub async fn invoke_plugin_action(
        &self,
        plugin_id: &PluginId,
        action_id: &str,
        context: &serde_json::Value,
    ) -> Result<serde_json::Value, ServiceError> {
        self.call_plugin_extension(plugin_id, "action", action_id, context)
            .await
    }

    /// Invokes a script plugin's declarative UI render callback (`mitmora.flowDetailTab` /
    /// `mitmora.toolWindow`).
    pub async fn invoke_plugin_ui(
        &self,
        plugin_id: &PluginId,
        id: &str,
        context: &serde_json::Value,
    ) -> Result<UiNode, ServiceError> {
        let host = self.plugins.host();
        host.invoke_ui_render(plugin_id, id, context)
            .await
            .map_err(|e| ServiceError::new("plugin_script_error", e.to_string()))
    }

    /// Appends a structured log entry to a plugin's log buffer (used by bundled subsystems such
    /// as MCP server start/stop).
    pub fn push_plugin_log(
        &self,
        plugin_id: &str,
        level: PluginLogLevel,
        message: impl Into<String>,
    ) {
        self.plugins.push_log_str(plugin_id, level, message);
    }

    /// Generates code for a stored HTTP flow via a `mitmora.codeGenerator` plugin.
    pub async fn generate_code_with_plugin(
        &self,
        id: FlowId,
        plugin_id: &PluginId,
        generator_id: &str,
    ) -> Result<String, ServiceError> {
        let flow = self
            .store
            .get(id)
            .ok_or_else(|| ServiceError::flow_not_found(id))?;
        let mitmora_model::Flow::Http(http) = flow.as_ref() else {
            return Err(ServiceError::new(
                "not_http_flow",
                "only HTTP flows can be converted to code",
            ));
        };
        self.generate_draft_code_with_plugin(http, plugin_id, generator_id)
            .await
    }

    /// Generates code for an unsaved HTTP draft via a `mitmora.codeGenerator` plugin.
    pub async fn generate_draft_code_with_plugin(
        &self,
        http: &HttpFlow,
        plugin_id: &PluginId,
        generator_id: &str,
    ) -> Result<String, ServiceError> {
        let detail = plugins::flow_source::http_flow_detail_json(
            &self.store,
            http,
            mitmora_plugins::FlowBodies::All,
        );
        let host = self.plugins.host();
        host.invoke_code_generator(plugin_id, generator_id, &detail)
            .await
            .map_err(|e| ServiceError::new("plugin_script_error", e.to_string()))
    }

    /// Exports `ids` through a `mitmora.exporter` plugin, returning exact text or binary bytes.
    pub async fn export_flows_with_plugin(
        &self,
        ids: &[FlowId],
        plugin_id: &PluginId,
        exporter_id: &str,
    ) -> Result<PluginExportData, ServiceError> {
        let flow_ids: Vec<String> = ids.iter().map(ToString::to_string).collect();
        let host = self.plugins.host();
        host.invoke_exporter(plugin_id, exporter_id, &flow_ids)
            .await
            .map_err(|e| ServiceError::new("plugin_script_error", e.to_string()))
    }

    /// Imports raw file bytes through a `mitmora.importer` plugin into the flow store.
    pub async fn import_bytes_with_plugin(
        &self,
        plugin_id: &PluginId,
        importer_id: &str,
        file_name: &str,
        bytes: &[u8],
    ) -> Result<FlowFileImportSummary, ServiceError> {
        let host = self.plugins.host();
        let specs = host
            .invoke_importer(plugin_id, importer_id, file_name, bytes)
            .await
            .map_err(|e| ServiceError::new("plugin_script_error", e.to_string()))?;
        const MAX_IMPORT_BATCH_BYTES: u64 = 32 << 20;
        let mut imported = 0usize;
        let mut skipped = 0usize;
        let mut total_body_bytes = 0u64;
        for spec in specs {
            match plugins::flow_source::build_imported_http_flow(spec) {
                Ok(flow) => {
                    let flow_bytes = flow.request.body.size()
                        + flow.response.as_ref().map_or(0, |r| r.body.size());
                    if total_body_bytes.saturating_add(flow_bytes) > MAX_IMPORT_BATCH_BYTES {
                        skipped += 1;
                        host.push_log(
                            plugin_id,
                            PluginLogLevel::Warn,
                            format!(
                                "importer `{importer_id}` stopped: batch body budget ({MAX_IMPORT_BATCH_BYTES} bytes) exceeded"
                            ),
                        );
                        continue;
                    }
                    total_body_bytes += flow_bytes;
                    self.store.upsert(mitmora_model::Flow::Http(flow));
                    imported += 1;
                }
                Err(reason) => {
                    skipped += 1;
                    host.push_log(
                        plugin_id,
                        PluginLogLevel::Warn,
                        format!("importer `{importer_id}` skipped invalid flow: {reason}"),
                    );
                }
            }
        }
        host.push_log(
            plugin_id,
            PluginLogLevel::Info,
            format!("Imported {imported} flow(s) from `{file_name}` ({skipped} skipped)"),
        );
        Ok(FlowFileImportSummary { imported, skipped })
    }

    /// Spawns a background task forwarding [`BusEvent`]s to script plugins declaring
    /// `mitmora.listener` extensions.
    pub fn spawn_plugin_event_bridge(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let runtime = Arc::clone(self);
        let rx = self.bus.subscribe();
        tokio::spawn(async move {
            let lost = &runtime.lost_plugin_events;
            mitmora_plugins::pump_events(rx, lost, |event| {
                let host = runtime.plugins.host();
                async move { host.dispatch_bus_event(&event).await }
            })
            .await;
        })
    }

    /// How many bus events plugin listeners missed because they fell behind.
    pub fn lost_plugin_events(&self) -> u64 {
        self.lost_plugin_events
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Spawns a dev-mode hot reload watcher over all configured `--plugin <dir>` directories
    /// (FR-PLUG-015).
    pub fn spawn_dev_plugin_watcher(
        self: &Arc<Self>,
        interval: Duration,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let dirs = self.plugins.dev_dirs();
        if dirs.is_empty() {
            return None;
        }
        let runtime = Arc::clone(self);
        Some(mitmora_plugins::spawn_dev_watcher(
            dirs,
            interval,
            move || {
                tracing::info!("dev plugin files changed; reloading plugins");
                runtime.plugins.reload();
            },
        ))
    }

    /// Interception: the filter, and the flows held by it.
    pub fn interception(&self) -> &Interception {
        &self.interception
    }

    /// Replays a stored HTTP flow (FR-ACT-002): checks it and marks it as replaying now; the
    /// returned future sends the request and yields the flow as it ended. Replays take turns,
    /// in the order their futures start; the store follows each one through the hooks.
    pub fn replay(
        &self,
        id: FlowId,
    ) -> Result<impl Future<Output = HttpFlow> + Send + 'static, ReplayError> {
        self.replayer.replay(id)
    }

    /// The flow store.
    pub fn store(&self) -> &Arc<FlowStore> {
        &self.store
    }

    /// The initial proxy options the engine was created with.
    pub fn options(&self) -> &Options {
        self.proxy.options()
    }

    /// Starts all configured proxy servers and returns a handle to shut them down.
    pub async fn start(&self) -> Result<RunningProxy, Error> {
        Ok(self.proxy.start().await?)
    }

    /// Starts every configured mode through [`ModeService`], recording their live addresses so
    /// the UI and MCP can inspect and toggle them individually.
    pub async fn start_managed_modes(&self) -> Vec<ModeStatus> {
        let specs: Vec<String> = self
            .options_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .mode
            .clone();
        for spec in specs {
            let _ = ModeService::start_mode(self, &spec).await;
        }
        ModeService::modes(self)
    }

    /// Shuts down all mode servers started through [`ModeService`] or
    /// [`Runtime::start_managed_modes`].
    pub async fn stop_all_modes(&self) {
        let _change = self.mode_changes.lock().await;
        let servers = self
            .modes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take_all_running();
        for server in servers {
            server.shutdown().await;
        }
        self.settle_orphaned_flows_if_idle();
    }
}
