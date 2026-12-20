//! Bundled and external plugin management, live hot-reloading and rule-pack file resolution
//! (ADR-0010, FR-PLUG-001~015).

pub(crate) mod catalog;
pub(crate) mod fetcher;
pub(crate) mod flow_source;
pub(crate) mod official;
pub(crate) mod session;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use async_trait::async_trait;
use mitmora_addons::rules::{Replacement, Rule, RuleKind};
use mitmora_addons::{Intercept, Onboarding, RuleOptions, Rules};
use mitmora_model::{HttpFlow, TcpFlow};
use mitmora_plugin_api::{
    API_VERSION, ExtensionPointName, HookName, HostPattern, PermissionDelta, PluginId,
    PluginUpdate, RawExtension, RepositoryIndex, RuleAction,
};
use mitmora_plugins::{
    AddonHandler, BuiltinPlugin, BusEvent, FlowHookAddon, FlowHookHandler, InstallPreview,
    InstallTrust, LoadedKeymap, LoadedLocale, LoadedRule, LoadedTheme, MessageBus, PluginHost,
    PluginLogEntry, PluginLogLevel, PluginStatus, ScriptHostCallbacks, ScriptLimits,
    inspect_archive, install_from_archive, install_from_dir, resolve_plugin_path, uninstall_plugin,
};
use mitmora_proxy::ClientHelloData;

use crate::plugins::fetcher::RuntimePluginFetcher;
use crate::service::{PluginSummary, ServiceError};
use crate::settings::PluginSettings;

/// Bundled flow interception capability.
pub const INTERCEPT_PLUGIN_ID: &str = "mitmora.intercept";
/// Bundled host and traffic rewrite capability.
pub const RULES_PLUGIN_ID: &str = "mitmora.rules";
/// Bundled certificate setup page served via the proxy.
pub const ONBOARDING_PLUGIN_ID: &str = "mitmora.onboarding";

impl crate::Runtime {
    /// Snapshot of the compiled rule set, including settings and loaded rule packs.
    /// A disabled engine suppresses every rule, irrespective of its provider.
    pub fn rule_definitions(&self) -> Vec<crate::RuleDefinition> {
        let Some(handler) = self.plugins.rules_hook.current() else {
            return Vec::new();
        };
        let mut definitions = handler.0.definitions();
        if !self.is_plugin_active(RULES_PLUGIN_ID) {
            for definition in &mut definitions {
                definition.enabled = false;
            }
        }
        definitions
    }
}

/// The rule engine's flow hook; supports live replacement when plugins reload dynamically.
#[derive(Default)]
struct RulesHook {
    rules: RwLock<Option<Arc<AddonHandler<Rules>>>>,
}

impl RulesHook {
    fn set(&self, rules: Rules) {
        *self.rules.write().unwrap_or_else(PoisonError::into_inner) =
            Some(Arc::new(AddonHandler(rules)));
    }

    fn current(&self) -> Option<Arc<AddonHandler<Rules>>> {
        self.rules
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl FlowHookHandler for RulesHook {
    async fn http(&self, stage: HookName, flow: &mut HttpFlow) {
        if let Some(rules) = self.current() {
            rules.http(stage, flow).await;
        }
    }

    async fn tcp(&self, stage: HookName, flow: &mut TcpFlow) {
        if let Some(rules) = self.current() {
            rules.tcp(stage, flow).await;
        }
    }

    async fn tls_clienthello(&self, data: &mut ClientHelloData) {
        if let Some(rules) = self.current() {
            rules.tls_clienthello(data).await;
        }
    }
}

/// The rule engine (`mitmora.rules`, FR-RULE-001~006) as a bundled plugin.
struct RulesPlugin {
    hook: Arc<RulesHook>,
}

impl BuiltinPlugin for RulesPlugin {
    fn descriptor(&self) -> &str {
        include_str!("rules.json")
    }

    fn flow_hook(&self, id: &str) -> Option<Arc<dyn FlowHookHandler>> {
        (id == "rules").then(|| Arc::clone(&self.hook) as Arc<dyn FlowHookHandler>)
    }
}

/// Interception (`mitmora.intercept`, FR-ACT-001) as a bundled plugin.
struct InterceptPlugin {
    handler: Arc<AddonHandler<Arc<Intercept>>>,
}

impl BuiltinPlugin for InterceptPlugin {
    fn descriptor(&self) -> &str {
        include_str!("intercept.json")
    }

    fn flow_hook(&self, id: &str) -> Option<Arc<dyn FlowHookHandler>> {
        (id == "intercept").then(|| Arc::clone(&self.handler) as Arc<dyn FlowHookHandler>)
    }
}

/// Certificate onboarding page (`mitmora.onboarding`, FR-TLS-010) as a bundled plugin.
struct OnboardingPlugin {
    handler: Arc<AddonHandler<Onboarding>>,
}

impl BuiltinPlugin for OnboardingPlugin {
    fn descriptor(&self) -> &str {
        include_str!("onboarding.json")
    }

    fn flow_hook(&self, id: &str) -> Option<Arc<dyn FlowHookHandler>> {
        (id == "onboarding").then(|| Arc::clone(&self.handler) as Arc<dyn FlowHookHandler>)
    }
}

/// Configuration for [`PluginManager`].
pub(crate) struct PluginManagerConfig {
    pub(crate) onboarding: Onboarding,
    pub(crate) rule_options: RuleOptions,
    pub(crate) intercept: Arc<Intercept>,
    pub(crate) bundled_extras: Vec<Arc<dyn BuiltinPlugin>>,
    pub(crate) plugins_dir: Option<PathBuf>,
    pub(crate) data_dir: Option<PathBuf>,
    pub(crate) official_repository: Option<String>,
    /// Enablement, order and repositories saved by the user.
    pub(crate) saved: PluginSettings,
    pub(crate) dev_dirs: Vec<PathBuf>,
    pub(crate) script_limits: ScriptLimits,
    pub(crate) bus: MessageBus,
    /// Captured flows for `mitmora.flows`.
    pub(crate) flows: Arc<dyn mitmora_plugins::PluginFlowSource>,
}

#[derive(Default)]
struct MutableState {
    disabled: BTreeSet<PluginId>,
    quarantined: BTreeSet<PluginId>,
    order: Vec<PluginId>,
    dev_dirs: Vec<PathBuf>,
    repositories: Vec<String>,
}

/// Manages the live [`PluginHost`], dynamic reload/enable/disable/reorder, package install,
/// plugin logs and custom repository update checks.
pub(crate) struct PluginManager {
    bundled: Vec<Arc<dyn BuiltinPlugin>>,
    rule_options: Mutex<RuleOptions>,
    rules_hook: Arc<RulesHook>,
    live_addon: Arc<FlowHookAddon>,
    plugins_dir: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    official_repository: Option<String>,
    script_limits: ScriptLimits,
    bus: MessageBus,
    fetcher: Arc<RuntimePluginFetcher>,
    /// Host services handed to every script runtime.
    callbacks: ScriptHostCallbacks,
    /// Shared user-granted outbound fetch hosts per plugin (live-updated without plugin restart).
    fetch_hosts: Arc<RwLock<BTreeMap<PluginId, Vec<HostPattern>>>>,
    state: Mutex<MutableState>,
    host: RwLock<Arc<PluginHost>>,
    /// Held while plugins change on disk and while the host is rebuilt, so two reloads (or an
    /// install and a reload) never interleave and an older snapshot cannot replace a newer
    /// one.
    changes: Mutex<()>,
}

impl PluginManager {
    /// Builds the initial [`PluginHost`] and wires the live [`FlowHookAddon`] and rule engine.
    pub(crate) fn new(cfg: PluginManagerConfig) -> Self {
        let rules_hook = Arc::new(RulesHook::default());
        let mut bundled: Vec<Arc<dyn BuiltinPlugin>> = vec![
            Arc::new(OnboardingPlugin {
                handler: Arc::new(AddonHandler(cfg.onboarding)),
            }),
            Arc::new(RulesPlugin {
                hook: Arc::clone(&rules_hook),
            }),
            Arc::new(InterceptPlugin {
                handler: Arc::new(AddonHandler(cfg.intercept)),
            }),
        ];
        bundled.extend(cfg.bundled_extras);

        let fetcher = Arc::new(RuntimePluginFetcher::new());
        let fetch_hosts = Arc::new(RwLock::new(cfg.saved.fetch_hosts));
        let user_fetch_map = Arc::clone(&fetch_hosts);
        let user_fetch_allowed = Arc::new(move |plugin_id: &PluginId, host: &str| {
            user_fetch_map
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .get(plugin_id)
                .is_some_and(|patterns| patterns.iter().any(|p| p.matches(host)))
        });
        let state = MutableState {
            disabled: cfg.saved.disabled,
            quarantined: BTreeSet::new(),
            order: cfg.saved.order,
            repositories: cfg.saved.repositories,
            dev_dirs: cfg.dev_dirs,
        };

        let callbacks = ScriptHostCallbacks {
            bus: Some(cfg.bus.clone()),
            clipboard: None,
            fetcher: Some(Arc::clone(&fetcher) as Arc<dyn mitmora_plugins::PluginFetcher>),
            user_fetch_allowed: Some(user_fetch_allowed),
            flows: Some(cfg.flows),
        };
        let host = build_host(
            &bundled,
            cfg.plugins_dir.as_deref(),
            cfg.data_dir.as_deref(),
            &state,
            cfg.script_limits,
            &callbacks,
            HashMap::new(),
        );
        apply_rules(&cfg.rule_options, &host, &rules_hook);
        let live_addon = host.flow_hooks();

        Self {
            bundled,
            official_repository: cfg.official_repository,
            rule_options: Mutex::new(cfg.rule_options),
            rules_hook,
            live_addon,
            plugins_dir: cfg.plugins_dir,
            data_dir: cfg.data_dir,
            script_limits: cfg.script_limits,
            bus: cfg.bus,
            fetcher,
            callbacks,
            fetch_hosts,
            state: Mutex::new(state),
            host: RwLock::new(Arc::new(host)),
            changes: Mutex::new(()),
        }
    }

    /// Stable addon registered once on the proxy engine; updated in-place on every reload.
    pub(crate) fn flow_hooks(&self) -> Arc<FlowHookAddon> {
        Arc::clone(&self.live_addon)
    }

    /// Current live [`PluginHost`] snapshot.
    pub(crate) fn host(&self) -> Arc<PluginHost> {
        Arc::clone(&self.host.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Current snapshot of runtime rule options.
    pub(crate) fn rule_options(&self) -> RuleOptions {
        self.rule_options
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Validates and applies a rule option update immediately to the live rules hook.
    pub(crate) fn set_rule_option(
        &self,
        name: &str,
        values: &[&str],
    ) -> Result<(), crate::ServiceError> {
        self.update_rules(|options| options.set(name, values))
    }

    /// Compile once before publishing either the definitions or the new options.
    pub(crate) fn update_rules(
        &self,
        edit: impl FnOnce(&mut RuleOptions) -> Result<(), crate::RuleError>,
    ) -> Result<(), crate::ServiceError> {
        let _changes = self.lock_changes();
        let mut candidate = self.rule_options();
        let invalid =
            |err: crate::RuleError| crate::ServiceError::new("invalid_option", err.to_string());
        edit(&mut candidate).map_err(invalid)?;
        let rules = compile_rules(&candidate, &self.host()).map_err(invalid)?;
        let mut guard = self
            .rule_options
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let active_rules = rules.definitions().iter().filter(|d| d.enabled).count();
        let group_count = candidate.groups.len();
        self.rules_hook.set(rules);
        *guard = candidate;
        drop(guard);
        self.push_log_str(
            RULES_PLUGIN_ID,
            PluginLogLevel::Info,
            format!("Rules updated ({group_count} groups, {active_rules} active rules)"),
        );
        Ok(())
    }

    /// Appends a runtime log line to a plugin identified by its string id.
    pub(crate) fn push_log_str(&self, id: &str, level: PluginLogLevel, message: impl Into<String>) {
        if let Ok(plugin_id) = id.parse::<PluginId>() {
            self.host().push_log(&plugin_id, level, message);
        }
    }

    /// Rebuilds the plugin host from disk and swaps flow hooks & rules atomically.
    pub(crate) fn reload(&self) {
        let changes = self.lock_changes();
        self.reload_locked(&changes, |_| true);
        drop(changes);
        self.bus.publish(BusEvent::PluginsReloaded);
    }

    fn lock_changes(&self) -> std::sync::MutexGuard<'_, ()> {
        self.changes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Rebuilds the host; the caller holds [`PluginManager::lock_changes`], so the state read
    /// here is the newest and the host published is built from it.
    fn reload_locked(
        &self,
        _changes: &std::sync::MutexGuard<'_, ()>,
        retry: impl Fn(&PluginId) -> bool,
    ) {
        let previous = self.host();
        let state_snapshot = {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            MutableState {
                disabled: guard.disabled.clone(),
                quarantined: previous
                    .plugins()
                    .iter()
                    .filter(|plugin| plugin.is_auto_disabled())
                    .map(|plugin| plugin.descriptor().id())
                    .filter(|id| !retry(id))
                    .cloned()
                    .collect(),
                order: guard.order.clone(),
                dev_dirs: guard.dev_dirs.clone(),
                repositories: guard.repositories.clone(),
            }
        };
        let preserved_logs = previous.log_buffers();
        let next = build_host(
            &self.bundled,
            self.plugins_dir.as_deref(),
            self.data_dir.as_deref(),
            &state_snapshot,
            self.script_limits,
            &self.callbacks,
            preserved_logs,
        );
        let current_rules = self.rule_options();
        apply_rules(&current_rules, &next, &self.rules_hook);
        let mut host = self.host.write().unwrap_or_else(PoisonError::into_inner);
        host.retire();
        self.live_addon.replace_from(&next.flow_hooks());
        *host = Arc::new(next);
    }

    /// Lists all plugins known to the host.
    pub(crate) fn summaries(&self) -> Vec<PluginSummary> {
        let host = self.host();
        let disabled = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .disabled
            .clone();
        host.plugins()
            .iter()
            .map(|plugin| {
                let desc = plugin.descriptor();
                let id = desc.id().clone();
                let enabled = !disabled.contains(&id)
                    && *plugin.status() != PluginStatus::Disabled
                    && !plugin.is_auto_disabled();
                PluginSummary {
                    id,
                    name: desc.name().to_owned(),
                    version: desc.version().to_string(),
                    description: desc.description().unwrap_or_default().to_owned(),
                    kind: desc.kind(),
                    bundled: plugin.is_bundled(),
                    enabled,
                    auto_disabled: plugin.is_auto_disabled(),
                    active: plugin.is_active(),
                    permissions: desc.permissions().clone(),
                    root_dir: plugin.root_dir().map(Path::to_path_buf),
                    status: if *plugin.status() == PluginStatus::Loaded && !plugin.is_active() {
                        desc.depends()
                            .iter()
                            .filter(|dep| !dep.optional)
                            .find(|dep| host.activation(&dep.id).is_none())
                            .map_or(PluginStatus::Disabled, |dep| {
                                PluginStatus::Failed(
                                    mitmora_plugins::LoadFailure::DependencyDisabled(
                                        dep.id.clone(),
                                    ),
                                )
                            })
                    } else {
                        plugin.status().clone()
                    },
                    warnings: plugin.warnings().to_vec(),
                }
            })
            .collect()
    }

    pub(crate) fn extensions(&self, point: &ExtensionPointName) -> Vec<(PluginId, RawExtension)> {
        self.host()
            .extensions(point)
            .map(|(id, ext)| (id.clone(), ext.clone()))
            .collect()
    }

    /// Actions declared by loaded plugins, in load order.
    pub(crate) fn actions(&self) -> Vec<(PluginId, mitmora_plugin_api::Action)> {
        self.host()
            .loaded()
            .flat_map(|plugin| {
                let id = plugin.descriptor().id().clone();
                plugin
                    .descriptor()
                    .actions()
                    .iter()
                    .map(move |action| (id.clone(), action.clone()))
            })
            .collect()
    }

    pub(crate) fn locales(&self) -> Vec<LoadedLocale> {
        let host = self.host();
        host.locales()
            .iter()
            .filter(|pack| host.activation(&pack.plugin).is_some())
            .cloned()
            .collect()
    }

    pub(crate) fn themes(&self) -> Vec<LoadedTheme> {
        let host = self.host();
        host.themes()
            .iter()
            .filter(|pack| host.activation(&pack.plugin).is_some())
            .cloned()
            .collect()
    }

    pub(crate) fn keymaps(&self) -> Vec<LoadedKeymap> {
        let host = self.host();
        host.keymaps()
            .iter()
            .filter(|pack| host.activation(&pack.plugin).is_some())
            .cloned()
            .collect()
    }

    pub(crate) fn logs(&self, id: &PluginId) -> Vec<PluginLogEntry> {
        self.host().plugin_logs(id)
    }

    pub(crate) fn clear_logs(&self, id: &PluginId) {
        self.host().clear_plugin_logs(id);
    }

    /// Returns user-granted outbound fetch hosts for `id`.
    pub(crate) fn fetch_hosts(&self, id: &PluginId) -> Vec<HostPattern> {
        self.fetch_hosts
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
            .cloned()
            .unwrap_or_default()
    }

    /// Replaces user-granted outbound fetch hosts for `id` (takes effect immediately).
    pub(crate) fn set_fetch_hosts(
        &self,
        id: &PluginId,
        hosts: Vec<HostPattern>,
    ) -> Result<(), ServiceError> {
        let host = self.host();
        let Some(plugin) = host.plugin(id) else {
            return Err(ServiceError::new(
                "plugin_not_found",
                format!("plugin `{id}` is not installed"),
            ));
        };
        if !plugin.descriptor().permissions().fetch_user_hosts && !hosts.is_empty() {
            return Err(ServiceError::new(
                "fetch_user_hosts_not_declared",
                format!("plugin `{id}` does not declare `fetchUserHosts` permission"),
            ));
        }
        let mut unique = Vec::new();
        for pattern in hosts {
            if !unique.contains(&pattern) {
                unique.push(pattern);
            }
        }
        {
            let mut guard = self
                .fetch_hosts
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            if unique.is_empty() {
                guard.remove(id);
            } else {
                guard.insert(id.clone(), unique.clone());
            }
        }
        let summary = if unique.is_empty() {
            "Cleared user-authorized fetch hosts".to_owned()
        } else {
            let list: Vec<String> = unique.iter().map(ToString::to_string).collect();
            format!("Authorized outbound hosts: {}", list.join(", "))
        };
        host.push_log(id, PluginLogLevel::Info, summary);
        self.bus.publish(BusEvent::PluginChanged { id: id.clone() });
        Ok(())
    }

    /// Returns any privilege escalations introduced by `preview` relative to the currently
    /// installed plugin of the same id (empty for fresh installs or non-escalating updates).
    pub(crate) fn permission_deltas_for(&self, preview: &InstallPreview) -> Vec<PermissionDelta> {
        let host = self.host();
        let Some(existing) = host.plugin(preview.descriptor.id()) else {
            return Vec::new();
        };
        preview
            .descriptor
            .permissions()
            .added_over(existing.descriptor().permissions())
    }

    pub(crate) fn set_enabled(&self, id: &PluginId, enabled: bool) -> Result<(), ServiceError> {
        let changes = self.lock_changes();
        if self.host().plugin(id).is_none() {
            return Err(ServiceError::new(
                "plugin_not_found",
                format!("plugin `{id}` is not installed"),
            ));
        }
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if enabled {
                guard.disabled.remove(id);
            } else {
                guard.disabled.insert(id.clone());
            }
        }
        self.reload_locked(&changes, |retry| retry == id);
        drop(changes);
        self.bus.publish(BusEvent::PluginChanged { id: id.clone() });
        Ok(())
    }

    pub(crate) fn set_order(&self, order: Vec<PluginId>) {
        let changes = self.lock_changes();
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.order = order;
        }
        self.reload_locked(&changes, |_| false);
        drop(changes);
        self.bus.publish(BusEvent::PluginsReloaded);
    }

    pub(crate) fn inspect_archive(&self, path: &Path) -> Result<InstallPreview, ServiceError> {
        inspect_archive(path)
            .map_err(|e| ServiceError::new("invalid_plugin_archive", e.to_string()))
    }

    pub(crate) fn install_archive(&self, path: &Path) -> Result<PluginSummary, ServiceError> {
        let dir = self.require_plugins_dir()?;
        let changes = self.lock_changes();
        let trust = self.install_trust(path)?;
        let installed = install_from_archive(path, dir, trust)
            .map_err(|e| ServiceError::new("plugin_install_failed", e.to_string()))?;
        let id = installed.descriptor.id().clone();
        self.reload_locked(&changes, |retry| retry == &id);
        drop(changes);
        self.bus.publish(BusEvent::PluginChanged { id: id.clone() });
        self.summaries()
            .into_iter()
            .find(|s| s.id == id)
            .ok_or_else(|| {
                ServiceError::new("plugin_not_found", format!("plugin `{id}` not loaded"))
            })
    }

    pub(crate) fn install_dir(&self, path: &Path) -> Result<PluginSummary, ServiceError> {
        let dir = self.require_plugins_dir()?;
        let changes = self.lock_changes();
        let installed = install_from_dir(path, dir)
            .map_err(|e| ServiceError::new("plugin_install_failed", e.to_string()))?;
        let id = installed.descriptor.id().clone();
        self.reload_locked(&changes, |retry| retry == &id);
        drop(changes);
        self.bus.publish(BusEvent::PluginChanged { id: id.clone() });
        self.summaries()
            .into_iter()
            .find(|s| s.id == id)
            .ok_or_else(|| {
                ServiceError::new("plugin_not_found", format!("plugin `{id}` not loaded"))
            })
    }

    pub(crate) fn add_dev_dir(&self, path: PathBuf) -> Result<(), ServiceError> {
        if !path.join("plugin.json").is_file() {
            return Err(ServiceError::new(
                "invalid_plugin_dir",
                format!("`{}` does not contain `plugin.json`", path.display()),
            ));
        }
        let changes = self.lock_changes();
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if !guard.dev_dirs.contains(&path) {
                guard.dev_dirs.push(path);
            }
        }
        self.reload_locked(&changes, |_| false);
        drop(changes);
        self.bus.publish(BusEvent::PluginsReloaded);
        Ok(())
    }

    pub(crate) fn uninstall(&self, id: &PluginId) -> Result<bool, ServiceError> {
        if let Some(plugin) = self.host().plugin(id)
            && plugin.is_bundled()
        {
            return Err(ServiceError::new(
                "cannot_uninstall_bundled",
                format!("bundled plugin `{id}` cannot be uninstalled (disable it instead)"),
            ));
        }
        let dir = self.require_plugins_dir()?;
        let changes = self.lock_changes();
        let removed = uninstall_plugin(id, dir, self.data_dir.as_deref())
            .map_err(|e| ServiceError::new("plugin_uninstall_failed", e.to_string()))?;
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.disabled.remove(id);
            guard.order.retain(|x| x != id);
        }
        self.fetch_hosts
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
        self.reload_locked(&changes, |_| false);
        drop(changes);
        self.bus.publish(BusEvent::PluginChanged { id: id.clone() });
        Ok(removed)
    }

    pub(crate) fn repositories(&self) -> Vec<String> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .repositories
            .clone()
    }

    pub(crate) fn set_repositories(&self, urls: Vec<String>) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .repositories = urls;
    }

    pub(crate) fn check_updates(&self) -> Vec<PluginUpdate> {
        let repos = self.official_repository.iter().cloned().chain(
            self.repositories()
                .into_iter()
                .filter(|url| Some(url) != self.official_repository.as_ref()),
        );
        let installed: Vec<(PluginId, mitmora_plugin_api::Version)> = self
            .host()
            .plugins()
            .iter()
            .filter(|p| !p.is_bundled())
            .map(|p| {
                (
                    p.descriptor().id().clone(),
                    p.descriptor().version().clone(),
                )
            })
            .collect();
        let mut updates = Vec::new();
        for url in repos {
            let text = official::read_index(&self.fetcher, &url);
            match text.and_then(|json| RepositoryIndex::parse(&json).map_err(|e| e.to_string())) {
                Ok(index) => updates.extend(index.find_updates(&installed, &API_VERSION, &url)),
                Err(err) => {
                    tracing::warn!(repo = %url, %err, "failed to check plugin repository");
                }
            }
        }
        updates
    }

    /// Verifies archives in the official namespace against the official index.
    fn install_trust(&self, path: &Path) -> Result<InstallTrust, ServiceError> {
        let preview = self.inspect_archive(path)?;
        if !preview.descriptor.id().is_official() {
            return Ok(InstallTrust::ThirdParty);
        }
        let index = self
            .official_repository
            .as_deref()
            .unwrap_or(crate::OFFICIAL_PLUGIN_REPOSITORY);
        official::verify(&self.fetcher, index, path, &preview)?;
        Ok(InstallTrust::VerifiedOfficial)
    }

    /// The user's plugin choices, for `settings.json`.
    pub(crate) fn settings(&self) -> PluginSettings {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let fetch_hosts = self
            .fetch_hosts
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        PluginSettings {
            disabled: state.disabled.clone(),
            order: state.order.clone(),
            repositories: state.repositories.clone(),
            fetch_hosts,
        }
    }

    pub(crate) fn official_repository(&self) -> Option<&str> {
        self.official_repository.as_deref()
    }

    /// HTTP client shared by repository checks and the application update check.
    pub(crate) fn fetcher(&self) -> &RuntimePluginFetcher {
        &self.fetcher
    }

    pub(crate) fn dev_dirs(&self) -> Vec<PathBuf> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .dev_dirs
            .clone()
    }

    fn require_plugins_dir(&self) -> Result<&Path, ServiceError> {
        self.plugins_dir.as_deref().ok_or_else(|| {
            ServiceError::new(
                "plugins_dir_unconfigured",
                "no managed plugins directory is configured on this runtime",
            )
        })
    }
}

fn build_host(
    bundled: &[Arc<dyn BuiltinPlugin>],
    plugins_dir: Option<&Path>,
    data_dir: Option<&Path>,
    state: &MutableState,
    script_limits: ScriptLimits,
    callbacks: &ScriptHostCallbacks,
    preserved_logs: HashMap<PluginId, Arc<mitmora_plugins::PluginLogBuffer>>,
) -> PluginHost {
    let mut builder = PluginHost::builder()
        .script_limits(script_limits)
        .callbacks(callbacks.clone())
        .preserve_logs(preserved_logs);
    for plugin in bundled {
        builder = builder.bundled(Arc::clone(plugin));
    }
    if let Some(dir) = plugins_dir {
        builder = builder.scan_dir(dir.to_path_buf());
    }
    for dev in &state.dev_dirs {
        builder = builder.external_dir(dev.clone());
    }
    if let Some(data) = data_dir {
        builder = builder.data_dir(data.to_path_buf());
    }
    for id in &state.disabled {
        builder = builder.disable(id.clone());
    }
    for id in &state.quarantined {
        builder = builder.quarantine(id.clone());
    }
    if !state.order.is_empty() {
        builder = builder.order(state.order.clone());
    }
    let host = builder.build();
    report(&host);
    host
}

fn apply_rules(rule_options: &RuleOptions, host: &PluginHost, hook: &RulesHook) {
    match compile_rules(rule_options, host) {
        Ok(rules) => hook.set(rules),
        Err(err) => {
            tracing::error!(%err, "failed to rebuild base rules during plugin reload");
            if !rule_options.groups.is_empty() {
                let mut fallback = rule_options.clone();
                fallback.groups.clear();
                if let Ok(rules) = compile_rules(&fallback, host) {
                    tracing::warn!("applied base rules without rule groups after reload failure");
                    hook.set(rules);
                }
            }
        }
    }
}

fn compile_rules(rule_options: &RuleOptions, host: &PluginHost) -> Result<Rules, crate::RuleError> {
    let mut rules = Rules::new(rule_options)?;
    for loaded in host.rules() {
        let Some(activation) = host.activation(&loaded.plugin) else {
            continue;
        };
        let added = plugin_rule(loaded).and_then(|rule| {
            rules
                .add_conditional_rule(rule, move || activation.is_active())
                .map_err(|e| e.to_string())
        });
        if let Err(error) = added {
            tracing::warn!(plugin = %loaded.plugin, rule = %loaded.rule.id, %error, "rule skipped");
        }
    }
    Ok(rules)
}

fn report(host: &PluginHost) {
    for rejected in host.rejected() {
        tracing::error!(source = %rejected.source, error = %rejected.error, "plugin rejected");
    }
    for plugin in host.plugins() {
        let id = plugin.descriptor().id();
        if let PluginStatus::Failed(failure) = plugin.status() {
            tracing::error!(plugin = %id, ?failure, "plugin failed to load");
        }
        for warning in plugin.warnings() {
            tracing::warn!(plugin = %id, "{warning}");
        }
    }
}

/// The engine form of a plugin's rule, resolving plugin files relative to `loaded.plugin_root`
/// with symlink containment checks (FR-PLUG-012).
fn plugin_rule(loaded: &LoadedRule) -> Result<Rule, String> {
    let resolve_file = |file: &mitmora_plugin_api::ResourcePath| -> Result<PathBuf, String> {
        let Some(root) = &loaded.plugin_root else {
            return Err(format!(
                "`{file}`: only installed plugins can provide files"
            ));
        };
        resolve_plugin_path(root, file)
    };
    let kind = match &loaded.rule.action {
        RuleAction::MapLocal { url, file } => RuleKind::MapLocal {
            url: url.clone(),
            path: resolve_file(file)?,
        },
        RuleAction::MapRemote { url, replacement } => RuleKind::MapRemote {
            url: url.clone(),
            replacement: replacement.clone(),
        },
        RuleAction::ModifyHeaders {
            name,
            value: _,
            file: Some(file),
        } => RuleKind::ModifyHeaders {
            name: name.clone(),
            value: Some(Replacement::File(resolve_file(file)?)),
        },
        RuleAction::ModifyHeaders { name, value, .. } => RuleKind::ModifyHeaders {
            name: name.clone(),
            value: value.as_ref().map(|value| literal(value)),
        },
        RuleAction::ModifyBody {
            pattern,
            replacement: _,
            file: Some(file),
        } => RuleKind::ModifyBody {
            pattern: pattern.clone(),
            replacement: Replacement::File(resolve_file(file)?),
        },
        RuleAction::ModifyBody {
            pattern,
            replacement,
            ..
        } => RuleKind::ModifyBody {
            pattern: pattern.clone(),
            replacement: literal(replacement.as_deref().unwrap_or_default()),
        },
        RuleAction::Block { status } => RuleKind::Block { status: *status },
        other => return Err(format!("unsupported rule {other:?}")),
    };
    Ok(Rule {
        name: format!("{}/{}", loaded.plugin, loaded.rule.id),
        filter: loaded.filter.clone(),
        kind,
    })
}

fn literal(text: &str) -> Replacement {
    Replacement::Literal(text.as_bytes().to_vec().into())
}
