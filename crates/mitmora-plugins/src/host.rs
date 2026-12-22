//! The plugin registry: loads bundled, resource and QuickJS script plugins, resolves
//! dependencies, validates resources and answers which extensions are active.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError};

use mitmora_contentview::{Line, Span, TokenKind, View};
use mitmora_filter::Filter;
use mitmora_plugin_api::{
    API_VERSION, Descriptor, Error as DescriptorError, ExtensionPointName, FlowAccess, Origin,
    PluginId, PluginKind, RawExtension, RuleDecl, UiNode, Version,
};
use serde::Deserialize;

use crate::PluginActivation;
use crate::body::MAX_SCRIPT_BODY_BYTES;
use crate::builtin::{BuiltinPlugin, FlowHookHandler};
use crate::bus::BusEvent;
use crate::dispatch::{FlowHookAddon, Hook};
use crate::resolve::{LoadFailure, PluginStatus, resolve};
use crate::resources::{
    LoadedKeymap, LoadedLocale, LoadedTheme, load_external_resources, read_plugin_text,
};
use crate::script::{
    ExtensionSnapshot, ExtensionSnapshotEntry, ScriptError, ScriptHostCallbacks, ScriptLimits,
    ScriptRuntime,
};
use crate::script_flow::ScriptFlowHook;
use crate::storage::{PluginLogBuffer, PluginLogEntry, PluginLogLevel, PluginStorage};
use crate::util;
use crate::watch::DirFingerprint;

/// Maximum JavaScript entry file size accepted for a script plugin (4 MiB).
const MAX_SCRIPT_BYTES: usize = 4 << 20;
/// Maximum number of flows accepted from a single `mitmora.importer` invocation.
pub const MAX_IMPORTED_FLOWS: usize = 5_000;
/// Maximum byte length accepted from a `mitmora.exporter` output (16 MiB).
pub const MAX_EXPORT_BYTES: usize = 16 << 20;

/// Bytes returned by a `mitmora.exporter` script handler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginExportData {
    /// Raw exported bytes (UTF-8 text or decoded Base64 binary).
    pub bytes: Vec<u8>,
    /// Optional suggested file name returned by the script.
    pub filename: Option<String>,
    /// Optional MIME type returned by the script.
    pub mime_type: Option<String>,
}

/// One HTTP flow returned by a `mitmora.importer` script handler.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedFlowSpec {
    /// HTTP request method (defaults to `GET`).
    #[serde(default = "default_import_method")]
    pub method: String,
    /// Full request URL (`http://...` or `https://...`).
    pub url: String,
    /// Optional request headers.
    #[serde(default)]
    pub request_headers: Vec<(String, String)>,
    /// Optional UTF-8 request body.
    #[serde(default)]
    pub request_body_text: Option<String>,
    /// Optional Base64-encoded binary request body.
    #[serde(default)]
    pub request_body_base64: Option<String>,
    /// Optional response status code (omit for request-only flows).
    #[serde(default)]
    pub status_code: Option<u16>,
    /// Optional response reason phrase.
    #[serde(default)]
    pub reason: Option<String>,
    /// Optional response headers.
    #[serde(default)]
    pub response_headers: Vec<(String, String)>,
    /// Optional UTF-8 response body.
    #[serde(default)]
    pub response_body_text: Option<String>,
    /// Optional Base64-encoded binary response body.
    #[serde(default)]
    pub response_body_base64: Option<String>,
    /// Optional flow comment.
    #[serde(default)]
    pub comment: Option<String>,
    /// Optional flow marker.
    #[serde(default)]
    pub mark: Option<String>,
    /// Optional Unix timestamp in seconds.
    #[serde(default)]
    pub timestamp: Option<f64>,
}

fn default_import_method() -> String {
    "GET".to_owned()
}

/// A plugin whose descriptor could not even be read.
#[derive(Debug)]
pub struct Rejected {
    /// Where it came from (`bundled plugin 3`, or a directory path).
    pub source: String,
    /// What is wrong with its descriptor.
    pub error: DescriptorError,
}

/// A `mitmora.rule` of a loaded plugin, with its filter compiled and optional plugin directory.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct LoadedRule {
    /// The plugin providing the rule.
    pub plugin: PluginId,
    /// Root directory of the plugin on disk (present for external plugins so rule files resolve).
    pub plugin_root: Option<PathBuf>,
    /// The rule as declared.
    pub rule: RuleDecl,
    /// Its `match`; `None` selects every flow.
    pub filter: Option<Filter>,
}

enum PluginBackend {
    Bundled(Arc<dyn BuiltinPlugin>),
    External {
        root: PathBuf,
        script: Option<Script>,
    },
}

/// A running script and the files it was started from.
#[derive(Clone)]
struct Script {
    runtime: Arc<ScriptRuntime>,
    files: DirFingerprint,
}

/// A plugin known to the host, loaded or not.
pub struct Plugin {
    descriptor: Descriptor,
    backend: PluginBackend,
    status: PluginStatus,
    warnings: Vec<String>,
    logs: Arc<PluginLogBuffer>,
    activation: Option<PluginActivation>,
}

impl std::fmt::Debug for Plugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Plugin")
            .field("id", self.descriptor.id())
            .field("kind", &self.descriptor.kind())
            .field("status", &self.status)
            .field("warnings", &self.warnings)
            .finish_non_exhaustive()
    }
}

impl Plugin {
    /// The activation lease, when this plugin was resolved and loaded.
    pub fn activation(&self) -> Option<&PluginActivation> {
        self.activation.as_ref()
    }

    /// Whether the plugin and all required dependencies are available.
    pub fn is_active(&self) -> bool {
        self.activation().is_some_and(PluginActivation::is_active)
    }

    /// Its descriptor.
    pub fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    /// Whether it runs.
    pub fn status(&self) -> &PluginStatus {
        &self.status
    }

    /// Problems that did not stop it from loading, such as an extension whose point is
    /// unavailable.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Directory on disk for external plugins (`None` for bundled plugins).
    pub fn root_dir(&self) -> Option<&Path> {
        match &self.backend {
            PluginBackend::Bundled(_) => None,
            PluginBackend::External { root, .. } => Some(root.as_path()),
        }
    }

    /// Whether this plugin is a bundled (built-in) plugin.
    pub fn is_bundled(&self) -> bool {
        matches!(self.backend, PluginBackend::Bundled(_))
    }

    /// Recorded log entries for this plugin.
    pub fn logs(&self) -> Vec<PluginLogEntry> {
        self.logs.snapshot()
    }

    /// Whether a script plugin was auto-disabled due to consecutive runtime failures.
    pub fn is_auto_disabled(&self) -> bool {
        self.status == PluginStatus::Failed(LoadFailure::AutoDisabled)
            || match &self.backend {
                PluginBackend::External {
                    script: Some(script),
                    ..
                } => script.runtime.is_auto_disabled(),
                _ => false,
            }
    }

    /// Why calls to this unavailable plugin are refused.
    fn refusal(&self) -> ScriptError {
        if self.is_auto_disabled() {
            ScriptError::AutoDisabled
        } else {
            ScriptError::Closed
        }
    }

    fn script_runtime(&self) -> Option<Arc<ScriptRuntime>> {
        match &self.backend {
            PluginBackend::External {
                script: Some(script),
                ..
            } => Some(Arc::clone(&script.runtime)),
            _ => None,
        }
    }
}

enum CandidateSource {
    Bundled(Arc<dyn BuiltinPlugin>),
    ExternalDir {
        root: PathBuf,
        /// Taken before anything was read, so a change made meanwhile shows next time.
        files: DirFingerprint,
    },
}

/// Reads the descriptor of the external plugin in `root`.
fn read_external(root: PathBuf) -> Result<(Descriptor, CandidateSource), Rejected> {
    let files = DirFingerprint::scan(std::slice::from_ref(&root));
    let descriptor = fs::read_to_string(root.join("plugin.json"))
        .map_err(|error| {
            DescriptorError::Invalid(vec![mitmora_plugin_api::Issue {
                path: "plugin.json".into(),
                message: error.to_string(),
            }])
        })
        .and_then(|text| Descriptor::parse(&text, Origin::External));
    match descriptor {
        Ok(descriptor) => Ok((descriptor, CandidateSource::ExternalDir { root, files })),
        Err(error) => Err(Rejected {
            source: root.display().to_string(),
            error,
        }),
    }
}

/// What a host takes over from the one it replaces.
#[derive(Default)]
struct Inherited {
    logs: HashMap<PluginId, Arc<PluginLogBuffer>>,
    /// Scripts that keep running, with everything they hold in memory, if their files have not
    /// changed.
    scripts: HashMap<PluginId, Script>,
    storage: PluginStorage,
    /// Shared with the scripts that keep running.
    extensions: Arc<ExtensionSnapshot>,
}

/// Collects bundled and external plugins, then loads them with [`PluginHostBuilder::build`].
#[derive(Default)]
pub struct PluginHostBuilder {
    bundled: Vec<Arc<dyn BuiltinPlugin>>,
    external_dirs: Vec<PathBuf>,
    scan_dirs: Vec<PathBuf>,
    disabled: BTreeSet<PluginId>,
    quarantined: BTreeSet<PluginId>,
    order_override: Vec<PluginId>,
    script_limits: ScriptLimits,
    callbacks: ScriptHostCallbacks,
    inherited: Inherited,
}

impl PluginHostBuilder {
    /// Adds a bundled plugin. Plugins are considered in the order they are added.
    pub fn bundled(mut self, plugin: Arc<dyn BuiltinPlugin>) -> Self {
        self.bundled.push(plugin);
        self
    }

    /// Adds a single external plugin directory containing `plugin.json`.
    pub fn external_dir(mut self, dir: PathBuf) -> Self {
        self.external_dirs.push(dir);
        self
    }

    /// Scans `dir` for immediate subdirectories containing `plugin.json`.
    pub fn scan_dir(mut self, dir: PathBuf) -> Self {
        self.scan_dirs.push(dir);
        self
    }

    /// Keeps the plugin with this id from loading, as the user chose.
    pub fn disable(mut self, id: PluginId) -> Self {
        self.disabled.insert(id);
        self
    }

    /// Keeps a failing script stopped when rebuilding for unrelated plugin changes.
    pub fn quarantine(mut self, id: PluginId) -> Self {
        self.quarantined.insert(id);
        self
    }

    /// Sets user-preferred priority order (dependencies still always load before dependents).
    pub fn order(mut self, ids: Vec<PluginId>) -> Self {
        self.order_override = ids;
        self
    }

    /// Sets the directory where per-plugin private KV storage files are persisted.
    pub fn data_dir(mut self, dir: PathBuf) -> Self {
        self.inherited.storage = PluginStorage::new(Some(dir));
        self
    }

    /// Overrides default QuickJS resource limits (memory, stack, per-call timeout).
    pub fn script_limits(mut self, limits: ScriptLimits) -> Self {
        self.script_limits = limits;
        self
    }

    /// Supplies host callbacks (`MessageBus`, clipboard, restricted `fetch`) for script plugins.
    pub fn callbacks(mut self, callbacks: ScriptHostCallbacks) -> Self {
        self.callbacks = callbacks;
        self
    }

    /// Builds the successor of `previous`, which must have had the same limits and callbacks.
    /// Logs and storage carry over, and scripts keep running unless their files have changed or
    /// they were stopped. Takes the place of [`data_dir`](Self::data_dir).
    pub fn replacing(mut self, previous: &PluginHost) -> Self {
        self.inherited = Inherited {
            logs: previous
                .plugins
                .iter()
                .map(|plugin| (plugin.descriptor.id().clone(), Arc::clone(&plugin.logs)))
                .collect(),
            scripts: previous
                .plugins
                .iter()
                .filter(|plugin| !plugin.is_auto_disabled())
                .filter_map(|plugin| match &plugin.backend {
                    PluginBackend::External { script, .. } => {
                        Some((plugin.descriptor.id().clone(), script.clone()?))
                    }
                    PluginBackend::Bundled(_) => None,
                })
                .collect(),
            storage: previous.storage.clone(),
            extensions: Arc::clone(&previous.extensions),
        };
        self
    }

    /// Starts every script anew, also those that could keep running.
    pub fn restart_scripts(mut self) -> Self {
        self.inherited.scripts.clear();
        self
    }

    /// Loads every plugin that can load, against this build's [`API_VERSION`].
    pub fn build(self) -> PluginHost {
        self.build_for(&API_VERSION)
    }

    fn build_for(self, api: &Version) -> PluginHost {
        let mut rejected = Vec::new();
        let mut candidates: Vec<(Descriptor, CandidateSource)> = Vec::new();

        for (index, implementation) in self.bundled.into_iter().enumerate() {
            match Descriptor::parse(implementation.descriptor(), Origin::Bundled) {
                Ok(descriptor) => {
                    candidates.push((descriptor, CandidateSource::Bundled(implementation)));
                }
                Err(error) => rejected.push(Rejected {
                    source: format!("bundled plugin {index}"),
                    error,
                }),
            }
        }

        let mut dev_ids = HashSet::new();
        for dir in self.external_dirs {
            match read_external(dir) {
                Ok(candidate) => {
                    dev_ids.insert(candidate.0.id().clone());
                    candidates.push(candidate);
                }
                Err(unreadable) => rejected.push(unreadable),
            }
        }

        let mut scanned_dirs = Vec::new();
        for parent in &self.scan_dirs {
            if let Ok(entries) = fs::read_dir(parent) {
                let mut found: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    // Dot-directories hold staged or backed-up installs that are not committed.
                    .filter(|p| !is_hidden_dir(p) && p.is_dir() && p.join("plugin.json").is_file())
                    .collect();
                found.sort();
                scanned_dirs.extend(found);
            }
        }

        for dir in scanned_dirs {
            match read_external(dir) {
                // Explicitly passed development directories (`--plugin`) override installed
                // copies with the same ID instead of failing with `DuplicateId`.
                Ok((descriptor, _)) if dev_ids.contains(descriptor.id()) => {}
                Ok(candidate) => candidates.push(candidate),
                Err(unreadable) => rejected.push(unreadable),
            }
        }

        if !self.order_override.is_empty() {
            let rank: HashMap<&PluginId, usize> = self
                .order_override
                .iter()
                .enumerate()
                .map(|(idx, id)| (id, idx))
                .collect();
            candidates.sort_by_key(|(desc, _)| rank.get(desc.id()).copied().unwrap_or(usize::MAX));
        }

        let mut seen = HashSet::new();
        let mut filters = Vec::new();
        let mut preset = Vec::new();
        for (descriptor, _) in &candidates {
            let compiled = compile_filters(descriptor);
            let status = if !seen.insert(descriptor.id().clone()) {
                Some(PluginStatus::Failed(LoadFailure::DuplicateId))
            } else if descriptor.check_compatibility(api).is_err() {
                Some(PluginStatus::Failed(LoadFailure::Incompatible {
                    required: descriptor.compatibility().api_version.clone(),
                    provided: api.clone(),
                }))
            } else if let Err(failure) = &compiled {
                Some(PluginStatus::Failed(failure.clone()))
            } else if self.disabled.contains(descriptor.id()) {
                Some(PluginStatus::Disabled)
            } else if self.quarantined.contains(descriptor.id()) {
                Some(PluginStatus::Failed(LoadFailure::AutoDisabled))
            } else {
                None
            };
            filters.push(compiled.unwrap_or_default());
            preset.push(status);
        }
        let Inherited {
            logs: inherited_logs,
            scripts: mut inherited_scripts,
            storage,
            extensions: extensions_snapshot,
        } = self.inherited;
        let logs: Vec<Arc<PluginLogBuffer>> = candidates
            .iter()
            .map(|(desc, _)| inherited_logs.get(desc.id()).cloned().unwrap_or_default())
            .collect();

        // Scripts start in load order. A script that fails to start fails like an unmet
        // dependency, so the plugins requiring it do not load either: resolve
        // again with the failure and go on from there.
        let mut scripts: Vec<Option<Result<Script, String>>> =
            candidates.iter().map(|_| None).collect();
        let resolution = loop {
            let descriptors: Vec<&Descriptor> = candidates.iter().map(|(d, _)| d).collect();
            let resolution = resolve(&descriptors, preset.clone());
            // Keep the discovery snapshot populated before spawning scripts so top-level init
            // code calling `mitmora.extensions.list` sees the currently resolved plugins.
            populate_provisional_snapshot(&extensions_snapshot, &candidates, &resolution.order);
            let failed = resolution.order.iter().copied().find_map(|index| {
                let (descriptor, source) = &candidates[index];
                let CandidateSource::ExternalDir { root, files } = source else {
                    return None;
                };
                if descriptor.kind() != PluginKind::Script || scripts[index].is_some() {
                    return None;
                }
                let running = inherited_scripts
                    .remove(descriptor.id())
                    .filter(|script| script.files == *files);
                let started = match running {
                    Some(script) => Ok(script),
                    None => spawn_script_plugin(
                        descriptor,
                        root,
                        &storage,
                        self.script_limits,
                        Arc::clone(&logs[index]),
                        self.callbacks.clone(),
                        Arc::clone(&extensions_snapshot),
                    )
                    .map(|runtime| Script {
                        runtime: Arc::new(runtime),
                        files: files.clone(),
                    }),
                };
                let failure = started.as_ref().err().cloned();
                scripts[index] = Some(started);
                failure.map(|message| (index, message))
            });
            match failed {
                Some((index, message)) => {
                    preset[index] = Some(PluginStatus::Failed(LoadFailure::ScriptInit(message)));
                }
                None => break resolution,
            }
        };

        let mut plugins: Vec<Plugin> = candidates
            .into_iter()
            .zip(resolution.statuses)
            .zip(scripts)
            .zip(logs)
            .map(|((((descriptor, source), status), script), logs)| {
                let backend = match source {
                    CandidateSource::Bundled(implementation) => {
                        PluginBackend::Bundled(implementation)
                    }
                    CandidateSource::ExternalDir { root, .. } => PluginBackend::External {
                        root,
                        script: script
                            .and_then(Result::ok)
                            .filter(|_| status == PluginStatus::Loaded),
                    },
                };
                Plugin {
                    descriptor,
                    backend,
                    status,
                    warnings: Vec::new(),
                    logs,
                    activation: None,
                }
            })
            .collect();

        PluginHost::assemble(
            &mut plugins,
            resolution.order,
            filters,
            rejected,
            extensions_snapshot,
            storage,
        )
    }
}

fn spawn_script_plugin(
    descriptor: &Descriptor,
    root: &Path,
    storage: &PluginStorage,
    limits: ScriptLimits,
    logs: Arc<PluginLogBuffer>,
    callbacks: ScriptHostCallbacks,
    extensions_snapshot: Arc<ExtensionSnapshot>,
) -> Result<ScriptRuntime, String> {
    let main = descriptor
        .main()
        .ok_or_else(|| "script plugin is missing `main`".to_owned())?;
    let source = read_plugin_text(root, main, MAX_SCRIPT_BYTES)?;
    let kv = storage.open(descriptor.id());
    ScriptRuntime::spawn_with_context(
        descriptor.id().clone(),
        source,
        descriptor.permissions().clone(),
        limits,
        kv,
        logs,
        callbacks,
        Some(root.to_path_buf()),
        Some(extensions_snapshot),
    )
    .map_err(|e| e.to_string())
}

/// The compiled `match` filters of a plugin.
#[derive(Debug, Default)]
struct Compiled {
    hooks: Vec<Filter>,
    rules: Vec<Option<Filter>>,
}

fn compile_filters(descriptor: &Descriptor) -> Result<Compiled, LoadFailure> {
    let compile = |id: &str, filter: &str| {
        Filter::parse(filter).map_err(|error| LoadFailure::InvalidFilter {
            extension: id.to_owned(),
            error,
        })
    };
    let hooks = descriptor
        .flow_hooks()
        .iter()
        .map(|hook| compile(hook.id.as_str(), &hook.filter))
        .collect::<Result<_, _>>()?;
    let rules = descriptor
        .rules()
        .iter()
        .map(|rule| {
            let filter = rule.filter.as_deref();
            filter
                .map(|filter| compile(rule.id.as_str(), filter))
                .transpose()
        })
        .collect::<Result<_, _>>()?;
    Ok(Compiled { hooks, rules })
}

/// The loaded plugins and what they provide.
pub struct PluginHost {
    plugins: Vec<Plugin>,
    /// Indices of loaded plugins, dependencies first.
    order: Vec<usize>,
    /// Shared by the contributions and in-flight calls of this generation.
    retired: Arc<AtomicBool>,
    flow_hooks: Arc<FlowHookAddon>,
    rules: Vec<LoadedRule>,
    locales: Vec<LoadedLocale>,
    themes: Vec<LoadedTheme>,
    keymaps: Vec<LoadedKeymap>,
    rejected: Vec<Rejected>,
    /// What scripts see of the extensions of other plugins.
    extensions: Arc<ExtensionSnapshot>,
    storage: PluginStorage,
}

impl std::fmt::Debug for PluginHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PluginHost")
            .field("plugins", &self.plugins)
            .field("rejected", &self.rejected)
            .finish_non_exhaustive()
    }
}

impl PluginHost {
    /// Starts collecting plugins.
    pub fn builder() -> PluginHostBuilder {
        PluginHostBuilder::default()
    }

    fn assemble(
        plugins: &mut Vec<Plugin>,
        order: Vec<usize>,
        mut filters: Vec<Compiled>,
        rejected: Vec<Rejected>,
        extensions: Arc<ExtensionSnapshot>,
        storage: PluginStorage,
    ) -> Self {
        let retired = Arc::new(AtomicBool::new(false));
        let mut activations: HashMap<PluginId, PluginActivation> = HashMap::new();
        let mut hooks = Vec::new();
        let mut rules = Vec::new();
        let mut locales = Vec::new();
        let mut themes = Vec::new();
        let mut keymaps = Vec::new();

        for &index in &order {
            let plugin = &mut plugins[index];
            let required = plugin
                .descriptor
                .depends()
                .iter()
                .filter(|dep| !dep.optional)
                .filter_map(|dep| activations.get(&dep.id));
            let disabled = plugin
                .script_runtime()
                .map(|runtime| runtime.disabled_flag());
            let activation = PluginActivation::new(&retired, disabled, required);
            activations.insert(plugin.descriptor.id().clone(), activation.clone());
            plugin.activation = Some(activation.clone());
            plugin
                .warnings
                .extend(unconsumed_points(&plugin.descriptor));
            let compiled = std::mem::take(&mut filters[index]);
            let id = plugin.descriptor.id().clone();
            let plugin_root = plugin.root_dir().map(Path::to_path_buf);

            if let Some(root) = &plugin_root {
                let res = load_external_resources(&plugin.descriptor, root);
                locales.extend(res.locales);
                themes.extend(res.themes);
                keymaps.extend(res.keymaps);
                plugin.warnings.extend(res.warnings);
            }

            rules.extend(plugin.descriptor.rules().iter().zip(compiled.rules).map(
                |(rule, filter)| LoadedRule {
                    plugin: id.clone(),
                    plugin_root: plugin_root.clone(),
                    rule: rule.clone(),
                    filter,
                },
            ));

            if !plugin.descriptor.flow_hooks().is_empty()
                && plugin.descriptor.permissions().flows == FlowAccess::None
                && plugin.descriptor.kind() == PluginKind::Script
            {
                plugin
                    .warnings
                    .push("flow hooks will not run because `permissions.flows` is `none`".into());
            }
            for (hook, filter) in plugin.descriptor.flow_hooks().iter().zip(compiled.hooks) {
                let handler: Option<Arc<dyn FlowHookHandler>> = match &plugin.backend {
                    PluginBackend::Bundled(b) => b.flow_hook(hook.id.as_str()),
                    PluginBackend::External {
                        script: Some(script),
                        ..
                    } => Some(Arc::new(ScriptFlowHook {
                        id: hook.id.clone(),
                        runtime: Arc::clone(&script.runtime),
                        activation: activation.clone(),
                    })),
                    PluginBackend::External { script: None, .. } => None,
                };
                let Some(handler) = handler else {
                    let warning = format!("flow hook `{}` has no implementation", hook.id);
                    tracing::warn!(plugin = %plugin.descriptor.id(), "{warning}");
                    plugin.warnings.push(warning);
                    continue;
                };
                let entry = Hook {
                    plugin: id.clone(),
                    id: hook.id.clone(),
                    filter,
                    handler,
                    activation: activation.clone(),
                };
                hooks.push((hook.hooks.clone(), entry));
            }
        }
        let active_points = order
            .iter()
            .flat_map(|&index| plugins[index].descriptor.extension_points())
            .map(|point| point.name.clone())
            .collect();
        for &index in &order {
            let plugin = &mut plugins[index];
            plugin
                .warnings
                .extend(inactive_extensions(&plugin.descriptor, &active_points));
        }

        // Populate the live discovery snapshot with active plugins and their auto-disable flags.
        let mut snapshot: BTreeMap<String, Vec<ExtensionSnapshotEntry>> = BTreeMap::new();
        for &index in &order {
            let plugin = &plugins[index];
            let plugin_id = plugin.descriptor.id().as_str();
            let disabled = plugin
                .script_runtime()
                .map(|runtime| runtime.disabled_flag());
            for (point, items) in plugin.descriptor.extensions() {
                if !point.is_core() && !active_points.contains(point) {
                    continue;
                }
                let bucket = snapshot.entry(point.as_str().to_owned()).or_default();
                for ext in items {
                    bucket.push(ExtensionSnapshotEntry {
                        entry: serde_json::json!({
                            "plugin": plugin_id,
                            "extension": ext,
                        }),
                        disabled: disabled.clone(),
                    });
                }
            }
        }
        *extensions.write().unwrap_or_else(PoisonError::into_inner) = snapshot;

        // Record a concise lifecycle entry when a plugin has no prior logs (or failed to load)
        // so users inspecting plugin details see real diagnostics while retaining history across reloads.
        for plugin in plugins.iter() {
            let kind = match plugin.descriptor.kind() {
                PluginKind::Bundled => "bundled",
                PluginKind::Script => "script",
                PluginKind::Resource => "resource",
            };
            let version = plugin.descriptor.version();
            match &plugin.status {
                PluginStatus::Loaded => {
                    if plugin.logs.is_empty() {
                        let ext_count: usize =
                            plugin.descriptor.extensions().values().map(Vec::len).sum();
                        let msg = if ext_count > 0 {
                            format!(
                                "Loaded {kind} plugin v{version} ({ext_count} extension{})",
                                if ext_count == 1 { "" } else { "s" }
                            )
                        } else {
                            format!("Loaded {kind} plugin v{version}")
                        };
                        plugin.logs.push(PluginLogLevel::Info, msg);
                    }
                    for warning in &plugin.warnings {
                        plugin.logs.push(PluginLogLevel::Warn, warning.clone());
                    }
                }
                PluginStatus::Disabled => {
                    if plugin.logs.is_empty() {
                        plugin.logs.push(
                            PluginLogLevel::Info,
                            format!("Plugin v{version} is disabled"),
                        );
                    }
                }
                PluginStatus::Failed(failure) => {
                    plugin
                        .logs
                        .push(PluginLogLevel::Error, format!("Load failed: {failure}"));
                }
            }
        }

        Self {
            plugins: std::mem::take(plugins),
            order,
            retired,
            flow_hooks: Arc::new(FlowHookAddon::new(hooks)),
            rules,
            locales,
            themes,
            keymaps,
            rejected,
            extensions,
            storage,
        }
    }

    /// Every plugin, in the order it was added, whatever its status.
    pub fn plugins(&self) -> &[Plugin] {
        &self.plugins
    }

    /// The plugin with this id.
    pub fn plugin(&self, id: &PluginId) -> Option<&Plugin> {
        self.plugins
            .iter()
            .find(|plugin| plugin.descriptor.id() == id)
    }

    /// An activation lease for a currently available plugin.
    pub fn activation(&self, id: &PluginId) -> Option<PluginActivation> {
        self.plugin(id)?
            .activation()
            .filter(|lease| lease.is_active())
            .cloned()
    }

    /// Plugins whose descriptor could not be read.
    pub fn rejected(&self) -> &[Rejected] {
        &self.rejected
    }

    /// The loaded plugins, dependencies first.
    pub fn loaded(&self) -> impl Iterator<Item = &Plugin> {
        self.order
            .iter()
            .map(|&index| &self.plugins[index])
            .filter(|plugin| plugin.is_active())
    }

    /// Invalidates the old generation when a replacement host is committed.
    pub fn retire(&self) {
        self.retired.store(true, Ordering::Release);
    }

    /// The active extensions of `point`, in load order, with the plugin providing each.
    pub fn extensions<'a>(
        &'a self,
        point: &'a ExtensionPointName,
    ) -> impl Iterator<Item = (&'a PluginId, &'a RawExtension)> + 'a {
        let active = point.is_core()
            || self.loaded().any(|plugin| {
                plugin
                    .descriptor
                    .extension_points()
                    .iter()
                    .any(|decl| decl.name == *point)
            });
        self.loaded()
            .filter(move |_| active)
            .flat_map(move |plugin| {
                let extensions = plugin.descriptor.extensions().get(point);
                let id = plugin.descriptor.id();
                extensions
                    .into_iter()
                    .flatten()
                    .map(move |extension| (id, extension))
            })
    }

    /// The rules of the loaded plugins, in load order.
    pub fn rules(&self) -> &[LoadedRule] {
        &self.rules
    }

    /// Loaded external Fluent locale packs (`mitmora.locale`).
    pub fn locales(&self) -> &[LoadedLocale] {
        &self.locales
    }

    /// Loaded external theme token packs (`mitmora.theme`).
    pub fn themes(&self) -> &[LoadedTheme] {
        &self.themes
    }

    /// Loaded external keymap schemes (`mitmora.keymap`).
    pub fn keymaps(&self) -> &[LoadedKeymap] {
        &self.keymaps
    }

    /// The addon that runs the flow hooks of the loaded plugins; register it with the engine.
    pub fn flow_hooks(&self) -> Arc<FlowHookAddon> {
        Arc::clone(&self.flow_hooks)
    }

    /// Returns recorded log entries for `plugin_id`.
    pub fn plugin_logs(&self, plugin_id: &PluginId) -> Vec<PluginLogEntry> {
        self.plugin(plugin_id).map(Plugin::logs).unwrap_or_default()
    }

    /// Appends a structured log line to `plugin_id`'s bounded log buffer.
    pub fn push_log(
        &self,
        plugin_id: &PluginId,
        level: PluginLogLevel,
        message: impl Into<String>,
    ) {
        if let Some(plugin) = self.plugin(plugin_id) {
            plugin.logs.push(level, message);
        }
    }

    /// Clears recorded logs for `plugin_id`.
    pub fn clear_plugin_logs(&self, plugin_id: &PluginId) {
        if let Some(plugin) = self.plugin(plugin_id) {
            plugin.logs.clear();
        }
    }

    /// Makes a plugin installed again after its data was deleted start without it, even while
    /// something still holds on to the old one.
    pub fn forget_storage(&self, plugin_id: &PluginId) {
        self.storage.forget(plugin_id);
    }

    /// Returns the running QuickJS runtime for a loaded script plugin, if any.
    pub fn script_runtime(&self, plugin_id: &PluginId) -> Option<Arc<ScriptRuntime>> {
        self.plugin(plugin_id)
            .filter(|p| p.is_active())
            .and_then(Plugin::script_runtime)
    }

    /// Calls a script plugin's registered handler in `category` under `id`.
    pub async fn call_script_extension(
        &self,
        plugin_id: &PluginId,
        category: &str,
        id: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, ScriptError> {
        let Some(plugin) = self.plugin(plugin_id) else {
            return Err(ScriptError::Closed);
        };
        if !plugin.is_active() {
            return Err(plugin.refusal());
        }
        let Some(rt) = plugin.script_runtime() else {
            return Err(ScriptError::Closed);
        };
        let result = rt.call(category, id, payload).await?;
        // The plugin may have been stopped while the call ran; its result no longer applies.
        if plugin.is_active() {
            Ok(result)
        } else {
            Err(plugin.refusal())
        }
    }

    /// Synchronously invokes a script plugin handler without requiring a Tokio runtime.
    pub fn call_script_extension_blocking(
        &self,
        plugin_id: &PluginId,
        category: &str,
        id: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, ScriptError> {
        self.call_script_extension_blocking_inner(plugin_id, category, id, payload, false)
    }

    fn call_script_extension_blocking_read_only(
        &self,
        plugin_id: &PluginId,
        category: &str,
        id: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, ScriptError> {
        self.call_script_extension_blocking_inner(plugin_id, category, id, payload, true)
    }

    fn call_script_extension_blocking_inner(
        &self,
        plugin_id: &PluginId,
        category: &str,
        id: &str,
        payload: &serde_json::Value,
        read_only: bool,
    ) -> Result<serde_json::Value, ScriptError> {
        let Some(plugin) = self.plugin(plugin_id) else {
            return Err(ScriptError::Closed);
        };
        if !plugin.is_active() {
            return Err(plugin.refusal());
        }
        let Some(rt) = plugin.script_runtime() else {
            return Err(ScriptError::Closed);
        };
        let result = if read_only {
            rt.call_blocking_read_only(category, id, payload)?
        } else {
            rt.call_blocking(category, id, payload)?
        };
        if plugin.is_active() {
            Ok(result)
        } else {
            Err(plugin.refusal())
        }
    }

    fn require_flow_read(&self, plugin_id: &PluginId, point: &str) -> Result<(), ScriptError> {
        let Some(plugin) = self.plugin(plugin_id) else {
            return Err(ScriptError::Closed);
        };
        if plugin.descriptor.permissions().flows < FlowAccess::Read {
            return Err(ScriptError::Execution(format!(
                "permission denied: `{point}` requires `flows: read` permission"
            )));
        }
        Ok(())
    }

    /// Finds active `mitmora.bodyCodec` extensions matching `content_encoding` or `content_type`.
    /// Only plugins declaring `permissions.flows >= read` are eligible.
    pub fn find_body_codecs(
        &self,
        content_encoding: Option<&str>,
        content_type: Option<&str>,
    ) -> Vec<(PluginId, String)> {
        let Ok(point) = "mitmora.bodyCodec".parse::<ExtensionPointName>() else {
            return Vec::new();
        };
        let enc_lower = content_encoding
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| !v.is_empty());
        let ct_lower = content_type
            .map(|v| v.split(';').next().unwrap_or(v).trim().to_ascii_lowercase())
            .filter(|v| !v.is_empty());

        let mut matched = Vec::new();
        for (pid, ext) in self.extensions(&point) {
            if self
                .plugin(pid)
                .is_none_or(|p| p.descriptor.permissions().flows < FlowAccess::Read)
            {
                continue;
            }
            let Some(id) = ext.get("id").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let encodings: Vec<String> = ext
                .get("contentEncodings")
                .or_else(|| ext.get("encodings"))
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_ascii_lowercase()))
                .filter(|s| !s.is_empty())
                .collect();
            let types: Vec<String> = ext
                .get("contentTypes")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_ascii_lowercase()))
                .filter(|s| !s.is_empty())
                .collect();

            let enc_ok = enc_lower
                .as_ref()
                .is_some_and(|e| encodings.iter().any(|c| c == e));
            let ct_ok = ct_lower
                .as_ref()
                .is_some_and(|ct| types.iter().any(|pat| mime_pattern_matches(pat, ct)));
            if enc_ok || ct_ok {
                matched.push((pid.clone(), id.to_owned()));
            }
        }
        matched
    }

    /// Invokes a `mitmora.bodyCodec` script handler synchronously in read-only evaluation mode and
    /// returns decoded bytes.
    pub fn invoke_body_codec_blocking(
        &self,
        plugin_id: &PluginId,
        id: &str,
        content_encoding: Option<&str>,
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<Option<Vec<u8>>, ScriptError> {
        self.require_flow_read(plugin_id, "mitmora.bodyCodec")?;
        if body.len() > MAX_SCRIPT_BODY_BYTES {
            return Ok(None);
        }
        // Send either UTF-8 text or Base64 bytes (mutually exclusive) so large bodies stay well
        // within the 16 MiB QuickJS heap during JSON.parse.
        let (body_text, body_base64) = match std::str::from_utf8(body) {
            Ok(text) => (Some(text), None),
            Err(_) => (None, Some(util::base64_encode(body))),
        };
        let payload = serde_json::json!({
            "contentEncoding": content_encoding,
            "contentType": content_type,
            "bodyBase64": body_base64,
            "bodyText": body_text,
            "size": body.len(),
        });
        let val =
            self.call_script_extension_blocking_read_only(plugin_id, "bodyCodec", id, &payload)?;
        if val.is_null() {
            return Ok(None);
        }
        if let Some(text) = val.as_str() {
            if text.len() > util::MAX_CODEC_BYTES {
                return Err(ScriptError::Execution(format!(
                    "bodyCodec output exceeds {} bytes",
                    util::MAX_CODEC_BYTES
                )));
            }
            return Ok(Some(text.as_bytes().to_vec()));
        }
        let parsed: ScriptCodecOutput = serde_json::from_value(val)
            .map_err(|e| ScriptError::Execution(format!("invalid bodyCodec output: {e}")))?;
        match (parsed.body_text, parsed.body_base64) {
            (Some(_), Some(_)) => Err(ScriptError::Execution(
                "bodyCodec cannot return both `bodyText` and `bodyBase64`".into(),
            )),
            (Some(text), None) => {
                if text.len() > util::MAX_CODEC_BYTES {
                    return Err(ScriptError::Execution(format!(
                        "bodyCodec output exceeds {} bytes",
                        util::MAX_CODEC_BYTES
                    )));
                }
                Ok(Some(text.into_bytes()))
            }
            (None, Some(b64)) => util::base64_decode(&b64)
                .map(Some)
                .map_err(ScriptError::Execution),
            (None, None) => Ok(None),
        }
    }

    /// Resolves a `mitmora.filterPredicate` expression (`name`, `name:arg`, `<pluginId>:<id>`,
    /// `<pluginId>:<id>:<arg>`, or `<pluginId>/<id>[:<arg>]`) to `(plugin_id, extension_id, effective_arg)`.
    /// Only plugins declaring `permissions.flows >= read` are eligible.
    pub fn resolve_filter_predicate<'a>(
        &self,
        name: &'a str,
        arg: Option<&'a str>,
    ) -> Option<(PluginId, String, Option<&'a str>)> {
        let point: ExtensionPointName = "mitmora.filterPredicate".parse().ok()?;
        let mut fallback = None;
        for (pid, ext) in self.extensions(&point) {
            if self
                .plugin(pid)
                .is_none_or(|p| p.descriptor.permissions().flows < FlowAccess::Read)
            {
                continue;
            }
            let Some(id) = ext.get("id").and_then(serde_json::Value::as_str) else {
                continue;
            };
            // Support `~ext plugin.id:extId` and `~ext plugin.id:extId:arg` where the filter
            // parser split the first `:` between `name` (plugin id) and `arg` (`extId[:arg]`).
            if pid.as_str() == name
                && let Some(raw_arg) = arg
            {
                if raw_arg == id {
                    return Some((pid.clone(), id.to_owned(), None));
                }
                if let Some(rest) = raw_arg
                    .strip_prefix(id)
                    .and_then(|tail| tail.strip_prefix(':'))
                {
                    return Some((pid.clone(), id.to_owned(), Some(rest)));
                }
            }
            // Support `~ext plugin.id/extId` and `~ext plugin.id/extId:arg`.
            if let Some((ns, ext_id)) = name.split_once('/')
                && pid.as_str() == ns
                && id == ext_id
            {
                return Some((pid.clone(), id.to_owned(), arg));
            }
            let declared_name = ext.get("name").and_then(serde_json::Value::as_str);
            let qualified = format!("{}:{id}", pid.as_str());
            if qualified == name || declared_name == Some(name) {
                return Some((pid.clone(), id.to_owned(), arg));
            }
            if id == name && fallback.is_none() {
                fallback = Some((pid.clone(), id.to_owned(), arg));
            }
        }
        fallback
    }

    /// Resolves a `mitmora.filterPredicate` name (`name`, `id`, `<pluginId>/<id>` or `<pluginId>:<id>`).
    pub fn find_filter_predicate(&self, name: &str) -> Option<(PluginId, String)> {
        let (head, tail) = match name.split_once(':') {
            Some((h, t)) => (h, Some(t)),
            None => (name, None),
        };
        let (pid, id, _) = self.resolve_filter_predicate(head, tail)?;
        Some((pid, id))
    }

    /// Invokes a `mitmora.filterPredicate` script handler synchronously in read-only evaluation mode.
    pub fn invoke_filter_predicate_blocking(
        &self,
        plugin_id: &PluginId,
        id: &str,
        arg: Option<&str>,
        flow: &serde_json::Value,
    ) -> Result<bool, ScriptError> {
        self.require_flow_read(plugin_id, "mitmora.filterPredicate")?;
        let payload = serde_json::json!({
            "arg": arg,
            "flow": flow,
        });
        let val = self.call_script_extension_blocking_read_only(
            plugin_id,
            "filterPredicate",
            id,
            &payload,
        )?;
        Ok(val.as_bool().unwrap_or(false))
    }

    /// Invokes a `mitmora.codeGenerator` script handler and returns generated source text.
    pub async fn invoke_code_generator(
        &self,
        plugin_id: &PluginId,
        id: &str,
        flow: &serde_json::Value,
    ) -> Result<String, ScriptError> {
        self.require_flow_read(plugin_id, "mitmora.codeGenerator")?;
        let val = self
            .call_script_extension(plugin_id, "codeGenerator", id, flow)
            .await?;
        if let Some(code) = val.as_str() {
            return Ok(code.to_owned());
        }
        if let Some(code) = val.get("code").and_then(serde_json::Value::as_str) {
            return Ok(code.to_owned());
        }
        Err(ScriptError::Execution(
            "codeGenerator must return a string or `{ code: string }`".into(),
        ))
    }

    /// Invokes a `mitmora.exporter` script handler and decodes either text or Base64 binary output,
    /// enforcing [`MAX_EXPORT_BYTES`].
    pub async fn invoke_exporter(
        &self,
        plugin_id: &PluginId,
        id: &str,
        flow_ids: &[String],
    ) -> Result<PluginExportData, ScriptError> {
        let payload = serde_json::json!({ "flowIds": flow_ids });
        let val = self
            .call_script_extension(plugin_id, "exporter", id, &payload)
            .await?;
        if let Some(text) = val.as_str() {
            if text.len() > MAX_EXPORT_BYTES {
                return Err(ScriptError::Execution(format!(
                    "exporter output is {} bytes, exceeding limit of {MAX_EXPORT_BYTES} bytes",
                    text.len()
                )));
            }
            return Ok(PluginExportData {
                bytes: text.as_bytes().to_vec(),
                filename: None,
                mime_type: None,
            });
        }
        let parsed: ScriptExportOutput = serde_json::from_value(val)
            .map_err(|e| ScriptError::Execution(format!("invalid exporter output: {e}")))?;
        let bytes = match (parsed.text, parsed.base64) {
            (Some(_), Some(_)) => {
                return Err(ScriptError::Execution(
                    "exporter cannot return both `text` and `base64`".into(),
                ));
            }
            (Some(text), None) => {
                if text.len() > MAX_EXPORT_BYTES {
                    return Err(ScriptError::Execution(format!(
                        "exporter output is {} bytes, exceeding limit of {MAX_EXPORT_BYTES} bytes",
                        text.len()
                    )));
                }
                text.into_bytes()
            }
            (None, Some(b64)) => {
                util::base64_decode_limit(&b64, MAX_EXPORT_BYTES).map_err(ScriptError::Execution)?
            }
            (None, None) => {
                return Err(ScriptError::Execution(
                    "exporter must return a string, `{ text }`, or `{ base64 }`".into(),
                ));
            }
        };
        Ok(PluginExportData {
            bytes,
            filename: parsed.filename,
            mime_type: parsed.mime_type,
        })
    }

    /// Invokes a `mitmora.importer` script handler and returns parsed flow specifications.
    pub async fn invoke_importer(
        &self,
        plugin_id: &PluginId,
        id: &str,
        file_name: &str,
        bytes: &[u8],
    ) -> Result<Vec<ImportedFlowSpec>, ScriptError> {
        if bytes.len() > MAX_SCRIPT_BODY_BYTES {
            return Err(ScriptError::Execution(format!(
                "import file is {} bytes, exceeding plugin limit of {MAX_SCRIPT_BODY_BYTES} bytes",
                bytes.len(),
            )));
        }
        // Pass either UTF-8 `text` or binary `base64` (mutually exclusive) so large import files
        // never double-serialize inside the 16 MiB QuickJS heap.
        let (text, base64) = match std::str::from_utf8(bytes) {
            Ok(t) => (Some(t), None),
            Err(_) => (None, Some(util::base64_encode(bytes))),
        };
        let payload = serde_json::json!({
            "fileName": file_name,
            "text": text,
            "base64": base64,
            "size": bytes.len(),
        });
        let val = self
            .call_script_extension(plugin_id, "importer", id, &payload)
            .await?;
        let flows_val = match val {
            serde_json::Value::Array(items) => serde_json::Value::Array(items),
            serde_json::Value::Object(mut map) => map.remove("flows").ok_or_else(|| {
                ScriptError::Execution("importer object output must contain a `flows` array".into())
            })?,
            _ => {
                return Err(ScriptError::Execution(
                    "importer must return an array of flows or `{ flows: [...] }`".into(),
                ));
            }
        };
        let specs: Vec<ImportedFlowSpec> = serde_json::from_value(flows_val)
            .map_err(|e| ScriptError::Execution(format!("invalid importer output: {e}")))?;
        if specs.len() > MAX_IMPORTED_FLOWS {
            return Err(ScriptError::Execution(format!(
                "importer returned {} flows, exceeding limit of {MAX_IMPORTED_FLOWS}",
                specs.len()
            )));
        }
        Ok(specs)
    }

    /// Invokes a script `mitmora.contentView` extension with a decoded body and converts its
    /// output to [`View`].
    pub async fn invoke_content_view(
        &self,
        plugin_id: &PluginId,
        id: &str,
        content_type: &str,
        body: &[u8],
    ) -> Result<View, ScriptError> {
        // `body` is already decoded; it is handed over as text, or base64 when binary.
        let decoded = crate::body::ScriptBody::new(&mitmora_model::Headers::new(), body);
        let payload = serde_json::json!({
            "contentType": content_type,
            "bodyText": decoded.body_text,
            "bodyBase64": decoded.body_base64,
            "size": body.len(),
        });
        let val = self
            .call_script_extension(plugin_id, "contentView", id, &payload)
            .await?;
        let parsed: ScriptContentView = serde_json::from_value(val)
            .map_err(|e| ScriptError::Execution(format!("invalid contentView output: {e}")))?;
        let lines = parsed
            .lines
            .into_iter()
            .map(|line| Line {
                spans: line
                    .spans
                    .into_iter()
                    .map(|s| Span::new(parse_token_kind(&s.kind), s.text))
                    .collect(),
            })
            .collect();
        Ok(View::new(parsed.description, lines))
    }

    /// Invokes a script `mitmora.uiRender` callback (`mitmora.flowDetailTab` / `toolWindow`) and
    /// deserializes the declarative [`UiNode`] tree.
    pub async fn invoke_ui_render(
        &self,
        plugin_id: &PluginId,
        id: &str,
        context: &serde_json::Value,
    ) -> Result<UiNode, ScriptError> {
        let val = self
            .call_script_extension(plugin_id, "uiRender", id, context)
            .await?;
        serde_json::from_value(val)
            .map_err(|e| ScriptError::Execution(format!("invalid declarative UiNode: {e}")))
    }

    /// Dispatches a runtime [`BusEvent`] to every loaded script plugin declaring a matching
    /// `mitmora.listener` extension.
    pub async fn dispatch_bus_event(&self, event: &BusEvent) {
        let (topic, payload) = bus_event_payload(event);
        let Ok(point) = "mitmora.listener".parse::<ExtensionPointName>() else {
            return;
        };
        let targets: Vec<(PluginId, String)> = self
            .extensions(&point)
            .filter_map(|(pid, ext)| {
                let ext_topic = ext.get("topic")?.as_str()?;
                (ext_topic == topic || ext_topic == "*")
                    .then(|| (pid.clone(), ext_topic.to_owned()))
            })
            .collect();
        for (pid, ext_topic) in targets {
            let _ = self
                .call_script_extension(&pid, "listener", &ext_topic, &payload)
                .await;
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScriptCodecOutput {
    #[serde(default)]
    body_text: Option<String>,
    #[serde(default)]
    body_base64: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScriptExportOutput {
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    base64: Option<String>,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    mime_type: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScriptContentView {
    #[serde(default)]
    description: String,
    #[serde(default)]
    lines: Vec<ScriptContentLine>,
}

#[derive(Deserialize)]
struct ScriptContentLine {
    spans: Vec<ScriptContentSpan>,
}

#[derive(Deserialize)]
struct ScriptContentSpan {
    #[serde(default)]
    kind: String,
    text: String,
}

fn parse_token_kind(kind: &str) -> TokenKind {
    match kind {
        "key" => TokenKind::Key,
        "string" => TokenKind::String,
        "number" => TokenKind::Number,
        "bool" => TokenKind::Bool,
        "null" => TokenKind::Null,
        "punctuation" => TokenKind::Punctuation,
        "keyword" => TokenKind::Keyword,
        "comment" => TokenKind::Comment,
        "tag" => TokenKind::Tag,
        "attr" => TokenKind::Attr,
        "header" => TokenKind::Header,
        "offset" => TokenKind::Offset,
        "hex" => TokenKind::Hex,
        "error" => TokenKind::Error,
        _ => TokenKind::Plain,
    }
}

fn bus_event_payload(event: &BusEvent) -> (&'static str, serde_json::Value) {
    match event {
        BusEvent::FlowAdded(flow) => (
            "flow.added",
            serde_json::json!({ "topic": "flow.added", "flowId": flow.id().to_string() }),
        ),
        BusEvent::FlowUpdated(flow) => (
            "flow.updated",
            serde_json::json!({ "topic": "flow.updated", "flowId": flow.id().to_string() }),
        ),
        BusEvent::FlowRemoved(id) => (
            "flow.removed",
            serde_json::json!({ "topic": "flow.removed", "flowId": id.to_string() }),
        ),
        BusEvent::FlowsCleared => (
            "flow.cleared",
            serde_json::json!({ "topic": "flow.cleared" }),
        ),
        BusEvent::OptionChanged { name } => (
            "option.changed",
            serde_json::json!({ "topic": "option.changed", "name": name }),
        ),
        BusEvent::ModeChanged { spec } => (
            "mode.changed",
            serde_json::json!({ "topic": "mode.changed", "spec": spec }),
        ),
        BusEvent::PluginChanged { id } => (
            "plugin.changed",
            serde_json::json!({ "topic": "plugin.changed", "id": id.as_str() }),
        ),
        BusEvent::PluginsReloaded => (
            "plugins.reloaded",
            serde_json::json!({ "topic": "plugins.reloaded" }),
        ),
        BusEvent::TlsHandshakeFailed {
            host,
            port,
            sni,
            error,
            timestamp,
        } => (
            "tls.handshakeFailed",
            serde_json::json!({
                "topic": "tls.handshakeFailed",
                "host": host,
                "port": port,
                "sni": sni,
                "error": error,
                "timestamp": timestamp,
            }),
        ),
        BusEvent::PluginNotification {
            plugin,
            title,
            body,
        } => (
            "plugin.notification",
            serde_json::json!({
                "topic": "plugin.notification",
                "plugin": plugin.as_str(),
                "title": title,
                "body": body,
            }),
        ),
        // Other plugins are told that the clipboard changed, never what it holds.
        BusEvent::ClipboardWrite { plugin, .. } => (
            "plugin.clipboard",
            serde_json::json!({ "topic": "plugin.clipboard", "plugin": plugin.as_str() }),
        ),
        BusEvent::Log {
            level,
            target,
            message,
        } => (
            "log",
            serde_json::json!({
                "topic": "log",
                "level": level,
                "target": target,
                "message": message,
            }),
        ),
    }
}

fn inactive_extensions(
    descriptor: &Descriptor,
    active: &HashSet<ExtensionPointName>,
) -> Vec<String> {
    descriptor
        .extensions()
        .keys()
        .filter(|point| !point.is_core() && !active.contains(*point))
        .map(|point| format!("extensions to `{point}` are inactive: no loaded plugin provides it"))
        .collect()
}

fn is_hidden_dir(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with('.'))
}

fn populate_provisional_snapshot(
    snapshot: &ExtensionSnapshot,
    candidates: &[(Descriptor, CandidateSource)],
    order: &[usize],
) {
    let active_points: HashSet<ExtensionPointName> = order
        .iter()
        .flat_map(|&index| candidates[index].0.extension_points())
        .map(|point| point.name.clone())
        .collect();
    let mut map: BTreeMap<String, Vec<ExtensionSnapshotEntry>> = BTreeMap::new();
    for &index in order {
        let descriptor = &candidates[index].0;
        let plugin_id = descriptor.id().as_str();
        for (point, items) in descriptor.extensions() {
            if !point.is_core() && !active_points.contains(point) {
                continue;
            }
            let bucket = map.entry(point.as_str().to_owned()).or_default();
            for ext in items {
                bucket.push(ExtensionSnapshotEntry {
                    entry: serde_json::json!({
                        "plugin": plugin_id,
                        "extension": ext,
                    }),
                    disabled: None,
                });
            }
        }
    }
    *snapshot.write().unwrap_or_else(PoisonError::into_inner) = map;
}

/// Matches a normalized media type `ct` against a declared `contentTypes` pattern:
/// exact match (`"application/grpc"`), wildcard (`"*"` / `"*/*"`), or type wildcard (`"text/*"`).
fn mime_pattern_matches(pattern: &str, ct: &str) -> bool {
    if pattern == "*" || pattern == "*/*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix("/*") {
        return ct
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'));
    }
    ct == pattern
}

/// Core extension points this version registers but does not call from any product feature
/// yet; they are reachable only through `call_script_extension`. Listed so a
/// plugin author sees it on the plugin page instead of guessing why nothing happens.
pub const NOT_YET_CONSUMED_POINTS: &[&str] = &["mitmora.ruleType"];

fn unconsumed_points(descriptor: &Descriptor) -> Vec<String> {
    descriptor
        .extensions()
        .keys()
        .filter(|point| NOT_YET_CONSUMED_POINTS.contains(&point.as_str()))
        .map(|point| {
            format!(
                "`{point}` is accepted but not used by this version of Mitmora yet; only \
                 MCP and direct calls can reach it"
            )
        })
        .collect()
}
