//! The plugin registry: loads bundled, resource and QuickJS script plugins, resolves
//! dependencies, validates resources and answers which extensions are active.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use mitmora_contentview::{Line, Span, TokenKind, View};
use mitmora_filter::Filter;
use mitmora_plugin_api::{
    API_VERSION, Descriptor, Error as DescriptorError, ExtensionPointName, Origin, PluginId,
    PluginKind, RawExtension, RuleDecl, UiNode, Version,
};
use serde::Deserialize;

use crate::PluginActivation;
use crate::builtin::{BuiltinPlugin, FlowHookHandler};
use crate::bus::BusEvent;
use crate::dispatch::{FlowHookAddon, Hook};
use crate::resolve::{LoadFailure, PluginStatus, resolve};
use crate::resources::{
    LoadedKeymap, LoadedLocale, LoadedTheme, load_external_resources, read_plugin_text,
};
use crate::script::{ScriptError, ScriptHostCallbacks, ScriptLimits, ScriptRuntime};
use crate::script_flow::ScriptFlowHook;
use crate::storage::{PluginKvStore, PluginLogBuffer, PluginLogEntry};

/// Maximum JavaScript entry file size accepted for a script plugin (4 MiB).
const MAX_SCRIPT_BYTES: usize = 4 << 20;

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
        runtime: Option<Arc<ScriptRuntime>>,
    },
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
                    runtime: Some(rt), ..
                } => rt.is_auto_disabled(),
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
                runtime: Some(rt), ..
            } => Some(Arc::clone(rt)),
            _ => None,
        }
    }
}

enum CandidateSource {
    Bundled(Arc<dyn BuiltinPlugin>),
    ExternalDir(PathBuf),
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
    data_dir: Option<PathBuf>,
    script_limits: ScriptLimits,
    callbacks: ScriptHostCallbacks,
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
        self.data_dir = Some(dir);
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
            let desc_path = dir.join("plugin.json");
            let text = match fs::read_to_string(&desc_path) {
                Ok(t) => t,
                Err(err) => {
                    rejected.push(Rejected {
                        source: dir.display().to_string(),
                        error: DescriptorError::Invalid(vec![mitmora_plugin_api::Issue {
                            path: "plugin.json".into(),
                            message: err.to_string(),
                        }]),
                    });
                    continue;
                }
            };
            match Descriptor::parse(&text, Origin::External) {
                Ok(descriptor) => {
                    dev_ids.insert(descriptor.id().clone());
                    candidates.push((descriptor, CandidateSource::ExternalDir(dir)));
                }
                Err(error) => rejected.push(Rejected {
                    source: dir.display().to_string(),
                    error,
                }),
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
            let desc_path = dir.join("plugin.json");
            let text = match fs::read_to_string(&desc_path) {
                Ok(t) => t,
                Err(err) => {
                    rejected.push(Rejected {
                        source: dir.display().to_string(),
                        error: DescriptorError::Invalid(vec![mitmora_plugin_api::Issue {
                            path: "plugin.json".into(),
                            message: err.to_string(),
                        }]),
                    });
                    continue;
                }
            };
            match Descriptor::parse(&text, Origin::External) {
                Ok(descriptor) => {
                    // Explicitly passed development directories (`--plugin`) override installed
                    // copies with the same ID instead of failing with `DuplicateId`.
                    if dev_ids.contains(descriptor.id()) {
                        continue;
                    }
                    candidates.push((descriptor, CandidateSource::ExternalDir(dir)));
                }
                Err(error) => rejected.push(Rejected {
                    source: dir.display().to_string(),
                    error,
                }),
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
        let logs: Vec<Arc<PluginLogBuffer>> = candidates
            .iter()
            .map(|_| Arc::new(PluginLogBuffer::default()))
            .collect();

        // Scripts start in load order. A script that fails to start fails like an unmet
        // dependency, so the plugins requiring it do not load either: resolve
        // again with the failure and go on from there.
        let mut runtimes: Vec<Option<Result<ScriptRuntime, String>>> =
            candidates.iter().map(|_| None).collect();
        let resolution = loop {
            let descriptors: Vec<&Descriptor> = candidates.iter().map(|(d, _)| d).collect();
            let resolution = resolve(&descriptors, preset.clone());
            let failed = resolution.order.iter().copied().find_map(|index| {
                let (descriptor, source) = &candidates[index];
                let CandidateSource::ExternalDir(root) = source else {
                    return None;
                };
                if descriptor.kind() != PluginKind::Script || runtimes[index].is_some() {
                    return None;
                }
                let spawned = spawn_script_plugin(
                    descriptor,
                    root,
                    self.data_dir.as_ref(),
                    self.script_limits,
                    Arc::clone(&logs[index]),
                    self.callbacks.clone(),
                );
                let failure = spawned.as_ref().err().cloned();
                runtimes[index] = Some(spawned);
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
            .zip(runtimes)
            .zip(logs)
            .map(|((((descriptor, source), status), runtime), logs)| {
                let backend = match source {
                    CandidateSource::Bundled(implementation) => {
                        PluginBackend::Bundled(implementation)
                    }
                    CandidateSource::ExternalDir(root) => PluginBackend::External {
                        root,
                        runtime: runtime
                            .and_then(Result::ok)
                            .filter(|_| status == PluginStatus::Loaded)
                            .map(Arc::new),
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

        PluginHost::assemble(&mut plugins, resolution.order, filters, rejected)
    }
}

fn spawn_script_plugin(
    descriptor: &Descriptor,
    root: &Path,
    data_dir: Option<&PathBuf>,
    limits: ScriptLimits,
    logs: Arc<PluginLogBuffer>,
    callbacks: ScriptHostCallbacks,
) -> Result<ScriptRuntime, String> {
    let main = descriptor
        .main()
        .ok_or_else(|| "script plugin is missing `main`".to_owned())?;
    let source = read_plugin_text(root, main, MAX_SCRIPT_BYTES)?;
    let kv = Arc::new(PluginKvStore::open(descriptor.id(), data_dir));
    ScriptRuntime::spawn(
        descriptor.id().clone(),
        source,
        descriptor.permissions().clone(),
        limits,
        kv,
        logs,
        callbacks,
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

            for (hook, filter) in plugin.descriptor.flow_hooks().iter().zip(compiled.hooks) {
                let handler: Option<Arc<dyn FlowHookHandler>> = match &plugin.backend {
                    PluginBackend::Bundled(b) => b.flow_hook(hook.id.as_str()),
                    PluginBackend::External {
                        runtime: Some(rt), ..
                    } => Some(Arc::new(ScriptFlowHook {
                        id: hook.id.clone(),
                        runtime: Arc::clone(rt),
                        activation: activation.clone(),
                    })),
                    PluginBackend::External { runtime: None, .. } => None,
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

    /// Clears recorded logs for `plugin_id`.
    pub fn clear_plugin_logs(&self, plugin_id: &PluginId) {
        if let Some(plugin) = self.plugin(plugin_id) {
            plugin.logs.clear();
        }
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

/// Core extension points this version registers but does not call from any product feature
/// yet; they are reachable only through `call_script_extension`. `exporter` is
/// used by the MCP tools `list_exporters` and `export_with_plugin`. Listed so a
/// plugin author sees it on the plugin page instead of guessing why nothing happens.
pub const NOT_YET_CONSUMED_POINTS: &[&str] = &[
    "mitmora.ruleType",
    "mitmora.bodyCodec",
    "mitmora.filterPredicate",
    "mitmora.importer",
    "mitmora.codeGenerator",
];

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
