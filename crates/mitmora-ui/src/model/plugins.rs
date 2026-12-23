//! Plugin management view-model behind the Plugins page.
//!
//! Slow plugin operations (inspecting or installing a package, reloading, reading the
//! repositories, downloading a listed plugin) run as one background task at a time on Tokio's
//! blocking pool; [`AppViewModel::poll_plugin_tasks`] collects the outcome on the UI thread.
//! Without a Tokio runtime (unit tests) the task runs inline. Repositories are only contacted
//! when the user opens or refreshes the repository tab, never at startup.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use mitmora_runtime::{
    DownloadedArchive, HostPattern, InstallPreview, PermissionDelta, PluginCatalog, PluginId,
    PluginLogEntry, PluginService, PluginSummary, Runtime, ServiceError, Translations,
};
use tokio::sync::oneshot;

use crate::model::AppViewModel;
use crate::plugin_text::package_translations;

/// File extension of packaged plugins.
pub const PLUGIN_ARCHIVE_EXTENSION: &str = ".mitmora-plugin";

/// What the install path field points at, judged from the text alone (no file system IO).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallPathKind {
    /// Nothing entered yet.
    Empty,
    /// A `.mitmora-plugin` package: preview permissions, then confirm.
    Archive,
    /// A plugin directory containing `plugin.json`: install or load in place.
    Directory,
}

impl InstallPathKind {
    /// Classifies the text of the install path field.
    pub fn detect(path: &str) -> Self {
        let path = path.trim().trim_matches('"');
        if path.is_empty() {
            Self::Empty
        } else if path
            .to_ascii_lowercase()
            .ends_with(PLUGIN_ARCHIVE_EXTENSION)
        {
            Self::Archive
        } else {
            Self::Directory
        }
    }
}

/// A slow plugin operation run in the background.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginTask {
    /// Read a package's descriptor and permissions without installing it.
    Inspect(PathBuf),
    /// Install a package into the managed plugins folder.
    InstallArchive(PathBuf),
    /// Copy a plugin directory into the managed plugins folder.
    InstallDir(PathBuf),
    /// Load a plugin directory in place (development mode).
    AddDevDir(PathBuf),
    /// Reload every external plugin from disk.
    Reload,
    /// Read every repository index.
    Browse,
    /// Download a listed plugin and preview its permissions.
    Download {
        /// Index URL of the repository listing it.
        repository: String,
        /// Plugin to download.
        id: PluginId,
    },
    /// Turn a plugin on or off (rebuilds every plugin, so not on the UI thread).
    SetEnabled(PluginId, bool),
    /// Apply a new priority order.
    Reorder(Vec<PluginId>),
    /// Remove an installed plugin.
    Uninstall(PluginId),
}

/// Result of a [`PluginTask`].
#[derive(Debug)]
enum TaskOutcome {
    Preview(Result<Box<PendingInstall>, ServiceError>),
    /// Name of the installed plugin.
    Installed(Result<String, ServiceError>),
    DevAdded(Result<(), ServiceError>),
    Reloaded,
    Catalog(PluginCatalog),
    /// Enable, reorder or uninstall finished; the uninstalled id, if any.
    Changed(Result<Option<PluginId>, ServiceError>),
}

impl PluginTask {
    fn run(self, runtime: &Runtime) -> TaskOutcome {
        match self {
            Self::Inspect(path) => TaskOutcome::Preview(preview(runtime, path, None)),
            Self::InstallArchive(path) => {
                TaskOutcome::Installed(runtime.install_plugin_archive(&path).map(|p| p.name))
            }
            Self::InstallDir(path) => {
                TaskOutcome::Installed(runtime.install_plugin_dir(&path).map(|p| p.name))
            }
            Self::AddDevDir(path) => TaskOutcome::DevAdded(runtime.add_dev_plugin_dir(path)),
            Self::Reload => {
                runtime.reload_plugins();
                TaskOutcome::Reloaded
            }
            Self::Browse => TaskOutcome::Catalog(runtime.browse_plugin_repositories()),
            Self::Download { repository, id } => TaskOutcome::Preview(
                runtime
                    .download_repository_plugin(&repository, &id)
                    .and_then(|archive| {
                        preview(runtime, archive.as_ref().to_owned(), Some(archive))
                    }),
            ),
            Self::SetEnabled(id, enabled) => {
                TaskOutcome::Changed(runtime.set_plugin_enabled(&id, enabled).map(|()| None))
            }
            Self::Reorder(order) => {
                runtime.set_plugin_order(order);
                TaskOutcome::Changed(Ok(None))
            }
            Self::Uninstall(id) => {
                TaskOutcome::Changed(runtime.uninstall_plugin(&id).map(|_| Some(id)))
            }
        }
    }
}

fn preview(
    runtime: &Runtime,
    path: PathBuf,
    download: Option<DownloadedArchive>,
) -> Result<Box<PendingInstall>, ServiceError> {
    let preview = runtime.inspect_plugin_archive(&path)?;
    let permission_deltas = runtime.permission_deltas_for_install(&preview);
    Ok(Box::new(PendingInstall {
        path,
        translations: package_translations(&preview.locales),
        preview,
        permission_deltas,
        _download: download,
    }))
}

/// Feedback shown at the top of the plugin cards after an operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginNotice {
    /// Localized summary.
    pub text: String,
    /// Technical detail from the backend (e.g. why an install failed), if any.
    pub detail: Option<String>,
    /// Whether the operation failed.
    pub is_error: bool,
}

/// A permission preview for the package at `path`, awaiting the user's confirmation.
#[derive(Debug, Clone)]
pub struct PendingInstall {
    /// Package path the preview was made for.
    pub path: PathBuf,
    /// Descriptor, permissions, match filters and dependencies.
    pub preview: InstallPreview,
    /// Name and description of the plugin in the languages of the package.
    pub translations: Translations,
    /// Privilege increases over an already-installed version (empty on fresh install).
    pub permission_deltas: Vec<PermissionDelta>,
    /// Deletes a downloaded package once it is installed or the user decides against it.
    _download: Option<DownloadedArchive>,
}

/// Tabs of the Plugins page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PluginTab {
    /// Installed plugins.
    #[default]
    Installed,
    /// Plugins offered by the repositories.
    Repository,
}

/// State of the Plugins page.
#[derive(Debug, Default)]
pub struct PluginPage {
    /// Selected tab.
    pub tab: PluginTab,
    /// Plugins offered by the repositories; `None` until the user opens the repository tab.
    pub catalog: Option<PluginCatalog>,
    /// Optional active category filter on the Repository tab (`None` shows all categories).
    pub catalog_category: Option<String>,
    /// Permission preview awaiting confirmation.
    pub pending_install: Option<PendingInstall>,
    /// Plugins whose detail section is expanded.
    pub expanded: HashSet<PluginId>,
    /// Latest log entries of expanded plugins.
    pub logs: HashMap<PluginId, Vec<PluginLogEntry>>,
    /// Cached user-authorized outbound fetch hosts for expanded plugins.
    pub fetch_hosts: HashMap<PluginId, Vec<HostPattern>>,
    /// Per-plugin input text for adding a user-authorized fetch host.
    pub fetch_host_inputs: HashMap<PluginId, String>,
    /// Per-plugin validation error key when adding a user-authorized fetch host.
    pub fetch_host_errors: HashMap<PluginId, &'static str>,
    /// Plugin waiting for a second click to confirm uninstalling.
    pub confirm_uninstall: Option<PluginId>,
    /// Custom repository index URLs.
    pub repositories: Vec<String>,
    /// Built-in official index, always checked and never stored with the custom list.
    pub official_repository: Option<String>,
    /// Text of the "add repository" field.
    pub repository_input: String,
    /// Why the entered repository URL was rejected (i18n key).
    pub repository_error: Option<&'static str>,
    /// Feedback from the last operation.
    pub notice: Option<PluginNotice>,
    running: Option<(PluginTask, oneshot::Receiver<TaskOutcome>)>,
}

impl PluginPage {
    /// Page state listing the configured repository URLs.
    pub fn with_repositories(repositories: Vec<String>) -> Self {
        Self {
            repositories,
            ..Self::default()
        }
    }

    /// Whether any repository (official or custom) can be checked for updates.
    pub fn has_repositories(&self) -> bool {
        self.official_repository.is_some() || !self.repositories.is_empty()
    }

    /// The background task in progress, if any.
    pub fn busy_task(&self) -> Option<&PluginTask> {
        self.running.as_ref().map(|(task, _)| task)
    }

    /// Whether a background task is in progress.
    pub fn is_busy(&self) -> bool {
        self.running.is_some()
    }
}

/// Returns `ids` with `id` moved `delta` places, or `None` when it cannot move.
pub fn reorder(ids: &[PluginId], id: &PluginId, delta: isize) -> Option<Vec<PluginId>> {
    let from = ids.iter().position(|candidate| candidate == id)?;
    let to = from
        .checked_add_signed(delta)
        .filter(|to| *to < ids.len())?;
    if to == from {
        return None;
    }
    let mut order = ids.to_vec();
    let moved = order.remove(from);
    order.insert(to, moved);
    Some(order)
}

/// Validates a repository index URL; the error is an i18n key.
pub fn validate_repository_url(url: &str, existing: &[String]) -> Result<String, &'static str> {
    let url = url.trim();
    let lower = url.to_ascii_lowercase();
    let scheme_ok = ["https://", "http://", "file://"]
        .iter()
        .any(|scheme| lower.starts_with(scheme) && lower.len() > scheme.len());
    if !scheme_ok || url.chars().any(char::is_whitespace) {
        return Err("plugin-repo-invalid");
    }
    if existing.iter().any(|known| known.eq_ignore_ascii_case(url)) {
        return Err("plugin-repo-duplicate");
    }
    Ok(url.to_owned())
}

fn clean_path(text: &str) -> PathBuf {
    PathBuf::from(text.trim().trim_matches('"'))
}

impl AppViewModel {
    /// Starts `task` in the background unless another plugin task is still running.
    pub fn start_plugin_task(&mut self, task: PluginTask) {
        if self.plugin_page.is_busy() {
            return;
        }
        self.plugin_page.notice = None;
        let runtime = Arc::clone(self.runtime());
        let (tx, rx) = oneshot::channel();
        let job = task.clone();
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn_blocking(move || {
                    let _ = tx.send(job.run(&runtime));
                });
            }
            Err(_) => {
                let _ = tx.send(job.run(&runtime));
            }
        }
        self.plugin_page.running = Some((task, rx));
        self.poll_plugin_tasks();
    }

    /// Collects a finished background task and refreshes logs of expanded plugins. Returns
    /// `true` when anything visible changed.
    pub fn poll_plugin_tasks(&mut self) -> bool {
        let mut changed = self.refresh_plugin_logs();
        let Some((_, rx)) = self.plugin_page.running.as_mut() else {
            return changed;
        };
        let outcome = match rx.try_recv() {
            Ok(outcome) => Some(outcome),
            Err(oneshot::error::TryRecvError::Empty) => return changed,
            Err(oneshot::error::TryRecvError::Closed) => None,
        };
        self.plugin_page.running = None;
        changed = true;
        match outcome {
            Some(outcome) => self.apply_task_outcome(outcome),
            None => self.set_plugin_notice("plugin-error", None, true),
        }
        changed
    }

    fn apply_task_outcome(&mut self, outcome: TaskOutcome) {
        match outcome {
            TaskOutcome::Preview(Ok(pending)) => {
                self.plugin_page.pending_install = Some(*pending);
            }
            TaskOutcome::Installed(Ok(name)) => {
                self.plugin_page.pending_install = None;
                self.set_plugin_notice("plugin-installed-ok", Some(name), false);
            }
            TaskOutcome::DevAdded(Ok(())) => {
                self.set_plugin_notice("plugin-dev-loaded", None, false);
            }
            TaskOutcome::Reloaded => self.set_plugin_notice("plugin-reloaded", None, false),
            TaskOutcome::Catalog(catalog) => self.plugin_page.catalog = Some(catalog),
            TaskOutcome::Changed(Ok(Some(id))) => {
                self.set_plugin_notice("plugin-uninstalled", Some(id.to_string()), false);
            }
            TaskOutcome::Changed(Ok(None)) => {}
            TaskOutcome::Changed(Err(err)) => {
                self.set_plugin_notice("plugin-error", Some(err.message), true);
            }
            TaskOutcome::Preview(Err(err))
            | TaskOutcome::Installed(Err(err))
            | TaskOutcome::DevAdded(Err(err)) => {
                self.plugin_page.pending_install = None;
                self.set_plugin_notice("plugin-error", Some(err.message), true);
            }
        }
        self.refresh_plugins();
    }

    fn set_plugin_notice(&mut self, key: &str, detail: Option<String>, is_error: bool) {
        self.plugin_page.notice = Some(PluginNotice {
            text: self.i18n.t(key),
            detail,
            is_error,
        });
    }

    /// Re-reads plugin summaries, repositories and plugin language packs / themes.
    pub fn refresh_plugins(&mut self) {
        self.plugins = self.runtime().plugins();
        self.refresh_rules();
        self.plugin_page.repositories = self.runtime().plugin_repositories();
        self.plugin_page.official_repository = self
            .runtime()
            .official_plugin_repository()
            .map(str::to_owned);
        let known: HashSet<PluginId> = self.plugins.iter().map(|p| p.id.clone()).collect();
        self.plugin_page.expanded.retain(|id| known.contains(id));
        self.plugin_page.logs.retain(|id, _| known.contains(id));
        self.plugin_page
            .fetch_hosts
            .retain(|id, _| known.contains(id));
        self.plugin_page
            .fetch_host_inputs
            .retain(|id, _| known.contains(id));
        self.plugin_page
            .fetch_host_errors
            .retain(|id, _| known.contains(id));
        self.reload_plugin_resources();
        self.extensions =
            crate::extensions::UiExtensionRegistry::from_plugins(self.runtime().as_ref());
        self.refresh_plugin_contributions();
        self.refresh_mcp_availability();
        self.refresh_plugin_logs();
        self.refresh_plugin_fetch_hosts();
    }

    fn refresh_plugin_fetch_hosts(&mut self) {
        let expanded: Vec<PluginId> = self.plugin_page.expanded.iter().cloned().collect();
        for id in expanded {
            let hosts = self.runtime().plugin_fetch_hosts(&id);
            self.plugin_page.fetch_hosts.insert(id, hosts);
        }
    }

    fn refresh_plugin_logs(&mut self) -> bool {
        let mut changed = false;
        let expanded: Vec<PluginId> = self.plugin_page.expanded.iter().cloned().collect();
        for id in expanded {
            let logs = self.runtime().plugin_logs(&id);
            if self.plugin_page.logs.get(&id) != Some(&logs) {
                self.plugin_page.logs.insert(id, logs);
                changed = true;
            }
        }
        changed
    }

    /// Previews a package, or installs (or, in development mode, loads) a plugin directory.
    pub fn install_plugin_from_path(&mut self, path: &str, dev_mode: bool) {
        let task = match InstallPathKind::detect(path) {
            InstallPathKind::Empty => return,
            InstallPathKind::Archive => PluginTask::Inspect(clean_path(path)),
            InstallPathKind::Directory if dev_mode => PluginTask::AddDevDir(clean_path(path)),
            InstallPathKind::Directory => PluginTask::InstallDir(clean_path(path)),
        };
        self.start_plugin_task(task);
    }

    /// Installs the previewed package after the user confirmed its permissions.
    pub fn confirm_pending_install(&mut self) {
        if let Some(pending) = self.plugin_page.pending_install.clone() {
            self.start_plugin_task(PluginTask::InstallArchive(pending.path));
        }
    }

    /// Enables or disables a plugin without restarting.
    /// Rebuilding the plugins runs in the background.
    pub fn set_plugin_enabled_from_ui(&mut self, id: &PluginId, enabled: bool) {
        self.start_plugin_task(PluginTask::SetEnabled(id.clone(), enabled));
    }

    /// Moves a plugin `delta` places in the priority order.
    pub fn move_plugin(&mut self, id: &PluginId, delta: isize) {
        let ids: Vec<PluginId> = self.plugins.iter().map(|p| p.id.clone()).collect();
        if let Some(order) = reorder(&ids, id, delta) {
            self.start_plugin_task(PluginTask::Reorder(order));
        }
    }

    /// Expands or collapses a plugin's details (permissions, problems and logs).
    pub fn toggle_plugin_details(&mut self, id: &PluginId) {
        if !self.plugin_page.expanded.remove(id) {
            self.plugin_page.expanded.insert(id.clone());
            self.refresh_plugin_logs();
            self.refresh_plugin_fetch_hosts();
        } else {
            self.plugin_page.logs.remove(id);
            self.plugin_page.fetch_hosts.remove(id);
        }
    }

    /// Adds the host pattern typed for `id` to its user-authorized outbound fetch whitelist.
    pub fn add_plugin_fetch_host(&mut self, id: &PluginId) {
        let raw = self
            .plugin_page
            .fetch_host_inputs
            .get(id)
            .map(|s| s.trim().to_owned())
            .unwrap_or_default();
        if raw.is_empty() {
            return;
        }
        let pattern: HostPattern = match raw.parse() {
            Ok(p) => p,
            Err(_) => {
                self.plugin_page
                    .fetch_host_errors
                    .insert(id.clone(), "plugin-fetch-host-invalid");
                return;
            }
        };
        let mut hosts = self.runtime().plugin_fetch_hosts(id);
        if hosts.contains(&pattern) {
            self.plugin_page
                .fetch_host_errors
                .insert(id.clone(), "plugin-fetch-host-duplicate");
            return;
        }
        hosts.push(pattern);
        match self.runtime().set_plugin_fetch_hosts(id, hosts) {
            Ok(()) => {
                self.plugin_page.fetch_host_inputs.remove(id);
                self.plugin_page.fetch_host_errors.remove(id);
                self.refresh_plugin_fetch_hosts();
                self.refresh_plugin_logs();
            }
            Err(err) => {
                self.set_plugin_notice("plugin-error", Some(err.message), true);
            }
        }
    }

    /// Removes the user-authorized outbound fetch host at `index` for `id`.
    pub fn remove_plugin_fetch_host(&mut self, id: &PluginId, index: usize) {
        let mut hosts = self.runtime().plugin_fetch_hosts(id);
        if index >= hosts.len() {
            return;
        }
        hosts.remove(index);
        match self.runtime().set_plugin_fetch_hosts(id, hosts) {
            Ok(()) => {
                self.refresh_plugin_fetch_hosts();
                self.refresh_plugin_logs();
            }
            Err(err) => {
                self.set_plugin_notice("plugin-error", Some(err.message), true);
            }
        }
    }

    /// Clears a plugin's recorded logs.
    pub fn clear_plugin_logs_from_ui(&mut self, id: &PluginId) {
        self.runtime().clear_plugin_logs(id);
        self.refresh_plugin_logs();
    }

    /// First click arms uninstalling an external plugin; the second click uninstalls it.
    pub fn request_uninstall(&mut self, id: &PluginId) {
        if self.plugin_page.confirm_uninstall.as_ref() != Some(id) {
            self.plugin_page.confirm_uninstall = Some(id.clone());
            return;
        }
        self.plugin_page.confirm_uninstall = None;
        self.start_plugin_task(PluginTask::Uninstall(id.clone()));
    }

    /// Adds the URL in the repository field to the custom repository list.
    pub fn add_plugin_repository(&mut self) {
        let page = &mut self.plugin_page;
        let known: Vec<String> = page
            .official_repository
            .iter()
            .chain(&page.repositories)
            .cloned()
            .collect();
        match validate_repository_url(&page.repository_input, &known) {
            Ok(url) => {
                let mut urls = page.repositories.clone();
                urls.push(url);
                page.repository_input.clear();
                page.repository_error = None;
                self.runtime().set_plugin_repositories(urls);
                self.plugin_page.repositories = self.runtime().plugin_repositories();
            }
            Err(key) => page.repository_error = Some(key),
        }
    }

    /// Removes the repository at `index`.
    pub fn remove_plugin_repository(&mut self, index: usize) {
        let mut urls = self.plugin_page.repositories.clone();
        if index < urls.len() {
            urls.remove(index);
            self.runtime().set_plugin_repositories(urls);
            self.plugin_page.repositories = self.runtime().plugin_repositories();
        }
    }

    /// Looks up a cached plugin summary.
    pub fn plugin(&self, id: &PluginId) -> Option<&PluginSummary> {
        self.plugins.iter().find(|p| &p.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(names: &[&str]) -> Vec<PluginId> {
        names.iter().filter_map(|n| n.parse().ok()).collect()
    }

    #[test]
    fn install_path_kind_is_judged_from_the_extension() {
        assert_eq!(InstallPathKind::detect("  "), InstallPathKind::Empty);
        assert_eq!(
            InstallPathKind::detect("\"D:\\x\\Demo.MITMORA-PLUGIN\""),
            InstallPathKind::Archive
        );
        assert_eq!(
            InstallPathKind::detect("D:\\plugins\\demo"),
            InstallPathKind::Directory
        );
    }

    #[test]
    fn reorder_moves_within_bounds_only() {
        let list = ids(&["a.one", "b.two", "c.three"]);
        let moved = reorder(&list, &list[2], -1);
        assert_eq!(moved, Some(ids(&["a.one", "c.three", "b.two"])));
        assert_eq!(reorder(&list, &list[0], -1), None);
        assert_eq!(reorder(&list, &list[2], 1), None);
        assert_eq!(reorder(&list, &list[0], 0), None);
    }

    #[test]
    fn repository_urls_need_a_supported_scheme_and_must_be_new() {
        let existing = vec!["https://plugins.mitmora.com/index.json".to_owned()];
        assert_eq!(
            validate_repository_url(" file:///D:/repo/index.json ", &existing),
            Ok("file:///D:/repo/index.json".to_owned())
        );
        assert_eq!(
            validate_repository_url("ftp://host/index.json", &existing),
            Err("plugin-repo-invalid")
        );
        assert_eq!(
            validate_repository_url("https://", &existing),
            Err("plugin-repo-invalid")
        );
        assert_eq!(
            validate_repository_url("HTTPS://plugins.mitmora.com/index.json", &existing),
            Err("plugin-repo-duplicate")
        );
    }
}
