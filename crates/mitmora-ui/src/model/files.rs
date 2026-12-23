//! Capture export and import from the Flows page.
//!
//! The view-model never opens a dialog itself: it queues a [`FileDialogRequest`] that the
//! app shell hands to the desktop host, and receives the chosen path back through a
//! channel. Reading and writing the file then runs on a blocking worker, and the result is
//! collected by [`AppViewModel::poll_file_tasks`], so the UI thread never waits on disk.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc;

use super::images::{SavedImages, save_images};
use super::payload::SaveData;
use mitmora_runtime::{
    BatchFormat, BatchReport, FlowBatch, FlowFileFormat, FlowFileImportSummary, FlowService,
    ServiceError,
};
use tokio::sync::oneshot;

use crate::model::clock::file_stamp;
use crate::model::review::{ExportTarget, FlowReview};
use crate::model::toast::ToastLevel;
use crate::model::{ActivePage, AppViewModel, PluginExporter, PluginImporter, PluginTab};

/// Which rows are included in a capture operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowScope {
    /// The selected rows.
    Selected,
    /// Every row passing the current filters.
    Filtered,
    /// Every captured flow.
    All,
}

impl FlowScope {
    /// Export scopes in menu order.
    pub const ALL: [Self; 3] = [Self::Selected, Self::Filtered, Self::All];

    /// Fluent label key (takes a `count` argument).
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Selected => "har-export-selected",
            Self::Filtered => "har-export-filtered",
            Self::All => "har-export-all",
        }
    }
}

/// A native file dialog the app shell should show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileDialogRequest {
    /// Choose where to save a HAR file.
    SaveHar {
        /// Suggested file name.
        file_name: String,
    },
    /// Choose one or more capture files to import.
    OpenCapture,
    /// Select a file without restricting its extension.
    OpenFile,
    /// Choose a `.mitmora-plugin` package to install.
    OpenPluginArchive,
    /// Choose a plugin directory (installed, or loaded in place in development mode).
    OpenPluginFolder,
    /// Choose a folder to save several files in.
    SaveFolder,
    /// Choose where to save an arbitrary file.
    SaveFile {
        /// Suggested file name.
        file_name: String,
    },
}

/// What a picked path is used for.
#[derive(Debug)]
enum Pending {
    Work(FileWork),
    PluginArchive,
    PluginFolder { dev_mode: bool },
}

/// A file is applied only if the same draft is still displayed when it arrives.
#[derive(Debug)]
pub(crate) enum LoadTarget {
    Rules(std::sync::Weak<()>),
    Body {
        id: mitmora_model::FlowId,
        response: bool,
        before: super::draft::DraftBody,
    },
}

impl LoadTarget {
    fn byte_limit(&self) -> usize {
        match self {
            Self::Body { .. } => super::draft::MAX_EDIT_BYTES,
            Self::Rules(_) => super::groups::transfer::MAX_RULE_FILE,
        }
    }

    fn apply(self, vm: &mut AppViewModel, bytes: Vec<u8>) -> Result<(), String> {
        match self {
            Self::Rules(token) => vm.load_rule_file(token, &bytes),
            Self::Body {
                id,
                response,
                before,
            } => {
                let draft = &mut vm.draft;
                if draft.flow_id != Some(id)
                    || draft.raw[usize::from(response)].is_some()
                    || (!response && draft.parts.is_some())
                    || *draft.body_mut(response) != before
                {
                    return Err(vm.i18n.t("edit-stale-file"));
                }
                draft
                    .body_mut(response)
                    .load(&bytes)
                    .map_err(|err| err.localize(&vm.i18n))
            }
        }
    }
}

/// File work run on a blocking worker.
#[derive(Debug)]
enum FileWork {
    ExportSessions(Vec<String>),
    ImportFavorite,
    Save(SaveData),
    SaveImages(Vec<Arc<mitmora_model::Flow>>),
    Load(LoadTarget),
    Export(FlowBatch, BatchFormat),
    PluginExport(FlowBatch, PluginExporter),
    Import,
    PluginImport(PluginImporter),
}

/// Finished background file work.
#[derive(Debug)]
enum Outcome {
    Favorite(Result<(), ServiceError>),
    Saved(Result<String, ServiceError>),
    SavedImages(SavedImages),
    Loaded(LoadTarget, Result<Vec<u8>, String>),
    Exported(Result<BatchReport, ServiceError>),
    Imported(Vec<Result<FlowFileImportSummary, ServiceError>>),
}

/// Callback reporting the paths picked in a file dialog (empty when cancelled).
pub type PickedFiles = Box<dyn FnOnce(Vec<PathBuf>) + Send>;

/// Native dialog and background task state.
#[derive(Debug)]
pub struct FileTasks {
    /// Whether the desktop host can show file dialogs (set by the app shell).
    pub dialogs_available: bool,
    dialog: Option<FileDialogRequest>,
    pending: Option<Pending>,
    picked_tx: mpsc::Sender<Vec<PathBuf>>,
    picked_rx: mpsc::Receiver<Vec<PathBuf>>,
    task: Option<oneshot::Receiver<Outcome>>,
    /// Dropped files waiting for the work before them.
    dropped: VecDeque<(FileWork, Vec<PathBuf>)>,
}

impl Default for FileTasks {
    fn default() -> Self {
        let (picked_tx, picked_rx) = mpsc::channel();
        Self {
            dialogs_available: false,
            dialog: None,
            pending: None,
            picked_tx,
            picked_rx,
            task: None,
            dropped: VecDeque::new(),
        }
    }
}

impl FileTasks {
    /// Whether a dialog is open or file work is running.
    pub fn busy(&self) -> bool {
        self.pending.is_some() || self.task.is_some()
    }

    /// Takes the dialog request queued since the last frame, with the callback that reports
    /// the picked paths (empty when cancelled) back to the view-model.
    pub fn take_dialog(&mut self) -> Option<(FileDialogRequest, PickedFiles)> {
        let request = self.dialog.take()?;
        let reply = DialogReply(Some(self.picked_tx.clone()));
        Some((request, Box::new(move |paths| reply.send(paths))))
    }
}

/// Reports the picked paths once. Dropped unsent — the host could not start its dialog
/// thread, or lost the callback some other way — it reports a cancelled dialog, so the
/// pending state always clears.
struct DialogReply(Option<mpsc::Sender<Vec<PathBuf>>>);

impl DialogReply {
    fn send(mut self, paths: Vec<PathBuf>) {
        if let Some(tx) = self.0.take() {
            // A failed send means the UI is gone; there is nobody left to tell.
            let _ = tx.send(paths);
        }
    }
}

impl Drop for DialogReply {
    fn drop(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(Vec::new());
        }
    }
}

impl AppViewModel {
    /// A transport-only scope can still be exported as a native capture.
    pub(crate) fn has_scope_rows(&self, scope: FlowScope) -> bool {
        match scope {
            FlowScope::Selected => !self.selection.is_empty(),
            FlowScope::Filtered => !self.visible.is_empty(),
            FlowScope::All => !self.runtime().store().is_empty(),
        }
    }

    /// The number of exportable rows in the menu, without reading bodies.
    pub fn http_scope_count(&self, scope: FlowScope) -> usize {
        if scope == FlowScope::All {
            if self.capture_paused {
                return self.runtime().count(Some("~http")).unwrap_or_default();
            }
            return self.rows.iter().filter(|row| row.is_http).count();
        }
        self.scope_rows(scope).filter(|row| row.is_http).count()
    }

    pub(crate) fn export_menu_label(&self, scope: FlowScope) -> String {
        self.i18n.t_with(
            scope.label_key(),
            &[("count", self.http_scope_count(scope) as i64)],
        )
    }

    pub(crate) fn scope_rows(&self, scope: FlowScope) -> impl Iterator<Item = &super::FlowRow> {
        self.visible
            .iter()
            .filter_map(|&i| self.rows.get(i))
            .filter(move |row| scope != FlowScope::Selected || self.selection.contains(row.id))
    }

    /// Captures the scope once, including non-HTTP rows for the exclusion count.
    pub fn request_export(&mut self, scope: FlowScope) {
        if self.flow_review.is_some() || self.files.busy() {
            return;
        }
        let export = self.snapshot(scope);
        if export.count(BatchFormat::Mitm) > 0 {
            self.flow_review = Some(FlowReview::Export(
                export,
                ExportTarget::Builtin(BatchFormat::Har),
            ));
        }
    }

    /// Freezes selected or filtered rows in display order. All includes paused arrivals.
    pub fn snapshot(&self, scope: FlowScope) -> FlowBatch {
        let ids = (scope != FlowScope::All)
            .then(|| self.scope_rows(scope).map(|row| row.id).collect::<Vec<_>>());
        self.runtime().prepare_export(ids.as_deref())
    }

    pub(super) fn save_export(&mut self, export: FlowBatch, format: BatchFormat) {
        if export.count(format) == 0 || self.files.busy() {
            return;
        }
        let stamp = time_stamp(export.timestamps());
        let source = export
            .source
            .map(|ip| self.sources.filename(ip))
            .unwrap_or_default();
        let ext = match format {
            BatchFormat::Har => "har",
            BatchFormat::Mitm => "mitm",
            BatchFormat::Curl => "txt",
            BatchFormat::Http => "http",
        };
        let file_name = format!("mitmora-{stamp}{source}.{ext}");
        self.files.pending = Some(Pending::Work(FileWork::Export(export, format)));
        self.files.dialog = Some(if format == BatchFormat::Har {
            FileDialogRequest::SaveHar { file_name }
        } else {
            FileDialogRequest::SaveFile { file_name }
        });
    }

    pub(super) fn save_plugin_export(&mut self, export: FlowBatch, exporter: PluginExporter) {
        if export.count(BatchFormat::Mitm) == 0 || self.files.busy() {
            return;
        }
        let stamp = time_stamp(export.timestamps());
        let source = export
            .source
            .map(|ip| self.sources.filename(ip))
            .unwrap_or_default();
        let file_name = format!("mitmora-{stamp}{source}.{}", exporter.extension);
        self.files.pending = Some(Pending::Work(FileWork::PluginExport(export, exporter)));
        self.files.dialog = Some(FileDialogRequest::SaveFile { file_name });
    }

    /// Asks for a file to import through plugin importer `index`.
    pub fn request_plugin_import(&mut self, index: usize) {
        if self.files.busy() {
            return;
        }
        let Some(importer) = self.plugin_contributions.importers.get(index).cloned() else {
            return;
        };
        self.files.pending = Some(Pending::Work(FileWork::PluginImport(importer)));
        self.files.dialog = Some(FileDialogRequest::OpenFile);
    }

    pub(crate) fn export_saved_sessions(&mut self, ids: Vec<String>) {
        if !self.files.busy() && !ids.is_empty() {
            self.files.pending = Some(Pending::Work(FileWork::ExportSessions(ids)));
            self.files.dialog = Some(FileDialogRequest::SaveFile {
                file_name: "sessions.mitm".into(),
            });
        }
    }

    pub(crate) fn import_favorite(&mut self) {
        if !self.files.busy() {
            self.files.pending = Some(Pending::Work(FileWork::ImportFavorite));
            self.files.dialog = Some(FileDialogRequest::OpenFile);
        }
    }

    /// Load a local file back into the editor after an external edit.
    pub fn request_body_file(&mut self, response: bool) {
        if let Some(id) = self.draft.flow_id {
            let before = self.draft.body_mut(response).clone();
            self.load_file(LoadTarget::Body {
                id,
                response,
                before,
            });
        }
    }

    pub(crate) fn load_file(&mut self, target: LoadTarget) {
        if !self.files.busy() {
            self.files.pending = Some(Pending::Work(FileWork::Load(target)));
            self.files.dialog = Some(FileDialogRequest::OpenFile);
        }
    }

    /// Asks for capture files to import.
    pub fn request_capture_import(&mut self) {
        if self.files.busy() {
            return;
        }
        self.files.pending = Some(Pending::Work(FileWork::Import));
        self.files.dialog = Some(FileDialogRequest::OpenCapture);
    }

    /// Asks for a plugin package, or a plugin directory (`folder`), to install. In development
    /// mode a directory is loaded in place instead of copied.
    pub fn request_plugin_install(&mut self, folder: bool, dev_mode: bool) {
        if self.files.busy() || self.plugin_page.is_busy() {
            return;
        }
        let (pending, request) = if folder {
            (
                Pending::PluginFolder { dev_mode },
                FileDialogRequest::OpenPluginFolder,
            )
        } else {
            (Pending::PluginArchive, FileDialogRequest::OpenPluginArchive)
        };
        self.files.pending = Some(pending);
        self.files.dialog = Some(request);
    }

    /// Asks where to save `content`, a file a plugin produced, suggesting `file_name`.
    pub fn request_save_text(&mut self, file_name: String, content: String) {
        self.save_data(file_name, SaveData::Bytes(content.into()));
    }

    pub(super) fn save_data(&mut self, file_name: String, data: SaveData) {
        if self.files.busy() {
            self.notify(self.i18n.t("har-busy"));
            return;
        }
        self.files.pending = Some(Pending::Work(FileWork::Save(data)));
        self.files.dialog = Some(FileDialogRequest::SaveFile { file_name });
    }

    pub(super) fn save_into_folder(&mut self, images: Vec<Arc<mitmora_model::Flow>>) {
        if !self.files.busy() {
            self.files.pending = Some(Pending::Work(FileWork::SaveImages(images)));
            self.files.dialog = Some(FileDialogRequest::SaveFolder);
        }
    }

    /// Imports files dropped onto the window, each through Mitmora or the plugin that knows its
    /// format, one format after the other. A dropped plugin package opens its permission
    /// preview on the Plugins page.
    pub fn import_dropped_files(&mut self, paths: Vec<PathBuf>) {
        let mut packages = Vec::new();
        // By plugin importer, `None` for the formats Mitmora reads itself.
        let mut captures: BTreeMap<Option<usize>, Vec<PathBuf>> = BTreeMap::new();
        let mut ignored = 0;
        for path in paths {
            let extension = path.extension().unwrap_or_default().to_string_lossy();
            let importer = match extension.to_ascii_lowercase().as_str() {
                "mitmora-plugin" => {
                    packages.push(path);
                    continue;
                }
                "har" | "mitm" => None,
                other => {
                    let mut importers = self.plugin_contributions.importers.iter();
                    let known = importers.position(|importer| {
                        importer
                            .extensions
                            .iter()
                            .any(|extension| extension == other)
                    });
                    if known.is_none() {
                        ignored += 1;
                        continue;
                    }
                    known
                }
            };
            captures.entry(importer).or_default().push(path);
        }
        if ignored > 0 {
            self.notify_error(self.i18n.t_with("drop-ignored", &[("count", ignored)]));
        }
        if let Some(package) = packages.first() {
            self.install_dropped_package(package);
        }
        if packages.len() > 1 {
            self.notify_error(self.i18n.t("drop-one-plugin"));
        }
        for (importer, paths) in captures {
            let work = match importer {
                None => FileWork::Import,
                Some(index) => {
                    FileWork::PluginImport(self.plugin_contributions.importers[index].clone())
                }
            };
            self.files.dropped.push_back((work, paths));
        }
        self.start_dropped_import();
    }

    fn install_dropped_package(&mut self, package: &Path) {
        if self.plugin_page.is_busy() {
            self.notify(self.i18n.t("plugin-install-busy"));
            return;
        }
        self.set_active_page(ActivePage::Plugins);
        self.plugin_page.tab = PluginTab::Installed;
        self.install_plugin_from_path(&package.to_string_lossy(), false);
    }

    /// Imports the next dropped files once nothing else is going on.
    fn start_dropped_import(&mut self) {
        if !self.files.busy()
            && let Some((work, paths)) = self.files.dropped.pop_front()
        {
            self.spawn_file_task(work, paths);
        }
    }

    /// Starts work for picked paths and collects finished work. Returns `true` if state
    /// changed.
    pub fn poll_file_tasks(&mut self) -> bool {
        let mut changed = false;
        while let Ok(paths) = self.files.picked_rx.try_recv() {
            changed = true;
            match (self.files.pending.take(), paths.first()) {
                (Some(Pending::PluginArchive), Some(path)) => {
                    self.install_plugin_from_path(&path.to_string_lossy(), false);
                }
                (Some(Pending::PluginFolder { dev_mode }), Some(path)) => {
                    self.install_plugin_from_path(&path.to_string_lossy(), dev_mode);
                }
                (Some(Pending::Work(work)), Some(_)) => self.spawn_file_task(work, paths),
                _ => {}
            }
        }
        self.start_dropped_import();
        let Some(task) = self.files.task.as_mut() else {
            return changed;
        };
        let outcome = match task.try_recv() {
            Err(oneshot::error::TryRecvError::Empty) => return changed,
            Ok(outcome) => outcome,
            Err(oneshot::error::TryRecvError::Closed) => Outcome::Saved(Err(ServiceError::new(
                "file_task_cancelled",
                self.i18n.t("worker-stopped"),
            ))),
        };
        self.files.task = None;
        self.report_file_outcome(outcome);
        self.start_dropped_import();
        true
    }

    fn spawn_file_task(&mut self, work: FileWork, paths: Vec<PathBuf>) {
        let runtime = Arc::clone(self.runtime());
        match work {
            FileWork::PluginExport(export, exporter) => {
                let ids = export.flow_ids();
                let count = ids.len();
                let path = paths.into_iter().next();
                self.files.task = Some(super::worker::run_async(async move {
                    let Some(path) = path else {
                        return Outcome::Exported(Err(ServiceError::new(
                            "no_file",
                            "no path selected",
                        )));
                    };
                    let res = async {
                        let exported = runtime
                            .export_flows_with_plugin(&ids, &exporter.plugin, &exporter.id)
                            .await?;
                        let bytes = exported.bytes.len() as u64;
                        mitmora_runtime::save_bytes(&path, &exported.bytes).map_err(|err| {
                            ServiceError::new("plugin_export_write_failed", err.to_string())
                        })?;
                        Ok(BatchReport { count, bytes })
                    }
                    .await;
                    Outcome::Exported(res)
                }));
                self.poll_file_tasks();
            }
            FileWork::PluginImport(importer) => {
                self.files.task = Some(super::worker::run_async(async move {
                    use std::io::Read as _;
                    let max_bytes = mitmora_runtime::MAX_SCRIPT_BODY_BYTES;
                    let mut outcomes = Vec::with_capacity(paths.len());
                    for path in &paths {
                        let read_res = (|| -> Result<Vec<u8>, ServiceError> {
                            let file = std::fs::File::open(path).map_err(|err| {
                                ServiceError::new("plugin_import_read_failed", err.to_string())
                            })?;
                            let mut bytes = Vec::new();
                            file.take((max_bytes as u64).saturating_add(1))
                                .read_to_end(&mut bytes)
                                .map_err(|err| {
                                    ServiceError::new("plugin_import_read_failed", err.to_string())
                                })?;
                            if bytes.len() > max_bytes {
                                return Err(ServiceError::new(
                                    "plugin_import_too_large",
                                    format!(
                                        "file exceeds plugin import limit of {max_bytes} bytes"
                                    ),
                                ));
                            }
                            Ok(bytes)
                        })();
                        match read_res {
                            Ok(bytes) => {
                                let name = path
                                    .file_name()
                                    .unwrap_or_default()
                                    .to_string_lossy()
                                    .into_owned();
                                outcomes.push(
                                    runtime
                                        .import_bytes_with_plugin(
                                            &importer.plugin,
                                            &importer.id,
                                            &name,
                                            &bytes,
                                        )
                                        .await,
                                );
                            }
                            Err(err) => outcomes.push(Err(err)),
                        }
                    }
                    Outcome::Imported(outcomes)
                }));
                self.poll_file_tasks();
            }
            sync_work => {
                let work = move || match sync_work {
                    FileWork::ExportSessions(ids) => {
                        Outcome::Saved(runtime.export_sessions(&ids, &paths[0]).map(|()| {
                            paths[0]
                                .file_name()
                                .unwrap_or_default()
                                .to_string_lossy()
                                .into_owned()
                        }))
                    }
                    FileWork::ImportFavorite => {
                        Outcome::Favorite(runtime.import_favorite(&paths[0]).map(|_| ()))
                    }
                    FileWork::Load(target) => {
                        use std::io::Read as _;
                        let read = || -> std::io::Result<_> {
                            let mut bytes = Vec::new();
                            std::fs::File::open(&paths[0])?
                                .take(target.byte_limit() as u64 + 1)
                                .read_to_end(&mut bytes)?;
                            Ok(bytes)
                        };
                        let result = read().map_err(|e| e.to_string());
                        Outcome::Loaded(target, result)
                    }
                    FileWork::Save(data) => Outcome::Saved(
                        paths
                            .first()
                            .ok_or_else(|| ServiceError::new("no_file", "no path selected"))
                            .and_then(|path| data.write(&runtime, path)),
                    ),
                    FileWork::SaveImages(images) => {
                        Outcome::SavedImages(save_images(&runtime, images, &paths[0]))
                    }
                    FileWork::Export(export, format) => Outcome::Exported(
                        paths
                            .first()
                            .ok_or_else(|| ServiceError::new("no_file", "no path selected"))
                            .and_then(|path| export.write(path, format)),
                    ),
                    FileWork::Import => Outcome::Imported(
                        paths
                            .iter()
                            .map(|path| {
                                if path
                                    .extension()
                                    .is_some_and(|ext| ext.eq_ignore_ascii_case("mitm"))
                                {
                                    let mut file = std::fs::File::open(path).map_err(|err| {
                                        ServiceError::new("mitm_read_failed", err.to_string())
                                    })?;
                                    runtime.read_flow_file(FlowFileFormat::Mitm, &mut file)
                                } else {
                                    runtime.import_har(path)
                                }
                            })
                            .collect(),
                    ),
                    FileWork::PluginExport(..) | FileWork::PluginImport(..) => {
                        unreachable!("handled asynchronously above")
                    }
                };
                self.files.task = Some(super::worker::run(work));
                self.poll_file_tasks();
            }
        }
    }

    fn report_file_outcome(&mut self, outcome: Outcome) {
        let (failed, toast) = match outcome {
            Outcome::Favorite(Ok(())) => {
                self.refresh_sessions();
                (false, self.i18n.t("sessions-favorite-imported"))
            }
            Outcome::Favorite(Err(e)) => (true, e.message),
            Outcome::Loaded(target, result) => {
                match result.and_then(|bytes| target.apply(self, bytes)) {
                    Ok(()) => return,
                    Err(error) => (true, error),
                }
            }
            Outcome::Saved(Ok(name)) => (false, self.i18n.t_text("file-saved", &[("name", &name)])),
            Outcome::Saved(Err(err)) => (
                true,
                format!("{} · {}", self.i18n.t("file-save-failed"), err.message),
            ),
            Outcome::SavedImages(images) => {
                let key = match images.failed {
                    0 => "images-saved",
                    _ => "images-saved-partly",
                };
                let message = self.i18n.t_text(
                    key,
                    &[
                        ("saved", &images.saved.to_string()),
                        ("failed", &images.failed.to_string()),
                        ("folder", &images.folder),
                    ],
                );
                (images.failed > 0, message)
            }
            Outcome::Exported(Ok(report)) => (
                false,
                self.i18n.t_text(
                    "export-saved",
                    &[
                        ("count", &report.count.to_string()),
                        ("size", &super::format_size(report.bytes)),
                    ],
                ),
            ),
            Outcome::Exported(Err(err)) => {
                tracing::warn!(code = %err.code, "capture export failed");
                let message = format!("{}: {}", self.i18n.t("har-export-failed"), err.message);
                (true, message)
            }
            Outcome::Imported(results) => self.import_toast(results),
        };
        let level = if failed {
            ToastLevel::Error
        } else {
            ToastLevel::Info
        };
        self.toasts.push(level, toast);
    }

    fn import_toast(
        &mut self,
        results: Vec<Result<FlowFileImportSummary, ServiceError>>,
    ) -> (bool, String) {
        let (mut imported, mut skipped, mut failure) = (0, 0, None);
        for result in results {
            match result {
                Ok(summary) => {
                    imported += summary.imported;
                    skipped += summary.skipped;
                }
                Err(err) => failure = Some(err),
            }
        }
        if imported > 0 && self.capture_paused {
            // Paused capture ignores flow events, but imported flows are an explicit request.
            self.reload_all_flows();
        }
        let mut toast = self.i18n.t_with(
            "har-imported",
            &[("count", imported as i64), ("skipped", skipped as i64)],
        );
        let failed = failure.is_some();
        if let Some(err) = failure {
            tracing::warn!(code = %err.code, "capture import failed");
            toast = format!(
                "{toast} · {}: {}",
                self.i18n.t("har-import-failed"),
                err.message
            );
        }
        (failed, toast)
    }
}

/// Local `YYYYMMDD-HHMMSS` of the newest timestamp, for suggested file names.
fn time_stamp(times: impl Iterator<Item = f64>) -> String {
    file_stamp(times.fold(0.0_f64, f64::max))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_stamps_name_files_by_the_newest_flow() {
        let stamp = time_stamp([1.0, 1_733_833_445.5, 3.0].into_iter());
        assert_eq!(stamp, file_stamp(1_733_833_445.5));
    }
}
