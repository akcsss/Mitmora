//! HAR export and import from the Flows page (FR-FILE-002, FR-FILE-003).
//!
//! The view-model never opens a dialog itself: it queues a [`FileDialogRequest`] that the
//! app shell hands to the desktop host, and receives the chosen path back through a
//! channel. Reading and writing the file then runs on a blocking worker, and the result is
//! collected by [`AppViewModel::poll_file_tasks`], so the UI thread never waits on disk.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc;

use mitmora_model::FlowId;
use mitmora_runtime::{FlowFileImportSummary, FlowService, ServiceError};
use tokio::sync::oneshot;

use crate::model::clock::file_stamp;
use crate::model::toast::ToastLevel;
use crate::model::{ActivePage, AppViewModel, PluginTab};

/// Which flows a HAR export contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HarScope {
    /// The selected rows.
    Selected,
    /// Every row passing the current filters.
    Filtered,
    /// Every captured flow.
    All,
}

impl HarScope {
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
    /// Choose one or more HAR files to import.
    OpenHar,
    /// Choose a `.mitmora-plugin` package to install.
    OpenPluginArchive,
    /// Choose a plugin directory (installed, or loaded in place in development mode).
    OpenPluginFolder,
    /// Choose where to save a file a plugin produced.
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
    PluginFolder {
        dev_mode: bool,
    },
    /// Text a plugin produced, written to the picked path.
    PluginFile {
        content: String,
    },
}

/// HAR work run on a blocking worker.
#[derive(Debug)]
enum FileWork {
    Export(Vec<FlowId>),
    Import,
}

/// Finished background file work.
#[derive(Debug)]
enum Outcome {
    Exported(Result<usize, ServiceError>),
    Imported(Vec<Result<FlowFileImportSummary, ServiceError>>),
}

/// Callback reporting the paths picked in a file dialog (empty when cancelled).
pub type PickedFiles = Box<dyn FnOnce(Vec<PathBuf>) + Send>;

/// Which kind of background HAR task is running (for accurate error reporting if aborted).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileTaskKind {
    Export,
    Import,
}

/// HAR dialog and background task state.
#[derive(Debug)]
pub struct FileTasks {
    /// Whether the desktop host can show file dialogs (set by the app shell).
    pub dialogs_available: bool,
    dialog: Option<FileDialogRequest>,
    pending: Option<Pending>,
    picked_tx: mpsc::Sender<Vec<PathBuf>>,
    picked_rx: mpsc::Receiver<Vec<PathBuf>>,
    task: Option<oneshot::Receiver<Outcome>>,
    task_kind: Option<FileTaskKind>,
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
            task_kind: None,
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
    /// Number of HTTP flows a HAR export with `scope` would write.
    pub fn har_scope_count(&self, scope: HarScope) -> usize {
        self.har_scope_ids(scope).len()
    }

    fn har_scope_ids(&self, scope: HarScope) -> Vec<FlowId> {
        let visible_http = self
            .visible
            .iter()
            .filter_map(|&idx| self.rows.get(idx))
            .filter(|row| row.is_http);
        match scope {
            HarScope::Selected => self.selection.ordered(visible_http.map(|row| row.id)),
            HarScope::Filtered => visible_http.map(|row| row.id).collect(),
            HarScope::All => self
                .rows
                .iter()
                .filter(|row| row.is_http)
                .map(|row| row.id)
                .collect(),
        }
    }

    /// Asks for a save location and then exports the flows in `scope` as HAR.
    pub fn request_har_export(&mut self, scope: HarScope) {
        let ids = self.har_scope_ids(scope);
        if ids.is_empty() || self.files.busy() {
            return;
        }
        let stamp = time_stamp(self.rows.iter().map(|row| row.timestamp_created));
        self.files.pending = Some(Pending::Work(FileWork::Export(ids)));
        self.files.dialog = Some(FileDialogRequest::SaveHar {
            file_name: format!("mitmora-{stamp}.har"),
        });
    }

    /// Asks for HAR files to import.
    pub fn request_har_import(&mut self) {
        if self.files.busy() {
            return;
        }
        self.files.pending = Some(Pending::Work(FileWork::Import));
        self.files.dialog = Some(FileDialogRequest::OpenHar);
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
        if self.files.busy() {
            self.notify(self.i18n.t("har-busy"));
            return;
        }
        self.files.pending = Some(Pending::PluginFile { content });
        self.files.dialog = Some(FileDialogRequest::SaveFile { file_name });
    }

    /// Imports HAR files dropped onto the window; a dropped plugin package opens its
    /// permission preview on the Plugins page. Other files are ignored.
    pub fn import_dropped_files(&mut self, paths: Vec<PathBuf>) {
        let has_extension = |path: &PathBuf, wanted: &str| {
            path.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case(wanted))
        };
        if let Some(plugin) = paths
            .iter()
            .find(|path| has_extension(path, "mitmora-plugin"))
        {
            self.set_active_page(ActivePage::Plugins);
            self.plugin_page.tab = PluginTab::Installed;
            self.install_plugin_from_path(&plugin.to_string_lossy(), false);
        }
        let paths: Vec<PathBuf> = paths
            .into_iter()
            .filter(|path| has_extension(path, "har"))
            .collect();
        if paths.is_empty() {
            return;
        }
        if self.files.busy() {
            self.notify(self.i18n.t("har-busy"));
            return;
        }
        self.spawn_file_task(FileWork::Import, paths);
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
                (Some(Pending::PluginFile { content }), Some(path)) => {
                    let name = path.file_name().unwrap_or_default().to_string_lossy();
                    match std::fs::write(path, content) {
                        Ok(()) => self.notify(self.i18n.t_text("file-saved", &[("name", &name)])),
                        Err(error) => self
                            .notify_error(format!("{}: {error}", self.i18n.t("file-save-failed"))),
                    }
                }
                _ => {}
            }
        }
        let Some(task) = self.files.task.as_mut() else {
            return changed;
        };
        let outcome = match task.try_recv() {
            Err(oneshot::error::TryRecvError::Empty) => return changed,
            Ok(outcome) => outcome,
            Err(oneshot::error::TryRecvError::Closed) => {
                let err =
                    ServiceError::new("har_task_cancelled", "file task ended without a result");
                match self.files.task_kind {
                    Some(FileTaskKind::Import) => Outcome::Imported(vec![Err(err)]),
                    _ => Outcome::Exported(Err(err)),
                }
            }
        };
        self.files.task = None;
        self.files.task_kind = None;
        self.report_file_outcome(outcome);
        true
    }

    fn spawn_file_task(&mut self, work: FileWork, paths: Vec<PathBuf>) {
        let kind = match &work {
            FileWork::Export(_) => FileTaskKind::Export,
            FileWork::Import => FileTaskKind::Import,
        };
        let runtime = Arc::clone(self.runtime());
        let work = move || match work {
            FileWork::Export(ids) => Outcome::Exported(match paths.first() {
                Some(path) => runtime.export_har(&ids, path),
                None => Ok(0),
            }),
            FileWork::Import => {
                Outcome::Imported(paths.iter().map(|path| runtime.import_har(path)).collect())
            }
        };
        let (tx, rx) = oneshot::channel();
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn_blocking(move || drop(tx.send(work())));
            }
            Err(_) => drop(tx.send(work())),
        }
        self.files.task = Some(rx);
        self.files.task_kind = Some(kind);
        self.poll_file_tasks();
    }

    fn report_file_outcome(&mut self, outcome: Outcome) {
        let (failed, toast) = match outcome {
            Outcome::Exported(Ok(count)) => (
                false,
                self.i18n.t_with("har-exported", &[("count", count as i64)]),
            ),
            Outcome::Exported(Err(err)) => {
                tracing::warn!(code = %err.code, "HAR export failed");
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
            tracing::warn!(code = %err.code, "HAR import failed");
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
