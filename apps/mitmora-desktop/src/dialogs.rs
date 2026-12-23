//! Native file dialogs (HAR export and import, plugin install), shown on a worker thread so
//! the UI keeps drawing while the dialog is open.

use std::path::PathBuf;

use mitmora_ui::{FileDialogRequest, PickedFiles};

/// Whether this build can show native file dialogs.
pub(crate) const AVAILABLE: bool = cfg!(any(windows, target_os = "macos", target_os = "linux"));

/// Shows the dialog for `request` and reports the chosen paths (empty when cancelled).
pub(crate) fn pick(request: FileDialogRequest, done: PickedFiles) {
    let spawned = std::thread::Builder::new()
        .name("mitmora-file-dialog".into())
        .spawn(move || done(show(request)));
    if let Err(error) = spawned {
        tracing::warn!(%error, "could not start the file dialog thread");
    }
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn default_dialog_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    let downloads = home.join("Downloads");
    if downloads.is_dir() {
        Some(downloads)
    } else if home.is_dir() {
        Some(home)
    } else {
        None
    }
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn base_dialog() -> rfd::FileDialog {
    let dialog = rfd::FileDialog::new();
    if let Some(dir) = default_dialog_dir() {
        dialog.set_directory(dir)
    } else {
        dialog
    }
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
fn show(request: FileDialogRequest) -> Vec<PathBuf> {
    let har = || base_dialog().add_filter("HAR", &["har"]);
    match request {
        FileDialogRequest::SaveHar { file_name } => {
            let file_name = if file_name.to_ascii_lowercase().ends_with(".har") {
                file_name
            } else {
                format!("{file_name}.har")
            };
            har()
                .set_file_name(file_name)
                .save_file()
                .into_iter()
                .collect()
        }
        FileDialogRequest::OpenFile => base_dialog().pick_file().into_iter().collect(),
        FileDialogRequest::OpenCapture => base_dialog()
            .add_filter("HAR / mitmproxy", &["har", "mitm"])
            .pick_files()
            .unwrap_or_default(),
        FileDialogRequest::OpenPluginArchive => base_dialog()
            .add_filter("Mitmora plugin", &["mitmora-plugin"])
            .pick_file()
            .into_iter()
            .collect(),
        FileDialogRequest::OpenPluginFolder | FileDialogRequest::SaveFolder => {
            base_dialog().pick_folder().into_iter().collect()
        }
        FileDialogRequest::SaveFile { file_name } => {
            let mut dialog = base_dialog().set_file_name(&file_name);
            if let Some((_, extension)) = file_name.rsplit_once('.') {
                dialog = dialog.add_filter(extension.to_uppercase(), &[extension]);
            }
            dialog.save_file().into_iter().collect()
        }
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn show(_request: FileDialogRequest) -> Vec<PathBuf> {
    Vec::new()
}
