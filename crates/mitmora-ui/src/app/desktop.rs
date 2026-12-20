//! Contract between the window event loop and the desktop shell.

use crate::model::{FileDialogRequest, PickedFiles};
use std::sync::Arc;

/// Command sent by the desktop shell (system tray menu, second-instance activation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostCommand {
    /// The native tray has registered or lost its host.
    TrayAvailable(bool),
    /// Show, restore and focus the main window.
    ShowWindow,
    /// Toggle the OS system proxy.
    ToggleSystemProxy,
    /// Quit the application (bypasses close-to-tray).
    Quit,
}

/// What the desktop shell needs after preparing a verified update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateOutcome {
    /// A helper is waiting for this process to shut down.
    Quit,
    /// The OS accepted the installer, but installation is still up to the user.
    InstallerOpened,
    /// A verified package is ready in the chosen directory.
    Saved,
    /// The user dismissed the destination picker.
    Cancelled,
}

/// Reports a staged application update or its localized error key.
pub type UpdateStaged = Box<dyn FnOnce(Result<UpdateOutcome, &'static str>) + Send>;

/// Bridge between the UI and the native desktop shell that owns the tray icon and the
/// single-instance lock (implemented in `apps/mitmora-desktop`).
pub trait DesktopHost: Send + Sync {
    /// Drains commands queued since the last call (called once per frame).
    fn poll_commands(&self) -> Vec<HostCommand>;

    /// Informs the shell that the system proxy state changed (e.g. to update a tray check
    /// mark).
    fn set_proxy_enabled(&self, _enabled: bool) {}

    /// Receives a thread-safe callback that wakes the UI; a host that calls it whenever it
    /// queues a command makes tray clicks take effect immediately.
    fn attach_waker(&self, _wake: Arc<dyn Fn(HostCommand) + Send + Sync>) {}

    /// Whether the host can show native file dialogs ([`DesktopHost::pick_files`]).
    fn supports_file_dialogs(&self) -> bool {
        false
    }

    /// Shows a native file dialog without blocking the UI thread and calls `done` with the
    /// chosen paths (empty when cancelled or unsupported).
    fn pick_files(&self, _request: FileDialogRequest, done: PickedFiles) {
        done(Vec::new());
    }

    /// Whether the host can prepare a matching update package.
    fn supports_application_updates(&self) -> bool {
        false
    }

    /// Whether to check for a newer release shortly after start-up (the real desktop app only;
    /// tests and embedders never contact GitHub on their own).
    fn checks_updates_on_start(&self) -> bool {
        false
    }

    /// Downloads and stages an update on a background worker.
    fn stage_application_update(&self, _version: String, done: UpdateStaged) {
        done(Err("update-error-download"));
    }

    /// Whether the UI should poll [`DesktopHost::poll_commands`] periodically even when idle.
    fn needs_polling(&self) -> bool {
        true
    }
}

/// Host used when running without a tray or single-instance integration (tests, CLI).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopDesktopHost;

impl DesktopHost for NoopDesktopHost {
    fn poll_commands(&self) -> Vec<HostCommand> {
        Vec::new()
    }

    fn needs_polling(&self) -> bool {
        false
    }
}

pub(super) fn attach_waker(cc: &eframe::CreationContext<'_>, host: &dyn DesktopHost) {
    let ctx = cc.egui_ctx.clone();
    #[cfg(windows)]
    let native_window = {
        use raw_window_handle::{HasWindowHandle as _, RawWindowHandle};
        match cc.window_handle().ok().map(|handle| handle.as_raw()) {
            Some(RawWindowHandle::Win32(handle)) => Some(handle.hwnd),
            _ => None,
        }
    };
    host.attach_waker(Arc::new(move |command| {
        #[cfg(not(windows))]
        let _ = command;
        // Windows stops sending redraw events while the window is hidden.
        #[cfg(windows)]
        if let Some(window) = native_window {
            match command {
                HostCommand::ShowWindow => mitmora_runtime::show_native_window(window, true),
                HostCommand::Quit => mitmora_runtime::show_native_window(window, false),
                HostCommand::ToggleSystemProxy | HostCommand::TrayAvailable(_) => {}
            }
        }
        ctx.request_repaint();
    }));
}

pub(super) fn can_hide_window(_cc: &eframe::CreationContext<'_>) -> bool {
    #[cfg(target_os = "linux")]
    {
        use raw_window_handle::{HasWindowHandle as _, RawWindowHandle};
        // Wayland cannot hide or unminimize windows through winit. Keep the menu
        // available but don't intercept close on a window we can't restore.
        matches!(
            _cc.window_handle().map(|handle| handle.as_raw()),
            Ok(RawWindowHandle::Xlib(_) | RawWindowHandle::Xcb(_))
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}
