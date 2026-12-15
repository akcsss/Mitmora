//! About settings: the application version and update check.
//!
//! Checks started on entry or by the user run on a worker thread.

use std::sync::Arc;

use mitmora_runtime::{ApplicationUpdate, PROJECT_URL, ServiceError};
use tokio::sync::oneshot;

use crate::model::AppViewModel;

/// Version of this build.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Progress of the update check.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum UpdateState {
    /// Not checked since the application started.
    #[default]
    Idle,
    /// Waiting for GitHub.
    Checking,
    /// GitHub answered.
    Finished(ApplicationUpdate),
    /// The check failed; the value is the i18n key describing why.
    Failed(&'static str),
}

type CheckResult = Result<ApplicationUpdate, ServiceError>;

#[derive(Debug, Default)]
enum InstallState {
    #[default]
    Idle,
    Requested(String),
    Downloading,
    Ready(&'static str),
    Failed(&'static str),
}

/// About page state.
#[derive(Debug, Default)]
pub struct AboutPage {
    /// Current update check state.
    pub state: UpdateState,
    pending: Option<oneshot::Receiver<CheckResult>>,
    pub(crate) installs_available: bool,
    install: InstallState,
}

impl AboutPage {
    /// Whether a check is running.
    pub fn pending(&self) -> bool {
        self.pending.is_some()
    }

    /// Starts `check` on a worker thread unless one is already running.
    fn start_with(&mut self, check: impl FnOnce() -> CheckResult + Send + 'static) {
        if self.pending.is_some() || self.installing() {
            return;
        }
        self.install = InstallState::Idle;
        let (tx, rx) = oneshot::channel();
        let worker = std::thread::Builder::new()
            .name("mitmora-update-check".into())
            // A failed send means the UI is gone; there is nobody left to tell.
            .spawn(move || drop(tx.send(check())));
        match worker {
            Ok(_) => {
                self.state = UpdateState::Checking;
                self.pending = Some(rx);
            }
            Err(_) => self.state = UpdateState::Failed("update-error-network"),
        }
    }

    /// Collects a finished check. Returns `true` when the state changed.
    fn poll(&mut self) -> bool {
        let Some(receiver) = &mut self.pending else {
            return false;
        };
        self.state = match receiver.try_recv() {
            Err(oneshot::error::TryRecvError::Empty) => return false,
            Ok(Ok(ApplicationUpdate::Available { url, .. })) if !is_project_release(&url) => {
                tracing::warn!("update check returned a release page outside the project");
                UpdateState::Failed("update-error-response")
            }
            Ok(Ok(update)) => UpdateState::Finished(update),
            Ok(Err(error)) => UpdateState::Failed(error_key(error.code)),
            Err(oneshot::error::TryRecvError::Closed) => {
                UpdateState::Failed("update-error-network")
            }
        };
        self.pending = None;
        true
    }

    /// Release page to open, only when it belongs to the project's own releases.
    pub fn release_url(&self) -> Option<&str> {
        match &self.state {
            UpdateState::Finished(ApplicationUpdate::Available { url, .. })
                if is_project_release(url) =>
            {
                Some(url)
            }
            _ => None,
        }
    }

    pub(crate) fn installing(&self) -> bool {
        matches!(
            self.install,
            InstallState::Requested(_) | InstallState::Downloading
        )
    }

    pub(crate) fn finish_install(&mut self, outcome: crate::UpdateOutcome) {
        use crate::UpdateOutcome;
        self.install = match outcome {
            UpdateOutcome::InstallerOpened => InstallState::Ready("update-installer-opened"),
            UpdateOutcome::Saved => InstallState::Ready("update-saved"),
            UpdateOutcome::Cancelled | UpdateOutcome::Quit => InstallState::Idle,
        };
    }

    pub(crate) fn ready_message(&self) -> Option<&'static str> {
        match self.install {
            InstallState::Ready(key) => Some(key),
            _ => None,
        }
    }

    pub(crate) fn install_error(&self) -> Option<&'static str> {
        match self.install {
            InstallState::Failed(key) => Some(key),
            _ => None,
        }
    }

    pub(crate) fn can_install(&self) -> bool {
        self.installs_available && self.install_error() != Some("update-error-package")
    }

    pub(crate) fn request_install(&mut self) {
        if self.can_install()
            && !self.installing()
            && let UpdateState::Finished(ApplicationUpdate::Available { version, .. }) = &self.state
        {
            self.install = InstallState::Requested(version.clone());
        }
    }

    pub(crate) fn take_install_request(&mut self) -> Option<String> {
        if !matches!(self.install, InstallState::Requested(_)) {
            return None;
        }
        match std::mem::replace(&mut self.install, InstallState::Downloading) {
            InstallState::Requested(version) => Some(version),
            _ => None,
        }
    }

    pub(crate) fn fail_install(&mut self, key: &'static str) {
        if key == "update-error-changed" {
            self.state = UpdateState::Failed(key);
            self.install = InstallState::Idle;
        } else {
            self.install = InstallState::Failed(key);
        }
    }
}

fn error_key(code: &str) -> &'static str {
    match code {
        "update_network" => "update-error-network",
        "update_rate_limit" => "update-error-rate",
        _ => "update-error-response",
    }
}

fn is_project_release(url: &str) -> bool {
    url.strip_prefix(PROJECT_URL)
        .and_then(|rest| rest.strip_prefix("/releases/"))
        .is_some_and(|rest| !rest.is_empty() && !rest.contains(['?', '#', '\\', ' ']))
}

impl AppViewModel {
    /// Asks GitHub for a newer stable release (ignored while a check is running).
    pub fn check_for_update(&mut self) {
        let runtime = Arc::clone(self.runtime());
        self.about
            .start_with(move || runtime.check_application_update(APP_VERSION));
    }

    /// Collects a finished update check. Returns `true` when the state changed.
    pub fn poll_about_tasks(&mut self) -> bool {
        self.about.poll()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use super::*;

    fn wait(page: &mut AboutPage) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while page.pending() && Instant::now() < deadline {
            page.poll();
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn available(url: &str) -> ApplicationUpdate {
        ApplicationUpdate::Available {
            version: "1.1.0".into(),
            url: url.into(),
            notes: None,
        }
    }

    #[test]
    fn a_running_check_ignores_repeated_clicks() {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut page = AboutPage::default();
        for _ in 0..3 {
            let calls = Arc::clone(&calls);
            page.start_with(move || {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(ApplicationUpdate::UpToDate)
            });
        }
        assert_eq!(page.state, UpdateState::Checking);
        wait(&mut page);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            page.state,
            UpdateState::Finished(ApplicationUpdate::UpToDate)
        );
    }

    #[test]
    fn failures_map_to_messages_and_can_be_retried() {
        let mut page = AboutPage::default();
        page.start_with(|| Err(ServiceError::new("update_rate_limit", "limited")));
        wait(&mut page);
        assert_eq!(page.state, UpdateState::Failed("update-error-rate"));
        page.start_with(|| Err(ServiceError::new("update_version", "bad")));
        assert_eq!(page.state, UpdateState::Checking);
        wait(&mut page);
        assert_eq!(page.state, UpdateState::Failed("update-error-response"));
    }

    #[test]
    fn missing_package_falls_back_to_the_release_page_without_retrying_the_download() {
        let url = format!("{PROJECT_URL}/releases/tag/v1.1.0");
        let mut page = AboutPage {
            installs_available: true,
            state: UpdateState::Finished(available(&url)),
            ..AboutPage::default()
        };
        page.fail_install("update-error-package");
        assert!(!page.can_install());
        assert_eq!(page.release_url(), Some(url.as_str()));
        page.request_install();
        assert_eq!(page.take_install_request(), None);
    }

    #[test]
    fn only_project_release_pages_are_opened() {
        let mut page = AboutPage::default();
        let good = format!("{PROJECT_URL}/releases/tag/v1.1.0");
        page.state = UpdateState::Finished(available(&good));
        assert_eq!(page.release_url(), Some(good.as_str()));
        for bad in [
            "https://evil.mitmora/releases/tag/v1.1.0".to_owned(),
            format!("{PROJECT_URL}.evil.mitmora/releases/tag/v1"),
            format!("{PROJECT_URL}/issues/1"),
            format!("{PROJECT_URL}/releases/"),
        ] {
            page.state = UpdateState::Finished(available(&bad));
            assert_eq!(page.release_url(), None, "{bad}");
        }
    }
}
