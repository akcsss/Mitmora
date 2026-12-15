//! Shared update download and platform-specific installation handoff.

use std::sync::Arc;

use anyhow::Result;
use mitmora_runtime::Runtime;
use mitmora_ui::UpdateOutcome;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::Installation;
#[cfg(windows)]
pub(super) use windows::handle_args;

#[cfg(not(windows))]
mod unix;
#[cfg(not(windows))]
use unix::Installation;

pub(super) struct Updater {
    runtime: Arc<Runtime>,
    installation: Installation,
}

impl Updater {
    pub(super) fn new(runtime: Arc<Runtime>) -> Option<Self> {
        Some(Self {
            runtime,
            installation: Installation::detect()?,
        })
    }

    pub(super) fn stage(&self, version: &str) -> Result<UpdateOutcome> {
        let payload = self.runtime.download_application_update(
            env!("CARGO_PKG_VERSION"),
            version,
            self.installation.package(),
        )?;
        self.installation.stage(version, payload)
    }
}
