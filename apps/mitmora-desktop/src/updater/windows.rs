//! Applies the verified Windows package after a normal shutdown and restarts the app.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Read as _;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use mitmora_runtime::{
    SingleInstanceGuard, SingleInstanceOutcome, UpdateDownload, UpdatePackage, WindowsInstallation,
    WindowsPackage, install_windows_msi, show_fatal_error, verify_update_digest,
    wait_for_update_process, windows_installation,
};
use tempfile::{Builder, NamedTempFile};

use crate::SINGLE_INSTANCE_NAME;

const STAGE_PREFIX: &str = "mitmora-update-";
const HELPER_EXE: &str = "mitmora-update.exe";
const PACKAGE_EXE: &str = "package.exe";
const PACKAGE_MSI: &str = "package.msi";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const FILE_SHARE_READ: u32 = 1;

pub(super) struct Installation {
    target: PathBuf,
    package: WindowsPackage,
}

impl Installation {
    pub(super) fn detect() -> Option<Self> {
        if !cfg!(target_arch = "x86_64") {
            return None;
        }
        let target = std::env::current_exe().ok()?;
        let package = package_for(&target)?;
        Some(Self { target, package })
    }

    pub(super) fn package(&self) -> UpdatePackage {
        UpdatePackage::Windows(self.package)
    }

    pub(super) fn stage(
        &self,
        version: &str,
        payload: UpdateDownload,
    ) -> Result<mitmora_ui::UpdateOutcome> {
        let stage = Builder::new().prefix(STAGE_PREFIX).tempdir()?;
        fs::write(
            stage.path().join(package_file(self.package)),
            &payload.bytes,
        )?;
        let helper = stage.path().join(HELPER_EXE);
        fs::copy(&self.target, &helper)?;
        Command::new(helper)
            .arg("--apply-update")
            .arg(std::process::id().to_string())
            .arg(&self.target)
            .arg(version)
            .arg(payload.bytes.len().to_string())
            .arg(payload.sha256)
            .spawn()
            .context("Could not start the update helper")?;
        let _ = stage.keep();
        Ok(mitmora_ui::UpdateOutcome::Quit)
    }
}

fn package_for(target: &Path) -> Option<WindowsPackage> {
    if cfg!(feature = "portable") {
        return Some(WindowsPackage::Portable);
    }
    match windows_installation(target)? {
        WindowsInstallation::Setup => Some(WindowsPackage::Setup),
        WindowsInstallation::Msi(2052) => Some(WindowsPackage::MsiChinese),
        WindowsInstallation::Msi(_) => Some(WindowsPackage::MsiEnglish),
    }
}

fn package_file(package: WindowsPackage) -> &'static str {
    match package {
        WindowsPackage::Portable | WindowsPackage::Setup => PACKAGE_EXE,
        WindowsPackage::MsiChinese | WindowsPackage::MsiEnglish => PACKAGE_MSI,
    }
}

/// Handles the internal apply/cleanup entry points before the normal UI starts.
pub(crate) fn handle_args(args: &[OsString]) -> Result<bool> {
    match args.get(1).and_then(|arg| arg.to_str()) {
        Some("--apply-update") => {
            let [_, _, parent, target, version, size, sha256] = args else {
                bail!("Invalid update helper arguments");
            };
            let parent = parent.to_str().context("Invalid update parent")?.parse()?;
            let version = version.to_str().context("Invalid update version")?;
            let size = size.to_str().context("Invalid update size")?.parse()?;
            let sha256 = sha256.to_str().context("Invalid update checksum")?;
            apply_after_exit(parent, Path::new(target), version, size, sha256)?;
            Ok(true)
        }
        Some("--finish-update") => {
            if let [_, _, helper, name] = args
                && let Some(helper) = helper.to_str().and_then(|id| id.parse().ok())
                && wait_for_update_process(helper).is_ok()
                && let Some(stage) = staged_directory(name)
            {
                clean_stage(&stage);
            }
            // Continue into the application after the helper exits.
            Ok(false)
        }
        _ => Ok(false),
    }
}

fn staged_directory(name: &OsStr) -> Option<PathBuf> {
    let token = name.to_str()?.strip_prefix(STAGE_PREFIX)?;
    if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return None;
    }
    let root = std::env::temp_dir().canonicalize().ok()?;
    let stage = root.join(name).canonicalize().ok()?;
    (stage.parent() == Some(root.as_path()) && stage.file_name() == Some(name)).then_some(stage)
}

fn apply_after_exit(
    parent: u32,
    target: &Path,
    version: &str,
    size: usize,
    sha256: &str,
) -> Result<()> {
    let helper = std::env::current_exe()?;
    ensure!(
        helper.file_name() == Some(OsStr::new(HELPER_EXE)),
        "Not an update helper"
    );
    let name = helper
        .parent()
        .and_then(Path::file_name)
        .context("Missing update directory")?;
    let stage = staged_directory(name).context("Invalid update directory")?;
    ensure!(
        helper.canonicalize()? == stage.join(HELPER_EXE),
        "Unexpected update helper path"
    );
    wait_for_update_process(parent)?;
    let guard = match SingleInstanceGuard::acquire(SINGLE_INSTANCE_NAME)? {
        SingleInstanceOutcome::Primary(guard) => guard,
        SingleInstanceOutcome::AlreadyRunning => {
            bail!("Mitmora was opened before the update could be installed");
        }
    };

    let result = install(&stage, target, version, size, sha256);
    // The installer never owns the single-instance guard. Release it before restarting.
    drop(guard);
    if !target.is_file() {
        result.context("The desktop executable could not be restarted")?;
        bail!("The updated desktop executable is missing");
    }
    if let Err(error) = result {
        show_fatal_error("Mitmora", &format!("更新失败 / Update failed\n\n{error:#}"));
    }
    Command::new(target)
        .arg("--finish-update")
        .arg(std::process::id().to_string())
        .arg(name)
        .spawn()
        .context("Could not restart Mitmora")?;
    Ok(())
}

fn install(stage: &Path, target: &Path, version: &str, size: usize, sha256: &str) -> Result<()> {
    let package = package_for(target).context("Could not identify this Windows installation")?;
    let payload = stage.join(package_file(package));
    // Keep the verified payload open without write/delete sharing through installation.
    let locked = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&payload)?;
    ensure!(
        locked.metadata()?.len() == size as u64,
        "Update package size changed"
    );
    let mut bytes = Vec::new();
    (&locked).take(size as u64).read_to_end(&mut bytes)?;
    ensure!(
        verify_update_digest(&bytes, size, sha256),
        "Update package checksum did not match"
    );
    drop(bytes);
    let folder = target.parent().context("Missing installation directory")?;
    match package {
        WindowsPackage::Portable => {
            // Verify the staged build can start before replacing the current executable.
            verify_version(&payload, version, "portable")?;
            replace_portable(&payload, target)?;
        }
        WindowsPackage::Setup => {
            // NSIS takes its unquoted /D= directory as the last raw argument.
            let mut directory = OsString::from("/D=");
            directory.push(folder);
            let status = Command::new(&payload)
                .arg("/S")
                .raw_arg(directory)
                .creation_flags(CREATE_NO_WINDOW)
                .status()?;
            ensure!(status.success(), "NSIS installer failed: {status}");
            verify_version(target, version, "installed")?;
        }
        WindowsPackage::MsiChinese | WindowsPackage::MsiEnglish => {
            install_windows_msi(&payload, folder)?;
            verify_version(target, version, "installed")?;
        }
    }
    drop(locked);
    Ok(())
}

fn verify_version(exe: &Path, version: &str, kind: &str) -> Result<()> {
    let output = Command::new(exe)
        .arg("--version")
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    let expected = format!("mitmora-desktop {version} ({kind})");
    ensure!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == expected,
        "The executable did not report the expected version {version}"
    );
    Ok(())
}

fn replace_portable(payload: &Path, target: &Path) -> Result<()> {
    // Create the new file next to the old one so the final replacement is atomic.
    let folder = target
        .parent()
        .context("Missing portable executable directory")?;
    let mut new_exe = NamedTempFile::new_in(folder)?;
    std::io::copy(&mut fs::File::open(payload)?, new_exe.as_file_mut())?;
    new_exe.as_file().sync_all()?;
    new_exe.persist(target)?;
    Ok(())
}

fn clean_stage(stage: &Path) {
    for filename in [PACKAGE_EXE, PACKAGE_MSI, HELPER_EXE] {
        let _ = fs::remove_file(stage.join(filename));
    }
    let _ = fs::remove_dir(stage);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_update_replaces_only_the_target_and_keeps_it_on_a_missing_payload() {
        let directory = tempfile::tempdir().unwrap();
        let old = directory.path().join("Mitmora.exe");
        let new = directory.path().join("new.exe");
        let settings = directory.path().join("settings.json");
        fs::write(&old, "old").unwrap();
        fs::write(&settings, "settings").unwrap();
        assert!(replace_portable(&new, &old).is_err());
        assert_eq!(fs::read(&old).unwrap(), b"old");
        fs::write(&new, "new").unwrap();
        replace_portable(&new, &old).unwrap();
        assert_eq!(fs::read(&old).unwrap(), b"new");
        assert_eq!(fs::read(&settings).unwrap(), b"settings");
    }
}
