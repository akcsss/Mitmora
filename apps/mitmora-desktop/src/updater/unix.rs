//! Prepare verified packages without writing into an application bundle or a system directory.

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Result;
use mitmora_runtime::{UpdateDownload, UpdatePackage};
use mitmora_ui::UpdateOutcome;
use tempfile::NamedTempFile;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Installation {
    Bundle,
    Debian,
    AppImage,
}

impl Installation {
    pub(super) fn detect() -> Option<Self> {
        let exe = std::env::current_exe().ok()?;
        match (std::env::consts::OS, std::env::consts::ARCH) {
            ("macos", "aarch64") => Self::bundle(&exe),
            ("linux", "x86_64") => {
                let app_dir = std::env::var_os("APPDIR").map(PathBuf::from);
                Self::linux(
                    &exe,
                    app_dir.as_deref(),
                    Path::new("/var/lib/dpkg/info/mitmora.list"),
                )
            }
            _ => None,
        }
    }

    fn bundle(exe: &Path) -> Option<Self> {
        let app = exe.parent()?.parent()?.parent()?;
        (app.extension()? == "app"
            && exe.ends_with("Contents/MacOS/Mitmora")
            && app.join("Contents/Info.plist").is_file())
        .then_some(Self::Bundle)
    }

    fn linux(exe: &Path, app_dir: Option<&Path>, package_list: &Path) -> Option<Self> {
        if app_dir.is_some_and(|dir| dir.join("usr/bin/mitmora-desktop") == exe) {
            return Some(Self::AppImage);
        }
        if exe == Path::new("/usr/bin/mitmora-desktop")
            && std::fs::read_to_string(package_list)
                .ok()?
                .lines()
                .any(|file| Path::new(file) == exe)
        {
            return Some(Self::Debian);
        }
        None
    }

    pub(super) fn package(&self) -> UpdatePackage {
        match self {
            Self::Bundle => UpdatePackage::MacArm64Dmg,
            Self::Debian => UpdatePackage::LinuxX64Deb,
            Self::AppImage => UpdatePackage::LinuxX64AppImage,
        }
    }

    pub(super) fn stage(&self, _version: &str, payload: UpdateDownload) -> Result<UpdateOutcome> {
        let Some(directory) = rfd::FileDialog::new()
            .set_title(&payload.filename)
            .pick_folder()
        else {
            return Ok(UpdateOutcome::Cancelled);
        };
        let path = self.save(&directory, &payload)?;
        let opener = match self {
            Self::Bundle => "/usr/bin/open",
            Self::Debian => "xdg-open",
            Self::AppImage => return Ok(UpdateOutcome::Saved),
        };
        // A missing desktop handler does not invalidate the saved download.
        if Command::new(opener)
            .arg(path)
            .status()
            .is_ok_and(|status| status.success())
        {
            Ok(UpdateOutcome::InstallerOpened)
        } else {
            Ok(UpdateOutcome::Saved)
        }
    }

    fn save(&self, directory: &Path, payload: &UpdateDownload) -> Result<PathBuf> {
        let path = directory.join(&payload.filename);
        let mut file = NamedTempFile::new_in(directory)?;
        file.write_all(&payload.bytes)?;
        if *self == Self::AppImage {
            file.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o755))?;
        }
        file.as_file().sync_all()?;
        file.persist_noclobber(&path)?;
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_packaged_executables_get_an_update_target() {
        let tmp = tempfile::tempdir().unwrap();
        let contents = tmp.path().join("Renamed.app/Contents");
        std::fs::create_dir_all(&contents).unwrap();
        std::fs::write(contents.join("Info.plist"), "plist").unwrap();
        assert_eq!(
            Installation::bundle(&contents.join("MacOS/Mitmora")),
            Some(Installation::Bundle)
        );
        assert_eq!(Installation::bundle(&contents.join("MacOS/other")), None);

        let list = tmp.path().join("mitmora.list");
        let installed = Path::new("/usr/bin/mitmora-desktop");
        std::fs::write(&list, "/usr/bin/mitmora-desktop\n").unwrap();
        assert_eq!(
            Installation::linux(installed, None, &list),
            Some(Installation::Debian)
        );
        let image = tmp.path().join("usr/bin/mitmora-desktop");
        assert_eq!(
            Installation::linux(&image, Some(tmp.path()), &list),
            Some(Installation::AppImage)
        );
        assert_eq!(Installation::linux(&image, None, &list), None);
        std::fs::write(&list, "/usr/bin/mitmora\n").unwrap();
        assert_eq!(Installation::linux(installed, None, &list), None);
    }

    #[test]
    fn saved_images_are_executable_and_never_overwrite_a_file() {
        let tmp = tempfile::tempdir().unwrap();
        let mut payload = UpdateDownload {
            filename: "Mitmora-1.0.4-linux-x86_64.AppImage".into(),
            bytes: b"original".to_vec(),
            sha256: String::new(),
        };
        let path = Installation::AppImage.save(tmp.path(), &payload).unwrap();
        assert_ne!(path.metadata().unwrap().permissions().mode() & 0o100, 0);
        payload.bytes = b"another".to_vec();
        assert!(Installation::AppImage.save(tmp.path(), &payload).is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"original");
    }
}
