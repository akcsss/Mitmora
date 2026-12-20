//! Update checks for the GitHub releases of the desktop application.

use mitmora_plugin_api::Version;
use mitmora_plugins::{PluginFetchRequest, PluginFetcher};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::ServiceError;
use crate::plugins::fetcher::RuntimePluginFetcher;

/// Official project website.
pub const PROJECT_URL: &str = "https://github.com/nomukii/Mitmora";

/// GitHub's endpoint that excludes drafts and pre-releases.
pub(crate) const LATEST_RELEASE: &str =
    "https://api.github.com/repos/nomukii/Mitmora/releases/latest";
const MAX_UPDATE_BYTES: usize = 128 * 1024 * 1024;

/// Result of an application update check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplicationUpdate {
    /// There is no published stable release.
    NoRelease,
    /// The installed version is at least as new as the release.
    UpToDate,
    /// A newer stable version is available on GitHub.
    Available {
        /// The published version.
        version: String,
        /// A project-owned page with release notes and downloads.
        url: String,
        /// The published release notes in Markdown, if supplied.
        notes: Option<String>,
    },
}

/// Desktop artifacts published by the release workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdatePackage {
    /// Match the existing installer and language.
    Windows(WindowsPackage),
    /// Apple Silicon disk image.
    MacArm64Dmg,
    /// Debian package for Linux x86_64.
    LinuxX64Deb,
    /// Portable image for Linux x86_64.
    LinuxX64AppImage,
}

impl UpdatePackage {
    fn filename(self, version: &Version) -> String {
        match self {
            Self::Windows(package) => format!("Mitmora_{version}_{}", package.suffix()),
            Self::MacArm64Dmg => format!("Mitmora-{version}-macos-arm64.dmg"),
            Self::LinuxX64Deb => format!("Mitmora-{version}-linux-x86_64.deb"),
            Self::LinuxX64AppImage => format!("Mitmora-{version}-linux-x86_64.AppImage"),
        }
    }
}

/// Installer variants supported by the Windows update helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsPackage {
    /// Standalone Windows executable.
    Portable,
    /// Per-user NSIS installation.
    Setup,
    /// Per-machine MSI installation in Simplified Chinese.
    MsiChinese,
    /// Per-machine MSI installation in English.
    MsiEnglish,
}

impl WindowsPackage {
    fn suffix(self) -> &'static str {
        match self {
            Self::Portable => "x64-portable.exe",
            Self::Setup => "x64-setup.exe",
            Self::MsiChinese => "x64_zh-CN.msi",
            Self::MsiEnglish => "x64_en-US.msi",
        }
    }
}

/// A package downloaded from GitHub and checked against the release metadata.
pub struct UpdateDownload {
    /// Exact release asset name derived from the validated version and package.
    pub filename: String,
    /// Verified bytes of the package.
    pub bytes: Vec<u8>,
    /// Hexadecimal SHA-256 from GitHub, passed to the installation helper.
    pub sha256: String,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    body: Option<String>,
    #[serde(default)]
    assets: Vec<ReleaseAsset>,
}

#[derive(Deserialize)]
struct ReleaseAsset {
    name: String,
    size: usize,
    digest: Option<String>,
}

/// Asks GitHub for the latest stable release and compares it with `current`. Blocking.
pub(crate) fn check(
    fetcher: &impl PluginFetcher,
    current: &str,
) -> Result<ApplicationUpdate, ServiceError> {
    describe_release(current, fetch_latest(fetcher)?)
}

fn fetch_latest(fetcher: &impl PluginFetcher) -> Result<Option<Release>, ServiceError> {
    let headers = [
        ("Accept", "application/vnd.github+json"),
        ("X-GitHub-Api-Version", "2022-11-28"),
    ];
    let response = fetcher
        .fetch(PluginFetchRequest {
            url: LATEST_RELEASE.to_owned(),
            method: "GET".to_owned(),
            headers: headers
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
            body: None,
            body_base64: None,
            budget: None,
        })
        .map_err(|_| ServiceError::new("update_network", "Cannot reach GitHub"))?;
    parse_release(response.status, &response.body)
}

fn parse_release(status: u16, body: &str) -> Result<Option<Release>, ServiceError> {
    match status {
        404 => return Ok(None),
        403 | 429 => {
            return Err(ServiceError::new(
                "update_rate_limit",
                "GitHub denied or rate-limited the update check",
            ));
        }
        200 => {}
        _ => {
            return Err(ServiceError::new(
                "update_response",
                format!("GitHub returned HTTP {status}"),
            ));
        }
    }
    serde_json::from_str(body)
        .map(Some)
        .map_err(|_| ServiceError::new("update_response", "Invalid GitHub release metadata"))
}

fn parse_version(text: &str) -> Result<Version, ServiceError> {
    Version::parse(text)
        .map_err(|_| ServiceError::new("update_version", "Cannot interpret the release version"))
}

fn stable_version(release: &Release) -> Result<Option<Version>, ServiceError> {
    let tag = &release.tag_name;
    let version = parse_version(tag.strip_prefix('v').unwrap_or(tag))?;
    Ok((!release.draft && !release.prerelease && version.pre.is_empty()).then_some(version))
}

fn describe_release(
    current: &str,
    release: Option<Release>,
) -> Result<ApplicationUpdate, ServiceError> {
    let Some(release) = release else {
        return Ok(ApplicationUpdate::NoRelease);
    };
    let Some(version) = stable_version(&release)? else {
        return Ok(ApplicationUpdate::NoRelease);
    };
    let tag = &release.tag_name;
    if version.cmp_precedence(&parse_version(current)?).is_gt() {
        Ok(ApplicationUpdate::Available {
            version: version.to_string(),
            url: format!("{PROJECT_URL}/releases/tag/{tag}"),
            notes: release
                .body
                .as_deref()
                .map(str::trim)
                .filter(|notes| !notes.is_empty())
                .map(str::to_owned),
        })
    } else {
        Ok(ApplicationUpdate::UpToDate)
    }
}

/// Downloads the matching package from the project's release and verifies its published digest.
pub(crate) fn download(
    fetcher: &RuntimePluginFetcher,
    current: &str,
    requested: &str,
    package: UpdatePackage,
) -> Result<UpdateDownload, ServiceError> {
    let current = parse_version(current)?;
    let requested = parse_version(requested)?;
    let version_changed = || {
        ServiceError::new(
            "update_changed",
            "The latest release changed. Check for updates again",
        )
    };
    let release = fetch_latest(fetcher)?.ok_or_else(version_changed)?;
    let version = stable_version(&release)?.ok_or_else(version_changed)?;
    if version != requested || !version.cmp_precedence(&current).is_gt() {
        return Err(version_changed());
    }
    let name = package.filename(&version);
    let asset = release
        .assets
        .iter()
        .find(|asset| asset.name == name && (1..=MAX_UPDATE_BYTES).contains(&asset.size))
        .ok_or_else(|| ServiceError::new("update_package", "The release package is unavailable"))?;
    let expected = asset
        .digest
        .as_deref()
        .and_then(|digest| digest.strip_prefix("sha256:"))
        .filter(|digest| digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or_else(|| {
            ServiceError::new("update_integrity", "The package has no SHA-256 digest")
        })?;
    let url = format!(
        "{PROJECT_URL}/releases/download/{}/{name}",
        release.tag_name
    );
    let bytes = fetcher
        .get_https_bytes(&url, asset.size + 64 * 1024)
        .map_err(|_| ServiceError::new("update_download", "Cannot download the release package"))?;
    if !verify_update_digest(&bytes, asset.size, expected) {
        return Err(ServiceError::new(
            "update_integrity",
            "The package checksum did not match",
        ));
    }
    Ok(UpdateDownload {
        filename: name,
        bytes,
        sha256: expected.to_owned(),
    })
}

/// Checks that staged bytes still match the length and SHA-256 of the release package.
pub fn verify_update_digest(bytes: &[u8], size: usize, expected: &str) -> bool {
    if bytes.len() != size {
        return false;
    }
    let actual: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    actual.eq_ignore_ascii_case(expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interpret_release(
        current: &str,
        status: u16,
        body: &str,
    ) -> Result<ApplicationUpdate, ServiceError> {
        describe_release(current, parse_release(status, body)?)
    }

    #[test]
    fn package_names_match_packaging_and_downloads_must_match_the_digest_and_size() {
        let version = Version::parse("1.0.1").unwrap();
        assert_eq!(
            UpdatePackage::Windows(WindowsPackage::Portable).filename(&version),
            "Mitmora_1.0.1_x64-portable.exe"
        );
        assert_eq!(
            UpdatePackage::Windows(WindowsPackage::Setup).filename(&version),
            "Mitmora_1.0.1_x64-setup.exe"
        );
        assert_eq!(
            UpdatePackage::Windows(WindowsPackage::MsiChinese).filename(&version),
            "Mitmora_1.0.1_x64_zh-CN.msi"
        );
        assert_eq!(
            UpdatePackage::Windows(WindowsPackage::MsiEnglish).filename(&version),
            "Mitmora_1.0.1_x64_en-US.msi"
        );
        assert_eq!(
            UpdatePackage::MacArm64Dmg.filename(&version),
            "Mitmora-1.0.1-macos-arm64.dmg"
        );
        assert_eq!(
            UpdatePackage::LinuxX64Deb.filename(&version),
            "Mitmora-1.0.1-linux-x86_64.deb"
        );
        assert_eq!(
            UpdatePackage::LinuxX64AppImage.filename(&version),
            "Mitmora-1.0.1-linux-x86_64.AppImage"
        );
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert!(verify_update_digest(b"abc", 3, digest));
        assert!(!verify_update_digest(b"abd", 3, digest));
        assert!(!verify_update_digest(b"abc", 4, digest));
    }

    #[test]
    fn distinguishes_newer_stable_versions_from_empty_or_pre_release() {
        assert_eq!(
            interpret_release("1.0.0", 404, "").unwrap(),
            ApplicationUpdate::NoRelease
        );
        let release = r#"{"tag_name":"v1.10.0","draft":false,"prerelease":false,"html_url":"https://untrusted.invalid"}"#;
        assert_eq!(
            interpret_release("1.9.0", 200, release).unwrap(),
            ApplicationUpdate::Available {
                version: "1.10.0".into(),
                url: format!("{PROJECT_URL}/releases/tag/v1.10.0"),
                notes: None,
            }
        );
        assert_eq!(
            interpret_release("1.10.0", 200, release).unwrap(),
            ApplicationUpdate::UpToDate
        );
        assert_eq!(
            interpret_release("2.0.0", 200, release).unwrap(),
            ApplicationUpdate::UpToDate
        );
        let preview = r#"{"tag_name":"v2.0.0-rc.1","draft":false,"prerelease":true}"#;
        assert_eq!(
            interpret_release("1.0.0", 200, preview).unwrap(),
            ApplicationUpdate::NoRelease
        );
        assert_eq!(
            interpret_release("1.0.0", 429, "").unwrap_err().code,
            "update_rate_limit"
        );
    }

    #[test]
    fn available_update_carries_published_notes() {
        for (body, notes) in [
            (
                r#""\n## 更新日志\n\n- 改进抓包体验\n""#,
                Some("## 更新日志\n\n- 改进抓包体验"),
            ),
            (r#"" \r\n ""#, None),
            ("null", None),
        ] {
            let release = format!(
                r#"{{"tag_name":"v1.0.1","draft":false,"prerelease":false,"body":{body}}}"#
            );
            assert_eq!(
                interpret_release("1.0.0", 200, &release).unwrap(),
                ApplicationUpdate::Available {
                    version: "1.0.1".into(),
                    url: format!("{PROJECT_URL}/releases/tag/v1.0.1"),
                    notes: notes.map(str::to_owned),
                }
            );
        }
    }
}
