//! Data directory resolution (FR-SYS-008, `docs/PACKAGING.md` §1).
//!
//! Every build keeps its data in the per-user profile (`%APPDATA%\Mitmora` on Windows,
//! `~/.mitmora` elsewhere), like other desktop apps, so moving or replacing the executable never
//! loses the CA or WireGuard keys.

use std::path::PathBuf;

/// Resolved data paths used by desktop and CLI binaries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataPaths {
    /// Root data directory (holds CA files, `wireguard.conf` and recovery records).
    pub root: PathBuf,
    /// Managed external plugins directory (`<root>/plugins`).
    pub plugins_dir: PathBuf,
    /// Per-plugin KV storage directory (`<root>/plugin-data`).
    pub plugin_data_dir: PathBuf,
    /// Atomic system-proxy recovery record (`<root>/proxy-restore.json`).
    pub proxy_restore_file: PathBuf,
    /// First-run onboarding completion marker (`<root>/onboarding-done`).
    pub onboarding_marker: PathBuf,
    /// Desktop settings kept across restarts (`<root>/settings.json`).
    pub settings_file: PathBuf,
}

impl DataPaths {
    /// Builds all subpaths under `root`.
    pub fn from_root(root: PathBuf) -> Self {
        Self {
            plugins_dir: root.join("plugins"),
            plugin_data_dir: root.join("plugin-data"),
            proxy_restore_file: root.join("proxy-restore.json"),
            onboarding_marker: root.join("onboarding-done"),
            settings_file: root.join("settings.json"),
            root,
        }
    }

    /// The `--data-dir` override if given, otherwise the per-user default.
    pub fn resolve(explicit_override: Option<PathBuf>) -> Option<Self> {
        explicit_override.or_else(default_root).map(Self::from_root)
    }
}

/// Default per-user data directory.
pub fn default_root() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(|dir| PathBuf::from(dir).join("Mitmora"))
    }
    #[cfg(not(windows))]
    {
        std::env::home_dir().map(|home| home.join(".mitmora"))
    }
}

/// Default mitmproxy directory (`~/.mitmproxy`) for optional one-time CA import.
pub fn mitmproxy_dir() -> Option<PathBuf> {
    std::env::home_dir().map(|home| home.join(".mitmproxy"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_paths_live_under_the_root() {
        let paths = DataPaths::from_root(PathBuf::from("/home/u/.mitmora"));
        assert_eq!(paths.plugins_dir, PathBuf::from("/home/u/.mitmora/plugins"));
        assert_eq!(
            paths.proxy_restore_file,
            PathBuf::from("/home/u/.mitmora/proxy-restore.json")
        );
    }

    #[test]
    fn explicit_override_wins_over_default() {
        let custom = PathBuf::from("/tmp/custom-mitmora");
        let paths = DataPaths::resolve(Some(custom.clone())).unwrap();
        assert_eq!(paths.root, custom);
    }
}
