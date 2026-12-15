//! System CJK font discovery for the native UI (ADR-0009).
//!
//! Returns paths to existing system font files so `mitmora-ui` can render Chinese text
//! without bundling large CJK fonts inside the executable (NFR-PKG-003).

use std::path::PathBuf;

/// Discovers readable system font files suitable for CJK fallback rendering.
pub trait FontDiscovery: Send + Sync {
    /// Returns candidate font file paths that exist on disk, ordered by preference.
    fn cjk_fonts(&self) -> Vec<PathBuf>;
}

/// Default OS-specific system font discovery.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemFonts;

impl FontDiscovery for SystemFonts {
    fn cjk_fonts(&self) -> Vec<PathBuf> {
        candidate_paths()
            .into_iter()
            .filter(|path| path.is_file())
            .collect()
    }
}

#[cfg(windows)]
fn candidate_paths() -> Vec<PathBuf> {
    let fonts_dir = std::env::var_os("WINDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("Fonts");
    [
        "msyh.ttc",   // Microsoft YaHei (Win10/11 default Chinese UI font)
        "Deng.ttf",   // DengXian
        "simhei.ttf", // SimHei
        "simsun.ttc", // SimSun
    ]
    .into_iter()
    .map(|name| fonts_dir.join(name))
    .collect()
}

#[cfg(target_os = "macos")]
fn candidate_paths() -> Vec<PathBuf> {
    [
        "/System/Library/Fonts/PingFang.ttc",
        "/System/Library/Fonts/STHeiti Light.ttc",
        "/System/Library/Fonts/Hiragino Sans GB.ttc",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}

#[cfg(not(any(windows, target_os = "macos")))]
fn candidate_paths() -> Vec<PathBuf> {
    [
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returned_paths_all_exist_on_disk() {
        for path in SystemFonts.cjk_fonts() {
            assert!(path.is_file(), "{}", path.display());
        }
    }
}
