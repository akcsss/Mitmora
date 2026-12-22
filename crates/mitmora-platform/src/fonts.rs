//! System CJK font discovery for the native UI (ADR-0009).
//!
//! Returns paths to existing system font files so `mitmora-ui` can render Chinese text
//! without bundling large CJK fonts inside the executable (NFR-PKG-003).

use std::path::PathBuf;

/// One face of a font file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FontFile {
    /// The file, which exists.
    pub path: PathBuf,
    /// The face to use from a collection, 0 in a file with a single one.
    pub index: u32,
}

/// Discovers readable system font files suitable for CJK fallback rendering.
pub trait FontDiscovery: Send + Sync {
    /// Returns the fonts for Simplified Chinese that exist on disk, ordered by preference.
    fn cjk_fonts(&self) -> Vec<FontFile>;
}

/// Default OS-specific system font discovery.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemFonts;

impl FontDiscovery for SystemFonts {
    fn cjk_fonts(&self) -> Vec<FontFile> {
        let mut fonts = candidates();
        fonts.retain(|font| font.path.is_file());
        fonts
    }
}

fn first_face(path: PathBuf) -> FontFile {
    FontFile { path, index: 0 }
}

#[cfg(windows)]
fn candidates() -> Vec<FontFile> {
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
    .map(|name| first_face(fonts_dir.join(name)))
    .into()
}

#[cfg(target_os = "macos")]
fn candidates() -> Vec<FontFile> {
    [
        "/System/Library/Fonts/PingFang.ttc",
        "/System/Library/Fonts/STHeiti Light.ttc",
        "/System/Library/Fonts/Hiragino Sans GB.ttc",
    ]
    .map(|path| first_face(path.into()))
    .into()
}

/// Every distribution keeps its fonts elsewhere, and fontconfig knows where. The well-known
/// places are only for systems without its tools.
#[cfg(not(any(windows, target_os = "macos")))]
fn candidates() -> Vec<FontFile> {
    let listing = std::process::Command::new("fc-match")
        .args(["--sort", "--format", FC_FORMAT, "sans-serif:lang=zh-cn"])
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned());
    let mut fonts = fontconfig_faces(&listing.unwrap_or_default());
    fonts.extend(
        [
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
        ]
        .map(|path| first_face(path.into())),
    );
    fonts
}

#[cfg(any(test, not(any(windows, target_os = "macos"))))]
const FC_FORMAT: &str = "%{index}\t%{lang}\t%{file}\n";

/// Reads the fonts `fc-match` lists in [`FC_FORMAT`]. It always finds some, with Chinese
/// characters or not, and in formats the UI cannot load.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
fn fontconfig_faces(listing: &str) -> Vec<FontFile> {
    let face = |line: &str| {
        let (index, rest) = line.split_once('\t')?;
        let (languages, path) = rest.split_once('\t')?;
        let path = PathBuf::from(path);
        let extension = path.extension()?.to_ascii_lowercase();
        let usable = languages.split('|').any(|language| language == "zh-cn")
            && ["ttf", "ttc", "otf", "otc"]
                .iter()
                .any(|known| extension == *known);
        // The upper half selects a named style of a variable font.
        let index = index.parse::<u32>().ok()? & 0xffff;
        usable.then_some(FontFile { path, index })
    };
    listing.lines().filter_map(face).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returned_paths_all_exist_on_disk() {
        for font in SystemFonts.cjk_fonts() {
            assert!(font.path.is_file(), "{}", font.path.display());
        }
    }

    #[test]
    fn fontconfig_answers_are_limited_to_loadable_chinese_fonts() {
        let listing = FC_FORMAT
            .replace("%{index}", "131074")
            .replace("%{lang}", "aa|zh-cn|zh-sg")
            .replace(
                "%{file}",
                "/usr/share/fonts/google-noto-sans-cjk-vf-fonts/NotoSansCJK-VF.ttc",
            )
            + "0\tde|en\t/usr/share/fonts/dejavu/DejaVuSans.ttf\n"
            + "0\tzh-cn\t/usr/share/fonts/bitmap/song.pcf.gz\n"
            + "0\tzh-cn|zh-tw\t/usr/share/fonts/My Fonts/Song.OTF\n\n";
        let faces: Vec<_> = fontconfig_faces(&listing)
            .into_iter()
            .map(|font| (font.index, font.path.file_name().unwrap().to_owned()))
            .collect();
        assert_eq!(
            faces,
            [(2, "NotoSansCJK-VF.ttc".into()), (0, "Song.OTF".into())]
        );
    }
}
