//! System font discovery for the native UI.
//!
//! Returns paths to existing system font files so `mitmora-ui` can render Chinese, Japanese and
//! Korean text without bundling large fonts inside the executable.

use std::path::PathBuf;

/// One face of a font file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FontFile {
    /// The file, which exists.
    pub path: PathBuf,
    /// The face to use from a collection, 0 in a file with a single one.
    pub index: u32,
}

/// Characters that system fonts provide together, and that the bundled fonts lack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WritingSystem {
    /// Chinese characters. Fonts for Simplified Chinese have the traditional ones and the
    /// Japanese syllables, too.
    Chinese,
    /// Hangul, which most Chinese fonts lack.
    Korean,
}

impl WritingSystem {
    /// Every writing system.
    pub const ALL: [Self; 2] = [Self::Chinese, Self::Korean];

    /// A character that tells whether a font is made for this writing system.
    pub const fn sample(self) -> char {
        match self {
            // Korean and Japanese fonts have only the traditional form.
            Self::Chinese => '简',
            Self::Korean => '한',
        }
    }
}

/// Discovers readable system font files for the writing systems the bundled fonts lack.
pub trait FontDiscovery: Send + Sync {
    /// Returns the fonts for `writing` that exist on disk, ordered by preference.
    fn fonts_for(&self, writing: WritingSystem) -> Vec<FontFile>;
}

/// Default OS-specific system font discovery.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemFonts;

impl FontDiscovery for SystemFonts {
    fn fonts_for(&self, writing: WritingSystem) -> Vec<FontFile> {
        let mut fonts = candidates(writing);
        fonts.retain(|font| font.path.is_file());
        fonts
    }
}

fn first_face(path: PathBuf) -> FontFile {
    FontFile { path, index: 0 }
}

#[cfg(windows)]
fn candidates(writing: WritingSystem) -> Vec<FontFile> {
    let fonts_dir = std::env::var_os("WINDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("Fonts");
    let names: &[&str] = match writing {
        WritingSystem::Chinese => &[
            "msyh.ttc",   // Microsoft YaHei (Win10/11 default Chinese UI font)
            "Deng.ttf",   // DengXian
            "simhei.ttf", // SimHei
            "simsun.ttc", // SimSun
        ],
        WritingSystem::Korean => &[
            "malgun.ttf", // Malgun Gothic (Win10/11 default Korean UI font)
            "gulim.ttc",  // Gulim
        ],
    };
    names
        .iter()
        .map(|name| first_face(fonts_dir.join(name)))
        .collect()
}

#[cfg(target_os = "macos")]
fn candidates(writing: WritingSystem) -> Vec<FontFile> {
    let paths: &[&str] = match writing {
        WritingSystem::Chinese => &[
            "/System/Library/Fonts/PingFang.ttc",
            "/System/Library/Fonts/STHeiti Light.ttc",
            "/System/Library/Fonts/Hiragino Sans GB.ttc",
        ],
        WritingSystem::Korean => &[
            "/System/Library/Fonts/AppleSDGothicNeo.ttc",
            "/System/Library/Fonts/Supplemental/AppleGothic.ttf",
        ],
    };
    paths.iter().map(|path| first_face(path.into())).collect()
}

/// Every distribution keeps its fonts elsewhere, and fontconfig knows where. The well-known
/// places are only for systems without its tools.
#[cfg(not(any(windows, target_os = "macos")))]
fn candidates(writing: WritingSystem) -> Vec<FontFile> {
    let (language, only_here) = match writing {
        WritingSystem::Chinese => ("zh-cn", "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc"),
        WritingSystem::Korean => ("ko", "/usr/share/fonts/truetype/nanum/NanumGothic.ttf"),
    };
    let listing = std::process::Command::new("fc-match")
        .args(["--sort", "--format", FC_FORMAT])
        .arg(format!("sans-serif:lang={language}"))
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned());
    let mut fonts = fontconfig_faces(&listing.unwrap_or_default(), language);
    fonts.extend(
        [
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
            only_here,
        ]
        .map(|path| first_face(path.into())),
    );
    fonts
}

#[cfg(any(test, not(any(windows, target_os = "macos"))))]
const FC_FORMAT: &str = "%{index}\t%{lang}\t%{file}\n";

/// Reads the fonts for `language` that `fc-match` lists in [`FC_FORMAT`]. It always finds some,
/// with the characters of the language or not, and in formats the UI cannot load.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
fn fontconfig_faces(listing: &str, language: &str) -> Vec<FontFile> {
    let face = |line: &str| {
        let (index, rest) = line.split_once('\t')?;
        let (languages, path) = rest.split_once('\t')?;
        let path = PathBuf::from(path);
        let extension = path.extension()?.to_ascii_lowercase();
        let usable = languages.split('|').any(|known| known == language)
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
        for writing in WritingSystem::ALL {
            for font in SystemFonts.fonts_for(writing) {
                assert!(font.path.is_file(), "{}", font.path.display());
            }
        }
    }

    #[test]
    fn fontconfig_answers_are_limited_to_loadable_fonts_for_the_language() {
        let listing = FC_FORMAT
            .replace("%{index}", "131074")
            .replace("%{lang}", "aa|ko|zh-cn|zh-sg")
            .replace(
                "%{file}",
                "/usr/share/fonts/google-noto-sans-cjk-vf-fonts/NotoSansCJK-VF.ttc",
            )
            + "0\tde|en\t/usr/share/fonts/dejavu/DejaVuSans.ttf\n"
            + "0\tzh-cn\t/usr/share/fonts/bitmap/song.pcf.gz\n"
            + "0\tzh-cn|zh-tw\t/usr/share/fonts/My Fonts/Song.OTF\n\n";
        let faces = |language: &str| -> Vec<_> {
            fontconfig_faces(&listing, language)
                .into_iter()
                .map(|font| (font.index, font.path.file_name().unwrap().to_owned()))
                .collect()
        };
        assert_eq!(
            faces("zh-cn"),
            [(2, "NotoSansCJK-VF.ttc".into()), (0, "Song.OTF".into())]
        );
        assert_eq!(faces("ko"), [(2, "NotoSansCJK-VF.ttc".into())]);
    }
}
