//! The fonts of the window: those of egui, the Phosphor icons, and system fonts for the writing
//! systems neither has.

use std::sync::Arc;

use ab_glyph::{Font as _, FontRef, GlyphId};
use egui::{FontData, FontDefinitions, FontFamily};
use mitmora_runtime::{FontFile, WritingSystem};

/// Installs the fonts on `ctx`, taking for each writing system the first of its `system_fonts`
/// that can show it.
///
/// The Chinese font leads `Proportional`, so that Chinese and Latin text share their metrics and
/// baseline. The others only step in for characters nothing before them has.
pub(super) fn install(ctx: &egui::Context, system_fonts: impl Fn(WritingSystem) -> Vec<FontFile>) {
    let mut fonts = FontDefinitions::default();
    egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);

    for writing in WritingSystem::ALL {
        let covered = |data: &Arc<FontData>| covers(&data.font, data.index, writing);
        if fonts.font_data.values().any(covered) {
            continue;
        }
        let found = system_fonts(writing)
            .into_iter()
            .find_map(|file| Some((load(&file, writing)?, file.path)));
        let Some((data, path)) = found else {
            tracing::warn!(?writing, "no system font found; such text cannot be shown");
            continue;
        };
        tracing::info!(?writing, path = %path.display(), "loaded system font");
        let name = format!("system {writing:?}");
        fonts.font_data.insert(name.clone(), Arc::new(data));
        let monospace = fonts.families.entry(FontFamily::Monospace).or_default();
        monospace.push(name.clone());
        let proportional = fonts.families.entry(FontFamily::Proportional).or_default();
        match writing {
            WritingSystem::Chinese => proportional.insert(0, name),
            WritingSystem::Korean => proportional.push(name),
        }
    }
    ctx.set_fonts(fonts);
}

/// Reads a font, unless it is damaged or lacks the characters of `writing`.
fn load(file: &FontFile, writing: WritingSystem) -> Option<FontData> {
    let bytes = std::fs::read(&file.path).ok()?;
    covers(&bytes, file.index, writing).then(|| FontData {
        index: file.index,
        // The window needs its fonts until the process ends, and egui would copy owned ones,
        // which take up to 20 MB each.
        ..FontData::from_static(bytes.leak())
    })
}

fn covers(font: &[u8], index: u32, writing: WritingSystem) -> bool {
    FontRef::try_from_slice_and_index(font, index)
        .is_ok_and(|font| font.glyph_id(writing.sample()) != GlyphId(0))
}

#[cfg(test)]
mod tests {
    use egui::FontId;
    use mitmora_runtime::{FontDiscovery as _, SystemFonts};

    use super::*;

    /// Whether `text` can be shown in both font families after installing `system_fonts`.
    fn shows(system_fonts: impl Fn(WritingSystem) -> Vec<FontFile>, text: &str) -> bool {
        let ctx = egui::Context::default();
        install(&ctx, system_fonts);
        let mut shown = false;
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            shown = [FontId::proportional(14.0), FontId::monospace(14.0)]
                .iter()
                .all(|font| ctx.fonts_mut(|fonts| fonts.has_glyphs(font, text)));
        });
        shown
    }

    #[test]
    fn every_writing_system_with_a_font_on_this_computer_is_shown() {
        for (writing, text) in [
            (WritingSystem::Chinese, "简体中文 繁體中文 日本語ひらがな"),
            (WritingSystem::Korean, "한국어 언어 팩"),
        ] {
            let available = !SystemFonts.fonts_for(writing).is_empty();
            assert_eq!(
                shows(|writing| SystemFonts.fonts_for(writing), text),
                available,
                "{writing:?}"
            );
        }
    }

    #[test]
    fn fonts_that_are_missing_damaged_or_lack_the_characters_are_passed_over() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str| FontFile {
            path: dir.path().join(name),
            index: 0,
        };
        std::fs::write(file("damaged.ttf").path, b"not a font").unwrap();
        let latin = FontDefinitions::default().font_data["Ubuntu-Light"].clone();
        std::fs::write(file("latin.ttf").path, &latin.font).unwrap();

        let unusable = || ["missing.ttf", "damaged.ttf", "latin.ttf"].map(file);
        assert!(shows(|_| unusable().into(), "Latin"));
        for writing in WritingSystem::ALL {
            let sample = writing.sample().to_string();
            let with_the_system_fonts = |writing| {
                let mut fonts = Vec::from(unusable());
                fonts.extend(SystemFonts.fonts_for(writing));
                fonts
            };
            assert!(!shows(|_| unusable().into(), &sample));
            assert_eq!(
                shows(with_the_system_fonts, &sample),
                !SystemFonts.fonts_for(writing).is_empty()
            );
        }
    }
}
