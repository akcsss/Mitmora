#![allow(
    clippy::unwrap_used,
    reason = "integration tests and their helpers fail by panicking"
)]

//! The official theme and language packs in `plugins/official` parse and render readably.

use std::path::PathBuf;

use egui::Color32;
use fluent_bundle::FluentResource;
use mitmora_ui::{DesignTokens, I18n, Locale};

fn official(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../plugins/official")
        .join(path)
}

fn luminance(color: Color32) -> f64 {
    let channel = |c: u8| {
        let c = f64::from(c) / 255.0;
        if c <= 0.039_28 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * channel(color.r()) + 0.7152 * channel(color.g()) + 0.0722 * channel(color.b())
}

fn contrast(a: Color32, b: Color32) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

#[test]
fn every_official_theme_parses_and_keeps_text_readable() {
    let manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(official("themes/plugin.json")).unwrap())
            .unwrap();
    let themes = manifest["extensions"]["mitmora.theme"].as_array().unwrap();
    assert_eq!(themes.len(), 8);
    for theme in themes {
        let path = official(&format!("themes/{}", theme["resource"].as_str().unwrap()));
        let tokens = DesignTokens::from_json(&std::fs::read_to_string(&path).unwrap())
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let name = &tokens.name;
        assert!(
            contrast(tokens.text_primary, tokens.bg_surface) >= 7.0,
            "{name}: primary text"
        );
        assert!(
            contrast(tokens.text_muted, tokens.bg_surface) >= 4.5,
            "{name}: muted text"
        );
        assert!(
            contrast(tokens.text_primary, tokens.bg_selected) >= 4.5,
            "{name}: selected row"
        );
        assert!(
            contrast(tokens.on_accent, tokens.accent) >= 3.0,
            "{name}: text on accent"
        );
        assert!(
            contrast(tokens.warning_fg, tokens.warning_bg) >= 3.0,
            "{name}: warning"
        );
        assert!(
            contrast(tokens.error_fg, tokens.error_bg) >= 3.0,
            "{name}: error"
        );
        assert_eq!(
            tokens.dark,
            luminance(tokens.bg_surface) < 0.2,
            "{name}: dark flag"
        );
    }
}

#[test]
fn official_language_packs_parse_and_translate_every_screen() {
    let english = I18n::new(Locale::En);
    for (dir, file, code, name) in [
        ("locale-ja", "ja.ftl", "ja", "日本語"),
        ("locale-ko", "ko.ftl", "ko", "한국어"),
        ("locale-zh-tw", "zh-TW.ftl", "zh-TW", "繁體中文"),
    ] {
        let ftl = std::fs::read_to_string(official(&format!("{dir}/locales/{file}"))).unwrap();
        if let Err((_, errors)) = FluentResource::try_new(ftl.clone()) {
            panic!("{file}: {errors:?}");
        }
        let mut i18n = I18n::new(Locale::En);
        i18n.add_language_pack(code, name, &ftl);
        assert!(i18n.set_language(code), "{code}");
        for key in [
            "nav-flows",
            "settings-title",
            "update-auto-check",
            "plugin-category-inspect",
        ] {
            assert_ne!(
                i18n.t(key),
                english.t(key),
                "{code}: {key} is not translated"
            );
        }
        let hosts = i18n.t_with("tls-fail-summary", &[("count", 3)]);
        assert!(hosts.contains('3'), "{code}: {hosts}");
        let version = i18n.t_text("about-version", &[("version", "1.3.0")]);
        assert!(version.contains("1.3.0"), "{code}: {version}");
    }
}
