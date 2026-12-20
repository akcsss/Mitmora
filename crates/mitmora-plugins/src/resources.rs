//! Loading and validating files referenced by resource and script plugins (FR-PLUG-011/012).
//!
//! Every file path is validated as a [`ResourcePath`] first and then checked after canonicalization
//! so symlinks inside a plugin directory can never escape the plugin root.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use mitmora_plugin_api::{
    Descriptor, KeymapDecl, KeymapFile, LocaleDecl, PluginId, ResourcePath, ThemeDecl,
};

/// Maximum size of a single Fluent `.ftl` locale file (2 MiB).
const MAX_LOCALE_BYTES: usize = 2 << 20;
/// Maximum size of a theme or keymap `.json` file (512 KiB).
const MAX_JSON_BYTES: usize = 512 << 10;
/// Maximum size of a read-only plugin asset loaded through `mitmora.assets` (2 MiB).
pub const MAX_ASSET_BYTES: usize = 2 << 20;

/// A loaded Fluent language pack from a plugin (`mitmora.locale`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedLocale {
    /// Plugin providing this locale.
    pub plugin: PluginId,
    /// Validated locale metadata.
    pub decl: LocaleDecl,
    /// Raw Fluent (`.ftl`) source text.
    pub ftl: String,
}

/// A loaded theme token pack from a plugin (`mitmora.theme`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedTheme {
    /// Plugin providing this theme.
    pub plugin: PluginId,
    /// Validated theme metadata.
    pub decl: ThemeDecl,
    /// Validated theme JSON text.
    pub json: String,
}

/// A loaded keyboard shortcut scheme from a plugin (`mitmora.keymap`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedKeymap {
    /// Plugin providing this keymap.
    pub plugin: PluginId,
    /// Validated keymap metadata.
    pub decl: KeymapDecl,
    /// Parsed and validated bindings.
    pub keymap: KeymapFile,
}

/// All validated resource extensions loaded from one plugin directory.
#[derive(Clone, Debug, Default)]
pub(crate) struct LoadedPluginResources {
    pub(crate) locales: Vec<LoadedLocale>,
    pub(crate) themes: Vec<LoadedTheme>,
    pub(crate) keymaps: Vec<LoadedKeymap>,
    pub(crate) warnings: Vec<String>,
}

/// Resolves `rel` under `root` and verifies the canonical path does not escape `root`.
pub fn resolve_plugin_path(root: &Path, rel: &ResourcePath) -> Result<PathBuf, String> {
    let canonical_root = root
        .canonicalize()
        .map_err(|e| format!("cannot resolve plugin root `{}`: {e}", root.display()))?;
    let candidate = rel.join_under(&canonical_root);
    let canonical_target = candidate
        .canonicalize()
        .map_err(|e| format!("resource `{rel}` cannot be accessed: {e}"))?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(format!("resource `{rel}` escapes plugin directory"));
    }
    Ok(canonical_target)
}

/// Reads raw bytes from a file inside `root`, enforcing containment and a byte limit.
pub fn read_plugin_bytes(
    root: &Path,
    rel: &ResourcePath,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let path = resolve_plugin_path(root, rel)?;
    let file = File::open(&path).map_err(|e| format!("cannot open resource `{rel}`: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat `{rel}`: {e}"))?;
    if !meta.is_file() {
        return Err(format!("resource `{rel}` is not a regular file"));
    }
    let mut out = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| format!("cannot read resource `{rel}`: {e}"))?;
    if out.len() > max_bytes {
        return Err(format!(
            "resource `{rel}` exceeds limit of {max_bytes} bytes"
        ));
    }
    Ok(out)
}

/// Reads a UTF-8 file inside `root`, enforcing containment and a byte limit.
pub fn read_plugin_text(
    root: &Path,
    rel: &ResourcePath,
    max_bytes: usize,
) -> Result<String, String> {
    let bytes = read_plugin_bytes(root, rel, max_bytes)?;
    String::from_utf8(bytes).map_err(|e| format!("cannot read UTF-8 resource `{rel}`: {e}"))
}

/// Loads and validates `mitmora.locale`, `mitmora.theme` and `mitmora.keymap` resources for an
/// external plugin installed at `root`.
pub(crate) fn load_external_resources(
    descriptor: &Descriptor,
    root: &Path,
) -> LoadedPluginResources {
    let mut out = LoadedPluginResources::default();
    let plugin = descriptor.id().clone();

    for decl in descriptor.locales() {
        match read_plugin_text(root, &decl.resource, MAX_LOCALE_BYTES) {
            Ok(ftl) if !ftl.trim().is_empty() => out.locales.push(LoadedLocale {
                plugin: plugin.clone(),
                decl: decl.clone(),
                ftl,
            }),
            Ok(_) => out.warnings.push(format!(
                "locale `{}` file `{}` is empty",
                decl.code, decl.resource
            )),
            Err(err) => out
                .warnings
                .push(format!("locale `{}` skipped: {err}", decl.code)),
        }
    }

    for decl in descriptor.themes() {
        match read_plugin_text(root, &decl.resource, MAX_JSON_BYTES) {
            Ok(json) => match validate_theme_json(&json) {
                Ok(()) => out.themes.push(LoadedTheme {
                    plugin: plugin.clone(),
                    decl: decl.clone(),
                    json,
                }),
                Err(err) => out
                    .warnings
                    .push(format!("theme `{}` invalid: {err}", decl.id)),
            },
            Err(err) => out
                .warnings
                .push(format!("theme `{}` skipped: {err}", decl.id)),
        }
    }

    for decl in descriptor.keymaps() {
        match read_plugin_text(root, &decl.resource, MAX_JSON_BYTES) {
            Ok(json) => match serde_json::from_str::<KeymapFile>(&json) {
                Ok(keymap) => out.keymaps.push(LoadedKeymap {
                    plugin: plugin.clone(),
                    decl: decl.clone(),
                    keymap,
                }),
                Err(err) => out
                    .warnings
                    .push(format!("keymap `{}` invalid: {err}", decl.id)),
            },
            Err(err) => out
                .warnings
                .push(format!("keymap `{}` skipped: {err}", decl.id)),
        }
    }

    out
}

/// Minimal structural check that a theme JSON is an object with required palette keys.
fn validate_theme_json(json: &str) -> Result<(), String> {
    let val: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("malformed JSON: {e}"))?;
    let Some(obj) = val.as_object() else {
        return Err("theme file must be a JSON object".into());
    };
    for key in [
        "id",
        "name",
        "dark",
        "bg_canvas",
        "bg_surface",
        "text_primary",
        "accent",
    ] {
        if !obj.contains_key(key) {
            return Err(format!("missing required theme token `{key}`"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use mitmora_plugin_api::Origin;

    #[test]
    fn loads_valid_locale_theme_and_keymap_resources() {
        let dir = std::env::temp_dir().join(format!(
            "mitmora-res-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(dir.join("locales")).unwrap();
        fs::create_dir_all(dir.join("themes")).unwrap();
        fs::create_dir_all(dir.join("keymaps")).unwrap();

        fs::write(dir.join("locales/ja.ftl"), "app-title = Mitmora\n").unwrap();
        fs::write(
            dir.join("themes/sunset.json"),
            r##"{"id":"sunset","name":"Sunset","dark":true,"bg_canvas":"#101018","bg_surface":"#181824","text_primary":"#ffffff","accent":"#f97316"}"##,
        )
        .unwrap();
        fs::write(
            dir.join("keymaps/vim.json"),
            r#"{"bindings":{"mitmora.clearFlows":"Ctrl+Shift+K"}}"#,
        )
        .unwrap();

        let desc = Descriptor::parse(
            r#"{
                "id": "com.mitmora.pack",
                "name": "Pack",
                "version": "1.0.0",
                "compatibility": { "apiVersion": "^1" },
                "extensions": {
                    "mitmora.locale": [{ "code": "ja", "name": "日本語", "resource": "locales/ja.ftl" }],
                    "mitmora.theme": [{ "id": "sunset", "name": "Sunset", "resource": "themes/sunset.json" }],
                    "mitmora.keymap": [{ "id": "vim", "name": "Vim", "resource": "keymaps/vim.json" }]
                }
            }"#,
            Origin::External,
        )
        .unwrap();

        let loaded = load_external_resources(&desc, &dir);
        assert!(loaded.warnings.is_empty(), "{:?}", loaded.warnings);
        assert_eq!(loaded.locales.len(), 1);
        assert_eq!(loaded.themes.len(), 1);
        assert_eq!(loaded.keymaps.len(), 1);
        assert_eq!(loaded.keymaps[0].keymap.bindings.len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
