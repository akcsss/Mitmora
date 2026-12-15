//! Resource plugin extension schemas (`mitmora.locale`, `mitmora.theme`, `mitmora.keymap`,
//! FR-PLUG-011).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::action::Shortcut;
use crate::id::{LocalId, ResourcePath};

/// A Fluent language pack extension (`mitmora.locale`).
///
/// ```json
/// { "code": "ja", "name": "日本語", "resource": "locales/ja.ftl" }
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocaleDecl {
    /// BCP-47 language tag such as `zh-CN`, `en`, `ja`.
    #[serde(alias = "language")]
    pub code: String,
    /// Human-readable native display name (e.g. `日本語`); defaults to `code` when omitted.
    #[serde(default)]
    pub name: String,
    /// Relative path to the `.ftl` Fluent resource inside the plugin.
    #[serde(alias = "file")]
    pub resource: ResourcePath,
}

impl LocaleDecl {
    /// The core extension point name.
    pub const POINT: &'static str = "mitmora.locale";

    /// Display name, falling back to [`Self::code`] when `name` was left empty.
    pub fn display_name(&self) -> &str {
        if self.name.trim().is_empty() {
            &self.code
        } else {
            &self.name
        }
    }
}

/// A theme token pack extension (`mitmora.theme`).
///
/// ```json
/// { "id": "sunset", "name": "Sunset Dark", "resource": "themes/sunset.json" }
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ThemeDecl {
    /// Identifier unique within the plugin.
    pub id: LocalId,
    /// Human-readable theme display name.
    pub name: String,
    /// Relative path to the theme JSON file inside the plugin.
    #[serde(alias = "file")]
    pub resource: ResourcePath,
}

impl ThemeDecl {
    /// The core extension point name.
    pub const POINT: &'static str = "mitmora.theme";
}

/// A keyboard shortcut scheme extension (`mitmora.keymap`).
///
/// ```json
/// { "id": "emacs", "name": "Emacs", "resource": "keymaps/emacs.json", "parent": "default" }
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeymapDecl {
    /// Identifier unique within the plugin.
    pub id: LocalId,
    /// Human-readable keymap display name.
    pub name: String,
    /// Relative path to the keymap JSON file inside the plugin.
    #[serde(alias = "file")]
    pub resource: ResourcePath,
    /// Optional base keymap id that this scheme overrides.
    #[serde(default)]
    pub parent: Option<String>,
}

impl KeymapDecl {
    /// The core extension point name.
    pub const POINT: &'static str = "mitmora.keymap";
}

/// Contents of a keymap JSON resource file (`mitmora.keymap`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeymapFile {
    /// Map from action id (e.g. `mitmora.clearFlows`) to shortcut chord.
    #[serde(default)]
    pub bindings: BTreeMap<String, Shortcut>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_locale_theme_and_keymap_decls() {
        let locale: LocaleDecl =
            serde_json::from_str(r#"{"code":"ja","name":"日本語","resource":"locales/ja.ftl"}"#)
                .unwrap();
        assert_eq!(locale.code, "ja");
        assert!(locale.resource.has_extension("ftl"));

        let theme: ThemeDecl = serde_json::from_str(
            r#"{"id":"sunset","name":"Sunset","resource":"themes/sunset.json"}"#,
        )
        .unwrap();
        assert_eq!(theme.id.as_str(), "sunset");

        let km: KeymapDecl = serde_json::from_str(
            r#"{"id":"vim","name":"Vim","resource":"keymaps/vim.json","parent":"default"}"#,
        )
        .unwrap();
        assert_eq!(km.parent.as_deref(), Some("default"));

        let file: KeymapFile =
            serde_json::from_str(r#"{"bindings":{"mitmora.clearFlows":"Ctrl+Shift+K"}}"#).unwrap();
        assert_eq!(file.bindings.len(), 1);
    }
}
