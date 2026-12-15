//! Actions and action groups (FR-PLUG-005): commands that the interface places in menus,
//! toolbars and context menus, can bind to shortcuts and finds in the action search.
//!
//! An action is declared once and can appear in any number of groups.
//! Plugins add actions to the core groups ([`CORE_ACTION_GROUPS`]) and to their own groups.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::id::{LocalId, ResourcePath};

/// The groups the interface provides.
pub const CORE_ACTION_GROUPS: &[&str] = &[
    "MainToolbar",
    "MainMenu.File",
    "MainMenu.Edit",
    "MainMenu.View",
    "MainMenu.Flow",
    "MainMenu.Tools",
    "MainMenu.Help",
    "FlowContextMenu",
    "FlowDetailToolbar",
];

/// A command a plugin provides.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Action {
    /// Unique among the plugin's actions and action groups.
    pub id: LocalId,
    /// The label.
    pub text: Text,
    /// A longer explanation, shown as a tooltip and in the action search.
    #[serde(default)]
    pub description: Option<Text>,
    /// An icon inside the plugin.
    #[serde(default)]
    pub icon: Option<ResourcePath>,
    /// Ids of the groups the action is added to: core groups or the plugin's own.
    #[serde(default)]
    pub groups: Vec<String>,
    /// Whether the action requires one or more selected flows.
    #[serde(default)]
    pub requires_selection: bool,
    /// The default shortcut; keymaps can change it.
    #[serde(default)]
    pub shortcut: Option<Shortcut>,
}

/// A named list of actions, shown as a menu section or a submenu.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionGroup {
    /// Unique among the plugin's actions and action groups.
    pub id: LocalId,
    /// The label of the submenu.
    pub text: Text,
    /// Whether the group is a submenu rather than a section of its parent.
    #[serde(default)]
    pub popup: bool,
    /// Ids of the groups this one is added to.
    #[serde(default)]
    pub groups: Vec<String>,
}

/// User-visible text: a literal, or a Fluent message with the text to use when no language
/// pack has it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Text {
    /// The same text in every language.
    Literal(String),
    /// Looked up in the language packs (`mitmora.locale`).
    Localized {
        /// The Fluent message id.
        key: String,
        /// The fallback text.
        default: String,
    },
}

impl Text {
    /// The text when no translation applies.
    pub fn fallback(&self) -> &str {
        match self {
            Self::Literal(text) | Self::Localized { default: text, .. } => text,
        }
    }

    /// Why the text is unusable, if it is.
    pub(crate) fn problem(&self) -> Option<String> {
        if self.fallback().trim().is_empty() {
            return Some("text must not be empty".to_owned());
        }
        match self {
            Self::Localized { key, .. } if !is_fluent_id(key) => Some(format!(
                "invalid message key `{key}`: start with a letter and use letters, digits, \
                 `_` or `-`"
            )),
            _ => None,
        }
    }
}

/// A key with modifiers, written like `Ctrl+Shift+K`, `Alt+F4` or `Delete`.
///
/// Modifiers are `Ctrl`, `Alt`, `Shift` and `Meta` (Windows key, or Cmd on macOS), in any order
/// and case; the key is a letter, a digit, `F1`–`F24` or one of [`NAMED_KEYS`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Shortcut {
    /// `Ctrl` is held.
    pub ctrl: bool,
    /// `Alt` is held.
    pub alt: bool,
    /// `Shift` is held.
    pub shift: bool,
    /// `Meta` is held.
    pub meta: bool,
    /// The key in its canonical spelling (`K`, `F4`, `PageDown`).
    pub key: String,
}

/// Keys that are named rather than written as a character.
pub const NAMED_KEYS: &[&str] = &[
    "Enter",
    "Escape",
    "Tab",
    "Space",
    "Backspace",
    "Delete",
    "Insert",
    "Home",
    "End",
    "PageUp",
    "PageDown",
    "Up",
    "Down",
    "Left",
    "Right",
    "Minus",
    "Plus",
    "Comma",
    "Period",
    "Slash",
];

impl std::str::FromStr for Shortcut {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        let invalid = || {
            format!(
                "invalid shortcut `{value}`: write modifiers (Ctrl, Alt, Shift, Meta) and one \
                 key joined by `+`, such as `Ctrl+Shift+K`"
            )
        };
        let mut parts: Vec<&str> = value.split('+').map(str::trim).collect();
        let key = parts.pop().and_then(canonical_key).ok_or_else(invalid)?;
        let mut shortcut = Self {
            ctrl: false,
            alt: false,
            shift: false,
            meta: false,
            key,
        };
        for modifier in parts {
            let held = match modifier.to_ascii_lowercase().as_str() {
                "ctrl" | "control" => &mut shortcut.ctrl,
                "alt" => &mut shortcut.alt,
                "shift" => &mut shortcut.shift,
                "meta" | "cmd" | "win" => &mut shortcut.meta,
                _ => return Err(invalid()),
            };
            if std::mem::replace(held, true) {
                return Err(invalid());
            }
        }
        Ok(shortcut)
    }
}

impl TryFrom<String> for Shortcut {
    type Error = String;

    fn try_from(value: String) -> Result<Self, String> {
        value.parse()
    }
}

impl From<Shortcut> for String {
    fn from(shortcut: Shortcut) -> String {
        shortcut.to_string()
    }
}

impl fmt::Display for Shortcut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let modifiers = [
            (self.ctrl, "Ctrl+"),
            (self.alt, "Alt+"),
            (self.shift, "Shift+"),
            (self.meta, "Meta+"),
        ];
        for (_, text) in modifiers.iter().filter(|(held, _)| *held) {
            f.write_str(text)?;
        }
        f.write_str(&self.key)
    }
}

/// The canonical spelling of a key, if it is one.
fn canonical_key(key: &str) -> Option<String> {
    let mut chars = key.chars();
    if let (Some(c), None) = (chars.next(), chars.next())
        && c.is_ascii_alphanumeric()
    {
        return Some(c.to_ascii_uppercase().to_string());
    }
    if let Some(number) = key.strip_prefix(['F', 'f'])
        && let Ok(n @ 1..=24) = number.parse::<u8>()
        && !number.starts_with('0')
    {
        return Some(format!("F{n}"));
    }
    NAMED_KEYS
        .iter()
        .find(|named| named.eq_ignore_ascii_case(key))
        .map(|named| (*named).to_owned())
}

fn is_fluent_id(key: &str) -> bool {
    let mut chars = key.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortcuts_are_parsed_into_a_canonical_form() {
        let shortcut: Shortcut = "shift + ctrl+k".parse().unwrap();
        assert!(shortcut.ctrl && shortcut.shift && !shortcut.alt && !shortcut.meta);
        assert_eq!(shortcut.to_string(), "Ctrl+Shift+K");
        assert_eq!(
            "cmd+f12".parse::<Shortcut>().unwrap().to_string(),
            "Meta+F12"
        );
        assert_eq!(
            "pagedown".parse::<Shortcut>().unwrap().to_string(),
            "PageDown"
        );
    }

    #[test]
    fn malformed_shortcuts_are_rejected() {
        for invalid in [
            "",
            "Ctrl+",
            "Ctrl+Ctrl+K",
            "Hyper+K",
            "Ctrl+KK",
            "F25",
            "F0",
            "F01",
            "+",
        ] {
            assert!(invalid.parse::<Shortcut>().is_err(), "{invalid}");
        }
    }

    #[test]
    fn text_is_a_literal_or_a_localized_message() {
        let literal: Text = serde_json::from_str(r#""Copy as cURL""#).unwrap();
        assert_eq!(literal.fallback(), "Copy as cURL");
        let localized: Text =
            serde_json::from_str(r#"{"key": "copy-curl", "default": "Copy as cURL"}"#).unwrap();
        assert_eq!(localized.fallback(), "Copy as cURL");
        assert_eq!(localized.problem(), None);
        let bad = Text::Localized {
            key: "copy curl".into(),
            default: "x".into(),
        };
        assert!(bad.problem().unwrap().contains("invalid message key"));
        assert!(Text::Literal(" ".into()).problem().is_some());
    }

    #[test]
    fn actions_reject_unknown_fields() {
        let json = r#"{"id": "copy", "text": "Copy", "groups": ["FlowContextMenu"]}"#;
        let action: Action = serde_json::from_str(json).unwrap();
        assert_eq!(action.groups, ["FlowContextMenu"]);
        let json = r#"{"id": "copy", "text": "Copy", "keys": "Ctrl+C"}"#;
        assert!(serde_json::from_str::<Action>(json).is_err());
    }
}
