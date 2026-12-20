//! Desktop preferences that survive restarts: theme, language, host list pins and sorting,
//! close-to-tray and the MCP form. Stored by the runtime in `settings.json` (`ui` object).
//!
//! The view-model compares a snapshot with the last saved one each frame and writes only when
//! something changed, so no setter has to remember to save.

use mitmora_runtime::SystemService as _;
use serde::{Deserialize, Serialize};

use crate::model::{AppViewModel, HostSort, KeymapChoice, ThemeChoice};
use crate::theme::ThemePreference;

/// The saved preferences; absent fields keep the defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct UiPreferences {
    /// Replace the profile's last automatic snapshot on changes.
    pub autosave: bool,
    /// Retain unsent drafts across restarts.
    pub recover_drafts: bool,
    /// Named templates saved in this profile.
    pub templates: super::templates::Library,
    /// Named client sources, keyed by the address observed by the proxy.
    pub source_aliases: std::collections::BTreeMap<std::net::IpAddr, String>,
    /// Whether the user opted in to the source column (legacy field; kept for backwards compatibility).
    pub source_column: bool,
    /// Ordered keys of visible flow table columns (`None` means legacy/default configuration).
    pub visible_columns: Option<Vec<String>>,
    /// Named filters intentionally saved by the user. The live search is not persisted.
    pub saved_filters: Vec<super::search::SavedFilter>,
    /// `system`, `light` or `dark`.
    pub theme: Option<String>,
    /// Key of the plugin theme in use, if any.
    pub plugin_theme: Option<String>,
    /// Key of the plugin keymap in use, if any.
    pub plugin_keymap: Option<String>,
    /// Interface language code (built in or from a language pack).
    pub language: Option<String>,
    /// Hosts pinned to the top of the host list.
    pub pinned_hosts: Vec<String>,
    /// `recent` or `name`.
    pub host_sort: Option<String>,
    /// Whether closing the window keeps Mitmora in the tray.
    pub close_to_tray: Option<bool>,
    /// MCP server settings last entered.
    pub mcp_port: Option<u16>,
    /// Whether the MCP server is read-only.
    pub mcp_read_only: Option<bool>,
    /// Whether the MCP server requires a token.
    pub mcp_require_token: Option<bool>,
    /// Whether to check for updates shortly after start-up (`None` means on).
    pub check_updates_on_start: Option<bool>,
    /// Version whose update notice the user closed.
    pub dismissed_update: Option<String>,
}

fn theme_name(theme: ThemePreference) -> &'static str {
    match theme {
        ThemePreference::System => "system",
        ThemePreference::Light => "light",
        ThemePreference::Dark => "dark",
    }
}

fn parse_theme(name: &str) -> Option<ThemePreference> {
    match name {
        "system" => Some(ThemePreference::System),
        "light" => Some(ThemePreference::Light),
        "dark" => Some(ThemePreference::Dark),
        _ => None,
    }
}

impl AppViewModel {
    /// The preferences as they are now.
    pub fn current_preferences(&self) -> UiPreferences {
        let sort = match self.hosts.sort() {
            HostSort::Recent => "recent",
            HostSort::Name => "name",
        };
        UiPreferences {
            autosave: self.recovery.autosave,
            recover_drafts: self.recovery.drafts,
            templates: self.templates.saved.clone(),
            source_aliases: self.sources.aliases.clone(),
            source_column: self
                .visible_columns
                .contains(&crate::extensions::FlowColumnId::Source),
            visible_columns: Some(
                crate::extensions::FlowColumnId::ALL
                    .iter()
                    .filter(|col| self.visible_columns.contains(col))
                    .map(|col| col.key().to_owned())
                    .collect(),
            ),
            saved_filters: self.saved_filters.clone(),
            theme: Some(theme_name(self.theme_pref).to_owned()),
            plugin_theme: self.plugin_theme.clone(),
            plugin_keymap: self.plugin_keymap.clone(),
            language: Some(self.i18n.language_code().to_owned()),
            pinned_hosts: self.hosts.pinned_hosts(),
            host_sort: Some(sort.to_owned()),
            close_to_tray: Some(self.close_to_tray),
            mcp_port: self.mcp_port_input.trim().parse().ok(),
            mcp_read_only: Some(self.mcp_read_only_input),
            mcp_require_token: Some(self.mcp_require_token_input),
            check_updates_on_start: Some(self.about.check_on_start),
            dismissed_update: self.about.dismissed_version.clone(),
        }
    }

    /// Applies the saved preferences (after plugin themes and languages are loaded).
    pub(crate) fn restore_preferences(&mut self) {
        let saved = self.runtime().ui_preferences();
        let prefs: UiPreferences = if saved.is_null() {
            UiPreferences::default()
        } else {
            serde_json::from_value(saved).unwrap_or_else(|error| {
                tracing::warn!(%error, "ignoring unreadable UI preferences");
                UiPreferences::default()
            })
        };
        if let Some(theme) = prefs.theme.as_deref().and_then(parse_theme) {
            self.set_theme_choice(ThemeChoice::Builtin(theme));
        }
        if let Some(key) = prefs.plugin_theme.clone() {
            self.set_theme_choice(ThemeChoice::Plugin(key));
        }
        if let Some(key) = prefs.plugin_keymap.clone() {
            self.set_keymap_choice(KeymapChoice::Plugin(key));
        }
        if let Some(code) = &prefs.language {
            self.i18n.set_language(code);
        }
        self.hosts.set_pinned(prefs.pinned_hosts.iter().cloned());
        self.sources.aliases = prefs.source_aliases;
        self.templates.saved = prefs.templates;
        self.recovery.autosave = prefs.autosave;
        self.recovery.drafts = prefs.recover_drafts;
        if let Some(columns) = &prefs.visible_columns {
            let restored: std::collections::HashSet<_> = columns
                .iter()
                .filter_map(|key| crate::extensions::FlowColumnId::from_key(key))
                .collect();
            if !restored.is_empty() {
                self.visible_columns = restored;
            }
        } else if prefs.source_column {
            self.visible_columns
                .insert(crate::extensions::FlowColumnId::Source);
        }
        self.saved_filters = prefs.saved_filters;
        if prefs.host_sort.as_deref() == Some("name") {
            self.hosts.set_sort(HostSort::Name);
        }
        self.about.check_on_start = prefs.check_updates_on_start.unwrap_or(true);
        self.about.dismissed_version = prefs.dismissed_update;
        if let Some(close_to_tray) = prefs.close_to_tray {
            self.close_to_tray = close_to_tray;
        }
        if !self.mcp_status.running {
            if let Some(port) = prefs.mcp_port {
                self.mcp_port_input = port.to_string();
            }
            self.mcp_read_only_input = prefs.mcp_read_only.unwrap_or(self.mcp_read_only_input);
            self.mcp_require_token_input = prefs
                .mcp_require_token
                .unwrap_or(self.mcp_require_token_input);
        }
        // Start from what is actually applied, so restoring alone never rewrites the file.
        self.saved_preferences = self.current_preferences();
    }

    /// Saves the preferences if they changed since the last save. Returns whether it saved.
    pub fn persist_preferences(&mut self) -> bool {
        let current = self.current_preferences();
        if current == self.saved_preferences {
            return false;
        }
        let saved = match serde_json::to_value(&current) {
            Ok(value) => self.runtime().set_ui_preferences(value),
            Err(error) => {
                tracing::warn!(%error, "cannot encode UI preferences");
                return false;
            }
        };
        match saved {
            // Only a written file becomes the new baseline.
            Ok(()) => {
                self.saved_preferences = current;
                self.preferences_save_error = None;
                true
            }
            Err(error) => {
                // Shown once per failure; the next frame retries only after another change.
                if self.preferences_save_error.as_deref() != Some(&error.message) {
                    self.notify_error(error.message.clone());
                }
                self.preferences_save_error = Some(error.message);
                self.saved_preferences = current;
                false
            }
        }
    }
}
