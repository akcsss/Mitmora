//! Desktop preferences that survive restarts: theme, language, host list pins and sorting,
//! close-to-tray and the MCP form. Stored by the runtime in `settings.json` (`ui` object).
//!
//! The view-model compares a snapshot with the last saved one each frame and writes only when
//! something changed, so no setter has to remember to save.

use mitmora_runtime::SystemService as _;
use serde::{Deserialize, Serialize};

use crate::model::{AppViewModel, HostSort, ThemeChoice};
use crate::theme::ThemePreference;

/// The saved preferences; absent fields keep the defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct UiPreferences {
    /// `system`, `light` or `dark`.
    pub theme: Option<String>,
    /// Key of the plugin theme in use, if any.
    pub plugin_theme: Option<String>,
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
            theme: Some(theme_name(self.theme_pref).to_owned()),
            plugin_theme: self.plugin_theme.clone(),
            language: Some(self.i18n.language_code().to_owned()),
            pinned_hosts: self.hosts.pinned_hosts(),
            host_sort: Some(sort.to_owned()),
            close_to_tray: Some(self.close_to_tray),
            mcp_port: self.mcp_port_input.trim().parse().ok(),
            mcp_read_only: Some(self.mcp_read_only_input),
            mcp_require_token: Some(self.mcp_require_token_input),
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
        if let Some(code) = &prefs.language {
            self.i18n.set_language(code);
        }
        self.hosts.set_pinned(prefs.pinned_hosts.iter().cloned());
        if prefs.host_sort.as_deref() == Some("name") {
            self.hosts.set_sort(HostSort::Name);
        }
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
