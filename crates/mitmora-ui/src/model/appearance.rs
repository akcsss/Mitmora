//! Appearance view-model: theme selection across built-in and plugin themes, and loading
//! plugin language packs into the catalogue (FR-UI-002, FR-UI-003, FR-PLUG-011).

use mitmora_runtime::{PluginId, PluginService};

use crate::model::AppViewModel;
use crate::theme::{DesignTokens, ThemePreference};

/// A theme contributed by a resource plugin (`mitmora.theme`), parsed once on load.
#[derive(Debug, Clone, PartialEq)]
pub struct PluginTheme {
    /// Stable selection key: `<plugin id>/<theme id>`.
    pub key: String,
    /// Display name declared by the plugin.
    pub name: String,
    /// Plugin providing the theme.
    pub plugin: PluginId,
    /// Resolved design tokens.
    pub tokens: DesignTokens,
}

/// One entry of the theme picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThemeChoice {
    /// A built-in theme preference (follow system, light or dark).
    Builtin(ThemePreference),
    /// A plugin theme, by [`PluginTheme::key`].
    Plugin(String),
}

impl AppViewModel {
    /// Reloads plugin language packs and themes from the runtime (FR-PLUG-011).
    ///
    /// Keeps the active language and theme when they are still provided; otherwise falls
    /// back to a built-in language and the built-in theme preference.
    pub fn reload_plugin_resources(&mut self) {
        let language = self.i18n.language_code().to_owned();
        self.i18n.clear_language_packs();
        for pack in self.runtime().plugin_locales() {
            self.i18n
                .add_language_pack(&pack.decl.code, pack.decl.display_name(), &pack.ftl);
        }
        self.i18n.set_language(&language);

        let mut themes = Vec::new();
        for theme in self.runtime().plugin_themes() {
            match DesignTokens::from_json(&theme.json) {
                Ok(tokens) => themes.push(PluginTheme {
                    key: format!("{}/{}", theme.plugin, theme.decl.id),
                    name: theme.decl.name.clone(),
                    plugin: theme.plugin.clone(),
                    tokens,
                }),
                Err(err) => {
                    tracing::warn!(plugin = %theme.plugin, %err, "ignoring invalid plugin theme");
                }
            }
        }
        self.plugin_themes = themes;
        if let Some(key) = &self.plugin_theme
            && !self.plugin_themes.iter().any(|t| &t.key == key)
        {
            self.plugin_theme = None;
        }
    }

    /// Every theme the user can pick: the built-in preferences, then plugin themes.
    pub fn theme_choices(&self) -> Vec<ThemeChoice> {
        [
            ThemePreference::System,
            ThemePreference::Light,
            ThemePreference::Dark,
        ]
        .into_iter()
        .map(ThemeChoice::Builtin)
        .chain(
            self.plugin_themes
                .iter()
                .map(|t| ThemeChoice::Plugin(t.key.clone())),
        )
        .collect()
    }

    /// The theme currently selected.
    pub fn theme_choice(&self) -> ThemeChoice {
        match &self.plugin_theme {
            Some(key) => ThemeChoice::Plugin(key.clone()),
            None => ThemeChoice::Builtin(self.theme_pref),
        }
    }

    /// Selects a theme; unknown plugin keys are ignored.
    pub fn set_theme_choice(&mut self, choice: ThemeChoice) {
        match choice {
            ThemeChoice::Builtin(pref) => {
                self.theme_pref = pref;
                self.plugin_theme = None;
            }
            ThemeChoice::Plugin(key) => {
                if self.plugin_themes.iter().any(|t| t.key == key) {
                    self.plugin_theme = Some(key);
                }
            }
        }
    }

    /// Moves to the next entry of [`Self::theme_choices`], wrapping around.
    pub fn cycle_theme(&mut self) {
        let choices = self.theme_choices();
        let current = self.theme_choice();
        let next = choices
            .iter()
            .position(|c| *c == current)
            .map_or(0, |idx| (idx + 1) % choices.len());
        if let Some(choice) = choices.get(next).cloned() {
            self.set_theme_choice(choice);
        }
    }

    /// The selected plugin theme, if a plugin theme is active.
    pub fn active_plugin_theme(&self) -> Option<&PluginTheme> {
        let key = self.plugin_theme.as_ref()?;
        self.plugin_themes.iter().find(|t| &t.key == key)
    }
}
