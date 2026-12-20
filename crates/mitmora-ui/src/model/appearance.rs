//! Appearance view-model: theme selection across built-in and plugin themes, keyboard shortcut
//! schemes (`mitmora.keymap`) and loading plugin language packs (FR-UI-002, FR-UI-003,
//! FR-PLUG-011).

use mitmora_runtime::{KeymapFile, PluginId, PluginService, Shortcut};

use crate::extensions::UiActionId;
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

/// A keyboard shortcut scheme contributed by a resource plugin (`mitmora.keymap`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginKeymap {
    /// Stable selection key: `<plugin id>/<keymap id>`.
    pub key: String,
    /// Display name declared by the plugin.
    pub name: String,
    /// Plugin providing the keymap.
    pub plugin: PluginId,
    /// Validated action-id-to-shortcut overrides.
    pub keymap: KeymapFile,
}

/// One entry of the theme picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThemeChoice {
    /// A built-in theme preference (follow system, light or dark).
    Builtin(ThemePreference),
    /// A plugin theme, by [`PluginTheme::key`].
    Plugin(String),
}

/// One entry of the keymap picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeymapChoice {
    /// Mitmora's built-in default shortcuts.
    Builtin,
    /// A plugin keymap, by [`PluginKeymap::key`].
    Plugin(String),
}

impl AppViewModel {
    /// Reloads plugin language packs, themes and keymaps from the runtime (FR-PLUG-011).
    ///
    /// Keeps the active language, theme and keymap when they are still provided; otherwise falls
    /// back to the built-in defaults.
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

        let keymaps: Vec<PluginKeymap> = self
            .runtime()
            .plugin_keymaps()
            .into_iter()
            .map(|km| PluginKeymap {
                key: format!("{}/{}", km.plugin, km.decl.id),
                name: km.decl.name,
                plugin: km.plugin,
                keymap: km.keymap,
            })
            .collect();
        self.plugin_keymaps = keymaps;
        if let Some(key) = &self.plugin_keymap
            && !self.plugin_keymaps.iter().any(|k| &k.key == key)
        {
            self.plugin_keymap = None;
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

    /// Every keymap choice: built-in defaults first, then loaded plugin keymaps.
    pub fn keymap_choices(&self) -> Vec<KeymapChoice> {
        std::iter::once(KeymapChoice::Builtin)
            .chain(
                self.plugin_keymaps
                    .iter()
                    .map(|k| KeymapChoice::Plugin(k.key.clone())),
            )
            .collect()
    }

    /// Currently active keymap choice.
    pub fn keymap_choice(&self) -> KeymapChoice {
        match &self.plugin_keymap {
            Some(key) => KeymapChoice::Plugin(key.clone()),
            None => KeymapChoice::Builtin,
        }
    }

    /// Selects a keymap; unknown plugin keys are ignored.
    pub fn set_keymap_choice(&mut self, choice: KeymapChoice) {
        match choice {
            KeymapChoice::Builtin => self.plugin_keymap = None,
            KeymapChoice::Plugin(key) => {
                if self.plugin_keymaps.iter().any(|k| k.key == key) {
                    self.plugin_keymap = Some(key);
                }
            }
        }
    }

    /// The active plugin keymap, if any.
    pub fn active_plugin_keymap(&self) -> Option<&PluginKeymap> {
        let key = self.plugin_keymap.as_ref()?;
        self.plugin_keymaps.iter().find(|k| &k.key == key)
    }

    /// Resolves the effective shortcut bindings for built-in actions, applying any active
    /// `mitmora.keymap` overrides on top of defaults.
    ///
    /// Flow-scoped actions are included only when `on_flows_page` is `true` so single-key or
    /// custom shortcuts never trigger destructive flow commands while viewing Settings or Plugins.
    pub(crate) fn effective_shortcuts(
        &self,
        on_flows_page: bool,
    ) -> Vec<(egui::KeyboardShortcut, UiActionId)> {
        let active = self.active_plugin_keymap();
        let mut out = Vec::new();
        for entry in &self.extensions.actions {
            if !on_flows_page && is_flow_scoped_action(entry.id) {
                continue;
            }
            let override_shortcut = active.and_then(|km| {
                action_keymap_name(entry.id)
                    .and_then(|name| km.keymap.bindings.get(name))
                    .and_then(shortcut_to_egui)
            });
            if let Some(sc) = override_shortcut {
                out.push((sc, entry.id));
            } else if entry.id == UiActionId::DeleteFlow {
                out.push((
                    egui::KeyboardShortcut::new(egui::Modifiers::NONE, egui::Key::Delete),
                    entry.id,
                ));
            } else if let Some(key) = entry.shortcut {
                out.push((
                    egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, key),
                    entry.id,
                ));
            }
        }
        // Also support keymap overrides for actions that have no default shortcut (e.g. settings).
        if let Some(km) = active {
            for action in [
                UiActionId::ToggleMcpPanel,
                UiActionId::ToggleSettingsPanel,
                UiActionId::CycleTheme,
                UiActionId::ToggleLocale,
            ] {
                if let Some(name) = action_keymap_name(action)
                    && let Some(sc) = km.keymap.bindings.get(name).and_then(shortcut_to_egui)
                {
                    out.push((sc, action));
                }
            }
        }
        out
    }
}

fn is_flow_scoped_action(action: UiActionId) -> bool {
    matches!(
        action,
        UiActionId::ClearFlows
            | UiActionId::FocusSearch
            | UiActionId::ReplayFlow
            | UiActionId::DuplicateFlow
            | UiActionId::RevertFlow
            | UiActionId::DeleteFlow
            | UiActionId::PinForDiff
    )
}

/// Canonical `mitmora.*` keymap action identifier for built-in UI actions.
pub(crate) fn action_keymap_name(action: UiActionId) -> Option<&'static str> {
    match action {
        UiActionId::ToggleIntercept => Some("mitmora.toggleIntercept"),
        UiActionId::ResumeAll => Some("mitmora.resumeAll"),
        UiActionId::ToggleRecording => Some("mitmora.toggleRecording"),
        UiActionId::TogglePauseCapture => Some("mitmora.togglePauseCapture"),
        UiActionId::ClearFlows => Some("mitmora.clearFlows"),
        UiActionId::FocusSearch => Some("mitmora.focusSearch"),
        UiActionId::ReplayFlow => Some("mitmora.replayFlow"),
        UiActionId::DuplicateFlow => Some("mitmora.duplicateFlow"),
        UiActionId::RevertFlow => Some("mitmora.revertFlow"),
        UiActionId::DeleteFlow => Some("mitmora.deleteFlow"),
        UiActionId::PinForDiff => Some("mitmora.pinForDiff"),
        UiActionId::ToggleMcpPanel => Some("mitmora.toggleMcp"),
        UiActionId::ToggleSettingsPanel => Some("mitmora.toggleSettings"),
        UiActionId::CycleTheme => Some("mitmora.cycleTheme"),
        UiActionId::ToggleLocale => Some("mitmora.toggleLocale"),
        UiActionId::CopyAs(_) => None,
    }
}

/// Converts a plugin [`Shortcut`] into an `egui::KeyboardShortcut`.
///
/// On non-macOS platforms, `Meta`/`Cmd` shortcuts are rejected rather than silently degrading
/// into an unmodified bare key that could trigger destructive actions while navigating.
pub(crate) fn shortcut_to_egui(shortcut: &Shortcut) -> Option<egui::KeyboardShortcut> {
    if !cfg!(target_os = "macos") && shortcut.meta {
        return None;
    }
    let key = parse_egui_key(&shortcut.key)?;
    let modifiers = egui::Modifiers {
        alt: shortcut.alt,
        ctrl: shortcut.ctrl,
        shift: shortcut.shift,
        mac_cmd: cfg!(target_os = "macos") && shortcut.meta,
        command: if cfg!(target_os = "macos") {
            shortcut.meta
        } else {
            shortcut.ctrl
        },
    };
    Some(egui::KeyboardShortcut::new(modifiers, key))
}

fn parse_egui_key(name: &str) -> Option<egui::Key> {
    use egui::Key;
    match name {
        "A" => Some(Key::A),
        "B" => Some(Key::B),
        "C" => Some(Key::C),
        "D" => Some(Key::D),
        "E" => Some(Key::E),
        "F" => Some(Key::F),
        "G" => Some(Key::G),
        "H" => Some(Key::H),
        "I" => Some(Key::I),
        "J" => Some(Key::J),
        "K" => Some(Key::K),
        "L" => Some(Key::L),
        "M" => Some(Key::M),
        "N" => Some(Key::N),
        "O" => Some(Key::O),
        "P" => Some(Key::P),
        "Q" => Some(Key::Q),
        "R" => Some(Key::R),
        "S" => Some(Key::S),
        "T" => Some(Key::T),
        "U" => Some(Key::U),
        "V" => Some(Key::V),
        "W" => Some(Key::W),
        "X" => Some(Key::X),
        "Y" => Some(Key::Y),
        "Z" => Some(Key::Z),
        "0" => Some(Key::Num0),
        "1" => Some(Key::Num1),
        "2" => Some(Key::Num2),
        "3" => Some(Key::Num3),
        "4" => Some(Key::Num4),
        "5" => Some(Key::Num5),
        "6" => Some(Key::Num6),
        "7" => Some(Key::Num7),
        "8" => Some(Key::Num8),
        "9" => Some(Key::Num9),
        "F1" => Some(Key::F1),
        "F2" => Some(Key::F2),
        "F3" => Some(Key::F3),
        "F4" => Some(Key::F4),
        "F5" => Some(Key::F5),
        "F6" => Some(Key::F6),
        "F7" => Some(Key::F7),
        "F8" => Some(Key::F8),
        "F9" => Some(Key::F9),
        "F10" => Some(Key::F10),
        "F11" => Some(Key::F11),
        "F12" => Some(Key::F12),
        "F13" => Some(Key::F13),
        "F14" => Some(Key::F14),
        "F15" => Some(Key::F15),
        "F16" => Some(Key::F16),
        "F17" => Some(Key::F17),
        "F18" => Some(Key::F18),
        "F19" => Some(Key::F19),
        "F20" => Some(Key::F20),
        "F21" => Some(Key::F21),
        "F22" => Some(Key::F22),
        "F23" => Some(Key::F23),
        "F24" => Some(Key::F24),
        "Enter" => Some(Key::Enter),
        "Escape" => Some(Key::Escape),
        "Tab" => Some(Key::Tab),
        "Space" => Some(Key::Space),
        "Backspace" => Some(Key::Backspace),
        "Delete" => Some(Key::Delete),
        "Insert" => Some(Key::Insert),
        "Home" => Some(Key::Home),
        "End" => Some(Key::End),
        "PageUp" => Some(Key::PageUp),
        "PageDown" => Some(Key::PageDown),
        "Up" => Some(Key::ArrowUp),
        "Down" => Some(Key::ArrowDown),
        "Left" => Some(Key::ArrowLeft),
        "Right" => Some(Key::ArrowRight),
        "Minus" => Some(Key::Minus),
        "Plus" => Some(Key::Plus),
        "Comma" => Some(Key::Comma),
        "Period" => Some(Key::Period),
        "Slash" => Some(Key::Slash),
        _ => None,
    }
}
