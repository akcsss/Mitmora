//! User settings the desktop app keeps across restarts, in `<data dir>/settings.json`.
//!
//! The file holds what the user changed, not every value: runtime options the user set through
//! [`crate::OptionService::set_option`] (not interception, which only lasts a session so that
//! traffic is never held at startup, and not changes made by MCP agents), plugin enablement, order and custom repositories, and
//! an opaque `ui` object owned by the desktop UI (theme, language, pinned hosts, ...). Missing
//! fields fall back to the defaults, so older files keep loading. A file that cannot be parsed
//! is copied aside to `settings.invalid.json` and never overwritten in place.
//!
//! Writes replace the file atomically (temporary file in the same directory, then rename), so
//! a crash leaves either the old or the new settings.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use mitmora_plugin_api::{HostPattern, PluginId};
use mitmora_proxy::Options;
use serde::{Deserialize, Serialize};

/// Plugin state chosen by the user.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct PluginSettings {
    pub(crate) disabled: BTreeSet<PluginId>,
    pub(crate) order: Vec<PluginId>,
    pub(crate) repositories: Vec<String>,
    /// User-granted extra outbound hosts for plugins declaring `fetchUserHosts: true`.
    pub(crate) fetch_hosts: BTreeMap<PluginId, Vec<HostPattern>>,
}

/// Everything persisted in `settings.json`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Settings {
    pub(crate) rule_groups: Vec<crate::RuleGroup>,
    pub(crate) session_flags: BTreeMap<String, crate::sessions::Flags>,
    pub(crate) recording: Option<crate::RecordingOptions>,
    /// Runtime options changed by the user, by option name.
    pub(crate) options: BTreeMap<String, Vec<String>>,
    pub(crate) plugins: PluginSettings,
    /// Desktop UI preferences; the runtime does not interpret them.
    pub(crate) ui: serde_json::Value,
}

/// The settings file and its in-memory copy.
#[derive(Debug, Default)]
pub(crate) struct SettingsFile {
    /// `None` keeps settings in memory only (CLI, tests).
    path: Option<PathBuf>,
    current: Mutex<Settings>,
    /// The error of the last save, while the file is behind the settings in memory. The next
    /// update writes again even if it changes nothing.
    unsaved: Mutex<Option<String>>,
}

impl SettingsFile {
    /// Loads `path`; a missing file means defaults. Any legacy persisted `upstream_auth`
    /// entry is scrubbed from disk immediately so credentials never remain at rest.
    pub(crate) fn load(path: Option<PathBuf>) -> Self {
        let mut current = path.as_deref().map(read).unwrap_or_default();
        let had_auth = current.options.remove("upstream_auth").is_some();
        let mut unsaved = None;
        if had_auth
            && let Some(path) = &path
            && let Err(error) = write(path, &current)
        {
            tracing::warn!(%error, path = %path.display(), "cannot scrub legacy upstream_auth from settings");
            unsaved = Some(format!(
                "cannot save settings to {}: {error}",
                path.display()
            ));
        }
        Self {
            path,
            current: Mutex::new(current),
            unsaved: Mutex::new(unsaved),
        }
    }

    /// Read only the requested snapshot's permissions when scanning a library.
    pub(crate) fn session_flags(&self, id: &str) -> crate::sessions::Flags {
        self.current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .session_flags
            .get(id)
            .cloned()
            .unwrap_or_default()
    }

    /// A copy of the current settings.
    pub(crate) fn snapshot(&self) -> Settings {
        self.current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Applies `change` and saves the file when anything changed, or when an earlier save
    /// failed. The change stays in effect either way; a failed save is returned (and kept for
    /// [`SettingsFile::save_error`]) so the caller can tell the user.
    pub(crate) fn update(&self, change: impl FnOnce(&mut Settings)) -> Result<(), String> {
        let mut unsaved = self.unsaved.lock().unwrap_or_else(PoisonError::into_inner);
        let saved = {
            let mut guard = self.current.lock().unwrap_or_else(PoisonError::into_inner);
            let before = guard.clone();
            change(&mut guard);
            (*guard != before || unsaved.is_some()).then(|| guard.clone())
        };
        let (Some(settings), Some(path)) = (saved, &self.path) else {
            return Ok(());
        };
        match write(path, &settings) {
            Ok(()) => {
                *unsaved = None;
                Ok(())
            }
            Err(error) => {
                tracing::warn!(%error, path = %path.display(), "cannot save settings");
                let message = format!("cannot save settings to {}: {error}", path.display());
                *unsaved = Some(message.clone());
                Err(message)
            }
        }
    }

    /// Why the settings file is behind the settings in effect, if it is.
    pub(crate) fn save_error(&self) -> Option<String> {
        self.unsaved
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// `options` with the saved values applied; a saved value that no longer validates is skipped.
pub(crate) fn with_saved_options(
    options: Options,
    saved: &BTreeMap<String, Vec<String>>,
) -> Options {
    saved.iter().fold(options, |options, (name, values)| {
        let refs: Vec<&str> = values.iter().map(String::as_str).collect();
        let mut candidate = options.clone();
        match candidate
            .set(name, &refs)
            .and_then(|()| candidate.validate())
        {
            Ok(()) => candidate,
            Err(error) => {
                tracing::warn!(%error, option = %name, "ignoring saved option");
                options
            }
        }
    })
}

fn read(path: &Path) -> Settings {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Settings::default(),
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "cannot read settings");
            return Settings::default();
        }
    };
    serde_json::from_str(&text).unwrap_or_else(|error| {
        let aside = path.with_file_name("settings.invalid.json");
        tracing::warn!(%error, kept = %aside.display(), "settings file is invalid; using defaults");
        if let Err(error) = fs::copy(path, &aside) {
            tracing::warn!(%error, "cannot keep a copy of the invalid settings");
        }
        Settings::default()
    })
}

fn write(path: &Path, settings: &Settings) -> io::Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| io::Error::other("settings path has no directory"))?;
    fs::create_dir_all(directory)?;
    let json = serde_json::to_vec_pretty(settings).map_err(io::Error::other)?;
    let mut temp = tempfile::NamedTempFile::new_in(directory)?;
    temp.write_all(&json)?;
    temp.persist(path).map_err(|error| error.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_are_saved_and_reloaded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let file = SettingsFile::load(Some(path.clone()));
        assert_eq!(file.snapshot(), Settings::default());
        file.update(|settings| {
            settings
                .options
                .insert("listen_port".into(), vec!["9090".into()]);
            settings.plugins.repositories = vec!["https://plugins.mitmora.com/index.json".into()];
            settings.ui = serde_json::json!({ "theme": "dark" });
        })
        .unwrap();
        let reloaded = SettingsFile::load(Some(path)).snapshot();
        assert_eq!(reloaded, file.snapshot());
        assert_eq!(reloaded.ui["theme"], "dark");
    }

    #[test]
    fn unchanged_settings_are_not_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        SettingsFile::load(Some(path.clone()))
            .update(|_| {})
            .unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn an_invalid_file_is_kept_aside_and_defaults_are_used() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs::write(&path, "{ not json").unwrap();
        let file = SettingsFile::load(Some(path.clone()));
        assert_eq!(file.snapshot(), Settings::default());
        let aside = dir.path().join("settings.invalid.json");
        assert_eq!(fs::read_to_string(aside).unwrap(), "{ not json");
        assert_eq!(fs::read_to_string(&path).unwrap(), "{ not json");
    }

    #[test]
    fn saved_options_apply_and_invalid_ones_are_skipped() {
        let saved = BTreeMap::from([
            ("listen_port".to_owned(), vec!["9191".to_owned()]),
            ("ssl_insecure".to_owned(), vec!["true".to_owned()]),
            ("no_such_option".to_owned(), vec!["1".to_owned()]),
            ("listen_port_typo".to_owned(), vec![]),
        ]);
        let options = with_saved_options(Options::default(), &saved);
        assert_eq!(options.listen_port, Some(9191));
        assert!(options.ssl_insecure);
    }

    #[test]
    fn missing_fields_use_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs::write(
            &path,
            r#"{ "plugins": { "repositories": ["file:///r.json"] } }"#,
        )
        .unwrap();
        let settings = SettingsFile::load(Some(path)).snapshot();
        assert_eq!(settings.plugins.repositories, ["file:///r.json"]);
        assert!(settings.options.is_empty() && settings.ui.is_null());
    }

    #[test]
    fn a_failed_save_is_reported_and_retried_once_writable_again() {
        let dir = tempfile::tempdir().unwrap();
        // The settings path is a directory for now, so writing it fails.
        let path = dir.path().join("settings.json");
        fs::create_dir_all(path.join("blocker")).unwrap();
        let file = SettingsFile::load(Some(path.clone()));
        let failed = file.update(|settings| settings.ui = serde_json::json!({ "theme": "dark" }));
        assert!(failed.is_err());
        assert!(file.save_error().is_some());
        assert_eq!(
            file.snapshot().ui["theme"],
            "dark",
            "the change stays in effect"
        );

        fs::remove_dir_all(&path).unwrap();
        // Saving the same value again writes the file this time.
        file.update(|settings| settings.ui = serde_json::json!({ "theme": "dark" }))
            .unwrap();
        assert!(file.save_error().is_none());
        assert_eq!(
            SettingsFile::load(Some(path)).snapshot().ui["theme"],
            "dark"
        );
    }
}
