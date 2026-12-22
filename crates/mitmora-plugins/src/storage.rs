//! Per-plugin private key-value storage and bounded log buffers (FR-PLUG-008, FR-PLUG-013).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use mitmora_plugin_api::PluginId;
use serde::{Deserialize, Serialize};

/// Maximum entries retained in a single plugin's private KV store.
const MAX_KV_KEYS: usize = 256;
/// Maximum serialized byte size of a single plugin's KV store (1 MiB).
const MAX_KV_BYTES: usize = 1 << 20;
/// Maximum log entries kept in memory per plugin.
const MAX_LOG_ENTRIES: usize = 200;
/// Maximum UTF-8 bytes stored per individual log entry (4 KiB).
const MAX_LOG_MESSAGE_BYTES: usize = 4096;

/// Severity level of a plugin log entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PluginLogLevel {
    /// Informational message (`console.log` / `mitmora.log("info", ...)`).
    Info,
    /// Warning message (`console.warn`).
    Warn,
    /// Error, timeout or unhandled script exception (`console.error`).
    Error,
}

/// One log entry emitted by a plugin or by the host on its behalf.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginLogEntry {
    /// Unix timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Log severity.
    pub level: PluginLogLevel,
    /// Log message text.
    pub message: String,
}

/// Thread-safe bounded ring buffer of log entries for one plugin.
#[derive(Debug, Default)]
pub struct PluginLogBuffer {
    entries: Mutex<VecDeque<PluginLogEntry>>,
}

impl PluginLogBuffer {
    /// Appends one entry, truncating oversized messages and dropping the oldest when full.
    pub fn push(&self, level: PluginLogLevel, message: impl Into<String>) {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let message = truncate_log_message(message.into());
        let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.len() >= MAX_LOG_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(PluginLogEntry {
            timestamp_ms,
            level,
            message,
        });
    }

    /// Whether no entries are currently stored.
    pub fn is_empty(&self) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }

    /// Returns a snapshot of all recorded log entries (oldest first).
    pub fn snapshot(&self) -> Vec<PluginLogEntry> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }

    /// Clears all entries.
    pub fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

fn truncate_log_message(mut message: String) -> String {
    if message.len() <= MAX_LOG_MESSAGE_BYTES {
        return message;
    }
    let mut end = MAX_LOG_MESSAGE_BYTES;
    while end > 0 && !message.is_char_boundary(end) {
        end -= 1;
    }
    message.truncate(end);
    message.push_str("… [truncated]");
    message
}

/// Hands out the key-value stores of all plugins, one per plugin for as long as anything uses
/// it. A script that is being replaced and its successor therefore never overwrite each other's
/// data with an older copy.
#[derive(Clone, Debug, Default)]
pub(crate) struct PluginStorage {
    dir: Option<PathBuf>,
    open: Arc<Mutex<HashMap<PluginId, Weak<PluginKvStore>>>>,
}

impl PluginStorage {
    /// Stores persisted in `dir`, or kept in memory only.
    pub(crate) fn new(dir: Option<PathBuf>) -> Self {
        Self {
            dir,
            open: Arc::default(),
        }
    }

    pub(crate) fn open(&self, id: &PluginId) -> Arc<PluginKvStore> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(store) = open.get(id).and_then(Weak::upgrade) {
            return store;
        }
        let store = Arc::new(PluginKvStore::open(id, self.dir.as_ref()));
        open.insert(id.clone(), Arc::downgrade(&store));
        store
    }

    /// Gives the plugin a new store from now on, after its data was deleted.
    pub(crate) fn forget(&self, id: &PluginId) {
        self.open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
    }
}

/// Per-plugin private key-value store, optionally persisted as JSON on disk.
#[derive(Debug)]
pub struct PluginKvStore {
    file: Option<PathBuf>,
    data: Mutex<BTreeMap<String, String>>,
}

impl PluginKvStore {
    /// Opens (or initializes) a persistent store under `data_dir/<plugin_id>.kv.json`.
    pub fn open(plugin_id: &PluginId, data_dir: Option<&PathBuf>) -> Self {
        let file = data_dir.map(|dir| dir.join(format!("{}.kv.json", plugin_id.as_str())));
        let initial = file
            .as_ref()
            .and_then(|path| fs::read_to_string(path).ok())
            .and_then(|text| serde_json::from_str::<BTreeMap<String, String>>(&text).ok())
            .unwrap_or_default();
        Self {
            file,
            data: Mutex::new(initial),
        }
    }

    /// Returns the value stored under `key`.
    pub fn get(&self, key: &str) -> Option<String> {
        self.data
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .cloned()
    }

    /// Stores `value` under `key`, enforcing key-count and size caps. Fails, keeping the
    /// previous value in memory and on disk, when the store cannot be saved.
    pub fn set(&self, key: String, value: String) -> Result<(), String> {
        let mut guard = self.data.lock().unwrap_or_else(PoisonError::into_inner);
        if !guard.contains_key(&key) && guard.len() >= MAX_KV_KEYS {
            return Err(format!("plugin storage limit reached ({MAX_KV_KEYS} keys)"));
        }
        let mut next = guard.clone();
        next.insert(key, value);
        let bytes: usize = next.iter().map(|(k, v)| k.len() + v.len()).sum();
        if bytes > MAX_KV_BYTES {
            return Err(format!(
                "plugin storage limit reached ({MAX_KV_BYTES} bytes)"
            ));
        }
        self.persist(&next)?;
        *guard = next;
        Ok(())
    }

    /// Removes `key`, returning whether it existed. Fails, keeping the key, when the store
    /// cannot be saved.
    pub fn delete(&self, key: &str) -> Result<bool, String> {
        let mut guard = self.data.lock().unwrap_or_else(PoisonError::into_inner);
        if !guard.contains_key(key) {
            return Ok(false);
        }
        let mut next = guard.clone();
        next.remove(key);
        self.persist(&next)?;
        *guard = next;
        Ok(true)
    }

    /// Lists all keys in deterministic sorted order.
    pub fn keys(&self) -> Vec<String> {
        self.data
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }

    /// Replaces the file by one with `map`; if that fails the previous one is left.
    fn persist(&self, map: &BTreeMap<String, String>) -> Result<(), String> {
        let Some(path) = &self.file else {
            return Ok(());
        };
        let failed = |error: std::io::Error| format!("cannot save plugin storage: {error}");
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(failed)?;
        }
        let json = serde_json::to_vec_pretty(map).map_err(|error| failed(error.into()))?;
        // Flow hooks may store something for every request.
        mitmora_platform::replace_file_unsynced(path, |file| file.write_all(&json)).map_err(failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kv_store_persists_and_enforces_limits() {
        let dir = std::env::temp_dir().join(format!(
            "mitmora-kv-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let id: PluginId = "com.mitmora.kv".parse().unwrap();
        let store = PluginKvStore::open(&id, Some(&dir));
        store.set("token".into(), "abc".into()).unwrap();
        assert_eq!(store.get("token").as_deref(), Some("abc"));

        let reopened = PluginKvStore::open(&id, Some(&dir));
        assert_eq!(reopened.get("token").as_deref(), Some("abc"));
        assert!(reopened.delete("token").unwrap());
        assert_eq!(reopened.get("token"), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_plugin_has_one_store_while_it_is_in_use() {
        let dir = tempfile::tempdir().unwrap();
        let storage = PluginStorage::new(Some(dir.path().to_owned()));
        let id: PluginId = "com.mitmora.kv".parse().unwrap();
        let old = storage.open(&id);
        let new = storage.open(&id);
        old.set("a".into(), "1".into()).unwrap();
        new.set("b".into(), "2".into()).unwrap();
        assert_eq!(old.keys(), ["a", "b"]);
        drop((old, new));
        assert_eq!(storage.open(&id).keys(), ["a", "b"], "read back from disk");
    }

    #[test]
    fn log_buffer_bounds_entries() {
        let buf = PluginLogBuffer::default();
        for i in 0..(MAX_LOG_ENTRIES + 25) {
            buf.push(PluginLogLevel::Info, format!("msg-{i}"));
        }
        let entries = buf.snapshot();
        assert_eq!(entries.len(), MAX_LOG_ENTRIES);
        assert_eq!(entries[0].message, "msg-25");
    }

    #[test]
    fn failed_save_reports_an_error_and_keeps_the_previous_value() {
        let base = std::env::temp_dir().join(format!(
            "mitmora-kv-fail-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        let id: PluginId = "com.mitmora.kv".parse().unwrap();
        let dir = base.join("data");
        let store = PluginKvStore::open(&id, Some(&dir));
        store.set("mode".into(), "old".into()).unwrap();

        // Make the store unwritable: its file path becomes a directory.
        let file = dir.join("com.mitmora.kv.kv.json");
        fs::remove_file(&file).unwrap();
        fs::create_dir_all(file.join("blocker")).unwrap();
        assert!(store.set("mode".into(), "new".into()).is_err());
        assert_eq!(store.get("mode").as_deref(), Some("old"));
        assert!(store.delete("mode").is_err());
        assert_eq!(store.get("mode").as_deref(), Some("old"));
        let _ = fs::remove_dir_all(&base);
    }
}
