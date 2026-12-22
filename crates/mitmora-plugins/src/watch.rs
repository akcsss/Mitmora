//! Noticing changes to plugin files: which scripts a rebuilt host has to restart, and the
//! polling watcher for `--plugin <dir>` development hot reload (FR-PLUG-015).

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

/// Snapshot of `(path -> (size, mtime_nanos))` for one or more plugin directories.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirFingerprint {
    entries: BTreeMap<PathBuf, (u64, u128)>,
}

impl DirFingerprint {
    /// Captures the current fingerprint across all `dirs`. Skips hidden directories and
    /// `node_modules`, which belong to the tools a plugin is developed with.
    pub fn scan(dirs: &[PathBuf]) -> Self {
        let mut entries = BTreeMap::new();
        for dir in dirs {
            scan_dir(dir, &mut entries);
        }
        Self { entries }
    }
}

fn scan_dir(dir: &Path, out: &mut BTreeMap<PathBuf, (u64, u128)>) {
    let Ok(read) = fs::read_dir(dir) else {
        return;
    };
    for entry in read.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            if !is_tool_dir(&entry.file_name()) {
                scan_dir(&entry.path(), out);
            }
        } else if meta.is_file() {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            out.insert(entry.path(), (meta.len(), mtime));
        }
    }
}

fn is_tool_dir(name: &OsStr) -> bool {
    name == "node_modules" || name.as_encoded_bytes().starts_with(b".")
}

/// Compares the watched directories with how they were last seen.
struct Watch<F> {
    dirs: Vec<PathBuf>,
    last: DirFingerprint,
    on_change: F,
}

impl<F: FnMut()> Watch<F> {
    fn check(&mut self) {
        let current = DirFingerprint::scan(&self.dirs);
        if current != self.last {
            self.last = current;
            (self.on_change)();
        }
    }
}

/// Spawns a background Tokio task that polls `dirs` every `interval` and calls `on_change`
/// whenever any file is added, modified or removed. Both the scan and `on_change` run on the
/// blocking thread pool.
pub fn spawn_dev_watcher(
    dirs: Vec<PathBuf>,
    interval: Duration,
    on_change: impl FnMut() + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    // Taken here, so that a change made right after this call is noticed.
    let last = DirFingerprint::scan(&dirs);
    let mut watch = Watch {
        dirs,
        last,
        on_change,
    };
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await; // consume immediate tick
        loop {
            ticker.tick().await;
            let checked = tokio::task::spawn_blocking(move || {
                watch.check();
                watch
            });
            match checked.await {
                Ok(checked) => watch = checked,
                Err(error) => {
                    tracing::error!(%error, "stopped watching the development plugins");
                    return;
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_follow_plugin_files_but_not_the_tools_around_them() {
        let dir = tempfile::tempdir().unwrap();
        let dirs = [dir.path().to_owned()];
        fs::write(dir.path().join("main.js"), "1").unwrap();
        fs::create_dir_all(dir.path().join("assets")).unwrap();
        fs::create_dir_all(dir.path().join("node_modules/dep")).unwrap();
        fs::create_dir_all(dir.path().join(".git")).unwrap();
        let before = DirFingerprint::scan(&dirs);
        assert_eq!(before.entries.len(), 1);

        fs::write(dir.path().join("node_modules/dep/index.js"), "x").unwrap();
        fs::write(dir.path().join(".git/HEAD"), "x").unwrap();
        assert_eq!(DirFingerprint::scan(&dirs), before);

        fs::write(dir.path().join("assets/data.json"), "{}").unwrap();
        assert_ne!(DirFingerprint::scan(&dirs), before);
    }
}
