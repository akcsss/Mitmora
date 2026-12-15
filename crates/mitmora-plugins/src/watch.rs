//! Lightweight polling file watcher for `--plugin <dir>` development hot reload (FR-PLUG-015).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

/// Snapshot of `(relative_path -> (size, mtime_nanos))` for one or more watched plugin directories.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirFingerprint {
    entries: BTreeMap<PathBuf, (u64, u128)>,
}

impl DirFingerprint {
    /// Captures the current fingerprint across all `dirs`.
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
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            scan_dir(&path, out);
        } else if meta.is_file() {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            out.insert(path, (meta.len(), mtime));
        }
    }
}

/// Spawns a background Tokio task that polls `dirs` every `interval` and calls `on_change`
/// whenever any file is added, modified or removed.
pub fn spawn_dev_watcher(
    dirs: Vec<PathBuf>,
    interval: Duration,
    mut on_change: impl FnMut() + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last = DirFingerprint::scan(&dirs);
        let mut ticker = tokio::time::interval(interval);
        ticker.tick().await; // consume immediate tick
        loop {
            ticker.tick().await;
            let current = DirFingerprint::scan(&dirs);
            if current != last {
                last = current;
                on_change();
            }
        }
    })
}
