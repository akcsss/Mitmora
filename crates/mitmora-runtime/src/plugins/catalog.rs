//! Browsing the plugin repositories and downloading a listed archive (FR-PLUG-010, FR-PLUG-014).
//!
//! The catalog merges the official repository (first) with the user's repositories. Entries in
//! the official `com.mitmora` namespace are only taken from the official index, since installing
//! them from anywhere else is refused. Downloads are verified against the SHA-256 published in
//! the index before they reach the permission preview; the official index must publish one.

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;

use mitmora_plugin_api::{API_VERSION, PluginId, PluginUpdate, RepositoryIndex, RepositoryPlugin};
use sha2::{Digest, Sha256};
use tempfile::TempPath;

use crate::ServiceError;
use crate::plugins::PluginManager;
use crate::plugins::official::read_index;

/// Largest plugin archive accepted from a repository (32 MiB).
const MAX_ARCHIVE_BYTES: usize = 32 << 20;

/// One plugin offered by a repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogPlugin {
    /// Index URL of the repository listing it.
    pub repository: String,
    /// Whether it comes from the official repository.
    pub official: bool,
    /// The index entry (id, name, version, description, download URL, checksum).
    pub plugin: RepositoryPlugin,
    /// Whether this Mitmora's plugin API satisfies the entry's requirement.
    pub compatible: bool,
}

/// A repository whose index could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepositoryFailure {
    /// Index URL.
    pub repository: String,
    /// Why it failed.
    pub error: String,
}

/// Every plugin offered by the configured repositories.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PluginCatalog {
    /// Offered plugins, official repository first; each id appears once.
    pub plugins: Vec<CatalogPlugin>,
    /// Repositories that could not be read.
    pub failures: Vec<RepositoryFailure>,
}

/// A downloaded plugin archive. The file is deleted once the last clone is dropped.
#[derive(Clone, Debug)]
pub struct DownloadedArchive(Arc<TempPath>);

impl AsRef<Path> for DownloadedArchive {
    fn as_ref(&self) -> &Path {
        self.0.as_ref()
    }
}

impl PluginManager {
    /// Repository index URLs, official first, each once.
    fn repository_sources(&self) -> Vec<(String, bool)> {
        let official = self.official_repository().map(str::to_owned);
        let mut sources: Vec<(String, bool)> =
            official.iter().map(|url| (url.clone(), true)).collect();
        for url in self.repositories() {
            if !sources
                .iter()
                .any(|(known, _)| known.eq_ignore_ascii_case(&url))
            {
                sources.push((url, false));
            }
        }
        sources
    }

    /// Reads every repository index. Blocking; call from a worker.
    pub(crate) fn browse(&self) -> PluginCatalog {
        let mut catalog = PluginCatalog::default();
        for (repository, official) in self.repository_sources() {
            let index = read_index(self.fetcher(), &repository)
                .and_then(|text| RepositoryIndex::parse(&text).map_err(|e| e.to_string()));
            let index = match index {
                Ok(index) => index,
                Err(error) => {
                    catalog
                        .failures
                        .push(RepositoryFailure { repository, error });
                    continue;
                }
            };
            for plugin in index.plugins {
                let duplicate = catalog
                    .plugins
                    .iter()
                    .any(|known| known.plugin.id == plugin.id);
                if duplicate || (plugin.id.is_official() && !official) {
                    continue;
                }
                catalog.plugins.push(CatalogPlugin {
                    compatible: plugin.api_version.matches(&API_VERSION),
                    repository: repository.clone(),
                    official,
                    plugin,
                });
            }
        }
        catalog
    }

    /// Installed plugins that the repositories offer a newer compatible release of, judged by
    /// the same entries [`browse`](Self::browse) shows. Blocking; call from a worker.
    pub(crate) fn check_updates(&self) -> Vec<PluginUpdate> {
        let catalog = self.browse();
        for RepositoryFailure { repository, error } in &catalog.failures {
            tracing::warn!(repo = %repository, %error, "failed to check plugin repository");
        }
        let host = self.host();
        catalog
            .plugins
            .into_iter()
            .filter(|offered| offered.compatible)
            .filter_map(
                |CatalogPlugin {
                     repository, plugin, ..
                 }| {
                    let installed = host
                        .plugin(&plugin.id)
                        .filter(|known| !known.is_bundled())?;
                    let installed = installed.descriptor().version();
                    (plugin.version > *installed).then(|| PluginUpdate {
                        installed: installed.clone(),
                        id: plugin.id,
                        available: plugin.version,
                        download_url: plugin.download_url,
                        sha256: plugin.sha256,
                        permissions: plugin.permissions,
                        repository_url: repository,
                    })
                },
            )
            .collect()
    }

    /// Downloads plugin `id` as listed by `repository` (which must be configured), checks its
    /// size and SHA-256, and returns the saved archive for preview and install.
    pub(crate) fn download(
        &self,
        repository: &str,
        id: &PluginId,
    ) -> Result<DownloadedArchive, ServiceError> {
        let failed = |message: String| ServiceError::new("plugin_download_failed", message);
        let (repository, official) = self
            .repository_sources()
            .into_iter()
            .find(|(url, _)| url.eq_ignore_ascii_case(repository))
            .ok_or_else(|| failed(format!("`{repository}` is not a configured repository")))?;
        let text = read_index(self.fetcher(), &repository).map_err(failed)?;
        let index = RepositoryIndex::parse(&text).map_err(|e| failed(e.to_string()))?;
        let entry = index
            .plugins
            .into_iter()
            .find(|plugin| &plugin.id == id)
            .ok_or_else(|| failed(format!("`{id}` is no longer listed by {repository}")))?;
        if official && entry.sha256.is_none() {
            return Err(failed(format!(
                "the official index has no checksum for `{id}`"
            )));
        }
        let bytes = self
            .archive_bytes(&repository, &entry.download_url)
            .map_err(failed)?;
        if let Some(expected) = &entry.sha256 {
            let actual: String = Sha256::digest(&bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            if !actual.eq_ignore_ascii_case(expected) {
                return Err(failed(format!(
                    "checksum mismatch for `{id}` (got {actual})"
                )));
            }
        }
        save_archive(&bytes, &entry).map_err(|e| failed(e.to_string()))
    }

    /// Archive bytes from `url`: over HTTP(S), or as a file next to a `file://` index.
    fn archive_bytes(&self, repository: &str, url: &str) -> Result<Vec<u8>, String> {
        let bytes = if let Some(path) = url.strip_prefix("file://") {
            if !repository.starts_with("file://") {
                return Err("a remote repository cannot point at a local file".to_owned());
            }
            fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?
        } else if url.starts_with("https://") || url.starts_with("http://") {
            self.fetcher().get_bytes(url, MAX_ARCHIVE_BYTES)?
        } else {
            return Err(format!("unsupported download URL `{url}`"));
        };
        if bytes.len() > MAX_ARCHIVE_BYTES {
            return Err(format!("archive is larger than {MAX_ARCHIVE_BYTES} bytes"));
        }
        Ok(bytes)
    }
}

/// Writes the archive to a private temporary file named after the plugin and version.
fn save_archive(bytes: &[u8], entry: &RepositoryPlugin) -> std::io::Result<DownloadedArchive> {
    let mut file = tempfile::Builder::new()
        .prefix(&format!("{}-{}-", entry.id, entry.version))
        .suffix(".mitmora-plugin")
        .tempfile()?;
    file.write_all(bytes)?;
    Ok(DownloadedArchive(Arc::new(file.into_temp_path())))
}
