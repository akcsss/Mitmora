//! Verifies archives in the official `com.mitmora` namespace before they are installed.
//!
//! A plugin may only claim the project's namespace when the exact archive (same id, version and
//! SHA-256) is listed in the official repository index. This stops a third-party package from
//! posing as an official plugin until signed packages exist (FR-PLUG-016).

use std::fs;
use std::path::Path;

use mitmora_plugins::InstallPreview;
use sha2::{Digest, Sha256};

use crate::ServiceError;
use crate::plugins::fetcher::RuntimePluginFetcher;
use mitmora_plugin_api::RepositoryIndex;

/// Reads a repository index from `file://` paths or over HTTP(S).
pub(crate) fn read_index(fetcher: &RuntimePluginFetcher, url: &str) -> Result<String, String> {
    match url.strip_prefix("file://") {
        Some(path) => fs::read_to_string(path).map_err(|error| error.to_string()),
        None => fetcher.get_text(url),
    }
}

/// Lowercase hex SHA-256 of the file at `path`.
fn sha256_hex(path: &Path) -> Result<String, ServiceError> {
    let bytes = fs::read(path)
        .map_err(|error| ServiceError::new("invalid_plugin_archive", error.to_string()))?;
    Ok(Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// Accepts the archive at `path` only if `index_url` lists its id, version and SHA-256.
pub(crate) fn verify(
    fetcher: &RuntimePluginFetcher,
    index_url: &str,
    path: &Path,
    preview: &InstallPreview,
) -> Result<(), ServiceError> {
    let descriptor = &preview.descriptor;
    let unverified = |reason: String| {
        ServiceError::new(
            "plugin_not_official",
            format!(
                "`{}` uses the official com.mitmora namespace but {reason}; install it from the \
                 official plugin repository",
                descriptor.id()
            ),
        )
    };
    let text = read_index(fetcher, index_url)
        .map_err(|error| unverified(format!("the official index is unavailable ({error})")))?;
    let index = RepositoryIndex::parse(&text)
        .map_err(|error| unverified(format!("the official index is invalid ({error})")))?;
    let digest = sha256_hex(path)?;
    let listed = index.plugins.iter().any(|entry| {
        &entry.id == descriptor.id()
            && &entry.version == descriptor.version()
            && entry
                .sha256
                .as_deref()
                .is_some_and(|sha| sha.eq_ignore_ascii_case(&digest))
    });
    if listed {
        Ok(())
    } else {
        Err(unverified(
            "this archive is not listed in the official index".to_owned(),
        ))
    }
}
