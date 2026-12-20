//! Custom plugin repository index schema (FR-PLUG-014).
//!
//! Users may configure one or more repository URLs returning a JSON [`RepositoryIndex`].
//! Checking for updates is always explicit (never automatic on startup, NFR-SEC-006).

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};

use crate::id::PluginId;
use crate::permissions::Permissions;

/// JSON index document served by a plugin repository.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryIndex {
    /// Schema version (currently `1`).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Optional human-readable repository name.
    #[serde(default)]
    pub name: Option<String>,
    /// Available plugin releases in this repository.
    #[serde(default)]
    pub plugins: Vec<RepositoryPlugin>,
}

fn default_schema_version() -> u32 {
    1
}

/// One plugin entry published in a [`RepositoryIndex`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryPlugin {
    /// Plugin identifier.
    pub id: PluginId,
    /// Display name.
    pub name: String,
    /// Latest available semantic version.
    pub version: Version,
    /// Short description.
    #[serde(default)]
    pub description: Option<String>,
    /// Optional catalog category (e.g. `security`, `protocol`, `export`, `ui`).
    #[serde(default)]
    pub category: Option<String>,
    /// Optional searchable tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Optional author display name.
    #[serde(default)]
    pub author: Option<String>,
    /// Optional homepage or repository URL.
    #[serde(default)]
    pub homepage: Option<String>,
    /// Optional declared permissions preview shown before download.
    #[serde(default)]
    pub permissions: Option<Permissions>,
    /// Required plugin API version range.
    #[serde(default = "default_api_req")]
    pub api_version: VersionReq,
    /// Download URL for the `.mitmora-plugin` archive.
    pub download_url: String,
    /// Optional hex-encoded SHA-256 checksum of the archive.
    #[serde(default)]
    pub sha256: Option<String>,
}

fn default_api_req() -> VersionReq {
    VersionReq::STAR
}

/// Available update discovered by comparing installed plugins against a repository index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginUpdate {
    /// Plugin identifier.
    pub id: PluginId,
    /// Currently installed version.
    pub installed: Version,
    /// Newer version offered by the repository.
    pub available: Version,
    /// Archive download URL.
    pub download_url: String,
    /// Optional hex-encoded SHA-256 checksum of the archive.
    #[serde(default)]
    pub sha256: Option<String>,
    /// Optional declared permissions of the newer release.
    #[serde(default)]
    pub permissions: Option<Permissions>,
    /// Repository source URL where the update was found.
    pub repository_url: String,
}

impl RepositoryIndex {
    /// Parses a repository index from JSON text.
    pub fn parse(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// Finds plugins in this index that are newer than `installed` and compatible with `api`.
    pub fn find_updates(
        &self,
        installed: &[(PluginId, Version)],
        api: &Version,
        repository_url: &str,
    ) -> Vec<PluginUpdate> {
        let mut updates = Vec::new();
        for entry in &self.plugins {
            if !entry.api_version.matches(api) {
                continue;
            }
            if let Some((_, current)) = installed.iter().find(|(id, _)| *id == entry.id)
                && entry.version > *current
            {
                updates.push(PluginUpdate {
                    id: entry.id.clone(),
                    installed: current.clone(),
                    available: entry.version.clone(),
                    download_url: entry.download_url.clone(),
                    sha256: entry.sha256.clone(),
                    permissions: entry.permissions.clone(),
                    repository_url: repository_url.to_owned(),
                });
            }
        }
        updates
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_newer_compatible_plugin_updates() {
        let json = r#"{
            "schemaVersion": 1,
            "name": "Community",
            "plugins": [
                {
                    "id": "com.mitmora.mock",
                    "name": "API Mock",
                    "version": "1.2.0",
                    "apiVersion": "^1",
                    "downloadUrl": "https://mitmora.com/mock-1.2.0.mitmora-plugin"
                },
                {
                    "id": "com.mitmora.future",
                    "name": "Future",
                    "version": "2.0.0",
                    "apiVersion": "^2",
                    "downloadUrl": "https://mitmora.com/future.mitmora-plugin"
                }
            ]
        }"#;
        let idx = RepositoryIndex::parse(json).unwrap();
        let installed = vec![
            ("com.mitmora.mock".parse().unwrap(), Version::new(1, 0, 0)),
            ("com.mitmora.future".parse().unwrap(), Version::new(1, 0, 0)),
        ];
        let updates = idx.find_updates(
            &installed,
            &Version::new(1, 0, 0),
            "https://repo.local/index.json",
        );
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].id.as_str(), "com.mitmora.mock");
        assert_eq!(updates[0].available, Version::new(1, 2, 0));
    }

    #[test]
    fn parses_optional_catalog_metadata_and_propagates_permissions() {
        let json = r#"{
            "schemaVersion": 1,
            "name": "Official",
            "plugins": [
                {
                    "id": "com.mitmora.jwt",
                    "name": "JWT Inspector",
                    "version": "1.1.0",
                    "category": "security",
                    "tags": ["jwt", "auth"],
                    "author": "Mitmora",
                    "homepage": "https://mitmora.com/plugins/jwt",
                    "permissions": { "flows": "annotate", "fetchUserHosts": true },
                    "apiVersion": "^1",
                    "downloadUrl": "https://mitmora.com/jwt.mitmora-plugin",
                    "sha256": "deadbeef"
                }
            ]
        }"#;
        let idx = RepositoryIndex::parse(json).unwrap();
        let entry = &idx.plugins[0];
        assert_eq!(entry.category.as_deref(), Some("security"));
        assert_eq!(entry.tags, vec!["jwt", "auth"]);
        assert_eq!(entry.author.as_deref(), Some("Mitmora"));
        assert_eq!(
            entry.homepage.as_deref(),
            Some("https://mitmora.com/plugins/jwt")
        );
        assert!(
            entry
                .permissions
                .as_ref()
                .is_some_and(|p| p.fetch_user_hosts)
        );
        let updates = idx.find_updates(
            &[("com.mitmora.jwt".parse().unwrap(), Version::new(1, 0, 0))],
            &Version::new(1, 2, 0),
            "https://repo.local/index.json",
        );
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].sha256.as_deref(), Some("deadbeef"));
        assert_eq!(updates[0].permissions, entry.permissions);
    }
}
