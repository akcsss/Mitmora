//! Custom plugin repository index schema.
//!
//! Users may configure one or more repository URLs returning a JSON [`RepositoryIndex`].
//! Checking for updates is always explicit (never automatic on startup).

use std::collections::BTreeMap;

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
    /// Optional name and description in other languages.
    #[serde(default)]
    pub translations: Translations,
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

/// The name and description of a plugin by language, a BCP 47 tag such as `zh-CN`.
///
/// Plugins need not be translated, or only in part. What is missing appears as the author wrote
/// it in the untranslated `name` and `description`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Translations(BTreeMap<String, Translation>);

/// The texts of a plugin in one language.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Translation {
    /// Display name.
    #[serde(default)]
    pub name: Option<String>,
    /// Short description.
    #[serde(default)]
    pub description: Option<String>,
}

impl Translations {
    /// The display name in `language`, if there is one.
    pub fn name(&self, language: &str) -> Option<&str> {
        self.text(language, |texts| texts.name.as_deref())
    }

    /// The description in `language`, if there is one.
    pub fn description(&self, language: &str) -> Option<&str> {
        self.text(language, |texts| texts.description.as_deref())
    }

    fn text(&self, language: &str, field: fn(&Translation) -> Option<&str>) -> Option<&str> {
        self.0
            .iter()
            .filter(|(code, _)| code.eq_ignore_ascii_case(language))
            .filter_map(|(_, texts)| field(texts))
            .find(|text| !text.trim().is_empty())
    }
}

impl FromIterator<(String, Translation)> for Translations {
    fn from_iter<I: IntoIterator<Item = (String, Translation)>>(languages: I) -> Self {
        Self(languages.into_iter().collect())
    }
}

/// A newer release of an installed plugin offered by a repository.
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_optional_catalog_metadata() {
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
        assert_eq!(entry.sha256.as_deref(), Some("deadbeef"));
        assert_eq!(entry.translations, Translations::default());
    }

    #[test]
    fn translations_may_cover_some_languages_and_texts_only() {
        let json = r#"{
            "plugins": [{
                "id": "org.example.tea",
                "name": "Tea Timer",
                "version": "1.0.0",
                "downloadUrl": "https://example.org/tea.mitmora-plugin",
                "translations": {
                    "zh-CN": { "name": "泡茶计时", "description": "三分钟后提醒" },
                    "ja": { "name": "お茶タイマー", "description": " " }
                }
            }]
        }"#;
        let idx = RepositoryIndex::parse(json).unwrap();
        let translations = &idx.plugins[0].translations;
        assert_eq!(translations.name("zh-cn"), Some("泡茶计时"));
        assert_eq!(translations.description("zh-CN"), Some("三分钟后提醒"));
        assert_eq!(translations.name("ja"), Some("お茶タイマー"));
        assert_eq!(translations.description("ja"), None);
        assert_eq!(translations.name("en"), None);
    }
}
