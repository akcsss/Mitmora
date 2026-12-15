//! Names used in descriptors: plugin ids, extension point names, local ids and resource paths.
//!
//! Each is a newtype that can only hold a valid value. They deserialize from strings and fail
//! with a message saying what is allowed, so `plugin.json` errors point at the bad value.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The namespace of the core extension points and of the bundled plugins.
pub const CORE_NAMESPACE: &str = "mitmora";

/// The namespace of plugins published by the Mitmora project (reverse DNS of mitmora.com). They
/// install only from an archive listed in the official repository index.
pub const OFFICIAL_NAMESPACE: &str = "com.mitmora";

const MAX_ID: usize = 128;
const MAX_LOCAL_ID: usize = 64;

/// Implements the string conversions shared by the newtypes.
macro_rules! string_newtype {
    ($name:ident) => {
        impl $name {
            /// The text form.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = String;

            fn try_from(value: &str) -> Result<Self, String> {
                value.parse()
            }
        }

        impl TryFrom<String> for $name {
            type Error = String;

            fn try_from(value: String) -> Result<Self, String> {
                value.parse()
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> String {
                value.0
            }
        }
    };
}

/// A plugin id: dot-separated lowercase segments such as `com.mitmora.rewrite`.
///
/// Each segment starts with a letter or digit and continues with letters, digits or `-`.
/// Ids in the `mitmora` namespace are reserved for bundled plugins.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PluginId(String);

string_newtype!(PluginId);

impl std::str::FromStr for PluginId {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        if value.len() <= MAX_ID && !value.is_empty() && value.split('.').all(is_id_segment) {
            Ok(Self(value.to_owned()))
        } else {
            Err(format!(
                "invalid plugin id `{value}`: use dot-separated segments of lowercase letters, \
                 digits and `-`, such as `com.mitmora.rewrite`"
            ))
        }
    }
}

impl PluginId {
    /// Whether the id is in the namespace reserved for bundled plugins.
    pub fn is_reserved(&self) -> bool {
        in_namespace(&self.0, CORE_NAMESPACE)
    }

    /// Whether the id is in the namespace of plugins published by the Mitmora project.
    pub fn is_official(&self) -> bool {
        in_namespace(&self.0, OFFICIAL_NAMESPACE)
    }
}

/// The name of an extension point: a plugin id followed by a camelCase name, such as
/// `mitmora.flowHook` or `com.mitmora.graphql.schemaProvider`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ExtensionPointName(String);

string_newtype!(ExtensionPointName);

impl std::str::FromStr for ExtensionPointName {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        let valid = value.len() <= MAX_ID
            && value.rsplit_once('.').is_some_and(|(namespace, name)| {
                namespace.split('.').all(is_id_segment) && is_camel_case(name)
            });
        if valid {
            Ok(Self(value.to_owned()))
        } else {
            Err(format!(
                "invalid extension point name `{value}`: use the declaring plugin's id and a \
                 camelCase name, such as `com.mitmora.graphql.schemaProvider`"
            ))
        }
    }
}

impl ExtensionPointName {
    /// The id of the plugin that declares the point (`mitmora` for core points).
    pub fn namespace(&self) -> &str {
        self.0
            .rsplit_once('.')
            .map_or("", |(namespace, _)| namespace)
    }

    /// Whether this is one of the core `mitmora.*` points.
    pub fn is_core(&self) -> bool {
        self.namespace() == CORE_NAMESPACE
    }
}

/// An id that is unique within one plugin, for extensions, actions and action groups:
/// a letter followed by letters, digits, `.`, `_` or `-`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LocalId(String);

string_newtype!(LocalId);

impl std::str::FromStr for LocalId {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        let mut chars = value.chars();
        let valid = value.len() <= MAX_LOCAL_ID
            && chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if valid {
            Ok(Self(value.to_owned()))
        } else {
            Err(format!(
                "invalid id `{value}`: start with a letter and use letters, digits, `.`, `_` \
                 or `-` (at most {MAX_LOCAL_ID} characters)"
            ))
        }
    }
}

/// A file inside the plugin, relative to its root and written with `/`.
///
/// Absolute paths, drive letters, backslashes and `.`/`..` segments are rejected, so a
/// descriptor can never name a file outside its plugin, wherever the plugin is unpacked.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ResourcePath(String);

string_newtype!(ResourcePath);

impl std::str::FromStr for ResourcePath {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        let valid = !value.is_empty()
            && !value.contains(['\\', ':', '\0'])
            && value
                .split('/')
                .all(|segment| !matches!(segment, "" | "." | ".."));
        if valid {
            Ok(Self(value.to_owned()))
        } else {
            Err(format!(
                "invalid path `{value}`: use a relative path inside the plugin with `/` \
                 separators and no `.` or `..` segments"
            ))
        }
    }
}

impl ResourcePath {
    /// Whether the path has the given extension (without the dot), ignoring case.
    pub fn has_extension(&self, extension: &str) -> bool {
        self.0.rsplit_once('.').is_some_and(|(stem, found)| {
            !stem.ends_with('/') && found.eq_ignore_ascii_case(extension)
        })
    }

    /// Joins this relative resource path under a plugin root directory on disk.
    pub fn join_under(&self, root: &std::path::Path) -> std::path::PathBuf {
        let mut path = root.to_path_buf();
        for segment in self.0.split('/') {
            path.push(segment);
        }
        path
    }
}

/// Whether `id` is `namespace` or inside it (`namespace.…`).
fn in_namespace(id: &str, namespace: &str) -> bool {
    id.strip_prefix(namespace)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

fn is_id_segment(segment: &str) -> bool {
    let mut chars = segment.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn is_camel_case(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase()) && chars.all(|c| c.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_ids_are_lowercase_dotted_segments() {
        for valid in ["rewrite", "com.mitmora.rewrite", "my-org.2fa"] {
            assert!(valid.parse::<PluginId>().is_ok(), "{valid}");
        }
        for invalid in ["", "Com.mitmora", "a..b", ".a", "a.", "a_b", "-a", "a b"] {
            assert!(invalid.parse::<PluginId>().is_err(), "{invalid}");
        }
        let error = "Bad".parse::<PluginId>().unwrap_err();
        assert!(error.starts_with("invalid plugin id `Bad`"), "{error}");
    }

    #[test]
    fn the_mitmora_namespace_is_reserved() {
        let reserved = |id: &str| id.parse::<PluginId>().unwrap().is_reserved();
        assert!(reserved("mitmora") && reserved("mitmora.rules"));
        assert!(!reserved("mitmorax") && !reserved("com.mitmora"));
    }

    #[test]
    fn the_official_namespace_is_com_mitmora() {
        let official = |id: &str| id.parse::<PluginId>().unwrap().is_official();
        assert!(official("com.mitmora") && official("com.mitmora.theme.sunset"));
        assert!(!official("com.mitmorax.theme") && !official("mitmora.rules"));
        assert!(!official("io.github.someone.mitmora"));
    }

    #[test]
    fn extension_point_names_have_a_namespace_and_a_camel_case_name() {
        let name: ExtensionPointName = "com.mitmora.graphql.schemaProvider".parse().unwrap();
        assert_eq!(name.namespace(), "com.mitmora.graphql");
        assert!(!name.is_core());
        assert!(
            "mitmora.flowHook"
                .parse::<ExtensionPointName>()
                .unwrap()
                .is_core()
        );
        for invalid in [
            "flowHook",
            "mitmora.FlowHook",
            "mitmora.flow-hook",
            "Mitmora.flowHook",
        ] {
            assert!(invalid.parse::<ExtensionPointName>().is_err(), "{invalid}");
        }
    }

    #[test]
    fn local_ids_start_with_a_letter() {
        assert!("copy.asCurl_v2-x".parse::<LocalId>().is_ok());
        assert!("2fa".parse::<LocalId>().is_err() && "".parse::<LocalId>().is_err());
        assert!("a".repeat(65).parse::<LocalId>().is_err());
    }

    #[test]
    fn resource_paths_cannot_leave_the_plugin() {
        for valid in ["icon.svg", "dist/index.js", "rules/.hidden/x.json"] {
            assert!(valid.parse::<ResourcePath>().is_ok(), "{valid}");
        }
        for invalid in [
            "",
            "/etc/passwd",
            "../x",
            "a/../../x",
            "a//b",
            "./a",
            "a/",
            r"a\b",
            "C:x",
            "a\0",
        ] {
            assert!(invalid.parse::<ResourcePath>().is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn resource_paths_know_their_extension() {
        let path: ResourcePath = "dist/index.JS".parse().unwrap();
        assert!(path.has_extension("js") && !path.has_extension("ts"));
        assert!(
            !"dist/.js"
                .parse::<ResourcePath>()
                .unwrap()
                .has_extension("js")
        );
    }

    #[test]
    fn names_deserialize_through_validation() {
        let id: PluginId = serde_json::from_str(r#""com.mitmora""#).unwrap();
        assert_eq!(id.as_str(), "com.mitmora");
        let error = serde_json::from_str::<PluginId>(r#""Bad""#).unwrap_err();
        assert!(error.to_string().contains("invalid plugin id"));
    }
}
