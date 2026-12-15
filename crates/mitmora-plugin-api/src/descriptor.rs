//! The plugin descriptor, `plugin.json` (FR-PLUG-001).
//!
//! [`Descriptor::parse`] reads and validates a descriptor in one step. A [`Descriptor`] can
//! only be obtained that way, so code holding one can rely on its invariants (unique ids,
//! known core points, dependencies for every foreign point it extends, …).
//!
//! ```json
//! {
//!   "id": "com.mitmora.rewrite",
//!   "name": "Rewrite API responses",
//!   "version": "1.2.0",
//!   "author": "Jane Doe",
//!   "compatibility": { "apiVersion": "^1" },
//!   "main": "dist/index.js",
//!   "permissions": { "flows": "write" },
//!   "extensions": {
//!     "mitmora.flowHook": [
//!       { "id": "fake", "hooks": ["response"], "match": "~d api.mitmora.com" }
//!     ]
//!   }
//! }
//! ```

use std::collections::BTreeMap;

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};

use crate::action::{Action, ActionGroup};
use crate::error::Error;
use crate::extension::{ExtensionPointDecl, FlowHook, RawExtension};
use crate::id::{ExtensionPointName, PluginId, ResourcePath};
use crate::permissions::Permissions;
use crate::resources::{KeymapDecl, LocaleDecl, ThemeDecl};
use crate::rule::RuleDecl;
use crate::validate;

/// The plugin API version this build implements. Descriptors state the range they support.
pub const API_VERSION: Version = Version::new(1, 1, 0);

/// Where a plugin comes from; it decides what the plugin may be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// Compiled into Mitmora: implemented in Rust, may use the `mitmora` namespace.
    Bundled,
    /// Installed by the user: a script or resource plugin.
    External,
}

/// How a plugin is implemented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PluginKind {
    /// Rust code compiled into Mitmora.
    Bundled,
    /// JavaScript run in the plugin sandbox.
    Script,
    /// Only a descriptor and data files: language packs, themes, keymaps, rule packs.
    Resource,
}

/// Who made the plugin: a name, or an object with contact details.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Author {
    /// Just a name.
    Name(String),
    /// A name with contact details.
    Details {
        /// The name.
        name: String,
        /// A web page.
        #[serde(default)]
        url: Option<String>,
        /// An e-mail address.
        #[serde(default)]
        email: Option<String>,
    },
}

/// Which plugin API versions the plugin works with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Compatibility {
    /// A semver range such as `^1` or `>=1.2, <3`.
    pub api_version: VersionReq,
}

/// Another plugin this one needs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Dependency {
    /// The plugin.
    pub id: PluginId,
    /// The versions that work; any version by default.
    #[serde(default = "any_version")]
    pub version: VersionReq,
    /// When set, the plugin loads without it and only the extensions that need it stay off.
    #[serde(default)]
    pub optional: bool,
}

fn any_version() -> VersionReq {
    VersionReq::STAR
}

/// `plugin.json` as written, before validation.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Raw {
    pub(crate) id: PluginId,
    pub(crate) name: String,
    pub(crate) version: Version,
    #[serde(default)]
    pub(crate) author: Option<Author>,
    #[serde(default)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) icon: Option<ResourcePath>,
    pub(crate) compatibility: Compatibility,
    #[serde(default)]
    pub(crate) depends: Vec<Dependency>,
    #[serde(default)]
    pub(crate) extension_points: Vec<ExtensionPointDecl>,
    #[serde(default)]
    pub(crate) extensions: BTreeMap<ExtensionPointName, Vec<RawExtension>>,
    #[serde(default)]
    pub(crate) actions: Vec<Action>,
    #[serde(default)]
    pub(crate) action_groups: Vec<ActionGroup>,
    #[serde(default)]
    pub(crate) permissions: Permissions,
    #[serde(default)]
    pub(crate) main: Option<ResourcePath>,
}

/// A validated plugin descriptor.
#[derive(Clone, Debug)]
pub struct Descriptor {
    raw: Raw,
    kind: PluginKind,
    flow_hooks: Vec<FlowHook>,
    rules: Vec<RuleDecl>,
    locales: Vec<LocaleDecl>,
    themes: Vec<ThemeDecl>,
    keymaps: Vec<KeymapDecl>,
}

impl Descriptor {
    /// Parses and validates `plugin.json`.
    ///
    /// Errors name the line and column of a malformed value, or list every problem found
    /// with its location (such as `extensions."mitmora.flowHook"[0].hooks`).
    pub fn parse(json: &str, origin: Origin) -> Result<Self, Error> {
        let raw: Raw = serde_json::from_str(json).map_err(Error::syntax)?;
        let kind = match (origin, &raw.main) {
            (Origin::Bundled, _) => PluginKind::Bundled,
            (Origin::External, Some(_)) => PluginKind::Script,
            (Origin::External, None) => PluginKind::Resource,
        };
        let typed = validate::descriptor(&raw, origin, kind)?;
        Ok(Self {
            raw,
            kind,
            flow_hooks: typed.flow_hooks,
            rules: typed.rules,
            locales: typed.locales,
            themes: typed.themes,
            keymaps: typed.keymaps,
        })
    }

    /// Fails unless the plugin supports `api` (normally [`API_VERSION`]).
    pub fn check_compatibility(&self, api: &Version) -> Result<(), Error> {
        let required = &self.raw.compatibility.api_version;
        if required.matches(api) {
            return Ok(());
        }
        Err(Error::Incompatible {
            plugin: self.raw.id.clone(),
            required: required.clone(),
            api: api.clone(),
        })
    }

    /// The plugin id.
    pub fn id(&self) -> &PluginId {
        &self.raw.id
    }

    /// The display name.
    pub fn name(&self) -> &str {
        &self.raw.name
    }

    /// The plugin version.
    pub fn version(&self) -> &Version {
        &self.raw.version
    }

    /// Who made it.
    pub fn author(&self) -> Option<&Author> {
        self.raw.author.as_ref()
    }

    /// What it does.
    pub fn description(&self) -> Option<&str> {
        self.raw.description.as_deref()
    }

    /// Its icon.
    pub fn icon(&self) -> Option<&ResourcePath> {
        self.raw.icon.as_ref()
    }

    /// How it is implemented.
    pub fn kind(&self) -> PluginKind {
        self.kind
    }

    /// The supported plugin API versions.
    pub fn compatibility(&self) -> &Compatibility {
        &self.raw.compatibility
    }

    /// The plugins it needs.
    pub fn depends(&self) -> &[Dependency] {
        &self.raw.depends
    }

    /// The extension points it declares.
    pub fn extension_points(&self) -> &[ExtensionPointDecl] {
        &self.raw.extension_points
    }

    /// Its `mitmora.flowHook` extensions.
    pub fn flow_hooks(&self) -> &[FlowHook] {
        &self.flow_hooks
    }

    /// The `mitmora.rule` extensions, typed.
    pub fn rules(&self) -> &[RuleDecl] {
        &self.rules
    }

    /// The `mitmora.locale` extensions, typed.
    pub fn locales(&self) -> &[LocaleDecl] {
        &self.locales
    }

    /// The `mitmora.theme` extensions, typed.
    pub fn themes(&self) -> &[ThemeDecl] {
        &self.themes
    }

    /// The `mitmora.keymap` extensions, typed.
    pub fn keymaps(&self) -> &[KeymapDecl] {
        &self.keymaps
    }

    /// Its extensions as written, by point, including the typed ones.
    pub fn extensions(&self) -> &BTreeMap<ExtensionPointName, Vec<RawExtension>> {
        &self.raw.extensions
    }

    /// Its actions.
    pub fn actions(&self) -> &[Action] {
        &self.raw.actions
    }

    /// Its action groups.
    pub fn action_groups(&self) -> &[ActionGroup] {
        &self.raw.action_groups
    }

    /// What it may do (script plugins only).
    pub fn permissions(&self) -> &Permissions {
        &self.raw.permissions
    }

    /// The script entry point (script plugins only).
    pub fn main(&self) -> Option<&ResourcePath> {
        self.raw.main.as_ref()
    }
}
