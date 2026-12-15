//! Rules plugins provide (`mitmora.rule`, FR-PLUG-012): a rule pack is a resource plugin made
//! of such rules and the files they answer with.
//!
//! ```json
//! "mitmora.rule": [
//!   { "id": "mock-user", "type": "mapLocal", "match": "~d api.mitmora.com",
//!     "url": "/user$", "file": "responses/user.json" },
//!   { "id": "staging", "type": "mapRemote",
//!     "url": "^https://api\\.mitmora\\.com/", "replacement": "https://staging.mitmora.com/" },
//!   { "id": "debug", "type": "modifyHeaders", "name": "X-Debug", "value": "1" },
//!   { "id": "no-ads", "type": "block", "match": "~d ads.mitmora.com", "status": 404 }
//! ]
//! ```
//!
//! The fields mean what the mitmproxy options of the same rule mean (see the rules engine in
//! `mitmora-addons`), except that values are plain JSON strings (no backslash escapes) and
//! files are paths inside the plugin. A missing `match` selects every flow.

use serde::Deserialize;

use crate::id::{LocalId, ResourcePath};

/// One rule of a plugin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleDecl {
    /// Identifies the rule within its plugin (to enable, disable or order it).
    pub id: LocalId,
    /// A mitmproxy filter expression; `None` selects every flow.
    pub filter: Option<String>,
    /// What the rule does.
    pub action: RuleAction,
}

impl RuleDecl {
    /// The extension point.
    pub const POINT: &'static str = "mitmora.rule";
}

/// What a rule does, selected by its `type`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[non_exhaustive]
pub enum RuleAction {
    /// Answer requests whose URL matches `url` (a regular expression) from `file`, a file or
    /// a directory of the plugin.
    MapLocal {
        /// Regular expression searched in the URL.
        url: String,
        /// The file, or the directory the rest of the URL is looked up in.
        file: ResourcePath,
    },
    /// Send requests to another URL: `url` (a regular expression) is replaced by
    /// `replacement` (which may refer to groups as `\1` or `\g<name>`).
    MapRemote {
        /// Regular expression replaced in the URL.
        url: String,
        /// The replacement template.
        replacement: String,
    },
    /// Replace the header `name` with `value` or the contents of `file`; with neither, remove
    /// it.
    ModifyHeaders {
        /// The header name.
        name: String,
        /// The new value.
        #[serde(default)]
        value: Option<String>,
        /// A plugin file holding the new value.
        #[serde(default)]
        file: Option<ResourcePath>,
    },
    /// Replace every match of `pattern` (a regular expression where `.` matches newlines) in
    /// the body with `replacement` or the contents of `file`; with neither, delete matches.
    ModifyBody {
        /// The regular expression.
        pattern: String,
        /// The replacement, inserted as written.
        #[serde(default)]
        replacement: Option<String>,
        /// A plugin file holding the replacement.
        #[serde(default)]
        file: Option<ResourcePath>,
    },
    /// Answer with an empty response of `status`; 444 closes the connection instead.
    Block {
        /// The status code.
        status: u16,
    },
}
