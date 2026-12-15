//! Errors reading descriptors, written for the people who make plugins.

use std::fmt;

use semver::{Version, VersionReq};

use crate::id::PluginId;

/// Why a descriptor cannot be used.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// The JSON is malformed, or a value has the wrong type or format.
    #[error("plugin.json line {line}, column {column}: {message}")]
    Syntax {
        /// 1-based line.
        line: usize,
        /// 1-based column.
        column: usize,
        /// What is wrong.
        message: String,
    },
    /// The descriptor is well-formed but breaks the rules; every problem is listed.
    #[error("plugin.json is invalid:{}", Lines(.0))]
    Invalid(Vec<Issue>),
    /// The plugin does not support this plugin API version.
    #[error("{plugin} needs plugin API {required}, but this Mitmora provides {api}")]
    Incompatible {
        /// The plugin.
        plugin: PluginId,
        /// The API versions it supports.
        required: VersionReq,
        /// The API version of this build.
        api: Version,
    },
}

impl Error {
    pub(crate) fn syntax(error: serde_json::Error) -> Self {
        // serde_json appends " at line L column C"; the location is reported separately.
        let message = error.to_string();
        let message = match message.rfind(" at line ") {
            Some(end) => message[..end].to_owned(),
            None => message,
        };
        Self::Syntax {
            line: error.line(),
            column: error.column(),
            message,
        }
    }
}

/// One problem in a descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issue {
    /// Where, as a path into the JSON (`actions[2].groups[0]`).
    pub path: String,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for Issue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

/// Issues as an indented list.
struct Lines<'a>(&'a [Issue]);

impl fmt::Display for Lines<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0
            .iter()
            .try_for_each(|issue| write!(f, "\n  - {issue}"))
    }
}
