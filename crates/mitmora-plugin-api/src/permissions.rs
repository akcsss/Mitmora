//! What a script plugin may do (FR-PLUG-008). Users see this list before installing.
//!
//! Everything is denied by default. A script has no file system, process or socket access in
//! any case; these permissions only unlock parts of the plugin API.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The permissions a plugin asks for.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Permissions {
    /// Access to flows.
    #[serde(default)]
    pub flows: FlowAccess,
    /// A private key-value store.
    #[serde(default)]
    pub storage: bool,
    /// Hosts the plugin may send HTTP requests to.
    #[serde(default)]
    pub fetch: Vec<HostPattern>,
    /// Whether the user may grant additional outbound hosts in Mitmora settings.
    #[serde(default)]
    pub fetch_user_hosts: bool,
    /// Writing to the clipboard.
    #[serde(default)]
    pub clipboard: bool,
    /// Showing notifications.
    #[serde(default)]
    pub notifications: bool,
}

impl Permissions {
    /// Whether nothing is asked for.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether `fetch` may reach `host`.
    pub fn may_fetch(&self, host: &str) -> bool {
        self.fetch.iter().any(|pattern| pattern.matches(host))
    }

    /// Returns every permission that `self` asks for beyond `previous`.
    ///
    /// Used when upgrading an installed plugin so the user can review privilege escalation
    /// explicitly before accepting the update.
    pub fn added_over(&self, previous: &Self) -> Vec<PermissionDelta> {
        let mut deltas = Vec::new();
        if self.flows > previous.flows {
            deltas.push(PermissionDelta::Flows {
                from: previous.flows,
                to: self.flows,
            });
        }
        if self.storage && !previous.storage {
            deltas.push(PermissionDelta::Storage);
        }
        let mut added_hosts: Vec<&HostPattern> = Vec::new();
        for host in &self.fetch {
            if !previous.fetch.iter().any(|old| old.covers(host))
                && !added_hosts.iter().any(|seen| seen.covers(host))
            {
                added_hosts.push(host);
                deltas.push(PermissionDelta::FetchHost(host.clone()));
            }
        }
        if self.fetch_user_hosts && !previous.fetch_user_hosts {
            deltas.push(PermissionDelta::FetchUserHosts);
        }
        if self.clipboard && !previous.clipboard {
            deltas.push(PermissionDelta::Clipboard);
        }
        if self.notifications && !previous.notifications {
            deltas.push(PermissionDelta::Notifications);
        }
        deltas
    }
}

/// One permission increase between an installed plugin version and an incoming upgrade.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum PermissionDelta {
    /// Flow access expanded to a higher level.
    Flows {
        /// Previous access level.
        from: FlowAccess,
        /// Newly requested access level.
        to: FlowAccess,
    },
    /// Private key-value storage was added.
    Storage,
    /// A new outbound fetch host pattern was added.
    FetchHost(HostPattern),
    /// Dynamic user-configured outbound hosts were requested.
    FetchUserHosts,
    /// Clipboard write access was added.
    Clipboard,
    /// Desktop notification access was added.
    Notifications,
}

/// How much of a flow a plugin may see and change.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FlowAccess {
    /// No access.
    #[default]
    None,
    /// Read flows.
    Read,
    /// Read flows and write metadata (`mark` and `comment`) without altering traffic.
    Annotate,
    /// Read and modify flows, answer requests, kill connections, replay traffic.
    Write,
}

/// A host name such as `api.mitmora.com`, or `*.mitmora.com` for every subdomain (but not
/// `mitmora.com` itself). Matched case-insensitively.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HostPattern {
    /// Lowercase host, without the `*.` of a wildcard.
    host: String,
    wildcard: bool,
}

impl HostPattern {
    /// Whether `host` is covered by the pattern.
    pub fn matches(&self, host: &str) -> bool {
        let host = host.strip_suffix('.').unwrap_or(host);
        if !self.wildcard {
            return host.eq_ignore_ascii_case(&self.host);
        }
        // At least one label, then a dot, then the pattern's host.
        match host.len().checked_sub(self.host.len()) {
            Some(split) if split >= 2 => {
                host.as_bytes().get(split - 1) == Some(&b'.')
                    && host
                        .get(split..)
                        .is_some_and(|suffix| suffix.eq_ignore_ascii_case(&self.host))
            }
            _ => false,
        }
    }

    /// Whether every host matched by `other` is already matched by `self`.
    pub fn covers(&self, other: &Self) -> bool {
        if !self.wildcard {
            return !other.wildcard && self.host == other.host;
        }
        (other.wildcard && self.host == other.host) || self.matches(&other.host)
    }
}

impl std::str::FromStr for HostPattern {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        let (wildcard, host) = match value.strip_prefix("*.") {
            Some(host) => (true, host),
            None => (false, value),
        };
        let valid = host.len() <= 253 && !host.is_empty() && host.split('.').all(is_label);
        // A bare `*.com` would open a whole top-level domain.
        if valid && (!wildcard || host.contains('.')) {
            Ok(Self {
                host: host.to_ascii_lowercase(),
                wildcard,
            })
        } else {
            Err(format!(
                "invalid host `{value}`: use a host name such as `api.mitmora.com`, or \
                 `*.mitmora.com` for its subdomains"
            ))
        }
    }
}

impl TryFrom<String> for HostPattern {
    type Error = String;

    fn try_from(value: String) -> Result<Self, String> {
        value.parse()
    }
}

impl From<HostPattern> for String {
    fn from(pattern: HostPattern) -> String {
        pattern.to_string()
    }
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.wildcard {
            f.write_str("*.")?;
        }
        f.write_str(&self.host)
    }
}

/// A DNS label: letters, digits and inner hyphens, at most 63 bytes.
fn is_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(text: &str) -> HostPattern {
        text.parse().unwrap()
    }

    #[test]
    fn exact_hosts_match_only_themselves() {
        let api = pattern("API.mitmora.com");
        assert!(api.matches("api.mitmora.com") && api.matches("Api.Mitmora.Com."));
        assert!(!api.matches("x.api.mitmora.com") && !api.matches("mitmora.com"));
    }

    #[test]
    fn wildcards_match_subdomains_only() {
        let any = pattern("*.mitmora.com");
        assert!(any.matches("a.mitmora.com") && any.matches("a.b.mitmora.com"));
        assert!(!any.matches("mitmora.com") && !any.matches("badmitmora.com"));
        assert!(!any.matches(".mitmora.com") && any.matches("ä.mitmora.com"));
    }

    #[test]
    fn patterns_must_be_host_names() {
        for invalid in [
            "",
            "*",
            "*.com",
            "a..b",
            "-a.com",
            "a_b.com",
            "http://a.com",
            "a.com/x",
        ] {
            assert!(invalid.parse::<HostPattern>().is_err(), "{invalid}");
        }
        assert_eq!(pattern("*.Mitmora.com").to_string(), "*.mitmora.com");
    }

    #[test]
    fn everything_is_denied_by_default() {
        let none: Permissions = serde_json::from_str("{}").unwrap();
        assert!(none.is_empty() && !none.may_fetch("mitmora.com"));
        let some: Permissions =
            serde_json::from_str(r#"{"flows": "write", "fetch": ["*.mitmora.com"]}"#).unwrap();
        assert_eq!(some.flows, FlowAccess::Write);
        assert!(some.may_fetch("api.mitmora.com"));
        assert!(serde_json::from_str::<Permissions>(r#"{"files": true}"#).is_err());
    }

    #[test]
    fn flow_access_is_monotonically_ordered() {
        assert!(FlowAccess::None < FlowAccess::Read);
        assert!(FlowAccess::Read < FlowAccess::Annotate);
        assert!(FlowAccess::Annotate < FlowAccess::Write);
        let parsed: Permissions =
            serde_json::from_str(r#"{"flows": "annotate", "fetchUserHosts": true}"#).unwrap();
        assert_eq!(parsed.flows, FlowAccess::Annotate);
        assert!(parsed.fetch_user_hosts);
    }

    #[test]
    fn added_over_detects_only_privilege_increases() {
        let old = Permissions {
            flows: FlowAccess::Read,
            storage: false,
            fetch: vec![pattern("*.mitmora.com")],
            fetch_user_hosts: false,
            clipboard: true,
            notifications: false,
        };
        let narrowed = Permissions {
            flows: FlowAccess::Read,
            storage: false,
            fetch: vec![pattern("api.mitmora.com"), pattern("*.dev.mitmora.com")],
            fetch_user_hosts: false,
            clipboard: false,
            notifications: false,
        };
        assert!(narrowed.added_over(&old).is_empty());

        let expanded = Permissions {
            flows: FlowAccess::Annotate,
            storage: true,
            fetch: vec![pattern("api.mitmora.com"), pattern("hooks.example.com")],
            fetch_user_hosts: true,
            clipboard: true,
            notifications: true,
        };
        assert_eq!(
            expanded.added_over(&old),
            vec![
                PermissionDelta::Flows {
                    from: FlowAccess::Read,
                    to: FlowAccess::Annotate,
                },
                PermissionDelta::Storage,
                PermissionDelta::FetchHost(pattern("hooks.example.com")),
                PermissionDelta::FetchUserHosts,
                PermissionDelta::Notifications,
            ]
        );
    }
}
