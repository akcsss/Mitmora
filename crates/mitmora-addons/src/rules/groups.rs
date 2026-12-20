//! Named rules share the engine's parsers, stage order and trace identities.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use super::{
    Error, FieldRule, Guarded, NetworkRule, RuleMeta, RuleOptions, Rules, StandardOption,
    field::CompiledField, network::CompiledNetwork,
};

/// A portable user-defined rule group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleGroup {
    /// Unique name in the profile.
    pub name: String,
    /// A disabled group retains all member choices.
    pub enabled: bool,
    /// If set, at most one member can be enabled.
    pub exclusive: bool,
    /// Execution order within each stage and action type.
    pub rules: Vec<NamedRule>,
}

/// A user-owned entry, independent of installed plugins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedRule {
    /// Unique name within its group.
    pub name: String,
    /// Individual switch, also used in single-selection groups.
    pub enabled: bool,
    /// The configured action, never an executable script.
    pub action: GroupAction,
}

/// Actions supported by the portable desktop format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GroupAction {
    /// Structured field update with an optional JSON condition.
    Field(FieldRule),
    /// Per-interface network effect.
    Network(NetworkRule),
    /// One existing mitmproxy-compatible rule option line.
    Standard {
        /// One of the built-in rule options.
        option: String,
        /// Literal option syntax as entered in settings.
        value: String,
    },
}

impl RuleGroup {
    /// Enable or disable a member, respecting the group's single-selection mode.
    pub fn set_enabled(&mut self, index: usize, enabled: bool) {
        if index >= self.rules.len() {
            return;
        }
        if self.exclusive && enabled {
            for item in &mut self.rules {
                item.enabled = false;
            }
        }
        self.rules[index].enabled = enabled;
    }

    /// Switch mode and keep the first active member if several were enabled.
    pub fn set_exclusive(&mut self, exclusive: bool) {
        self.exclusive = exclusive;
        if exclusive && let Some(i) = self.rules.iter().position(|r| r.enabled) {
            self.set_enabled(i, true);
        }
    }
}

impl GroupAction {
    /// Inspect references without opening or probing an imported file.
    pub fn uses_file(&self) -> Result<bool, Error> {
        match self {
            Self::Standard { option, value } => {
                RuleOptions::references_local_file(option, &[value])
            }
            _ => Ok(false),
        }
    }

    fn option(&self) -> Result<&'static str, Error> {
        match self {
            Self::Field(_) => Ok("field"),
            Self::Network(_) => Ok("network"),
            Self::Standard { option, .. } => StandardOption::from_name(option)
                .map(StandardOption::as_str)
                .ok_or_else(|| Error::UnknownOption(option.clone())),
        }
    }
}

impl Rules {
    pub(super) fn add_groups(&mut self, groups: &[RuleGroup]) -> Result<(), Error> {
        let mut seen = HashSet::new();
        for group in groups {
            let invalid = |reason: &str| Error::InvalidRule {
                name: group.name.clone(),
                reason: reason.into(),
            };
            if group.name.trim().is_empty() || !seen.insert(group.name.trim()) {
                return Err(invalid("a nonempty, unique group name is required"));
            }
            if group.exclusive && group.rules.iter().filter(|r| r.enabled).count() > 1 {
                return Err(invalid("only one rule may be active in this group"));
            }
            let mut names = HashSet::new();
            for item in &group.rules {
                if item.name.trim().is_empty() || !names.insert(item.name.trim()) {
                    return Err(invalid("each rule needs a unique name within the group"));
                }
                let option = item.action.option()?;
                let text = match &item.action {
                    GroupAction::Standard { value, .. } => value.clone(),
                    action => serde_json::to_string(action).map_err(|e| invalid(&e.to_string()))?,
                };
                let meta = RuleMeta::grouped(option, &group.name, &item.name, text);
                if !group.enabled || !item.enabled {
                    // Archived groups must be portable even when referenced paths are absent.
                    let mut snapshot = meta.snapshot();
                    snapshot.enabled = false;
                    self.disabled.push(snapshot);
                    continue;
                }
                self.add_member(&item.action, meta)
                    .map_err(|reason| Error::InvalidRule {
                        name: format!("{} / {}", group.name, item.name),
                        reason,
                    })?;
            }
        }
        Ok(())
    }

    fn add_member(&mut self, action: &GroupAction, meta: RuleMeta) -> Result<(), String> {
        match action {
            GroupAction::Field(rule) => self.fields.push(Guarded {
                rule: CompiledField::new(rule)?,
                meta,
            }),
            GroupAction::Network(rule) => self.network.push(Guarded {
                rule: CompiledNetwork::new(rule)?,
                meta,
            }),
            GroupAction::Standard { option, value } => {
                let option = StandardOption::from_name(option)
                    .ok_or_else(|| "unknown rule option".to_owned())?;
                self.add_standard(option, value, meta)?;
            }
        }
        Ok(())
    }
}
