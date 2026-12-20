//! Versioned desktop exchange. No plugin, system setting or referenced file is copied.

use std::{collections::HashSet, fmt};

use mitmora_model::RuleSource;
use mitmora_runtime::{GroupAction, NamedRule, RuleDefinition, RuleGroup, RuleOptions, Rules};
use serde::{Deserialize, Serialize};

use crate::i18n::I18n;

pub(crate) const MAX_RULE_FILE: usize = 4 * 1024 * 1024;
const VERSION: u32 = 1;

/// Validation error for rule group import or export files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TransferError {
    FileTooLarge,
    UnsupportedVersion(u32),
    Message(String),
}

impl TransferError {
    pub(crate) fn localize(&self, i18n: &I18n) -> String {
        match self {
            Self::FileTooLarge => i18n.t("groups-err-file-limit"),
            Self::UnsupportedVersion(version) => {
                i18n.t_with("groups-err-version", &[("version", i64::from(*version))])
            }
            Self::Message(msg) => msg.clone(),
        }
    }
}

impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FileTooLarge => f.write_str("Rule files are limited to 4 MiB"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported rule file version {v}"),
            Self::Message(msg) => f.write_str(msg),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u32,
    groups: Vec<RuleGroup>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Direction {
    Import,
    Export,
}

/// A detached selection, so cancelling the picker leaves the draft unchanged.
pub(crate) struct Transfer {
    pub direction: Direction,
    pub items: Vec<Selection>,
}

pub(crate) struct Selection {
    pub group: RuleGroup,
    pub checked: Vec<bool>,
}

impl Transfer {
    fn new(direction: Direction, groups: Vec<RuleGroup>) -> Self {
        let items = groups
            .into_iter()
            .filter(|g| !g.rules.is_empty())
            .map(|group| {
                let checked = vec![true; group.rules.len()];
                Selection { group, checked }
            })
            .collect();
        Self { direction, items }
    }

    pub(crate) fn export(groups: Vec<RuleGroup>) -> Self {
        Self::new(Direction::Export, groups)
    }

    pub(crate) fn import(bytes: &[u8]) -> Result<Self, TransferError> {
        if bytes.len() > MAX_RULE_FILE {
            return Err(TransferError::FileTooLarge);
        }
        let mut doc: Document =
            serde_json::from_slice(bytes).map_err(|err| TransferError::Message(err.to_string()))?;
        if doc.version != VERSION {
            return Err(TransferError::UnsupportedVersion(doc.version));
        }
        for group in &mut doc.groups {
            group.enabled = false;
        }
        // Only validate the structure, names and action types. Imported paths stay inert.
        let options = RuleOptions {
            groups: doc.groups,
            ..Default::default()
        };
        Rules::new(&options).map_err(|err| TransferError::Message(err.to_string()))?;
        Ok(Self::new(Direction::Import, options.groups))
    }

    pub(crate) fn from_settings(name: String, definitions: &[RuleDefinition]) -> Self {
        let rules = definitions
            .iter()
            .filter_map(|definition| {
                let RuleSource::Setting(index) = definition.key.source else {
                    return None;
                };
                let option = definition.key.option;
                Some(NamedRule {
                    name: format!("{option} #{}", index + 1),
                    enabled: definition.enabled,
                    action: GroupAction::Standard {
                        option: option.into(),
                        value: definition.text.to_string(),
                    },
                })
            })
            .collect();
        Self::new(
            Direction::Import,
            vec![RuleGroup {
                name,
                enabled: false,
                exclusive: false,
                rules,
            }],
        )
    }

    pub(crate) fn count(&self) -> usize {
        self.items
            .iter()
            .flat_map(|item| &item.checked)
            .filter(|&&checked| checked)
            .count()
    }

    fn selected(&self) -> Vec<RuleGroup> {
        self.items
            .iter()
            .filter_map(|item| {
                let rules: Vec<_> = item
                    .group
                    .rules
                    .iter()
                    .zip(&item.checked)
                    .filter(|(_, checked)| **checked)
                    .map(|(rule, _)| rule.clone())
                    .collect();
                (!rules.is_empty()).then(|| RuleGroup {
                    name: item.group.name.clone(),
                    enabled: item.group.enabled,
                    exclusive: item.group.exclusive,
                    rules,
                })
            })
            .collect()
    }

    pub(crate) fn serialize(&self) -> Result<String, TransferError> {
        let doc = Document {
            version: VERSION,
            groups: self.selected(),
        };
        let json = serde_json::to_string_pretty(&doc)
            .map_err(|err| TransferError::Message(err.to_string()))?;
        if json.len() > MAX_RULE_FILE {
            return Err(TransferError::FileTooLarge);
        }
        Ok(json)
    }

    pub(crate) fn append_to(&self, groups: &mut Vec<RuleGroup>) {
        let mut used: HashSet<String> = groups.iter().map(|g| g.name.trim().to_owned()).collect();
        for mut group in self.selected() {
            group.enabled = false;
            group.name = unique(&group.name, &mut used);
            groups.push(group);
        }
    }
}

pub(super) fn unique(name: &str, used: &mut HashSet<String>) -> String {
    let base = name.trim();
    let mut candidate = base.to_owned();
    let mut index = 1;
    while !used.insert(candidate.clone()) {
        index += 1;
        candidate = format!("{base} ({index})");
    }
    candidate
}
