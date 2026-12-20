//! Navigation from a recorded decision to the current compiled rule set.

use std::collections::HashMap;
use std::sync::Arc;

use mitmora_model::{RuleKey, RuleSource};
use mitmora_runtime::{OptionService, RuleDefinition, Runtime};

use super::{ActivePage, AppViewModel, SettingsCategory};

/// Snapshot in definition order. Historical decisions resolve by identity, not by line alone.
#[derive(Default)]
pub struct RuleCatalog {
    definitions: Vec<RuleDefinition>,
    positions: HashMap<Arc<RuleKey>, usize>,
    focus: Option<Arc<RuleKey>>,
    pub(crate) reveal: bool,
}

impl RuleCatalog {
    pub(super) fn new(runtime: &Runtime) -> Self {
        let definitions = runtime.rule_definitions();
        let positions = definitions
            .iter()
            .enumerate()
            .map(|(index, rule)| (Arc::clone(&rule.key), index))
            .collect();
        Self {
            definitions,
            positions,
            ..Self::default()
        }
    }

    /// All settings and rule-pack entries known to the engine.
    pub fn definitions(&self) -> &[RuleDefinition] {
        &self.definitions
    }

    /// Looks up a decision if the same definition is still installed.
    pub fn find(&self, key: &RuleKey) -> Option<&RuleDefinition> {
        self.positions
            .get(key)
            .and_then(|&i| self.definitions.get(i))
    }

    /// The row selected in the rule settings.
    pub fn focused(&self) -> Option<&RuleKey> {
        self.focus.as_deref()
    }

    pub(crate) fn clear_focus(&mut self) {
        self.focus = None;
        self.reveal = false;
    }

    /// Matches individual definitions and qualified plugin names within one option.
    pub fn matching<'a>(
        &'a self,
        option: &'a str,
        query: &'a str,
    ) -> impl Iterator<Item = &'a RuleDefinition> {
        self.definitions.iter().filter(move |item| {
            !matches!(item.key.source, RuleSource::Group { .. }) &&
                item.key.option == option && (query.is_empty()
                || item.text.to_lowercase().contains(query)
                || matches!(&item.key.source, RuleSource::Plugin(name) if name.to_lowercase().contains(query)))
        })
    }
}

impl AppViewModel {
    pub(super) fn refresh_rules(&mut self) {
        let mut rules = RuleCatalog::new(self.runtime());
        if let Some(key) = self.rules.focus.take()
            && rules.find(&key).is_some()
        {
            rules.focus = Some(key);
            rules.reveal = self.rules.reveal;
        }
        self.rules = rules;
    }

    pub(super) fn refresh_options(&mut self) {
        self.options = self.runtime().list_options();
        self.refresh_rules();
    }

    /// Opens the exact compiled definition, refusing a stale link after a live edit.
    pub fn open_rule(&mut self, key: &RuleKey) {
        self.refresh_rules();
        let Some(definition) = self.rules.find(key) else {
            self.notify_error(self.i18n.t("rule-changed"));
            return;
        };
        if let RuleSource::Group { group, rule } = &key.source {
            self.open_rule_groups();
            if let Some(editor) = &mut self.group_editor
                && let Some(index) = editor.groups.iter().position(|item| item.name == **group)
            {
                let member = editor.groups[index]
                    .rules
                    .iter()
                    .position(|item| item.name == **rule);
                editor.select(index, member);
            }
            return;
        }
        self.rules.focus = Some(Arc::clone(&definition.key));
        self.rules.reveal = true;
        self.settings_search.clear();
        self.set_settings_category(SettingsCategory::Rules);
        self.set_active_page(ActivePage::Settings);
    }
}
