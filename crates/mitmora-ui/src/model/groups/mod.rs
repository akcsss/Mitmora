//! Staged edits for desktop-owned groups. Only Apply publishes a new rule set.

pub(crate) mod transfer;

use std::sync::{Arc, Weak};

use mitmora_model::FlowId;
use mitmora_runtime::{
    FieldKind, FieldRule, GroupAction, MessageSide, NamedRule, RuleGroup, RulePreview, Runtime,
    ServiceError,
};
use tokio::sync::oneshot::{self, error::TryRecvError};

use super::{AppViewModel, worker};
use crate::i18n::I18n;
use transfer::{Transfer, unique};

type Work<T> = oneshot::Receiver<Result<T, ServiceError>>;

struct Preview {
    sample: FlowId,
    rule: NamedRule,
    pending: Option<Work<RulePreview>>,
    result: Option<Result<RulePreview, String>>,
}

#[derive(Default)]
pub(crate) struct RuleEditor {
    pub groups: Vec<RuleGroup>,
    pub group: usize,
    pub member: Option<usize>,
    pub collapsed: bool,
    pub sample: Option<FlowId>,
    pub transfer: Option<Transfer>,
    pub error: Option<String>,
    pub reveal: bool,
    pub token: Arc<()>,
    preview: Option<Preview>,
    apply: Option<Work<()>>,
}

pub(crate) fn new_field() -> GroupAction {
    GroupAction::Field(FieldRule {
        filter: "~all".into(),
        condition: None,
        side: MessageSide::Request,
        field: FieldKind::Header,
        name: String::new(),
        value: String::new(),
    })
}

impl RuleEditor {
    pub(crate) fn active(&self) -> Option<&NamedRule> {
        self.groups.get(self.group)?.rules.get(self.member?)
    }

    pub(crate) fn select(&mut self, group: usize, member: Option<usize>) {
        self.group = group;
        self.member = member;
        self.collapsed = false;
        self.error = None;
        self.preview = None;
        self.reveal = true;
    }

    pub(crate) fn add_group(&mut self, label: &str) {
        let mut names = self
            .groups
            .iter()
            .map(|g| g.name.trim().to_owned())
            .collect();
        let name = unique(label, &mut names);
        self.groups.push(RuleGroup {
            name,
            enabled: true,
            exclusive: false,
            rules: vec![],
        });
        self.select(self.groups.len() - 1, None);
    }

    pub(crate) fn add_rule(&mut self, label: &str) {
        let Some(group) = self.groups.get_mut(self.group) else {
            return;
        };
        let mut names = group
            .rules
            .iter()
            .map(|r| r.name.trim().to_owned())
            .collect();
        let name = unique(label, &mut names);
        let index = group.rules.len();
        group.rules.push(NamedRule {
            name,
            enabled: !group.exclusive || !group.rules.iter().any(|r| r.enabled),
            action: new_field(),
        });
        self.select(self.group, Some(index));
    }

    pub(crate) fn remove(&mut self) {
        if let Some(index) = self.member {
            let rules = &mut self.groups[self.group].rules;
            rules.remove(index);
            let next = rules.len().checked_sub(1).map(|i| i.min(index));
            self.select(self.group, next);
        } else {
            self.groups.remove(self.group);
            self.select(self.group.min(self.groups.len().saturating_sub(1)), None);
        }
    }

    pub(crate) fn move_to(&mut self, index: usize) {
        if let Some(current) = self.member {
            let rules = &mut self.groups[self.group].rules;
            let rule = rules.remove(current);
            rules.insert(index, rule);
            self.select(self.group, Some(index));
        } else {
            let group = self.groups.remove(self.group);
            self.groups.insert(index, group);
            self.select(index, None);
        }
    }

    pub(crate) fn append(&mut self, incoming: &Transfer) {
        let first = self.groups.len();
        incoming.append_to(&mut self.groups);
        if self.groups.len() > first {
            self.select(first, None);
        }
    }

    pub(crate) fn preview(&mut self, runtime: &Arc<Runtime>) {
        let (Some(sample), Some(rule)) = (self.sample, self.active().cloned()) else {
            return;
        };
        let runtime = Arc::clone(runtime);
        let draft = rule.clone();
        let pending = worker::run_async(async move { runtime.preview_rule(sample, draft).await });
        self.preview = Some(Preview {
            sample,
            rule,
            pending: Some(pending),
            result: None,
        });
    }

    pub(crate) fn result(&self) -> Option<&Result<RulePreview, String>> {
        let preview = self.preview.as_ref()?;
        if self.sample != Some(preview.sample) || self.active() != Some(&preview.rule) {
            return None;
        }
        preview.result.as_ref()
    }

    pub(crate) fn busy(&self) -> bool {
        self.applying() || self.preview.as_ref().is_some_and(|p| p.pending.is_some())
    }

    pub(crate) fn applying(&self) -> bool {
        self.apply.is_some()
    }

    pub(crate) fn apply(&mut self, runtime: &Arc<Runtime>) {
        let runtime = Arc::clone(runtime);
        let groups = self.groups.clone();
        self.error = None;
        self.apply = Some(worker::run(move || runtime.set_rule_groups(groups)));
    }

    /// Returns true only after a successful publication.
    fn poll(&mut self, i18n: &I18n) -> bool {
        if let Some(preview) = &mut self.preview
            && let Some(result) = receive(&mut preview.pending, i18n)
        {
            preview.result = Some(result);
        }
        match receive(&mut self.apply, i18n) {
            Some(Ok(())) => return true,
            Some(Err(error)) => self.error = Some(error),
            None => {}
        }
        false
    }
}

fn receive<T>(work: &mut Option<Work<T>>, i18n: &I18n) -> Option<Result<T, String>> {
    let result = match work.as_mut()?.try_recv() {
        Err(TryRecvError::Empty) => return None,
        Err(TryRecvError::Closed) => Err(i18n.t("worker-stopped")),
        Ok(result) => result.map_err(|e| e.message),
    };
    *work = None;
    Some(result)
}

impl AppViewModel {
    pub(crate) fn sample_row(&self, id: FlowId) -> Option<&super::FlowRow> {
        self.row_index_by_id
            .get(&id)
            .map(|&i| &self.rows[i])
            .filter(|row| row.is_http)
    }

    /// Start a new edit from the live rules and the selected HTTP flow.
    pub fn open_rule_groups(&mut self) {
        let groups = self.runtime().rule_groups();
        let sample = self
            .selected_flow
            .filter(|id| self.sample_row(*id).is_some())
            .or_else(|| {
                self.rows
                    .iter()
                    .rev()
                    .find(|row| row.is_http)
                    .map(|row| row.id)
            });
        self.group_editor = Some(RuleEditor {
            groups,
            sample,
            ..Default::default()
        });
    }

    pub(crate) fn load_rule_file(&mut self, token: Weak<()>, bytes: &[u8]) -> Result<(), String> {
        let Some(editor) = self
            .group_editor
            .as_mut()
            .filter(|e| token.ptr_eq(&Arc::downgrade(&e.token)))
        else {
            return Err(self.i18n.t("edit-stale-file"));
        };
        editor.transfer = Some(Transfer::import(bytes).map_err(|err| err.localize(&self.i18n))?);
        editor.error = None;
        Ok(())
    }

    pub(crate) fn poll_rule_editor(&mut self) -> bool {
        let i18n = &self.i18n;
        if self
            .group_editor
            .as_mut()
            .is_some_and(|editor| editor.poll(i18n))
        {
            self.group_editor = None;
            self.refresh_rules();
        }
        self.group_editor.as_ref().is_some_and(RuleEditor::busy)
    }
}

#[cfg(test)]
mod tests;
