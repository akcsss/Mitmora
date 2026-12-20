//! Group lifecycle at the boundary of desktop preferences and the bundled rules plugin.

use mitmora_model::{Flow, FlowId, NetworkEffects, RuleTrace};
use mitmora_plugins::BusEvent;
use mitmora_proxy::Addon;

use crate::{FlowDiff, NamedRule, RuleGroup, RuleOptions, Rules, Runtime, ServiceError};

/// A simulated run of a single rule. No request or timer is started.
#[derive(Debug)]
pub struct RulePreview {
    /// Actual changes to the recorded request and response.
    pub diff: FlowDiff,
    /// The same stages and decisions shown by live captures.
    pub trace: RuleTrace,
    /// Network behavior that would be applied.
    pub network: NetworkEffects,
}

pub(crate) fn restored(groups: Vec<RuleGroup>) -> Vec<RuleGroup> {
    use std::collections::HashSet;

    let mut accepted: Vec<RuleGroup> = Vec::with_capacity(groups.len());
    let mut seen_names: HashSet<String> = HashSet::new();

    for mut group in groups {
        let mut trimmed = group.name.trim().to_owned();
        if trimmed.is_empty() {
            trimmed = "Group".to_owned();
            group.enabled = false;
        }
        if !seen_names.insert(trimmed.clone()) {
            let mut n = 2usize;
            let unique = loop {
                let candidate = format!("{trimmed} ({n})");
                if seen_names.insert(candidate.clone()) {
                    break candidate;
                }
                n += 1;
            };
            tracing::warn!(
                original = %group.name,
                renamed = %unique,
                "disabled duplicate saved rule group"
            );
            group.name = unique;
            group.enabled = false;
        } else {
            group.name = trimmed;
        }

        // Deduplicate member names and enforce exclusivity so restored profiles never lock up rules.
        let mut member_names = HashSet::new();
        for item in &mut group.rules {
            let mut m = item.name.trim().to_owned();
            if m.is_empty() {
                m = "Rule".to_owned();
                group.enabled = false;
            }
            if !member_names.insert(m.clone()) {
                let mut n = 2usize;
                let unique = loop {
                    let candidate = format!("{m} ({n})");
                    if member_names.insert(candidate.clone()) {
                        break candidate;
                    }
                    n += 1;
                };
                item.name = unique;
                group.enabled = false;
            } else {
                item.name = m;
            }
        }
        if group.exclusive && group.rules.iter().filter(|r| r.enabled).count() > 1 {
            group.set_exclusive(true);
            group.enabled = false;
        }

        // Validate cumulatively against all previously accepted groups.
        let mut probe = accepted.clone();
        probe.push(group.clone());
        let valid = Rules::new(&RuleOptions {
            groups: probe,
            ..Default::default()
        });
        if let Err(error) = valid {
            tracing::warn!(%error, group = %group.name, "disabled invalid saved rule group");
            group.enabled = false;
            let mut fallback = accepted.clone();
            fallback.push(group.clone());
            if let Err(err) = Rules::new(&RuleOptions {
                groups: fallback,
                ..Default::default()
            }) {
                tracing::warn!(%err, group = %group.name, "dropped unrecoverable saved rule group");
                continue;
            }
        }
        accepted.push(group);
    }
    accepted
}

impl Runtime {
    /// Snapshot of desktop-owned groups, excluding CLI options and provided plugin rules.
    pub fn rule_groups(&self) -> Vec<RuleGroup> {
        self.plugins.rule_options().groups
    }

    /// Atomically publish a validated configuration. MCP has no endpoint for this operation.
    pub fn set_rule_groups(&self, groups: Vec<RuleGroup>) -> Result<(), ServiceError> {
        self.plugins.update_rules(|options| {
            options.groups.clone_from(&groups);
            Ok(())
        })?;
        self.bus.publish(BusEvent::OptionChanged {
            name: "rule_groups".into(),
        });
        self.settings
            .update(|settings| settings.rule_groups = groups)
            .map_err(|err| ServiceError::new("settings_save_failed", err))
    }

    /// Preview one selected rule, including a disabled draft, against a private snapshot.
    /// The caller runs this on a worker because it can materialize spilled bodies.
    pub async fn preview_rule(
        &self,
        id: FlowId,
        mut rule: NamedRule,
    ) -> Result<RulePreview, ServiceError> {
        rule.enabled = true;
        let options = RuleOptions {
            groups: vec![RuleGroup {
                name: "preview".into(),
                enabled: true,
                exclusive: false,
                rules: vec![rule],
            }],
            ..Default::default()
        };
        let rules =
            Rules::new(&options).map_err(|e| ServiceError::new("invalid_rule", e.to_string()))?;
        let stored = self
            .store
            .get(id)
            .ok_or_else(|| ServiceError::flow_not_found(id))?;
        let Flow::Http(original) = stored.as_ref() else {
            return Err(ServiceError::new(
                "not_http_flow",
                "Choose an HTTP flow to preview",
            ));
        };
        let mut flow = original.clone();
        crate::backend::flows::materialize_http_flow(&self.store, &mut flow)?;
        flow.rule_trace = Default::default();
        flow.network = Default::default();
        flow.live = true;
        flow.error = None;
        flow.intercepted = false;
        let response = flow.response.take();
        if flow.request.is_method("CONNECT") {
            rules.http_connect(&mut flow).await;
        } else {
            rules.request_headers(&mut flow).await;
            rules.request(&mut flow).await;
            if flow.response.is_none() && flow.error.is_none() {
                flow.response = response;
                if flow.response.is_some() {
                    rules.response_headers(&mut flow).await;
                }
            }
            flow.live = false;
            if flow.response.is_some() {
                rules.response(&mut flow).await;
            }
        }
        let diff = self.compare_http(original, &flow)?;
        Ok(RulePreview {
            diff,
            trace: flow.rule_trace,
            network: flow.network,
        })
    }
}
