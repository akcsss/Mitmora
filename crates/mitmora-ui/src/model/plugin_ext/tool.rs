//! Independent tool windows contributed by script plugins.

use std::collections::HashSet;

use mitmora_model::FlowId;
use mitmora_runtime::{PluginId, PluginService, PluginText, UiNode};
use serde_json::{Map, Value, json};

use super::Outcome;
use super::action::ActionContext;
use crate::model::{ActivePage, AppViewModel};

/// A plugin's independent tool in the left navigation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginTool {
    /// Identity scoped to the contributing plugin.
    pub key: String,
    /// The plugin that owns the render and action handlers.
    pub plugin: PluginId,
    /// The render handler id.
    pub id: String,
    /// Localized navigation and page title.
    pub title: String,
    /// A host icon name.
    pub icon: Option<String>,
    /// Whether the entry is opened from the installed plugin's settings.
    pub settings: bool,
}

pub(super) fn load_tools(
    plugins: &dyn PluginService,
    text: impl Fn(&PluginText) -> String,
    settings: bool,
) -> Vec<PluginTool> {
    let string = |ext: &serde_json::Map<String, Value>, key: &str| {
        ext.get(key).and_then(Value::as_str).map(str::to_owned)
    };
    let mut tool_keys = HashSet::new();
    let point = if settings {
        "mitmora.settingsPage"
    } else {
        "mitmora.toolWindow"
    };
    plugins
        .extensions(point)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(plugin, ext)| {
            let id = string(&ext, "id").filter(|id| !id.trim().is_empty())?;
            let key = if settings {
                format!("{plugin}/settings/{id}")
            } else {
                format!("{plugin}/{id}")
            };
            if !tool_keys.insert(key.clone()) {
                return None;
            }
            let title = ext
                .get("title")
                .and_then(|value| serde_json::from_value::<PluginText>(value.clone()).ok())
                .map_or_else(|| id.clone(), |title| text(&title));
            Some(PluginTool {
                key,
                plugin,
                id,
                title,
                icon: string(&ext, "icon"),
                settings,
            })
        })
        .collect()
}

pub(super) struct ToolSession {
    pub(super) key: String,
    pub(super) pending: bool,
    pub(super) view: Option<Result<UiNode, String>>,
    pub(super) flows: Vec<FlowId>,
}

impl AppViewModel {
    /// The active tool contribution, if its plugin is still loaded.
    pub fn active_plugin_tool(&self) -> Option<&PluginTool> {
        let key = &self.plugin_tasks.tool.as_ref()?.key;
        self.plugin_contributions
            .tools
            .iter()
            .chain(&self.plugin_contributions.settings_pages)
            .find(|tool| &tool.key == key)
    }

    /// Opens a tool by its stable plugin-scoped key.
    pub fn open_plugin_tool(&mut self, key: &str) {
        self.open_plugin_tool_with_flows(key, self.plugin_selection());
    }

    pub(super) fn open_plugin_tool_with_flows(&mut self, key: &str, flows: Vec<FlowId>) {
        if !self
            .plugin_contributions
            .tools
            .iter()
            .chain(&self.plugin_contributions.settings_pages)
            .any(|tool| tool.key == key)
        {
            return;
        }
        self.set_active_page(ActivePage::PluginTool);
        self.plugin_tasks.tool_generation = self.plugin_tasks.tool_generation.wrapping_add(1);
        self.plugin_tasks.tool = Some(ToolSession {
            key: key.into(),
            pending: false,
            view: None,
            flows,
        });
    }

    pub(crate) fn close_plugin_tool(&mut self) {
        self.plugin_tasks.tool = None;
    }

    pub(crate) fn plugin_tool_view(&mut self) -> Option<&Result<UiNode, String>> {
        let session = self.plugin_tasks.tool.as_ref()?;
        if session.view.is_none() && !session.pending {
            self.call_plugin_tool(None);
        }
        self.plugin_tasks.tool.as_ref()?.view.as_ref()
    }

    pub(crate) fn retry_plugin_tool(&mut self) {
        if let Some(session) = &mut self.plugin_tasks.tool {
            session.view = None;
        }
    }

    pub(super) fn refresh_plugin_job_surface(
        &mut self,
        plugin: &PluginId,
        context: &ActionContext,
    ) {
        let Some(tool) = self.active_plugin_tool() else {
            return;
        };
        let surface_id = if tool.settings {
            &context.settings_page_id
        } else {
            &context.tool_window_id
        };
        if tool.plugin == *plugin
            && surface_id.as_ref() == Some(&tool.id)
            && let Some(session) = &mut self.plugin_tasks.tool
            && session.flows == context.flow_ids
        {
            self.plugin_tasks.tool_generation = self.plugin_tasks.tool_generation.wrapping_add(1);
            session.view = None;
            session.pending = false;
        }
    }
    pub(crate) fn plugin_tool_button(&mut self, action: String, values: Map<String, Value>) {
        self.call_plugin_tool(Some((action, values)));
    }

    fn call_plugin_tool(&mut self, action: Option<(String, Map<String, Value>)>) {
        let Some(tool) = self.active_plugin_tool().cloned() else {
            return;
        };
        let Some(session) = self.plugin_tasks.tool.as_ref() else {
            return;
        };
        if session.pending {
            return;
        }
        let mut context = self.plugin_action_context(session.flows.clone());
        if tool.settings {
            context.settings_page_id = Some(tool.id.clone());
        } else {
            context.tool_window_id = Some(tool.id.clone());
        }
        let generation = self.plugin_tasks.tool_generation;
        let started = if let Some((action, values)) = action {
            context.values = values;
            self.invoke_plugin_command(tool.plugin, action, tool.title, context, Some(generation))
        } else {
            let Some(session) = self.runtime().plugin_session(&tool.plugin) else {
                return;
            };
            self.plugin_tasks
                .spawn(session.activation().clone(), async move {
                    let result = session.render_ui(&tool.id, &json!(context)).await;
                    Outcome::ToolView { generation, result }
                })
                .is_ok()
        };
        if let Some(session) = &mut self.plugin_tasks.tool {
            if started {
                session.pending = true;
                session.view = None;
            } else {
                session.view = Some(Err(self.i18n.t("system-chain-no-runtime")));
            }
        }
    }
}
