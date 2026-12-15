//! The common contract for commands from menus, tool pages and detail views.

use mitmora_model::FlowId;
use mitmora_runtime::{FlowService, PluginId, ServiceError};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::model::{ActivePage, AppViewModel};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ActionContext {
    #[serde(serialize_with = "serialize_flow_ids")]
    pub(super) flow_ids: Vec<FlowId>,
    pub(super) locale: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) tool_window_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) settings_page_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) detail_tab_id: Option<String>,
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub(super) values: Map<String, Value>,
}

fn serialize_flow_ids<S: serde::Serializer>(
    ids: &[FlowId],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(ids.iter().map(ToString::to_string))
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Navigation {
    /// Open a captured flow in the inspector.
    Flow { id: String },
    /// Apply a traffic query.
    Filter { query: String },
    /// Open another tool contributed by the same plugin.
    Tool { id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct SaveFile {
    name: String,
    text: String,
}

/// What a plugin action asked the host to do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionEffects {
    /// Show a toast.
    pub notify: Option<String>,
    /// Copy text to the clipboard.
    pub copy: Option<String>,
    /// Suggested filename and file content.
    pub save_file: Option<(String, String)>,
    /// Navigation from this action.
    pub navigate: Option<Navigation>,
}

impl ActionEffects {
    /// Decodes each supported effect independently.
    pub fn from_value(value: &Value) -> Self {
        let text = |key| value.get(key).and_then(Value::as_str).map(str::to_owned);
        let save_file = value
            .get("saveFile")
            .and_then(|file| serde_json::from_value::<SaveFile>(file.clone()).ok())
            .map(|file| (file.name, file.text));
        Self {
            notify: text("notify"),
            copy: text("copy"),
            save_file,
            navigate: value
                .get("navigate")
                .and_then(|command| serde_json::from_value(command.clone()).ok()),
        }
    }
}

pub(super) struct ActionResult {
    pub(super) plugin: PluginId,
    pub(super) label: String,
    pub(super) context: ActionContext,
    pub(super) result: Result<Value, ServiceError>,
}

impl AppViewModel {
    pub(crate) fn plugin_selection(&self) -> Vec<FlowId> {
        if self.selection.is_empty() {
            Vec::new()
        } else {
            self.selection.ordered(self.visible_ids())
        }
    }

    pub(super) fn apply_plugin_action_result(&mut self, action: ActionResult) {
        if !self
            .plugin(&action.plugin)
            .is_some_and(mitmora_runtime::PluginSummary::is_active)
        {
            return;
        }
        let result = match action.result {
            Ok(result) => result,
            Err(error) => {
                self.notify_error(format!("{}: {}", action.label, error.message));
                return;
            }
        };
        let effects = ActionEffects::from_value(&result);
        if let Some(text) = effects.notify {
            self.notify(text);
        }
        if let Some(text) = effects.copy {
            self.plugin_tasks.clipboard = Some(text);
            self.notify(self.i18n.t("mcp-copied"));
        }
        if let Some((name, text)) = effects.save_file {
            self.request_save_text(name, text);
        }
        if let Some(navigation) = effects.navigate {
            self.navigate_plugin_result(
                &action.plugin,
                action.context.flow_ids.clone(),
                navigation,
            );
        }
        if let Some(job) = result
            .get("job")
            .and_then(|job| serde_json::from_value(job.clone()).ok())
        {
            self.start_plugin_job(action.plugin, action.context, job);
        }
    }

    fn navigate_plugin_result(
        &mut self,
        plugin: &PluginId,
        flows: Vec<FlowId>,
        navigation: Navigation,
    ) {
        match navigation {
            Navigation::Flow { id } => {
                if let Ok(id) = id.parse()
                    && self.runtime().get(id).is_some()
                {
                    self.set_active_page(ActivePage::Flows);
                    self.reveal_flow(id);
                } else {
                    self.notify_error(self.i18n.t("plugin-flow-unavailable"));
                }
            }
            Navigation::Filter { query } => {
                self.set_active_page(ActivePage::Flows);
                self.set_query(query);
            }
            Navigation::Tool { id } => {
                self.open_plugin_tool_with_flows(&format!("{plugin}/{id}"), flows)
            }
        }
    }
}
