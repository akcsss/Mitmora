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
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    base64: Option<String>,
}

/// What a plugin action asked the host to do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionEffects {
    /// Show a toast.
    pub notify: Option<String>,
    /// Copy text to the clipboard.
    pub copy: Option<String>,
    /// Suggested filename and raw file bytes (UTF-8 text or decoded Base64).
    pub save_file: Option<(String, Vec<u8>)>,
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
            .and_then(|file| {
                let name = sanitize_suggested_filename(&file.name)?;
                match (file.text, file.base64) {
                    (Some(text), None) if text.len() <= mitmora_runtime::MAX_EXPORT_BYTES => {
                        Some((name, text.into_bytes()))
                    }
                    (None, Some(b64)) => {
                        use base64::Engine as _;
                        let trimmed = b64.trim();
                        if trimmed.len() / 4 * 3 > mitmora_runtime::MAX_EXPORT_BYTES + 4 {
                            return None;
                        }
                        let bytes = base64::engine::general_purpose::STANDARD
                            .decode(trimmed)
                            .ok()?;
                        (bytes.len() <= mitmora_runtime::MAX_EXPORT_BYTES).then_some((name, bytes))
                    }
                    _ => None,
                }
            });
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

/// Normalizes a plugin-suggested file name into a safe single file name component, rejecting
/// path traversal, control characters and reserved Windows device names.
fn sanitize_suggested_filename(raw: &str) -> Option<String> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let cleaned: String = base
        .chars()
        .filter(|&c| {
            !c.is_control() && !matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        })
        .take(128)
        .collect();
    let cleaned = cleaned.trim().trim_end_matches(['.', ' ']).to_owned();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return None;
    }
    let stem = cleaned.split('.').next().unwrap_or(&cleaned);
    let upper = stem.to_ascii_uppercase();
    let reserved = matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if reserved {
        Some(format!("plugin-{cleaned}"))
    } else {
        Some(cleaned)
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
        if let Some((name, bytes)) = effects.save_file {
            self.save_bytes(name, bytes.into());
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
