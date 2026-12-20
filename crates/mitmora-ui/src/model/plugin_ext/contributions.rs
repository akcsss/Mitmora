//! Registry of optional UI contributions from enabled plugins.

use mitmora_runtime::{PluginId, PluginService, PluginText};
use serde_json::Value;

use super::{PluginTool, column, tool};
use crate::i18n::I18n;

/// Prefix of the content view ids of plugin views, followed by `<plugin id>/<view id>`.
pub const PLUGIN_VIEW_PREFIX: &str = "plugin:";

/// A plugin action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginActionItem {
    /// The plugin.
    pub plugin: PluginId,
    /// The action id.
    pub id: String,
    /// Translated label.
    pub label: String,
    /// Translated tooltip.
    pub description: Option<String>,
    /// Listed in the flow context menu.
    pub in_context_menu: bool,
    /// Listed in the detail toolbar.
    pub in_detail_toolbar: bool,
    /// Listed in the main toolbar's action menu.
    pub in_main_toolbar: bool,
    /// A selection is required at the invocation site.
    pub requires_selection: bool,
}

/// A plugin detail tab (`mitmora.flowDetailTab`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginDetailTab {
    /// The plugin.
    pub plugin: PluginId,
    /// The `onUiRender` handler id.
    pub id: String,
    /// The tab label.
    pub title: String,
    /// Refreshes this tab when the selected flow changes on the wire.
    pub live: bool,
}

/// A plugin code generator (`mitmora.codeGenerator`) shown in "Copy as…" menus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginCodeGenerator {
    /// The plugin.
    pub plugin: PluginId,
    /// The `onCodeGenerator` handler id.
    pub id: String,
    /// Localized display label.
    pub name: String,
}

/// A plugin flow exporter (`mitmora.exporter`) shown in the export dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginExporter {
    /// The plugin.
    pub plugin: PluginId,
    /// The `onExporter` handler id.
    pub id: String,
    /// Localized display label.
    pub name: String,
    /// Suggested file extension without a leading dot (defaults to `"txt"`).
    pub extension: String,
}

/// A plugin flow importer (`mitmora.importer`) shown in the import menu and file drops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginImporter {
    /// The plugin.
    pub plugin: PluginId,
    /// The `onImporter` handler id.
    pub id: String,
    /// Localized display label.
    pub name: String,
    /// Lowercase file extensions handled automatically on drop (without leading dot).
    pub extensions: Vec<String>,
}

/// A plugin body view (`mitmora.contentView`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginContentView {
    /// `plugin:<plugin id>/<view id>`, as stored in the detail cache.
    pub key: String,
    /// The plugin.
    pub plugin: PluginId,
    /// The `onContentView` handler id.
    pub id: String,
    /// Shown in the view picker.
    pub name: String,
    /// Media types (`text/event-stream`, `application/graphql*`) the view is picked for
    /// automatically.
    pub content_types: Vec<String>,
}

impl PluginContentView {
    /// Whether the view is picked automatically for `content_type`.
    pub fn handles(&self, content_type: &str) -> bool {
        let media = content_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        self.content_types.iter().any(|pattern| {
            let pattern = pattern.to_ascii_lowercase();
            match pattern.strip_suffix('*') {
                Some(prefix) => media.starts_with(prefix),
                None => media == pattern,
            }
        })
    }
}

/// What loaded plugins add to the interface.
#[derive(Debug, Clone, Default)]
pub struct PluginContributions {
    /// Actions, in load order.
    pub actions: Vec<PluginActionItem>,
    /// Detail tabs, in load order.
    pub detail_tabs: Vec<PluginDetailTab>,
    /// Body views, in load order.
    pub content_views: Vec<PluginContentView>,
    /// Independent tools, in load order.
    pub tools: Vec<PluginTool>,
    /// Optional settings pages opened from the installed plugins list.
    pub settings_pages: Vec<PluginTool>,
    /// Derived traffic columns.
    pub columns: Vec<column::PluginColumn>,
    /// Code generators shown under "Copy as…" menus (`mitmora.codeGenerator`).
    pub code_generators: Vec<PluginCodeGenerator>,
    /// Custom batch exporters shown in the export dialog (`mitmora.exporter`).
    pub exporters: Vec<PluginExporter>,
    /// Custom importers shown in the "More" menu and matched on file drops (`mitmora.importer`).
    pub importers: Vec<PluginImporter>,
    /// The interface language the labels were translated to.
    pub language: String,
}

impl PluginContributions {
    /// Reads the contributions of the loaded plugins, translating labels with `i18n`.
    pub fn load(plugins: &dyn PluginService, i18n: &I18n) -> Self {
        let text = |text: &PluginText| match text {
            PluginText::Literal(text) => text.clone(),
            PluginText::Localized { key, default } => {
                let translated = i18n.t(key);
                if translated == *key {
                    default.clone()
                } else {
                    translated
                }
            }
        };
        let localized = |ext: &serde_json::Map<String, Value>, key: &str| -> Option<String> {
            let val = ext.get(key)?;
            if let Ok(pt) = serde_json::from_value::<PluginText>(val.clone()) {
                return Some(text(&pt));
            }
            val.as_str().map(str::to_owned)
        };
        let actions = plugins
            .plugin_actions()
            .into_iter()
            .map(|(plugin, action)| {
                let in_group = |group: &str| action.groups.iter().any(|g| g == group);
                PluginActionItem {
                    id: action.id.to_string(),
                    label: text(&action.text),
                    description: action.description.as_ref().map(text),
                    in_context_menu: in_group("FlowContextMenu"),
                    in_detail_toolbar: in_group("FlowDetailToolbar"),
                    in_main_toolbar: in_group("MainToolbar"),
                    requires_selection: action.requires_selection,
                    plugin,
                }
            })
            .collect();
        let string = |ext: &serde_json::Map<String, Value>, key: &str| {
            ext.get(key).and_then(Value::as_str).map(str::to_owned)
        };
        let detail_tabs = plugins
            .extensions("mitmora.flowDetailTab")
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(plugin, ext)| {
                let id = string(&ext, "id")?;
                let title = localized(&ext, "title").unwrap_or_else(|| id.clone());
                let live = ext.get("live").and_then(Value::as_bool).unwrap_or(false);
                Some(PluginDetailTab {
                    plugin,
                    id,
                    title,
                    live,
                })
            })
            .collect();
        let content_views = plugins
            .extensions("mitmora.contentView")
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(plugin, ext)| {
                let id = string(&ext, "id")?;
                let content_types = ext
                    .get("contentTypes")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|t| t.as_str().map(str::to_owned))
                    .collect();
                Some(PluginContentView {
                    key: format!("{PLUGIN_VIEW_PREFIX}{plugin}/{id}"),
                    name: localized(&ext, "name").unwrap_or_else(|| id.clone()),
                    plugin,
                    id,
                    content_types,
                })
            })
            .collect();
        let code_generators = plugins
            .extensions("mitmora.codeGenerator")
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(plugin, ext)| {
                let id = string(&ext, "id")?;
                let name = localized(&ext, "name")
                    .or_else(|| localized(&ext, "label"))
                    .unwrap_or_else(|| id.clone());
                Some(PluginCodeGenerator { plugin, id, name })
            })
            .collect();
        let exporters = plugins
            .extensions("mitmora.exporter")
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(plugin, ext)| {
                let id = string(&ext, "id")?;
                let name = localized(&ext, "name").unwrap_or_else(|| id.clone());
                let raw_ext = string(&ext, "extension")
                    .or_else(|| string(&ext, "ext"))
                    .unwrap_or_else(|| "txt".to_owned());
                let extension = raw_ext
                    .trim()
                    .trim_start_matches('.')
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect::<String>();
                let extension = if extension.is_empty() {
                    "txt".to_owned()
                } else {
                    extension
                };
                Some(PluginExporter {
                    plugin,
                    id,
                    name,
                    extension,
                })
            })
            .collect();
        let importers = plugins
            .extensions("mitmora.importer")
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(plugin, ext)| {
                let id = string(&ext, "id")?;
                let name = localized(&ext, "name").unwrap_or_else(|| id.clone());
                let extensions = ext
                    .get("extensions")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|v| {
                        let clean = v
                            .as_str()?
                            .trim()
                            .trim_start_matches('.')
                            .to_ascii_lowercase();
                        (!clean.is_empty()).then_some(clean)
                    })
                    .collect();
                Some(PluginImporter {
                    plugin,
                    id,
                    name,
                    extensions,
                })
            })
            .collect();
        let tools = tool::load_tools(plugins, text, false);
        let settings_pages = tool::load_tools(plugins, text, true);
        let columns = column::load(plugins, text);
        Self {
            actions,
            detail_tabs,
            content_views,
            tools,
            settings_pages,
            columns,
            code_generators,
            exporters,
            importers,
            language: i18n.language_code().to_owned(),
        }
    }

    /// The view with `key`.
    pub fn content_view(&self, key: &str) -> Option<&PluginContentView> {
        self.content_views.iter().find(|view| view.key == key)
    }

    /// The first view picked automatically for `content_type`.
    pub fn auto_content_view(&self, content_type: Option<&str>) -> Option<&PluginContentView> {
        let content_type = content_type?;
        self.content_views
            .iter()
            .find(|view| view.handles(content_type))
    }
}
