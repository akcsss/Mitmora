//! A plugin invocation bound to the host generation that supplied the contribution.

use std::sync::Arc;

use mitmora_plugins::{PluginActivation, PluginHost, ScriptError};
use serde_json::Value;

use crate::{ContentViewOutput, PluginId, ServiceError, UiNode};

/// Runs a contribution on the same plugin instance that advertised it.
#[derive(Clone)]
pub struct PluginSession {
    host: Arc<PluginHost>,
    plugin: PluginId,
    activation: PluginActivation,
}

impl PluginSession {
    pub(crate) fn new(host: Arc<PluginHost>, plugin: &PluginId) -> Option<Self> {
        let activation = host.activation(plugin)?;
        Some(Self {
            host,
            plugin: plugin.clone(),
            activation,
        })
    }

    /// The lease to validate when a queued result is consumed.
    pub fn activation(&self) -> &PluginActivation {
        &self.activation
    }

    /// Invokes a handler on this generation of the plugin.
    pub async fn call(
        &self,
        category: &str,
        id: &str,
        context: &Value,
    ) -> Result<Value, ServiceError> {
        self.host
            .call_script_extension(&self.plugin, category, id, context)
            .await
            .map_err(script_error)
    }

    /// Renders a body using this generation of the plugin.
    pub async fn render_body(
        &self,
        id: &str,
        content_type: &str,
        body: &[u8],
    ) -> Result<ContentViewOutput, ServiceError> {
        self.host
            .invoke_content_view(&self.plugin, id, content_type, body)
            .await
            .map_err(script_error)
    }

    /// Renders a declarative view using this generation of the plugin.
    pub async fn render_ui(&self, id: &str, context: &Value) -> Result<UiNode, ServiceError> {
        self.host
            .invoke_ui_render(&self.plugin, id, context)
            .await
            .map_err(script_error)
    }
}

fn script_error(error: ScriptError) -> ServiceError {
    ServiceError::new("plugin_script_error", error.to_string())
}
