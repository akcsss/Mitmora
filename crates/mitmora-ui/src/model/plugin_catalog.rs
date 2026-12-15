//! The repository tab of the Plugins page: what each listed plugin's button does, given what
//! is installed.

use mitmora_runtime::{CatalogPlugin, PluginId, Version};

use crate::model::{AppViewModel, PluginTab, PluginTask};

/// What the repository tab offers for one listed plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogAction {
    /// Not installed: install it.
    Install,
    /// An older version is installed: update it.
    Update,
    /// This version (or a newer one) is installed.
    Installed,
    /// Requires a plugin API this Mitmora does not provide.
    Incompatible,
}

impl AppViewModel {
    /// The action offered for `entry`.
    pub fn catalog_action(&self, entry: &CatalogPlugin) -> CatalogAction {
        if !entry.compatible {
            return CatalogAction::Incompatible;
        }
        let installed = self
            .plugin(&entry.plugin.id)
            .and_then(|plugin| plugin.version.parse::<Version>().ok());
        match installed {
            None => CatalogAction::Install,
            Some(version) if version < entry.plugin.version => CatalogAction::Update,
            Some(_) => CatalogAction::Installed,
        }
    }

    /// Switches tabs; the repositories are read the first time the repository tab opens.
    pub fn set_plugin_tab(&mut self, tab: PluginTab) {
        self.plugin_page.tab = tab;
        if tab == PluginTab::Repository && self.plugin_page.catalog.is_none() {
            self.refresh_plugin_catalog();
        }
    }

    /// Reads the repositories again.
    pub fn refresh_plugin_catalog(&mut self) {
        self.start_plugin_task(PluginTask::Browse);
    }

    /// Downloads a listed plugin and shows its permissions for confirmation.
    pub fn download_catalog_plugin(&mut self, repository: &str, id: &PluginId) {
        self.start_plugin_task(PluginTask::Download {
            repository: repository.to_owned(),
            id: id.clone(),
        });
    }
}
