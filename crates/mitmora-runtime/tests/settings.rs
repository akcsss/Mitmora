#![allow(
    clippy::unwrap_used,
    reason = "integration tests and their helpers fail by panicking"
)]

//! User settings survive a restart through `settings.json`.

use std::path::Path;

use mitmora_runtime::{
    OptionService, PluginId, PluginService, Runtime, RuntimeConfig, SystemService,
};

#[test]
fn user_choices_are_restored_and_session_or_agent_changes_are_not() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let runtime = |settings: &Path| {
        Runtime::build(RuntimeConfig {
            settings_file: Some(settings.to_path_buf()),
            ..RuntimeConfig::default()
        })
        .unwrap()
    };
    let option =
        |runtime: &Runtime, name: &str| runtime.get_option(name).unwrap().value.display_text();
    let first = runtime(&path);
    first
        .set_option("listen_port", vec!["9191".into()], false)
        .unwrap();
    first
        .set_option("intercept_active", vec!["true".into()], false)
        .unwrap();
    // Changes by an MCP agent last only for the session.
    first
        .set_option("http2", vec!["false".into()], true)
        .unwrap();
    first.set_plugin_repositories(vec!["https://plugins.mitmora.com/index.json".into()]);
    let toggled = first
        .plugins()
        .into_iter()
        .find(|plugin| plugin.bundled)
        .map(|plugin| plugin.id)
        .unwrap();
    first.set_plugin_enabled(&toggled, false).unwrap();
    first
        .set_ui_preferences(serde_json::json!({ "theme": "dark" }))
        .unwrap();
    drop(first);

    let second = runtime(&path);
    assert_eq!(option(&second, "listen_port"), "9191");
    assert_eq!(option(&second, "intercept_active"), "false");
    assert_eq!(option(&second, "http2"), "true");
    assert_eq!(
        second.plugin_repositories(),
        ["https://plugins.mitmora.com/index.json"]
    );
    let disabled: Vec<PluginId> = second
        .plugins()
        .into_iter()
        .filter(|plugin| !plugin.enabled)
        .map(|plugin| plugin.id)
        .collect();
    assert_eq!(disabled, [toggled]);
    assert_eq!(second.ui_preferences()["theme"], "dark");
}
