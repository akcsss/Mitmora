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
    let endpoint = "socks5h://127.0.0.1:1080";
    first
        .set_option("upstream_proxy", vec![endpoint.into()], false)
        .unwrap();
    let denied = first
        .set_option("upstream_proxy", vec![String::new()], true)
        .unwrap_err();
    assert_eq!(denied.code, "option_restricted");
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
    assert_eq!(option(&second, "upstream_proxy"), endpoint);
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

#[test]
fn upstream_credentials_are_masked_ephemeral_and_bound_to_the_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let rt = Runtime::build(RuntimeConfig {
        settings_file: Some(path.clone()),
        ..Default::default()
    })
    .unwrap();
    let set = |name: &str, value: &str| {
        rt.set_option(name, vec![value.into()], false)
            .unwrap()
            .value
            .display_text()
    };
    set("upstream_proxy", "http://one.test:8888");
    assert_eq!(set("upstream_auth", "user:private"), "****");
    assert!(!std::fs::read_to_string(path).unwrap().contains("private"));
    let err = rt
        .set_option("upstream_auth", vec!["user:other".into()], true)
        .unwrap_err();
    assert!(err.message.contains("Settings") && !err.message.contains("other"));
    set("upstream_proxy", "http://two.test:8888");
    assert_eq!(
        rt.get_option("upstream_auth").unwrap().value.display_text(),
        ""
    );
    set("upstream_auth", "user:new");
    assert_eq!(set("upstream_auth", ""), "");
}

#[test]
fn legacy_persisted_upstream_auth_is_scrubbed_from_disk_on_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    std::fs::write(
        &path,
        r#"{"options":{"upstream_auth":["legacy:secret"],"listen_port":["8899"]}}"#,
    )
    .unwrap();
    let rt = Runtime::build(RuntimeConfig {
        settings_file: Some(path.clone()),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        rt.get_option("upstream_auth").unwrap().value.display_text(),
        ""
    );
    assert_eq!(
        rt.get_option("listen_port").unwrap().value.display_text(),
        "8899"
    );
    let on_disk = std::fs::read_to_string(&path).unwrap();
    assert!(!on_disk.contains("legacy:secret") && !on_disk.contains("upstream_auth"));
}
