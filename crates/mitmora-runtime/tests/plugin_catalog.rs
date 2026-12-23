//! Browsing repositories and installing a listed plugin, with local `file://` repositories.

use std::fs;
use std::path::{Path, PathBuf};

use mitmora_runtime::{PluginId, PluginService, Runtime, RuntimeConfig, pack_plugin};
use sha2::Digest as _;

fn examples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../plugins/examples")
}

fn sha256_hex(path: &Path) -> String {
    sha2::Sha256::digest(fs::read(path).unwrap_or_default())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// An index entry for the archive at `archive`, downloaded from `url`.
fn entry(id: &str, version: &str, url: &str, sha: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id, "name": id, "version": version, "downloadUrl": url, "sha256": sha,
    })
}

fn file_url(path: &Path) -> String {
    format!("file://{}", path.display())
}

#[test]
fn the_catalog_lists_official_plugins_first_and_installs_a_verified_download() {
    let dir = tempfile::tempdir().unwrap();
    let official_archive = dir.path().join("sunset.mitmora-plugin");
    let packed = pack_plugin(&examples().join("theme-sunset"), &official_archive).unwrap();
    let version = packed.version().to_string();

    // A third-party copy of the theme under its own namespace.
    let third_party = dir.path().join("third-party");
    for file in ["themes/sunset.json", "locales/zh-CN.ftl"] {
        let copy = third_party.join(file);
        fs::create_dir_all(copy.parent().unwrap()).unwrap();
        fs::copy(examples().join("theme-sunset").join(file), copy).unwrap();
    }
    let descriptor = fs::read_to_string(examples().join("theme-sunset/plugin.json")).unwrap();
    let descriptor = descriptor.replace("com.mitmora.theme.sunset", "io.github.tester.dusk");
    fs::write(third_party.join("plugin.json"), descriptor).unwrap();
    let third_archive = dir.path().join("dusk.mitmora-plugin");
    pack_plugin(&third_party, &third_archive).unwrap();

    let official_index = dir.path().join("official.json");
    let index = serde_json::json!({ "schemaVersion": 1, "plugins": [entry(
        "com.mitmora.theme.sunset", &version,
        &file_url(&official_archive), &sha256_hex(&official_archive),
    )]});
    fs::write(&official_index, index.to_string()).unwrap();
    // A custom repository cannot offer official ids; a wrong checksum fails the download.
    let custom_index = dir.path().join("custom.json");
    let index = serde_json::json!({ "schemaVersion": 1, "plugins": [
        entry("com.mitmora.fake", "9.0.0", &file_url(&third_archive), &sha256_hex(&third_archive)),
        entry("io.github.tester.dusk", "1.0.0", &file_url(&third_archive), &"0".repeat(64)),
    ]});
    fs::write(&custom_index, index.to_string()).unwrap();

    let runtime = Runtime::build(RuntimeConfig {
        plugins_dir: Some(dir.path().join("plugins")),
        official_plugin_repository: Some(file_url(&official_index)),
        ..RuntimeConfig::default()
    })
    .unwrap();
    let unreachable = file_url(&dir.path().join("missing.json"));
    runtime.set_plugin_repositories(vec![file_url(&custom_index), unreachable.clone()]);

    let catalog = runtime.browse_plugin_repositories();
    let ids: Vec<(&str, bool)> = catalog
        .plugins
        .iter()
        .map(|entry| (entry.plugin.id.as_str(), entry.official))
        .collect();
    assert_eq!(
        ids,
        [
            ("com.mitmora.theme.sunset", true),
            ("io.github.tester.dusk", false)
        ]
    );
    assert!(catalog.plugins.iter().all(|entry| entry.compatible));
    assert_eq!(catalog.failures.len(), 1);
    assert_eq!(catalog.failures[0].repository, unreachable);

    let sunset: PluginId = "com.mitmora.theme.sunset".parse().unwrap();
    let official = file_url(&official_index);
    let archive = runtime
        .download_repository_plugin(&official, &sunset)
        .unwrap();
    let path = archive.as_ref().to_owned();
    let preview = runtime.inspect_plugin_archive(&path).unwrap();
    assert_eq!(preview.descriptor.id(), &sunset);
    let installed = runtime.install_plugin_archive(&path).unwrap();
    assert_eq!(installed.id, sunset);
    drop(archive);
    assert!(!path.exists(), "the download is not left behind");

    let dusk: PluginId = "io.github.tester.dusk".parse().unwrap();
    let mismatch = runtime
        .download_repository_plugin(&file_url(&custom_index), &dusk)
        .unwrap_err();
    assert_eq!(mismatch.code, "plugin_download_failed");
    assert!(
        mismatch.message.contains("checksum"),
        "{}",
        mismatch.message
    );
    let elsewhere = runtime
        .download_repository_plugin("https://plugins.mitmora.com/other.json", &dusk)
        .unwrap_err();
    assert!(elsewhere.message.contains("not a configured repository"));
}
