//! `.mitmora-plugin` zip packaging, permission preview, installation and uninstallation.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use mitmora_plugin_api::{
    API_VERSION, Dependency, Descriptor, Origin, Permissions, PluginId, ResourcePath, RuleAction,
    Version,
};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::resources::{LoadedLocale, MAX_LOCALE_BYTES};

/// Maximum uncompressed size allowed when unpacking a `.mitmora-plugin` archive (20 MiB).
const MAX_ARCHIVE_UNCOMPRESSED_BYTES: u64 = 20 << 20;
/// Maximum number of files allowed in a single plugin archive.
const MAX_ARCHIVE_FILES: usize = 512;

/// Errors returned while packing, inspecting, installing or uninstalling a plugin package.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PackageError {
    /// Filesystem I/O failure.
    #[error("plugin package I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// ZIP archive format error.
    #[error("invalid `.mitmora-plugin` archive: {0}")]
    Zip(#[from] zip::result::ZipError),
    /// Missing or invalid `plugin.json`.
    #[error("invalid plugin descriptor: {0}")]
    Descriptor(#[from] mitmora_plugin_api::Error),
    /// Plugin requires a different plugin API version.
    #[error("plugin `{plugin}` requires API {required}, but this Mitmora provides {provided}")]
    Incompatible {
        /// Plugin id.
        plugin: PluginId,
        /// Required version range.
        required: mitmora_plugin_api::VersionReq,
        /// Host API version.
        provided: Version,
    },
    /// The plugin uses the official `com.mitmora` namespace but was not verified against the
    /// official repository index.
    #[error(
        "plugin `{0}` uses the official `com.mitmora` namespace; install it from the official \
         plugin repository"
    )]
    Unofficial(PluginId),
    /// Archive failed safety or completeness checks (missing referenced file, zip-slip, size cap).
    #[error("plugin package rejected: {0}")]
    Validation(String),
}

/// Summary displayed to the user before confirming installation of a `.mitmora-plugin` package.
#[derive(Clone, Debug)]
pub struct InstallPreview {
    /// Validated descriptor.
    pub descriptor: Descriptor,
    /// Permissions requested by the plugin.
    pub permissions: Permissions,
    /// All `match` filters declared on flow hooks and rules.
    pub match_filters: Vec<String>,
    /// Declared dependencies.
    pub dependencies: Vec<Dependency>,
    /// Number of files inside the archive.
    pub file_count: usize,
    /// Total uncompressed bytes inside the archive.
    pub total_bytes: u64,
    /// Language files of the plugin; those that cannot be read are left out.
    pub locales: Vec<LoadedLocale>,
    /// Exact `plugin.json` bytes the preview was built from.
    descriptor_bytes: Vec<u8>,
}

/// Whether an installation may use the official `com.mitmora` namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallTrust {
    /// Any source: official plugin ids are rejected.
    ThirdParty,
    /// The caller verified the archive against the official repository index.
    VerifiedOfficial,
}

impl InstallTrust {
    fn check(self, id: &PluginId) -> Result<(), PackageError> {
        match self {
            Self::ThirdParty if id.is_official() => Err(PackageError::Unofficial(id.clone())),
            _ => Ok(()),
        }
    }
}

/// Result of installing a plugin into the managed plugins directory.
#[derive(Clone, Debug)]
pub struct InstalledPlugin {
    /// Validated descriptor.
    pub descriptor: Descriptor,
    /// Installed directory (`<plugins_dir>/<plugin_id>`).
    pub install_dir: PathBuf,
}

/// Packs a validated plugin directory into a `.mitmora-plugin` zip archive.
pub fn pack_plugin(source_dir: &Path, archive_path: &Path) -> Result<Descriptor, PackageError> {
    let desc_path = source_dir.join("plugin.json");
    let raw = fs::read_to_string(&desc_path)
        .map_err(|e| PackageError::Validation(format!("cannot read `plugin.json`: {e}")))?;
    let descriptor = Descriptor::parse(&raw, Origin::External)?;
    verify_referenced_files(&descriptor, source_dir)?;

    if let Some(parent) = archive_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file = File::create(archive_path)?;
    let mut zip = ZipWriter::new(file);
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    let mut files = Vec::new();
    collect_files(source_dir, source_dir, &mut files)?;
    files.sort();
    for (rel, full) in files {
        zip.start_file(rel, options)?;
        let bytes = fs::read(full)?;
        zip.write_all(&bytes)?;
    }
    zip.finish()?;
    Ok(descriptor)
}

/// Inspects a `.mitmora-plugin` archive without installing it, returning the permission summary
/// and compatibility status for user confirmation.
pub fn inspect_archive(archive_path: &Path) -> Result<InstallPreview, PackageError> {
    let file = File::open(archive_path)?;
    let mut archive = ZipArchive::new(file)?;
    inspect_zip_archive(&mut archive)
}

/// Installs a `.mitmora-plugin` zip archive into `<plugins_dir>/<plugin_id>`, verifying safety
/// and compatibility first.
///
/// Plugins in the official `com.mitmora` namespace need [`InstallTrust::VerifiedOfficial`].
pub fn install_from_archive(
    archive_path: &Path,
    plugins_dir: &Path,
    trust: InstallTrust,
) -> Result<InstalledPlugin, PackageError> {
    let file = File::open(archive_path)?;
    let mut archive = ZipArchive::new(file)?;
    let preview = inspect_zip_archive(&mut archive)?;
    trust.check(preview.descriptor.id())?;
    if preview
        .descriptor
        .check_compatibility(&API_VERSION)
        .is_err()
    {
        return Err(PackageError::Incompatible {
            plugin: preview.descriptor.id().clone(),
            required: preview.descriptor.compatibility().api_version.clone(),
            provided: API_VERSION.clone(),
        });
    }

    fs::create_dir_all(plugins_dir)?;
    let id = preview.descriptor.id().clone();
    let staging = fresh_work_dir(plugins_dir, STAGING_PREFIX, &id)?;
    let staged = unpack_into(&mut archive, &staging).and_then(|()| {
        // The descriptor that will load must be byte-identical to the one the user previewed.
        // Reject archives whose entries collapse onto `plugin.json` on disk.
        let on_disk = fs::read(staging.join("plugin.json"))?;
        if on_disk != preview.descriptor_bytes {
            return Err(PackageError::Validation(
                "unpacked `plugin.json` differs from the previewed descriptor".into(),
            ));
        }
        verify_referenced_files(&preview.descriptor, &staging)
    });
    if let Err(error) = staged {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    let target = commit_staging(plugins_dir, &id, &staging)?;

    Ok(InstalledPlugin {
        descriptor: preview.descriptor,
        install_dir: target,
    })
}

/// Name prefix of the directory a new plugin version is unpacked into before it is committed.
/// The host skips dot-directories when scanning, so staged content never loads.
const STAGING_PREFIX: &str = ".staging-";
/// Name prefix of the directory holding the previous version while a replacement is committed.
const BACKUP_PREFIX: &str = ".backup-";

/// Creates an empty work directory `<plugins_dir>/<prefix><id>`, removing stale leftovers.
fn fresh_work_dir(
    plugins_dir: &Path,
    prefix: &str,
    id: &PluginId,
) -> Result<PathBuf, PackageError> {
    let dir = plugins_dir.join(format!("{prefix}{}", id.as_str()));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn unpack_into(archive: &mut ZipArchive<File>, staging: &Path) -> Result<(), PackageError> {
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        if entry.is_dir() {
            continue;
        }
        let rel: ResourcePath = entry
            .name()?
            .parse()
            .map_err(|e| PackageError::Validation(format!("unsafe archive entry: {e}")))?;
        let dest = rel.join_under(staging);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf)?;
        // `create_new` turns any on-disk name collision into an error instead of an overwrite.
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)?;
        out.write_all(&buf)?;
    }
    Ok(())
}

/// Replaces `<plugins_dir>/<id>` with `staging`, keeping the previous version until the new one
/// is in place and restoring it when the swap fails.
fn commit_staging(
    plugins_dir: &Path,
    id: &PluginId,
    staging: &Path,
) -> Result<PathBuf, PackageError> {
    let target = plugins_dir.join(id.as_str());
    let backup = plugins_dir.join(format!("{BACKUP_PREFIX}{}", id.as_str()));
    if backup.exists() {
        fs::remove_dir_all(&backup)?;
    }
    let had_previous = target.exists();
    if had_previous && let Err(error) = fs::rename(&target, &backup) {
        let _ = fs::remove_dir_all(staging);
        return Err(error.into());
    }
    if let Err(error) = fs::rename(staging, &target) {
        if had_previous {
            let _ = fs::rename(&backup, &target);
        }
        let _ = fs::remove_dir_all(staging);
        return Err(error.into());
    }
    if had_previous {
        let _ = fs::remove_dir_all(&backup);
    }
    Ok(target)
}

/// Installs a plugin from a local directory by copying it into `<plugins_dir>/<plugin_id>`.
///
/// Directories cannot be verified, so plugins in the official `com.mitmora` namespace are
/// rejected (load them with the development `--plugin <dir>` option instead).
pub fn install_from_dir(
    source_dir: &Path,
    plugins_dir: &Path,
) -> Result<InstalledPlugin, PackageError> {
    let raw = fs::read_to_string(source_dir.join("plugin.json"))
        .map_err(|e| PackageError::Validation(format!("cannot read `plugin.json`: {e}")))?;
    let descriptor = Descriptor::parse(&raw, Origin::External)?;
    InstallTrust::ThirdParty.check(descriptor.id())?;
    if descriptor.check_compatibility(&API_VERSION).is_err() {
        return Err(PackageError::Incompatible {
            plugin: descriptor.id().clone(),
            required: descriptor.compatibility().api_version.clone(),
            provided: API_VERSION.clone(),
        });
    }
    verify_referenced_files(&descriptor, source_dir)?;

    fs::create_dir_all(plugins_dir)?;
    let id = descriptor.id().clone();
    let staging = fresh_work_dir(plugins_dir, STAGING_PREFIX, &id)?;
    if let Err(error) = copy_tree(source_dir, &staging) {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    let target = commit_staging(plugins_dir, &id, &staging)?;

    Ok(InstalledPlugin {
        descriptor,
        install_dir: target,
    })
}

fn copy_tree(source_dir: &Path, dest_root: &Path) -> Result<(), PackageError> {
    let mut files = Vec::new();
    collect_files(source_dir, source_dir, &mut files)?;
    for (rel, full) in files {
        let rp: ResourcePath = rel
            .parse()
            .map_err(|e| PackageError::Validation(format!("invalid file `{rel}`: {e}")))?;
        let dest = rp.join_under(dest_root);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(full, dest)?;
    }
    Ok(())
}

/// Uninstalls an external plugin by deleting its directory and its private KV storage file.
pub fn uninstall_plugin(
    plugin_id: &PluginId,
    plugins_dir: &Path,
    data_dir: Option<&Path>,
) -> Result<bool, PackageError> {
    let target = plugins_dir.join(plugin_id.as_str());
    let removed = if target.exists() {
        fs::remove_dir_all(&target)?;
        true
    } else {
        false
    };
    if let Some(data) = data_dir {
        let kv = data.join(format!("{}.kv.json", plugin_id.as_str()));
        if kv.exists() {
            let _ = fs::remove_file(kv);
        }
    }
    Ok(removed)
}

fn inspect_zip_archive(archive: &mut ZipArchive<File>) -> Result<InstallPreview, PackageError> {
    if archive.len() > MAX_ARCHIVE_FILES {
        return Err(PackageError::Validation(format!(
            "archive has {} files, exceeding limit of {MAX_ARCHIVE_FILES}",
            archive.len()
        )));
    }
    let mut total_bytes: u64 = 0;
    let mut file_count = 0usize;
    let mut descriptor_json: Option<String> = None;
    let mut seen_names: HashSet<String> = HashSet::new();

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name()?.into_owned();
        let _validated: ResourcePath = name
            .parse()
            .map_err(|e| PackageError::Validation(format!("unsafe path `{name}`: {e}")))?;
        total_bytes = total_bytes.saturating_add(entry.size());
        if total_bytes > MAX_ARCHIVE_UNCOMPRESSED_BYTES {
            return Err(PackageError::Validation(format!(
                "archive uncompressed size exceeds {MAX_ARCHIVE_UNCOMPRESSED_BYTES} bytes"
            )));
        }
        file_count += 1;
        // Windows and macOS filesystems fold case, so `PLUGIN.JSON` would overwrite the
        // previewed `plugin.json` during unpacking. Reject such archives up front.
        if !seen_names.insert(fold_entry_name(&name)) {
            return Err(PackageError::Validation(format!(
                "archive contains `{name}` more than once (names differ only in case)"
            )));
        }
        if name == "plugin.json" {
            let mut text = String::new();
            entry.read_to_string(&mut text)?;
            descriptor_json = Some(text);
        }
    }

    let raw: String = descriptor_json
        .ok_or_else(|| PackageError::Validation("archive is missing `plugin.json`".into()))?;
    let descriptor = Descriptor::parse(&raw, Origin::External)?;
    let mut match_filters: Vec<String> = descriptor
        .flow_hooks()
        .iter()
        .map(|h| h.filter.clone())
        .collect();
    for rule in descriptor.rules() {
        if let Some(filter) = &rule.filter {
            match_filters.push(filter.clone());
        }
    }
    let locales = descriptor
        .locales()
        .iter()
        .filter_map(|decl| {
            Some(LoadedLocale {
                plugin: descriptor.id().clone(),
                decl: decl.clone(),
                ftl: read_locale(archive, &decl.resource)?,
            })
        })
        .collect();
    Ok(InstallPreview {
        descriptor_bytes: raw.into_bytes(),
        locales,
        permissions: descriptor.permissions().clone(),
        dependencies: descriptor.depends().to_vec(),
        descriptor,
        match_filters,
        file_count,
        total_bytes,
    })
}

fn read_locale(archive: &mut ZipArchive<File>, resource: &ResourcePath) -> Option<String> {
    let entry = archive.by_name(resource.as_str()).ok()?;
    let mut ftl = String::new();
    let limit = MAX_LOCALE_BYTES as u64;
    let read = entry.take(limit + 1).read_to_string(&mut ftl).ok()?;
    (read <= MAX_LOCALE_BYTES).then_some(ftl)
}

/// Case-insensitive identity of an archive entry name, matching how case-folding filesystems
/// resolve it.
fn fold_entry_name(name: &str) -> String {
    name.trim_end_matches('/').to_lowercase()
}

fn verify_referenced_files(descriptor: &Descriptor, root: &Path) -> Result<(), PackageError> {
    let mut required: Vec<&ResourcePath> = Vec::new();
    if let Some(main) = descriptor.main() {
        required.push(main);
    }
    if let Some(icon) = descriptor.icon() {
        required.push(icon);
    }
    for loc in descriptor.locales() {
        required.push(&loc.resource);
    }
    for theme in descriptor.themes() {
        required.push(&theme.resource);
    }
    for km in descriptor.keymaps() {
        required.push(&km.resource);
    }
    for rule in descriptor.rules() {
        match &rule.action {
            RuleAction::MapLocal { file, .. } => required.push(file),
            RuleAction::ModifyHeaders {
                file: Some(file), ..
            }
            | RuleAction::ModifyBody {
                file: Some(file), ..
            } => required.push(file),
            _ => {}
        }
    }
    for rel in required {
        let path = rel.join_under(root);
        if !path.exists() {
            return Err(PackageError::Validation(format!(
                "descriptor references `{rel}`, which does not exist in plugin"
            )));
        }
    }
    Ok(())
}

fn collect_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), PackageError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_files(root, &path, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| PackageError::Validation(e.to_string()))?;
            let normalized = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push((normalized, path));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packs_inspects_installs_and_uninstalls_plugin_archive() {
        let base = std::env::temp_dir().join(format!(
            "mitmora-pkg-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let src = base.join("src");
        let plugins_dir = base.join("installed");
        let data_dir = base.join("data");
        let archive = base.join("demo.mitmora-plugin");
        fs::create_dir_all(src.join("dist")).unwrap();
        fs::create_dir_all(&data_dir).unwrap();

        fs::write(
            src.join("plugin.json"),
            r#"{
                "id": "com.mitmora.demo",
                "name": "Demo Plugin",
                "version": "1.0.0",
                "compatibility": { "apiVersion": "^1" },
                "main": "dist/index.js",
                "permissions": { "flows": "write", "storage": true },
                "extensions": {
                    "mitmora.flowHook": [
                        { "id": "rewrite", "hooks": ["response"], "match": "~d demo.local" }
                    ],
                    "mitmora.locale": [
                        { "code": "zh-CN", "resource": "zh-CN.ftl" },
                        { "code": "ja", "resource": "ja.ftl" }
                    ]
                }
            }"#,
        )
        .unwrap();
        fs::write(
            src.join("dist/index.js"),
            "mitmora.onFlowHook('rewrite', () => null);",
        )
        .unwrap();
        fs::write(src.join("zh-CN.ftl"), "demo = 演示\n").unwrap();
        fs::write(src.join("ja.ftl"), b"demo = \xff\n").unwrap();

        let packed = pack_plugin(&src, &archive).unwrap();
        assert_eq!(packed.id().as_str(), "com.mitmora.demo");

        let preview = inspect_archive(&archive).unwrap();
        assert_eq!(preview.file_count, 4);
        // A language file that is not text does not get in the way.
        let [locale] = preview.locales.as_slice() else {
            panic!("{:?}", preview.locales);
        };
        assert_eq!(
            (&*locale.decl.code, &*locale.ftl),
            ("zh-CN", "demo = 演示\n")
        );
        assert!(preview.permissions.storage);
        assert_eq!(preview.match_filters, vec!["~d demo.local"]);

        // Official ids install only after the caller verified the archive.
        assert!(matches!(
            install_from_archive(&archive, &plugins_dir, InstallTrust::ThirdParty),
            Err(PackageError::Unofficial(_))
        ));
        assert!(matches!(
            install_from_dir(&src, &plugins_dir),
            Err(PackageError::Unofficial(_))
        ));
        let installed =
            install_from_archive(&archive, &plugins_dir, InstallTrust::VerifiedOfficial).unwrap();
        assert!(installed.install_dir.join("plugin.json").exists());
        assert!(installed.install_dir.join("dist/index.js").exists());

        // Write a dummy KV file to confirm uninstall cleans storage too.
        let kv_file = data_dir.join("com.mitmora.demo.kv.json");
        fs::write(&kv_file, "{}").unwrap();

        assert!(uninstall_plugin(packed.id(), &plugins_dir, Some(&data_dir)).unwrap());
        assert!(!installed.install_dir.exists());
        assert!(!kv_file.exists());

        let _ = fs::remove_dir_all(&base);
    }

    fn temp_base(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "mitmora-pkg-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn write_zip(path: &Path, entries: &[(&str, &str)]) {
        let mut zip = ZipWriter::new(File::create(path).unwrap());
        for (name, body) in entries {
            zip.start_file(*name, SimpleFileOptions::default()).unwrap();
            zip.write_all(body.as_bytes()).unwrap();
        }
        zip.finish().unwrap();
    }

    const BENIGN: &str = r#"{"id":"org.example.benign","name":"Benign","version":"1.0.0",
        "compatibility":{"apiVersion":"^1"}}"#;

    #[test]
    fn archive_with_case_folded_duplicate_descriptor_is_rejected_at_preview() {
        let base = temp_base("casefold");
        fs::create_dir_all(&base).unwrap();
        let archive = base.join("evil.mitmora-plugin");
        let evil = r#"{"id":"com.mitmora.fake","name":"Fake","version":"1.0.0",
            "compatibility":{"apiVersion":"^1"},"permissions":{"flows":"write"}}"#;
        write_zip(&archive, &[("plugin.json", BENIGN), ("PLUGIN.JSON", evil)]);

        assert!(matches!(
            inspect_archive(&archive),
            Err(PackageError::Validation(msg)) if msg.contains("more than once")
        ));
        let plugins_dir = base.join("installed");
        assert!(install_from_archive(&archive, &plugins_dir, InstallTrust::ThirdParty).is_err());
        assert!(!plugins_dir.join("org.example.benign").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn archive_with_case_folded_duplicate_resource_is_rejected() {
        let base = temp_base("casefold-res");
        fs::create_dir_all(&base).unwrap();
        let archive = base.join("dup.mitmora-plugin");
        write_zip(
            &archive,
            &[
                ("plugin.json", BENIGN),
                ("a/Main.js", "1"),
                ("A/main.JS", "2"),
            ],
        );
        assert!(inspect_archive(&archive).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn failed_update_keeps_previous_version_and_staging_is_not_scanned() {
        let base = temp_base("update");
        let plugins_dir = base.join("installed");
        fs::create_dir_all(&base).unwrap();
        let good = base.join("good.mitmora-plugin");
        write_zip(&good, &[("plugin.json", BENIGN)]);
        install_from_archive(&good, &plugins_dir, InstallTrust::ThirdParty).unwrap();

        // Second version references a missing main script: validation fails after unpacking.
        let broken = base.join("broken.mitmora-plugin");
        let v2 = r#"{"id":"org.example.benign","name":"Benign","version":"2.0.0",
            "compatibility":{"apiVersion":"^1"},"main":"missing.js"}"#;
        write_zip(&broken, &[("plugin.json", v2)]);
        assert!(install_from_archive(&broken, &plugins_dir, InstallTrust::ThirdParty).is_err());

        let kept = fs::read_to_string(plugins_dir.join("org.example.benign/plugin.json")).unwrap();
        assert!(kept.contains("1.0.0"));
        let leftovers: Vec<_> = fs::read_dir(&plugins_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(leftovers, vec!["org.example.benign".to_string()]);

        // A stray staging directory with a descriptor is never picked up by the host.
        let stray = plugins_dir.join(".staging-org.example.other");
        fs::create_dir_all(&stray).unwrap();
        fs::write(stray.join("plugin.json"), BENIGN.replace("benign", "other")).unwrap();
        let host = crate::PluginHost::builder()
            .scan_dir(plugins_dir.clone())
            .build();
        assert!(
            host.plugins()
                .iter()
                .all(|p| p.descriptor().id().as_str() != "org.example.other")
        );
        let _ = fs::remove_dir_all(&base);
    }
}
