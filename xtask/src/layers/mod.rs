//! `cargo xtask check-layers`: enforces the crate dependency rules of `docs/ARCHITECTURE.md` §4.
//!
//! Reads `cargo metadata --no-deps` (workspace members and their declared dependencies) and the
//! crate root files, then hands plain data to [`rules::check`].

mod rules;

use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::output;
use rules::{DepKind, Dependency, Package};

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<MetaPackage>,
}

#[derive(Deserialize)]
struct MetaPackage {
    name: String,
    dependencies: Vec<MetaDependency>,
    targets: Vec<MetaTarget>,
}

#[derive(Deserialize)]
struct MetaDependency {
    name: String,
    kind: Option<String>,
}

#[derive(Deserialize)]
struct MetaTarget {
    kind: Vec<String>,
    src_path: String,
}

/// Runs the check and fails if any rule is broken.
pub(crate) fn run(workspace_root: &Path) -> Result<()> {
    let packages = load(workspace_root)?;
    let violations = rules::check(&packages);
    if violations.is_empty() {
        output::info(&format!("check-layers: {} packages OK", packages.len()));
        return Ok(());
    }
    for violation in &violations {
        output::error(&format!("check-layers: {violation}"));
    }
    bail!(
        "{} layering violation(s), see docs/ARCHITECTURE.md §4",
        violations.len()
    )
}

fn load(workspace_root: &Path) -> Result<Vec<Package>> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let out = Command::new(cargo)
        .current_dir(workspace_root)
        .args(["metadata", "--format-version", "1", "--no-deps", "--locked"])
        .output()
        .context("failed to run `cargo metadata`")?;
    if !out.status.success() {
        bail!(
            "`cargo metadata` failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let metadata: Metadata =
        serde_json::from_slice(&out.stdout).context("unexpected `cargo metadata` output")?;
    metadata
        .packages
        .into_iter()
        .map(|p| convert(p, workspace_root))
        .collect()
}

fn convert(package: MetaPackage, workspace_root: &Path) -> Result<Package> {
    let dependencies = package
        .dependencies
        .into_iter()
        .map(|d| Dependency {
            name: d.name,
            kind: match d.kind.as_deref() {
                Some("dev") => DepKind::Dev,
                Some("build") => DepKind::Build,
                _ => DepKind::Normal,
            },
        })
        .collect();
    let mut roots_without_forbid_unsafe = Vec::new();
    for target in &package.targets {
        // Integration tests, benches and examples are not crate roots of the shipped code.
        if !target
            .kind
            .iter()
            .any(|k| k == "lib" || k == "bin" || k == "proc-macro")
        {
            continue;
        }
        let source = fs::read_to_string(&target.src_path)
            .with_context(|| format!("failed to read {}", target.src_path))?;
        if !source
            .lines()
            .any(|l| l.trim() == "#![forbid(unsafe_code)]")
        {
            let path = Path::new(&target.src_path);
            let shown = path.strip_prefix(workspace_root).unwrap_or(path);
            roots_without_forbid_unsafe.push(shown.display().to_string());
        }
    }
    Ok(Package {
        name: package.name,
        dependencies,
        roots_without_forbid_unsafe,
    })
}
