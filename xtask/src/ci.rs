//! `cargo xtask ci`: the full local check that must pass before claiming a change is done.
//!
//! Mirrors `.github/workflows/ci.yml`: formatting, layering, clippy, tests, fuzz targets and
//! cargo-deny.

use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};

use crate::{layers, output};

/// Runs every check, stopping at the first failure.
pub(crate) fn run(root: &Path) -> Result<()> {
    checks(root)?;
    output::info("\nci: all checks passed");
    Ok(())
}

fn checks(root: &Path) -> Result<()> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    exec(root, &cargo, &["fmt", "--all", "--check"])?;
    output::step("check-layers");
    layers::run(root)?;
    exec(
        root,
        &cargo,
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--all-features",
            "--locked",
            "--",
            "-D",
            "warnings",
        ],
    )?;
    exec(
        root,
        &cargo,
        &["test", "--workspace", "--all-features", "--locked"],
    )?;
    exec(
        root,
        &cargo,
        &["check", "--manifest-path", "fuzz/Cargo.toml"],
    )?;
    let deny_installed = Command::new(&cargo)
        .args(["deny", "--version"])
        .output()
        .is_ok_and(|out| out.status.success());
    if !deny_installed {
        bail!("cargo-deny is not installed: run `cargo install cargo-deny --locked`");
    }
    exec(root, &cargo, &["deny", "check"])
}

fn exec(root: &Path, program: &str, args: &[&str]) -> Result<()> {
    output::step(&format!("{program} {}", args.join(" ")));
    let status = Command::new(program)
        .current_dir(root)
        .args(args)
        .status()
        .with_context(|| format!("failed to start `{program}`"))?;
    if !status.success() {
        bail!("`{program} {}` failed with {status}", args.join(" "));
    }
    Ok(())
}
