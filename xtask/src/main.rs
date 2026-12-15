//! Mitmora build and check tasks, run as `cargo xtask <command>`.
//!
//! All automation lives here in Rust instead of shell or PowerShell scripts so that it behaves
//! the same on developer machines and in CI.
#![forbid(unsafe_code)]

mod ci;
mod dist;
mod layers;
mod output;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Result, bail};

const USAGE: &str = "\
Usage: cargo xtask <command>

Commands:
  bench                   Measure local proxy and virtual list performance in release mode
  ci                      Run all local checks (fmt, layers, clippy, test, deny)
  check-layers            Check crate dependency directions (docs/ARCHITECTURE.md §4)
  verify-version <tag>    Verify Git tag matches [workspace.package].version
  dist <target>           Build release artifacts (portable | cli | installers | all)
  fetch-capture-helper    Fetch and verify the pinned Windows capture helper
  smoke <dir>             Smoke-test built release artifacts without modifying host OS
  checksums <dir>         Generate SHA256SUMS.txt for release artifacts
  help                    Show this message";

fn main() -> ExitCode {
    match dispatch(std::env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            output::error(&format!("{err:#}"));
            ExitCode::FAILURE
        }
    }
}

fn dispatch(args: Vec<String>) -> Result<()> {
    let root = workspace_root();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["bench"] => dist::bench(&root),
        ["ci"] => ci::run(&root),
        ["check-layers"] => layers::run(&root),
        ["verify-version", tag] => dist::verify_version(&root, tag),
        ["dist", target] => dist::dist(&root, target),
        ["fetch-capture-helper"] => dist::fetch_capture_helper(&root).map(|_| ()),
        ["smoke", dir] => dist::smoke(Path::new(dir)),
        ["checksums", dir] => dist::checksums(Path::new(dir)),
        [] | ["help" | "-h" | "--help"] => {
            output::info(USAGE);
            Ok(())
        }
        _ => bail!("unknown arguments: {}\n\n{USAGE}", args.join(" ")),
    }
}

fn workspace_root() -> PathBuf {
    // xtask/Cargo.toml lives one level below the workspace root.
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir.parent().unwrap_or(manifest_dir).to_path_buf()
}
