//! Protects newly created files before their secret contents are written to disk.

use std::io;
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

/// Grants the current Windows identity sole access to a newly created, empty file.
///
/// Call before writing the secret. The caller must create the file without any explicit ACL
/// entries, as regular files created with default security attributes do.
pub(crate) fn restrict_new_secret(path: &Path) -> io::Result<()> {
    let mut whoami = system_tool("whoami.exe")?;
    let result = successful(
        whoami.args(["/user", "/fo", "csv", "/nh"]).output()?,
        "whoami",
    )?;
    let sid = result
        .stdout
        .split(|byte| *byte == b'"')
        .find_map(|part| {
            std::str::from_utf8(part).ok().filter(|part| {
                part.starts_with("S-1-")
                    && part[4..]
                        .bytes()
                        .all(|char| char.is_ascii_digit() || char == b'-')
            })
        })
        .ok_or_else(|| io::Error::other("cannot determine the current Windows user SID"))?;
    let mut icacls = system_tool("icacls.exe")?;
    successful(
        icacls
            .arg(path)
            .arg("/grant:r")
            .arg(format!("*{sid}:(F)"))
            .arg("/inheritance:r")
            .output()?,
        "icacls",
    )?;
    Ok(())
}

fn system_tool(name: &str) -> io::Result<Command> {
    let root =
        std::env::var_os("SystemRoot").ok_or_else(|| io::Error::other("missing SystemRoot"))?;
    let mut command = Command::new(PathBuf::from(root).join("System32").join(name));
    command.creation_flags(CREATE_NO_WINDOW);
    Ok(command)
}

fn successful(output: Output, tool: &str) -> io::Result<Output> {
    if output.status.success() {
        Ok(output)
    } else {
        Err(io::Error::other(format!(
            "{tool} failed ({})",
            output.status
        )))
    }
}
