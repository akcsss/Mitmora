//! Release packaging, version verification, artifact smoke tests and SHA-256 checksums
//! (`docs/PACKAGING.md` §3, §5, §6).

use sha2::Digest as _;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use zip::write::SimpleFileOptions;

use crate::output;

/// Target triple string used in release archive names on Windows x64.
const CLI_ARCHIVE_TARGET: &str = if cfg!(windows) {
    "x86_64-pc-windows-msvc"
} else {
    "x86_64-unknown-linux-gnu"
};

/// Verifies that a Git release tag (e.g. `v0.1.0-alpha.1`) matches `[workspace.package].version`.
pub(crate) fn verify_version(root: &Path, tag: &str) -> Result<()> {
    let expected = workspace_version(root)?;
    verify_version_str(&expected, tag)?;
    output::info(&format!(
        "verify-version: {tag} matches workspace {expected}"
    ));
    Ok(())
}

fn verify_version_str(workspace_ver: &str, tag: &str) -> Result<()> {
    let Some(stripped) = tag.strip_prefix('v') else {
        bail!("release tag `{tag}` must start with `v` (expected `v{workspace_ver}`)");
    };
    if stripped != workspace_ver {
        bail!("release tag `{tag}` does not match [workspace.package].version `{workspace_ver}`");
    }
    Ok(())
}

/// Builds release artifacts into `<root>/target/dist/`.
pub(crate) fn dist(root: &Path, target: &str) -> Result<()> {
    let version = workspace_version(root)?;
    let dist_dir = root.join("target").join("dist");
    fs::create_dir_all(&dist_dir)
        .with_context(|| format!("failed to create {}", dist_dir.display()))?;
    if cfg!(all(windows, target_arch = "x86_64"))
        && matches!(target, "portable" | "cli" | "installers" | "all")
    {
        let wheel = fetch_capture_helper(root)?;
        let mut archive = zip::ZipArchive::new(File::open(wheel)?)?;
        let mut license = archive.by_name("mitmproxy_windows/LICENSE")?;
        io::copy(
            &mut license,
            &mut File::create(dist_dir.join("WINDOWS-REDIRECTOR-LICENSE.txt"))?,
        )?;
        fs::copy(
            root.join("THIRD_PARTY_NOTICES.md"),
            dist_dir.join("THIRD_PARTY_NOTICES.md"),
        )?;
    }

    match target {
        "portable" => build_portable(root, &dist_dir, &version),
        "cli" => build_cli(root, &dist_dir, &version),
        "installers" => build_installers(root, &dist_dir, &version),
        "all" if cfg!(any(target_os = "linux", target_os = "macos")) => build_unix(root, &version),
        "all" => {
            build_portable(root, &dist_dir, &version)?;
            build_cli(root, &dist_dir, &version)?;
            build_installers(root, &dist_dir, &version)?;
            smoke(&dist_dir)
        }
        other => {
            bail!("unknown dist target `{other}` (expected portable, cli, installers, or all)")
        }
    }
}

fn build_unix(root: &Path, version: &str) -> Result<()> {
    run_cargo(
        root,
        &[
            "build",
            "--locked",
            "--release",
            "-p",
            "mitmora-desktop",
            "-p",
            "mitmora-cli",
        ],
    )?;
    let status = Command::new("bash")
        .current_dir(root)
        .args(["packaging/unix.sh", version])
        .status()
        .context("failed to start Unix packaging")?;
    if !status.success() {
        bail!("Unix packaging failed with {status}");
    }
    Ok(())
}

/// Fetches the same upstream release as the mitmproxy_rs Rust dependency.
pub(crate) fn fetch_capture_helper(root: &Path) -> Result<PathBuf> {
    const NAME: &str = "mitmproxy_windows-0.12.16-py3-none-any.whl";
    const SHA: &str = "76212883db106952baebd2327f6c6ab08c2a70ab988cc3ddc7b170d54941a799";
    const SOURCE: &str = concat!(
        "https://files.pythonhosted.org/packages/a4/b4/",
        "70ad7323eef1b86ee3d211bb2bde44a8fe42f998a5fd04f881dff3cbf0e4/",
        "mitmproxy_windows-0.12.16-py3-none-any.whl"
    );
    let assets = root.join("crates").join("mitmora-capture").join("assets");
    let path = assets.join(NAME);
    if !path.is_file() {
        fs::create_dir_all(&assets)?;
        let temp = tempfile::NamedTempFile::new_in(&assets)?;
        let curl = if cfg!(windows) { "curl.exe" } else { "curl" };
        let status = Command::new(curl)
            .args([
                "--fail",
                "--silent",
                "--show-error",
                "--location",
                "--output",
            ])
            .arg(temp.path())
            .arg(SOURCE)
            .status()
            .context("cannot download the Windows capture helper with curl")?;
        if !status.success() || sha256_file(temp.path())? != SHA {
            bail!("downloaded Windows capture helper failed verification");
        }
        temp.persist_noclobber(&path)?;
    }
    if sha256_file(&path)? != SHA {
        bail!(
            "Windows capture helper checksum mismatch: {}",
            path.display()
        );
    }
    Ok(path)
}

fn build_portable(root: &Path, dist_dir: &Path, version: &str) -> Result<()> {
    run_cargo(
        root,
        &[
            "build",
            "-p",
            "mitmora-desktop",
            "--release",
            "--features",
            "portable",
            "--locked",
        ],
    )?;
    let exe_name = bin_name("mitmora-desktop");
    let src = root.join("target").join("release").join(&exe_name);
    let out_name = if cfg!(windows) {
        format!("Mitmora_{version}_x64-portable.exe")
    } else {
        format!("Mitmora_{version}_x64-portable")
    };
    let dst = dist_dir.join(&out_name);
    fs::copy(&src, &dst)
        .with_context(|| format!("failed to copy {} to {}", src.display(), dst.display()))?;
    sign_if_configured(&dst)?;
    output::info(&format!("dist portable: {}", dst.display()));
    Ok(())
}

fn build_cli(root: &Path, dist_dir: &Path, version: &str) -> Result<()> {
    run_cargo(
        root,
        &["build", "-p", "mitmora-cli", "--release", "--locked"],
    )?;
    let exe_name = bin_name("mitmora");
    let src = root.join("target").join("release").join(&exe_name);
    sign_if_configured(&src)?;
    let archive_name = format!("mitmora-cli_{version}_{CLI_ARCHIVE_TARGET}.zip");
    let dst = dist_dir.join(&archive_name);

    let file = File::create(&dst).with_context(|| format!("failed to create {}", dst.display()))?;
    let mut writer = zip::ZipWriter::new(file);
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

    add_file_to_zip(&mut writer, &src, &exe_name, options)?;
    for doc in ["LICENSE", "THIRD_PARTY_NOTICES.md"] {
        let doc_path = root.join(doc);
        if doc_path.is_file() {
            add_file_to_zip(&mut writer, &doc_path, doc, options)?;
        }
    }
    let helper_license = dist_dir.join("WINDOWS-REDIRECTOR-LICENSE.txt");
    if cfg!(all(windows, target_arch = "x86_64")) {
        add_file_to_zip(
            &mut writer,
            &helper_license,
            "WINDOWS-REDIRECTOR-LICENSE.txt",
            options,
        )?;
    }
    writer
        .finish()
        .with_context(|| format!("failed to finalize {}", dst.display()))?;
    output::info(&format!("dist cli: {}", dst.display()));
    Ok(())
}

fn build_installers(root: &Path, dist_dir: &Path, version: &str) -> Result<()> {
    if !cfg!(windows) {
        bail!("Windows NSIS installer build is only supported on Windows");
    }
    let makensis = find_makensis().ok_or_else(|| {
        anyhow::anyhow!(
            "makensis not found in PATH or Program Files; install NSIS to build Windows installers"
        )
    })?;

    run_cargo(
        root,
        &["build", "-p", "mitmora-desktop", "--release", "--locked"],
    )?;
    run_cargo(
        root,
        &["build", "-p", "mitmora-cli", "--release", "--locked"],
    )?;

    let desktop_exe = root
        .join("target")
        .join("release")
        .join("mitmora-desktop.exe");
    let cli_exe = root.join("target").join("release").join("mitmora.exe");
    sign_if_configured(&desktop_exe)?;
    sign_if_configured(&cli_exe)?;
    let out_file = dist_dir.join(format!("Mitmora_{version}_x64-setup.exe"));
    let script = root.join("packaging").join("installer.nsi");

    output::step(&format!("{} {}", makensis.display(), script.display()));
    let status = Command::new(&makensis)
        .current_dir(root)
        .args(["/INPUTCHARSET", "UTF8"])
        .arg(format!("/DAPP_VERSION={version}"))
        .arg(format!("/DDIST_EXE={}", desktop_exe.display()))
        .arg(format!("/DDIST_CLI_EXE={}", cli_exe.display()))
        .arg(format!("/DOUT_FILE={}", out_file.display()))
        .arg(&script)
        .status()
        .with_context(|| format!("failed to start `{}`", makensis.display()))?;
    if !status.success() {
        bail!("makensis failed with {status}");
    }
    sign_if_configured(&out_file)?;
    output::info(&format!("dist installer: {}", out_file.display()));
    build_msi(root, dist_dir, version, &desktop_exe, &cli_exe)?;
    Ok(())
}

fn build_msi(
    root: &Path,
    dist_dir: &Path,
    version: &str,
    desktop: &Path,
    cli: &Path,
) -> Result<()> {
    let msi_version = version
        .split(['-', '+'])
        .next()
        .context("missing MSI version")?;
    for (culture, language) in [("en-US", "1033"), ("zh-CN", "2052")] {
        let out = dist_dir.join(format!("Mitmora_{version}_x64_{culture}.msi"));
        let mut wix = if let Some(dll) = std::env::var_os("MITMORA_WIX_DLL") {
            let mut command = Command::new("dotnet");
            command.arg(dll);
            command
        } else {
            Command::new("wix")
        };
        let status = wix
            .current_dir(root)
            .args(["build", "-arch", "x64", "-culture", culture])
            .args([
                "-ext",
                "WixToolset.UI.wixext",
                "-ext",
                "WixToolset.Util.wixext",
            ])
            .arg("-loc")
            .arg(format!("packaging/installer.{culture}.wxl"))
            .args([
                "-d",
                &format!("AppVersion={msi_version}"),
                "-d",
                &format!("LanguageId={language}"),
            ])
            .arg("-d")
            .arg(format!("DesktopExe={}", desktop.display()))
            .arg("-d")
            .arg(format!("CliExe={}", cli.display()))
            .arg("-pdbtype")
            .arg("none")
            .arg("-o")
            .arg(&out)
            .arg("packaging/installer.wxs")
            .status()
            .context(
                "cannot start WiX 4; install the wix tool (plus WixToolset.UI.wixext and \
                 WixToolset.Util.wixext) or set MITMORA_WIX_DLL",
            )?;
        if !status.success() {
            bail!("WiX build for {culture} failed with {status}");
        }
        sign_if_configured(&out)?;
        output::info(&format!("dist installer: {}", out.display()));
    }
    Ok(())
}

fn sign_if_configured(path: &Path) -> Result<()> {
    let Ok(thumbprint) = std::env::var("MITMORA_SIGN_THUMBPRINT") else {
        return Ok(());
    };
    if thumbprint.len() != 40 || !thumbprint.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("MITMORA_SIGN_THUMBPRINT must contain the certificate's 40-character thumbprint");
    }
    let timestamp = std::env::var("MITMORA_SIGN_TIMESTAMP")
        .unwrap_or_else(|_| "http://timestamp.digicert.com".into());
    let signtool = std::env::var_os("MITMORA_SIGNTOOL").unwrap_or_else(|| "signtool.exe".into());
    let status = Command::new(&signtool)
        .args([
            "sign",
            "/sha1",
            &thumbprint,
            "/fd",
            "SHA256",
            "/tr",
            &timestamp,
            "/td",
            "SHA256",
        ])
        .arg(path)
        .status()
        .context("cannot start Windows SDK SignTool")?;
    if !status.success() {
        bail!("signing {} failed with {status}", path.display());
    }
    let status = Command::new(&signtool)
        .args(["verify", "/pa", "/tw"])
        .arg(path)
        .status()?;
    if !status.success() {
        bail!(
            "signature verification for {} failed with {status}",
            path.display()
        );
    }
    Ok(())
}

/// Runs non-destructive smoke tests against release artifacts in `dir` (`docs/PACKAGING.md` §5).
pub(crate) fn smoke(dir: &Path) -> Result<()> {
    if !dir.is_dir() {
        bail!("dist directory does not exist: {}", dir.display());
    }

    let mut checked = 0usize;
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .with_context(|| format!("failed to read {}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file())
        .collect();
    entries.sort();

    for path in entries {
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.starts_with("Mitmora_") && name.contains("-portable") {
            smoke_portable(&path)?;
            checked += 1;
        } else if name.starts_with("mitmora-cli_") && name.ends_with(".zip") {
            smoke_cli_zip(&path)?;
            checked += 1;
        } else if name.starts_with("Mitmora_") && name.ends_with("-setup.exe") {
            smoke_installer(&path)?;
            checked += 1;
        } else if name.starts_with("Mitmora_") && name.ends_with(".msi") {
            let mut signature = [0; 8];
            File::open(&path)?.read_exact(&mut signature)?;
            if signature != [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1] {
                bail!("{} is not an MSI container", path.display());
            }
            output::info(&format!("smoke MSI: {}", path.display()));
            checked += 1;
        }
    }

    if checked == 0 {
        bail!(
            "no release artifacts found to smoke-test in {}",
            dir.display()
        );
    }
    output::info(&format!("smoke: {checked} artifact(s) passed"));
    Ok(())
}

fn smoke_portable(exe: &Path) -> Result<()> {
    output::step(&format!("smoke portable: {} --version", exe.display()));
    let out = Command::new(exe)
        .arg("--version")
        .output()
        .with_context(|| format!("failed to execute {}", exe.display()))?;
    if !out.status.success() {
        bail!(
            "{} --version failed with {}: {}",
            exe.display(),
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !stdout.contains("mitmora-desktop") || !stdout.contains("(portable)") {
        bail!(
            "unexpected `--version` output from {}: {:?}",
            exe.display(),
            stdout.trim()
        );
    }
    Ok(())
}

fn smoke_cli_zip(archive_path: &Path) -> Result<()> {
    output::step(&format!("smoke cli archive: {}", archive_path.display()));
    let file = File::open(archive_path)
        .with_context(|| format!("failed to open {}", archive_path.display()))?;
    let mut archive = zip::ZipArchive::new(file)
        .with_context(|| format!("invalid zip archive {}", archive_path.display()))?;

    let temp_dir = std::env::temp_dir().join(format!(
        "mitmora-smoke-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    fs::create_dir_all(&temp_dir)?;
    let result = (|| -> Result<()> {
        let exe_name = bin_name("mitmora");
        let extracted = temp_dir.join(&exe_name);
        {
            let mut entry = archive
                .by_name(&exe_name)
                .with_context(|| format!("missing `{exe_name}` in {}", archive_path.display()))?;
            let mut out = File::create(&extracted)?;
            io::copy(&mut entry, &mut out)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&extracted, fs::Permissions::from_mode(0o755))?;
        }

        let ver = Command::new(&extracted).arg("--version").output()?;
        if !ver.status.success() {
            bail!("mitmora --version failed with {}", ver.status);
        }

        output::step("smoke cli: mitmora selftest");
        let selftest = Command::new(&extracted).arg("selftest").output()?;
        if !selftest.status.success() {
            bail!(
                "mitmora selftest failed with {}:\n{}\n{}",
                selftest.status,
                String::from_utf8_lossy(&selftest.stdout),
                String::from_utf8_lossy(&selftest.stderr)
            );
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&temp_dir);
    result
}

fn smoke_installer(installer: &Path) -> Result<()> {
    output::step(&format!("smoke installer header: {}", installer.display()));
    let mut file = File::open(installer)?;
    let mut magic = [0u8; 2];
    file.read_exact(&mut magic)?;
    if &magic != b"MZ" {
        bail!(
            "{} does not start with a valid PE MZ header",
            installer.display()
        );
    }
    Ok(())
}

/// Computes `SHA256SUMS.txt` for every release file in `dir`.
pub(crate) fn checksums(dir: &Path) -> Result<()> {
    if !dir.is_dir() {
        bail!("dist directory does not exist: {}", dir.display());
    }
    let mut files: Vec<(String, PathBuf)> = fs::read_dir(dir)
        .with_context(|| format!("failed to read {}", dir.display()))?
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let path = e.path();
            if !path.is_file() {
                return None;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            if name == "SHA256SUMS.txt" || name == "RELEASE_NOTES.md" {
                return None;
            }
            Some((name, path))
        })
        .collect();
    files.sort_by(|a, b| a.0.cmp(&b.0));
    if files.is_empty() {
        bail!("no release files found in {}", dir.display());
    }

    let mut manifest = String::new();
    for (name, path) in &files {
        let digest = sha256_file(path)?;
        manifest.push_str(&format!("{digest}  {name}\n"));
    }
    let out_path = dir.join("SHA256SUMS.txt");
    fs::write(&out_path, manifest.as_bytes())
        .with_context(|| format!("failed to write {}", out_path.display()))?;
    output::info(&format!(
        "checksums: wrote {} entries to {}",
        files.len(),
        out_path.display()
    ));
    Ok(())
}

fn workspace_version(root: &Path) -> Result<String> {
    let manifest_path = root.join("Cargo.toml");
    let content = fs::read_to_string(&manifest_path)
        .with_context(|| format!("failed to read {}", manifest_path.display()))?;
    parse_workspace_version(&content)
        .ok_or_else(|| anyhow::anyhow!("missing [workspace.package] version in Cargo.toml"))
}

fn parse_workspace_version(cargo_toml: &str) -> Option<String> {
    let mut in_section = false;
    for raw_line in cargo_toml.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_section = line == "[workspace.package]";
            continue;
        }
        if in_section && let Some(rest) = line.strip_prefix("version") {
            let rest = rest.trim_start();
            if let Some(val) = rest.strip_prefix('=') {
                let val = val.trim().trim_matches('"');
                if !val.is_empty() {
                    return Some(val.to_owned());
                }
            }
        }
    }
    None
}

fn run_cargo(root: &Path, args: &[&str]) -> Result<()> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    output::step(&format!("{cargo} {}", args.join(" ")));
    let status = Command::new(&cargo)
        .current_dir(root)
        .args(args)
        .status()
        .with_context(|| format!("failed to start `{cargo}`"))?;
    if !status.success() {
        bail!("`{cargo} {}` failed with {status}", args.join(" "));
    }
    Ok(())
}

pub(crate) fn bench(root: &Path) -> Result<()> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let status = Command::new(&cargo)
        .current_dir(root)
        .env("MITMORA_BENCH_REPORT", "1")
        .args([
            "test",
            "--release",
            "--locked",
            "-p",
            "mitmora-tests",
            "-p",
            "mitmora-ui",
            "--test",
            "performance",
            "--test",
            "kittest",
            "--test",
            "view_model",
            "performance_",
            "--",
            "--include-ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .status()?;
    if !status.success() {
        bail!("performance tests failed with {status}");
    }
    Ok(())
}

fn add_file_to_zip(
    writer: &mut zip::ZipWriter<File>,
    src: &Path,
    name: &str,
    options: SimpleFileOptions,
) -> Result<()> {
    writer
        .start_file(name, options)
        .with_context(|| format!("failed to add `{name}` to zip"))?;
    let mut f = File::open(src).with_context(|| format!("failed to open {}", src.display()))?;
    io::copy(&mut f, writer).with_context(|| format!("failed to write `{name}` into zip"))?;
    Ok(())
}

fn find_makensis() -> Option<PathBuf> {
    if Command::new("makensis")
        .arg("/VERSION")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return Some(PathBuf::from("makensis"));
    }
    for env_key in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Ok(base) = std::env::var(env_key) {
            let candidate = PathBuf::from(base).join("NSIS").join("makensis.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn bin_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_owned()
    }
}

/// Computes lowercase hex SHA-256 of a file with the workspace's `sha2` (the same
/// implementation the runtime uses to verify plugins and updates).
fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut hasher = sha2::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256_hex(input: &[u8]) -> String {
        hex_lower(&sha2::Sha256::digest(input))
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn verify_version_checks_tag_and_rejects_mismatch() {
        assert!(verify_version_str("0.1.0", "v0.1.0").is_ok());
        assert!(verify_version_str("0.1.0-beta.1", "v0.1.0-beta.1").is_ok());
        assert!(verify_version_str("0.1.0", "0.1.0").is_err());
        assert!(verify_version_str("0.1.0", "v0.2.0").is_err());
    }

    #[test]
    fn parse_workspace_version_reads_workspace_package() {
        let toml = "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"0.3.2\"\n";
        assert_eq!(parse_workspace_version(toml).as_deref(), Some("0.3.2"));
    }

    #[test]
    fn checksums_writes_sorted_sha256_manifest() {
        let dir = std::env::temp_dir().join(format!("mitmora-xtask-chk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("b.bin"), b"abc").unwrap();
        fs::write(dir.join("a.bin"), b"").unwrap();
        fs::write(dir.join("RELEASE_NOTES.md"), b"ignored").unwrap();

        checksums(&dir).unwrap();
        let text = fs::read_to_string(dir.join("SHA256SUMS.txt")).unwrap();
        assert_eq!(
            text,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  a.bin\n\
             ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  b.bin\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
