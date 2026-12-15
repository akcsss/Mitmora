use crate::{CaptureError, CaptureServer};

/// An available process for the Windows process picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureProcess {
    /// Operating system process identifier.
    pub pid: u32,
    /// Executable file name.
    pub name: String,
}

/// Whether this build contains the Windows helper and supports local capture.
pub fn local_capture_available() -> bool {
    cfg!(all(windows, target_arch = "x86_64", embedded_redirector))
}

/// Enumerates Windows process IDs using the upstream process APIs.
pub fn capture_processes() -> Vec<CaptureProcess> {
    #[cfg(windows)]
    {
        use mitmproxy::processes::bench::{enumerate_pids, get_process_name};
        let self_pid = std::process::id();
        let mut processes: Vec<_> = enumerate_pids()
            .unwrap_or_default()
            .into_iter()
            .filter(|&pid| pid != self_pid)
            .filter_map(|pid| {
                let path = get_process_name(pid).ok()?;
                Some(CaptureProcess {
                    pid,
                    name: path.file_name()?.to_string_lossy().into_owned(),
                })
            })
            .collect();
        processes.sort_unstable_by(|a, b| (&a.name, a.pid).cmp(&(&b.name, b.pid)));
        processes
    }
    #[cfg(not(windows))]
    Vec::new()
}

impl CaptureServer {
    /// Starts the independently elevated Windows helper for an explicit process selector.
    pub async fn local(selector: &str) -> Result<Self, CaptureError> {
        if !local_capture_available() {
            let reason = if cfg!(windows) {
                "Windows process capture requires an x64 build with the redirector embedded"
            } else {
                "local process capture is currently supported on Windows x64 only"
            };
            return Err(CaptureError::Source(reason.into()));
        }
        if !valid_selector(selector) {
            return Err(CaptureError::Source(
                "select a process name or PID to start local capture".into(),
            ));
        }
        #[cfg(all(windows, target_arch = "x86_64", embedded_redirector))]
        {
            use mitmproxy::intercept_conf::InterceptConf;
            use mitmproxy::packet_sources::windows::WindowsConf;

            let selector = format!("{selector},!{}", std::process::id());
            let intercept = InterceptConf::try_from(selector.as_str())
                .map_err(|err| CaptureError::Source(err.to_string()))?;
            let helper = unpack_helper().map_err(|err| CaptureError::Source(err.to_string()))?;
            let executable_path = helper.path().join("windows-redirector.exe");
            let (mut server, conf) = Self::start(WindowsConf { executable_path }).await?;
            server.keep_helper(helper);
            conf.send(intercept)
                .map_err(|_| CaptureError::Source("Windows redirector stopped".into()))?;
            Ok(server)
        }
        #[cfg(not(all(windows, target_arch = "x86_64", embedded_redirector)))]
        Err(CaptureError::Source(
            "Windows redirector is unavailable".into(),
        ))
    }
}

fn valid_selector(selector: &str) -> bool {
    let mut parts = selector.split(',').map(str::trim);
    parts
        .next()
        .is_some_and(|first| !first.is_empty() && !first.starts_with('!'))
        && parts.all(|part| !part.trim_start_matches('!').is_empty())
}

#[cfg(all(windows, target_arch = "x86_64", embedded_redirector))]
fn unpack_helper() -> std::io::Result<tempfile::TempDir> {
    use std::fs::File;
    use std::io::{self, Cursor};

    const WHEEL: &[u8] = include_bytes!("../assets/mitmproxy_windows-0.12.16-py3-none-any.whl");
    let helper = tempfile::Builder::new()
        .prefix("mitmora-redirector-")
        .tempdir()?;
    let mut wheel = zip::ZipArchive::new(Cursor::new(WHEEL))?;
    for name in [
        "windows-redirector.exe",
        "WinDivert.dll",
        "WinDivert64.sys",
        "LICENSE",
    ] {
        let mut file = wheel.by_name(&format!("mitmproxy_windows/{name}"))?;
        let mut output = File::create_new(helper.path().join(name))?;
        io::copy(&mut file, &mut output)?;
    }
    Ok(helper)
}

#[cfg(test)]
mod tests {
    #[test]
    fn local_capture_requires_an_explicit_include() {
        assert!(!super::valid_selector(""));
        assert!(!super::valid_selector("!chrome"));
        assert!(!super::valid_selector("chrome,"));
        assert!(super::valid_selector("chrome"));
        assert!(super::valid_selector("1234,!another.exe"));
    }

    #[cfg(all(windows, target_arch = "x86_64", embedded_redirector))]
    #[test]
    fn helper_unpacks_without_launching_or_installing_anything() {
        let helper = super::unpack_helper().unwrap();
        for name in ["windows-redirector.exe", "WinDivert.dll", "WinDivert64.sys"] {
            let bytes = std::fs::read(helper.path().join(name)).unwrap();
            assert!(bytes.starts_with(b"MZ"));
        }
        assert!(helper.path().join("LICENSE").is_file());
    }
}
