//! Windows installation discovery and process waiting for the desktop updater.

use std::ffi::{OsStr, OsString};
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, INFINITE, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY};

const UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";

/// How the running desktop executable was installed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsInstallation {
    /// Current-user NSIS installation.
    Setup,
    /// Per-machine MSI, with its installed product language.
    Msi(u32),
}

/// Finds the registered installation that owns this executable.
pub fn windows_installation(exe: &Path) -> Option<WindowsInstallation> {
    let folder = exe.parent()?.canonicalize().ok()?;
    let owns_exe = |key: &RegKey| {
        key.get_value::<String, _>("InstallLocation")
            .ok()
            .and_then(|location| Path::new(&location).canonicalize().ok())
            .is_some_and(|location| location == folder)
    };
    if RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(format!(r"{UNINSTALL}\Mitmora"))
        .is_ok_and(|key| owns_exe(&key))
    {
        return Some(WindowsInstallation::Setup);
    }
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(UNINSTALL, KEY_READ | KEY_WOW64_64KEY)
        .ok()?;
    machine.enum_keys().flatten().find_map(|id| {
        let key = machine
            .open_subkey_with_flags(id, KEY_READ | KEY_WOW64_64KEY)
            .ok()?;
        let is_msi = key.get_value::<u32, _>("WindowsInstaller").ok() == Some(1);
        let is_mitmora =
            key.get_value::<String, _>("DisplayName").ok().as_deref() == Some("Mitmora");
        (is_msi && is_mitmora && owns_exe(&key))
            .then(|| WindowsInstallation::Msi(key.get_value("Language").unwrap_or(1033)))
    })
}

/// Waits for the process holding the old executable to exit.
#[expect(unsafe_code, reason = "Win32 process handle acquisition")]
pub fn wait_for_update_process(pid: u32) -> io::Result<()> {
    // SAFETY: OpenProcess validates the PID and returns a handle owned by this process.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        let error = io::Error::last_os_error();
        // The process can already be gone before the helper starts.
        return if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
            Ok(())
        } else {
            Err(error)
        };
    }
    // SAFETY: OpenProcess returned a new, non-null process handle.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    wait(&handle, 30_000)
}

#[expect(unsafe_code, reason = "Win32 wait on an owned process handle")]
fn wait(handle: &OwnedHandle, timeout_ms: u32) -> io::Result<()> {
    // SAFETY: The owned process handle stays open for the entire wait.
    match unsafe { WaitForSingleObject(handle.as_raw_handle(), timeout_ms) } {
        WAIT_OBJECT_0 => Ok(()),
        WAIT_TIMEOUT => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Process did not exit",
        )),
        _ => Err(io::Error::last_os_error()),
    }
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

/// Runs the verified per-machine package using Windows Installer and waits for it.
#[expect(
    unsafe_code,
    reason = "Win32 elevation, wait handle and installer exit code"
)]
pub fn install_windows_msi(package: &Path, install_dir: &Path) -> io::Result<()> {
    let system_root = std::env::var_os("SystemRoot").ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "Windows SystemRoot is unavailable")
    })?;
    let executable = PathBuf::from(system_root).join(r"System32\msiexec.exe");
    let executable = wide(executable.as_os_str());
    let verb = wide(OsStr::new("runas"));
    // Both values are filesystem paths. Windows paths cannot contain double quotes.
    let mut arguments = OsString::from("/i \"");
    arguments.push(package);
    arguments.push("\" /quiet /norestart INSTALLFOLDER=\"");
    arguments.push(install_dir);
    arguments.push("\"");
    let arguments = wide(&arguments);
    let mut request = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: verb.as_ptr(),
        lpFile: executable.as_ptr(),
        lpParameters: arguments.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    // SAFETY: The request and NUL-terminated argument buffers remain valid for the call.
    if unsafe { ShellExecuteExW(&mut request) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if request.hProcess.is_null() {
        return Err(io::Error::other(
            "Windows Installer did not return a process",
        ));
    }
    // SAFETY: SEE_MASK_NOCLOSEPROCESS transfers this new process handle to the caller.
    let process = unsafe { OwnedHandle::from_raw_handle(request.hProcess) };
    wait(&process, INFINITE)?;
    let mut exit_code = 0;
    // SAFETY: The process handle and writable exit code are both valid.
    if unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut exit_code) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // 0 = ERROR_SUCCESS, 3010 = ERROR_SUCCESS_REBOOT_REQUIRED, 1641 = ERROR_SUCCESS_REBOOT_INITIATED.
    if matches!(exit_code, 0 | 3010 | 1641) {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(exit_code as i32))
    }
}
