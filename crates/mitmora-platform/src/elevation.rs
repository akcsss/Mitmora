//! Process elevation inspection and explicit UAC relaunch helper (FR-SYS-005).
//!
//! `is_elevated()` is purely read-only and never triggers a UAC prompt. `relaunch_elevated()`
//! must only be called on explicit user action (never in automated tests).

use std::path::Path;

use crate::PlatformError;

/// Queries process elevation state and supports relaunching an executable with administrator
/// privileges when explicitly requested by the user.
pub trait Elevation: Send + Sync {
    /// Returns `true` if the current process runs with elevated/administrator privileges.
    fn is_elevated(&self) -> bool;

    /// Relaunches `exe` with `args` using OS elevation (`runas` on Windows).
    fn relaunch_elevated(&self, exe: &Path, args: &[String]) -> Result<(), PlatformError>;
}

/// Fallback implementation for unsupported operating systems.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnsupportedElevation;

impl Elevation for UnsupportedElevation {
    fn is_elevated(&self) -> bool {
        false
    }

    fn relaunch_elevated(&self, _exe: &Path, _args: &[String]) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported)
    }
}

/// Returns the default [`Elevation`] provider for the current OS.
pub fn default_elevation() -> Box<dyn Elevation> {
    #[cfg(windows)]
    {
        Box::new(WindowsElevation)
    }
    #[cfg(not(windows))]
    {
        Box::new(UnsupportedElevation)
    }
}

/// Windows token elevation inspection and `ShellExecuteW("runas")` relauncher.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsElevation;

#[cfg(windows)]
#[expect(
    unsafe_code,
    reason = "Win32 OpenProcessToken/GetTokenInformation and ShellExecuteW FFI"
)]
impl Elevation for WindowsElevation {
    fn is_elevated(&self) -> bool {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `OpenProcessToken` initializes
        // `token` on success.
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if opened == 0 || token.is_null() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned_len: u32 = 0;
        let size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
        // SAFETY: `token` is a valid query handle and `elevation` is a properly sized out buffer.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                size,
                &mut returned_len,
            )
        };
        // SAFETY: Close the opened process token handle unconditionally.
        unsafe {
            CloseHandle(token);
        }
        ok != 0 && elevation.TokenIsElevated != 0
    }

    fn relaunch_elevated(&self, exe: &Path, args: &[String]) -> Result<(), PlatformError> {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let verb: Vec<u16> = "runas\0".encode_utf16().collect();
        let file: Vec<u16> = format!("{}\0", exe.display()).encode_utf16().collect();
        let params_str = args
            .iter()
            .map(|a| {
                if a.contains(' ') {
                    format!("\"{}\"", a.replace('"', "\\\""))
                } else {
                    a.clone()
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        let params: Vec<u16> = format!("{params_str}\0").encode_utf16().collect();

        // SAFETY: All three strings are NUL-terminated UTF-16 slices live for the call duration.
        let code = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        } as isize;
        if code <= 32 {
            return Err(PlatformError::Elevation(format!(
                "ShellExecuteW(runas) failed with code {code}"
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_elevated_executes_without_prompting() {
        let _ = default_elevation().is_elevated();
    }
}
