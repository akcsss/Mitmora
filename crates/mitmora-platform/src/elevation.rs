//! Process elevation inspection (FR-SYS-005). It only reads and never causes a UAC prompt.

/// Queries process elevation state.
pub trait Elevation: Send + Sync {
    /// Returns `true` if the current process runs with elevated/administrator privileges.
    fn is_elevated(&self) -> bool;
}

/// Fallback implementation for unsupported operating systems.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnsupportedElevation;

impl Elevation for UnsupportedElevation {
    fn is_elevated(&self) -> bool {
        false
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

/// Windows token elevation inspection.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsElevation;

#[cfg(windows)]
#[expect(unsafe_code, reason = "Win32 OpenProcessToken/GetTokenInformation FFI")]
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_elevated_executes_without_prompting() {
        let _ = default_elevation().is_elevated();
    }
}
