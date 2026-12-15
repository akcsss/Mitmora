//! Native fatal-error dialog for GUI processes without a console (release desktop build).

/// Shows a blocking native error dialog with `title` and `message`.
///
/// On Windows this uses `MessageBoxW`; on other platforms it writes to stderr. Intended only
/// for unrecoverable startup failures, so the user sees why the app did not open.
pub fn show_fatal_error(title: &str, message: &str) {
    #[cfg(windows)]
    {
        show_windows(title, message);
    }
    #[cfg(not(windows))]
    {
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), "{title}: {message}");
    }
}

#[cfg(windows)]
#[expect(unsafe_code, reason = "Win32 MessageBoxW FFI")]
fn show_windows(title: &str, message: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
    let title: Vec<u16> = title.encode_utf16().chain(Some(0)).collect();
    let message: Vec<u16> = message.encode_utf16().chain(Some(0)).collect();
    // SAFETY: both buffers are valid NUL-terminated UTF-16 strings that outlive the call; a
    // null owner window is permitted.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            message.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}
