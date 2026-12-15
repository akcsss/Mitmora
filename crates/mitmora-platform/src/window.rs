//! Win32 window activation for commands received while the UI is hidden.

use std::num::NonZeroIsize;

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetWindowThreadProcessId, IsIconic, IsWindowVisible, SW_RESTORE, SW_SHOW, SW_SHOWNOACTIVATE,
    ShowWindowAsync,
};

/// Shows a hidden or minimized top-level window belonging to this process.
///
/// The caller supplies the Win32 handle of its live UI window. Showing it asynchronously
/// also lets commands from a background thread wake the window. Set `activate` to false
/// when the window needs a frame to process a command without taking focus.
#[expect(unsafe_code, reason = "Win32 window visibility and activation FFI")]
pub fn show_native_window(handle: NonZeroIsize, activate: bool) {
    let window = handle.get() as HWND;
    let mut owner = 0;
    // SAFETY: the Win32 APIs check the opaque HWND. The process ID output is writable.
    unsafe {
        if GetWindowThreadProcessId(window, &mut owner) == 0 || owner != std::process::id() {
            return;
        }
        let minimized = IsIconic(window) != 0;
        if minimized || IsWindowVisible(window) == 0 {
            let show_command = match (activate, minimized) {
                (false, _) => SW_SHOWNOACTIVATE,
                (true, true) => SW_RESTORE,
                (true, false) => SW_SHOW,
            };
            ShowWindowAsync(window, show_command);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr::null_mut;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, DispatchMessageW, GetForegroundWindow, MSG, PM_REMOVE,
        PeekMessageW, WS_EX_TOOLWINDOW, WS_OVERLAPPEDWINDOW,
    };

    #[test]
    fn shows_a_hidden_window_without_an_egui_frame() {
        assert!(show_hidden_window(true));
    }

    #[test]
    fn wakes_a_hidden_window_without_stealing_focus() {
        assert!(show_hidden_window(false));
    }

    #[expect(
        unsafe_code,
        reason = "test creates and observes an off-screen Win32 window"
    )]
    fn show_hidden_window(activate: bool) -> bool {
        let class: Vec<u16> = "STATIC".encode_utf16().chain([0]).collect();
        // SAFETY: class is a terminated UTF-16 string, the remaining pointers are optional,
        // and this thread owns and destroys the window it creates.
        unsafe {
            let window = CreateWindowExW(
                WS_EX_TOOLWINDOW,
                class.as_ptr(),
                std::ptr::null(),
                WS_OVERLAPPEDWINDOW,
                -32000,
                -32000,
                100,
                100,
                null_mut(),
                null_mut(),
                null_mut(),
                std::ptr::null(),
            );
            let handle = NonZeroIsize::new(window as isize).expect("test window");
            let initially_hidden = IsWindowVisible(window) == 0;
            show_native_window(handle, activate);
            let mut msg = MSG::default();
            while PeekMessageW(&mut msg, window, 0, 0, PM_REMOVE) != 0 {
                DispatchMessageW(&msg);
            }
            let now_visible = IsWindowVisible(window) != 0;
            let focused = GetForegroundWindow() == window;
            DestroyWindow(window);
            initially_hidden && now_visible && (activate || !focused)
        }
    }
}
