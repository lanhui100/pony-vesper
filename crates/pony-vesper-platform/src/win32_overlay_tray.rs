//! Native Windows overlay window (`SetWindowDisplayAffinity`, `WS_EX_*`) and system tray
//! (`Shell_NotifyIconW` on an `HWND_MESSAGE` thread) implementations.
//!
//! Pure-`std` tooltip/status formatting helpers are always compiled and unit-tested.
//! Win32 FFI implementations are gated under `#[cfg(all(feature = "os-native", target_os = "windows"))]`.

use crate::driver::TrayStatus;

/// Formats a concise Windows tray tooltip string (always fits within `NOTIFYICONDATAW.szTip[128]`).
pub fn tray_tooltip_for_status(status: TrayStatus) -> &'static str {
    match status {
        TrayStatus::Idle => "Pony Vesper — Idle",
        TrayStatus::Listening => "Pony Vesper — Listening",
        TrayStatus::Working => "Pony Vesper — Working",
        TrayStatus::Paused => "Pony Vesper — Paused",
    }
}

/// Encodes a Rust string into a NUL-terminated UTF-16 buffer of fixed capacity `N`, truncating safely.
pub fn encode_utf16_fixed<const N: usize>(text: &str) -> [u16; N] {
    let mut out = [0u16; N];
    if N == 0 {
        return out;
    }
    let max_units = N - 1;
    let mut i = 0;
    for ch in text.chars() {
        let mut buf = [0u16; 2];
        let encoded = ch.encode_utf16(&mut buf);
        if i + encoded.len() > max_units {
            break;
        }
        for &u in &*encoded {
            out[i] = u;
            i += 1;
        }
    }
    out[i] = 0;
    out
}

#[cfg(all(feature = "os-native", target_os = "windows"))]
mod win32_impl {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::{self, SyncSender};
    use std::thread::{self, JoinHandle};

    use super::{encode_utf16_fixed, tray_tooltip_for_status};
    use crate::driver::{OverlayWindowExt, PlatformError, TrayAdapter, TrayStatus};

    type Hwnd = *mut c_void;
    type Hinstance = *mut c_void;
    type Hicon = *mut c_void;

    const GWL_EXSTYLE: i32 = -20;
    const WS_EX_TRANSPARENT: isize = 0x0000_0020;
    const WS_EX_TOOLWINDOW: isize = 0x0000_0080;
    const WS_EX_LAYERED: isize = 0x0008_0000;
    const WS_EX_NOACTIVATE: isize = 0x0800_0000;

    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;

    const SW_HIDE: i32 = 0;
    const SW_SHOWNOACTIVATE: i32 = 4;

    const WDA_NONE: u32 = 0x0000_0000;
    const WDA_MONITOR: u32 = 0x0000_0001;
    const WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;

    const HWND_MESSAGE: isize = -3;
    const IDI_APPLICATION: usize = 32512;

    const NIM_ADD: u32 = 0x0000_0000;
    const NIM_MODIFY: u32 = 0x0000_0001;
    const NIM_DELETE: u32 = 0x0000_0002;

    const NIF_ICON: u32 = 0x0000_0002;
    const NIF_TIP: u32 = 0x0000_0004;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct NotifyIconDataW {
        cb_size: u32,
        hwnd: Hwnd,
        u_id: u32,
        u_flags: u32,
        u_callback_message: u32,
        h_icon: Hicon,
        sz_tip: [u16; 128],
        dw_state: u32,
        dw_state_mask: u32,
        sz_info: [u16; 256],
        u_timeout_or_version: u32,
        sz_info_title: [u16; 64],
        dw_info_flags: u32,
        guid_item: Guid,
        h_balloon_icon: Hicon,
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(size_of::<NotifyIconDataW>() == 976);

    #[link(name = "user32")]
    extern "system" {
        #[cfg(target_pointer_width = "64")]
        fn GetWindowLongPtrW(hwnd: Hwnd, n_index: i32) -> isize;
        #[cfg(target_pointer_width = "64")]
        fn SetWindowLongPtrW(hwnd: Hwnd, n_index: i32, dw_new_long: isize) -> isize;
        #[cfg(target_pointer_width = "32")]
        fn GetWindowLongW(hwnd: Hwnd, n_index: i32) -> isize;
        #[cfg(target_pointer_width = "32")]
        fn SetWindowLongW(hwnd: Hwnd, n_index: i32, dw_new_long: isize) -> isize;

        fn SetWindowPos(
            hwnd: Hwnd,
            hwnd_insert_after: Hwnd,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            u_flags: u32,
        ) -> i32;
        fn ShowWindow(hwnd: Hwnd, n_cmd_show: i32) -> i32;
        fn SetWindowDisplayAffinity(hwnd: Hwnd, dw_affinity: u32) -> i32;
        fn LoadIconW(h_instance: Hinstance, lp_icon_name: *const u16) -> Hicon;
        fn CreateWindowExW(
            dw_ex_style: u32,
            lp_class_name: *const u16,
            lp_window_name: *const u16,
            dw_style: u32,
            x: i32,
            y: i32,
            n_width: i32,
            n_height: i32,
            hwnd_parent: Hwnd,
            h_menu: *mut c_void,
            h_instance: Hinstance,
            lp_param: *mut c_void,
        ) -> Hwnd;
        fn DestroyWindow(hwnd: Hwnd) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn Shell_NotifyIconW(dw_message: u32, lp_data: *const NotifyIconDataW) -> i32;
    }

    unsafe fn get_ex_style(hwnd: Hwnd) -> isize {
        #[cfg(target_pointer_width = "64")]
        {
            GetWindowLongPtrW(hwnd, GWL_EXSTYLE)
        }
        #[cfg(target_pointer_width = "32")]
        {
            GetWindowLongW(hwnd, GWL_EXSTYLE)
        }
    }

    unsafe fn set_ex_style(hwnd: Hwnd, style: isize) {
        #[cfg(target_pointer_width = "64")]
        {
            let _ = SetWindowLongPtrW(hwnd, GWL_EXSTYLE, style);
        }
        #[cfg(target_pointer_width = "32")]
        {
            let _ = SetWindowLongW(hwnd, GWL_EXSTYLE, style);
        }
        let _ = SetWindowPos(
            hwnd,
            null_mut(),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        );
    }

    /// Real Win32 overlay window adapter using `SetWindowDisplayAffinity` and `WS_EX_*`.
    ///
    /// When no HWND is bound (`hwnd == 0`), `set_exclude_from_capture` fails safe by returning
    /// `Ok(false)` so `CaptureHideGuard` runs rather than assuming native capture exclusion.
    pub struct Win32OverlayWindow {
        hwnd: AtomicUsize,
    }

    impl Win32OverlayWindow {
        pub fn unbound() -> Self {
            Self {
                hwnd: AtomicUsize::new(0),
            }
        }

        pub fn new(hwnd: usize) -> Self {
            Self {
                hwnd: AtomicUsize::new(hwnd),
            }
        }

        pub fn bind_hwnd(&self, hwnd: usize) {
            self.hwnd.store(hwnd, Ordering::SeqCst);
        }

        fn current_hwnd(&self) -> Option<Hwnd> {
            let raw = self.hwnd.load(Ordering::SeqCst);
            if raw == 0 {
                None
            } else {
                Some(raw as Hwnd)
            }
        }
    }

    impl OverlayWindowExt for Win32OverlayWindow {
        fn set_non_activating(&self, enabled: bool) -> Result<(), PlatformError> {
            let Some(hwnd) = self.current_hwnd() else {
                return Ok(());
            };
            // SAFETY: Applies documented extended window styles and notifies DWM via SWP_FRAMECHANGED.
            unsafe {
                let mut ex = get_ex_style(hwnd);
                if enabled {
                    ex |= WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW;
                } else {
                    ex &= !(WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW);
                }
                set_ex_style(hwnd, ex);
            }
            Ok(())
        }

        fn set_click_through(&self, enabled: bool) -> Result<(), PlatformError> {
            let Some(hwnd) = self.current_hwnd() else {
                return Ok(());
            };
            // SAFETY: Toggles WS_EX_LAYERED | WS_EX_TRANSPARENT on the bound overlay HWND.
            unsafe {
                let mut ex = get_ex_style(hwnd);
                if enabled {
                    ex |= WS_EX_LAYERED | WS_EX_TRANSPARENT;
                } else {
                    ex &= !WS_EX_TRANSPARENT;
                }
                set_ex_style(hwnd, ex);
            }
            Ok(())
        }

        fn set_exclude_from_capture(&self, enabled: bool) -> Result<bool, PlatformError> {
            let Some(hwnd) = self.current_hwnd() else {
                // Fail safe: no HWND bound, so caller must NOT assume native capture exclusion.
                return Ok(false);
            };
            // SAFETY: Calls SetWindowDisplayAffinity with documented WDA_* constants.
            unsafe {
                if !enabled {
                    return Ok(SetWindowDisplayAffinity(hwnd, WDA_NONE) != 0);
                }
                if SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) != 0 {
                    return Ok(true);
                }
                // Fallback for Windows 10 builds prior to 2004.
                if SetWindowDisplayAffinity(hwnd, WDA_MONITOR) != 0 {
                    return Ok(true);
                }
            }
            Ok(false)
        }

        fn hide_for_capture(&self) -> Result<(), PlatformError> {
            if let Some(hwnd) = self.current_hwnd() {
                // SAFETY: Hides the bound overlay HWND without changing foreground focus.
                unsafe {
                    let _ = ShowWindow(hwnd, SW_HIDE);
                }
            }
            Ok(())
        }

        fn restore_after_capture(&self) -> Result<(), PlatformError> {
            if let Some(hwnd) = self.current_hwnd() {
                // SAFETY: Restores the bound overlay HWND without stealing focus.
                unsafe {
                    let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                }
            }
            Ok(())
        }
    }

    enum TrayCommand {
        SetStatus(TrayStatus),
        Shutdown,
    }

    /// Real Win32 system tray adapter backed by `Shell_NotifyIconW` on an `HWND_MESSAGE` worker.
    pub struct Win32TrayAdapter {
        tx: Option<SyncSender<TrayCommand>>,
        join_handle: Option<JoinHandle<()>>,
        available: bool,
    }

    impl Win32TrayAdapter {
        pub fn new() -> Self {
            let (tx, rx) = mpsc::sync_channel::<TrayCommand>(16);
            let (ready_tx, ready_rx) = mpsc::sync_channel::<bool>(1);

            let handle = thread::Builder::new()
                .name("vesper-win32-tray".to_string())
                .spawn(move || {
                    // Use built-in "STATIC" class under HWND_MESSAGE so no custom WNDCLASS registration is needed.
                    let class_name: [u16; 7] = [
                        b'S' as u16,
                        b'T' as u16,
                        b'A' as u16,
                        b'T' as u16,
                        b'I' as u16,
                        b'C' as u16,
                        0,
                    ];
                    // SAFETY: Creates a hidden message-only window owned by this worker thread.
                    let hwnd = unsafe {
                        CreateWindowExW(
                            0,
                            class_name.as_ptr(),
                            null(),
                            0,
                            0,
                            0,
                            0,
                            0,
                            HWND_MESSAGE as Hwnd,
                            null_mut(),
                            null_mut(),
                            null_mut(),
                        )
                    };
                    if hwnd.is_null() {
                        let _ = ready_tx.send(false);
                        return;
                    }

                    // Load shared system application icon (does not require DestroyIcon).
                    // SAFETY: LoadIconW with null hInstance and IDI_APPLICATION returns a shared icon.
                    let icon = unsafe { LoadIconW(null_mut(), IDI_APPLICATION as *const u16) };

                    let mut nid = NotifyIconDataW {
                        cb_size: size_of::<NotifyIconDataW>() as u32,
                        hwnd,
                        u_id: 1,
                        u_flags: NIF_ICON | NIF_TIP,
                        u_callback_message: 0,
                        h_icon: icon,
                        sz_tip: encode_utf16_fixed(tray_tooltip_for_status(TrayStatus::Idle)),
                        dw_state: 0,
                        dw_state_mask: 0,
                        sz_info: [0; 256],
                        u_timeout_or_version: 0,
                        sz_info_title: [0; 64],
                        dw_info_flags: 0,
                        guid_item: Guid {
                            data1: 0,
                            data2: 0,
                            data3: 0,
                            data4: [0; 8],
                        },
                        h_balloon_icon: null_mut(),
                    };

                    // SAFETY: `nid.cb_size` matches exact struct size and `hwnd` is valid.
                    let added = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) != 0 };
                    let _ = ready_tx.send(added);

                    while let Ok(cmd) = rx.recv() {
                        match cmd {
                            TrayCommand::SetStatus(status) => {
                                if added {
                                    nid.u_flags = NIF_TIP;
                                    nid.sz_tip =
                                        encode_utf16_fixed(tray_tooltip_for_status(status));
                                    // SAFETY: Updates tooltip on active tray icon.
                                    unsafe {
                                        let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
                                    }
                                }
                            }
                            TrayCommand::Shutdown => break,
                        }
                    }

                    // SAFETY: Clean teardown of tray icon and message-only window.
                    unsafe {
                        if added {
                            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
                        }
                        let _ = DestroyWindow(hwnd);
                    }
                })
                .ok();

            let available = ready_rx.recv().unwrap_or(false);
            Self {
                tx: Some(tx),
                join_handle: handle,
                available,
            }
        }
    }

    impl Default for Win32TrayAdapter {
        fn default() -> Self {
            Self::new()
        }
    }

    impl TrayAdapter for Win32TrayAdapter {
        fn set_status(&self, status: TrayStatus) -> Result<(), PlatformError> {
            if !self.available {
                return Ok(());
            }
            if let Some(ref tx) = self.tx {
                let _ = tx.try_send(TrayCommand::SetStatus(status));
            }
            Ok(())
        }

        fn is_available(&self) -> bool {
            self.available
        }
    }

    impl Drop for Win32TrayAdapter {
        fn drop(&mut self) {
            if let Some(tx) = self.tx.take() {
                let _ = tx.try_send(TrayCommand::Shutdown);
                drop(tx);
            }
            if let Some(handle) = self.join_handle.take() {
                let _ = handle.join();
            }
        }
    }
}

#[cfg(all(feature = "os-native", target_os = "windows"))]
pub use win32_impl::{Win32OverlayWindow, Win32TrayAdapter};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_tooltip_and_utf16_fixed_encoding_respect_bounds_and_surrogates() {
        assert_eq!(
            tray_tooltip_for_status(TrayStatus::Idle),
            "Pony Vesper — Idle"
        );
        assert_eq!(
            tray_tooltip_for_status(TrayStatus::Working),
            "Pony Vesper — Working"
        );

        let encoded = encode_utf16_fixed::<4>("a😀b");
        // Buffer has capacity 4 (max 3 units + NUL): 'a' (1) + '😀' (2) = 3 units + NUL.
        assert_eq!(encoded[0], b'a' as u16);
        assert_eq!(encoded[3], 0);
        assert_eq!(String::from_utf16_lossy(&encoded[..3]), "a😀");

        // Buffer of size 3 (max 2 units + NUL): 'a' (1) fits, '😀' (2) must NOT be split!
        let small = encode_utf16_fixed::<3>("a😀");
        assert_eq!(small, [b'a' as u16, 0, 0]);
    }
}
