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

/// Converts an `0xRRGGBB` RGB value into a Win32 GDI `COLORREF` (`0x00BBGGRR`).
/// Chroma key (`COLORREF` BGR) reserved for `LWA_COLORKEY` transparency in `Win32InkOverlay`.
pub const INK_CHROMA_KEY_BGR: u32 = 0x0001_0001;

pub fn ink_color_bgr(rgb: u32) -> u32 {
    let r = (rgb >> 16) & 0xFF;
    let g = (rgb >> 8) & 0xFF;
    let b = rgb & 0xFF;
    let bgr = (b << 16) | (g << 8) | r;
    if bgr == INK_CHROMA_KEY_BGR {
        0x0002_0202
    } else {
        bgr
    }
}

/// Computes the top-left `(x, y)` origin for docking a `(win_w, win_h)` HUD capsule inside
/// a `(screen_w, screen_h)` primary display with `margin` pixels of padding.
/// `dock_code`: `0 = TopLeft`, `1 = TopCenter`, `2 = TopRight`, `3 = BottomCenter`.
pub fn compute_dock_origin(
    dock_code: u8,
    screen_w: i32,
    screen_h: i32,
    win_w: i32,
    win_h: i32,
    margin: i32,
) -> (i32, i32) {
    let sw = screen_w.max(1);
    let sh = screen_h.max(1);
    let ww = win_w.clamp(1, sw);
    let wh = win_h.clamp(1, sh);
    let m = margin.clamp(0, (sw / 4).min(sh / 4));
    match dock_code {
        0 => (m, m),
        2 => ((sw - ww - m).max(0), m),
        3 => (((sw - ww) / 2).max(0), (sh - wh - m).max(0)),
        _ => (((sw - ww) / 2).max(0), m),
    }
}

/// Clamps a desktop-space ink rectangle `(x, y, w, h)` into virtual-screen local coordinates
/// `(left, top, right, bottom)` for safe GDI rendering. Returns `None` if completely outside.
#[allow(clippy::too_many_arguments)]
pub fn clamp_ink_rect(
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    vx: i32,
    vy: i32,
    vw: i32,
    vh: i32,
) -> Option<(i32, i32, i32, i32)> {
    if vw <= 0 || vh <= 0 {
        return None;
    }
    let lx0 = i64::from(x) - i64::from(vx);
    let ly0 = i64::from(y) - i64::from(vy);
    let lx1 = lx0.saturating_add(i64::from(w.max(1)));
    let ly1 = ly0.saturating_add(i64::from(h.max(1)));
    let max_x = i64::from(vw);
    let max_y = i64::from(vh);
    if lx1 <= 0 || ly1 <= 0 || lx0 >= max_x || ly0 >= max_y {
        return None;
    }
    let cl0 = lx0.clamp(0, max_x.saturating_sub(1)) as i32;
    let ct0 = ly0.clamp(0, max_y.saturating_sub(1)) as i32;
    let cl1 = lx1.clamp(i64::from(cl0) + 1, max_x) as i32;
    let ct1 = ly1.clamp(i64::from(ct0) + 1, max_y) as i32;
    Some((cl0, ct0, cl1, ct1))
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

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct DockRect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }
    const _: () = assert!(size_of::<DockRect>() == 16);
    const SM_CXSCREEN: i32 = 0;
    const SM_CYSCREEN: i32 = 1;
    const SWP_NOSIZE_NOZORDER_NOACTIVATE: u32 = SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE;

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
        fn GetWindowRect(hwnd: Hwnd, lp_rect: *mut DockRect) -> i32;
        fn GetSystemMetrics(n_index: i32) -> i32;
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

        fn set_dock_position(&self, dock_code: u8) -> Result<(), PlatformError> {
            let Some(hwnd) = self.current_hwnd() else {
                return Ok(());
            };
            let mut rect = DockRect {
                left: 0,
                top: 0,
                right: 580,
                bottom: 72,
            };
            // SAFETY: `rect` is a valid stack-allocated RECT; `GetSystemMetrics` takes plain integer constants.
            let (rect_ok, sw, sh) = unsafe {
                let ok = GetWindowRect(hwnd, &mut rect) != 0;
                (
                    ok,
                    GetSystemMetrics(SM_CXSCREEN),
                    GetSystemMetrics(SM_CYSCREEN),
                )
            };
            if !rect_ok || sw <= 0 || sh <= 0 {
                return Ok(());
            }
            let win_w = rect.right.saturating_sub(rect.left).max(200);
            let win_h = rect.bottom.saturating_sub(rect.top).max(48);
            let (x, y) = super::compute_dock_origin(dock_code, sw, sh, win_w, win_h, 16);
            // SAFETY: Moves the bound overlay HWND without resizing, changing Z-order, or activating.
            unsafe {
                let _ = SetWindowPos(hwnd, null_mut(), x, y, 0, 0, SWP_NOSIZE_NOZORDER_NOACTIVATE);
            }
            Ok(())
        }
    }

    const NIF_MESSAGE: u32 = 0x0000_0001;
    const WM_TRAYICON: u32 = 0x8002;
    const WM_APP_TRAY_CMD: u32 = 0x8003;
    const WM_LBUTTONUP: isize = 0x0202;
    const WM_RBUTTONUP: isize = 0x0205;
    const WM_CONTEXTMENU: isize = 0x007B;
    const MF_STRING: u32 = 0x0000_0000;
    const MF_SEPARATOR: u32 = 0x0000_0800;
    const TPM_RIGHTBUTTON: u32 = 0x0002;
    const TPM_RETURNCMD: u32 = 0x0100;

    const MENU_ID_TOGGLE_HUD: u32 = 1001;
    const MENU_ID_TOGGLE_MUTE: u32 = 1002;
    const MENU_ID_SETTINGS: u32 = 1003;
    const MENU_ID_STOP: u32 = 1004;
    const MENU_ID_QUIT: u32 = 1005;

    type Hmenu = *mut c_void;

    #[link(name = "user32")]
    extern "system" {
        fn CreatePopupMenu() -> Hmenu;
        fn AppendMenuW(
            h_menu: Hmenu,
            u_flags: u32,
            u_id_new_item: usize,
            lp_new_item: *const u16,
        ) -> i32;
        fn TrackPopupMenu(
            h_menu: Hmenu,
            u_flags: u32,
            x: i32,
            y: i32,
            n_reserved: i32,
            hwnd: Hwnd,
            prc_rect: *const Rect,
        ) -> i32;
        fn DestroyMenu(h_menu: Hmenu) -> i32;
        fn GetCursorPos(lp_point: *mut Point) -> i32;
        fn SetForegroundWindow(hwnd: Hwnd) -> i32;
    }

    const WM_NULL: u32 = 0x0000;
    const WM_CANCELMODE: u32 = 0x001F;
    const WM_DISPLAYCHANGE: u32 = 0x007E;

    static TRAY_ACTION_QUEUE: std::sync::Mutex<
        Option<
            std::sync::Arc<
                std::sync::Mutex<std::collections::VecDeque<crate::driver::TrayMenuAction>>,
            >,
        >,
    > = std::sync::Mutex::new(None);

    fn push_tray_menu_action(action: crate::driver::TrayMenuAction) {
        if let Ok(g) = TRAY_ACTION_QUEUE.lock() {
            if let Some(ref q) = *g {
                if let Ok(mut dq) = q.lock() {
                    if dq.len() < 32 {
                        dq.push_back(action);
                    }
                }
            }
        }
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: Hwnd,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        match msg {
            WM_TRAYICON => {
                if l_param == WM_LBUTTONUP {
                    push_tray_menu_action(crate::driver::TrayMenuAction::ToggleHud);
                } else if l_param == WM_RBUTTONUP || l_param == WM_CONTEXTMENU {
                    let hmenu = CreatePopupMenu();
                    if !hmenu.is_null() {
                        let s_hud: Vec<u16> = "Show / Hide HUD\0".encode_utf16().collect();
                        let s_mute: Vec<u16> = "Mute / Unmute Voice\0".encode_utf16().collect();
                        let s_set: Vec<u16> = "Settings...\0".encode_utf16().collect();
                        let s_stop: Vec<u16> = "Emergency Stop\0".encode_utf16().collect();
                        let s_quit: Vec<u16> = "Quit Pony-Vesper\0".encode_utf16().collect();
                        let _ = AppendMenuW(
                            hmenu,
                            MF_STRING,
                            MENU_ID_TOGGLE_HUD as usize,
                            s_hud.as_ptr(),
                        );
                        let _ = AppendMenuW(
                            hmenu,
                            MF_STRING,
                            MENU_ID_TOGGLE_MUTE as usize,
                            s_mute.as_ptr(),
                        );
                        let _ = AppendMenuW(
                            hmenu,
                            MF_STRING,
                            MENU_ID_SETTINGS as usize,
                            s_set.as_ptr(),
                        );
                        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
                        let _ =
                            AppendMenuW(hmenu, MF_STRING, MENU_ID_STOP as usize, s_stop.as_ptr());
                        let _ =
                            AppendMenuW(hmenu, MF_STRING, MENU_ID_QUIT as usize, s_quit.as_ptr());
                        let mut pt = Point { x: 0, y: 0 };
                        let _ = GetCursorPos(&mut pt);
                        let _ = SetForegroundWindow(hwnd);
                        let cmd = TrackPopupMenu(
                            hmenu,
                            TPM_RIGHTBUTTON | TPM_RETURNCMD,
                            pt.x,
                            pt.y,
                            0,
                            hwnd,
                            null(),
                        ) as u32;
                        let _ = PostMessageW(hwnd, WM_NULL, 0, 0);
                        let _ = DestroyMenu(hmenu);
                        match cmd {
                            MENU_ID_TOGGLE_HUD => {
                                push_tray_menu_action(crate::driver::TrayMenuAction::ToggleHud);
                            }
                            MENU_ID_TOGGLE_MUTE => {
                                push_tray_menu_action(crate::driver::TrayMenuAction::ToggleMute);
                            }
                            MENU_ID_SETTINGS => {
                                push_tray_menu_action(crate::driver::TrayMenuAction::OpenSettings);
                            }
                            MENU_ID_STOP => {
                                push_tray_menu_action(crate::driver::TrayMenuAction::EmergencyStop);
                            }
                            MENU_ID_QUIT => {
                                push_tray_menu_action(crate::driver::TrayMenuAction::Quit);
                            }
                            _ => {}
                        }
                    }
                }
                0
            }
            WM_CLOSE => {
                let _ = DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, w_param, l_param),
        }
    }

    /// Real Win32 system tray adapter backed by `Shell_NotifyIconW` with right-click popup menu.
    pub struct Win32TrayAdapter {
        hwnd: AtomicUsize,
        pending_status: std::sync::Arc<std::sync::Mutex<Option<TrayStatus>>>,
        actions: std::sync::Arc<
            std::sync::Mutex<std::collections::VecDeque<crate::driver::TrayMenuAction>>,
        >,
        join_handle: Option<JoinHandle<()>>,
        available: bool,
    }

    impl Win32TrayAdapter {
        pub fn new() -> Self {
            let pending_status = std::sync::Arc::new(std::sync::Mutex::new(None::<TrayStatus>));
            let status_bg = std::sync::Arc::clone(&pending_status);
            let actions = std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::<
                crate::driver::TrayMenuAction,
            >::new()));
            if let Ok(mut g) = TRAY_ACTION_QUEUE.lock() {
                *g = Some(std::sync::Arc::clone(&actions));
            }
            let (ready_tx, ready_rx) = mpsc::sync_channel::<(usize, bool)>(1);

            let handle = thread::Builder::new()
                .name("vesper-win32-tray".to_string())
                .spawn(move || {
                    let class_name: Vec<u16> = "PonyVesperTrayWindow\0".encode_utf16().collect();
                    let wc = WndClassW {
                        style: 0,
                        lpfn_wnd_proc: tray_wnd_proc,
                        cb_cls_extra: 0,
                        cb_wnd_extra: 0,
                        h_instance: null_mut(),
                        h_icon: null_mut(),
                        h_cursor: null_mut(),
                        hbr_background: null_mut(),
                        lpsz_menu_name: null(),
                        lpsz_class_name: class_name.as_ptr(),
                    };
                    // SAFETY: Registers a hidden message window class for Shell_NotifyIconW callbacks.
                    let hwnd = unsafe {
                        let _ = RegisterClassW(&wc);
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
                        let _ = ready_tx.send((0, false));
                        return;
                    }

                    // SAFETY: LoadIconW with null hInstance and IDI_APPLICATION returns a shared icon.
                    let icon = unsafe { LoadIconW(null_mut(), IDI_APPLICATION as *const u16) };

                    let mut nid = NotifyIconDataW {
                        cb_size: size_of::<NotifyIconDataW>() as u32,
                        hwnd,
                        u_id: 1,
                        u_flags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
                        u_callback_message: WM_TRAYICON,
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
                    let _ = ready_tx.send((hwnd as usize, added));

                    // SAFETY: Runs standard Win32 message loop for tray click/menu and tooltip updates.
                    unsafe {
                        let mut msg: Msg = std::mem::zeroed();
                        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                            if msg.message == WM_APP_TRAY_CMD {
                                if added {
                                    if let Some(status) =
                                        status_bg.lock().ok().and_then(|mut g| g.take())
                                    {
                                        nid.u_flags = NIF_TIP;
                                        nid.sz_tip =
                                            encode_utf16_fixed(tray_tooltip_for_status(status));
                                        let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
                                    }
                                }
                                continue;
                            }
                            let _ = TranslateMessage(&msg);
                            let _ = DispatchMessageW(&msg);
                        }
                        if added {
                            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
                        }
                    }
                })
                .ok();

            let (raw_hwnd, available) = ready_rx.recv().unwrap_or((0, false));
            Self {
                hwnd: AtomicUsize::new(raw_hwnd),
                pending_status,
                actions,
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
            if let Ok(mut g) = self.pending_status.lock() {
                *g = Some(status);
            }
            let raw = self.hwnd.load(Ordering::SeqCst);
            if raw != 0 {
                // SAFETY: Signals the tray worker loop to refresh the tooltip text.
                unsafe {
                    let _ = PostMessageW(raw as Hwnd, WM_APP_TRAY_CMD, 0, 0);
                }
            }
            Ok(())
        }

        fn is_available(&self) -> bool {
            self.available
        }

        fn poll_menu_action(&self) -> Option<crate::driver::TrayMenuAction> {
            self.actions.lock().ok().and_then(|mut dq| dq.pop_front())
        }
    }

    impl Drop for Win32TrayAdapter {
        fn drop(&mut self) {
            let raw = self.hwnd.swap(0, Ordering::SeqCst);
            if raw != 0 {
                // SAFETY: Cancels any open TrackPopupMenu modal loop, then posts WM_CLOSE.
                unsafe {
                    let _ = PostMessageW(raw as Hwnd, WM_CANCELMODE, 0, 0);
                    let _ = PostMessageW(raw as Hwnd, WM_CLOSE, 0, 0);
                }
            }
            if let Some(handle) = self.join_handle.take() {
                let _ = handle.join();
            }
            if let Ok(mut g) = TRAY_ACTION_QUEUE.lock() {
                if g.as_ref()
                    .is_some_and(|arc| std::sync::Arc::ptr_eq(arc, &self.actions))
                {
                    *g = None;
                }
            }
        }
    }

    // ---- Win32 full-screen click-through InkOverlay (Skydive / Benson visual annotations) ----

    const WS_POPUP: u32 = 0x8000_0000;
    const WS_EX_TOPMOST_U32: u32 = 0x0000_0008;
    const WS_EX_TRANSPARENT_U32: u32 = 0x0000_0020;
    const WS_EX_TOOLWINDOW_U32: u32 = 0x0000_0080;
    const WS_EX_LAYERED_U32: u32 = 0x0008_0000;
    const WS_EX_NOACTIVATE_U32: u32 = 0x0800_0000;

    const LWA_COLORKEY: u32 = 0x0000_0001;
    const INK_COLOR_KEY: u32 = super::INK_CHROMA_KEY_BGR; // near-black chroma key
    const SWP_NOZORDER_NOACTIVATE: u32 = 0x0004 | 0x0010;
    const SM_XVIRTUALSCREEN: i32 = 76;
    const SM_YVIRTUALSCREEN: i32 = 77;
    const SM_CXVIRTUALSCREEN: i32 = 78;
    const SM_CYVIRTUALSCREEN: i32 = 79;

    const WM_DESTROY: u32 = 0x0002;
    const WM_PAINT: u32 = 0x000F;
    const WM_CLOSE: u32 = 0x0010;
    const WM_APP_INK_REFRESH: u32 = 0x8001;
    const PS_SOLID: i32 = 0;
    const NULL_BRUSH: i32 = 5;
    const TRANSPARENT_BK: i32 = 1;
    const DT_SINGLELINE: u32 = 0x0020;
    const DT_NOCLIP: u32 = 0x0100;

    type Hdc = *mut c_void;
    type Hbrush = *mut c_void;
    type Hpen = *mut c_void;
    type Hgdiobj = *mut c_void;
    type WndProc = unsafe extern "system" fn(Hwnd, u32, usize, isize) -> isize;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    struct PaintStruct {
        hdc: Hdc,
        f_erase: i32,
        rc_paint: Rect,
        f_restore: i32,
        f_inc_update: i32,
        rgb_reserved: [u8; 32],
    }

    #[repr(C)]
    struct WndClassW {
        style: u32,
        lpfn_wnd_proc: WndProc,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: Hinstance,
        h_icon: Hicon,
        h_cursor: *mut c_void,
        hbr_background: Hbrush,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    struct Msg {
        hwnd: Hwnd,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt: Point,
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetSystemMetrics(n_index: i32) -> i32;
        fn RegisterClassW(lp_wnd_class: *const WndClassW) -> u16;
        fn DefWindowProcW(hwnd: Hwnd, msg: u32, w_param: usize, l_param: isize) -> isize;
        fn GetMessageW(
            lp_msg: *mut Msg,
            hwnd: Hwnd,
            w_msg_filter_min: u32,
            w_msg_filter_max: u32,
        ) -> i32;
        fn TranslateMessage(lp_msg: *const Msg) -> i32;
        fn DispatchMessageW(lp_msg: *const Msg) -> isize;
        fn PostMessageW(hwnd: Hwnd, msg: u32, w_param: usize, l_param: isize) -> i32;
        fn PostQuitMessage(n_exit_code: i32);
        fn InvalidateRect(hwnd: Hwnd, lp_rect: *const Rect, b_erase: i32) -> i32;
        fn SetLayeredWindowAttributes(hwnd: Hwnd, cr_key: u32, b_alpha: u8, dw_flags: u32) -> i32;
        fn BeginPaint(hwnd: Hwnd, lp_paint: *mut PaintStruct) -> Hdc;
        fn EndPaint(hwnd: Hwnd, lp_paint: *const PaintStruct) -> i32;
        fn FillRect(hdc: Hdc, lprc: *const Rect, hbr: Hbrush) -> i32;
        fn DrawTextW(
            hdc: Hdc,
            lpch_text: *const u16,
            cch_text: i32,
            lprc: *mut Rect,
            format: u32,
        ) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateSolidBrush(color: u32) -> Hbrush;
        fn CreatePen(i_style: i32, c_width: i32, color: u32) -> Hpen;
        fn GetStockObject(i: i32) -> Hgdiobj;
        fn SelectObject(hdc: Hdc, h: Hgdiobj) -> Hgdiobj;
        fn DeleteObject(ho: Hgdiobj) -> i32;
        fn RoundRect(
            hdc: Hdc,
            left: i32,
            top: i32,
            right: i32,
            bottom: i32,
            width: i32,
            height: i32,
        ) -> i32;
        fn Ellipse(hdc: Hdc, left: i32, top: i32, right: i32, bottom: i32) -> i32;
        fn MoveToEx(hdc: Hdc, x: i32, y: i32, lppt: *mut Point) -> i32;
        fn LineTo(hdc: Hdc, x: i32, y: i32) -> i32;
        fn SetBkMode(hdc: Hdc, mode: i32) -> i32;
        fn SetTextColor(hdc: Hdc, color: u32) -> u32;
    }

    struct InkSharedState {
        shapes: std::sync::Mutex<Vec<crate::driver::InkCommand>>,
        bounds: std::sync::Mutex<(i32, i32, i32, i32)>,
    }

    static ACTIVE_INK_STATE: std::sync::Mutex<Option<std::sync::Arc<InkSharedState>>> =
        std::sync::Mutex::new(None);

    unsafe extern "system" fn ink_wnd_proc(
        hwnd: Hwnd,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        match msg {
            WM_APP_INK_REFRESH => {
                let _ = InvalidateRect(hwnd, null(), 1);
                0
            }
            WM_DISPLAYCHANGE => {
                let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
                let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
                let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
                let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);
                if let Some(st) = ACTIVE_INK_STATE.lock().ok().and_then(|g| g.clone()) {
                    if let Ok(mut b) = st.bounds.lock() {
                        *b = (vx, vy, vw, vh);
                    }
                }
                let _ = SetWindowPos(hwnd, null_mut(), vx, vy, vw, vh, SWP_NOZORDER_NOACTIVATE);
                let _ = InvalidateRect(hwnd, null(), 1);
                0
            }
            WM_PAINT => {
                let mut ps: PaintStruct = std::mem::zeroed();
                let hdc = BeginPaint(hwnd, &mut ps);
                if !hdc.is_null() {
                    let key_brush = CreateSolidBrush(INK_COLOR_KEY);
                    if !key_brush.is_null() {
                        let _ = FillRect(hdc, &ps.rc_paint, key_brush);
                        let _ = DeleteObject(key_brush);
                    }
                    let state_opt = ACTIVE_INK_STATE.lock().ok().and_then(|g| g.clone());
                    if let Some(st) = state_opt {
                        let shapes = st.shapes.lock().map(|g| g.clone()).unwrap_or_default();
                        let (vx, vy, vw, vh) =
                            st.bounds.lock().map(|g| *g).unwrap_or((0, 0, 1920, 1080));
                        let null_brush = GetStockObject(NULL_BRUSH);
                        let old_brush = SelectObject(hdc, null_brush);
                        let _ = SetBkMode(hdc, TRANSPARENT_BK);
                        for cmd in &shapes {
                            let Some((l, t, r, b)) = super::clamp_ink_rect(
                                cmd.x, cmd.y, cmd.width, cmd.height, vx, vy, vw, vh,
                            ) else {
                                continue;
                            };
                            let bgr = super::ink_color_bgr(cmd.color_rgb);
                            let pen = CreatePen(PS_SOLID, 3, bgr);
                            if !pen.is_null() {
                                let old_pen = SelectObject(hdc, pen);
                                match cmd.kind {
                                    crate::driver::InkShapeKind::HighlightRect => {
                                        let _ = RoundRect(hdc, l, t, r, b, 10, 10);
                                    }
                                    crate::driver::InkShapeKind::Circle
                                    | crate::driver::InkShapeKind::ClickRipple
                                    | crate::driver::InkShapeKind::VirtualCursor => {
                                        let _ = Ellipse(hdc, l, t, r, b);
                                    }
                                    crate::driver::InkShapeKind::Arrow => {
                                        let _ = MoveToEx(hdc, l, t, null_mut());
                                        let _ = LineTo(hdc, r, b);
                                        let _ = Ellipse(hdc, r - 5, b - 5, r + 5, b + 5);
                                    }
                                }
                                let _ = SelectObject(hdc, old_pen);
                                let _ = DeleteObject(pen);
                            }
                            if !cmd.label.is_empty() {
                                let _ = SetTextColor(hdc, bgr);
                                let safe_label: String = cmd.label.chars().take(80).collect();
                                let utf16: Vec<u16> = safe_label.encode_utf16().collect();
                                let mut rc = Rect {
                                    left: l,
                                    top: (t - 20).max(0),
                                    right: r.max(l + 240),
                                    bottom: t.max(20),
                                };
                                let _ = DrawTextW(
                                    hdc,
                                    utf16.as_ptr(),
                                    utf16.len() as i32,
                                    &mut rc,
                                    DT_SINGLELINE | DT_NOCLIP,
                                );
                            }
                        }
                        let _ = SelectObject(hdc, old_brush);
                    }
                    let _ = EndPaint(hwnd, &ps);
                }
                0
            }
            WM_CLOSE => {
                let _ = DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, w_param, l_param),
        }
    }

    /// Full-virtual-screen transparent click-through Win32 InkOverlay (`WDA_EXCLUDEFROMCAPTURE`).
    pub struct Win32InkOverlay {
        hwnd: AtomicUsize,
        state: std::sync::Arc<InkSharedState>,
        join_handle: Option<JoinHandle<()>>,
        available: bool,
    }

    impl Win32InkOverlay {
        pub fn new() -> Self {
            // SAFETY: Read-only virtual desktop metrics.
            let (vx, vy, vw, vh) = unsafe {
                (
                    GetSystemMetrics(SM_XVIRTUALSCREEN),
                    GetSystemMetrics(SM_YVIRTUALSCREEN),
                    GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1),
                    GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1),
                )
            };
            let state = std::sync::Arc::new(InkSharedState {
                shapes: std::sync::Mutex::new(Vec::new()),
                bounds: std::sync::Mutex::new((vx, vy, vw, vh)),
            });
            if let Ok(mut g) = ACTIVE_INK_STATE.lock() {
                *g = Some(std::sync::Arc::clone(&state));
            }
            let (ready_tx, ready_rx) = mpsc::sync_channel::<usize>(1);
            let handle = thread::Builder::new()
                .name("vesper-win32-ink".to_string())
                .spawn(move || {
                    let class_name: Vec<u16> = "PonyVesperInkOverlay\0".encode_utf16().collect();
                    let wc = WndClassW {
                        style: 0,
                        lpfn_wnd_proc: ink_wnd_proc,
                        cb_cls_extra: 0,
                        cb_wnd_extra: 0,
                        h_instance: null_mut(),
                        h_icon: null_mut(),
                        h_cursor: null_mut(),
                        hbr_background: null_mut(),
                        lpsz_menu_name: null(),
                        lpsz_class_name: class_name.as_ptr(),
                    };
                    // SAFETY: Registers a lightweight click-through overlay class on this thread.
                    unsafe {
                        let _ = RegisterClassW(&wc);
                        let ex_style = WS_EX_LAYERED_U32
                            | WS_EX_TRANSPARENT_U32
                            | WS_EX_TOPMOST_U32
                            | WS_EX_NOACTIVATE_U32
                            | WS_EX_TOOLWINDOW_U32;
                        let hwnd = CreateWindowExW(
                            ex_style,
                            class_name.as_ptr(),
                            null(),
                            WS_POPUP,
                            vx,
                            vy,
                            vw,
                            vh,
                            null_mut(),
                            null_mut(),
                            null_mut(),
                            null_mut(),
                        );
                        if hwnd.is_null() {
                            let _ = ready_tx.send(0);
                            return;
                        }
                        let layered_ok =
                            SetLayeredWindowAttributes(hwnd, INK_COLOR_KEY, 0, LWA_COLORKEY) != 0;
                        let affinity_ok = SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)
                            != 0
                            || SetWindowDisplayAffinity(hwnd, WDA_MONITOR) != 0;
                        if !layered_ok || !affinity_ok {
                            // Fail closed: never show an overlay that could self-capture or occlude the desktop.
                            let _ = DestroyWindow(hwnd);
                            let _ = ready_tx.send(0);
                            return;
                        }
                        let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                        let _ = ready_tx.send(hwnd as usize);

                        let mut msg: Msg = std::mem::zeroed();
                        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                            let _ = TranslateMessage(&msg);
                            let _ = DispatchMessageW(&msg);
                        }
                    }
                })
                .ok();
            let raw_hwnd = ready_rx.recv().unwrap_or(0);
            Self {
                hwnd: AtomicUsize::new(raw_hwnd),
                state,
                join_handle: handle,
                available: raw_hwnd != 0,
            }
        }

        fn trigger_repaint(&self) {
            let raw = self.hwnd.load(Ordering::SeqCst);
            if raw != 0 {
                // SAFETY: Posts an asynchronous repaint message to the overlay window thread.
                unsafe {
                    let _ = PostMessageW(raw as Hwnd, WM_APP_INK_REFRESH, 0, 0);
                }
            }
        }
    }

    impl Default for Win32InkOverlay {
        fn default() -> Self {
            Self::new()
        }
    }

    impl crate::driver::InkOverlayExt for Win32InkOverlay {
        fn set_shapes(&self, shapes: &[crate::driver::InkCommand]) -> Result<(), PlatformError> {
            if let Ok(mut g) = self.state.shapes.lock() {
                *g = shapes.to_vec();
            }
            self.trigger_repaint();
            Ok(())
        }

        fn clear(&self) -> Result<(), PlatformError> {
            if let Ok(mut g) = self.state.shapes.lock() {
                g.clear();
            }
            self.trigger_repaint();
            Ok(())
        }

        fn is_available(&self) -> bool {
            self.available
        }
    }

    impl Drop for Win32InkOverlay {
        fn drop(&mut self) {
            let raw = self.hwnd.swap(0, Ordering::SeqCst);
            if raw != 0 {
                // SAFETY: Posts WM_CLOSE to terminate the overlay message loop cleanly.
                unsafe {
                    let _ = PostMessageW(raw as Hwnd, WM_CLOSE, 0, 0);
                }
            }
            if let Some(handle) = self.join_handle.take() {
                let _ = handle.join();
            }
            if let Ok(mut g) = ACTIVE_INK_STATE.lock() {
                if g.as_ref()
                    .is_some_and(|arc| std::sync::Arc::ptr_eq(arc, &self.state))
                {
                    *g = None;
                }
            }
        }
    }
}

#[cfg(all(feature = "os-native", target_os = "windows"))]
pub use win32_impl::{Win32InkOverlay, Win32OverlayWindow, Win32TrayAdapter};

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

    #[test]
    fn ink_color_and_rect_clamping_handle_multi_monitor_and_oob() {
        assert_eq!(ink_color_bgr(0x3b82f6), 0x00f6823b);
        // Chroma key RGB(1, 0, 1) -> BGR 0x0001_0001 must be remapped so shapes never punch out transparently.
        assert_ne!(ink_color_bgr(0x010001), INK_CHROMA_KEY_BGR);
        assert_eq!(
            clamp_ink_rect(-100, 50, 200, 100, -1920, 0, 3840, 1080),
            Some((1820, 50, 2020, 150))
        );
        assert_eq!(clamp_ink_rect(5000, 5000, 50, 50, 0, 0, 1920, 1080), None);
    }

    #[test]
    fn v021_compute_dock_origin_maps_all_four_edges_and_clamps_bounds() {
        // 1920x1080 screen, 400x120 overlay, 18px margin
        // 0 = TopLeft, 1 = TopCenter, 2 = TopRight, 3 = BottomCenter
        assert_eq!(compute_dock_origin(0, 1920, 1080, 400, 120, 18), (18, 18));
        assert_eq!(compute_dock_origin(1, 1920, 1080, 400, 120, 18), (760, 18));
        assert_eq!(compute_dock_origin(2, 1920, 1080, 400, 120, 18), (1502, 18));
        assert_eq!(compute_dock_origin(3, 1920, 1080, 400, 120, 18), (760, 942));
        // Unknown code falls back to TopCenter
        assert_eq!(compute_dock_origin(99, 1920, 1080, 400, 120, 18), (760, 18));
        // Tiny screen clamps cleanly without underflow
        let (x, y) = compute_dock_origin(2, 200, 100, 400, 120, 18);
        assert!(x >= 0 && y >= 0);
    }
}
