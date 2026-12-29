//! Windows low-level input hook and global hotkey monitor (`WH_MOUSE_LL`, `WH_KEYBOARD_LL`,
//! `RegisterHotKey`), plus pure-`std` human-override & double-Esc decision helpers.
//!
//! Pure-`std` helpers are always compiled and unit-tested on all platforms.
//! The Win32 monitor thread is compiled under `#[cfg(all(feature = "os-native", target_os = "windows"))]`.

/// Threshold in pixels for treating human cursor motion as an explicit override (matches Benson).
pub const HUMAN_MOUSE_OVERRIDE_DISTANCE_PX: i64 = 65;

/// Grace window in milliseconds after a synthetic mouse move before human override triggers.
pub const SYNTHETIC_MOUSE_GRACE_MS: u64 = 35;

/// Maximum interval in milliseconds between two Escape presses to trigger emergency abort.
pub const DOUBLE_ESCAPE_WINDOW_MS: u64 = 350;

/// Global hotkey events emitted by the platform input monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobalHotkeyEvent {
    /// `Alt+Space`: toggle HUD visibility / focus.
    ToggleHud,
    /// `Ctrl+Alt+B`: toggle voice capture (push-to-talk / hands-free).
    VoiceCapture,
    /// `Ctrl+Alt+M`, `Alt+Esc`, or double-`Esc`: emergency abort & release modifiers.
    EmergencyAbort,
}

/// Returns `true` when pointer movement from `prev` to `curr` exceeds the human-override distance
/// threshold outside the post-synthetic grace window.
pub fn is_human_mouse_override(
    prev: (i32, i32),
    curr: (i32, i32),
    elapsed_since_synthetic_ms: u64,
) -> bool {
    if elapsed_since_synthetic_ms <= SYNTHETIC_MOUSE_GRACE_MS {
        return false;
    }
    let dx = i64::from(curr.0) - i64::from(prev.0);
    let dy = i64::from(curr.1) - i64::from(prev.1);
    let dist_sq = dx.saturating_mul(dx).saturating_add(dy.saturating_mul(dy));
    dist_sq > HUMAN_MOUSE_OVERRIDE_DISTANCE_PX * HUMAN_MOUSE_OVERRIDE_DISTANCE_PX
}

/// Returns `true` when two non-synthetic Escape presses occur within the double-Esc abort window.
pub fn is_double_escape(elapsed_ms: u64) -> bool {
    elapsed_ms <= DOUBLE_ESCAPE_WINDOW_MS
}

#[cfg(all(feature = "os-native", target_os = "windows"))]
mod win32_impl {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::null_mut;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc::{self, Receiver, SyncSender};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};

    use super::{is_double_escape, is_human_mouse_override, GlobalHotkeyEvent};
    use crate::driver::PlatformError;

    type Hwnd = *mut c_void;
    type Hhook = *mut c_void;
    type HookProc = unsafe extern "system" fn(i32, usize, isize) -> isize;

    const WH_KEYBOARD_LL: i32 = 13;
    const WH_MOUSE_LL: i32 = 14;

    const WM_QUIT: u32 = 0x0012;
    const WM_KEYDOWN: usize = 0x0100;
    const WM_KEYUP: usize = 0x0101;
    const WM_SYSKEYDOWN: usize = 0x0104;
    const WM_SYSKEYUP: usize = 0x0105;
    const WM_MOUSEMOVE: usize = 0x0200;
    const WM_HOTKEY: u32 = 0x0312;

    const PM_NOREMOVE: u32 = 0x0000;

    const MOD_ALT: u32 = 0x0001;
    const MOD_CONTROL: u32 = 0x0002;
    const MOD_NOREPEAT: u32 = 0x4000;

    const VK_ESCAPE: u32 = 0x1B;
    const VK_SPACE: u32 = 0x20;
    const VK_B: u32 = 0x42;
    const VK_M: u32 = 0x4D;
    const LLKHF_ALTDOWN: u32 = 0x0020;

    const HOTKEY_ID_TOGGLE_HUD: i32 = 1;
    const HOTKEY_ID_VOICE_CAPTURE: i32 = 2;
    const HOTKEY_ID_EMERGENCY_ABORT: i32 = 3;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MsLlHookStruct {
        pt: Point,
        mouse_data: u32,
        flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct KbdLlHookStruct {
        vk_code: u32,
        scan_code: u32,
        flags: u32,
        time: u32,
        dw_extra_info: usize,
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

    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(size_of::<MsLlHookStruct>() == 32);
    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(size_of::<KbdLlHookStruct>() == 24);
    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(size_of::<Msg>() == 48);

    #[link(name = "user32")]
    extern "system" {
        fn SetWindowsHookExW(
            id_hook: i32,
            lpfn: HookProc,
            hmod: *mut c_void,
            dw_thread_id: u32,
        ) -> Hhook;
        fn UnhookWindowsHookEx(hhk: Hhook) -> i32;
        fn CallNextHookEx(hhk: Hhook, n_code: i32, w_param: usize, l_param: isize) -> isize;
        fn RegisterHotKey(hwnd: Hwnd, id: i32, fs_modifiers: u32, vk: u32) -> i32;
        fn UnregisterHotKey(hwnd: Hwnd, id: i32) -> i32;
        fn PeekMessageW(
            lp_msg: *mut Msg,
            hwnd: Hwnd,
            w_msg_filter_min: u32,
            w_msg_filter_max: u32,
            w_remove_msg: u32,
        ) -> i32;
        fn GetMessageW(
            lp_msg: *mut Msg,
            hwnd: Hwnd,
            w_msg_filter_min: u32,
            w_msg_filter_max: u32,
        ) -> i32;
        fn PostThreadMessageW(id_thread: u32, msg: u32, w_param: usize, l_param: isize) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentThreadId() -> u32;
        fn GetTickCount64() -> u64;
    }

    struct HookState {
        monitor_id: u64,
        synthetic_tag: u64,
        generation: Arc<AtomicU64>,
        last_synthetic_mouse_ms: Arc<AtomicU64>,
        last_mouse_pos: Option<(i32, i32)>,
        last_esc_ms: Option<u64>,
        esc_is_down: bool,
        hotkey_tx: SyncSender<GlobalHotkeyEvent>,
    }

    static NEXT_MONITOR_ID: AtomicU64 = AtomicU64::new(1);
    static HOOK_STATE: Mutex<Option<HookState>> = Mutex::new(None);

    /// Returns the monotonic Windows tick count in milliseconds.
    pub fn monotonic_millis() -> u64 {
        // SAFETY: GetTickCount64 takes no arguments and is always safe to call.
        unsafe { GetTickCount64() }
    }

    unsafe extern "system" fn ll_mouse_proc(n_code: i32, w_param: usize, l_param: isize) -> isize {
        if n_code >= 0 && w_param == WM_MOUSEMOVE && l_param != 0 {
            // SAFETY: Win32 guarantees `l_param` points to a valid `MSLLHOOKSTRUCT` for `WH_MOUSE_LL`.
            let info = unsafe { *(l_param as *const MsLlHookStruct) };
            // Use `try_lock` so the LL hook callback never blocks the Windows input chain.
            if let Ok(mut guard) = HOOK_STATE.try_lock() {
                if let Some(state) = guard.as_mut() {
                    let curr = (info.pt.x, info.pt.y);
                    if info.dw_extra_info == state.synthetic_tag as usize {
                        // Track synthetic pointer position so subsequent 1px human nudges
                        // are measured from the new position rather than a stale pre-click anchor.
                        state.last_mouse_pos = Some(curr);
                    } else if let Some(prev) = state.last_mouse_pos {
                        let now_ms = monotonic_millis();
                        let last_synth = state.last_synthetic_mouse_ms.load(Ordering::Relaxed);
                        let elapsed = now_ms.saturating_sub(last_synth);
                        if is_human_mouse_override(prev, curr, elapsed) {
                            state.generation.fetch_add(1, Ordering::SeqCst);
                            state.last_mouse_pos = Some(curr);
                        }
                    } else {
                        state.last_mouse_pos = Some(curr);
                    }
                }
            }
        }
        // SAFETY: Always forward to the next hook in the chain.
        unsafe { CallNextHookEx(null_mut(), n_code, w_param, l_param) }
    }

    unsafe extern "system" fn ll_keyboard_proc(
        n_code: i32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        if n_code >= 0 && l_param != 0 {
            let is_down = w_param == WM_KEYDOWN || w_param == WM_SYSKEYDOWN;
            let is_up = w_param == WM_KEYUP || w_param == WM_SYSKEYUP;
            if is_down || is_up {
                // SAFETY: Win32 guarantees `l_param` points to a valid `KBDLLHOOKSTRUCT` for `WH_KEYBOARD_LL`.
                let info = unsafe { *(l_param as *const KbdLlHookStruct) };
                if info.vk_code == VK_ESCAPE {
                    if let Ok(mut guard) = HOOK_STATE.try_lock() {
                        if let Some(state) = guard.as_mut() {
                            if info.dw_extra_info != state.synthetic_tag as usize {
                                if is_up {
                                    state.esc_is_down = false;
                                } else {
                                    let alt_down = (info.flags & LLKHF_ALTDOWN) != 0;
                                    // Suppress OS key auto-repeat while Esc is held down.
                                    if state.esc_is_down && !alt_down {
                                        // Ignore auto-repeat press.
                                    } else {
                                        state.esc_is_down = true;
                                        let now_ms = monotonic_millis();
                                        let trigger_abort = if alt_down {
                                            state.last_esc_ms = None;
                                            true
                                        } else if let Some(prev_ms) = state.last_esc_ms {
                                            if is_double_escape(now_ms.saturating_sub(prev_ms)) {
                                                state.last_esc_ms = None;
                                                true
                                            } else {
                                                state.last_esc_ms = Some(now_ms);
                                                false
                                            }
                                        } else {
                                            state.last_esc_ms = Some(now_ms);
                                            false
                                        };
                                        if trigger_abort {
                                            state.generation.fetch_add(1, Ordering::SeqCst);
                                            let _ = state
                                                .hotkey_tx
                                                .try_send(GlobalHotkeyEvent::EmergencyAbort);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        // SAFETY: Always forward to the next hook in the chain.
        unsafe { CallNextHookEx(null_mut(), n_code, w_param, l_param) }
    }

    /// Background Win32 message-pump thread running `WH_MOUSE_LL`, `WH_KEYBOARD_LL`, and global hotkeys.
    pub struct Win32InputMonitor {
        thread_id: u32,
        join_handle: Option<JoinHandle<()>>,
        hotkey_rx: Mutex<Receiver<GlobalHotkeyEvent>>,
    }

    impl Win32InputMonitor {
        pub fn start(
            synthetic_tag: u64,
            generation: Arc<AtomicU64>,
            last_synthetic_mouse_ms: Arc<AtomicU64>,
        ) -> Result<Self, PlatformError> {
            let (hotkey_tx, hotkey_rx) = mpsc::sync_channel::<GlobalHotkeyEvent>(32);
            let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<u32, String>>(1);
            let monitor_id = NEXT_MONITOR_ID.fetch_add(1, Ordering::Relaxed);

            let join_handle = thread::Builder::new()
                .name("vesper-win32-hooks".to_string())
                .spawn(move || {
                    // Force Windows to create the thread message queue before signaling ready.
                    let mut msg = Msg {
                        hwnd: null_mut(),
                        message: 0,
                        w_param: 0,
                        l_param: 0,
                        time: 0,
                        pt: Point { x: 0, y: 0 },
                    };
                    // SAFETY: PeekMessageW with PM_NOREMOVE initializes the thread message queue.
                    unsafe {
                        PeekMessageW(&mut msg, null_mut(), 0, 0, PM_NOREMOVE);
                    }
                    // SAFETY: GetCurrentThreadId is always safe.
                    let tid = unsafe { GetCurrentThreadId() };

                    {
                        let mut guard = match HOOK_STATE.lock() {
                            Ok(g) => g,
                            Err(_) => {
                                let _ = ready_tx
                                    .send(Err("win32 hook state mutex poisoned".to_string()));
                                return;
                            }
                        };
                        if guard.is_some() {
                            let _ = ready_tx
                                .send(Err("Win32InputMonitor is already running".to_string()));
                            return;
                        }
                        *guard = Some(HookState {
                            monitor_id,
                            synthetic_tag,
                            generation: Arc::clone(&generation),
                            last_synthetic_mouse_ms,
                            last_mouse_pos: None,
                            last_esc_ms: None,
                            esc_is_down: false,
                            hotkey_tx: hotkey_tx.clone(),
                        });
                    }

                    // Register global hotkeys (best-effort; another app may own one shortcut).
                    // SAFETY: Registers thread-bound hotkeys (`hwnd = null_mut()`) on this thread.
                    let hk_hud = unsafe {
                        RegisterHotKey(
                            null_mut(),
                            HOTKEY_ID_TOGGLE_HUD,
                            MOD_ALT | MOD_NOREPEAT,
                            VK_SPACE,
                        ) != 0
                    };
                    let hk_voice = unsafe {
                        RegisterHotKey(
                            null_mut(),
                            HOTKEY_ID_VOICE_CAPTURE,
                            MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
                            VK_B,
                        ) != 0
                    };
                    let hk_abort = unsafe {
                        RegisterHotKey(
                            null_mut(),
                            HOTKEY_ID_EMERGENCY_ABORT,
                            MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
                            VK_M,
                        ) != 0
                    };

                    // SAFETY: Installs global low-level input hooks serviced by this thread's pump.
                    let mouse_hook =
                        unsafe { SetWindowsHookExW(WH_MOUSE_LL, ll_mouse_proc, null_mut(), 0) };
                    let kb_hook = unsafe {
                        SetWindowsHookExW(WH_KEYBOARD_LL, ll_keyboard_proc, null_mut(), 0)
                    };

                    let _ = ready_tx.send(Ok(tid));

                    loop {
                        // SAFETY: GetMessageW blocks until a message or WM_QUIT arrives.
                        let res = unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) };
                        if res <= 0 {
                            break;
                        }
                        if msg.message == WM_HOTKEY {
                            match msg.w_param as i32 {
                                HOTKEY_ID_TOGGLE_HUD => {
                                    let _ = hotkey_tx.try_send(GlobalHotkeyEvent::ToggleHud);
                                }
                                HOTKEY_ID_VOICE_CAPTURE => {
                                    let _ = hotkey_tx.try_send(GlobalHotkeyEvent::VoiceCapture);
                                }
                                HOTKEY_ID_EMERGENCY_ABORT => {
                                    generation.fetch_add(1, Ordering::SeqCst);
                                    let _ = hotkey_tx.try_send(GlobalHotkeyEvent::EmergencyAbort);
                                }
                                _ => {}
                            }
                        }
                    }

                    // Clean teardown before thread exits.
                    // SAFETY: Only unhooks/unregisters handles owned by this thread.
                    unsafe {
                        if !mouse_hook.is_null() {
                            UnhookWindowsHookEx(mouse_hook);
                        }
                        if !kb_hook.is_null() {
                            UnhookWindowsHookEx(kb_hook);
                        }
                        if hk_hud {
                            UnregisterHotKey(null_mut(), HOTKEY_ID_TOGGLE_HUD);
                        }
                        if hk_voice {
                            UnregisterHotKey(null_mut(), HOTKEY_ID_VOICE_CAPTURE);
                        }
                        if hk_abort {
                            UnregisterHotKey(null_mut(), HOTKEY_ID_EMERGENCY_ABORT);
                        }
                    }
                    if let Ok(mut guard) = HOOK_STATE.lock() {
                        if guard.as_ref().is_some_and(|s| s.monitor_id == monitor_id) {
                            *guard = None;
                        }
                    }
                })
                .map_err(|e| {
                    PlatformError::Io(format!("failed spawning win32 hook thread: {e}"))
                })?;

            let thread_id = match ready_rx.recv() {
                Ok(Ok(tid)) => tid,
                Ok(Err(msg)) => {
                    let _ = join_handle.join();
                    return Err(PlatformError::Io(msg));
                }
                Err(_) => {
                    let _ = join_handle.join();
                    return Err(PlatformError::Io(
                        "win32 hook thread exited before ready".into(),
                    ));
                }
            };

            Ok(Self {
                thread_id,
                join_handle: Some(join_handle),
                hotkey_rx: Mutex::new(hotkey_rx),
            })
        }

        /// Non-blocking poll for pending global hotkey events.
        pub fn try_recv_hotkey(&self) -> Option<GlobalHotkeyEvent> {
            self.hotkey_rx.lock().ok().and_then(|rx| rx.try_recv().ok())
        }
    }

    impl Drop for Win32InputMonitor {
        fn drop(&mut self) {
            if self.thread_id != 0 {
                // SAFETY: Signals the monitor thread's `GetMessageW` loop to exit cleanly.
                unsafe {
                    PostThreadMessageW(self.thread_id, WM_QUIT, 0, 0);
                }
            }
            if let Some(handle) = self.join_handle.take() {
                let _ = handle.join();
            }
        }
    }
}

#[cfg(all(feature = "os-native", target_os = "windows"))]
pub use win32_impl::{monotonic_millis, Win32InputMonitor};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_mouse_override_respects_distance_and_grace_window() {
        // Inside 35ms synthetic grace window -> never override even for large jumps
        assert!(!is_human_mouse_override((0, 0), (500, 500), 10));
        assert!(!is_human_mouse_override((0, 0), (500, 500), 35));
        // Outside grace window but <= 65px -> no override
        assert!(!is_human_mouse_override((100, 100), (165, 100), 40));
        assert!(!is_human_mouse_override((100, 100), (145, 145), 40)); // ~63.6px
                                                                       // Outside grace window and > 65px -> override!
        assert!(is_human_mouse_override((100, 100), (166, 100), 36));
        assert!(is_human_mouse_override((100, 100), (147, 147), 100)); // ~66.5px
    }

    #[test]
    fn double_escape_respects_350ms_window() {
        assert!(is_double_escape(0));
        assert!(is_double_escape(150));
        assert!(is_double_escape(350));
        assert!(!is_double_escape(351));
    }
}
