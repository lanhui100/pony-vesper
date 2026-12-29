//! Real OS `PlatformDriver` implementation for Windows (Win32 FFI), macOS, and Linux.
//!
//! Pure-`std` helpers (TOCTOU hashing, coordinate normalization, key mapping, BMP decoding,
//! and argv/env validation) are always compiled and unit-tested offline.
//! The live `NativePlatformDriver` is enabled under `#[cfg(feature = "os-native")]`.

use pony_vesper_safety::{hex_encode, sha256};

#[cfg(feature = "os-native")]
use std::process::{Command, Stdio};
#[cfg(feature = "os-native")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "os-native")]
use std::sync::Arc;

#[cfg(feature = "os-native")]
use pony_vesper_safety::{
    generate_random_bytes_32, Action, ApprovedAction, PrivacyShield, ScreenshotBuffer,
    TargetContext, WindowIdentity,
};

#[cfg(feature = "os-native")]
use crate::driver::{
    CaptureHideGuard, ExecutionReceipt, ObservedInputEvent, OverlayWindowExt, PlatformDriver,
    PlatformError, UiNode, UiTreeSnapshot,
};

/// Allowlisted non-secret environment variable names safe to forward to child processes.
pub const SAFE_CHILD_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TERM",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "COMMONPROGRAMFILES",
    "PROGRAMDATA",
    "SYSTEMDRIVE",
    "HOMEDRIVE",
    "HOMEPATH",
    "PUBLIC",
];

/// Computes a deterministic SHA-256 UI state hash for TOCTOU binding.
pub fn compute_ui_state_hash(
    pid: u32,
    window_id: u64,
    process_path: &str,
    window_title: &str,
    window_class: &str,
) -> String {
    let mut payload =
        Vec::with_capacity(32 + process_path.len() + window_title.len() + window_class.len());
    payload.extend_from_slice(&pid.to_le_bytes());
    payload.extend_from_slice(&window_id.to_le_bytes());
    payload.extend_from_slice(process_path.as_bytes());
    payload.push(0);
    payload.extend_from_slice(window_title.as_bytes());
    payload.push(0);
    payload.extend_from_slice(window_class.as_bytes());
    hex_encode(&sha256(&payload))
}

/// Normalizes screen coordinates `(x, y)` into Win32 `MOUSEEVENTF_ABSOLUTE` range `[0, 65535]`.
pub fn normalize_abs_coord(coord: i32, screen_extent: i32) -> i32 {
    if screen_extent <= 1 {
        return 0;
    }
    let clamped = i64::from(coord).clamp(0, i64::from(screen_extent - 1));
    let denom = i64::from(screen_extent - 1);
    ((clamped * 65_535 + denom / 2) / denom) as i32
}

/// Maps a canonical key name (case-insensitive) to a Win32 Virtual-Key code (`VK_*`).
pub fn key_name_to_vk(name: &str) -> Option<u16> {
    let trimmed = name.trim();
    if trimmed.len() == 1 {
        let b = trimmed.as_bytes()[0].to_ascii_uppercase();
        if b.is_ascii_alphanumeric() {
            return Some(u16::from(b));
        }
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "enter" | "return" => Some(0x0D),
        "esc" | "escape" => Some(0x1B),
        "tab" => Some(0x09),
        "backspace" | "bksp" => Some(0x08),
        "space" => Some(0x20),
        "delete" | "del" => Some(0x2E),
        "insert" | "ins" => Some(0x2D),
        "home" => Some(0x24),
        "end" => Some(0x23),
        "pageup" | "pgup" => Some(0x21),
        "pagedown" | "pgdn" => Some(0x22),
        "left" => Some(0x25),
        "up" => Some(0x26),
        "right" => Some(0x27),
        "down" => Some(0x28),
        "shift" | "lshift" => Some(0x10),
        "ctrl" | "control" | "lctrl" => Some(0x11),
        "alt" | "option" | "lalt" => Some(0x12),
        "win" | "meta" | "super" | "cmd" | "command" | "lwin" => Some(0x5B),
        "f1" => Some(0x70),
        "f2" => Some(0x71),
        "f3" => Some(0x72),
        "f4" => Some(0x73),
        "f5" => Some(0x74),
        "f6" => Some(0x75),
        "f7" => Some(0x76),
        "f8" => Some(0x77),
        "f9" => Some(0x78),
        "f10" => Some(0x79),
        "f11" => Some(0x7A),
        "f12" => Some(0x7B),
        _ => None,
    }
}

/// Validates that an executable or application identifier has no NUL or control characters.
pub fn validate_exec_token(raw: &str) -> Result<&str, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("executable/app identifier is empty");
    }
    if trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return Err("executable/app identifier contains control characters");
    }
    Ok(trimmed)
}

/// Decodes an uncompressed 24-bit or 32-bit BMP image into tightly packed RGBA pixels.
pub fn decode_uncompressed_bmp_rgba(bytes: &[u8]) -> Result<(u32, u32, Vec<u8>), &'static str> {
    if bytes.len() < 54 || &bytes[0..2] != b"BM" {
        return Err("invalid BMP header");
    }
    let pixel_offset = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    let dib_size = u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]);
    if dib_size < 40 {
        return Err("unsupported BMP DIB header");
    }
    let width_i32 = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]);
    let height_i32 = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]);
    let bpp = u16::from_le_bytes([bytes[28], bytes[29]]);
    let compression = u32::from_le_bytes([bytes[30], bytes[31], bytes[32], bytes[33]]);
    if width_i32 <= 0 || height_i32 == 0 || (bpp != 24 && bpp != 32) {
        return Err("unsupported BMP geometry or bit depth");
    }
    // Accept BI_RGB (0) and BI_BITFIELDS (3 for 32bpp).
    if compression != 0 && !(compression == 3 && bpp == 32) {
        return Err("compressed BMP not supported");
    }
    let width = width_i32 as usize;
    let height = height_i32.unsigned_abs() as usize;
    let top_down = height_i32 < 0;
    let bytes_per_px = usize::from(bpp / 8);
    let row_stride = (width * bytes_per_px).div_ceil(4) * 4;
    let needed = pixel_offset
        .checked_add(row_stride.checked_mul(height).ok_or("BMP size overflow")?)
        .ok_or("BMP offset overflow")?;
    if bytes.len() < needed {
        return Err("truncated BMP pixel payload");
    }
    let rgba_len = width
        .checked_mul(height)
        .and_then(|n| n.checked_mul(4))
        .ok_or("RGBA buffer overflow")?;
    let mut rgba = vec![0u8; rgba_len];
    for y in 0..height {
        let src_row = if top_down { y } else { height - 1 - y };
        let row_start = pixel_offset + src_row * row_stride;
        for x in 0..width {
            let src = row_start + x * bytes_per_px;
            let dst = (y * width + x) * 4;
            rgba[dst] = bytes[src + 2]; // R
            rgba[dst + 1] = bytes[src + 1]; // G
            rgba[dst + 2] = bytes[src]; // B
            rgba[dst + 3] = if bytes_per_px == 4 {
                bytes[src + 3]
            } else {
                255
            };
        }
    }
    Ok((width as u32, height as u32, rgba))
}

/// Real cross-platform OS `PlatformDriver` enabled via `--features os-native`.
#[cfg(feature = "os-native")]
pub struct NativePlatformDriver {
    synthetic_tag: u64,
    generation: AtomicU64,
    safe_env: Vec<(String, String)>,
    privacy: Arc<PrivacyShield>,
}

#[cfg(feature = "os-native")]
impl Default for NativePlatformDriver {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "os-native")]
impl NativePlatformDriver {
    pub fn new() -> Self {
        Self::with_safe_env(Vec::new())
    }

    pub fn with_safe_env(safe_env: Vec<(String, String)>) -> Self {
        Self::with_safe_env_and_privacy(safe_env, Arc::new(PrivacyShield::default()))
    }

    pub fn with_safe_env_and_privacy(
        safe_env: Vec<(String, String)>,
        privacy: Arc<PrivacyShield>,
    ) -> Self {
        let rnd = generate_random_bytes_32();
        let mut tag = u64::from_le_bytes([
            rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5], rnd[6], rnd[7],
        ]);
        if tag == 0 {
            tag = 0x504F_4E59_5645_5350;
        }
        Self {
            synthetic_tag: tag,
            generation: AtomicU64::new(1),
            safe_env,
            privacy,
        }
    }

    fn apply_safe_env(&self, cmd: &mut Command) {
        cmd.env_clear();
        for (k, v) in &self.safe_env {
            if SAFE_CHILD_ENV_ALLOWLIST
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(k))
            {
                cmd.env(k, v);
            }
        }
    }

    fn run_command_argv(&self, program: &str, args: &[String]) -> Result<(), PlatformError> {
        let prog = validate_exec_token(program).map_err(|e| PlatformError::Io(e.into()))?;
        let mut cmd = Command::new(prog);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        self.apply_safe_env(&mut cmd);
        cmd.spawn()
            .map_err(|e| PlatformError::Io(format!("failed to spawn '{prog}': {e}")))?;
        Ok(())
    }

    fn open_app_native(&self, app_id: &str) -> Result<(), PlatformError> {
        let app = validate_exec_token(app_id).map_err(|e| PlatformError::Io(e.into()))?;
        #[cfg(target_os = "macos")]
        {
            let mut cmd = Command::new("open");
            cmd.arg("-a")
                .arg(app)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            self.apply_safe_env(&mut cmd);
            cmd.spawn()
                .map_err(|e| PlatformError::Io(format!("open -a failed: {e}")))?;
            Ok(())
        }
        #[cfg(target_os = "windows")]
        {
            // Direct spawn without shell interpolation; falls back to explorer.exe for app names.
            let mut direct = Command::new(app);
            direct
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            self.apply_safe_env(&mut direct);
            if direct.spawn().is_ok() {
                return Ok(());
            }
            let mut explorer = Command::new("explorer.exe");
            explorer
                .arg(app)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            self.apply_safe_env(&mut explorer);
            explorer
                .spawn()
                .map_err(|e| PlatformError::Io(format!("failed to open app '{app}': {e}")))?;
            Ok(())
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let mut direct = Command::new(app);
            direct
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            self.apply_safe_env(&mut direct);
            if direct.spawn().is_ok() {
                return Ok(());
            }
            let mut xdg = Command::new("xdg-open");
            xdg.arg(app)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            self.apply_safe_env(&mut xdg);
            xdg.spawn()
                .map_err(|e| PlatformError::Io(format!("failed to open app '{app}': {e}")))?;
            Ok(())
        }
    }
}

#[cfg(feature = "os-native")]
impl PlatformDriver for NativePlatformDriver {
    fn synthetic_event_tag(&self) -> u64 {
        self.synthetic_tag
    }

    fn active_window_identity(&self) -> Result<WindowIdentity, PlatformError> {
        os_backend::active_window_info().map(|(id, _)| id)
    }

    fn active_target_context(&self) -> Result<TargetContext, PlatformError> {
        let (id, window_id) = os_backend::active_window_info()?;
        let ui_state_hash = compute_ui_state_hash(
            id.pid,
            window_id,
            &id.process_path,
            &id.window_title,
            &id.window_class,
        );
        Ok(TargetContext {
            pid: id.pid,
            process_path: id.process_path,
            window_id,
            window_title: id.window_title,
            url_domain: None,
            element_role: None,
            element_label: None,
            is_password_field: false,
            ui_state_hash,
        })
    }

    fn capture_screenshot(
        &self,
        privacy: &PrivacyShield,
        overlay: Option<&dyn OverlayWindowExt>,
    ) -> Result<ScreenshotBuffer, PlatformError> {
        let id = self.active_window_identity()?;
        privacy.check_window_allowed(&id)?;

        let _hide_guard = match overlay {
            Some(ov) => {
                let native_excl = ov.set_exclude_from_capture(true)?;
                if native_excl {
                    None
                } else {
                    Some(CaptureHideGuard::enter(ov)?)
                }
            }
            None => None,
        };

        let raw = os_backend::capture_raw_screenshot()?;
        Ok(privacy.redact_screenshot(raw)?)
    }

    fn read_ui_tree(&self, privacy: &PrivacyShield) -> Result<UiTreeSnapshot, PlatformError> {
        let id = self.active_window_identity()?;
        privacy.check_window_allowed(&id)?;
        let context = self.active_target_context()?;
        let bounds = os_backend::active_window_bounds().unwrap_or((0, 0, 0, 0));
        let root_node = UiNode {
            role: "window".to_string(),
            label: privacy.redact_text(&context.window_title),
            is_password_field: false,
            bounds,
        };
        Ok(UiTreeSnapshot {
            context,
            nodes: vec![root_node],
            untrusted_source: true,
        })
    }

    fn execute(
        &self,
        approved: ApprovedAction,
        expected_generation: u64,
    ) -> Result<ExecutionReceipt, PlatformError> {
        let current_gen = self.generation.load(Ordering::SeqCst);
        if current_gen != expected_generation {
            return Err(PlatformError::InterruptedStaleGeneration {
                expected: expected_generation,
                current: current_gen,
            });
        }

        // Live TOCTOU + fail-closed PrivacyShield re-verification before side effects.
        let live_id = self.active_window_identity()?;
        self.privacy.check_window_allowed(&live_id)?;
        let live_ctx = self.active_target_context()?;
        if live_ctx.pid != approved.target_pid()
            || live_ctx.window_id != approved.window_id()
            || live_ctx.ui_state_hash != approved.ui_state_hash()
        {
            return Err(PlatformError::ContextChangedBeforeExecution {
                expected: format!(
                    "pid={} win={} hash={}",
                    approved.target_pid(),
                    approved.window_id(),
                    approved.ui_state_hash()
                ),
                actual: format!(
                    "pid={} win={} hash={}",
                    live_ctx.pid, live_ctx.window_id, live_ctx.ui_state_hash
                ),
            });
        }

        let action_kind = approved.action().kind_name();
        match approved.action() {
            Action::Screenshot | Action::ReadUiTree => {}
            Action::Click { x, y, button } => {
                os_backend::click(*x, *y, *button, self.synthetic_tag)?;
            }
            Action::TypeText { text } => {
                os_backend::type_text(text, self.synthetic_tag)?;
            }
            Action::PressKey { key, modifiers } => {
                os_backend::press_key(key, modifiers, self.synthetic_tag)?;
            }
            Action::Scroll { delta_x, delta_y } => {
                os_backend::scroll(*delta_x, *delta_y, self.synthetic_tag)?;
            }
            Action::OpenApp { app_id } => {
                self.open_app_native(app_id)?;
            }
            Action::RunCommand { program, args } => {
                self.run_command_argv(program, args)?;
            }
        }

        Ok(ExecutionReceipt {
            action_kind,
            generation_id: current_gen,
            synthetic_tag_applied: self.synthetic_tag,
        })
    }

    fn release_all_modifiers_and_buttons(&self) -> Result<(), PlatformError> {
        os_backend::release_all_modifiers_and_buttons(self.synthetic_tag)
    }

    fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    fn handle_observed_input(&self, event: ObservedInputEvent) -> bool {
        let tag = match event {
            ObservedInputEvent::MouseMoved { tag, .. }
            | ObservedInputEvent::DoubleEscape { tag } => tag,
        };
        if tag == Some(self.synthetic_tag) {
            return false;
        }
        self.generation.fetch_add(1, Ordering::SeqCst);
        true
    }
}

#[cfg(all(feature = "os-native", target_os = "windows"))]
mod os_backend {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::{null, null_mut};

    use pony_vesper_safety::{MouseButton, ScreenshotBuffer, WindowIdentity};

    use super::{key_name_to_vk, normalize_abs_coord};
    use crate::driver::PlatformError;

    type Hwnd = *mut c_void;
    type Handle = *mut c_void;
    type Hdc = *mut c_void;
    type Hbitmap = *mut c_void;
    type Hgdiobj = *mut c_void;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const SM_CXSCREEN: i32 = 0;
    const SM_CYSCREEN: i32 = 1;
    const SRCCOPY: u32 = 0x00CC_0020;
    const DIB_RGB_COLORS: u32 = 0;
    const BI_RGB: u32 = 0;

    const INPUT_MOUSE: u32 = 0;
    const INPUT_KEYBOARD: u32 = 1;

    const MOUSEEVENTF_MOVE: u32 = 0x0001;
    const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;
    const MOUSEEVENTF_LEFTUP: u32 = 0x0004;
    const MOUSEEVENTF_RIGHTDOWN: u32 = 0x0008;
    const MOUSEEVENTF_RIGHTUP: u32 = 0x0010;
    const MOUSEEVENTF_MIDDLEDOWN: u32 = 0x0020;
    const MOUSEEVENTF_MIDDLEUP: u32 = 0x0040;
    const MOUSEEVENTF_WHEEL: u32 = 0x0800;
    const MOUSEEVENTF_HWHEEL: u32 = 0x1000;
    const MOUSEEVENTF_ABSOLUTE: u32 = 0x8000;

    const KEYEVENTF_KEYUP: u32 = 0x0002;
    const KEYEVENTF_UNICODE: u32 = 0x0004;

    const WHEEL_DELTA: i32 = 120;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MouseInput {
        dx: i32,
        dy: i32,
        mouse_data: u32,
        dw_flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct KeybdInput {
        w_vk: u16,
        w_scan: u16,
        dw_flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    union InputUnion {
        mi: MouseInput,
        ki: KeybdInput,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Input {
        r#type: u32,
        u: InputUnion,
    }

    #[repr(C)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }

    #[repr(C)]
    struct BitmapInfo {
        bmi_header: BitmapInfoHeader,
        bmi_colors: [u32; 1],
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetForegroundWindow() -> Hwnd;
        fn GetWindowThreadProcessId(hwnd: Hwnd, lpdw_process_id: *mut u32) -> u32;
        fn GetWindowTextW(hwnd: Hwnd, lp_string: *mut u16, n_max_count: i32) -> i32;
        fn GetClassNameW(hwnd: Hwnd, lp_class_name: *mut u16, n_max_count: i32) -> i32;
        fn GetWindowRect(hwnd: Hwnd, lp_rect: *mut Rect) -> i32;
        fn GetSystemMetrics(n_index: i32) -> i32;
        fn GetDC(hwnd: Hwnd) -> Hdc;
        fn ReleaseDC(hwnd: Hwnd, hdc: Hdc) -> i32;
        fn SendInput(c_inputs: u32, p_inputs: *const Input, cb_size: i32) -> u32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: Hdc) -> Hdc;
        fn DeleteDC(hdc: Hdc) -> i32;
        fn CreateCompatibleBitmap(hdc: Hdc, cx: i32, cy: i32) -> Hbitmap;
        fn SelectObject(hdc: Hdc, h: Hgdiobj) -> Hgdiobj;
        fn DeleteObject(ho: Hgdiobj) -> i32;
        fn BitBlt(
            hdc: Hdc,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            hdc_src: Hdc,
            x1: i32,
            y1: i32,
            rop: u32,
        ) -> i32;
        fn GetDIBits(
            hdc: Hdc,
            hbm: Hbitmap,
            start: u32,
            c_lines: u32,
            lpv_bits: *mut c_void,
            lpbmi: *mut BitmapInfo,
            usage: u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32)
            -> Handle;
        fn QueryFullProcessImageNameW(
            h_process: Handle,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn CloseHandle(h_object: Handle) -> i32;
    }

    fn send_inputs(inputs: &[Input]) -> Result<(), PlatformError> {
        if inputs.is_empty() {
            return Ok(());
        }
        // SAFETY: `inputs` is a valid contiguous slice of `Input` with exact C ABI layout.
        let sent = unsafe {
            SendInput(
                inputs.len() as u32,
                inputs.as_ptr(),
                size_of::<Input>() as i32,
            )
        };
        if sent as usize != inputs.len() {
            return Err(PlatformError::Io(format!(
                "Win32 SendInput sent {sent}/{} events",
                inputs.len()
            )));
        }
        Ok(())
    }

    fn mouse_input(dx: i32, dy: i32, mouse_data: u32, dw_flags: u32, tag: u64) -> Input {
        Input {
            r#type: INPUT_MOUSE,
            u: InputUnion {
                mi: MouseInput {
                    dx,
                    dy,
                    mouse_data,
                    dw_flags,
                    time: 0,
                    dw_extra_info: tag as usize,
                },
            },
        }
    }

    fn key_input(w_vk: u16, w_scan: u16, dw_flags: u32, tag: u64) -> Input {
        Input {
            r#type: INPUT_KEYBOARD,
            u: InputUnion {
                ki: KeybdInput {
                    w_vk,
                    w_scan,
                    dw_flags,
                    time: 0,
                    dw_extra_info: tag as usize,
                },
            },
        }
    }

    pub fn active_window_info() -> Result<(WindowIdentity, u64), PlatformError> {
        // SAFETY: GetForegroundWindow takes no pointers and returns a window handle or null.
        let hwnd = unsafe { GetForegroundWindow() };
        if hwnd.is_null() {
            return Err(PlatformError::Io("no foreground window available".into()));
        }

        let mut pid: u32 = 0;
        // SAFETY: `hwnd` is non-null and `pid` is a valid mutable stack variable.
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut pid);
        }

        let mut title_buf = [0u16; 512];
        // SAFETY: `title_buf` has capacity 512 UTF-16 code units.
        let title_len =
            unsafe { GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32) };
        let window_title = if title_len > 0 {
            String::from_utf16_lossy(&title_buf[..title_len as usize])
        } else {
            String::new()
        };

        let mut class_buf = [0u16; 256];
        // SAFETY: `class_buf` has capacity 256 UTF-16 code units.
        let class_len =
            unsafe { GetClassNameW(hwnd, class_buf.as_mut_ptr(), class_buf.len() as i32) };
        let window_class = if class_len > 0 {
            String::from_utf16_lossy(&class_buf[..class_len as usize])
        } else {
            String::new()
        };

        let mut process_path = String::new();
        if pid != 0 {
            // SAFETY: OpenProcess/QueryFullProcessImageNameW/CloseHandle operate on owned handle.
            unsafe {
                let proc_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                if !proc_handle.is_null() {
                    let mut path_buf = [0u16; 1024];
                    let mut path_len = path_buf.len() as u32;
                    if QueryFullProcessImageNameW(
                        proc_handle,
                        0,
                        path_buf.as_mut_ptr(),
                        &mut path_len,
                    ) != 0
                        && (path_len as usize) <= path_buf.len()
                    {
                        process_path = String::from_utf16_lossy(&path_buf[..path_len as usize]);
                    }
                    CloseHandle(proc_handle);
                }
            }
            if process_path.is_empty() {
                process_path = "<elevated-or-inaccessible>".into();
            }
        }

        Ok((
            WindowIdentity {
                pid,
                process_path,
                bundle_id: None,
                window_class,
                window_title,
            },
            hwnd as usize as u64,
        ))
    }

    pub fn active_window_bounds() -> Option<(i32, i32, u32, u32)> {
        // SAFETY: Win32 handle lookup and stack-allocated RECT output.
        unsafe {
            let hwnd = GetForegroundWindow();
            if hwnd.is_null() {
                return None;
            }
            let mut r = Rect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if GetWindowRect(hwnd, &mut r) == 0 {
                return None;
            }
            let w = r.right.saturating_sub(r.left).max(0) as u32;
            let h = r.bottom.saturating_sub(r.top).max(0) as u32;
            Some((r.left, r.top, w, h))
        }
    }

    pub fn capture_raw_screenshot() -> Result<ScreenshotBuffer, PlatformError> {
        struct ScreenDcGuard(Hdc);
        impl Drop for ScreenDcGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    // SAFETY: Releases DC acquired from `GetDC(null_mut())`.
                    unsafe {
                        ReleaseDC(null_mut(), self.0);
                    }
                }
            }
        }
        struct MemDcGuard(Hdc);
        impl Drop for MemDcGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    // SAFETY: Deletes compatible DC created by `CreateCompatibleDC`.
                    unsafe {
                        DeleteDC(self.0);
                    }
                }
            }
        }
        struct BitmapGuard(Hbitmap);
        impl Drop for BitmapGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    // SAFETY: Deletes bitmap created by `CreateCompatibleBitmap`.
                    unsafe {
                        DeleteObject(self.0);
                    }
                }
            }
        }

        // SAFETY: All GDI handles are checked for null and released via RAII guards.
        unsafe {
            let width = GetSystemMetrics(SM_CXSCREEN);
            let height = GetSystemMetrics(SM_CYSCREEN);
            if width <= 0 || height <= 0 {
                return Err(PlatformError::Io("invalid primary screen metrics".into()));
            }
            let screen_dc = ScreenDcGuard(GetDC(null_mut()));
            if screen_dc.0.is_null() {
                return Err(PlatformError::Io("GetDC failed".into()));
            }
            let mem_dc = MemDcGuard(CreateCompatibleDC(screen_dc.0));
            if mem_dc.0.is_null() {
                return Err(PlatformError::Io("CreateCompatibleDC failed".into()));
            }
            let bitmap = BitmapGuard(CreateCompatibleBitmap(screen_dc.0, width, height));
            if bitmap.0.is_null() {
                return Err(PlatformError::Io("CreateCompatibleBitmap failed".into()));
            }
            let old_obj = SelectObject(mem_dc.0, bitmap.0);
            let blt_ok = BitBlt(mem_dc.0, 0, 0, width, height, screen_dc.0, 0, 0, SRCCOPY);
            SelectObject(mem_dc.0, old_obj);
            if blt_ok == 0 {
                return Err(PlatformError::Io("BitBlt failed".into()));
            }

            let pixel_bytes = (width as usize)
                .checked_mul(height as usize)
                .and_then(|n| n.checked_mul(4))
                .ok_or_else(|| PlatformError::Io("screenshot buffer overflow".into()))?;
            let mut bgra = vec![0u8; pixel_bytes];
            let mut bmi = BitmapInfo {
                bmi_header: BitmapInfoHeader {
                    bi_size: size_of::<BitmapInfoHeader>() as u32,
                    bi_width: width,
                    bi_height: -height, // top-down DIB
                    bi_planes: 1,
                    bi_bit_count: 32,
                    bi_compression: BI_RGB,
                    bi_size_image: 0,
                    bi_x_pels_per_meter: 0,
                    bi_y_pels_per_meter: 0,
                    bi_clr_used: 0,
                    bi_clr_important: 0,
                },
                bmi_colors: [0],
            };
            let rows = GetDIBits(
                mem_dc.0,
                bitmap.0,
                0,
                height as u32,
                bgra.as_mut_ptr().cast::<c_void>(),
                &mut bmi,
                DIB_RGB_COLORS,
            );
            if rows == 0 {
                return Err(PlatformError::Io("GetDIBits failed".into()));
            }

            // Convert BGRA -> RGBA in place.
            for px in bgra.chunks_exact_mut(4) {
                px.swap(0, 2);
                px[3] = 255;
            }
            let _ = null::<u8>();
            Ok(ScreenshotBuffer {
                width: width as u32,
                height: height as u32,
                rgba: bgra,
                sensitive_regions: Vec::new(),
            })
        }
    }

    pub fn click(x: i32, y: i32, button: MouseButton, tag: u64) -> Result<(), PlatformError> {
        // SAFETY: Read-only Win32 metrics lookup.
        let (sw, sh) = unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
        let nx = normalize_abs_coord(x, sw);
        let ny = normalize_abs_coord(y, sh);
        let (down, up) = match button {
            MouseButton::Left => (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
            MouseButton::Right => (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
            MouseButton::Middle => (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
        };
        let inputs = [
            mouse_input(nx, ny, 0, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE, tag),
            mouse_input(nx, ny, 0, down | MOUSEEVENTF_ABSOLUTE, tag),
            mouse_input(nx, ny, 0, up | MOUSEEVENTF_ABSOLUTE, tag),
        ];
        send_inputs(&inputs)
    }

    pub fn scroll(delta_x: i32, delta_y: i32, tag: u64) -> Result<(), PlatformError> {
        let mut inputs = Vec::with_capacity(2);
        if delta_y != 0 {
            let amount = delta_y.saturating_mul(WHEEL_DELTA) as u32;
            inputs.push(mouse_input(0, 0, amount, MOUSEEVENTF_WHEEL, tag));
        }
        if delta_x != 0 {
            let amount = delta_x.saturating_mul(WHEEL_DELTA) as u32;
            inputs.push(mouse_input(0, 0, amount, MOUSEEVENTF_HWHEEL, tag));
        }
        send_inputs(&inputs)
    }

    pub fn type_text(text: &str, tag: u64) -> Result<(), PlatformError> {
        let mut inputs = Vec::with_capacity(text.len() * 2);
        for unit in text.encode_utf16() {
            inputs.push(key_input(0, unit, KEYEVENTF_UNICODE, tag));
            inputs.push(key_input(0, unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP, tag));
        }
        send_inputs(&inputs)
    }

    pub fn press_key(key: &str, modifiers: &[String], tag: u64) -> Result<(), PlatformError> {
        let main_vk = key_name_to_vk(key)
            .ok_or_else(|| PlatformError::Io(format!("unsupported key '{key}'")))?;
        let mut mod_vks = Vec::with_capacity(modifiers.len());
        for m in modifiers {
            let vk = key_name_to_vk(m)
                .ok_or_else(|| PlatformError::Io(format!("unsupported modifier '{m}'")))?;
            mod_vks.push(vk);
        }
        let mut inputs = Vec::with_capacity(mod_vks.len() * 2 + 2);
        for &vk in &mod_vks {
            inputs.push(key_input(vk, 0, 0, tag));
        }
        inputs.push(key_input(main_vk, 0, 0, tag));
        inputs.push(key_input(main_vk, 0, KEYEVENTF_KEYUP, tag));
        for &vk in mod_vks.iter().rev() {
            inputs.push(key_input(vk, 0, KEYEVENTF_KEYUP, tag));
        }
        send_inputs(&inputs)
    }

    pub fn release_all_modifiers_and_buttons(tag: u64) -> Result<(), PlatformError> {
        let inputs = [
            key_input(0x10, 0, KEYEVENTF_KEYUP, tag), // VK_SHIFT
            key_input(0x11, 0, KEYEVENTF_KEYUP, tag), // VK_CONTROL
            key_input(0x12, 0, KEYEVENTF_KEYUP, tag), // VK_MENU (Alt)
            key_input(0x5B, 0, KEYEVENTF_KEYUP, tag), // VK_LWIN
            key_input(0x5C, 0, KEYEVENTF_KEYUP, tag), // VK_RWIN
            mouse_input(0, 0, 0, MOUSEEVENTF_LEFTUP, tag),
            mouse_input(0, 0, 0, MOUSEEVENTF_RIGHTUP, tag),
            mouse_input(0, 0, 0, MOUSEEVENTF_MIDDLEUP, tag),
        ];
        send_inputs(&inputs)
    }
}

#[cfg(all(feature = "os-native", target_os = "macos"))]
mod os_backend {
    use std::fs;
    use std::process::Command;

    use pony_vesper_safety::{MouseButton, ScreenshotBuffer, WindowIdentity};

    use super::decode_uncompressed_bmp_rgba;
    use crate::driver::PlatformError;

    pub fn active_window_info() -> Result<(WindowIdentity, u64), PlatformError> {
        let script = r#"tell application "System Events"
            set p to first application process whose frontmost is true
            set pName to name of p
            set pId to unix id of p
            set wTitle to ""
            try
                set wTitle to name of front window of p
            end try
            return (pId as string) & tab & pName & tab & wTitle
        end tell"#;
        let out = Command::new("osascript")
            .arg("-e")
            .arg(script)
            .output()
            .map_err(|e| PlatformError::Io(format!("osascript failed: {e}")))?;
        if !out.status.success() {
            return Err(PlatformError::Io(
                "osascript active window query failed".into(),
            ));
        }
        let line = String::from_utf8_lossy(&out.stdout);
        let mut parts = line.trim().splitn(3, '\t');
        let pid: u32 = parts.next().unwrap_or("0").parse().unwrap_or(0);
        let app_name = parts.next().unwrap_or("").to_string();
        let window_title = parts.next().unwrap_or("").to_string();
        Ok((
            WindowIdentity {
                pid,
                process_path: app_name.clone(),
                bundle_id: None,
                window_class: app_name,
                window_title,
            },
            u64::from(pid),
        ))
    }

    pub fn active_window_bounds() -> Option<(i32, i32, u32, u32)> {
        None
    }

    pub fn capture_raw_screenshot() -> Result<ScreenshotBuffer, PlatformError> {
        let path = std::env::temp_dir().join(format!("pony-vesper-cap-{}.bmp", std::process::id()));
        let status = Command::new("screencapture")
            .arg("-x")
            .arg("-t")
            .arg("bmp")
            .arg(&path)
            .status()
            .map_err(|e| PlatformError::Io(format!("screencapture failed: {e}")))?;
        if !status.success() {
            let _ = fs::remove_file(&path);
            return Err(PlatformError::Io("screencapture exited non-zero".into()));
        }
        let bytes = fs::read(&path)
            .map_err(|e| PlatformError::Io(format!("failed reading screenshot: {e}")))?;
        let _ = fs::remove_file(&path);
        let (width, height, rgba) =
            decode_uncompressed_bmp_rgba(&bytes).map_err(|e| PlatformError::Io(e.into()))?;
        Ok(ScreenshotBuffer {
            width,
            height,
            rgba,
            sensitive_regions: Vec::new(),
        })
    }

    pub fn click(x: i32, y: i32, _button: MouseButton, _tag: u64) -> Result<(), PlatformError> {
        let status = Command::new("osascript")
            .arg("-e")
            .arg(format!(
                "tell application \"System Events\" to click at {{{x}, {y}}}"
            ))
            .status()
            .map_err(|e| PlatformError::Io(format!("osascript click failed: {e}")))?;
        if !status.success() {
            return Err(PlatformError::Io(
                "osascript click returned non-zero".into(),
            ));
        }
        Ok(())
    }

    pub fn scroll(_delta_x: i32, _delta_y: i32, _tag: u64) -> Result<(), PlatformError> {
        Err(PlatformError::Io(
            "native scroll on macOS requires CGEvent backend".into(),
        ))
    }

    pub fn type_text(text: &str, _tag: u64) -> Result<(), PlatformError> {
        let status = Command::new("osascript")
            .arg("-e")
            .arg("on run argv\ntell application \"System Events\" to keystroke (item 1 of argv)\nend run")
            .arg("--")
            .arg(text)
            .status()
            .map_err(|e| PlatformError::Io(format!("osascript type_text failed: {e}")))?;
        if !status.success() {
            return Err(PlatformError::Io(
                "osascript keystroke returned non-zero".into(),
            ));
        }
        Ok(())
    }

    pub fn press_key(key: &str, _modifiers: &[String], _tag: u64) -> Result<(), PlatformError> {
        type_text(key, _tag)
    }

    pub fn release_all_modifiers_and_buttons(_tag: u64) -> Result<(), PlatformError> {
        Ok(())
    }
}

#[cfg(all(
    feature = "os-native",
    not(any(target_os = "windows", target_os = "macos"))
))]
mod os_backend {
    use std::fs;
    use std::process::Command;

    use pony_vesper_safety::{MouseButton, ScreenshotBuffer, WindowIdentity};

    use crate::driver::PlatformError;

    pub fn active_window_info() -> Result<(WindowIdentity, u64), PlatformError> {
        let win_out = Command::new("xdotool")
            .arg("getactivewindow")
            .output()
            .map_err(|e| PlatformError::Io(format!("xdotool unavailable: {e}")))?;
        if !win_out.status.success() {
            return Err(PlatformError::Io("xdotool getactivewindow failed".into()));
        }
        let win_str = String::from_utf8_lossy(&win_out.stdout).trim().to_string();
        let window_id: u64 = win_str.parse().unwrap_or(0);

        let pid_out = Command::new("xdotool")
            .args(["getwindowpid", &win_str])
            .output()
            .ok();
        let pid: u32 = pid_out
            .as_ref()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
            .unwrap_or(0);

        let title_out = Command::new("xdotool")
            .args(["getwindowname", &win_str])
            .output()
            .ok();
        let window_title = title_out
            .as_ref()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();

        let process_path = if pid != 0 {
            fs::read_link(format!("/proc/{pid}/exe"))
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default()
        } else {
            String::new()
        };

        Ok((
            WindowIdentity {
                pid,
                process_path,
                bundle_id: None,
                window_class: String::new(),
                window_title,
            },
            window_id,
        ))
    }

    pub fn active_window_bounds() -> Option<(i32, i32, u32, u32)> {
        None
    }

    pub fn capture_raw_screenshot() -> Result<ScreenshotBuffer, PlatformError> {
        Err(PlatformError::Io(
            "Linux screenshot capture requires an X11/Wayland capture tool".into(),
        ))
    }

    pub fn click(x: i32, y: i32, button: MouseButton, _tag: u64) -> Result<(), PlatformError> {
        let btn = match button {
            MouseButton::Left => "1",
            MouseButton::Middle => "2",
            MouseButton::Right => "3",
        };
        let status = Command::new("xdotool")
            .args([
                "mousemove",
                "--",
                &x.to_string(),
                &y.to_string(),
                "click",
                btn,
            ])
            .status()
            .map_err(|e| PlatformError::Io(format!("xdotool click failed: {e}")))?;
        if !status.success() {
            return Err(PlatformError::Io("xdotool click returned non-zero".into()));
        }
        Ok(())
    }

    pub fn scroll(_delta_x: i32, delta_y: i32, _tag: u64) -> Result<(), PlatformError> {
        if delta_y == 0 {
            return Ok(());
        }
        let btn = if delta_y > 0 { "4" } else { "5" };
        let count = delta_y.unsigned_abs().min(20).to_string();
        let status = Command::new("xdotool")
            .args(["click", "--repeat", &count, btn])
            .status()
            .map_err(|e| PlatformError::Io(format!("xdotool scroll failed: {e}")))?;
        if !status.success() {
            return Err(PlatformError::Io("xdotool scroll returned non-zero".into()));
        }
        Ok(())
    }

    pub fn type_text(text: &str, _tag: u64) -> Result<(), PlatformError> {
        let status = Command::new("xdotool")
            .args(["type", "--clearmodifiers", "--", text])
            .status()
            .map_err(|e| PlatformError::Io(format!("xdotool type failed: {e}")))?;
        if !status.success() {
            return Err(PlatformError::Io("xdotool type returned non-zero".into()));
        }
        Ok(())
    }

    pub fn press_key(key: &str, modifiers: &[String], _tag: u64) -> Result<(), PlatformError> {
        let combo = if modifiers.is_empty() {
            key.to_string()
        } else {
            format!("{}+{key}", modifiers.join("+"))
        };
        let status = Command::new("xdotool")
            .args(["key", "--", &combo])
            .status()
            .map_err(|e| PlatformError::Io(format!("xdotool key failed: {e}")))?;
        if !status.success() {
            return Err(PlatformError::Io("xdotool key returned non-zero".into()));
        }
        Ok(())
    }

    pub fn release_all_modifiers_and_buttons(_tag: u64) -> Result<(), PlatformError> {
        let _ = Command::new("xdotool")
            .args(["keyup", "Shift_L", "Control_L", "Alt_L", "Super_L"])
            .status();
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn ui_state_hash_is_deterministic_and_sensitive_to_window_changes() {
        let h1 = compute_ui_state_hash(100, 1, "notepad.exe", "Untitled", "Notepad");
        let h2 = compute_ui_state_hash(100, 1, "notepad.exe", "Untitled", "Notepad");
        let h3 = compute_ui_state_hash(100, 1, "notepad.exe", "Changed", "Notepad");
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
    }

    #[test]
    fn normalize_abs_coord_maps_bounds_cleanly() {
        assert_eq!(normalize_abs_coord(0, 1920), 0);
        assert_eq!(normalize_abs_coord(1919, 1920), 65_535);
        assert_eq!(normalize_abs_coord(-50, 1920), 0);
        assert_eq!(normalize_abs_coord(9999, 1920), 65_535);
        assert_eq!(normalize_abs_coord(10, 0), 0);
    }

    #[test]
    fn key_name_to_vk_maps_common_keys() {
        assert_eq!(key_name_to_vk("enter"), Some(0x0D));
        assert_eq!(key_name_to_vk("Ctrl"), Some(0x11));
        assert_eq!(key_name_to_vk("a"), Some(0x41));
        assert_eq!(key_name_to_vk("F12"), Some(0x7B));
        assert_eq!(key_name_to_vk("not-a-real-key"), None);
    }

    #[test]
    fn validate_exec_token_rejects_empty_and_control_chars() {
        assert!(validate_exec_token("   ").is_err());
        assert!(validate_exec_token("notepad\0.exe").is_err());
        assert!(validate_exec_token("calc\n.exe").is_err());
        assert_eq!(validate_exec_token("notepad.exe"), Ok("notepad.exe"));
    }

    #[test]
    fn decode_uncompressed_bmp_converts_bgra_to_rgba() {
        // Minimal 1x1 32bpp top-down BMP (pixel BGRA = [10, 20, 30, 255])
        let mut bmp = vec![0u8; 58];
        bmp[0..2].copy_from_slice(b"BM");
        bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
        bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
        bmp[18..22].copy_from_slice(&1i32.to_le_bytes());
        bmp[22..26].copy_from_slice(&(-1i32).to_le_bytes());
        bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
        bmp[28..30].copy_from_slice(&32u16.to_le_bytes());
        bmp[54..58].copy_from_slice(&[10, 20, 30, 255]);

        let (w, h, rgba) = decode_uncompressed_bmp_rgba(&bmp).expect("valid bmp");
        assert_eq!((w, h), (1, 1));
        assert_eq!(rgba, vec![30, 20, 10, 255]);
    }
}
