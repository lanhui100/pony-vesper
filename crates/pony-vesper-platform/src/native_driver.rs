//! Real OS `PlatformDriver` implementation for Windows (Win32 FFI), macOS, and Linux.
//!
//! Pure-`std` helpers (TOCTOU hashing, virtual-desktop coordinate normalization, extended key
//! mapping, UTF-16 surrogate-safe typing chunker, scroll clamping, UWP AUMID detection, BMP
//! decoding, and argv/env validation) are always compiled and unit-tested offline.
//! The live `NativePlatformDriver` is enabled under `#[cfg(feature = "os-native")]`.

use pony_vesper_safety::{hex_encode, sha256, PixelRect};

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
#[cfg(feature = "os-native")]
use crate::win32_hooks::GlobalHotkeyEvent;

/// Maximum UTF-16 code units sent in a single `SendInput` batch for `TypeText`.
pub const TYPE_TEXT_MAX_UTF16_CHUNK: usize = 24;
/// Tighter UTF-16 batch cap for Windows legacy console hosts (`conhost`, `cmd`, `powershell`).
pub const LEGACY_CONSOLE_TYPE_TEXT_MAX_UTF16_CHUNK: usize = 12;
/// Default inter-chunk pacing delay (ms) between `SendInput` batches.
pub const DEFAULT_TYPE_TEXT_CHUNK_DELAY_MS: u64 = 3;
/// Inter-chunk pacing delay (ms) for Windows legacy console hosts to prevent dropped characters.
pub const LEGACY_CONSOLE_CHUNK_DELAY_MS: u64 = 12;

/// Returns `(max_utf16_chunk_units, inter_chunk_delay_ms)` tailored to `process_path`.
pub fn type_text_pacing_for_process(process_path: &str) -> (usize, u64) {
    let base = process_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(process_path)
        .trim()
        .to_ascii_lowercase();
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    if matches!(stem, "conhost" | "cmd" | "powershell") {
        (
            LEGACY_CONSOLE_TYPE_TEXT_MAX_UTF16_CHUNK,
            LEGACY_CONSOLE_CHUNK_DELAY_MS,
        )
    } else {
        (TYPE_TEXT_MAX_UTF16_CHUNK, DEFAULT_TYPE_TEXT_CHUNK_DELAY_MS)
    }
}

/// Maximum scroll wheel notches per axis in a single scroll action (prevents overflow/runaway).
pub const MAX_SCROLL_NOTCHES: i32 = 20;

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

/// Win32 Virtual-Key mapping including whether `KEYEVENTF_EXTENDEDKEY` is required.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Win32KeySpec {
    pub vk: u16,
    pub extended: bool,
}

/// Planned segment for `TypeText` input dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeTextSegment {
    /// Emit a real `VK_RETURN` keypress instead of a Unicode newline code unit.
    ReturnKey,
    /// Emit a contiguous slice of UTF-16 code units without splitting any surrogate pair.
    UnicodeChunk(Vec<u16>),
}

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

/// Computes a TOCTOU SHA-256 UI state hash that also binds focused element role, password-field
/// status, and browser URL domain (when available from UI Automation).
#[allow(clippy::too_many_arguments)]
pub fn compute_ui_state_hash_with_focus(
    pid: u32,
    window_id: u64,
    process_path: &str,
    window_title: &str,
    window_class: &str,
    element_role: Option<&str>,
    is_password_field: bool,
    url_domain: Option<&str>,
) -> String {
    let role = element_role.unwrap_or("");
    let domain = url_domain.unwrap_or("");
    let mut payload = Vec::with_capacity(
        40 + process_path.len()
            + window_title.len()
            + window_class.len()
            + role.len()
            + domain.len(),
    );
    payload.extend_from_slice(&pid.to_le_bytes());
    payload.extend_from_slice(&window_id.to_le_bytes());
    payload.extend_from_slice(process_path.as_bytes());
    payload.push(0);
    payload.extend_from_slice(window_title.as_bytes());
    payload.push(0);
    payload.extend_from_slice(window_class.as_bytes());
    payload.push(0);
    payload.extend_from_slice(role.as_bytes());
    payload.push(0);
    payload.push(u8::from(is_password_field));
    payload.push(0);
    payload.extend_from_slice(domain.as_bytes());
    hex_encode(&sha256(&payload))
}

/// Clips a virtual-desktop rectangle `(left, top, right, bottom)` into buffer-local `PixelRect`
/// coordinates relative to `(origin_x, origin_y)` for a `(buf_w, buf_h)` screenshot.
pub fn clip_screen_rect_to_buffer(
    rect: (i32, i32, i32, i32),
    origin: (i32, i32),
    buf_w: u32,
    buf_h: u32,
) -> Option<PixelRect> {
    if buf_w == 0 || buf_h == 0 || rect.2 <= rect.0 || rect.3 <= rect.1 {
        return None;
    }
    let rel_left = i64::from(rect.0) - i64::from(origin.0);
    let rel_top = i64::from(rect.1) - i64::from(origin.1);
    let rel_right = i64::from(rect.2) - i64::from(origin.0);
    let rel_bottom = i64::from(rect.3) - i64::from(origin.1);

    let max_x = i64::from(buf_w);
    let max_y = i64::from(buf_h);

    let x0 = rel_left.clamp(0, max_x);
    let y0 = rel_top.clamp(0, max_y);
    let x1 = rel_right.clamp(0, max_x);
    let y1 = rel_bottom.clamp(0, max_y);

    if x1 <= x0 || y1 <= y0 {
        return None;
    }
    Some(PixelRect {
        x: x0 as u32,
        y: y0 as u32,
        width: (x1 - x0) as u32,
        height: (y1 - y0) as u32,
    })
}

/// Normalizes a virtual-desktop coordinate (`coord` in `[origin, origin + extent - 1]`)
/// into Win32 `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK` range `[0, 65535]`.
pub fn normalize_virtual_desktop_coord(coord: i32, origin: i32, extent: i32) -> i32 {
    if extent <= 1 {
        return 0;
    }
    let rel = i64::from(coord) - i64::from(origin);
    let max_rel = i64::from(extent - 1);
    let clamped = rel.clamp(0, max_rel);
    ((clamped * 65_535 + max_rel / 2) / max_rel) as i32
}

/// Normalizes primary-screen coordinates `(x, y)` into Win32 `MOUSEEVENTF_ABSOLUTE` range `[0, 65535]`.
pub fn normalize_abs_coord(coord: i32, screen_extent: i32) -> i32 {
    normalize_virtual_desktop_coord(coord, 0, screen_extent)
}

/// Clamps scroll wheel notch deltas to `[-MAX_SCROLL_NOTCHES, MAX_SCROLL_NOTCHES]`.
pub fn clamp_scroll_notches(delta: i32) -> i32 {
    delta.clamp(-MAX_SCROLL_NOTCHES, MAX_SCROLL_NOTCHES)
}

/// Maps a canonical key name (case-insensitive) to a Win32 Virtual-Key code and extended-key flag.
///
/// Mirrors Benson's Windows key mapping:
/// - Navigation/editing/arrow/PrintScreen/Win/Right-Ctrl/Right-Alt set `extended = true`.
/// - Cross-platform `"cmd"`/`"command"` map to `VK_LCONTROL` (`0xA2`) on Windows while
///   `"win"`/`"super"`/`"meta"`/`"lwin"` map to `VK_LWIN` (`0x5B`, extended).
pub fn key_name_to_vk_spec(name: &str) -> Option<Win32KeySpec> {
    let trimmed = name.trim();
    if trimmed.len() == 1 {
        let b = trimmed.as_bytes()[0].to_ascii_uppercase();
        if b.is_ascii_alphanumeric() {
            return Some(Win32KeySpec {
                vk: u16::from(b),
                extended: false,
            });
        }
    }
    let (vk, extended) = match trimmed.to_ascii_lowercase().as_str() {
        "enter" | "return" => (0x0D, false),
        "esc" | "escape" => (0x1B, false),
        "tab" => (0x09, false),
        "backspace" | "bksp" => (0x08, false),
        "space" => (0x20, false),
        "delete" | "del" => (0x2E, true),
        "insert" | "ins" => (0x2D, true),
        "home" => (0x24, true),
        "end" => (0x23, true),
        "pageup" | "pgup" => (0x21, true),
        "pagedown" | "pgdn" => (0x22, true),
        "left" => (0x25, true),
        "up" => (0x26, true),
        "right" => (0x27, true),
        "down" => (0x28, true),
        "printscreen" | "prtsc" => (0x2C, true),
        "shift" | "lshift" => (0xA0, false),
        "rshift" => (0xA1, false),
        "ctrl" | "control" | "lctrl" | "cmd" | "command" => (0xA2, false),
        "rctrl" | "rcontrol" => (0xA3, true),
        "alt" | "option" | "lalt" => (0xA4, false),
        "ralt" | "roption" | "rmenu" => (0xA5, true),
        "win" | "meta" | "super" | "lwin" => (0x5B, true),
        "rwin" => (0x5C, true),
        "f1" => (0x70, false),
        "f2" => (0x71, false),
        "f3" => (0x72, false),
        "f4" => (0x73, false),
        "f5" => (0x74, false),
        "f6" => (0x75, false),
        "f7" => (0x76, false),
        "f8" => (0x77, false),
        "f9" => (0x78, false),
        "f10" => (0x79, false),
        "f11" => (0x7A, false),
        "f12" => (0x7B, false),
        _ => return None,
    };
    Some(Win32KeySpec { vk, extended })
}

/// Maps a canonical key name (case-insensitive) to a Win32 Virtual-Key code (`VK_*`).
pub fn key_name_to_vk(name: &str) -> Option<u16> {
    key_name_to_vk_spec(name).map(|spec| spec.vk)
}

/// Plans `TypeText` into newline `VK_RETURN` events and UTF-16 chunks of at most `max_chunk_units`
/// code units, normalizing `\r\n`/`\r` to `\n` and never splitting a UTF-16 surrogate pair.
pub fn plan_type_text_segments(text: &str, max_chunk_units: usize) -> Vec<TypeTextSegment> {
    let limit = max_chunk_units.max(2);
    let mut segments = Vec::new();
    let mut current: Vec<u16> = Vec::new();

    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            if !current.is_empty() {
                segments.push(TypeTextSegment::UnicodeChunk(std::mem::take(&mut current)));
            }
            segments.push(TypeTextSegment::ReturnKey);
            continue;
        }
        if ch == '\n' {
            if !current.is_empty() {
                segments.push(TypeTextSegment::UnicodeChunk(std::mem::take(&mut current)));
            }
            segments.push(TypeTextSegment::ReturnKey);
            continue;
        }

        let mut buf = [0u16; 2];
        let encoded = ch.encode_utf16(&mut buf);
        if current.len() + encoded.len() > limit && !current.is_empty() {
            segments.push(TypeTextSegment::UnicodeChunk(std::mem::take(&mut current)));
        }
        current.extend_from_slice(encoded);
    }

    if !current.is_empty() {
        segments.push(TypeTextSegment::UnicodeChunk(current));
    }
    segments
}

const APPS_FOLDER_PREFIX: &str = "shell:AppsFolder\\";

fn extract_uwp_aumid_body(app: &str) -> Option<&str> {
    let trimmed = app.trim();
    let body = match trimmed.get(..APPS_FOLDER_PREFIX.len()) {
        Some(prefix) if prefix.eq_ignore_ascii_case(APPS_FOLDER_PREFIX) => {
            trimmed.get(APPS_FOLDER_PREFIX.len()..)?
        }
        _ => trimmed,
    };
    if body.is_empty()
        || !body.bytes().all(|b| b.is_ascii_graphic())
        || body.contains("..")
        || body.chars().any(|c| {
            matches!(
                c,
                '\\' | '/' | ' ' | '"' | '\'' | ',' | ';' | '&' | '|' | '<' | '>'
            )
        })
    {
        return None;
    }
    let (pkg, app_id) = body.split_once('!')?;
    if pkg.is_empty() || app_id.is_empty() || !pkg.contains('_') || app_id.contains('!') {
        return None;
    }
    Some(body)
}

/// Returns `true` when `app` looks like a Windows Store/UWP AppUserModelID or `shell:AppsFolder\` target.
pub fn is_uwp_aumid(app: &str) -> bool {
    extract_uwp_aumid_body(app).is_some()
}

/// Formats a Store/UWP AUMID into an `explorer.exe` `shell:AppsFolder\<aumid>` argument.
pub fn uwp_launch_arg(app: &str) -> Option<String> {
    let body = extract_uwp_aumid_body(app)?;
    Some(format!("{APPS_FOLDER_PREFIX}{body}"))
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
    generation: Arc<AtomicU64>,
    safe_env: Vec<(String, String)>,
    privacy: Arc<PrivacyShield>,
    #[cfg(target_os = "windows")]
    last_synthetic_mouse_ms: Arc<AtomicU64>,
    #[cfg(target_os = "windows")]
    input_monitor: Option<crate::win32_hooks::Win32InputMonitor>,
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
        #[cfg(target_os = "windows")]
        os_backend::ensure_dpi_awareness();

        let rnd = generate_random_bytes_32();
        let mut tag = u64::from_le_bytes([
            rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5], rnd[6], rnd[7],
        ]);
        if tag == 0 {
            tag = 0x504F_4E59_5645_5350;
        }
        let generation = Arc::new(AtomicU64::new(1));

        #[cfg(target_os = "windows")]
        let last_synthetic_mouse_ms = Arc::new(AtomicU64::new(0));
        #[cfg(target_os = "windows")]
        let input_monitor = crate::win32_hooks::Win32InputMonitor::start(
            tag,
            Arc::clone(&generation),
            Arc::clone(&last_synthetic_mouse_ms),
        )
        .ok();

        Self {
            synthetic_tag: tag,
            generation,
            safe_env,
            privacy,
            #[cfg(target_os = "windows")]
            last_synthetic_mouse_ms,
            #[cfg(target_os = "windows")]
            input_monitor,
        }
    }

    /// Non-blocking poll for global hotkeys (`Alt+Space`, `Ctrl+Alt+B`, `Ctrl+Alt+M`, `Alt+Esc`, double-`Esc`).
    pub fn poll_global_hotkey(&self) -> Option<GlobalHotkeyEvent> {
        #[cfg(target_os = "windows")]
        {
            self.input_monitor
                .as_ref()
                .and_then(|mon| mon.try_recv_hotkey())
        }
        #[cfg(not(target_os = "windows"))]
        {
            None
        }
    }

    fn target_context_from_info(&self, id: WindowIdentity, window_id: u64) -> TargetContext {
        #[cfg(target_os = "windows")]
        let (url_domain, element_role, element_label, is_password_field) = {
            let focus = crate::win32_uia::query_focused_ui(
                window_id as usize as *mut std::ffi::c_void,
                &id.process_path,
            );
            let label = focus.label.map(|l| {
                if focus.is_password_field {
                    l
                } else {
                    self.privacy.redact_text(&l)
                }
            });
            (focus.url_domain, focus.role, label, focus.is_password_field)
        };
        #[cfg(not(target_os = "windows"))]
        let (url_domain, element_role, element_label, is_password_field): (
            Option<String>,
            Option<String>,
            Option<String>,
            bool,
        ) = (None, None, None, false);

        let ui_state_hash = compute_ui_state_hash_with_focus(
            id.pid,
            window_id,
            &id.process_path,
            &id.window_title,
            &id.window_class,
            element_role.as_deref(),
            is_password_field,
            url_domain.as_deref(),
        );
        TargetContext {
            pid: id.pid,
            process_path: id.process_path,
            window_id,
            window_title: id.window_title,
            url_domain,
            element_role,
            element_label,
            is_password_field,
            ui_state_hash,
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
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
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
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;

            // Store/UWP apps launch via `explorer.exe shell:AppsFolder\<aumid>` without shell parsing.
            if let Some(uwp_target) = uwp_launch_arg(app) {
                let mut explorer = Command::new("explorer.exe");
                explorer
                    .arg(&uwp_target)
                    .creation_flags(CREATE_NO_WINDOW)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                self.apply_safe_env(&mut explorer);
                explorer.spawn().map_err(|e| {
                    PlatformError::Io(format!("failed to open UWP app '{app}': {e}"))
                })?;
                return Ok(());
            }

            // Direct spawn without shell interpolation; falls back to explorer.exe for app names.
            let mut direct = Command::new(app);
            direct
                .creation_flags(CREATE_NO_WINDOW)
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
                .creation_flags(CREATE_NO_WINDOW)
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
        Ok(self.target_context_from_info(id, window_id))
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

        let raw = os_backend::capture_raw_screenshot(privacy, &self.safe_env)?;
        Ok(privacy.redact_screenshot(raw)?)
    }

    fn read_ui_tree(&self, privacy: &PrivacyShield) -> Result<UiTreeSnapshot, PlatformError> {
        let (id, window_id) = os_backend::active_window_info()?;
        privacy.check_window_allowed(&id)?;
        let context = self.target_context_from_info(id, window_id);
        #[cfg(target_os = "windows")]
        let mut nodes = crate::win32_uia::read_bounded_ui_tree(
            window_id as usize as *mut std::ffi::c_void,
            privacy,
        );
        #[cfg(not(target_os = "windows"))]
        let mut nodes: Vec<UiNode> = Vec::new();

        if nodes.is_empty() {
            let bounds = os_backend::active_window_bounds().unwrap_or((0, 0, 0, 0));
            nodes.push(UiNode {
                role: "window".to_string(),
                label: privacy.redact_text(&context.window_title),
                is_password_field: context.is_password_field,
                bounds,
            });
        }
        Ok(UiTreeSnapshot {
            context,
            nodes,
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

        // Single atomic OS foreground query for both fail-closed PrivacyShield and TOCTOU check.
        let (live_id, live_window_id) = os_backend::active_window_info()?;
        self.privacy.check_window_allowed(&live_id)?;
        let live_ctx = self.target_context_from_info(live_id, live_window_id);
        self.privacy
            .check_browser_domain_allowed(&live_ctx.process_path, live_ctx.url_domain.as_deref())?;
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
                #[cfg(target_os = "windows")]
                {
                    self.last_synthetic_mouse_ms
                        .store(crate::win32_hooks::monotonic_millis(), Ordering::Relaxed);
                }
                let res = os_backend::click(*x, *y, *button, self.synthetic_tag);
                #[cfg(target_os = "windows")]
                {
                    self.last_synthetic_mouse_ms
                        .store(crate::win32_hooks::monotonic_millis(), Ordering::Relaxed);
                }
                res?;
            }
            Action::TypeText { text } => {
                let (max_chunk, delay_ms) = type_text_pacing_for_process(&live_ctx.process_path);
                os_backend::type_text(text, self.synthetic_tag, max_chunk, delay_ms)?;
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

    fn poll_global_hotkey(&self) -> Option<GlobalHotkeyEvent> {
        NativePlatformDriver::poll_global_hotkey(self)
    }

    fn cursor_position(&self) -> Option<(i32, i32)> {
        os_backend::cursor_position()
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
    use std::ptr::null_mut;
    use std::sync::Once;
    use std::thread;
    use std::time::Duration;

    use pony_vesper_safety::{
        MouseButton, PixelRect, PrivacyShield, ScreenshotBuffer, WindowIdentity,
    };

    use super::{
        clamp_scroll_notches, clip_screen_rect_to_buffer, key_name_to_vk_spec,
        normalize_virtual_desktop_coord, plan_type_text_segments, TypeTextSegment, Win32KeySpec,
        TYPE_TEXT_MAX_UTF16_CHUNK,
    };
    use crate::driver::PlatformError;

    type Hwnd = *mut c_void;
    type Handle = *mut c_void;
    type Hdc = *mut c_void;
    type Hbitmap = *mut c_void;
    type Hgdiobj = *mut c_void;

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const SM_CXSCREEN: i32 = 0;
    const SM_CYSCREEN: i32 = 1;
    const SM_XVIRTUALSCREEN: i32 = 76;
    const SM_YVIRTUALSCREEN: i32 = 77;
    const SM_CXVIRTUALSCREEN: i32 = 78;
    const SM_CYVIRTUALSCREEN: i32 = 79;
    const DWMWA_EXTENDED_FRAME_BOUNDS: u32 = 9;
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
    const MOUSEEVENTF_MOVE_NOCOALESCE: u32 = 0x2000;
    const MOUSEEVENTF_VIRTUALDESK: u32 = 0x4000;
    const MOUSEEVENTF_ABSOLUTE: u32 = 0x8000;

    const KEYEVENTF_EXTENDEDKEY: u32 = 0x0001;
    const KEYEVENTF_KEYUP: u32 = 0x0002;
    const KEYEVENTF_UNICODE: u32 = 0x0004;
    const MAPVK_VK_TO_VSC: u32 = 0;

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
    struct Point {
        x: i32,
        y: i32,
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

    const _: () = assert!(size_of::<Point>() == 8);
    const _: () = assert!(size_of::<BitmapInfoHeader>() == 40);
    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(size_of::<MouseInput>() == 32);
    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(size_of::<KeybdInput>() == 24);
    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(size_of::<Input>() == 40);

    #[link(name = "user32")]
    extern "system" {
        fn SetProcessDpiAwarenessContext(value: *mut c_void) -> i32;
        fn GetForegroundWindow() -> Hwnd;
        fn GetWindowThreadProcessId(hwnd: Hwnd, lpdw_process_id: *mut u32) -> u32;
        fn GetWindowTextW(hwnd: Hwnd, lp_string: *mut u16, n_max_count: i32) -> i32;
        fn GetClassNameW(hwnd: Hwnd, lp_class_name: *mut u16, n_max_count: i32) -> i32;
        fn GetWindowRect(hwnd: Hwnd, lp_rect: *mut Rect) -> i32;
        fn GetCursorPos(lp_point: *mut Point) -> i32;
        fn GetSystemMetrics(n_index: i32) -> i32;
        fn GetDC(hwnd: Hwnd) -> Hdc;
        fn ReleaseDC(hwnd: Hwnd, hdc: Hdc) -> i32;
        fn MapVirtualKeyW(u_code: u32, u_map_type: u32) -> u32;
        fn SendInput(c_inputs: u32, p_inputs: *const Input, cb_size: i32) -> u32;
        fn EnumWindows(
            lp_enum_func: unsafe extern "system" fn(Hwnd, isize) -> i32,
            l_param: isize,
        ) -> i32;
        fn IsWindowVisible(hwnd: Hwnd) -> i32;
        fn IsIconic(hwnd: Hwnd) -> i32;
        fn GetWindowDisplayAffinity(hwnd: Hwnd, pdw_affinity: *mut u32) -> i32;
        fn PrintWindow(hwnd: Hwnd, hdc_blt: Hdc, n_flags: u32) -> i32;
    }

    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmGetWindowAttribute(
            hwnd: Hwnd,
            dw_attribute: u32,
            pv_attribute: *mut c_void,
            cb_attribute: u32,
        ) -> i32;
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

    static DPI_INIT: Once = Once::new();

    /// Enables Per-Monitor V2 DPI awareness once per process so screen coordinates and GDI capture
    /// match physical monitor pixels across scaled multi-monitor desktops.
    pub fn ensure_dpi_awareness() {
        DPI_INIT.call_once(|| {
            // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 == (DPI_AWARENESS_CONTEXT)-4
            let pmv2 = (-4isize) as *mut c_void;
            // SAFETY: Calling SetProcessDpiAwarenessContext with the documented sentinel is safe;
            // non-zero indicates success, zero indicates already set or older OS (non-fatal).
            unsafe {
                let _ = SetProcessDpiAwarenessContext(pmv2);
            }
        });
    }

    fn virtual_screen_rect() -> (i32, i32, i32, i32) {
        ensure_dpi_awareness();
        // SAFETY: Read-only Win32 system metrics queries.
        unsafe {
            let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
            let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
            let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
            let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
            if vw > 0 && vh > 0 {
                (vx, vy, vw, vh)
            } else {
                (
                    0,
                    0,
                    GetSystemMetrics(SM_CXSCREEN),
                    GetSystemMetrics(SM_CYSCREEN),
                )
            }
        }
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

    fn vk_key_input(spec: Win32KeySpec, key_up: bool, tag: u64) -> Input {
        // SAFETY: MapVirtualKeyW is a pure table lookup with no pointers.
        let scan = unsafe { MapVirtualKeyW(u32::from(spec.vk), MAPVK_VK_TO_VSC) } as u16;
        let mut flags = 0u32;
        if spec.extended {
            flags |= KEYEVENTF_EXTENDEDKEY;
        }
        if key_up {
            flags |= KEYEVENTF_KEYUP;
        }
        key_input(spec.vk, scan, flags, tag)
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
        ensure_dpi_awareness();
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
            // Prefer DWM extended frame bounds (excludes invisible Aero drop-shadow borders).
            let dwm_ok = DwmGetWindowAttribute(
                hwnd,
                DWMWA_EXTENDED_FRAME_BOUNDS,
                (&mut r as *mut Rect).cast::<c_void>(),
                size_of::<Rect>() as u32,
            ) == 0;
            if !dwm_ok && GetWindowRect(hwnd, &mut r) == 0 {
                return None;
            }
            let w = r.right.saturating_sub(r.left).max(0) as u32;
            let h = r.bottom.saturating_sub(r.top).max(0) as u32;
            Some((r.left, r.top, w, h))
        }
    }

    fn window_identity_for_hwnd(hwnd: Hwnd) -> WindowIdentity {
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

        WindowIdentity {
            pid,
            process_path,
            bundle_id: None,
            window_class,
            window_title,
        }
    }

    fn window_rect_for_hwnd(hwnd: Hwnd) -> Option<Rect> {
        // SAFETY: Reads DWM extended frame bounds with GetWindowRect fallback.
        unsafe {
            let mut r = Rect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            let dwm_ok = DwmGetWindowAttribute(
                hwnd,
                DWMWA_EXTENDED_FRAME_BOUNDS,
                (&mut r as *mut Rect).cast::<c_void>(),
                size_of::<Rect>() as u32,
            ) == 0;
            if !dwm_ok && GetWindowRect(hwnd, &mut r) == 0 {
                return None;
            }
            Some(r)
        }
    }

    struct SensitiveEnumCtx<'a> {
        privacy: &'a PrivacyShield,
        origin: (i32, i32),
        buf_w: u32,
        buf_h: u32,
        regions: Vec<PixelRect>,
    }

    unsafe extern "system" fn enum_sensitive_windows_proc(hwnd: Hwnd, l_param: isize) -> i32 {
        if hwnd.is_null() || l_param == 0 {
            return 1;
        }
        // SAFETY: `l_param` points to stack-owned `SensitiveEnumCtx` for the duration of `EnumWindows`.
        let ctx = unsafe { &mut *(l_param as *mut SensitiveEnumCtx<'_>) };
        // SAFETY: Read-only window visibility checks.
        let visible = unsafe { IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0 };
        if !visible {
            return 1;
        }
        let Some(rect) = window_rect_for_hwnd(hwnd) else {
            return 1;
        };
        let Some(clipped) = clip_screen_rect_to_buffer(
            (rect.left, rect.top, rect.right, rect.bottom),
            ctx.origin,
            ctx.buf_w,
            ctx.buf_h,
        ) else {
            return 1;
        };

        let mut affinity: u32 = 0;
        // SAFETY: Queries whether the window requested capture protection (WDA_MONITOR / WDA_EXCLUDEFROMCAPTURE).
        let affinity_protected =
            unsafe { GetWindowDisplayAffinity(hwnd, &mut affinity) != 0 && affinity != 0 };
        let identity = window_identity_for_hwnd(hwnd);
        if (affinity_protected || ctx.privacy.check_window_allowed(&identity).is_err())
            && !ctx.regions.contains(&clipped)
        {
            ctx.regions.push(clipped);
        }
        1
    }

    fn collect_sensitive_window_regions(
        privacy: &PrivacyShield,
        origin: (i32, i32),
        buf_w: u32,
        buf_h: u32,
    ) -> Vec<PixelRect> {
        let mut ctx = SensitiveEnumCtx {
            privacy,
            origin,
            buf_w,
            buf_h,
            regions: Vec::new(),
        };
        // SAFETY: `ctx` lives on the stack for the entire synchronous `EnumWindows` call.
        unsafe {
            let _ = EnumWindows(
                enum_sensitive_windows_proc,
                (&mut ctx as *mut SensitiveEnumCtx<'_>) as isize,
            );
        }
        ctx.regions
    }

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

    /// Captures a single window via `PrintWindow(hwnd, hdc, PW_RENDERFULLCONTENT)`.
    #[allow(dead_code)]
    pub fn capture_window_printwindow(hwnd: Hwnd) -> Result<ScreenshotBuffer, PlatformError> {
        const PW_RENDERFULLCONTENT: u32 = 2;
        if hwnd.is_null() {
            return Err(PlatformError::Io("null hwnd for PrintWindow".into()));
        }
        let rect = window_rect_for_hwnd(hwnd)
            .ok_or_else(|| PlatformError::Io("failed to query window bounds".into()))?;
        let width = rect.right.saturating_sub(rect.left);
        let height = rect.bottom.saturating_sub(rect.top);
        if width <= 0 || height <= 0 {
            return Err(PlatformError::Io(
                "empty window bounds for PrintWindow".into(),
            ));
        }
        let pixel_bytes = (width as usize)
            .checked_mul(height as usize)
            .and_then(|n| n.checked_mul(4))
            .ok_or_else(|| PlatformError::Io("PrintWindow buffer overflow".into()))?;
        // SAFETY: All GDI handles are checked for null and released via RAII guards.
        unsafe {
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
            let ok = PrintWindow(hwnd, mem_dc.0, PW_RENDERFULLCONTENT);
            SelectObject(mem_dc.0, old_obj);
            if ok == 0 {
                return Err(PlatformError::Io("PrintWindow failed".into()));
            }
            let mut bgra = vec![0u8; pixel_bytes];
            let mut bmi = BitmapInfo {
                bmi_header: BitmapInfoHeader {
                    bi_size: size_of::<BitmapInfoHeader>() as u32,
                    bi_width: width,
                    bi_height: -height,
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
                return Err(PlatformError::Io("GetDIBits failed for PrintWindow".into()));
            }
            for px in bgra.chunks_exact_mut(4) {
                px.swap(0, 2);
                px[3] = 255;
            }
            Ok(ScreenshotBuffer {
                width: width as u32,
                height: height as u32,
                rgba: bgra,
                sensitive_regions: Vec::new(),
            })
        }
    }

    pub fn capture_raw_screenshot(
        privacy: &PrivacyShield,
        _safe_env: &[(String, String)],
    ) -> Result<ScreenshotBuffer, PlatformError> {
        ensure_dpi_awareness();

        // Capture full virtual desktop so multi-monitor coordinates match `click()`.
        let (vx, vy, width, height) = virtual_screen_rect();
        if width <= 0 || height <= 0 {
            return Err(PlatformError::Io("invalid virtual screen metrics".into()));
        }

        // Enumerate sensitive/protected windows BEFORE BitBlt to prevent TOCTOU leaks.
        let mut sensitive_regions =
            collect_sensitive_window_regions(privacy, (vx, vy), width as u32, height as u32);

        // SAFETY: All GDI handles are checked for null and released via RAII guards.
        unsafe {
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
            let blt_ok = BitBlt(mem_dc.0, 0, 0, width, height, screen_dc.0, vx, vy, SRCCOPY);
            SelectObject(mem_dc.0, old_obj);
            if blt_ok == 0 {
                return Err(PlatformError::Io("BitBlt failed".into()));
            }

            // Re-enumerate AFTER BitBlt and union so windows appearing mid-capture are also masked.
            for rect in
                collect_sensitive_window_regions(privacy, (vx, vy), width as u32, height as u32)
            {
                if !sensitive_regions.contains(&rect) {
                    sensitive_regions.push(rect);
                }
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
            Ok(ScreenshotBuffer {
                width: width as u32,
                height: height as u32,
                rgba: bgra,
                sensitive_regions,
            })
        }
    }

    pub fn click(x: i32, y: i32, button: MouseButton, tag: u64) -> Result<(), PlatformError> {
        let (vx, vy, vw, vh) = virtual_screen_rect();
        let nx = normalize_virtual_desktop_coord(x, vx, vw);
        let ny = normalize_virtual_desktop_coord(y, vy, vh);
        let (down, up) = match button {
            MouseButton::Left => (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
            MouseButton::Right => (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
            MouseButton::Middle => (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
        };
        let inputs = [
            mouse_input(
                nx,
                ny,
                0,
                MOUSEEVENTF_MOVE
                    | MOUSEEVENTF_ABSOLUTE
                    | MOUSEEVENTF_VIRTUALDESK
                    | MOUSEEVENTF_MOVE_NOCOALESCE,
                tag,
            ),
            mouse_input(
                nx,
                ny,
                0,
                down | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                tag,
            ),
            mouse_input(
                nx,
                ny,
                0,
                up | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                tag,
            ),
        ];
        send_inputs(&inputs)
    }

    pub fn scroll(delta_x: i32, delta_y: i32, tag: u64) -> Result<(), PlatformError> {
        let mut inputs = Vec::with_capacity(2);
        let dy = clamp_scroll_notches(delta_y);
        let dx = clamp_scroll_notches(delta_x);
        if dy != 0 {
            let amount = dy.saturating_mul(WHEEL_DELTA) as u32;
            inputs.push(mouse_input(0, 0, amount, MOUSEEVENTF_WHEEL, tag));
        }
        if dx != 0 {
            let amount = dx.saturating_mul(WHEEL_DELTA) as u32;
            inputs.push(mouse_input(0, 0, amount, MOUSEEVENTF_HWHEEL, tag));
        }
        send_inputs(&inputs)
    }

    pub fn type_text(
        text: &str,
        tag: u64,
        max_chunk_units: usize,
        chunk_delay_ms: u64,
    ) -> Result<(), PlatformError> {
        let segments = plan_type_text_segments(text, max_chunk_units);
        let return_spec = Win32KeySpec {
            vk: 0x0D,
            extended: false,
        };
        let total = segments.len();
        for (idx, seg) in segments.into_iter().enumerate() {
            match seg {
                TypeTextSegment::ReturnKey => {
                    let inputs = [
                        vk_key_input(return_spec, false, tag),
                        vk_key_input(return_spec, true, tag),
                    ];
                    send_inputs(&inputs)?;
                }
                TypeTextSegment::UnicodeChunk(units) => {
                    let mut inputs = Vec::with_capacity(units.len() * 2);
                    for unit in units {
                        inputs.push(key_input(0, unit, KEYEVENTF_UNICODE, tag));
                        inputs.push(key_input(0, unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP, tag));
                    }
                    send_inputs(&inputs)?;
                }
            }
            if idx + 1 < total {
                thread::sleep(Duration::from_millis(chunk_delay_ms));
            }
        }
        Ok(())
    }

    pub fn press_key(key: &str, modifiers: &[String], tag: u64) -> Result<(), PlatformError> {
        let main_spec = key_name_to_vk_spec(key)
            .ok_or_else(|| PlatformError::Io(format!("unsupported key '{key}'")))?;
        let mut mod_specs = Vec::with_capacity(modifiers.len());
        for m in modifiers {
            let spec = key_name_to_vk_spec(m)
                .ok_or_else(|| PlatformError::Io(format!("unsupported modifier '{m}'")))?;
            mod_specs.push(spec);
        }
        let mut inputs = Vec::with_capacity(mod_specs.len() * 2 + 2);
        for &spec in &mod_specs {
            inputs.push(vk_key_input(spec, false, tag));
        }
        inputs.push(vk_key_input(main_spec, false, tag));
        inputs.push(vk_key_input(main_spec, true, tag));
        for &spec in mod_specs.iter().rev() {
            inputs.push(vk_key_input(spec, true, tag));
        }
        send_inputs(&inputs)
    }

    pub fn cursor_position() -> Option<(i32, i32)> {
        ensure_dpi_awareness();
        let mut pt = Point { x: 0, y: 0 };
        // SAFETY: `pt` is a valid stack-allocated Win32 POINT struct.
        let ok = unsafe { GetCursorPos(&mut pt) };
        if ok == 0 {
            return None;
        }
        // Convert virtual-desktop screen coordinates into screenshot-buffer coordinates
        // matching `capture_screenshot` (origin = SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN).
        // SAFETY: `GetSystemMetrics` takes plain integer index constants with no pointer args.
        let vx = unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) };
        // SAFETY: `GetSystemMetrics` takes plain integer index constants with no pointer args.
        let vy = unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) };
        Some((pt.x.saturating_sub(vx), pt.y.saturating_sub(vy)))
    }

    pub fn release_all_modifiers_and_buttons(tag: u64) -> Result<(), PlatformError> {
        let modifiers = [
            Win32KeySpec {
                vk: 0xA0,
                extended: false,
            }, // VK_LSHIFT
            Win32KeySpec {
                vk: 0xA1,
                extended: false,
            }, // VK_RSHIFT
            Win32KeySpec {
                vk: 0xA2,
                extended: false,
            }, // VK_LCONTROL
            Win32KeySpec {
                vk: 0xA3,
                extended: true,
            }, // VK_RCONTROL
            Win32KeySpec {
                vk: 0xA4,
                extended: false,
            }, // VK_LMENU
            Win32KeySpec {
                vk: 0xA5,
                extended: true,
            }, // VK_RMENU
            Win32KeySpec {
                vk: 0x5B,
                extended: true,
            }, // VK_LWIN
            Win32KeySpec {
                vk: 0x5C,
                extended: true,
            }, // VK_RWIN
        ];
        let mut inputs = Vec::with_capacity(modifiers.len() + 3);
        for spec in modifiers {
            inputs.push(vk_key_input(spec, true, tag));
        }
        inputs.push(mouse_input(0, 0, 0, MOUSEEVENTF_LEFTUP, tag));
        inputs.push(mouse_input(0, 0, 0, MOUSEEVENTF_RIGHTUP, tag));
        inputs.push(mouse_input(0, 0, 0, MOUSEEVENTF_MIDDLEUP, tag));
        send_inputs(&inputs)
    }
}

#[cfg(all(feature = "os-native", target_os = "macos"))]
mod os_backend {
    use std::fs;
    use std::process::Command;

    use pony_vesper_safety::{MouseButton, PrivacyShield, ScreenshotBuffer, WindowIdentity};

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

    pub fn capture_raw_screenshot(
        _privacy: &PrivacyShield,
        safe_env: &[(String, String)],
    ) -> Result<ScreenshotBuffer, PlatformError> {
        let temp_base = ["TMPDIR", "TEMP", "TMP"]
            .iter()
            .find_map(|key| {
                safe_env
                    .iter()
                    .find(|(k, v)| k.eq_ignore_ascii_case(key) && !v.trim().is_empty())
                    .map(|(_, v)| v.as_str())
            })
            .unwrap_or("/tmp");
        let nonce_bytes = super::generate_random_bytes_32();
        let mut nonce_hex = String::with_capacity(32);
        for b in &nonce_bytes[..16] {
            let _ = std::fmt::Write::write_fmt(&mut nonce_hex, format_args!("{b:02x}"));
        }
        let path = std::path::PathBuf::from(temp_base).join(format!(
            "pony-vesper-cap-{}-{nonce_hex}.bmp",
            std::process::id()
        ));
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

    pub fn type_text(
        text: &str,
        _tag: u64,
        _max_chunk_units: usize,
        _chunk_delay_ms: u64,
    ) -> Result<(), PlatformError> {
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
        type_text(
            key,
            _tag,
            crate::TYPE_TEXT_MAX_UTF16_CHUNK,
            crate::DEFAULT_TYPE_TEXT_CHUNK_DELAY_MS,
        )
    }

    pub fn cursor_position() -> Option<(i32, i32)> {
        None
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

    use pony_vesper_safety::{MouseButton, PrivacyShield, ScreenshotBuffer, WindowIdentity};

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

    pub fn capture_raw_screenshot(
        _privacy: &PrivacyShield,
        _safe_env: &[(String, String)],
    ) -> Result<ScreenshotBuffer, PlatformError> {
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

    pub fn type_text(
        text: &str,
        _tag: u64,
        _max_chunk_units: usize,
        _chunk_delay_ms: u64,
    ) -> Result<(), PlatformError> {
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

    pub fn cursor_position() -> Option<(i32, i32)> {
        None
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
    fn normalize_abs_and_virtual_desktop_coords_map_bounds_cleanly() {
        assert_eq!(normalize_abs_coord(0, 1920), 0);
        assert_eq!(normalize_abs_coord(1919, 1920), 65_535);
        assert_eq!(normalize_abs_coord(-50, 1920), 0);
        assert_eq!(normalize_abs_coord(9999, 1920), 65_535);
        assert_eq!(normalize_abs_coord(10, 0), 0);

        // Dual monitor with left monitor at x = -1920, total width = 3840
        assert_eq!(normalize_virtual_desktop_coord(-1920, -1920, 3840), 0);
        assert_eq!(normalize_virtual_desktop_coord(1919, -1920, 3840), 65_535);
        assert_eq!(normalize_virtual_desktop_coord(0, -1920, 3840), 32_776);
    }

    #[test]
    fn key_name_to_vk_spec_maps_extended_and_cross_platform_modifiers() {
        assert_eq!(
            key_name_to_vk_spec("enter"),
            Some(Win32KeySpec {
                vk: 0x0D,
                extended: false
            })
        );
        assert_eq!(
            key_name_to_vk_spec("Delete"),
            Some(Win32KeySpec {
                vk: 0x2E,
                extended: true
            })
        );
        assert_eq!(
            key_name_to_vk_spec("Left"),
            Some(Win32KeySpec {
                vk: 0x25,
                extended: true
            })
        );
        // Cross-platform cmd -> VK_LCONTROL; win/super -> VK_LWIN (extended)
        assert_eq!(
            key_name_to_vk_spec("cmd"),
            Some(Win32KeySpec {
                vk: 0xA2,
                extended: false
            })
        );
        assert_eq!(
            key_name_to_vk_spec("Ctrl"),
            Some(Win32KeySpec {
                vk: 0xA2,
                extended: false
            })
        );
        assert_eq!(
            key_name_to_vk_spec("win"),
            Some(Win32KeySpec {
                vk: 0x5B,
                extended: true
            })
        );
        assert_eq!(key_name_to_vk("a"), Some(0x41));
        assert_eq!(key_name_to_vk("F12"), Some(0x7B));
        assert_eq!(key_name_to_vk("not-a-real-key"), None);
    }

    #[test]
    fn plan_type_text_segments_normalizes_newlines_and_preserves_surrogate_pairs() {
        let segs = plan_type_text_segments("hi\r\nthere\rworld\n", 24);
        assert_eq!(
            segs,
            vec![
                TypeTextSegment::UnicodeChunk("hi".encode_utf16().collect()),
                TypeTextSegment::ReturnKey,
                TypeTextSegment::UnicodeChunk("there".encode_utf16().collect()),
                TypeTextSegment::ReturnKey,
                TypeTextSegment::UnicodeChunk("world".encode_utf16().collect()),
                TypeTextSegment::ReturnKey,
            ]
        );

        // Boundary test: 'a' (1 unit) + '😀' (2 units, surrogate pair) with chunk limit 2
        // must split before '😀' rather than splitting the high/low surrogate pair.
        let emoji_segs = plan_type_text_segments("a😀b", 2);
        assert_eq!(
            emoji_segs,
            vec![
                TypeTextSegment::UnicodeChunk(vec![u16::from(b'a')]),
                TypeTextSegment::UnicodeChunk("😀".encode_utf16().collect()),
                TypeTextSegment::UnicodeChunk(vec![u16::from(b'b')]),
            ]
        );
    }

    #[test]
    fn scroll_clamp_and_uwp_aumid_helpers_work() {
        assert_eq!(clamp_scroll_notches(100), 20);
        assert_eq!(clamp_scroll_notches(-999), -20);
        assert_eq!(clamp_scroll_notches(3), 3);

        assert!(is_uwp_aumid(
            "Microsoft.WindowsCalculator_8wekyb3d8bbwe!App"
        ));
        assert_eq!(
            uwp_launch_arg("Microsoft.WindowsCalculator_8wekyb3d8bbwe!App"),
            Some("shell:AppsFolder\\Microsoft.WindowsCalculator_8wekyb3d8bbwe!App".into())
        );
        assert_eq!(
            uwp_launch_arg("shell:AppsFolder\\Microsoft.WindowsCalculator_8wekyb3d8bbwe!App"),
            Some("shell:AppsFolder\\Microsoft.WindowsCalculator_8wekyb3d8bbwe!App".into())
        );
        assert!(!is_uwp_aumid("notepad.exe"));
        assert!(!is_uwp_aumid("C:\\Windows\\notepad.exe"));
        // Multi-byte UTF-8 straddling byte index 17 must never panic.
        assert!(!is_uwp_aumid("ééééééééé"));
        assert!(!is_uwp_aumid("aaaaaaaaaaaaaaaé"));
        assert_eq!(uwp_launch_arg("ééééééééé"), None);
        // Malicious shell:AppsFolder\ suffixes must be rejected.
        assert!(!is_uwp_aumid(
            "shell:AppsFolder\\..\\..\\Windows\\System32\\cmd.exe"
        ));
        assert!(!is_uwp_aumid("shell:AppsFolder\\foo_bar!App /select,C:\\a"));
        assert!(!is_uwp_aumid("shell:AppsFolder\\foo_bar!App!Extra"));
        assert!(!is_uwp_aumid("shell:AppsFolder\\plain"));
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

    #[test]
    fn clip_screen_rect_to_buffer_handles_negative_origins_and_partial_overlap() {
        // Virtual desktop starts at (-1920, 0), size 3840x1080
        assert_eq!(
            clip_screen_rect_to_buffer((-2000, -50, -1800, 100), (-1920, 0), 3840, 1080),
            Some(PixelRect {
                x: 0,
                y: 0,
                width: 120,
                height: 100
            })
        );
        // Completely outside
        assert_eq!(
            clip_screen_rect_to_buffer((5000, 0, 5200, 100), (-1920, 0), 3840, 1080),
            None
        );
        // Degenerate/inverted rect
        assert_eq!(
            clip_screen_rect_to_buffer((100, 100, 100, 200), (0, 0), 1920, 1080),
            None
        );
    }

    #[test]
    fn ui_state_hash_with_focus_changes_on_password_or_domain_shift() {
        let base = compute_ui_state_hash_with_focus(
            42,
            7,
            "chrome.exe",
            "Sign in",
            "Chrome_WidgetWin_1",
            Some("edit"),
            false,
            Some("example.com"),
        );
        let pw = compute_ui_state_hash_with_focus(
            42,
            7,
            "chrome.exe",
            "Sign in",
            "Chrome_WidgetWin_1",
            Some("edit"),
            true,
            Some("example.com"),
        );
        let other_domain = compute_ui_state_hash_with_focus(
            42,
            7,
            "chrome.exe",
            "Sign in",
            "Chrome_WidgetWin_1",
            Some("edit"),
            false,
            Some("evil.example"),
        );
        assert_ne!(base, pw);
        assert_ne!(base, other_domain);
    }

    #[test]
    fn legacy_console_uses_tighter_sendinput_chunk_and_pacing() {
        assert_eq!(
            type_text_pacing_for_process(r"C:\Windows\System32\conhost.exe"),
            (
                LEGACY_CONSOLE_TYPE_TEXT_MAX_UTF16_CHUNK,
                LEGACY_CONSOLE_CHUNK_DELAY_MS
            )
        );
        assert_eq!(
            type_text_pacing_for_process(r"C:\Windows\System32\cmd.exe"),
            (
                LEGACY_CONSOLE_TYPE_TEXT_MAX_UTF16_CHUNK,
                LEGACY_CONSOLE_CHUNK_DELAY_MS
            )
        );
        assert_eq!(
            type_text_pacing_for_process(
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
            ),
            (
                LEGACY_CONSOLE_TYPE_TEXT_MAX_UTF16_CHUNK,
                LEGACY_CONSOLE_CHUNK_DELAY_MS
            )
        );
        assert_eq!(
            type_text_pacing_for_process(r"C:\Program Files\WindowsApps\wt.exe"),
            (TYPE_TEXT_MAX_UTF16_CHUNK, DEFAULT_TYPE_TEXT_CHUNK_DELAY_MS)
        );
    }
}
