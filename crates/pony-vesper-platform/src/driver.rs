//! PlatformDriver, OverlayWindowExt, TrayAdapter, RAII InputGuard, and RAII CaptureHideGuard.
//! Enforces Capability Pattern: mutating OS execution ONLY accepts move-only `ApprovedAction`.

use std::fmt;
use std::sync::Arc;

use pony_vesper_safety::{
    ApprovedAction, DiagLevel, DiagnosticsSink, PrivacyError, PrivacyShield, ScreenshotBuffer,
    TargetContext, WindowIdentity,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlatformError {
    PrivacyBlocked(PrivacyError),
    InterruptedStaleGeneration { expected: u64, current: u64 },
    ContextChangedBeforeExecution { expected: String, actual: String },
    OverlayUnavailable(String),
    Io(String),
}

impl fmt::Display for PlatformError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PrivacyBlocked(e) => write!(f, "{e}"),
            Self::InterruptedStaleGeneration { expected, current } => {
                write!(
                    f,
                    "execution aborted: stale generation {expected} (current {current})"
                )
            }
            Self::ContextChangedBeforeExecution { expected, actual } => {
                write!(
                    f,
                    "execution aborted (TOCTOU): expected ({expected}), actual ({actual})"
                )
            }
            Self::OverlayUnavailable(msg) => write!(f, "overlay unavailable: {msg}"),
            Self::Io(msg) => write!(f, "platform io error: {msg}"),
        }
    }
}

impl std::error::Error for PlatformError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PrivacyBlocked(e) => Some(e),
            _ => None,
        }
    }
}

impl From<PrivacyError> for PlatformError {
    fn from(value: PrivacyError) -> Self {
        Self::PrivacyBlocked(value)
    }
}

/// Sanitized accessibility tree node (always marked untrusted data for LLM prompts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiNode {
    pub role: String,
    pub label: String,
    pub is_password_field: bool,
    pub bounds: (i32, i32, u32, u32),
}

/// Snapshot of the active window's accessibility tree after Privacy Shield filtering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiTreeSnapshot {
    pub context: TargetContext,
    pub nodes: Vec<UiNode>,
    /// Explicitly marks that all text inside `nodes` is untrusted external data.
    pub untrusted_source: bool,
}

/// Receipt returned after a capability-approved action executes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionReceipt {
    pub action_kind: &'static str,
    pub generation_id: u64,
    pub synthetic_tag_applied: u64,
}

/// Raw OS input event observed by the interrupt listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedInputEvent {
    MouseMoved { x: i32, y: i32, tag: Option<u64> },
    DoubleEscape { tag: Option<u64> },
}

/// Native OS overlay window capabilities (macOS NSPanel / Win32 WS_EX_* / Wayland fallback).
pub trait OverlayWindowExt: Send + Sync {
    fn set_non_activating(&self, enabled: bool) -> Result<(), PlatformError>;
    fn set_click_through(&self, enabled: bool) -> Result<(), PlatformError>;
    /// Returns `Ok(true)` if native capture exclusion is supported, `Ok(false)` if
    /// the compositor requires `capture_hide_fallback` (e.g. Linux Wayland).
    fn set_exclude_from_capture(&self, enabled: bool) -> Result<bool, PlatformError>;
    fn hide_for_capture(&self) -> Result<(), PlatformError>;
    fn restore_after_capture(&self) -> Result<(), PlatformError>;
    /// Repositions the floating HUD window to a docked corner/edge
    /// (`0 = TopLeft`, `1 = TopCenter`, `2 = TopRight`, `3 = BottomCenter`).
    fn set_dock_position(&self, _dock_code: u8) -> Result<(), PlatformError> {
        Ok(())
    }
}

/// RAII guard guaranteeing `restore_after_capture()` is ALWAYS invoked on early return
/// or panic unwind (never panics inside Drop).
pub struct CaptureHideGuard<'a> {
    overlay: &'a dyn OverlayWindowExt,
    diagnostics: Option<Arc<dyn DiagnosticsSink>>,
}

impl<'a> CaptureHideGuard<'a> {
    pub fn enter(overlay: &'a dyn OverlayWindowExt) -> Result<Self, PlatformError> {
        overlay.hide_for_capture()?;
        Ok(Self {
            overlay,
            diagnostics: None,
        })
    }

    pub fn enter_with_diagnostics(
        overlay: &'a dyn OverlayWindowExt,
        diagnostics: Arc<dyn DiagnosticsSink>,
    ) -> Result<Self, PlatformError> {
        overlay.hide_for_capture()?;
        Ok(Self {
            overlay,
            diagnostics: Some(diagnostics),
        })
    }
}

impl Drop for CaptureHideGuard<'_> {
    fn drop(&mut self) {
        if let Err(err) = self.overlay.restore_after_capture() {
            if let Some(ref sink) = self.diagnostics {
                sink.emit(
                    DiagLevel::Error,
                    "pony-vesper-platform",
                    &format!("CaptureHideGuard restore failed: {err}"),
                );
            }
        }
    }
}

/// Kind of visual annotation rendered on the transparent click-through `InkOverlay`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InkShapeKind {
    HighlightRect,
    Circle,
    Arrow,
    ClickRipple,
    VirtualCursor,
}

/// A single screen-space overlay annotation command in physical desktop coordinates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InkCommand {
    pub kind: InkShapeKind,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    /// RGB color (`0xRRGGBB`).
    pub color_rgb: u32,
    pub label: String,
}

/// Transparent full-screen click-through overlay for Skydive/Benson visual highlights,
/// click ripples, virtual cursor, and Guide Mode annotations.
pub trait InkOverlayExt: Send + Sync {
    fn set_shapes(&self, shapes: &[InkCommand]) -> Result<(), PlatformError>;
    fn clear(&self) -> Result<(), PlatformError>;
    fn is_available(&self) -> bool {
        false
    }
}

/// No-op ink overlay used in headless/non-native environments.
#[derive(Debug, Default)]
pub struct NoopInkOverlay;

impl InkOverlayExt for NoopInkOverlay {
    fn set_shapes(&self, _shapes: &[InkCommand]) -> Result<(), PlatformError> {
        Ok(())
    }

    fn clear(&self) -> Result<(), PlatformError> {
        Ok(())
    }
}

/// User-triggered actions from the OS system tray menu or tray icon click.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayMenuAction {
    ToggleHud,
    ToggleMute,
    OpenSettings,
    EmergencyStop,
    Quit,
}

/// Thin platform-native system tray interface (avoids gpui-tray version conflicts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayStatus {
    Idle,
    Listening,
    Working,
    Paused,
}

pub trait TrayAdapter: Send + Sync {
    fn set_status(&self, status: TrayStatus) -> Result<(), PlatformError>;
    fn is_available(&self) -> bool;
    /// Polls any pending tray click or context-menu action (non-blocking).
    fn poll_menu_action(&self) -> Option<TrayMenuAction> {
        None
    }
}

/// Main OS abstraction trait.
pub trait PlatformDriver: Send + Sync {
    fn synthetic_event_tag(&self) -> u64;
    fn active_window_identity(&self) -> Result<WindowIdentity, PlatformError>;
    fn active_target_context(&self) -> Result<TargetContext, PlatformError>;

    fn capture_screenshot(
        &self,
        privacy: &PrivacyShield,
        overlay: Option<&dyn OverlayWindowExt>,
    ) -> Result<ScreenshotBuffer, PlatformError>;

    fn read_ui_tree(&self, privacy: &PrivacyShield) -> Result<UiTreeSnapshot, PlatformError>;

    /// Execute a **SafetyGate-approved** move-only action.
    /// Verifies `generation`, `pid`, `window_id`, and `ui_state_hash` right before injection.
    fn execute(
        &self,
        approved: ApprovedAction,
        expected_generation: u64,
    ) -> Result<ExecutionReceipt, PlatformError>;

    fn release_all_modifiers_and_buttons(&self) -> Result<(), PlatformError>;
    fn current_generation(&self) -> u64;
    fn handle_observed_input(&self, event: ObservedInputEvent) -> bool;
    /// Polls any pending OS-level global hotkey event (`Alt+Space`, `Ctrl+Alt+B`, `Ctrl+Alt+M`, `Esc×2`).
    fn poll_global_hotkey(&self) -> Option<crate::win32_hooks::GlobalHotkeyEvent> {
        None
    }
    /// Returns the current cursor position `(x, y)` in screenshot-buffer coordinates
    /// (relative to the virtual desktop origin on multi-monitor setups), or `None` if unavailable.
    fn cursor_position(&self) -> Option<(i32, i32)> {
        None
    }
}

/// RAII guard guaranteeing held keys/mouse buttons are always released on Drop,
/// even on early return or panic unwind (never panics inside Drop).
pub struct InputGuard {
    driver: Arc<dyn PlatformDriver>,
    released: bool,
    diagnostics: Option<Arc<dyn DiagnosticsSink>>,
}

impl InputGuard {
    pub fn acquire(driver: Arc<dyn PlatformDriver>) -> Self {
        Self {
            driver,
            released: false,
            diagnostics: None,
        }
    }

    pub fn acquire_with_diagnostics(
        driver: Arc<dyn PlatformDriver>,
        diagnostics: Arc<dyn DiagnosticsSink>,
    ) -> Self {
        Self {
            driver,
            released: false,
            diagnostics: Some(diagnostics),
        }
    }

    pub fn release_now(&mut self) -> Result<(), PlatformError> {
        if !self.released {
            self.driver.release_all_modifiers_and_buttons()?;
            self.released = true;
        }
        Ok(())
    }
}

impl Drop for InputGuard {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            if let Err(err) = self.driver.release_all_modifiers_and_buttons() {
                if let Some(ref sink) = self.diagnostics {
                    sink.emit(
                        DiagLevel::Error,
                        "pony-vesper-platform",
                        &format!("InputGuard drop release failed: {err}"),
                    );
                }
            }
        }
    }
}
