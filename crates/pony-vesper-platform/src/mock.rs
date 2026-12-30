//! Deterministic headless MockPlatformDriver, MockOverlayWindow, and MockTrayAdapter
//! with per-process random synthetic_event_tag, RAII CaptureHideGuard, and full TOCTOU checks.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::Mutex;

use pony_vesper_safety::generate_random_bytes_32;
use pony_vesper_safety::{
    Action, ApprovedAction, PixelRect, PrivacyShield, ScreenshotBuffer, TargetContext,
    WindowIdentity,
};

use crate::driver::{
    CaptureHideGuard, ExecutionReceipt, InkCommand, InkOverlayExt, ObservedInputEvent,
    OverlayWindowExt, PlatformDriver, PlatformError, TrayAdapter, TrayMenuAction, TrayStatus,
    UiNode, UiTreeSnapshot,
};

pub struct MockOverlayWindow {
    pub supports_native_capture_exclusion: bool,
    pub non_activating: AtomicBool,
    pub click_through: AtomicBool,
    pub excluded_from_capture: AtomicBool,
    pub hidden_count: AtomicUsize,
    pub restore_count: AtomicUsize,
    pub currently_hidden: AtomicBool,
    pub dock_code: AtomicU8,
}

impl MockOverlayWindow {
    pub fn new(supports_native_capture_exclusion: bool) -> Self {
        Self {
            supports_native_capture_exclusion,
            non_activating: AtomicBool::new(false),
            click_through: AtomicBool::new(false),
            excluded_from_capture: AtomicBool::new(false),
            hidden_count: AtomicUsize::new(0),
            restore_count: AtomicUsize::new(0),
            currently_hidden: AtomicBool::new(false),
            dock_code: AtomicU8::new(1),
        }
    }
}

impl OverlayWindowExt for MockOverlayWindow {
    fn set_non_activating(&self, enabled: bool) -> Result<(), PlatformError> {
        self.non_activating.store(enabled, Ordering::SeqCst);
        Ok(())
    }

    fn set_click_through(&self, enabled: bool) -> Result<(), PlatformError> {
        self.click_through.store(enabled, Ordering::SeqCst);
        Ok(())
    }

    fn set_exclude_from_capture(&self, enabled: bool) -> Result<bool, PlatformError> {
        if self.supports_native_capture_exclusion {
            self.excluded_from_capture.store(enabled, Ordering::SeqCst);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn hide_for_capture(&self) -> Result<(), PlatformError> {
        self.currently_hidden.store(true, Ordering::SeqCst);
        self.hidden_count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn restore_after_capture(&self) -> Result<(), PlatformError> {
        self.currently_hidden.store(false, Ordering::SeqCst);
        self.restore_count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn set_dock_position(&self, dock_code: u8) -> Result<(), PlatformError> {
        self.dock_code.store(dock_code, Ordering::SeqCst);
        Ok(())
    }
}

pub struct MockTrayAdapter {
    status: Mutex<TrayStatus>,
    available: bool,
    menu_actions: Mutex<VecDeque<TrayMenuAction>>,
}

impl MockTrayAdapter {
    pub fn new(available: bool) -> Self {
        Self {
            status: Mutex::new(TrayStatus::Idle),
            available,
            menu_actions: Mutex::new(VecDeque::new()),
        }
    }

    pub fn push_menu_action(&self, action: TrayMenuAction) {
        if let Ok(mut q) = self.menu_actions.lock() {
            q.push_back(action);
        }
    }

    pub fn current_status(&self) -> TrayStatus {
        self.status.lock().map(|g| *g).unwrap_or(TrayStatus::Idle)
    }
}

impl TrayAdapter for MockTrayAdapter {
    fn set_status(&self, status: TrayStatus) -> Result<(), PlatformError> {
        if let Ok(mut guard) = self.status.lock() {
            *guard = status;
        }
        Ok(())
    }

    fn is_available(&self) -> bool {
        self.available
    }

    fn poll_menu_action(&self) -> Option<TrayMenuAction> {
        self.menu_actions
            .lock()
            .ok()
            .and_then(|mut q| q.pop_front())
    }
}

#[derive(Debug, Default)]
pub struct MockInkOverlay {
    pub shapes: Mutex<Vec<InkCommand>>,
}

impl MockInkOverlay {
    pub fn current_shapes(&self) -> Vec<InkCommand> {
        self.shapes.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl InkOverlayExt for MockInkOverlay {
    fn set_shapes(&self, shapes: &[InkCommand]) -> Result<(), PlatformError> {
        if let Ok(mut g) = self.shapes.lock() {
            *g = shapes.to_vec();
        }
        Ok(())
    }

    fn clear(&self) -> Result<(), PlatformError> {
        if let Ok(mut g) = self.shapes.lock() {
            g.clear();
        }
        Ok(())
    }

    fn is_available(&self) -> bool {
        true
    }
}

pub struct MockPlatformDriver {
    synthetic_tag: u64,
    window_identity: Mutex<WindowIdentity>,
    target_context: Mutex<TargetContext>,
    ui_nodes: Mutex<Vec<UiNode>>,
    raw_screenshot: Mutex<ScreenshotBuffer>,
    executed_actions: Mutex<Vec<String>>,
    capture_mutex: Mutex<()>,
    exec_mutex: Mutex<()>,
    generation: AtomicU64,
    release_calls: AtomicUsize,
    hotkeys: Mutex<VecDeque<crate::win32_hooks::GlobalHotkeyEvent>>,
    cursor_pos: Mutex<Option<(i32, i32)>>,
}

impl Default for MockPlatformDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl MockPlatformDriver {
    pub fn new() -> Self {
        let rand_bytes = generate_random_bytes_32();
        let tag = u64::from_be_bytes([
            rand_bytes[0],
            rand_bytes[1],
            rand_bytes[2],
            rand_bytes[3],
            rand_bytes[4],
            rand_bytes[5],
            rand_bytes[6],
            rand_bytes[7],
        ]);
        Self::with_synthetic_tag(tag.max(1))
    }

    pub fn with_synthetic_tag(synthetic_tag: u64) -> Self {
        Self {
            synthetic_tag,
            window_identity: Mutex::new(WindowIdentity {
                pid: 1001,
                process_path: "/usr/bin/firefox".into(),
                bundle_id: Some("org.mozilla.firefox".into()),
                window_class: "firefox".into(),
                window_title: "Example Page".into(),
            }),
            target_context: Mutex::new(TargetContext {
                pid: 1001,
                process_path: "/usr/bin/firefox".into(),
                window_id: 77,
                window_title: "Example Page".into(),
                url_domain: Some("example.com".into()),
                element_role: Some("button".into()),
                element_label: Some("Search".into()),
                is_password_field: false,
                ui_state_hash: "ui-hash-001".into(),
            }),
            ui_nodes: Mutex::new(vec![UiNode {
                role: "text".into(),
                label: "Welcome user".into(),
                is_password_field: false,
                bounds: (0, 0, 100, 20),
            }]),
            raw_screenshot: Mutex::new(ScreenshotBuffer {
                width: 4,
                height: 4,
                rgba: vec![128u8; 4 * 4 * 4],
                sensitive_regions: vec![PixelRect {
                    x: 0,
                    y: 0,
                    width: 2,
                    height: 2,
                }],
            }),
            executed_actions: Mutex::new(Vec::new()),
            capture_mutex: Mutex::new(()),
            exec_mutex: Mutex::new(()),
            generation: AtomicU64::new(1),
            release_calls: AtomicUsize::new(0),
            hotkeys: Mutex::new(VecDeque::new()),
            cursor_pos: Mutex::new(None),
        }
    }

    pub fn set_cursor_position(&self, pos: Option<(i32, i32)>) {
        if let Ok(mut g) = self.cursor_pos.lock() {
            *g = pos;
        }
    }

    pub fn push_hotkey(&self, ev: crate::win32_hooks::GlobalHotkeyEvent) {
        if let Ok(mut q) = self.hotkeys.lock() {
            q.push_back(ev);
        }
    }

    pub fn set_window_identity(&self, id: WindowIdentity) {
        if let Ok(mut g) = self.window_identity.lock() {
            *g = id;
        }
    }

    pub fn set_target_context(&self, ctx: TargetContext) {
        if let Ok(mut g) = self.target_context.lock() {
            *g = ctx;
        }
    }

    pub fn set_ui_nodes(&self, nodes: Vec<UiNode>) {
        if let Ok(mut g) = self.ui_nodes.lock() {
            *g = nodes;
        }
    }

    pub fn set_raw_screenshot(&self, buf: ScreenshotBuffer) {
        if let Ok(mut g) = self.raw_screenshot.lock() {
            *g = buf;
        }
    }

    pub fn release_call_count(&self) -> usize {
        self.release_calls.load(Ordering::SeqCst)
    }

    pub fn executed_action_kinds(&self) -> Vec<String> {
        self.executed_actions
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl PlatformDriver for MockPlatformDriver {
    fn synthetic_event_tag(&self) -> u64 {
        self.synthetic_tag
    }

    fn active_window_identity(&self) -> Result<WindowIdentity, PlatformError> {
        self.window_identity
            .lock()
            .map(|g| g.clone())
            .map_err(|_| PlatformError::Io("window_identity lock poisoned".into()))
    }

    fn active_target_context(&self) -> Result<TargetContext, PlatformError> {
        self.target_context
            .lock()
            .map(|g| g.clone())
            .map_err(|_| PlatformError::Io("target_context lock poisoned".into()))
    }

    fn capture_screenshot(
        &self,
        privacy: &PrivacyShield,
        overlay: Option<&dyn OverlayWindowExt>,
    ) -> Result<ScreenshotBuffer, PlatformError> {
        let _capture_lock = self
            .capture_mutex
            .lock()
            .map_err(|_| PlatformError::Io("capture_mutex poisoned".into()))?;

        let identity = self.active_window_identity()?;
        privacy.check_window_allowed(&identity)?;

        // RAII guard ensures restore_after_capture() runs even if screenshot/redaction fails.
        let _hide_guard = if let Some(ov) = overlay {
            let native_ok = ov.set_exclude_from_capture(true)?;
            if !native_ok {
                Some(CaptureHideGuard::enter(ov)?)
            } else {
                None
            }
        } else {
            None
        };

        let raw = self
            .raw_screenshot
            .lock()
            .map(|g| g.clone())
            .map_err(|_| PlatformError::Io("raw_screenshot lock poisoned".into()))?;

        let masked = privacy.redact_screenshot(raw)?;
        Ok(masked)
    }

    fn read_ui_tree(&self, privacy: &PrivacyShield) -> Result<UiTreeSnapshot, PlatformError> {
        let identity = self.active_window_identity()?;
        privacy.check_window_allowed(&identity)?;

        let mut ctx = self.active_target_context()?;
        ctx.window_title = privacy.redact_text(&ctx.window_title);

        let raw_nodes = self
            .ui_nodes
            .lock()
            .map(|g| g.clone())
            .map_err(|_| PlatformError::Io("ui_nodes lock poisoned".into()))?;

        let sanitized_nodes = raw_nodes
            .into_iter()
            .map(|mut n| {
                if n.is_password_field {
                    n.label = "[REDACTED_PASSWORD_FIELD]".into();
                } else {
                    n.label = privacy.redact_text(&n.label);
                }
                n
            })
            .collect();

        Ok(UiTreeSnapshot {
            context: ctx,
            nodes: sanitized_nodes,
            untrusted_source: true,
        })
    }

    fn execute(
        &self,
        approved: ApprovedAction,
        expected_generation: u64,
    ) -> Result<ExecutionReceipt, PlatformError> {
        // Serialize TOCTOU verification and action dispatch atomically.
        let _exec_lock = self
            .exec_mutex
            .lock()
            .map_err(|_| PlatformError::Io("exec_mutex poisoned".into()))?;

        let current = self.current_generation();
        if current != expected_generation {
            return Err(PlatformError::InterruptedStaleGeneration {
                expected: expected_generation,
                current,
            });
        }

        // Full TOCTOU verification: pid + window_id + ui_state_hash must all match.
        let live = self.active_target_context()?;
        if live.pid != approved.target_pid()
            || live.window_id != approved.window_id()
            || live.ui_state_hash != approved.ui_state_hash()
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
                    live.pid, live.window_id, live.ui_state_hash
                ),
            });
        }

        // For multi-step actions (e.g. TypeText), re-check generation before each sub-step.
        if let Action::TypeText { text } = approved.action() {
            for _ in text.chars() {
                let g = self.current_generation();
                if g != expected_generation {
                    let _ = self.release_all_modifiers_and_buttons();
                    return Err(PlatformError::InterruptedStaleGeneration {
                        expected: expected_generation,
                        current: g,
                    });
                }
            }
        }

        let kind = approved.action().kind_name();
        if let Ok(mut log) = self.executed_actions.lock() {
            log.push(kind.to_string());
        }

        // Simulate OS hook receiving our own synthetic input; must NOT interrupt.
        let _ = self.handle_observed_input(ObservedInputEvent::MouseMoved {
            x: 10,
            y: 10,
            tag: Some(self.synthetic_tag),
        });

        Ok(ExecutionReceipt {
            action_kind: kind,
            generation_id: current,
            synthetic_tag_applied: self.synthetic_tag,
        })
    }

    fn release_all_modifiers_and_buttons(&self) -> Result<(), PlatformError> {
        self.release_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    fn poll_global_hotkey(&self) -> Option<crate::win32_hooks::GlobalHotkeyEvent> {
        self.hotkeys.lock().ok().and_then(|mut q| q.pop_front())
    }

    fn cursor_position(&self) -> Option<(i32, i32)> {
        self.cursor_pos.lock().ok().and_then(|g| *g)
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
