#![cfg_attr(not(feature = "os-native"), forbid(unsafe_code))]

pub(crate) mod audio_capture;
pub(crate) mod driver;
pub(crate) mod mock;
pub(crate) mod native;
pub(crate) mod native_driver;
pub(crate) mod win32_hooks;
pub(crate) mod win32_overlay_tray;
pub(crate) mod win32_uia;

#[cfg(feature = "os-native")]
pub use audio_capture::NativeAudioInput;
pub use audio_capture::{
    bytes_le_to_pcm16, mmresult_description, CAPTURE_FRAME_SAMPLES, CAPTURE_SAMPLE_RATE_HZ,
    WINMM_RING_BUFFERS,
};
pub use driver::{
    CaptureHideGuard, ExecutionReceipt, InkCommand, InkOverlayExt, InkShapeKind, InputGuard,
    NoopInkOverlay, ObservedInputEvent, OverlayWindowExt, PlatformDriver, PlatformError,
    TrayAdapter, TrayMenuAction, TrayStatus, UiNode, UiTreeSnapshot,
};
pub use mock::{MockInkOverlay, MockOverlayWindow, MockPlatformDriver, MockTrayAdapter};
pub use native::{detect_os_backend_from, overlay_policy_for, NativeOverlayPolicy, OsBackendKind};
#[cfg(feature = "os-native")]
pub use native_driver::NativePlatformDriver;
pub use native_driver::{
    clamp_scroll_notches, clip_screen_rect_to_buffer, compute_ui_state_hash,
    compute_ui_state_hash_with_focus, decode_uncompressed_bmp_rgba, is_uwp_aumid, key_name_to_vk,
    key_name_to_vk_spec, normalize_abs_coord, normalize_virtual_desktop_coord,
    plan_type_text_segments, type_text_pacing_for_process, uwp_launch_arg, validate_exec_token,
    TypeTextSegment, Win32KeySpec, DEFAULT_TYPE_TEXT_CHUNK_DELAY_MS,
    LEGACY_CONSOLE_CHUNK_DELAY_MS, LEGACY_CONSOLE_TYPE_TEXT_MAX_UTF16_CHUNK, MAX_SCROLL_NOTCHES,
    SAFE_CHILD_ENV_ALLOWLIST, TYPE_TEXT_MAX_UTF16_CHUNK,
};
#[cfg(all(feature = "os-native", target_os = "windows"))]
pub use win32_hooks::Win32InputMonitor;
pub use win32_hooks::{
    is_double_escape, is_human_mouse_override, GlobalHotkeyEvent, DOUBLE_ESCAPE_WINDOW_MS,
    HUMAN_MOUSE_OVERRIDE_DISTANCE_PX, SYNTHETIC_MOUSE_GRACE_MS,
};
pub use win32_overlay_tray::{
    clamp_ink_rect, compute_dock_origin, encode_utf16_fixed, ink_color_bgr, tray_tooltip_for_status,
};
#[cfg(all(feature = "os-native", target_os = "windows"))]
pub use win32_overlay_tray::{Win32InkOverlay, Win32OverlayWindow, Win32TrayAdapter};
pub use win32_uia::{
    extract_url_domain, is_browser_address_bar, is_browser_process_path, uia_control_type_name,
    FocusedUiInfo, REDACTED_PASSWORD_LABEL,
};

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::thread;

    use pony_vesper_safety::{
        Action, GateDecision, MouseButton, PrivacyShield, SafetyGate, ScreenshotBuffer,
        TriggerSource,
    };

    use super::*;

    #[test]
    fn synthetic_events_do_not_trigger_self_interrupt_while_human_input_does() {
        let driver = MockPlatformDriver::new();
        let gen0 = driver.current_generation();
        let tag = driver.synthetic_event_tag();

        assert!(
            !driver.handle_observed_input(ObservedInputEvent::MouseMoved {
                x: 50,
                y: 50,
                tag: Some(tag),
            })
        );
        assert_eq!(driver.current_generation(), gen0);

        // Wrong/forged tag is treated as genuine human interrupt
        assert!(
            driver.handle_observed_input(ObservedInputEvent::MouseMoved {
                x: 55,
                y: 55,
                tag: Some(tag.wrapping_add(1)),
            })
        );
        assert_eq!(driver.current_generation(), gen0 + 1);
    }

    #[test]
    fn same_pid_window_or_ui_hash_change_aborts_execution_toctou() {
        let driver = MockPlatformDriver::new();
        let gate = SafetyGate::new("sess-toctou", true, 30);
        let ctx = driver.active_target_context().expect("ctx");
        let gen0 = driver.current_generation();

        let approved = match gate
            .evaluate(
                Action::Click {
                    x: 10,
                    y: 20,
                    button: MouseButton::Left,
                },
                &ctx,
                TriggerSource::VoiceFinal,
                100,
            )
            .expect("ok")
        {
            GateDecision::Approved(a) => a,
            GateDecision::ConfirmationRequired(_) => panic!("expected low risk"),
        };

        // Keep PID identical, change only window_id
        let mut switched = ctx.clone();
        switched.window_id = 9999;
        driver.set_target_context(switched);

        let err = driver.execute(approved, gen0);
        assert!(matches!(
            err,
            Err(PlatformError::ContextChangedBeforeExecution { .. })
        ));
    }

    #[test]
    fn capture_hide_guard_restores_overlay_even_when_redaction_fails() {
        let driver = MockPlatformDriver::new();
        let privacy = PrivacyShield::default();
        let overlay = MockOverlayWindow::new(false);

        // Inject corrupt screenshot to force fail-closed error after hide_for_capture
        driver.set_raw_screenshot(ScreenshotBuffer {
            width: 4,
            height: 4,
            rgba: vec![0u8; 3],
            sensitive_regions: vec![],
        });

        let res = driver.capture_screenshot(&privacy, Some(&overlay));
        assert!(res.is_err());
        assert_eq!(overlay.hidden_count.load(Ordering::SeqCst), 1);
        assert_eq!(overlay.restore_count.load(Ordering::SeqCst), 1);
        assert!(!overlay.currently_hidden.load(Ordering::SeqCst));
    }

    #[test]
    fn concurrent_interrupt_and_input_guard_stress_test() {
        let driver = Arc::new(MockPlatformDriver::new());
        let tag = driver.synthetic_event_tag();
        let d_a = driver.clone();
        let d_b = driver.clone();

        let t_a = thread::spawn(move || {
            for _ in 0..50 {
                let _guard = InputGuard::acquire(d_a.clone());
                let _ = d_a.handle_observed_input(ObservedInputEvent::MouseMoved {
                    x: 1,
                    y: 2,
                    tag: Some(tag),
                });
            }
        });

        let t_b = thread::spawn(move || {
            for _ in 0..25 {
                assert!(d_b.handle_observed_input(ObservedInputEvent::MouseMoved {
                    x: 9,
                    y: 9,
                    tag: None,
                }));
            }
        });

        t_a.join().expect("thread A");
        t_b.join().expect("thread B");
        assert_eq!(driver.release_call_count(), 50);
        assert_eq!(driver.current_generation(), 1 + 25);
    }

    #[test]
    fn ui_tree_marks_untrusted_and_sanitizes_secrets() {
        let driver = MockPlatformDriver::new();
        driver.set_ui_nodes(vec![
            UiNode {
                role: "textbox".into(),
                label: "token sk-ant-api03-secretvalue123456".into(),
                is_password_field: false,
                bounds: (0, 0, 100, 30),
            },
            UiNode {
                role: "password".into(),
                label: "my-super-password".into(),
                is_password_field: true,
                bounds: (0, 40, 100, 30),
            },
        ]);

        let tree = driver
            .read_ui_tree(&PrivacyShield::default())
            .expect("tree ok");
        assert!(tree.untrusted_source);
        assert!(tree.nodes[0].label.contains("[REDACTED_KEY]"));
        assert!(!tree.nodes[0].label.contains("secretvalue"));
        assert_eq!(tree.nodes[1].label, "[REDACTED_PASSWORD_FIELD]");
    }

    #[test]
    fn input_guard_retries_release_on_drop_when_release_now_fails() {
        use pony_vesper_safety::{ApprovedAction, TargetContext, WindowIdentity};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct FailOnceDriver {
            inner: MockPlatformDriver,
            calls: AtomicUsize,
        }

        impl PlatformDriver for FailOnceDriver {
            fn synthetic_event_tag(&self) -> u64 {
                self.inner.synthetic_event_tag()
            }
            fn active_window_identity(&self) -> Result<WindowIdentity, PlatformError> {
                self.inner.active_window_identity()
            }
            fn active_target_context(&self) -> Result<TargetContext, PlatformError> {
                self.inner.active_target_context()
            }
            fn capture_screenshot(
                &self,
                privacy: &PrivacyShield,
                overlay: Option<&dyn OverlayWindowExt>,
            ) -> Result<ScreenshotBuffer, PlatformError> {
                self.inner.capture_screenshot(privacy, overlay)
            }
            fn read_ui_tree(
                &self,
                privacy: &PrivacyShield,
            ) -> Result<UiTreeSnapshot, PlatformError> {
                self.inner.read_ui_tree(privacy)
            }
            fn execute(
                &self,
                approved: ApprovedAction,
                expected_generation: u64,
            ) -> Result<ExecutionReceipt, PlatformError> {
                self.inner.execute(approved, expected_generation)
            }
            fn release_all_modifiers_and_buttons(&self) -> Result<(), PlatformError> {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Err(PlatformError::Io("transient release failure".into()))
                } else {
                    Ok(())
                }
            }
            fn current_generation(&self) -> u64 {
                self.inner.current_generation()
            }
            fn handle_observed_input(&self, event: ObservedInputEvent) -> bool {
                self.inner.handle_observed_input(event)
            }
        }

        let drv = Arc::new(FailOnceDriver {
            inner: MockPlatformDriver::new(),
            calls: AtomicUsize::new(0),
        });
        {
            let mut guard = InputGuard::acquire(drv.clone());
            assert!(guard.release_now().is_err());
        }
        // Drop must retry once after release_now() failed.
        assert_eq!(drv.calls.load(Ordering::SeqCst), 2);
    }
}
