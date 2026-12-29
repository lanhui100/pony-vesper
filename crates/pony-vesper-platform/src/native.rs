//! Cross-platform OS backend detection and native overlay capability policy
//! (macOS NSPanel / Windows WS_EX_* / Linux Wayland CaptureHideGuard fallback).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsBackendKind {
    MacOs,
    Windows,
    LinuxWayland,
    LinuxX11,
    Headless,
}

/// Declarative native overlay window policy for each OS backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeOverlayPolicy {
    pub backend: OsBackendKind,
    /// True if the OS supports native window exclusion from screen capture
    /// (`NSWindowSharingNone` on macOS, `WDA_EXCLUDEFROMCAPTURE` on Windows 10 2004+).
    pub supports_native_capture_exclusion: bool,
    /// True if Pony-Vesper MUST engage RAII `CaptureHideGuard` around screenshots
    /// (mandatory on Linux Wayland compositors without capture-exclusion protocol).
    pub requires_capture_hide_fallback: bool,
    /// True if native non-activating floating panel semantics are available.
    pub supports_non_activating_panel: bool,
}

/// Pure OS backend resolver that accepts display variables explicitly from host config
/// (zero `std::env` reads inside library crates).
pub fn detect_os_backend_from(
    wayland_display: Option<&str>,
    x11_display: Option<&str>,
) -> OsBackendKind {
    if cfg!(target_os = "macos") {
        OsBackendKind::MacOs
    } else if cfg!(target_os = "windows") {
        OsBackendKind::Windows
    } else if cfg!(target_os = "linux") {
        if wayland_display.is_some_and(|v| !v.is_empty()) {
            OsBackendKind::LinuxWayland
        } else if x11_display.is_some_and(|v| !v.is_empty()) {
            OsBackendKind::LinuxX11
        } else {
            OsBackendKind::Headless
        }
    } else {
        OsBackendKind::Headless
    }
}

/// Returns the fail-safe overlay & capture policy for a given OS backend.
pub fn overlay_policy_for(backend: OsBackendKind) -> NativeOverlayPolicy {
    match backend {
        OsBackendKind::MacOs => NativeOverlayPolicy {
            backend,
            supports_native_capture_exclusion: true,
            requires_capture_hide_fallback: false,
            supports_non_activating_panel: true,
        },
        OsBackendKind::Windows => NativeOverlayPolicy {
            backend,
            supports_native_capture_exclusion: true,
            requires_capture_hide_fallback: false,
            supports_non_activating_panel: true,
        },
        OsBackendKind::LinuxWayland => NativeOverlayPolicy {
            backend,
            supports_native_capture_exclusion: false,
            requires_capture_hide_fallback: true,
            supports_non_activating_panel: true,
        },
        OsBackendKind::LinuxX11 => NativeOverlayPolicy {
            backend,
            supports_native_capture_exclusion: false,
            requires_capture_hide_fallback: true,
            supports_non_activating_panel: true,
        },
        OsBackendKind::Headless => NativeOverlayPolicy {
            backend,
            supports_native_capture_exclusion: false,
            requires_capture_hide_fallback: true,
            supports_non_activating_panel: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wayland_and_headless_require_capture_hide_fallback_while_macos_windows_exclude_natively() {
        let mac = overlay_policy_for(OsBackendKind::MacOs);
        assert!(mac.supports_native_capture_exclusion);
        assert!(!mac.requires_capture_hide_fallback);

        let win = overlay_policy_for(OsBackendKind::Windows);
        assert!(win.supports_native_capture_exclusion);
        assert!(!win.requires_capture_hide_fallback);

        let wayland = overlay_policy_for(OsBackendKind::LinuxWayland);
        assert!(!wayland.supports_native_capture_exclusion);
        assert!(wayland.requires_capture_hide_fallback);

        let headless = overlay_policy_for(OsBackendKind::Headless);
        assert!(headless.requires_capture_hide_fallback);
    }
}
