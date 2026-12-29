//! Lightweight `WatchEye` background window/screen watcher (pure `std`, fail-closed on privacy).
//!
//! Enables `$0` local monitoring such as "tell me when this build/download finishes" without
//! burning LLM tokens. Every poll routes through `PlatformDriver::read_ui_tree(privacy)` and
//! `PrivacyShield::check_browser_domain_allowed(...)` BEFORE inspecting titles or capturing pixels.

use std::sync::Mutex;

use pony_vesper_platform::{PlatformDriver, PlatformError};
use pony_vesper_safety::PrivacyShield;

use crate::vision::{compute_frame_dhash, screen_changed, DEFAULT_SCREEN_CHANGE_THRESHOLD};

/// Default TTL (30 minutes) after which an untriggered watch auto-expires.
pub const DEFAULT_WATCH_TTL_SECS: u64 = 1_800;
/// Minimum interval (seconds) between platform/screenshot polls to avoid CPU/capture churn.
pub const MIN_WATCH_POLL_INTERVAL_SECS: u64 = 2;

/// Condition that triggers a `WatchEye` notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchCondition {
    /// Fires when the active window title contains `needle` (case-insensitive).
    TitleContains(String),
    /// Fires when the active window title changes away from `baseline_title`.
    TitleChanged { baseline_title: String },
    /// Fires when the screen dHash stops changing for `stable_polls_required` consecutive polls.
    ScreenStabilized { stable_polls_required: u8 },
    /// Fires when the screen dHash diverges from `baseline_dhash`.
    ScreenChanged { baseline_dhash: u64 },
}

/// Result of a single `WatchEye::poll_once` check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchPollOutcome {
    Idle,
    Watching { summary_redacted: String },
    Triggered { notification_redacted: String },
    PausedPrivacy,
    TimedOut,
}

#[derive(Debug, Clone)]
struct ActiveWatch {
    label: String,
    condition: WatchCondition,
    expires_at_secs: u64,
    last_poll_secs: u64,
    last_dhash: Option<u64>,
    stable_streak: u8,
}

/// Thread-safe (`Send + Sync`) local watcher for window/screen completion events.
#[derive(Debug, Default)]
pub struct WatchEye {
    active: Mutex<Option<ActiveWatch>>,
}

impl WatchEye {
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts (or replaces) the active watch with a bounded TTL.
    pub fn start(
        &self,
        label: impl Into<String>,
        condition: WatchCondition,
        now_utc_secs: u64,
        ttl_secs: u64,
    ) {
        let ttl = ttl_secs.clamp(10, DEFAULT_WATCH_TTL_SECS * 2);
        if let Ok(mut guard) = self.active.lock() {
            *guard = Some(ActiveWatch {
                label: label.into(),
                condition,
                expires_at_secs: now_utc_secs.saturating_add(ttl),
                last_poll_secs: 0,
                last_dhash: None,
                stable_streak: 0,
            });
        }
    }

    /// Cancels any active watch immediately (e.g. on `GlobalInterrupt`).
    pub fn cancel(&self) {
        if let Ok(mut guard) = self.active.lock() {
            *guard = None;
        }
    }

    /// Returns `true` if a watch is currently active.
    pub fn is_active(&self) -> bool {
        self.active.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    /// Polls the active watch once, enforcing rate-limiting, TTL, and fail-closed `PrivacyShield`.
    pub fn poll_once(
        &self,
        platform: &dyn PlatformDriver,
        privacy: &PrivacyShield,
        now_utc_secs: u64,
    ) -> WatchPollOutcome {
        let mut guard = match self.active.lock() {
            Ok(g) => g,
            Err(_) => return WatchPollOutcome::Idle,
        };
        let Some(watch) = guard.as_mut() else {
            return WatchPollOutcome::Idle;
        };

        if now_utc_secs >= watch.expires_at_secs {
            *guard = None;
            return WatchPollOutcome::TimedOut;
        }

        if watch.last_poll_secs > 0
            && now_utc_secs.saturating_sub(watch.last_poll_secs) < MIN_WATCH_POLL_INTERVAL_SECS
        {
            return WatchPollOutcome::Watching {
                summary_redacted: privacy.redact_text(&watch.label),
            };
        }
        watch.last_poll_secs = now_utc_secs;

        // Fail-closed PrivacyShield check BEFORE inspecting window title or capturing pixels.
        let ui_tree = match platform.read_ui_tree(privacy) {
            Ok(t) => t,
            Err(PlatformError::PrivacyBlocked(_)) | Err(_) => {
                return WatchPollOutcome::PausedPrivacy;
            }
        };
        if privacy
            .check_browser_domain_allowed(
                &ui_tree.context.process_path,
                ui_tree.context.url_domain.as_deref(),
            )
            .is_err()
        {
            return WatchPollOutcome::PausedPrivacy;
        }

        match watch.condition.clone() {
            WatchCondition::TitleContains(needle) => {
                let needle_lower = needle.to_ascii_lowercase();
                if !needle_lower.is_empty()
                    && ui_tree
                        .context
                        .window_title
                        .to_ascii_lowercase()
                        .contains(&needle_lower)
                {
                    let note = privacy.redact_text(&format!(
                        "Watch triggered ({}): window matched.",
                        watch.label
                    ));
                    *guard = None;
                    return WatchPollOutcome::Triggered {
                        notification_redacted: note,
                    };
                }
            }
            WatchCondition::TitleChanged { baseline_title } => {
                if ui_tree.context.window_title != baseline_title {
                    let note = privacy.redact_text(&format!(
                        "Watch triggered ({}): active window updated.",
                        watch.label
                    ));
                    *guard = None;
                    return WatchPollOutcome::Triggered {
                        notification_redacted: note,
                    };
                }
            }
            WatchCondition::ScreenChanged { baseline_dhash } => {
                match platform.capture_screenshot(privacy, None) {
                    Ok(frame) => {
                        let Ok(cur) = compute_frame_dhash(&frame) else {
                            return WatchPollOutcome::Watching {
                                summary_redacted: privacy.redact_text(&watch.label),
                            };
                        };
                        if screen_changed(
                            Some(baseline_dhash),
                            cur,
                            DEFAULT_SCREEN_CHANGE_THRESHOLD,
                        ) {
                            let note = privacy.redact_text(&format!(
                                "Watch triggered ({}): screen changed.",
                                watch.label
                            ));
                            *guard = None;
                            return WatchPollOutcome::Triggered {
                                notification_redacted: note,
                            };
                        }
                    }
                    Err(PlatformError::PrivacyBlocked(_)) => {
                        return WatchPollOutcome::PausedPrivacy;
                    }
                    Err(_) => {}
                }
            }
            WatchCondition::ScreenStabilized {
                stable_polls_required,
            } => match platform.capture_screenshot(privacy, None) {
                Ok(frame) => {
                    let Ok(cur) = compute_frame_dhash(&frame) else {
                        return WatchPollOutcome::Watching {
                            summary_redacted: privacy.redact_text(&watch.label),
                        };
                    };
                    if let Some(prev) = watch.last_dhash {
                        if !screen_changed(Some(prev), cur, DEFAULT_SCREEN_CHANGE_THRESHOLD) {
                            watch.stable_streak = watch.stable_streak.saturating_add(1);
                        } else {
                            watch.stable_streak = 0;
                        }
                    }
                    watch.last_dhash = Some(cur);
                    let required = stable_polls_required.max(1);
                    if watch.stable_streak >= required {
                        let note = privacy.redact_text(&format!(
                            "Watch complete ({}): screen activity stabilized.",
                            watch.label
                        ));
                        *guard = None;
                        return WatchPollOutcome::Triggered {
                            notification_redacted: note,
                        };
                    }
                }
                Err(PlatformError::PrivacyBlocked(_)) => {
                    return WatchPollOutcome::PausedPrivacy;
                }
                Err(_) => {}
            },
        }

        WatchPollOutcome::Watching {
            summary_redacted: privacy.redact_text(&watch.label),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pony_vesper_platform::MockPlatformDriver;
    use pony_vesper_safety::WindowIdentity;

    #[test]
    fn watch_eye_fails_closed_on_sensitive_window_and_triggers_on_stabilization() {
        let platform = MockPlatformDriver::new();
        let privacy = PrivacyShield::default();
        let eye = WatchEye::new();

        eye.start(
            "cargo build",
            WatchCondition::ScreenStabilized {
                stable_polls_required: 2,
            },
            1_000,
            300,
        );
        assert!(eye.is_active());

        // Sensitive password manager window must pause fail-closed without triggering.
        platform.set_window_identity(WindowIdentity {
            pid: 99,
            bundle_id: Some("com.1password.1password".into()),
            process_path: "/Applications/1Password.app/1Password".into(),
            window_class: "1Password".into(),
            window_title: "Vault".into(),
        });
        assert_eq!(
            eye.poll_once(&platform, &privacy, 1_005),
            WatchPollOutcome::PausedPrivacy
        );
        assert!(eye.is_active());

        // Normal editor window: 1st poll seeds dHash, 2nd & 3rd identical polls trigger!
        platform.set_window_identity(WindowIdentity {
            pid: 42,
            bundle_id: Some("com.microsoft.VSCode".into()),
            process_path: "/usr/bin/code".into(),
            window_class: "Code".into(),
            window_title: "pony-vesper".into(),
        });
        assert!(matches!(
            eye.poll_once(&platform, &privacy, 1_010),
            WatchPollOutcome::Watching { .. }
        ));
        assert!(matches!(
            eye.poll_once(&platform, &privacy, 1_015),
            WatchPollOutcome::Watching { .. }
        ));
        assert!(matches!(
            eye.poll_once(&platform, &privacy, 1_020),
            WatchPollOutcome::Triggered { .. }
        ));
        assert!(!eye.is_active());
    }

    #[test]
    fn watch_eye_expires_after_ttl_and_supports_cancel() {
        let platform = MockPlatformDriver::new();
        let privacy = PrivacyShield::default();
        let eye = WatchEye::new();

        eye.start(
            "download",
            WatchCondition::TitleContains("Done".into()),
            2_000,
            60,
        );
        assert_eq!(
            eye.poll_once(&platform, &privacy, 2_065),
            WatchPollOutcome::TimedOut
        );
        assert!(!eye.is_active());

        eye.start(
            "cancel me",
            WatchCondition::TitleChanged {
                baseline_title: "Old".into(),
            },
            3_000,
            60,
        );
        eye.cancel();
        assert_eq!(
            eye.poll_once(&platform, &privacy, 3_005),
            WatchPollOutcome::Idle
        );
    }
}
