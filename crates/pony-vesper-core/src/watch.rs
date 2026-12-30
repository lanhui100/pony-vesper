//! Lightweight `WatchEye` background window/screen watcher (pure `std`, fail-closed on privacy).
//!
//! Enables `$0` local monitoring such as "tell me when this build/download finishes" without
//! burning LLM tokens. Every poll routes through `PlatformDriver::read_ui_tree(privacy)` and
//! `PrivacyShield::check_browser_domain_allowed(...)` BEFORE inspecting titles or capturing pixels.

use std::sync::atomic::{AtomicU64, Ordering};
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

/// Redacted live status snapshot of an active `WatchEye` monitor for the HUD badge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchStatusSnapshot {
    pub label_redacted: String,
    pub condition_label: &'static str,
    pub remaining_secs: u64,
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
    epoch: u64,
    label: String,
    condition: WatchCondition,
    expires_at_secs: u64,
    last_poll_secs: u64,
    last_dhash: Option<u64>,
    stable_streak: u8,
}

/// Thread-safe (`Send + Sync`) local watcher for window/screen completion events.
///
/// Uses an atomic `epoch` so `cancel()` is 100% non-blocking (never stalls `global_kill_switch`)
/// and blocking OS IPC (`read_ui_tree` / `capture_screenshot`) runs strictly without holding the lock.
#[derive(Debug, Default)]
pub struct WatchEye {
    epoch: AtomicU64,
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
        let new_epoch = self.epoch.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        if let Ok(mut guard) = self.active.lock() {
            *guard = Some(ActiveWatch {
                epoch: new_epoch,
                label: label.into(),
                condition,
                expires_at_secs: now_utc_secs.saturating_add(ttl),
                last_poll_secs: 0,
                last_dhash: None,
                stable_streak: 0,
            });
        }
    }

    /// Cancels any active watch immediately without blocking on in-flight OS calls.
    pub fn cancel(&self) {
        self.epoch.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut guard) = self.active.try_lock() {
            *guard = None;
        }
    }

    /// Returns `true` if a watch is currently active for the current epoch.
    pub fn is_active(&self) -> bool {
        let cur_epoch = self.epoch.load(Ordering::Acquire);
        self.active
            .lock()
            .map(|g| g.as_ref().is_some_and(|w| w.epoch == cur_epoch))
            .unwrap_or(false)
    }

    /// Returns a redacted live status snapshot for HUD rendering, or `None` if idle/expired.
    pub fn status_snapshot(
        &self,
        privacy: &PrivacyShield,
        now_utc_secs: u64,
    ) -> Option<WatchStatusSnapshot> {
        let cur_epoch = self.epoch.load(Ordering::Acquire);
        let guard = self.active.lock().ok()?;
        let watch = guard.as_ref()?;
        if watch.epoch != cur_epoch || now_utc_secs >= watch.expires_at_secs {
            return None;
        }
        let condition_label = match watch.condition {
            WatchCondition::TitleContains(_) => "Title Match",
            WatchCondition::TitleChanged { .. } => "Title Change",
            WatchCondition::ScreenChanged { .. } => "Screen Change",
            WatchCondition::ScreenStabilized { .. } => "Stabilize",
        };
        Some(WatchStatusSnapshot {
            label_redacted: privacy.redact_text(&watch.label),
            condition_label,
            remaining_secs: watch.expires_at_secs.saturating_sub(now_utc_secs),
        })
    }

    /// Polls the active watch once, enforcing rate-limiting, TTL, and fail-closed `PrivacyShield`.
    /// All blocking OS IPC runs outside `self.active` lock and validates `epoch` before committing.
    pub fn poll_once(
        &self,
        platform: &dyn PlatformDriver,
        privacy: &PrivacyShield,
        now_utc_secs: u64,
    ) -> WatchPollOutcome {
        let snap = {
            let mut guard = match self.active.lock() {
                Ok(g) => g,
                Err(_) => return WatchPollOutcome::Idle,
            };
            let cur_epoch = self.epoch.load(Ordering::Acquire);
            let Some(watch) = guard.as_mut() else {
                return WatchPollOutcome::Idle;
            };
            if watch.epoch != cur_epoch {
                *guard = None;
                return WatchPollOutcome::Idle;
            }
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
            watch.clone()
        };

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

        // Discard result if cancelled or replaced while OS IPC was in flight.
        if self.epoch.load(Ordering::Acquire) != snap.epoch {
            return WatchPollOutcome::Idle;
        }

        enum EvalResult {
            Triggered(String),
            UpdateScreen { dhash: u64, streak: u8 },
            PausedPrivacy,
            Continue,
        }

        let eval = match snap.condition {
            WatchCondition::TitleContains(ref needle) => {
                let needle_lower = needle.to_ascii_lowercase();
                if !needle_lower.is_empty()
                    && ui_tree
                        .context
                        .window_title
                        .to_ascii_lowercase()
                        .contains(&needle_lower)
                {
                    EvalResult::Triggered(privacy.redact_text(&format!(
                        "Watch triggered ({}): window matched.",
                        snap.label
                    )))
                } else {
                    EvalResult::Continue
                }
            }
            WatchCondition::TitleChanged { ref baseline_title } => {
                if ui_tree.context.window_title != *baseline_title {
                    EvalResult::Triggered(privacy.redact_text(&format!(
                        "Watch triggered ({}): active window updated.",
                        snap.label
                    )))
                } else {
                    EvalResult::Continue
                }
            }
            WatchCondition::ScreenChanged { baseline_dhash } => {
                match platform.capture_screenshot(privacy, None) {
                    Ok(frame) => match compute_frame_dhash(&frame) {
                        Ok(cur)
                            if screen_changed(
                                Some(baseline_dhash),
                                cur,
                                DEFAULT_SCREEN_CHANGE_THRESHOLD,
                            ) =>
                        {
                            EvalResult::Triggered(privacy.redact_text(&format!(
                                "Watch triggered ({}): screen changed.",
                                snap.label
                            )))
                        }
                        _ => EvalResult::Continue,
                    },
                    Err(PlatformError::PrivacyBlocked(_)) => EvalResult::PausedPrivacy,
                    Err(_) => EvalResult::Continue,
                }
            }
            WatchCondition::ScreenStabilized {
                stable_polls_required,
            } => match platform.capture_screenshot(privacy, None) {
                Ok(frame) => match compute_frame_dhash(&frame) {
                    Ok(cur) => {
                        let next_streak = if let Some(prev) = snap.last_dhash {
                            if !screen_changed(Some(prev), cur, DEFAULT_SCREEN_CHANGE_THRESHOLD) {
                                snap.stable_streak.saturating_add(1)
                            } else {
                                0
                            }
                        } else {
                            0
                        };
                        let required = stable_polls_required.max(1);
                        if next_streak >= required {
                            EvalResult::Triggered(privacy.redact_text(&format!(
                                "Watch complete ({}): screen activity stabilized.",
                                snap.label
                            )))
                        } else {
                            EvalResult::UpdateScreen {
                                dhash: cur,
                                streak: next_streak,
                            }
                        }
                    }
                    Err(_) => EvalResult::Continue,
                },
                Err(PlatformError::PrivacyBlocked(_)) => EvalResult::PausedPrivacy,
                Err(_) => EvalResult::Continue,
            },
        };

        // Re-acquire lock and verify epoch before committing state transitions.
        let mut guard = match self.active.lock() {
            Ok(g) => g,
            Err(_) => return WatchPollOutcome::Idle,
        };
        let cur_epoch = self.epoch.load(Ordering::Acquire);
        if cur_epoch != snap.epoch || guard.as_ref().is_none_or(|w| w.epoch != snap.epoch) {
            if guard.as_ref().is_some_and(|w| w.epoch != cur_epoch) {
                *guard = None;
            }
            return WatchPollOutcome::Idle;
        }

        match eval {
            EvalResult::Triggered(notification_redacted) => {
                *guard = None;
                WatchPollOutcome::Triggered {
                    notification_redacted,
                }
            }
            EvalResult::UpdateScreen { dhash, streak } => {
                if let Some(w) = guard.as_mut() {
                    w.last_dhash = Some(dhash);
                    w.stable_streak = streak;
                }
                WatchPollOutcome::Watching {
                    summary_redacted: privacy.redact_text(&snap.label),
                }
            }
            EvalResult::PausedPrivacy => WatchPollOutcome::PausedPrivacy,
            EvalResult::Continue => WatchPollOutcome::Watching {
                summary_redacted: privacy.redact_text(&snap.label),
            },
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

    #[test]
    fn v021_watch_status_snapshot_redacts_label_and_tracks_remaining_ttl() {
        let eye = WatchEye::new();
        let shield = PrivacyShield::default();
        assert!(eye.status_snapshot(&shield, 100).is_none());

        eye.start(
            "watch token sk-proj-1234567890abcdef",
            WatchCondition::TitleContains("Done".into()),
            100,
            120,
        );
        let snap = eye
            .status_snapshot(&shield, 145)
            .unwrap_or_else(|| panic!("expected active watch snapshot"));
        assert!(!snap.label_redacted.contains("sk-proj-1234567890abcdef"));
        assert_eq!(snap.condition_label, "Title Match");
        assert_eq!(snap.remaining_secs, 75);

        eye.cancel();
        assert!(eye.status_snapshot(&shield, 150).is_none());
    }
}
