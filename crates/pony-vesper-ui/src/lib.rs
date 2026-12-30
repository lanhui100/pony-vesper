#![forbid(unsafe_code)]

//! Pony-Vesper desktop UI layer:
//! - Pure-`std` deterministic ViewModel & Controller layer (`hud`, `overlay`, `settings`)
//!   consuming read-only `HudSnapshot` DTOs so UI logic is 100% unit-testable headless.
//! - Optional `#[cfg(feature = "gpui-native")]` GPUI `=0.3.0` + `gpui_platform = "=0.3.0"`
//!   native desktop rendering backend (`gpui_app`).
//!
//! Security invariants:
//! - `pony-vesper-ui` NEVER invokes `PlatformDriver::execute` directly.
//! - `pony-vesper-ui` is the ONLY layer that constructs `ApprovalChannel::OutOfBandUiClick`
//!   in response to explicit human clicks on the Out-Of-Band confirmation card.
//! - All displayed text (`partial_preview`, `last_reply`, overlay labels, confirmation summaries)
//!   passes through `PrivacyShield::redact_text`; raw API keys are NEVER exposed to UI state.

pub(crate) mod hud;
pub(crate) mod overlay;
pub(crate) mod settings;

#[cfg(feature = "gpui-native")]
pub mod gpui_app;

pub use hud::{
    ChatEntry, ChatRole, ConfirmationCardModel, DockPosition, HudBarTone, HudCommand, HudPanelMode,
    HudViewModel, MascotMood, OnboardingStep, SettingsSavedCallback, UiController, UiError,
    MAX_CHAT_HISTORY,
};
pub use overlay::{
    adaptive_contrast_rgb, parse_guide_voice_command, GuideSession, GuideVoiceCommand,
    OverlayAnnotation, OverlayCanvasModel, OverlayFrameAnimation, OverlayRect, VectorFrame,
    MAX_ANIMATION_FRAMES, MAX_FRAME_INTERVAL_MS, MAX_OVERLAY_ANNOTATIONS, MIN_FRAME_INTERVAL_MS,
};
pub use settings::{
    MicMode, SettingsDraft, SettingsError, SettingsTab, SettingsViewModel,
    DEFAULT_VAD_END_GRACE_MS, MAX_VAD_END_GRACE_MS, MIN_VAD_END_GRACE_MS,
};
