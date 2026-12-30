//! Pure-`std` HUD ViewModel & Controller bridging `AgentEngine`, `VoiceController`,
//! `OverlayWindowExt`, and `TrayAdapter`.

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use pony_vesper_core::{
    parse_meta_control_command, parse_skill_voice_command, AgentEngine, AgentProgressEvent,
    AgentState, AnnotationKind, CoreError, GuideAnnotation, HudSnapshot, LlmProviderKind,
    MetaControlCommand, ReasoningEffort, SkillVoiceCommand,
};
use pony_vesper_platform::{
    GlobalHotkeyEvent, InkCommand, InkOverlayExt, InkShapeKind, NoopInkOverlay, OverlayWindowExt,
    PlatformError, TrayAdapter, TrayMenuAction, TrayStatus,
};
use pony_vesper_safety::{
    ApprovalChannel, DiagLevel, DiagnosticsSink, NoopDiagnosticsSink, Redacted, TriggerSource,
};
use pony_vesper_voice::{TtsEngine, VoiceAction, VoiceController, VoiceState};

use crate::overlay::{
    adaptive_contrast_rgb, parse_guide_voice_command, GuideSession, GuideVoiceCommand,
    OverlayCanvasModel, OverlayFrameAnimation, OverlayRect,
};
use crate::settings::{
    MicMode, SettingsDraft, SettingsError, SettingsTab, SettingsViewModel, DEFAULT_VAD_END_GRACE_MS,
};

const DEFAULT_HUD_ESTIMATED_COST_MICROS: u64 = 50_000;
pub const MAX_CHAT_HISTORY: usize = 100;

pub type SettingsSavedCallback = Arc<dyn Fn(&SettingsDraft) + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatRole {
    User,
    Assistant,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatEntry {
    pub role: ChatRole,
    pub text_redacted: String,
}

#[derive(Debug)]
pub enum UiError {
    Core(CoreError),
    Platform(PlatformError),
    Settings(SettingsError),
    EmptyInput,
    NoPendingConfirmation,
    ConfirmationTokenMismatch,
}

impl fmt::Display for UiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(e) => write!(f, "core engine error: {e}"),
            Self::Platform(e) => write!(f, "platform error: {e}"),
            Self::Settings(e) => write!(f, "settings error: {e}"),
            Self::EmptyInput => write!(f, "command text is empty"),
            Self::NoPendingConfirmation => write!(f, "no pending confirmation to approve"),
            Self::ConfirmationTokenMismatch => write!(f, "confirmation token id mismatch"),
        }
    }
}

impl std::error::Error for UiError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(e) => Some(e),
            Self::Platform(e) => Some(e),
            Self::Settings(e) => Some(e),
            Self::EmptyInput | Self::NoPendingConfirmation | Self::ConfirmationTokenMismatch => {
                None
            }
        }
    }
}

impl From<CoreError> for UiError {
    fn from(e: CoreError) -> Self {
        Self::Core(e)
    }
}

impl From<PlatformError> for UiError {
    fn from(e: PlatformError) -> Self {
        Self::Platform(e)
    }
}

impl From<SettingsError> for UiError {
    fn from(e: SettingsError) -> Self {
        Self::Settings(e)
    }
}

/// Dock alignment for the floating Skydive/Benson `StatusPill` capsule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DockPosition {
    TopLeft,
    TopCenter,
    TopRight,
    BottomCenter,
}

impl DockPosition {
    pub fn cycle_next(self) -> Self {
        match self {
            Self::TopLeft => Self::TopCenter,
            Self::TopCenter => Self::TopRight,
            Self::TopRight => Self::BottomCenter,
            Self::BottomCenter => Self::TopLeft,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::TopLeft => "Top-Left",
            Self::TopCenter => "Top-Center",
            Self::TopRight => "Top-Right",
            Self::BottomCenter => "Bottom-Center",
        }
    }

    pub fn as_u8(self) -> u8 {
        match self {
            Self::TopLeft => 0,
            Self::TopCenter => 1,
            Self::TopRight => 2,
            Self::BottomCenter => 3,
        }
    }
}

/// Expressive Pony status mascot mood derived from live agent & voice state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MascotMood {
    Listening,
    Thinking,
    Working,
    Asking,
    #[default]
    Sleeping,
}

impl MascotMood {
    pub fn label(self) -> &'static str {
        match self {
            Self::Listening => "Listening",
            Self::Thinking => "Thinking",
            Self::Working => "Working",
            Self::Asking => "Asking",
            Self::Sleeping => "Sleeping",
        }
    }

    pub fn derive(
        state: &AgentState,
        voice_state: VoiceState,
        has_pending_confirmation: bool,
        is_running_goal: bool,
    ) -> Self {
        if has_pending_confirmation
            || matches!(state, AgentState::Confirming { .. } | AgentState::Paused)
        {
            Self::Asking
        } else if matches!(state, AgentState::Planning { .. }) {
            Self::Thinking
        } else if matches!(state, AgentState::Executing { .. }) || is_running_goal {
            Self::Working
        } else if matches!(state, AgentState::Listening)
            || matches!(voice_state, VoiceState::ActiveListening { .. })
        {
            Self::Listening
        } else {
            Self::Sleeping
        }
    }
}

/// Semantic whole-bar tint for peripheral status awareness:
/// - `Neutral`: idle / listening / working normally
/// - `Amber`: waiting for human confirmation or paused for user answer
/// - `Red`: error / failure state
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HudBarTone {
    #[default]
    Neutral,
    Amber,
    Red,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HudPanelMode {
    CollapsedPill,
    ExpandedDrawer,
    Settings,
    Onboarding,
}

/// 3-step first-run onboarding progression (Welcome -> Provider -> Keyless Try Demo).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnboardingStep {
    Welcome,
    ProviderSetup,
    TryDemo,
}

impl OnboardingStep {
    pub fn next(self) -> Option<Self> {
        match self {
            Self::Welcome => Some(Self::ProviderSetup),
            Self::ProviderSetup => Some(Self::TryDemo),
            Self::TryDemo => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmationCardModel {
    pub token_id: String,
    pub summary_redacted: String,
    pub expires_in_secs: u64,
    pub total_ttl_secs: u64,
    pub is_expired: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HudViewModel {
    pub state_label: &'static str,
    /// Whole-bar semantic color tone (`Neutral` / `Amber` / `Red`).
    pub bar_tone: HudBarTone,
    pub voice_muted: bool,
    /// Whether spoken TTS replies are muted (`"stop talking back"`).
    pub tts_muted: bool,
    /// Active default reasoning effort label (`"Low"`, `"Normal"`, or `"High"`).
    pub reasoning_effort_label: &'static str,
    pub voice_status_redacted: String,
    pub settings_open: bool,
    pub partial_preview_redacted: Option<String>,
    pub last_reply_redacted: String,
    pub chat_history: Vec<ChatEntry>,
    pub settings: SettingsViewModel,
    pub cost_display: String,
    /// Daily budget utilization percentage (`0..=100`) for color-coded HUD progress bar.
    pub cost_ratio_pct: u8,
    pub undo_depth: usize,
    pub pending_confirmation: Option<ConfirmationCardModel>,
    pub step_status: String,
    pub has_paused_goal: bool,
    pub is_running_goal: bool,
    /// True while the agent has automatically escalated reasoning effort ("Thinking harder").
    pub thinking_harder: bool,
    pub active_annotations: Vec<GuideAnnotation>,
    pub panel_mode: HudPanelMode,
    pub dock_position: DockPosition,
    pub onboarding_step: OnboardingStep,
    pub onboarding_completed: bool,
    pub hud_visible: bool,
    /// Quantized live microphone RMS audio level (`0..=100`) for the `StatusPill` waveform meter.
    pub mic_rms_percent: u8,
    /// Redacted live partial transcript caption (`HeardLine`) shown in `StatusPill`.
    pub heard_line_redacted: String,
    /// Whether a `$0` local `WatchEye` background monitor is active.
    pub is_watching: bool,
    /// Rich redacted `WatchEye` badge details when a local monitor is active.
    pub watch_badge: Option<pony_vesper_core::WatchStatusSnapshot>,
    /// Active `$0` Guide step index (0-based) when step-by-step guidance is active.
    pub guide_step_index: Option<usize>,
    /// Total steps in the active Guide session (`0` when inactive).
    pub guide_step_total: usize,
    /// Number of saved `$0` voice-recorded Skills.
    pub saved_skill_count: usize,
    /// Active 3x-repetition Skill suggestion prompt, if any.
    pub pending_skill_suggestion_redacted: Option<String>,
    /// Whether opt-in utterance-only Personal Memory is enabled.
    pub personal_memory_enabled: bool,
    /// Visible list of `(id, redacted_text)` personal memory entries.
    pub personal_memory_entries: Vec<(u64, String)>,
    /// Active Settings section (always opens at `SettingsTab::ModelAndKeys`).
    pub active_settings_tab: SettingsTab,
    /// 90-day per-provider cost breakdown `(provider, spent_micros, request_count)`.
    pub cost_by_provider_90d: Vec<(String, u64, u64)>,
    /// Whether the Pony status mascot is visible in the HUD (Settings -> Appearance toggle).
    pub mascot_enabled: bool,
    /// Current expressive Pony mascot mood.
    pub mascot_mood: MascotMood,
    /// Number of frames in the active lightweight vector overlay animation (`0` if inactive).
    pub overlay_animation_frame_count: usize,
}

#[derive(Debug, Clone)]
pub enum HudCommand {
    SubmitText(String),
    ApproveConfirmation {
        token_id: String,
    },
    RejectConfirmation,
    GlobalInterrupt,
    ToggleMute,
    ClearHistory,
    OpenSettings,
    CloseSettings,
    ResumePaused,
    PauseGoal,
    SteerGoal(String),
    ClearAnnotations,
    MoveAnnotation {
        id: u64,
        dx: i32,
        dy: i32,
    },
    DismissAnnotation {
        id: u64,
    },
    GuideNext,
    GuideBack,
    GuideDone,
    SetPersonalMemoryEnabled(bool),
    DeletePersonalMemory(u64),
    UndoPersonalMemory,
    ClearPersonalMemory,
    SelectSettingsTab(SettingsTab),
    SetMascotEnabled(bool),
    CancelWatch,
    ReleasePushToTalk,
    ReloadShortcuts(String),
    ToggleExpand,
    ToggleVisibility,
    CycleDockPosition,
    OpenOnboarding,
    NextOnboardingStep,
    FinishOnboarding,
    RunDemoTask,
    ApplySettings {
        draft: SettingsDraft,
        new_api_key: Option<Redacted<String>>,
    },
}

pub struct UiController {
    engine: Arc<AgentEngine>,
    voice: VoiceController,
    tts: Arc<dyn TtsEngine>,
    overlay_window: Arc<dyn OverlayWindowExt>,
    ink_overlay: Arc<dyn InkOverlayExt>,
    tray: Arc<dyn TrayAdapter>,
    overlay_canvas: OverlayCanvasModel,
    guide_session: GuideSession,
    last_error_active: bool,
    tts_muted: bool,
    voice_status_redacted: String,
    step_status: String,
    thinking_harder: bool,
    settings_open: bool,
    active_settings_tab: SettingsTab,
    mascot_enabled: bool,
    panel_mode: HudPanelMode,
    dock_position: DockPosition,
    onboarding_step: OnboardingStep,
    onboarding_completed: bool,
    hud_visible: bool,
    mic_rms_percent: u8,
    heard_line_redacted: String,
    pending_watch_tts: Option<String>,
    settings: SettingsViewModel,
    chat_history: Vec<ChatEntry>,
    demo_annotations: Vec<GuideAnnotation>,
    worker_busy: Arc<AtomicBool>,
    run_epoch: Arc<AtomicU64>,
    on_settings_saved: Option<SettingsSavedCallback>,
    diagnostics: Arc<dyn DiagnosticsSink>,
}

impl UiController {
    pub fn new(
        engine: Arc<AgentEngine>,
        voice: VoiceController,
        tts: Arc<dyn TtsEngine>,
        overlay_window: Arc<dyn OverlayWindowExt>,
        tray: Arc<dyn TrayAdapter>,
    ) -> Result<Self, UiError> {
        // Configure HUD/overlay window on startup: non-activating, click-through, capture-excluded.
        overlay_window.set_non_activating(true)?;
        overlay_window.set_click_through(true)?;
        let _ = overlay_window.set_exclude_from_capture(true)?;

        let settings = build_initial_settings_view(&engine, &voice);

        Ok(Self {
            engine,
            voice,
            tts,
            overlay_window,
            ink_overlay: Arc::new(NoopInkOverlay),
            tray,
            overlay_canvas: OverlayCanvasModel::new(),
            guide_session: GuideSession::new(),
            last_error_active: false,
            tts_muted: false,
            voice_status_redacted: "Voice Idle".into(),
            step_status: String::new(),
            thinking_harder: false,
            settings_open: false,
            active_settings_tab: SettingsTab::ModelAndKeys,
            mascot_enabled: true,
            panel_mode: HudPanelMode::CollapsedPill,
            dock_position: DockPosition::TopCenter,
            onboarding_step: OnboardingStep::Welcome,
            onboarding_completed: true,
            hud_visible: true,
            mic_rms_percent: 0,
            heard_line_redacted: String::new(),
            pending_watch_tts: None,
            settings,
            chat_history: Vec::new(),
            demo_annotations: Vec::new(),
            worker_busy: Arc::new(AtomicBool::new(false)),
            run_epoch: Arc::new(AtomicU64::new(1)),
            on_settings_saved: None,
            diagnostics: Arc::new(NoopDiagnosticsSink),
        })
    }

    pub fn with_diagnostics(mut self, diagnostics: Arc<dyn DiagnosticsSink>) -> Self {
        self.diagnostics = diagnostics;
        self
    }

    pub fn with_ink_overlay(mut self, ink_overlay: Arc<dyn InkOverlayExt>) -> Self {
        self.ink_overlay = ink_overlay;
        self
    }

    pub fn with_settings_callback(mut self, cb: SettingsSavedCallback) -> Self {
        self.on_settings_saved = Some(cb);
        self
    }

    pub fn with_mic_settings(mut self, mic_mode: MicMode, vad_end_grace_ms: u32) -> Self {
        self.settings.mic_mode = mic_mode;
        self.settings.vad_end_grace_ms = vad_end_grace_ms.clamp(
            crate::settings::MIN_VAD_END_GRACE_MS,
            crate::settings::MAX_VAD_END_GRACE_MS,
        );
        self
    }

    pub fn overlay_canvas(&self) -> &OverlayCanvasModel {
        &self.overlay_canvas
    }

    pub fn set_overlay_frame_animation(&mut self, animation: OverlayFrameAnimation) {
        self.overlay_canvas.set_frame_animation(animation);
    }

    pub fn clear_overlay_frame_animation(&mut self) {
        self.overlay_canvas.clear_frame_animation();
    }

    /// Starts a `$0` local step-by-step Guide session (navigated via `next`/`back`/`done`)
    /// and renders the first step on the click-through ink overlay.
    pub fn start_guide_session(&mut self, steps: Vec<GuideAnnotation>) {
        self.guide_session.start(steps);
        if let Some(step) = self.guide_session.current_step().cloned() {
            let total = self.guide_session.len();
            self.step_status = format!("Guide 1/{total}: {}", self.redact_text(&step.label));
            self.sync_annotations_to_ink(&[step]);
        } else {
            let _ = self.ink_overlay.clear();
        }
    }

    pub fn is_tts_muted(&self) -> bool {
        self.tts_muted
    }

    pub fn set_tts_muted(&mut self, muted: bool) {
        self.tts_muted = muted;
        if muted {
            self.tts.stop();
        }
    }

    /// Handles `$0` local say-it-at-any-time meta-controls (`stop talking back`,
    /// `lower your effort`, `remember that ...`, `forget ...`) and guide/drawing commands
    /// before invoking the LLM.
    pub fn try_handle_local_voice_or_meta(
        &mut self,
        text: &str,
        now_utc_secs: u64,
    ) -> Option<Result<HudViewModel, UiError>> {
        if let Some(meta) = parse_meta_control_command(text) {
            self.last_error_active = false;
            self.push_chat(ChatRole::User, text.trim());
            let reply = match meta {
                MetaControlCommand::SetTtsMuted(muted) => {
                    self.set_tts_muted(muted);
                    if muted {
                        "Voice replies muted ($0).".to_string()
                    } else {
                        "Voice replies unmuted ($0).".to_string()
                    }
                }
                MetaControlCommand::SetReasoningEffort(effort) => {
                    self.engine.set_reasoning_effort(effort);
                    let label = match effort {
                        ReasoningEffort::Low => "Low",
                        ReasoningEffort::Normal => "Normal",
                        ReasoningEffort::High => "High",
                    };
                    format!("Reasoning effort set to {label} ($0).")
                }
                MetaControlCommand::RememberFact(fact) => {
                    if self
                        .engine
                        .remember_utterance_at(&fact, now_utc_secs)
                        .is_ok()
                    {
                        let safe = self.redact_text(&fact);
                        format!("Remembered ($0): {safe}")
                    } else {
                        "Could not save empty or invalid memory note.".to_string()
                    }
                }
                MetaControlCommand::ForgetFact(query) => {
                    let removed = self.engine.forget_meta_note(&query);
                    if removed > 0 {
                        format!("Forgot {removed} matching memory item(s) ($0).")
                    } else {
                        "No matching memory item found to forget ($0).".to_string()
                    }
                }
            };
            self.step_status = reply.clone();
            self.push_chat(ChatRole::System, &reply);
            return Some(self.refresh(now_utc_secs));
        }

        if let Some(skill_cmd) = parse_skill_voice_command(text) {
            let handled_reply = match skill_cmd {
                SkillVoiceCommand::SaveLastAs(name) => {
                    match self.engine.save_last_as_skill(&name, now_utc_secs) {
                        Ok(saved) => Some(format!(
                            "Saved $0 skill '{}' ({} action(s)).",
                            self.redact_text(&saved.name),
                            saved.actions.len()
                        )),
                        Err(reason) => Some(reason.to_string()),
                    }
                }
                SkillVoiceCommand::DeleteSkill(name) => {
                    if self.engine.delete_skill(&name) {
                        Some(format!("Deleted skill '{}' ($0).", self.redact_text(&name)))
                    } else {
                        Some(format!(
                            "No saved skill named '{}' ($0).",
                            self.redact_text(&name)
                        ))
                    }
                }
                SkillVoiceCommand::AcceptSuggestion(custom_name)
                    if self.engine.pending_skill_suggestion().is_some() =>
                {
                    match self
                        .engine
                        .accept_skill_suggestion(custom_name.as_deref(), now_utc_secs)
                    {
                        Ok(saved) => Some(format!(
                            "Saved suggested $0 skill '{}' ({} action(s)).",
                            self.redact_text(&saved.name),
                            saved.actions.len()
                        )),
                        Err(reason) => Some(reason.to_string()),
                    }
                }
                SkillVoiceCommand::DismissSuggestion
                    if self.engine.pending_skill_suggestion().is_some() =>
                {
                    let _ = self.engine.dismiss_skill_suggestion();
                    Some("Dismissed skill suggestion ($0).".to_string())
                }
                _ => None,
            };
            if let Some(reply) = handled_reply {
                self.last_error_active = false;
                self.push_chat(ChatRole::User, text.trim());
                self.step_status = reply.clone();
                self.push_chat(ChatRole::System, &reply);
                return Some(self.refresh(now_utc_secs));
            }
        }

        match parse_guide_voice_command(text)? {
            GuideVoiceCommand::ClearDrawings => {
                Some(self.handle_command(HudCommand::ClearAnnotations, now_utc_secs))
            }
            GuideVoiceCommand::Next if self.guide_session.is_active() => {
                Some(self.handle_command(HudCommand::GuideNext, now_utc_secs))
            }
            GuideVoiceCommand::Back if self.guide_session.is_active() => {
                Some(self.handle_command(HudCommand::GuideBack, now_utc_secs))
            }
            GuideVoiceCommand::Done if self.guide_session.is_active() => {
                Some(self.handle_command(HudCommand::GuideDone, now_utc_secs))
            }
            _ => None,
        }
    }

    pub fn overlay_canvas_mut(&mut self) -> &mut OverlayCanvasModel {
        &mut self.overlay_canvas
    }

    pub fn voice_state(&self) -> VoiceState {
        self.voice.state()
    }

    /// Updates the read-only voice subsystem status badge (e.g. TinyASR download or ready state).
    pub fn set_voice_status(&mut self, raw_status: &str) {
        let trimmed = raw_status.trim();
        if !trimmed.is_empty() {
            self.voice_status_redacted = self.redact_text(trimmed);
        }
    }

    /// Updates the quantized live microphone RMS waveform level (`0.0..=1.0` -> `0..=100`).
    /// Full-duplex barge-in: when user speech onset is detected while mic is unmuted, immediately
    /// silences active TTS playback WITHOUT bumping `run_epoch` or interrupting the active goal.
    pub fn set_mic_rms_level(&mut self, level: f32) {
        let pct = if level.is_finite() {
            (level.clamp(0.0, 1.0) * 100.0).round() as u8
        } else {
            0
        };
        if pct >= 18 && self.voice.is_active_listening() {
            self.tts.stop();
        }
        self.mic_rms_percent = pct;
    }

    /// Takes any pending redacted `WatchEye` completion message to be spoken via TTS
    /// *outside* the `UiController` mutex lock.
    pub fn take_pending_watch_tts(&mut self) -> Option<String> {
        if self.tts_muted {
            self.pending_watch_tts = None;
            return None;
        }
        self.pending_watch_tts.take()
    }

    pub fn settings_view(&self) -> &SettingsViewModel {
        &self.settings
    }

    pub fn chat_history(&self) -> &[ChatEntry] {
        &self.chat_history
    }

    /// Redacts arbitrary text (including error strings) through `PrivacyShield` before storing
    /// or displaying in any UI layer.
    pub fn redact_text(&self, text: &str) -> String {
        self.engine.privacy_shield().redact_text(text)
    }

    /// Emits a redacted error diagnostic through the caller-configured `DiagnosticsSink`.
    pub fn report_error(&self, target: &'static str, raw_msg: &str) {
        let safe = self.redact_text(raw_msg);
        self.diagnostics.emit(DiagLevel::Error, target, &safe);
    }

    fn push_chat(&mut self, role: ChatRole, raw_text: &str) {
        let trimmed = raw_text.trim();
        if trimmed.is_empty() {
            return;
        }
        let text_redacted = self.redact_text(trimmed);
        if self.chat_history.len() >= MAX_CHAT_HISTORY {
            let overflow = self.chat_history.len() + 1 - MAX_CHAT_HISTORY;
            self.chat_history.drain(..overflow);
        }
        self.chat_history.push(ChatEntry {
            role,
            text_redacted,
        });
    }

    pub fn refresh(&mut self, now_utc_secs: u64) -> Result<HudViewModel, UiError> {
        let was_active = self.voice.state() != VoiceState::Sleeping;
        self.voice.tick_idle(now_utc_secs);
        if was_active && self.voice.state() == VoiceState::Sleeping {
            self.heard_line_redacted.clear();
        }
        self.overlay_canvas.prune_expired(now_utc_secs);
        let snap = self.engine.snapshot(now_utc_secs)?;
        self.sync_tray_and_overlay(&snap);
        Ok(self.build_view_model(snap, now_utc_secs))
    }

    /// Feeds a streaming partial voice transcript; strictly updates read-only HUD preview.
    pub fn on_voice_partial(
        &mut self,
        raw_partial: &str,
        now_utc_secs: u64,
    ) -> Result<HudViewModel, UiError> {
        let act = self.voice.on_partial_transcript(
            raw_partial,
            now_utc_secs,
            self.engine.privacy_shield(),
        );
        if let VoiceAction::PreviewOnly(preview) = act {
            let clean_full: String = preview.chars().filter(|c| !c.is_control()).collect();
            let redacted = self.redact_text(clean_full.trim());
            if !redacted.is_empty() {
                // Full-duplex barge-in: stop TTS immediately on live speech without cancelling goal.
                self.tts.stop();
            }
            self.heard_line_redacted = redacted.chars().take(72).collect();
            let _ = self.engine.handle_partial_transcript(&preview);
        }
        self.refresh(now_utc_secs)
    }

    /// Returns a cloned `Arc<AgentEngine>` so callers can run multi-step planning off-lock.
    pub fn engine_arc(&self) -> Arc<AgentEngine> {
        Arc::clone(&self.engine)
    }

    /// Prepares a finalized voice transcript under lock and returns `(command, source)` for
    /// non-blocking multi-step execution off the `UiController` mutex.
    /// Shared atomic busy flag across GPUI text workers and voice capture workers,
    /// preventing split-flag `CoreError::EngineBusy` races.
    pub fn worker_busy_arc(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.worker_busy)
    }

    /// Shared monotonic run epoch bumped on every new run, `GlobalInterrupt`, and `ClearHistory`
    /// so stale background workers can never overwrite state, re-draw `InkOverlay`, or speak TTS.
    pub fn run_epoch_arc(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.run_epoch)
    }

    /// Advances and returns the active run epoch for a newly spawned background worker.
    pub fn begin_run_epoch(&self) -> u64 {
        self.run_epoch.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Returns `true` if `epoch` still matches the latest non-cancelled run epoch.
    pub fn is_run_epoch_current(&self, epoch: u64) -> bool {
        self.run_epoch.load(Ordering::Acquire) == epoch
    }

    pub fn prepare_voice_final(
        &mut self,
        raw_final: &str,
        now_utc_secs: u64,
    ) -> Option<(String, TriggerSource)> {
        self.heard_line_redacted.clear();
        match self.voice.on_final_transcript(raw_final, now_utc_secs) {
            VoiceAction::DispatchCommand { command, source } => {
                if self
                    .try_handle_local_voice_or_meta(&command, now_utc_secs)
                    .is_some()
                {
                    return None;
                }
                self.last_error_active = false;
                self.push_chat(ChatRole::User, &command);
                if !self.engine.is_running_goal()
                    && !self.worker_busy.load(Ordering::Acquire)
                    && !self.engine.is_urgent_stop_command(&command)
                {
                    self.step_status = "Planning...".to_string();
                }
                Some((command, source))
            }
            VoiceAction::WakeOnly | VoiceAction::Ignored | VoiceAction::PreviewOnly(_) => None,
        }
    }

    /// Prepares a text command under lock for non-blocking multi-step execution.
    pub fn prepare_text_command(&mut self, text: &str) -> Result<(String, TriggerSource), UiError> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(UiError::EmptyInput);
        }
        self.push_chat(ChatRole::User, trimmed);
        if !self.engine.is_running_goal()
            && !self.worker_busy.load(Ordering::Acquire)
            && !self.engine.is_urgent_stop_command(trimmed)
        {
            self.step_status = "Planning...".to_string();
        }
        Ok((trimmed.to_string(), TriggerSource::TextUi))
    }

    /// Updates live HUD step status and chat from background `AgentProgressEvent` notifications.
    /// Drops stale events when `epoch` is superseded (e.g. after `GlobalInterrupt` or `ClearHistory`).
    pub fn apply_multistep_progress_for_epoch(&mut self, epoch: u64, event: &AgentProgressEvent) {
        if !self.is_run_epoch_current(epoch) || self.engine.is_interrupted() {
            return;
        }
        self.apply_multistep_progress(event);
    }

    /// Updates live HUD step status and chat from background `AgentProgressEvent` notifications.
    pub fn apply_multistep_progress(&mut self, event: &AgentProgressEvent) {
        if self.engine.is_interrupted() {
            return;
        }
        match event {
            AgentProgressEvent::StepStarted {
                step,
                max_steps,
                window_title,
            } => {
                self.thinking_harder = false;
                self.last_error_active = false;
                let safe_title = self.redact_text(window_title);
                self.step_status = if safe_title.is_empty() {
                    format!("Step {step}/{max_steps}: observing screen...")
                } else {
                    format!("Step {step}/{max_steps}: {safe_title}")
                };
            }
            AgentProgressEvent::VisionCaptured {
                step,
                width,
                height,
                ..
            } => {
                self.step_status = format!("Step {step}: analyzing {width}x{height} screen...");
            }
            AgentProgressEvent::PlanReceived {
                step,
                reply,
                action_count,
                ..
            } => {
                self.step_status = format!("Step {step}: {action_count} action(s)");
                if !reply.is_empty() {
                    self.push_chat(ChatRole::Assistant, reply);
                }
            }
            AgentProgressEvent::ActionExecuted { step, action_kind } => {
                self.step_status = format!("Step {step}: ran {action_kind}");
            }
            AgentProgressEvent::AnnotationsUpdated(anns) => {
                self.step_status = format!("Showing {} screen annotation(s)", anns.len());
                let privacy = self.engine.privacy_shield();
                for a in anns {
                    let color = if a.color_hex != 0 {
                        a.color_hex
                    } else {
                        adaptive_contrast_rgb(24, 24, 28)
                    };
                    self.overlay_canvas.push_persistent_with_kind(
                        a.kind,
                        OverlayRect {
                            x: a.x,
                            y: a.y,
                            width: a.width,
                            height: a.height,
                        },
                        &a.label,
                        color,
                        privacy,
                    );
                }
                self.sync_overlay_canvas_to_ink();
            }
            AgentProgressEvent::Retrying { step, .. } => {
                self.step_status = format!("Step {step}: retrying model...");
            }
            AgentProgressEvent::ThinkingHarder { .. } => {
                self.thinking_harder = true;
                self.step_status = "Thinking harder...".to_string();
            }
            AgentProgressEvent::Paused { reason, step } => {
                self.thinking_harder = false;
                let safe_reason = self.redact_text(reason);
                self.step_status = format!("Paused at step {step}: {safe_reason}");
            }
            AgentProgressEvent::NeedsConfirmation(_) => {
                self.thinking_harder = false;
                self.step_status = "Waiting for confirmation...".to_string();
                if self.panel_mode == HudPanelMode::CollapsedPill {
                    self.panel_mode = HudPanelMode::ExpandedDrawer;
                }
            }
            AgentProgressEvent::Completed { steps_executed, .. } => {
                self.thinking_harder = false;
                self.last_error_active = false;
                self.step_status = if *steps_executed > 0 {
                    format!("Done ({steps_executed} action(s))")
                } else {
                    String::new()
                };
            }
            AgentProgressEvent::Failed { reason } => {
                self.thinking_harder = false;
                self.last_error_active = true;
                let safe_reason = self.redact_text(reason);
                self.step_status = format!("Failed: {safe_reason}");
            }
        }
    }

    /// Returns a cloned handle to the TTS sink so background workers can speak outside
    /// the `UiController` mutex lock.
    pub fn tts_arc(&self) -> Arc<dyn TtsEngine> {
        Arc::clone(&self.tts)
    }

    /// Finalizes a background multi-step execution result and returns the redacted reply
    /// text to speak via TTS *after* releasing the `UiController` lock.
    /// Epoch-gated finalization: drops stale results/TTS if `GlobalInterrupt` or `ClearHistory`
    /// bumped `run_epoch` while the worker was in flight.
    pub fn finish_multistep_result_for_epoch(
        &mut self,
        epoch: u64,
        result: Result<HudSnapshot, CoreError>,
        speak_reply: bool,
        now_utc_secs: u64,
    ) -> Option<String> {
        if !self.is_run_epoch_current(epoch) || self.engine.is_interrupted() {
            return None;
        }
        self.finish_multistep_result(result, speak_reply, now_utc_secs)
    }

    pub fn finish_multistep_result(
        &mut self,
        result: Result<HudSnapshot, CoreError>,
        speak_reply: bool,
        now_utc_secs: u64,
    ) -> Option<String> {
        match result {
            Ok(snap) => {
                self.last_error_active = false;
                if snap.pending_confirmation.is_some()
                    && self.panel_mode == HudPanelMode::CollapsedPill
                {
                    self.panel_mode = HudPanelMode::ExpandedDrawer;
                }
                let to_speak = if speak_reply && !self.tts_muted && !snap.last_reply.is_empty() {
                    Some(self.engine.privacy_shield().redact_text(&snap.last_reply))
                } else {
                    None
                };
                self.sync_tray_and_overlay(&snap);
                to_speak
            }
            Err(err) => {
                self.thinking_harder = false;
                self.last_error_active = true;
                let msg = self.engine.privacy_shield().redact_text(&err.to_string());
                self.step_status = format!("Error: {msg}");
                self.report_error("pony-vesper-core", &msg);
                self.sync_best_effort(now_utc_secs);
                None
            }
        }
    }

    /// Feeds a finalized voice transcript through `VoiceController` -> `AgentEngine`.
    pub fn on_voice_final(
        &mut self,
        raw_final: &str,
        now_utc_secs: u64,
    ) -> Result<HudViewModel, UiError> {
        match self.voice.on_final_transcript(raw_final, now_utc_secs) {
            VoiceAction::DispatchCommand { command, source } => {
                if let Some(res) = self.try_handle_local_voice_or_meta(&command, now_utc_secs) {
                    return res;
                }
                self.last_error_active = false;
                self.push_chat(ChatRole::User, &command);
                match self.engine.handle_final_command(
                    &command,
                    source,
                    now_utc_secs,
                    DEFAULT_HUD_ESTIMATED_COST_MICROS,
                ) {
                    Ok(snap) => {
                        if !snap.last_reply.is_empty() {
                            let safe_reply =
                                self.engine.privacy_shield().redact_text(&snap.last_reply);
                            self.push_chat(ChatRole::Assistant, &safe_reply);
                            if !self.tts_muted {
                                if let Err(err) = self.tts.speak(&safe_reply) {
                                    self.diagnostics.emit(
                                        DiagLevel::Warn,
                                        "pony-vesper-ui",
                                        &format!("TTS speak failed: {err}"),
                                    );
                                }
                            }
                        }
                        self.sync_tray_and_overlay(&snap);
                        Ok(self.build_view_model(snap, now_utc_secs))
                    }
                    Err(e) => {
                        self.sync_best_effort(now_utc_secs);
                        Err(UiError::Core(e))
                    }
                }
            }
            VoiceAction::WakeOnly | VoiceAction::Ignored | VoiceAction::PreviewOnly(_) => {
                self.refresh(now_utc_secs)
            }
        }
    }

    fn sync_annotations_to_ink(&self, anns: &[GuideAnnotation]) {
        if anns.is_empty() || self.engine.is_interrupted() {
            if let Err(err) = self.ink_overlay.clear() {
                self.diagnostics.emit(
                    DiagLevel::Warn,
                    "pony-vesper-ui",
                    &format!("ink_overlay.clear failed: {err}"),
                );
            }
            return;
        }
        let cmds: Vec<InkCommand> = anns
            .iter()
            .map(|a| {
                let kind = match a.kind {
                    AnnotationKind::HighlightBox => InkShapeKind::HighlightRect,
                    AnnotationKind::Circle => InkShapeKind::Circle,
                    AnnotationKind::Arrow => InkShapeKind::Arrow,
                    AnnotationKind::Label => InkShapeKind::HighlightRect,
                };
                let color_rgb = if a.color_hex != 0 {
                    a.color_hex
                } else {
                    // Default dark desktop assumption when pixel sample is unavailable; adaptive contrast picks white.
                    adaptive_contrast_rgb(24, 24, 28)
                };
                InkCommand {
                    kind,
                    x: a.x,
                    y: a.y,
                    width: a.width,
                    height: a.height,
                    color_rgb,
                    label: self.redact_text(&a.label),
                }
            })
            .collect();
        if let Err(err) = self.ink_overlay.set_shapes(&cmds) {
            self.diagnostics.emit(
                DiagLevel::Warn,
                "pony-vesper-ui",
                &format!("ink_overlay.set_shapes failed: {err}"),
            );
        }
    }

    fn sync_overlay_canvas_to_ink(&self) {
        let anns = self.overlay_canvas.annotations();
        if anns.is_empty() {
            let _ = self.ink_overlay.clear();
            return;
        }
        let cmds: Vec<InkCommand> = anns
            .iter()
            .map(|a| InkCommand {
                kind: match a.kind {
                    AnnotationKind::HighlightBox | AnnotationKind::Label => {
                        InkShapeKind::HighlightRect
                    }
                    AnnotationKind::Circle => InkShapeKind::Circle,
                    AnnotationKind::Arrow => InkShapeKind::Arrow,
                },
                x: a.rect.x,
                y: a.rect.y,
                width: a.rect.width,
                height: a.rect.height,
                color_rgb: a.color_rgb,
                label: a.label_redacted.clone(),
            })
            .collect();
        let _ = self.ink_overlay.set_shapes(&cmds);
    }

    /// Polls OS global hotkeys (`Alt+Space`, `Ctrl+Alt+B`, `Ctrl+Alt+M`, `Esc×2`) and
    /// system tray context-menu actions. Returns `Some(TrayMenuAction::Quit)` when the
    /// user selected Quit from the tray menu.
    pub fn poll_platform_events(&mut self, now_utc_secs: u64) -> Option<TrayMenuAction> {
        let platform = self.engine.platform_driver();
        while let Some(hk) = platform.poll_global_hotkey() {
            match hk {
                GlobalHotkeyEvent::ToggleHud => {
                    let _ = self.handle_command(HudCommand::ToggleVisibility, now_utc_secs);
                }
                GlobalHotkeyEvent::VoiceCapture => match self.settings.mic_mode {
                    MicMode::WakeWord => {
                        let _ = self.handle_command(HudCommand::ToggleMute, now_utc_secs);
                    }
                    MicMode::ToggleTap => {
                        if self.voice.state() == VoiceState::Muted {
                            self.step_status = "Mic is muted (unmute first)".to_string();
                        } else if self.voice.is_active_listening() {
                            self.voice.force_sleep();
                            self.heard_line_redacted.clear();
                            self.step_status = "Mic idle (tap to talk)".to_string();
                        } else if self.voice.force_wake(now_utc_secs) {
                            self.tts.stop();
                            self.step_status = "Listening (tap to stop)".to_string();
                        }
                    }
                    MicMode::HoldToTalk => {
                        if self.voice.force_wake(now_utc_secs) {
                            self.tts.stop();
                            self.step_status = "Push-to-talk active...".to_string();
                        } else {
                            self.step_status = "Mic is muted (unmute first)".to_string();
                        }
                    }
                },
                GlobalHotkeyEvent::EmergencyAbort => {
                    let _ = self.handle_command(HudCommand::GlobalInterrupt, now_utc_secs);
                }
            }
        }
        while let Some(act) = self.tray.poll_menu_action() {
            match act {
                TrayMenuAction::ToggleHud => {
                    let _ = self.handle_command(HudCommand::ToggleVisibility, now_utc_secs);
                }
                TrayMenuAction::ToggleMute => {
                    let _ = self.handle_command(HudCommand::ToggleMute, now_utc_secs);
                }
                TrayMenuAction::OpenSettings => {
                    self.hud_visible = true;
                    let _ = self.overlay_window.restore_after_capture();
                    let _ = self.handle_command(HudCommand::OpenSettings, now_utc_secs);
                }
                TrayMenuAction::EmergencyStop => {
                    let _ = self.handle_command(HudCommand::GlobalInterrupt, now_utc_secs);
                }
                TrayMenuAction::Quit => return Some(TrayMenuAction::Quit),
            }
        }
        None
    }

    /// Applies a `WatchEye` poll outcome computed off the UI thread.
    pub fn apply_watch_outcome(&mut self, outcome: pony_vesper_core::WatchPollOutcome) {
        match outcome {
            pony_vesper_core::WatchPollOutcome::Triggered {
                notification_redacted,
            } => {
                self.step_status = notification_redacted.clone();
                self.push_chat(ChatRole::Assistant, &notification_redacted);
                self.pending_watch_tts = Some(notification_redacted);
            }
            pony_vesper_core::WatchPollOutcome::TimedOut => {
                self.step_status = "Watch timed out".to_string();
                self.push_chat(ChatRole::System, "Watch timed out.");
            }
            pony_vesper_core::WatchPollOutcome::PausedPrivacy => {
                self.step_status = "Watch paused (sensitive window)".to_string();
            }
            pony_vesper_core::WatchPollOutcome::Idle
            | pony_vesper_core::WatchPollOutcome::Watching { .. } => {}
        }
    }

    pub fn handle_command(
        &mut self,
        cmd: HudCommand,
        now_utc_secs: u64,
    ) -> Result<HudViewModel, UiError> {
        match cmd {
            HudCommand::SubmitText(text) => {
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    return Err(UiError::EmptyInput);
                }
                if let Some(res) = self.try_handle_local_voice_or_meta(trimmed, now_utc_secs) {
                    return res;
                }
                self.last_error_active = false;
                self.push_chat(ChatRole::User, trimmed);
                match self.engine.handle_final_command(
                    trimmed,
                    TriggerSource::TextUi,
                    now_utc_secs,
                    DEFAULT_HUD_ESTIMATED_COST_MICROS,
                ) {
                    Ok(snap) => {
                        if !snap.last_reply.is_empty() {
                            self.push_chat(ChatRole::Assistant, &snap.last_reply);
                        }
                        self.sync_tray_and_overlay(&snap);
                        Ok(self.build_view_model(snap, now_utc_secs))
                    }
                    Err(e) => {
                        self.sync_best_effort(now_utc_secs);
                        Err(UiError::Core(e))
                    }
                }
            }
            HudCommand::ApproveConfirmation { token_id } => {
                let snap = self.engine.snapshot(now_utc_secs)?;
                match snap.pending_confirmation {
                    None => {
                        self.sync_tray_and_overlay(&snap);
                        return Err(UiError::NoPendingConfirmation);
                    }
                    Some(ref tok) if tok.token_id != token_id => {
                        return Err(UiError::ConfirmationTokenMismatch);
                    }
                    Some(_) => {}
                }
                // `pony-vesper-ui` is the ONLY layer allowed to issue `ApprovalChannel::OutOfBandUiClick`.
                match self.engine.approve_pending_confirmation(
                    &token_id,
                    ApprovalChannel::OutOfBandUiClick,
                    now_utc_secs,
                ) {
                    Ok(updated) => {
                        self.last_error_active = false;
                        self.push_chat(ChatRole::System, "High-risk action approved.");
                        self.sync_tray_and_overlay(&updated);
                        Ok(self.build_view_model(updated, now_utc_secs))
                    }
                    Err(e) => {
                        self.sync_best_effort(now_utc_secs);
                        Err(UiError::Core(e))
                    }
                }
            }
            HudCommand::RejectConfirmation => {
                match self.engine.reject_pending_confirmation(now_utc_secs) {
                    Ok(updated) => {
                        self.last_error_active = false;
                        self.push_chat(ChatRole::System, "High-risk action rejected.");
                        self.sync_tray_and_overlay(&updated);
                        Ok(self.build_view_model(updated, now_utc_secs))
                    }
                    Err(e) => {
                        self.sync_best_effort(now_utc_secs);
                        Err(UiError::Core(e))
                    }
                }
            }
            HudCommand::GlobalInterrupt => {
                self.run_epoch.fetch_add(1, Ordering::AcqRel);
                self.engine.global_kill_switch();
                self.thinking_harder = false;
                self.last_error_active = false;
                self.guide_session.clear();
                self.tts.stop();
                self.overlay_canvas.clear();
                self.demo_annotations.clear();
                self.heard_line_redacted.clear();
                self.mic_rms_percent = 0;
                self.pending_watch_tts = None;
                let _ = self.ink_overlay.clear();
                self.step_status = "Stopped".to_string();
                self.push_chat(ChatRole::System, "Interrupted.");
                self.refresh(now_utc_secs)
            }
            HudCommand::ToggleMute => {
                if self.voice.state() == VoiceState::Muted {
                    self.voice.unmute();
                } else {
                    self.voice.mute();
                    self.heard_line_redacted.clear();
                    self.mic_rms_percent = 0;
                }
                self.refresh(now_utc_secs)
            }
            HudCommand::ClearHistory => {
                self.run_epoch.fetch_add(1, Ordering::AcqRel);
                self.last_error_active = false;
                self.chat_history.clear();
                self.heard_line_redacted.clear();
                self.refresh(now_utc_secs)
            }
            HudCommand::OpenSettings => {
                self.settings_open = true;
                self.active_settings_tab = SettingsTab::ModelAndKeys;
                self.panel_mode = HudPanelMode::Settings;
                self.refresh(now_utc_secs)
            }
            HudCommand::CloseSettings => {
                self.settings_open = false;
                self.panel_mode = HudPanelMode::ExpandedDrawer;
                self.refresh(now_utc_secs)
            }
            HudCommand::ToggleExpand => {
                self.settings_open = false;
                self.panel_mode = match self.panel_mode {
                    HudPanelMode::CollapsedPill => HudPanelMode::ExpandedDrawer,
                    HudPanelMode::ExpandedDrawer
                    | HudPanelMode::Settings
                    | HudPanelMode::Onboarding => HudPanelMode::CollapsedPill,
                };
                self.refresh(now_utc_secs)
            }
            HudCommand::ToggleVisibility => {
                self.hud_visible = !self.hud_visible;
                if self.hud_visible {
                    let _ = self.overlay_window.restore_after_capture();
                } else {
                    let _ = self.overlay_window.hide_for_capture();
                }
                self.refresh(now_utc_secs)
            }
            HudCommand::CycleDockPosition => {
                self.dock_position = self.dock_position.cycle_next();
                if let Err(err) = self
                    .overlay_window
                    .set_dock_position(self.dock_position.as_u8())
                {
                    let safe = self.redact_text(&err.to_string());
                    self.diagnostics.emit(
                        DiagLevel::Warn,
                        "pony-vesper-ui",
                        &format!("overlay.set_dock_position failed: {safe}"),
                    );
                }
                self.refresh(now_utc_secs)
            }
            HudCommand::PauseGoal => {
                self.engine.pause_active_goal("Paused from HUD");
                self.step_status = "Paused — click Resume to continue".to_string();
                self.refresh(now_utc_secs)
            }
            HudCommand::ResumePaused => {
                match self.engine.resume_paused_goal(now_utc_secs, |_| {}) {
                    Ok(_) => {
                        self.last_error_active = false;
                    }
                    Err(err) => {
                        self.last_error_active = true;
                        let msg = self.engine.privacy_shield().redact_text(&err.to_string());
                        self.step_status = format!("Resume failed: {msg}");
                        self.report_error("pony-vesper-core", &msg);
                    }
                }
                self.refresh(now_utc_secs)
            }
            HudCommand::SteerGoal(msg) => {
                self.engine.steer_active_goal(&msg);
                let safe_msg = self.redact_text(msg.trim());
                let preview: String = safe_msg
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(48)
                    .collect();
                self.step_status = if preview.is_empty() {
                    "Steered".to_string()
                } else {
                    format!("Steered: {preview}")
                };
                self.push_chat(ChatRole::User, &msg);
                self.refresh(now_utc_secs)
            }
            HudCommand::ClearAnnotations => {
                self.engine.clear_annotations();
                self.demo_annotations.clear();
                self.overlay_canvas.clear();
                self.guide_session.clear();
                let _ = self.ink_overlay.clear();
                self.step_status = "Drawings cleared".to_string();
                self.refresh(now_utc_secs)
            }
            HudCommand::MoveAnnotation { id, dx, dy } => {
                if self.overlay_canvas.move_by(id, dx, dy) {
                    self.sync_overlay_canvas_to_ink();
                }
                self.refresh(now_utc_secs)
            }
            HudCommand::DismissAnnotation { id } => {
                if self.overlay_canvas.dismiss(id) {
                    self.sync_overlay_canvas_to_ink();
                }
                self.refresh(now_utc_secs)
            }
            HudCommand::GuideNext => {
                if self.guide_session.advance() {
                    if let Some(step) = self.guide_session.current_step().cloned() {
                        let idx = self.guide_session.current_index().unwrap_or(0) + 1;
                        let total = self.guide_session.len();
                        self.step_status =
                            format!("Guide {idx}/{total}: {}", self.redact_text(&step.label));
                        self.sync_annotations_to_ink(&[step]);
                    }
                } else if self.guide_session.is_active() {
                    self.guide_session.clear();
                    let _ = self.ink_overlay.clear();
                    self.step_status = "Guide completed".to_string();
                }
                self.refresh(now_utc_secs)
            }
            HudCommand::GuideBack => {
                if self.guide_session.back() {
                    if let Some(step) = self.guide_session.current_step().cloned() {
                        let idx = self.guide_session.current_index().unwrap_or(0) + 1;
                        let total = self.guide_session.len();
                        self.step_status =
                            format!("Guide {idx}/{total}: {}", self.redact_text(&step.label));
                        self.sync_annotations_to_ink(&[step]);
                    }
                }
                self.refresh(now_utc_secs)
            }
            HudCommand::GuideDone => {
                self.guide_session.clear();
                let _ = self.ink_overlay.clear();
                self.step_status = "Guide completed".to_string();
                self.refresh(now_utc_secs)
            }
            HudCommand::SetPersonalMemoryEnabled(enabled) => {
                self.engine.set_personal_memory_enabled(enabled);
                self.step_status = if enabled {
                    "Personal Memory enabled (utterance-only)".to_string()
                } else {
                    "Personal Memory disabled".to_string()
                };
                self.refresh(now_utc_secs)
            }
            HudCommand::DeletePersonalMemory(id) => {
                let removed = self.engine.delete_personal_memory(id);
                self.step_status = if removed {
                    "Deleted personal memory entry".to_string()
                } else {
                    "Memory entry not found".to_string()
                };
                self.refresh(now_utc_secs)
            }
            HudCommand::UndoPersonalMemory => {
                let undone = self.engine.undo_personal_memory();
                self.step_status = if undone {
                    "Undid last personal memory change".to_string()
                } else {
                    "Nothing to undo in personal memory".to_string()
                };
                self.refresh(now_utc_secs)
            }
            HudCommand::ClearPersonalMemory => {
                self.engine.clear_personal_memory();
                self.step_status = "Cleared all personal memories".to_string();
                self.refresh(now_utc_secs)
            }
            HudCommand::SelectSettingsTab(tab) => {
                self.active_settings_tab = tab;
                self.refresh(now_utc_secs)
            }
            HudCommand::SetMascotEnabled(enabled) => {
                self.mascot_enabled = enabled;
                self.refresh(now_utc_secs)
            }
            HudCommand::CancelWatch => {
                self.engine.cancel_watch();
                self.pending_watch_tts = None;
                self.step_status = "Watch cancelled".to_string();
                self.refresh(now_utc_secs)
            }
            HudCommand::ReleasePushToTalk => {
                if self.settings.mic_mode == MicMode::HoldToTalk && self.voice.is_active_listening()
                {
                    self.voice.force_sleep();
                    self.heard_line_redacted.clear();
                    self.step_status = "Push-to-talk released".to_string();
                }
                self.refresh(now_utc_secs)
            }
            HudCommand::ReloadShortcuts(markdown) => {
                match self.engine.load_shortcuts_markdown(&markdown) {
                    Ok(count) => {
                        self.step_status = format!("Reloaded {count} shortcut(s)");
                        self.push_chat(
                            ChatRole::System,
                            &format!("Hot-reloaded {count} voice shortcut(s)."),
                        );
                    }
                    Err(err) => {
                        let safe = self.redact_text(&err.to_string());
                        self.step_status = format!("Shortcut reload failed: {safe}");
                        self.report_error("pony-vesper-ui", &safe);
                    }
                }
                self.refresh(now_utc_secs)
            }
            HudCommand::OpenOnboarding => {
                self.settings_open = false;
                self.onboarding_step = OnboardingStep::Welcome;
                self.panel_mode = HudPanelMode::Onboarding;
                self.refresh(now_utc_secs)
            }
            HudCommand::NextOnboardingStep => {
                if let Some(next) = self.onboarding_step.next() {
                    self.onboarding_step = next;
                } else {
                    self.onboarding_completed = true;
                    self.panel_mode = HudPanelMode::ExpandedDrawer;
                }
                self.refresh(now_utc_secs)
            }
            HudCommand::FinishOnboarding => {
                self.onboarding_completed = true;
                self.panel_mode = HudPanelMode::CollapsedPill;
                self.refresh(now_utc_secs)
            }
            HudCommand::RunDemoTask => {
                let demo_ann = GuideAnnotation {
                    kind: AnnotationKind::HighlightBox,
                    x: 120,
                    y: 120,
                    width: 280,
                    height: 90,
                    label: "Demo Guide Highlight ($0 local)".into(),
                    color_hex: 0x3b82f6,
                };
                self.demo_annotations = vec![demo_ann.clone()];
                self.sync_annotations_to_ink(&self.demo_annotations);
                self.step_status = "Demo complete ($0 local — InkOverlay active)".to_string();
                self.push_chat(
                    ChatRole::Assistant,
                    "Demo ready! Try saying 'scroll down', 'undo', or press Alt+Space to toggle the floating capsule.",
                );
                self.onboarding_completed = true;
                self.panel_mode = HudPanelMode::ExpandedDrawer;
                self.refresh(now_utc_secs)
            }
            HudCommand::ApplySettings { draft, new_api_key } => {
                let mut current_cfg = self.engine.provider_config()?;
                let next_kind = infer_provider_kind(&draft.endpoint_url);
                let clear_key_on_switch = endpoint_origin_key(draft.endpoint_url.trim())
                    != endpoint_origin_key(current_cfg.endpoint_url.trim());
                let next_api_key = match new_api_key {
                    Some(candidate) => {
                        let trimmed = candidate.expose().trim().to_string();
                        if trimmed.is_empty() {
                            if clear_key_on_switch {
                                Redacted::new(String::new())
                            } else {
                                current_cfg.api_key.clone()
                            }
                        } else {
                            Redacted::new(trimmed)
                        }
                    }
                    None => {
                        if clear_key_on_switch {
                            Redacted::new(String::new())
                        } else {
                            current_cfg.api_key.clone()
                        }
                    }
                };
                let key_len = next_api_key.expose().len();
                let validated_vm = SettingsViewModel::from_masked(draft.clone(), key_len)?;

                current_cfg.kind = next_kind;
                current_cfg.endpoint_url = draft.endpoint_url.trim().to_string();
                current_cfg.model = draft.model.trim().to_string();
                current_cfg.zero_data_retention = draft.zero_data_retention;
                current_cfg.api_key = next_api_key;

                self.engine.update_provider_config(current_cfg)?;
                self.engine.update_daily_budget(draft.daily_budget_micros);
                self.voice
                    .update_config(draft.wake_word.trim().to_string(), draft.sleep_timeout_secs);
                self.settings = validated_vm;
                self.settings_open = false;
                self.panel_mode = HudPanelMode::ExpandedDrawer;

                if let Some(ref cb) = self.on_settings_saved {
                    cb(&draft);
                }

                self.push_chat(ChatRole::System, "Settings saved.");
                self.refresh(now_utc_secs)
            }
        }
    }

    fn sync_best_effort(&self, now_utc_secs: u64) {
        if let Ok(snap) = self.engine.snapshot(now_utc_secs) {
            self.sync_tray_and_overlay(&snap);
        } else if let Err(err) = self.overlay_window.set_click_through(!self.settings_open) {
            let safe = self.redact_text(&err.to_string());
            self.diagnostics.emit(
                DiagLevel::Warn,
                "pony-vesper-ui",
                &format!("fallback click_through restore failed: {safe}"),
            );
        }
    }

    fn sync_tray_and_overlay(&self, snap: &HudSnapshot) {
        let tray_status = match snap.state {
            AgentState::Idle | AgentState::Done | AgentState::Interrupted => TrayStatus::Idle,
            AgentState::Listening => TrayStatus::Listening,
            AgentState::Planning { .. }
            | AgentState::Executing { .. }
            | AgentState::Confirming { .. } => TrayStatus::Working,
            AgentState::Paused | AgentState::Failed { .. } => TrayStatus::Paused,
        };
        if let Err(err) = self.tray.set_status(tray_status) {
            self.diagnostics.emit(
                DiagLevel::Warn,
                "pony-vesper-ui",
                &format!("tray.set_status failed: {err}"),
            );
        }

        // When a confirmation card or settings panel is open, disable click-through
        // so the human can click Approve/Reject out-of-band; otherwise restore click-through.
        let interactive = snap.pending_confirmation.is_some() || self.settings_open;
        if let Err(err) = self.overlay_window.set_click_through(!interactive) {
            self.diagnostics.emit(
                DiagLevel::Warn,
                "pony-vesper-ui",
                &format!("overlay.set_click_through({}) failed: {err}", !interactive),
            );
        }
    }

    fn build_view_model(&self, snap: HudSnapshot, now_utc_secs: u64) -> HudViewModel {
        let privacy = self.engine.privacy_shield();

        let state_label = match snap.state {
            AgentState::Idle => "Idle",
            AgentState::Listening => "Listening",
            AgentState::Planning { .. } => "Planning",
            AgentState::Confirming { .. } => "Awaiting Confirmation",
            AgentState::Executing { .. } => "Executing",
            AgentState::Paused => "Paused",
            AgentState::Done => "Done",
            AgentState::Interrupted => "Interrupted",
            AgentState::Failed { .. } => "Failed",
        };

        let partial_preview_redacted = snap
            .partial_preview
            .map(|p| privacy.redact_text(&p.matched_intent));

        let last_reply_redacted = privacy.redact_text(&snap.last_reply);

        let pending_confirmation = snap.pending_confirmation.map(|tok| {
            let remaining = tok.expires_at_secs.saturating_sub(now_utc_secs);
            ConfirmationCardModel {
                token_id: tok.token_id,
                summary_redacted: privacy.redact_text(&tok.summary),
                expires_in_secs: remaining,
                total_ttl_secs: pony_vesper_safety::MAX_CONFIRMATION_TTL_SECS,
                is_expired: now_utc_secs >= tok.expires_at_secs,
            }
        });

        let bar_tone = if matches!(snap.state, AgentState::Failed { .. }) || self.last_error_active
        {
            HudBarTone::Red
        } else if pending_confirmation.is_some()
            || matches!(
                snap.state,
                AgentState::Confirming { .. } | AgentState::Paused
            )
        {
            HudBarTone::Amber
        } else {
            HudBarTone::Neutral
        };

        let has_pending_confirmation = pending_confirmation.is_some();
        let is_running_goal = self.engine.is_running_goal();
        HudViewModel {
            state_label,
            bar_tone,
            voice_muted: self.voice.state() == VoiceState::Muted,
            tts_muted: self.tts_muted,
            reasoning_effort_label: match self.engine.reasoning_effort() {
                ReasoningEffort::Low => "Low",
                ReasoningEffort::Normal => "Normal",
                ReasoningEffort::High => "High",
            },
            voice_status_redacted: self.voice_status_redacted.clone(),
            settings_open: self.settings_open,
            partial_preview_redacted,
            last_reply_redacted,
            chat_history: self.chat_history.clone(),
            settings: self.settings.clone(),
            cost_display: format!(
                "{} / {}",
                format_microdollars(snap.cost.spent_micros),
                format_microdollars(snap.cost.daily_limit_micros)
            ),
            cost_ratio_pct: {
                let limit = u128::from(snap.cost.daily_limit_micros.max(1));
                let spent = u128::from(snap.cost.spent_micros);
                ((spent.saturating_mul(100)) / limit).min(100) as u8
            },
            undo_depth: snap.undo_depth,
            pending_confirmation,
            step_status: self.step_status.clone(),
            has_paused_goal: self.engine.has_paused_goal(),
            is_running_goal,
            thinking_harder: self.thinking_harder,
            active_annotations: {
                let mut anns = self.engine.active_annotations();
                anns.extend(self.demo_annotations.iter().cloned());
                anns
            },
            panel_mode: self.panel_mode,
            dock_position: self.dock_position,
            onboarding_step: self.onboarding_step,
            onboarding_completed: self.onboarding_completed,
            hud_visible: self.hud_visible,
            mic_rms_percent: self.mic_rms_percent,
            heard_line_redacted: self.heard_line_redacted.clone(),
            is_watching: self.engine.watch_status(now_utc_secs).is_some(),
            watch_badge: self.engine.watch_status(now_utc_secs),
            guide_step_index: self.guide_session.current_index(),
            guide_step_total: self.guide_session.len(),
            saved_skill_count: self.engine.saved_skills().len(),
            pending_skill_suggestion_redacted: self.engine.pending_skill_suggestion().map(|s| {
                self.redact_text(&format!(
                    "Save '{}' as a $0 Skill? (repeated {}x)",
                    s.suggested_name, s.repeat_count
                ))
            }),
            personal_memory_enabled: self.engine.is_personal_memory_enabled(),
            personal_memory_entries: self
                .engine
                .personal_memory_entries()
                .into_iter()
                .map(|e| (e.id, e.text_redacted))
                .collect(),
            active_settings_tab: self.active_settings_tab,
            cost_by_provider_90d: self
                .engine
                .cost_history_summary(now_utc_secs)
                .map(|h| {
                    h.by_provider
                        .into_iter()
                        .map(|p| (p.provider, p.spent_micros, p.request_count))
                        .collect()
                })
                .unwrap_or_default(),
            mascot_enabled: self.mascot_enabled,
            mascot_mood: MascotMood::derive(
                &snap.state,
                self.voice.state(),
                has_pending_confirmation,
                is_running_goal,
            ),
            overlay_animation_frame_count: self
                .overlay_canvas
                .active_frame_animation()
                .map_or(0, OverlayFrameAnimation::frame_count),
        }
    }
}

fn infer_provider_kind(endpoint_url: &str) -> LlmProviderKind {
    let trimmed = endpoint_url.trim();
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return LlmProviderKind::CustomOpenAiCompatible;
    };
    let Some((authority, _path)) = rest.split_once('/') else {
        return LlmProviderKind::CustomOpenAiCompatible;
    };
    if authority.contains('@') {
        return LlmProviderKind::CustomOpenAiCompatible;
    }
    let auth_lower = authority.to_ascii_lowercase();
    let host = match auth_lower.split_once(':') {
        Some((h, "443")) => h,
        Some(_) => return LlmProviderKind::CustomOpenAiCompatible,
        None => auth_lower.as_str(),
    };
    match host {
        "api.anthropic.com" => LlmProviderKind::Anthropic,
        "api.openai.com" => LlmProviderKind::OpenAi,
        "openrouter.ai" => LlmProviderKind::OpenRouter,
        _ => LlmProviderKind::CustomOpenAiCompatible,
    }
}

fn build_initial_settings_view(engine: &AgentEngine, voice: &VoiceController) -> SettingsViewModel {
    let voice_cfg = voice.config();
    let daily_budget_micros = engine.daily_limit_micros();
    match engine.provider_config() {
        Ok(cfg) => {
            let key_len = cfg.api_key.expose().trim().len();
            let draft = SettingsDraft {
                endpoint_url: cfg.endpoint_url.clone(),
                model: cfg.model.clone(),
                zero_data_retention: cfg.zero_data_retention,
                daily_budget_micros,
                wake_word: voice_cfg.wake_word.clone(),
                sleep_timeout_secs: voice_cfg.sleep_timeout_secs,
                mic_mode: MicMode::WakeWord,
                vad_end_grace_ms: DEFAULT_VAD_END_GRACE_MS,
            };
            SettingsViewModel::from_masked(draft, key_len).unwrap_or_else(|_| SettingsViewModel {
                endpoint_url: cfg.endpoint_url,
                model: cfg.model,
                zero_data_retention: cfg.zero_data_retention,
                daily_budget_micros,
                wake_word: voice_cfg.wake_word.clone(),
                sleep_timeout_secs: voice_cfg.sleep_timeout_secs,
                mic_mode: MicMode::WakeWord,
                vad_end_grace_ms: DEFAULT_VAD_END_GRACE_MS,
                api_key_masked: if key_len == 0 {
                    "(not configured)".into()
                } else {
                    format!("configured ({key_len} chars, redacted)")
                },
            })
        }
        Err(_) => SettingsViewModel {
            endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
            model: "anthropic/claude-sonnet-4".into(),
            zero_data_retention: true,
            daily_budget_micros,
            wake_word: voice_cfg.wake_word.clone(),
            sleep_timeout_secs: voice_cfg.sleep_timeout_secs,
            mic_mode: MicMode::WakeWord,
            vad_end_grace_ms: DEFAULT_VAD_END_GRACE_MS,
            api_key_masked: "(not configured)".into(),
        },
    }
}

/// Formats integer microdollars (`1_000_000 = $1.00`) without floating-point drift.
pub fn format_microdollars(micros: u64) -> String {
    let dollars = micros / 1_000_000;
    let rem_ten_thousandths = (micros % 1_000_000) / 100;
    format!("${dollars}.{rem_ten_thousandths:04}")
}

fn endpoint_origin_key(url: &str) -> String {
    let trimmed = url.trim();
    let (scheme, default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", "443", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", "80", r)
    } else {
        return trimmed.to_ascii_lowercase();
    };
    let authority = rest.split('/').next().unwrap_or("").to_ascii_lowercase();
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        if let Some((h, tail)) = after_open.split_once(']') {
            let p = tail.strip_prefix(':').unwrap_or(default_port);
            (format!("[{h}]"), p)
        } else {
            (authority.clone(), default_port)
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), p)
    } else {
        (authority, default_port)
    };
    format!("{scheme}://{host}:{port}")
}
