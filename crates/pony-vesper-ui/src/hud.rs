//! Pure-`std` HUD ViewModel & Controller bridging `AgentEngine`, `VoiceController`,
//! `OverlayWindowExt`, and `TrayAdapter`.

use std::fmt;
use std::sync::Arc;

use pony_vesper_core::{
    AgentEngine, AgentProgressEvent, AgentState, CoreError, GuideAnnotation, HudSnapshot,
    LlmProviderKind,
};
use pony_vesper_platform::{OverlayWindowExt, PlatformError, TrayAdapter, TrayStatus};
use pony_vesper_safety::{
    ApprovalChannel, DiagLevel, DiagnosticsSink, NoopDiagnosticsSink, Redacted, TriggerSource,
};
use pony_vesper_voice::{TtsEngine, VoiceAction, VoiceController, VoiceState};

use crate::overlay::OverlayCanvasModel;
use crate::settings::{SettingsDraft, SettingsError, SettingsViewModel};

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmationCardModel {
    pub token_id: String,
    pub summary_redacted: String,
    pub expires_in_secs: u64,
    pub is_expired: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HudViewModel {
    pub state_label: &'static str,
    pub voice_muted: bool,
    pub voice_status_redacted: String,
    pub settings_open: bool,
    pub partial_preview_redacted: Option<String>,
    pub last_reply_redacted: String,
    pub chat_history: Vec<ChatEntry>,
    pub settings: SettingsViewModel,
    pub cost_display: String,
    pub undo_depth: usize,
    pub pending_confirmation: Option<ConfirmationCardModel>,
    pub step_status: String,
    pub has_paused_goal: bool,
    pub active_annotations: Vec<GuideAnnotation>,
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
    SteerGoal(String),
    ClearAnnotations,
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
    tray: Arc<dyn TrayAdapter>,
    overlay_canvas: OverlayCanvasModel,
    voice_status_redacted: String,
    step_status: String,
    settings_open: bool,
    settings: SettingsViewModel,
    chat_history: Vec<ChatEntry>,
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
            tray,
            overlay_canvas: OverlayCanvasModel::new(),
            voice_status_redacted: "Voice Idle".into(),
            step_status: String::new(),
            settings_open: false,
            settings,
            chat_history: Vec::new(),
            on_settings_saved: None,
            diagnostics: Arc::new(NoopDiagnosticsSink),
        })
    }

    pub fn with_diagnostics(mut self, diagnostics: Arc<dyn DiagnosticsSink>) -> Self {
        self.diagnostics = diagnostics;
        self
    }

    pub fn with_settings_callback(mut self, cb: SettingsSavedCallback) -> Self {
        self.on_settings_saved = Some(cb);
        self
    }

    pub fn overlay_canvas(&self) -> &OverlayCanvasModel {
        &self.overlay_canvas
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
        self.voice.tick_idle(now_utc_secs);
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
    pub fn prepare_voice_final(
        &mut self,
        raw_final: &str,
        now_utc_secs: u64,
    ) -> Option<(String, TriggerSource)> {
        match self.voice.on_final_transcript(raw_final, now_utc_secs) {
            VoiceAction::DispatchCommand { command, source } => {
                self.push_chat(ChatRole::User, &command);
                self.step_status = "Planning...".to_string();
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
        self.step_status = "Planning...".to_string();
        Ok((trimmed.to_string(), TriggerSource::TextUi))
    }

    /// Updates live HUD step status and chat from background `AgentProgressEvent` notifications.
    pub fn apply_multistep_progress(&mut self, event: &AgentProgressEvent) {
        match event {
            AgentProgressEvent::StepStarted {
                step,
                max_steps,
                window_title,
            } => {
                self.step_status = if window_title.is_empty() {
                    format!("Step {step}/{max_steps}: observing screen...")
                } else {
                    format!("Step {step}/{max_steps}: {window_title}")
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
            }
            AgentProgressEvent::Paused { reason, step } => {
                self.step_status = format!("Paused at step {step}: {reason}");
            }
            AgentProgressEvent::NeedsConfirmation(_) => {
                self.step_status = "Waiting for confirmation...".to_string();
            }
            AgentProgressEvent::Completed { steps_executed, .. } => {
                self.step_status = if *steps_executed > 0 {
                    format!("Done ({steps_executed} action(s))")
                } else {
                    String::new()
                };
            }
            AgentProgressEvent::Failed { reason } => {
                self.step_status = format!("Failed: {reason}");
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
    pub fn finish_multistep_result(
        &mut self,
        result: Result<HudSnapshot, CoreError>,
        speak_reply: bool,
        now_utc_secs: u64,
    ) -> Option<String> {
        match result {
            Ok(snap) => {
                let to_speak = if speak_reply && !snap.last_reply.is_empty() {
                    Some(self.engine.privacy_shield().redact_text(&snap.last_reply))
                } else {
                    None
                };
                self.sync_tray_and_overlay(&snap);
                to_speak
            }
            Err(err) => {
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
                            if let Err(err) = self.tts.speak(&safe_reply) {
                                self.diagnostics.emit(
                                    DiagLevel::Warn,
                                    "pony-vesper-ui",
                                    &format!("TTS speak failed: {err}"),
                                );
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
                self.engine.global_kill_switch();
                self.tts.stop();
                self.overlay_canvas.clear();
                self.push_chat(ChatRole::System, "Interrupted.");
                self.refresh(now_utc_secs)
            }
            HudCommand::ToggleMute => {
                if self.voice.state() == VoiceState::Muted {
                    self.voice.unmute();
                } else {
                    self.voice.mute();
                }
                self.refresh(now_utc_secs)
            }
            HudCommand::ClearHistory => {
                self.chat_history.clear();
                self.refresh(now_utc_secs)
            }
            HudCommand::OpenSettings => {
                self.settings_open = true;
                self.refresh(now_utc_secs)
            }
            HudCommand::CloseSettings => {
                self.settings_open = false;
                self.refresh(now_utc_secs)
            }
            HudCommand::ResumePaused => {
                if let Err(err) = self.engine.resume_paused_goal(now_utc_secs, |_| {}) {
                    let msg = self.engine.privacy_shield().redact_text(&err.to_string());
                    self.step_status = format!("Resume failed: {msg}");
                    self.report_error("pony-vesper-core", &msg);
                }
                self.refresh(now_utc_secs)
            }
            HudCommand::SteerGoal(msg) => {
                self.engine.steer_active_goal(&msg);
                self.push_chat(ChatRole::User, &msg);
                self.refresh(now_utc_secs)
            }
            HudCommand::ClearAnnotations => {
                self.engine.clear_annotations();
                self.refresh(now_utc_secs)
            }
            HudCommand::ApplySettings { draft, new_api_key } => {
                let mut current_cfg = self.engine.provider_config()?;
                let next_api_key = match new_api_key {
                    Some(candidate) => {
                        let trimmed = candidate.expose().trim().to_string();
                        if trimmed.is_empty() {
                            current_cfg.api_key.clone()
                        } else {
                            Redacted::new(trimmed)
                        }
                    }
                    None => current_cfg.api_key.clone(),
                };
                let key_len = next_api_key.expose().len();
                let validated_vm = SettingsViewModel::from_masked(draft.clone(), key_len)?;

                current_cfg.kind = infer_provider_kind(&draft.endpoint_url);
                current_cfg.endpoint_url = draft.endpoint_url.clone();
                current_cfg.model = draft.model.clone();
                current_cfg.zero_data_retention = draft.zero_data_retention;
                current_cfg.api_key = next_api_key;

                self.engine.update_provider_config(current_cfg)?;
                self.engine.update_daily_budget(draft.daily_budget_micros);
                self.voice
                    .update_config(draft.wake_word.trim().to_string(), draft.sleep_timeout_secs);
                self.settings = validated_vm;
                self.settings_open = false;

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
            self.diagnostics.emit(
                DiagLevel::Warn,
                "pony-vesper-ui",
                &format!("fallback click_through restore failed: {err}"),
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
                is_expired: now_utc_secs >= tok.expires_at_secs,
            }
        });

        HudViewModel {
            state_label,
            voice_muted: self.voice.state() == VoiceState::Muted,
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
            undo_depth: snap.undo_depth,
            pending_confirmation,
            step_status: self.step_status.clone(),
            has_paused_goal: self.engine.has_paused_goal(),
            active_annotations: self.engine.active_annotations(),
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
            };
            SettingsViewModel::from_masked(draft, key_len).unwrap_or_else(|_| SettingsViewModel {
                endpoint_url: cfg.endpoint_url,
                model: cfg.model,
                zero_data_retention: cfg.zero_data_retention,
                daily_budget_micros,
                wake_word: voice_cfg.wake_word.clone(),
                sleep_timeout_secs: voice_cfg.sleep_timeout_secs,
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
