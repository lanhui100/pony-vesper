//! Pure-`std` HUD ViewModel & Controller bridging `AgentEngine`, `VoiceController`,
//! `OverlayWindowExt`, and `TrayAdapter`.

use std::fmt;
use std::sync::Arc;

use pony_vesper_core::{AgentEngine, AgentState, CoreError, HudSnapshot};
use pony_vesper_platform::{OverlayWindowExt, PlatformError, TrayAdapter, TrayStatus};
use pony_vesper_safety::{
    ApprovalChannel, DiagLevel, DiagnosticsSink, NoopDiagnosticsSink, TriggerSource,
};
use pony_vesper_voice::{TtsEngine, VoiceAction, VoiceController, VoiceState};

use crate::overlay::OverlayCanvasModel;

const DEFAULT_HUD_ESTIMATED_COST_MICROS: u64 = 50_000;

#[derive(Debug)]
pub enum UiError {
    Core(CoreError),
    Platform(PlatformError),
    EmptyInput,
    NoPendingConfirmation,
    ConfirmationTokenMismatch,
}

impl fmt::Display for UiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(e) => write!(f, "core engine error: {e}"),
            Self::Platform(e) => write!(f, "platform error: {e}"),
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
    pub settings_open: bool,
    pub partial_preview_redacted: Option<String>,
    pub last_reply_redacted: String,
    pub cost_display: String,
    pub undo_depth: usize,
    pub pending_confirmation: Option<ConfirmationCardModel>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HudCommand {
    SubmitText(String),
    ApproveConfirmation { token_id: String },
    RejectConfirmation,
    GlobalInterrupt,
    ToggleMute,
    OpenSettings,
    CloseSettings,
}

pub struct UiController {
    engine: Arc<AgentEngine>,
    voice: VoiceController,
    tts: Arc<dyn TtsEngine>,
    overlay_window: Arc<dyn OverlayWindowExt>,
    tray: Arc<dyn TrayAdapter>,
    overlay_canvas: OverlayCanvasModel,
    settings_open: bool,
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

        Ok(Self {
            engine,
            voice,
            tts,
            overlay_window,
            tray,
            overlay_canvas: OverlayCanvasModel::new(),
            settings_open: false,
            diagnostics: Arc::new(NoopDiagnosticsSink),
        })
    }

    pub fn with_diagnostics(mut self, diagnostics: Arc<dyn DiagnosticsSink>) -> Self {
        self.diagnostics = diagnostics;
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

    /// Feeds a finalized voice transcript through `VoiceController` -> `AgentEngine`.
    pub fn on_voice_final(
        &mut self,
        raw_final: &str,
        now_utc_secs: u64,
    ) -> Result<HudViewModel, UiError> {
        match self.voice.on_final_transcript(raw_final, now_utc_secs) {
            VoiceAction::DispatchCommand { command, source } => {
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
                match self.engine.handle_final_command(
                    trimmed,
                    TriggerSource::TextUi,
                    now_utc_secs,
                    DEFAULT_HUD_ESTIMATED_COST_MICROS,
                ) {
                    Ok(snap) => {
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
            HudCommand::OpenSettings => {
                self.settings_open = true;
                self.refresh(now_utc_secs)
            }
            HudCommand::CloseSettings => {
                self.settings_open = false;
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
            settings_open: self.settings_open,
            partial_preview_redacted,
            last_reply_redacted,
            cost_display: format!(
                "{} / {}",
                format_microdollars(snap.cost.spent_micros),
                format_microdollars(snap.cost.daily_limit_micros)
            ),
            undo_depth: snap.undo_depth,
            pending_confirmation,
        }
    }
}

/// Formats integer microdollars (`1_000_000 = $1.00`) without floating-point drift.
pub fn format_microdollars(micros: u64) -> String {
    let dollars = micros / 1_000_000;
    let rem_ten_thousandths = (micros % 1_000_000) / 100;
    format!("${dollars}.{rem_ten_thousandths:04}")
}
