//! Wake-word state machine, partial-preview isolation, and pluggable ASR/TTS traits.

use pony_vesper_safety::{PrivacyShield, TriggerSource};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoiceError {
    AsrFailed(String),
    TtsFailed(String),
    EmptyAudio,
}

impl std::fmt::Display for VoiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AsrFailed(m) => write!(f, "ASR failed: {m}"),
            Self::TtsFailed(m) => write!(f, "TTS failed: {m}"),
            Self::EmptyAudio => write!(f, "empty audio buffer"),
        }
    }
}

impl std::error::Error for VoiceError {}

pub trait AsrEngine: Send + Sync {
    fn transcribe_partial(&self, pcm: &[i16]) -> Result<String, VoiceError>;
    fn transcribe_final(&self, pcm: &[i16]) -> Result<String, VoiceError>;
}

pub trait TtsEngine: Send + Sync {
    fn speak(&self, text: &str) -> Result<(), VoiceError>;
    fn stop(&self);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceConfig {
    /// Wake word matched on ASCII/Unicode word boundaries (case-insensitive).
    pub wake_word: String,
    /// Seconds of inactivity before returning from `ActiveListening` to `Sleeping`.
    pub sleep_timeout_secs: u64,
    /// Hard byte cap for transcript text (UTF-8 boundary safe).
    pub max_transcript_bytes: usize,
}

impl Default for VoiceConfig {
    fn default() -> Self {
        Self {
            wake_word: "vesper".into(),
            sleep_timeout_secs: 30,
            max_transcript_bytes: 4096,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoiceState {
    Sleeping,
    ActiveListening { last_activity_secs: u64 },
    Muted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoiceAction {
    /// Ignored (muted, sleeping without wake word, or empty transcript).
    Ignored,
    /// Read-only HUD preview from partial ASR; MUST NEVER execute any action.
    PreviewOnly(String),
    /// Wake word detected with no trailing command; HUD enters listening state.
    WakeOnly,
    /// Finalized command ready for `AgentEngine::handle_final_command` with `TriggerSource::VoiceFinal`.
    /// Note: Voice can NEVER approve `HighRisk` confirmation tokens.
    DispatchCommand {
        command: String,
        source: TriggerSource,
    },
}

#[derive(Debug, Clone)]
pub struct VoiceController {
    cfg: VoiceConfig,
    state: VoiceState,
}

impl VoiceController {
    pub fn new(cfg: VoiceConfig) -> Self {
        Self {
            cfg,
            state: VoiceState::Sleeping,
        }
    }

    pub fn state(&self) -> VoiceState {
        self.state
    }

    pub fn config(&self) -> &VoiceConfig {
        &self.cfg
    }

    pub fn update_config(&mut self, wake_word: String, sleep_timeout_secs: u64) {
        self.cfg.wake_word = wake_word;
        self.cfg.sleep_timeout_secs = sleep_timeout_secs;
    }

    pub fn mute(&mut self) {
        self.state = VoiceState::Muted;
    }

    pub fn unmute(&mut self) {
        if self.state == VoiceState::Muted {
            self.state = VoiceState::Sleeping;
        }
    }

    pub fn force_sleep(&mut self) {
        if self.state != VoiceState::Muted {
            self.state = VoiceState::Sleeping;
        }
    }

    /// Immediately enters `ActiveListening` when not explicitly muted, used by Push-to-Talk
    /// (`HoldToTalk`) and `ToggleTap` mic modes. Preserves `VoiceState::Muted` and returns `false`
    /// if the user has explicitly muted the microphone.
    pub fn force_wake(&mut self, now_utc_secs: u64) -> bool {
        if self.state == VoiceState::Muted {
            return false;
        }
        self.state = VoiceState::ActiveListening {
            last_activity_secs: now_utc_secs,
        };
        true
    }

    /// Returns `true` when the voice controller is currently in `ActiveListening`.
    pub fn is_active_listening(&self) -> bool {
        matches!(self.state, VoiceState::ActiveListening { .. })
    }

    /// Advances idle timeout; transitions `ActiveListening` -> `Sleeping` if expired.
    pub fn tick_idle(&mut self, now_utc_secs: u64) -> bool {
        if let VoiceState::ActiveListening { last_activity_secs } = self.state {
            if now_utc_secs.saturating_sub(last_activity_secs) >= self.cfg.sleep_timeout_secs {
                self.state = VoiceState::Sleeping;
                return true;
            }
        }
        false
    }

    /// Handles a streaming partial transcript.
    /// Security invariant: NEVER returns `DispatchCommand` and NEVER executes actions.
    pub fn on_partial_transcript(
        &mut self,
        raw_text: &str,
        now_utc_secs: u64,
        privacy: &PrivacyShield,
    ) -> VoiceAction {
        if self.state == VoiceState::Muted {
            return VoiceAction::Ignored;
        }
        self.tick_idle(now_utc_secs);

        let trimmed = raw_text.trim();
        if trimmed.is_empty() {
            return VoiceAction::Ignored;
        }
        let safe = truncate_utf8_safe(trimmed, self.cfg.max_transcript_bytes);
        let redacted = privacy.redact_text(safe);

        match self.state {
            VoiceState::ActiveListening { .. } => VoiceAction::PreviewOnly(redacted),
            VoiceState::Sleeping => {
                if extract_after_wake_word(safe, &self.cfg.wake_word).is_some() {
                    VoiceAction::PreviewOnly(redacted)
                } else {
                    VoiceAction::Ignored
                }
            }
            VoiceState::Muted => VoiceAction::Ignored,
        }
    }

    /// Handles a finalized ASR transcript.
    /// Always tags dispatched commands with `TriggerSource::VoiceFinal`.
    pub fn on_final_transcript(&mut self, raw_text: &str, now_utc_secs: u64) -> VoiceAction {
        if self.state == VoiceState::Muted {
            return VoiceAction::Ignored;
        }
        self.tick_idle(now_utc_secs);

        let trimmed = raw_text.trim();
        if trimmed.is_empty() {
            return VoiceAction::Ignored;
        }
        let safe = truncate_utf8_safe(trimmed, self.cfg.max_transcript_bytes);

        match self.state {
            VoiceState::Sleeping => {
                if let Some(remainder) = extract_after_wake_word(safe, &self.cfg.wake_word) {
                    self.state = VoiceState::ActiveListening {
                        last_activity_secs: now_utc_secs,
                    };
                    if remainder.is_empty() {
                        VoiceAction::WakeOnly
                    } else {
                        VoiceAction::DispatchCommand {
                            command: remainder.to_string(),
                            source: TriggerSource::VoiceFinal,
                        }
                    }
                } else {
                    VoiceAction::Ignored
                }
            }
            VoiceState::ActiveListening { .. } => {
                self.state = VoiceState::ActiveListening {
                    last_activity_secs: now_utc_secs,
                };
                let cleaned = extract_after_wake_word(safe, &self.cfg.wake_word).unwrap_or(safe);
                if cleaned.is_empty() {
                    VoiceAction::WakeOnly
                } else {
                    VoiceAction::DispatchCommand {
                        command: cleaned.to_string(),
                        source: TriggerSource::VoiceFinal,
                    }
                }
            }
            VoiceState::Muted => VoiceAction::Ignored,
        }
    }
}

/// Finds `wake_word` on word boundaries (case-insensitive) and returns the trimmed
/// remainder after it (stripping leading punctuation like `,` `:` `!` `?`).
fn extract_after_wake_word<'a>(text: &'a str, wake_word: &str) -> Option<&'a str> {
    let wake_lower = wake_word.trim().to_ascii_lowercase();
    if wake_lower.is_empty() {
        return None;
    }

    // Iterate over whitespace/punctuation-delimited word spans in `text`
    // while keeping exact byte offsets in `text` (safe for arbitrary UTF-8).
    let mut start = None;
    for (idx, ch) in text.char_indices() {
        if ch.is_alphanumeric() {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(s) = start.take() {
            let word = &text[s..idx];
            if word.eq_ignore_ascii_case(&wake_lower) {
                let rest = text[idx..].trim_start_matches(|c: char| {
                    c.is_whitespace()
                        || matches!(c, ',' | ':' | ';' | '!' | '?' | '.' | '，' | '：')
                });
                return Some(rest.trim());
            }
        }
    }
    if let Some(s) = start {
        let word = &text[s..];
        if word.eq_ignore_ascii_case(&wake_lower) {
            return Some("");
        }
    }
    None
}

fn truncate_utf8_safe(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Deterministic mock ASR for unit/integration tests.
#[derive(Debug, Default)]
pub struct MockAsr {
    pub partial: String,
    pub final_text: String,
}

impl AsrEngine for MockAsr {
    fn transcribe_partial(&self, pcm: &[i16]) -> Result<String, VoiceError> {
        if pcm.is_empty() {
            return Err(VoiceError::EmptyAudio);
        }
        Ok(self.partial.clone())
    }

    fn transcribe_final(&self, pcm: &[i16]) -> Result<String, VoiceError> {
        if pcm.is_empty() {
            return Err(VoiceError::EmptyAudio);
        }
        Ok(self.final_text.clone())
    }
}

/// Deterministic mock TTS recording spoken replies.
#[derive(Debug, Default)]
pub struct MockTts {
    pub spoken: std::sync::Mutex<Vec<String>>,
    pub stopped: std::sync::atomic::AtomicBool,
}

impl TtsEngine for MockTts {
    fn speak(&self, text: &str) -> Result<(), VoiceError> {
        self.stopped
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let mut guard = self
            .spoken
            .lock()
            .map_err(|_| VoiceError::TtsFailed("lock poisoned".into()))?;
        guard.push(text.to_string());
        Ok(())
    }

    fn stop(&self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vad::{EnergyVad, VadConfig, VadEvent};
    use pony_vesper_core::{
        AgentEngine, CostGuard, ExecutionOutcome, LlmPlanResponse, LlmProviderKind,
        MockLlmTransport, ProviderConfig,
    };
    use pony_vesper_platform::MockPlatformDriver;
    use pony_vesper_safety::{Action, ApprovalChannel, Redacted, SafetyError, SafetyGate};
    use std::sync::Arc;

    #[test]
    fn wake_word_requires_word_boundary_and_handles_timeout() {
        let mut vc = VoiceController::new(VoiceConfig::default());
        assert_eq!(vc.state(), VoiceState::Sleeping);

        // Substring inside another word must NOT wake Pony-Vesper.
        assert_eq!(
            vc.on_final_transcript("ask rovesper about the report", 100),
            VoiceAction::Ignored
        );
        assert_eq!(vc.state(), VoiceState::Sleeping);

        // Exact wake word with trailing command wakes and dispatches.
        assert_eq!(
            vc.on_final_transcript("Hey Vesper, open Safari", 105),
            VoiceAction::DispatchCommand {
                command: "open Safari".into(),
                source: TriggerSource::VoiceFinal,
            }
        );
        assert_eq!(
            vc.state(),
            VoiceState::ActiveListening {
                last_activity_secs: 105
            }
        );

        // Follow-up within timeout works without repeating wake word.
        assert_eq!(
            vc.on_final_transcript("scroll down", 120),
            VoiceAction::DispatchCommand {
                command: "scroll down".into(),
                source: TriggerSource::VoiceFinal,
            }
        );

        // After 30s timeout, returns to Sleeping and ignores non-wake speech.
        assert_eq!(
            vc.on_final_transcript("scroll up", 155),
            VoiceAction::Ignored
        );
        assert_eq!(vc.state(), VoiceState::Sleeping);
    }

    #[test]
    fn partial_transcript_never_dispatches_and_redacts_secrets() {
        let mut vc = VoiceController::new(VoiceConfig::default());
        let privacy = PrivacyShield::default();

        // Even with wake word + destructive command, partial only produces PreviewOnly.
        let act = vc.on_partial_transcript("Vesper, type sk-ant-secret1234567890", 10, &privacy);
        match act {
            VoiceAction::PreviewOnly(preview) => {
                assert!(!preview.contains("sk-ant-secret1234567890"));
                assert!(preview.contains("[REDACTED"));
            }
            other => panic!("expected PreviewOnly, got {other:?}"),
        }
        // State stays Sleeping until finalized.
        assert_eq!(vc.state(), VoiceState::Sleeping);
    }

    #[test]
    fn voice_cannot_approve_high_risk_confirmation_token() {
        let platform = Arc::new(MockPlatformDriver::new());
        let gate = Arc::new(SafetyGate::new("voice-test", true, 30));
        let privacy = Arc::new(PrivacyShield::default());
        let cost = Arc::new(
            CostGuard::new(1_000_000, 1_000, None).unwrap_or_else(|e| panic!("cost init: {e:?}")),
        );
        let llm = Arc::new(MockLlmTransport::new(LlmPlanResponse {
            assistant_reply: "ok".into(),
            proposed_action: None,
            actual_cost_micros: Some(0),
            ..Default::default()
        }));
        let engine = AgentEngine::new(
            gate,
            privacy,
            platform,
            cost,
            ProviderConfig {
                kind: LlmProviderKind::OpenRouter,
                endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
                model: "anthropic/claude-sonnet-4".into(),
                api_key: Redacted::new("sk-or-test".into()),
                prompt_caching: true,
                zero_data_retention: true,
                max_tokens: 1024,
            },
            llm,
        );

        let outcome = engine.evaluate_and_execute(
            Action::RunCommand {
                program: "rm".into(),
                args: vec!["-rf".into(), "/tmp/demo".into()],
            },
            TriggerSource::VoiceFinal,
            1_000,
        );
        let token = match outcome {
            Ok(ExecutionOutcome::NeedsConfirmation(t)) => t,
            other => panic!("expected NeedsConfirmation, got {other:?}"),
        };

        // Attempting to approve via VoiceTranscript MUST be rejected by SafetyGate.
        let res = engine.approve_pending_confirmation(
            &token.token_id,
            ApprovalChannel::VoiceTranscript,
            1_005,
        );
        assert!(matches!(
            res,
            Err(pony_vesper_core::CoreError::Safety(
                SafetyError::VoiceApprovalForbidden
            ))
        ));
    }

    #[test]
    fn vad_enforces_speech_start_hangover_and_max_utterance_cap() {
        let mut vad = EnergyVad::new(VadConfig {
            speech_rms_threshold: 500.0,
            min_speech_frames: 2,
            silence_hangover_frames: 2,
            max_utterance_frames: 4,
        });
        let loud = [2000i16; 160];
        let quiet = [0i16; 160];

        assert_eq!(vad.process_frame(&quiet), VadEvent::Silence);
        assert_eq!(vad.process_frame(&loud), VadEvent::Silence);
        assert_eq!(vad.process_frame(&loud), VadEvent::SpeechStart);
        assert_eq!(vad.process_frame(&loud), VadEvent::SpeechContinue);
        // Frame 4 hits max_utterance_frames -> forced SpeechEnd.
        assert_eq!(vad.process_frame(&loud), VadEvent::SpeechEnd);
        assert!(!vad.is_in_speech());
    }
}
