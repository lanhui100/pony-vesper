//! Settings ViewModel with strict secret masking (never stores or renders raw API keys).

use std::fmt;

use pony_vesper_core::{is_loopback_endpoint, is_zdr_allowed_endpoint};

pub const MIN_DAILY_BUDGET_MICROS: u64 = 10_000; // $0.01
pub const MAX_DAILY_BUDGET_MICROS: u64 = 100_000_000; // $100.00
pub const MIN_SLEEP_TIMEOUT_SECS: u64 = 1;
pub const MAX_SLEEP_TIMEOUT_SECS: u64 = 3_600;
pub const MIN_VAD_END_GRACE_MS: u32 = 600;
pub const MAX_VAD_END_GRACE_MS: u32 = 2_500;
pub const DEFAULT_VAD_END_GRACE_MS: u32 = 1_200;

/// Settings sections ordered by setup/daily-use priority, always opening at `Model & Keys`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsTab {
    #[default]
    ModelAndKeys,
    Voice,
    SafetyAndPrivacy,
    MemoryAndSkills,
    CostLedger,
    Appearance,
}

impl SettingsTab {
    pub const ALL: [Self; 6] = [
        Self::ModelAndKeys,
        Self::Voice,
        Self::SafetyAndPrivacy,
        Self::MemoryAndSkills,
        Self::CostLedger,
        Self::Appearance,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::ModelAndKeys => "Model & Keys",
            Self::Voice => "Voice",
            Self::SafetyAndPrivacy => "Safety & Privacy",
            Self::MemoryAndSkills => "Memory & Skills",
            Self::CostLedger => "Cost Ledger",
            Self::Appearance => "Appearance",
        }
    }

    pub fn index(self) -> usize {
        match self {
            Self::ModelAndKeys => 0,
            Self::Voice => 1,
            Self::SafetyAndPrivacy => 2,
            Self::MemoryAndSkills => 3,
            Self::CostLedger => 4,
            Self::Appearance => 5,
        }
    }
}

/// Microphone activation mode for hands-free vs push-to-talk operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MicMode {
    #[default]
    WakeWord,
    HoldToTalk,
    ToggleTap,
}

impl MicMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WakeWord => "wake_word",
            Self::HoldToTalk => "hold_to_talk",
            Self::ToggleTap => "toggle_tap",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "wake_word" | "wakeword" => Some(Self::WakeWord),
            "hold_to_talk" | "holdtotalk" | "ptt" => Some(Self::HoldToTalk),
            "toggle_tap" | "toggletap" => Some(Self::ToggleTap),
            _ => None,
        }
    }

    pub fn cycle_next(self) -> Self {
        match self {
            Self::WakeWord => Self::ToggleTap,
            Self::ToggleTap => Self::HoldToTalk,
            Self::HoldToTalk => Self::WakeWord,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::WakeWord => "Wake Word",
            Self::HoldToTalk => "Hold-to-Talk",
            Self::ToggleTap => "Tap-to-Toggle",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsError {
    BudgetOutOfRange,
    InvalidWakeWord,
    InvalidSleepTimeout,
    InvalidVadEndGrace,
    EmptyModel,
    UnsafeEndpointUrl,
    EndpointNotZdrVerified,
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BudgetOutOfRange => write!(f, "daily budget must be between $0.01 and $100.00"),
            Self::InvalidWakeWord => write!(f, "wake word must be 2..=32 ASCII/Unicode word chars"),
            Self::InvalidSleepTimeout => {
                write!(f, "sleep timeout must be between 1 and 3600 seconds")
            }
            Self::InvalidVadEndGrace => {
                write!(
                    f,
                    "VAD end grace must be between {MIN_VAD_END_GRACE_MS} and {MAX_VAD_END_GRACE_MS} ms"
                )
            }
            Self::EmptyModel => write!(f, "model name must not be empty"),
            Self::UnsafeEndpointUrl => {
                write!(f, "endpoint URL must be https:// or local loopback http://")
            }
            Self::EndpointNotZdrVerified => {
                write!(
                    f,
                    "endpoint URL is not ZDR-verified while ZDR mode is enabled"
                )
            }
        }
    }
}

impl std::error::Error for SettingsError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsDraft {
    pub endpoint_url: String,
    pub model: String,
    pub zero_data_retention: bool,
    pub daily_budget_micros: u64,
    pub wake_word: String,
    pub sleep_timeout_secs: u64,
    pub mic_mode: MicMode,
    pub vad_end_grace_ms: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsViewModel {
    pub endpoint_url: String,
    pub model: String,
    pub zero_data_retention: bool,
    pub daily_budget_micros: u64,
    pub wake_word: String,
    pub sleep_timeout_secs: u64,
    pub mic_mode: MicMode,
    pub vad_end_grace_ms: u32,
    /// Permanently masked preview (e.g. `"sk-or-***...***"`), NEVER the raw secret.
    pub api_key_masked: String,
}

impl SettingsViewModel {
    pub fn from_masked(
        draft: SettingsDraft,
        raw_key_hint_len: usize,
    ) -> Result<Self, SettingsError> {
        validate_draft(&draft)?;
        let api_key_masked = if raw_key_hint_len == 0 {
            "(not configured)".to_string()
        } else {
            format!("configured ({raw_key_hint_len} chars, redacted)")
        };
        Ok(Self {
            endpoint_url: draft.endpoint_url,
            model: draft.model,
            zero_data_retention: draft.zero_data_retention,
            daily_budget_micros: draft.daily_budget_micros,
            wake_word: draft.wake_word,
            sleep_timeout_secs: draft.sleep_timeout_secs,
            mic_mode: draft.mic_mode,
            vad_end_grace_ms: draft.vad_end_grace_ms,
            api_key_masked,
        })
    }

    pub fn apply_draft(&mut self, draft: SettingsDraft) -> Result<(), SettingsError> {
        validate_draft(&draft)?;
        self.endpoint_url = draft.endpoint_url;
        self.model = draft.model;
        self.zero_data_retention = draft.zero_data_retention;
        self.daily_budget_micros = draft.daily_budget_micros;
        self.wake_word = draft.wake_word;
        self.sleep_timeout_secs = draft.sleep_timeout_secs;
        self.mic_mode = draft.mic_mode;
        self.vad_end_grace_ms = draft.vad_end_grace_ms;
        Ok(())
    }
}

fn is_safe_endpoint_url(url: &str) -> bool {
    if url.is_empty() || url.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return false;
    }
    if let Some(rest) = url.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        return !authority.is_empty() && !authority.contains('@');
    }
    is_loopback_endpoint(url)
}

fn validate_draft(draft: &SettingsDraft) -> Result<(), SettingsError> {
    if !(MIN_DAILY_BUDGET_MICROS..=MAX_DAILY_BUDGET_MICROS).contains(&draft.daily_budget_micros) {
        return Err(SettingsError::BudgetOutOfRange);
    }
    let wake = draft.wake_word.trim();
    if wake.chars().count() < 2
        || wake.chars().count() > 32
        || !wake.chars().all(|c| c.is_alphanumeric())
    {
        return Err(SettingsError::InvalidWakeWord);
    }
    if !(MIN_SLEEP_TIMEOUT_SECS..=MAX_SLEEP_TIMEOUT_SECS).contains(&draft.sleep_timeout_secs) {
        return Err(SettingsError::InvalidSleepTimeout);
    }
    if !(MIN_VAD_END_GRACE_MS..=MAX_VAD_END_GRACE_MS).contains(&draft.vad_end_grace_ms) {
        return Err(SettingsError::InvalidVadEndGrace);
    }
    if draft.model.trim().is_empty() {
        return Err(SettingsError::EmptyModel);
    }
    if !is_safe_endpoint_url(draft.endpoint_url.trim()) {
        return Err(SettingsError::UnsafeEndpointUrl);
    }
    if draft.zero_data_retention && !is_zdr_allowed_endpoint(draft.endpoint_url.trim()) {
        return Err(SettingsError::EndpointNotZdrVerified);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hud::{format_microdollars, HudCommand, UiController};
    use pony_vesper_core::{
        AgentEngine, CostGuard, LlmPlanResponse, LlmProviderKind, MockLlmTransport, ProviderConfig,
    };
    use pony_vesper_platform::{
        MockOverlayWindow, MockPlatformDriver, MockTrayAdapter, TrayStatus,
    };
    use pony_vesper_safety::{Action, PrivacyShield, Redacted, SafetyGate, TriggerSource};
    use pony_vesper_voice::{MockTts, VoiceConfig, VoiceController};
    use std::sync::Arc;

    #[test]
    fn settings_rejects_unverified_zdr_endpoint_and_masks_api_key() {
        let bad = SettingsDraft {
            endpoint_url: "https://evil.example.com/v1/chat".into(),
            model: "claude-sonnet-4".into(),
            zero_data_retention: true,
            daily_budget_micros: 5_000_000,
            wake_word: "vesper".into(),
            sleep_timeout_secs: 30,
            mic_mode: MicMode::WakeWord,
            vad_end_grace_ms: DEFAULT_VAD_END_GRACE_MS,
        };
        assert_eq!(
            SettingsViewModel::from_masked(bad, 42),
            Err(SettingsError::EndpointNotZdrVerified)
        );

        let local_zdr = SettingsDraft {
            endpoint_url: "http://127.0.0.1:11434/v1/chat/completions".into(),
            model: "qwen2.5-vl:7b".into(),
            zero_data_retention: true,
            daily_budget_micros: 5_000_000,
            wake_word: "vesper".into(),
            sleep_timeout_secs: 30,
            mic_mode: MicMode::WakeWord,
            vad_end_grace_ms: DEFAULT_VAD_END_GRACE_MS,
        };
        assert!(SettingsViewModel::from_masked(local_zdr, 42).is_ok());

        let good = SettingsDraft {
            endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
            model: "anthropic/claude-sonnet-4".into(),
            zero_data_retention: true,
            daily_budget_micros: 5_000_000,
            wake_word: "vesper".into(),
            sleep_timeout_secs: 30,
            mic_mode: MicMode::WakeWord,
            vad_end_grace_ms: DEFAULT_VAD_END_GRACE_MS,
        };
        let vm = match SettingsViewModel::from_masked(good, 42) {
            Ok(v) => v,
            Err(e) => panic!("unexpected err: {e}"),
        };
        assert!(vm.api_key_masked.contains("redacted"));
        assert_eq!(format_microdollars(1_250_500), "$1.2505");
    }

    #[test]
    fn ui_controller_toggles_click_through_for_oob_confirmation_and_syncs_tray() {
        let platform = Arc::new(MockPlatformDriver::new());
        let gate = Arc::new(SafetyGate::new("ui-test", true, 30));
        let privacy = Arc::new(PrivacyShield::default());
        let cost = Arc::new(
            CostGuard::new(5_000_000, 1_000, None).unwrap_or_else(|e| panic!("cost init: {e:?}")),
        );
        let llm = Arc::new(MockLlmTransport::new(LlmPlanResponse {
            assistant_reply: "Running command".into(),
            proposed_action: Some(Action::RunCommand {
                program: "ls".into(),
                args: vec!["-la".into()],
            }),
            actual_cost_micros: Some(10_000),
            ..Default::default()
        }));
        let engine = Arc::new(AgentEngine::new(
            gate,
            privacy,
            platform,
            cost,
            ProviderConfig {
                kind: LlmProviderKind::OpenRouter,
                endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
                model: "anthropic/claude-sonnet-4".into(),
                api_key: Redacted::new("sk-or-secret".into()),
                prompt_caching: true,
                zero_data_retention: true,
                max_tokens: 1024,
            },
            llm,
        ));

        let overlay = Arc::new(MockOverlayWindow::new(true));
        let tray = Arc::new(MockTrayAdapter::new(true));
        let tts = Arc::new(MockTts::default());
        let voice = VoiceController::new(VoiceConfig::default());

        let mut ui =
            match UiController::new(engine.clone(), voice, tts, overlay.clone(), tray.clone()) {
                Ok(c) => c,
                Err(e) => panic!("ui init: {e}"),
            };

        // Initially click-through is enabled and overlay is non-activating.
        assert!(overlay
            .click_through
            .load(std::sync::atomic::Ordering::SeqCst));
        assert!(overlay
            .non_activating
            .load(std::sync::atomic::Ordering::SeqCst));

        // Trigger a HighRisk action -> confirmation card appears, click-through turns OFF.
        let _ = engine.evaluate_and_execute(
            Action::RunCommand {
                program: "ls".into(),
                args: vec![],
            },
            TriggerSource::TextUi,
            1_000,
        );
        let vm = match ui.refresh(1_002) {
            Ok(v) => v,
            Err(e) => panic!("refresh failed: {e}"),
        };
        assert_eq!(vm.state_label, "Awaiting Confirmation");
        assert!(!overlay
            .click_through
            .load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(tray.current_status(), TrayStatus::Working);

        let token_id = match vm.pending_confirmation {
            Some(ref card) => card.token_id.clone(),
            None => panic!("expected pending confirmation card"),
        };

        // Out-of-band human click approves via ApprovalChannel::OutOfBandUiClick.
        let vm2 = match ui.handle_command(HudCommand::ApproveConfirmation { token_id }, 1_005) {
            Ok(v) => v,
            Err(e) => panic!("approve failed: {e}"),
        };
        assert_eq!(vm2.state_label, "Done");
        assert!(vm2.pending_confirmation.is_none());
        assert!(overlay
            .click_through
            .load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(tray.current_status(), TrayStatus::Idle);
    }

    #[test]
    fn ui_controller_restores_click_through_on_expired_approval_and_redacts_tts() {
        let platform = Arc::new(MockPlatformDriver::new());
        let gate = Arc::new(SafetyGate::new("ui-err-test", true, 5));
        let privacy = Arc::new(PrivacyShield::default());
        let cost = Arc::new(
            CostGuard::new(5_000_000, 1_000, None).unwrap_or_else(|e| panic!("cost init: {e:?}")),
        );
        let llm = Arc::new(MockLlmTransport::new(LlmPlanResponse {
            assistant_reply: "Here is key sk-ant-verysecret1234567890".into(),
            proposed_action: None,
            actual_cost_micros: Some(1_000),
            ..Default::default()
        }));
        let engine = Arc::new(AgentEngine::new(
            gate,
            privacy,
            platform,
            cost,
            ProviderConfig {
                kind: LlmProviderKind::OpenRouter,
                endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
                model: "anthropic/claude-sonnet-4".into(),
                api_key: Redacted::new("sk-or-secret".into()),
                prompt_caching: true,
                zero_data_retention: true,
                max_tokens: 1024,
            },
            llm,
        ));
        let overlay = Arc::new(MockOverlayWindow::new(true));
        let tray = Arc::new(MockTrayAdapter::new(true));
        let tts = Arc::new(MockTts::default());
        let voice = VoiceController::new(VoiceConfig::default());

        let mut ui = UiController::new(engine.clone(), voice, tts.clone(), overlay.clone(), tray)
            .unwrap_or_else(|e| panic!("ui init: {e}"));

        // P1-10: TTS spoken reply must be redacted.
        let _ = ui
            .on_voice_final("Hey Vesper, tell me status", 1_000)
            .unwrap_or_else(|e| panic!("voice final: {e}"));
        let spoken = tts.spoken.lock().map(|g| g.join(" ")).unwrap_or_default();
        assert!(!spoken.contains("verysecret1234567890"));

        // P1-3: HighRisk confirmation expires -> approval returns Err AND restores click_through = true.
        let _ = engine.evaluate_and_execute(
            Action::RunCommand {
                program: "ls".into(),
                args: vec![],
            },
            TriggerSource::TextUi,
            2_000,
        );
        let vm = ui.refresh(2_001).unwrap_or_else(|e| panic!("refresh: {e}"));
        assert!(!overlay
            .click_through
            .load(std::sync::atomic::Ordering::SeqCst));
        let token_id = vm
            .pending_confirmation
            .map(|c| c.token_id)
            .unwrap_or_else(|| panic!("expected token"));

        // Approve after TTL=5 expires (t=2006) -> error, but click_through MUST be restored!
        let err = ui.handle_command(HudCommand::ApproveConfirmation { token_id }, 2_006);
        assert!(err.is_err());
        assert!(
            overlay
                .click_through
                .load(std::sync::atomic::Ordering::SeqCst),
            "click_through must be restored after confirmation approval failure"
        );
    }

    #[test]
    fn ui_controller_redacts_error_text_and_diagnostics_before_display() {
        use pony_vesper_safety::{DiagLevel, DiagnosticsSink};
        use std::sync::Mutex;

        struct CaptureSink(Mutex<Vec<String>>);
        impl DiagnosticsSink for CaptureSink {
            fn emit(&self, _lvl: DiagLevel, _tgt: &'static str, msg: &str) {
                if let Ok(mut g) = self.0.lock() {
                    g.push(msg.to_string());
                }
            }
        }

        let platform = Arc::new(MockPlatformDriver::new());
        let gate = Arc::new(SafetyGate::new("redact-err", true, 30));
        let privacy = Arc::new(PrivacyShield::default());
        let cost = Arc::new(
            CostGuard::new(5_000_000, 1_000, None).unwrap_or_else(|e| panic!("cost init: {e:?}")),
        );
        let llm = Arc::new(MockLlmTransport::new(LlmPlanResponse {
            assistant_reply: "ok".into(),
            proposed_action: None,
            actual_cost_micros: Some(0),
            ..Default::default()
        }));
        let engine = Arc::new(AgentEngine::new(
            gate,
            privacy,
            platform,
            cost,
            ProviderConfig {
                kind: LlmProviderKind::OpenRouter,
                endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
                model: "anthropic/claude-sonnet-4".into(),
                api_key: Redacted::new("sk-or-secret".into()),
                prompt_caching: true,
                zero_data_retention: true,
                max_tokens: 1024,
            },
            llm,
        ));
        let sink = Arc::new(CaptureSink(Mutex::new(Vec::new())));
        let ui = UiController::new(
            engine,
            VoiceController::new(VoiceConfig::default()),
            Arc::new(MockTts::default()),
            Arc::new(MockOverlayWindow::new(true)),
            Arc::new(MockTrayAdapter::new(true)),
        )
        .unwrap_or_else(|e| panic!("ui init: {e}"))
        .with_diagnostics(sink.clone());

        let raw_err = "transport failed with key sk-ant-supersecret9876543210";
        let safe = ui.redact_text(raw_err);
        assert!(!safe.contains("supersecret9876543210"));

        ui.report_error("pony-vesper-ui", raw_err);
        let logged = sink.0.lock().map(|g| g.join(" ")).unwrap_or_default();
        assert!(!logged.is_empty());
        assert!(!logged.contains("supersecret9876543210"));
    }

    #[test]
    fn apply_settings_updates_runtime_config_and_rejects_invalid_zdr() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let platform = Arc::new(MockPlatformDriver::new());
        let gate = Arc::new(SafetyGate::new("settings-apply", true, 30));
        let privacy = Arc::new(PrivacyShield::default());
        let cost = Arc::new(
            CostGuard::new(5_000_000, 1_000, None).unwrap_or_else(|e| panic!("cost init: {e:?}")),
        );
        let llm = Arc::new(MockLlmTransport::new(LlmPlanResponse {
            assistant_reply: "Reply with secret sk-or-leak999888777666".into(),
            proposed_action: None,
            actual_cost_micros: Some(0),
            ..Default::default()
        }));
        let engine = Arc::new(AgentEngine::new(
            gate,
            privacy,
            platform,
            cost,
            ProviderConfig {
                kind: LlmProviderKind::OpenRouter,
                endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
                model: "anthropic/claude-sonnet-4".into(),
                api_key: Redacted::new(String::new()),
                prompt_caching: true,
                zero_data_retention: true,
                max_tokens: 1024,
            },
            llm,
        ));
        let callback_hits = Arc::new(AtomicUsize::new(0));
        let cb_clone = Arc::clone(&callback_hits);
        let mut ui = UiController::new(
            engine.clone(),
            VoiceController::new(VoiceConfig::default()),
            Arc::new(MockTts::default()),
            Arc::new(MockOverlayWindow::new(true)),
            Arc::new(MockTrayAdapter::new(true)),
        )
        .unwrap_or_else(|e| panic!("ui init: {e}"))
        .with_settings_callback(Arc::new(move |_draft| {
            cb_clone.fetch_add(1, Ordering::SeqCst);
        }));

        // Invalid ZDR endpoint must be rejected and leave config untouched.
        let bad_draft = SettingsDraft {
            endpoint_url: "https://untrusted.example.com/v1/chat".into(),
            model: "evil".into(),
            zero_data_retention: true,
            daily_budget_micros: 2_000_000,
            wake_word: "vesper".into(),
            sleep_timeout_secs: 45,
            mic_mode: MicMode::WakeWord,
            vad_end_grace_ms: DEFAULT_VAD_END_GRACE_MS,
        };
        assert!(ui
            .handle_command(
                HudCommand::ApplySettings {
                    draft: bad_draft,
                    new_api_key: Some(Redacted::new("sk-or-newkey1234567890".into())),
                },
                1_001
            )
            .is_err());
        assert_eq!(callback_hits.load(Ordering::SeqCst), 0);
        assert_eq!(engine.daily_limit_micros(), 5_000_000);

        // Valid ZDR endpoint updates engine config, daily budget, masked key preview, and invokes callback.
        let good_draft = SettingsDraft {
            endpoint_url: "https://api.openai.com/v1/chat/completions".into(),
            model: "gpt-4o".into(),
            zero_data_retention: true,
            daily_budget_micros: 12_500_000,
            wake_word: "aurora".into(),
            sleep_timeout_secs: 60,
            mic_mode: MicMode::WakeWord,
            vad_end_grace_ms: DEFAULT_VAD_END_GRACE_MS,
        };
        let vm = ui
            .handle_command(
                HudCommand::ApplySettings {
                    draft: good_draft,
                    new_api_key: Some(Redacted::new("sk-proj-newsecret1234567890".into())),
                },
                1_002,
            )
            .unwrap_or_else(|e| panic!("apply settings failed: {e}"));
        assert_eq!(callback_hits.load(Ordering::SeqCst), 1);
        assert!(!vm.settings_open);
        assert_eq!(vm.settings.model, "gpt-4o");
        assert!(vm.settings.api_key_masked.contains("redacted"));
        assert!(!vm.settings.api_key_masked.contains("newsecret1234567890"));
        assert_eq!(engine.daily_limit_micros(), 12_500_000);

        // Chat history redacts both user input and assistant reply.
        let vm2 = ui
            .handle_command(
                HudCommand::SubmitText("use key sk-ant-usersecret1122334455".into()),
                1_003,
            )
            .unwrap_or_else(|e| panic!("submit text failed: {e}"));
        let joined: String = vm2
            .chat_history
            .iter()
            .map(|e| e.text_redacted.as_str())
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        assert!(!joined.contains("usersecret1122334455"));
        assert!(!joined.contains("leak999888777666"));
        assert!(vm2.chat_history.len() >= 2);

        // Verify :443 ZDR endpoint preserves Anthropic provider kind.
        let anthropic_443 = SettingsDraft {
            endpoint_url: "https://api.anthropic.com:443/v1/messages".into(),
            model: "claude-sonnet-4".into(),
            zero_data_retention: true,
            daily_budget_micros: 5_000_000,
            wake_word: "vesper".into(),
            sleep_timeout_secs: 30,
            mic_mode: MicMode::WakeWord,
            vad_end_grace_ms: DEFAULT_VAD_END_GRACE_MS,
        };
        assert!(ui
            .handle_command(
                HudCommand::ApplySettings {
                    draft: anthropic_443,
                    new_api_key: None,
                },
                1_004,
            )
            .is_ok());
        assert_eq!(
            engine.provider_config().map(|c| c.kind).ok(),
            Some(LlmProviderKind::Anthropic)
        );
        // Switching provider kind without supplying a new key MUST clear the previous key
        // so one provider's credential is never sent to another provider.
        assert_eq!(
            engine
                .provider_config()
                .map(|c| c.api_key.expose().to_string())
                .ok(),
            Some(String::new())
        );

        // Switching to a local loopback endpoint with ZDR enabled succeeds keyless.
        let loopback = SettingsDraft {
            endpoint_url: "http://127.0.0.1:11434/v1/chat/completions".into(),
            model: "qwen2.5-vl:7b".into(),
            zero_data_retention: true,
            daily_budget_micros: 5_000_000,
            wake_word: "vesper".into(),
            sleep_timeout_secs: 30,
            mic_mode: MicMode::WakeWord,
            vad_end_grace_ms: DEFAULT_VAD_END_GRACE_MS,
        };
        assert!(ui
            .handle_command(
                HudCommand::ApplySettings {
                    draft: loopback,
                    new_api_key: None,
                },
                1_005,
            )
            .is_ok());
        assert_eq!(
            engine.provider_config().map(|c| c.kind).ok(),
            Some(LlmProviderKind::CustomOpenAiCompatible)
        );
        assert_eq!(
            engine
                .provider_config()
                .map(|c| c.api_key.expose().to_string())
                .ok(),
            Some(String::new())
        );
    }

    #[test]
    fn settings_rejects_zero_timeout_empty_model_and_external_http() {
        let base = SettingsDraft {
            endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
            model: "anthropic/claude-sonnet-4".into(),
            zero_data_retention: false,
            daily_budget_micros: 5_000_000,
            wake_word: "vesper".into(),
            sleep_timeout_secs: 30,
            mic_mode: MicMode::WakeWord,
            vad_end_grace_ms: DEFAULT_VAD_END_GRACE_MS,
        };
        let mut zero_timeout = base.clone();
        zero_timeout.sleep_timeout_secs = 0;
        assert_eq!(
            SettingsViewModel::from_masked(zero_timeout, 0),
            Err(SettingsError::InvalidSleepTimeout)
        );

        let mut empty_model = base.clone();
        empty_model.model = "   ".into();
        assert_eq!(
            SettingsViewModel::from_masked(empty_model, 0),
            Err(SettingsError::EmptyModel)
        );

        let mut plain_http = base.clone();
        plain_http.endpoint_url = "http://evil.example.com/v1/chat".into();
        assert_eq!(
            SettingsViewModel::from_masked(plain_http, 0),
            Err(SettingsError::UnsafeEndpointUrl)
        );

        let mut local_http = base;
        local_http.endpoint_url = "http://127.0.0.1:11434/v1/chat/completions".into();
        assert!(SettingsViewModel::from_masked(local_http, 0).is_ok());
    }

    #[test]
    fn phase2_status_pill_onboarding_ink_overlay_and_platform_event_polling() {
        use crate::hud::{DockPosition, HudPanelMode, OnboardingStep};
        use pony_vesper_platform::{GlobalHotkeyEvent, MockInkOverlay, TrayMenuAction};

        let platform = Arc::new(MockPlatformDriver::new());
        let gate = Arc::new(SafetyGate::new("phase2-ui", true, 30));
        let privacy = Arc::new(PrivacyShield::default());
        let cost = Arc::new(
            CostGuard::new(5_000_000, 1_000, None).unwrap_or_else(|e| panic!("cost init: {e:?}")),
        );
        let llm = Arc::new(MockLlmTransport::new(LlmPlanResponse {
            assistant_reply: "ok".into(),
            ..Default::default()
        }));
        let engine = Arc::new(AgentEngine::new(
            gate,
            privacy,
            platform.clone(),
            cost,
            ProviderConfig {
                kind: LlmProviderKind::OpenRouter,
                endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
                model: "anthropic/claude-sonnet-4".into(),
                api_key: Redacted::new("sk-or-secret".into()),
                prompt_caching: true,
                zero_data_retention: true,
                max_tokens: 1024,
            },
            llm,
        ));
        let tray = Arc::new(MockTrayAdapter::new(true));
        let ink = Arc::new(MockInkOverlay::default());
        let mut ui = UiController::new(
            engine,
            VoiceController::new(VoiceConfig::default()),
            Arc::new(MockTts::default()),
            Arc::new(MockOverlayWindow::new(true)),
            tray.clone(),
        )
        .unwrap_or_else(|e| panic!("ui init: {e}"))
        .with_ink_overlay(ink.clone());

        // Default collapsed pill -> expand -> dock cycle
        let vm = ui.refresh(1_000).unwrap_or_else(|e| panic!("refresh: {e}"));
        assert_eq!(vm.panel_mode, HudPanelMode::CollapsedPill);
        assert_eq!(vm.dock_position, DockPosition::TopCenter);

        let vm = ui
            .handle_command(HudCommand::ToggleExpand, 1_001)
            .unwrap_or_else(|e| panic!("expand: {e}"));
        assert_eq!(vm.panel_mode, HudPanelMode::ExpandedDrawer);

        let vm = ui
            .handle_command(HudCommand::CycleDockPosition, 1_002)
            .unwrap_or_else(|e| panic!("dock: {e}"));
        assert_eq!(vm.dock_position, DockPosition::TopRight);

        // 3-step onboarding + keyless $0 Try Demo -> populates InkOverlay
        let vm = ui
            .handle_command(HudCommand::OpenOnboarding, 1_003)
            .unwrap_or_else(|e| panic!("onboard: {e}"));
        assert_eq!(vm.panel_mode, HudPanelMode::Onboarding);
        assert_eq!(vm.onboarding_step, OnboardingStep::Welcome);
        let vm = ui
            .handle_command(HudCommand::NextOnboardingStep, 1_004)
            .unwrap_or_else(|e| panic!("next1: {e}"));
        assert_eq!(vm.onboarding_step, OnboardingStep::ProviderSetup);
        let vm = ui
            .handle_command(HudCommand::NextOnboardingStep, 1_005)
            .unwrap_or_else(|e| panic!("next2: {e}"));
        assert_eq!(vm.onboarding_step, OnboardingStep::TryDemo);
        let vm = ui
            .handle_command(HudCommand::RunDemoTask, 1_006)
            .unwrap_or_else(|e| panic!("demo: {e}"));
        assert_eq!(vm.panel_mode, HudPanelMode::ExpandedDrawer);
        assert_eq!(ink.current_shapes().len(), 1);

        // Global hotkey EmergencyAbort clears InkOverlay; ToggleHud hides HUD; Tray Quit signals quit
        platform.push_hotkey(GlobalHotkeyEvent::EmergencyAbort);
        platform.push_hotkey(GlobalHotkeyEvent::ToggleHud);
        tray.push_menu_action(TrayMenuAction::OpenSettings);
        tray.push_menu_action(TrayMenuAction::Quit);

        let quit = ui.poll_platform_events(1_007);
        assert_eq!(quit, Some(TrayMenuAction::Quit));
        assert!(ink.current_shapes().is_empty());
        let vm = ui
            .refresh(1_008)
            .unwrap_or_else(|e| panic!("refresh2: {e}"));
        assert_eq!(vm.panel_mode, HudPanelMode::Settings);
        assert!(vm.hud_visible);
    }

    #[test]
    fn phase2_audit_regressions_epoch_redaction_demo_and_apply_settings() {
        use crate::HudPanelMode;
        let platform = Arc::new(MockPlatformDriver::new());
        let gate = Arc::new(SafetyGate::new("p2-audit", true, 30));
        let privacy = Arc::new(PrivacyShield::default());
        let cost = Arc::new(
            CostGuard::new(5_000_000, 1_000, None).unwrap_or_else(|e| panic!("cost init: {e:?}")),
        );
        let llm = Arc::new(MockLlmTransport::new(LlmPlanResponse::default()));
        let engine = Arc::new(AgentEngine::new(
            gate,
            privacy,
            platform,
            cost,
            ProviderConfig {
                kind: LlmProviderKind::OpenRouter,
                endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
                model: "anthropic/claude-sonnet-4".into(),
                api_key: Redacted::new(String::new()),
                prompt_caching: true,
                zero_data_retention: true,
                max_tokens: 1024,
            },
            llm,
        ));
        let ink = Arc::new(pony_vesper_platform::MockInkOverlay::default());
        let mut ctrl = UiController::new(
            engine,
            VoiceController::new(VoiceConfig::default()),
            Arc::new(MockTts::default()),
            Arc::new(MockOverlayWindow::new(true)),
            Arc::new(MockTrayAdapter::new(true)),
        )
        .unwrap_or_else(|e| panic!("ui init: {e}"))
        .with_ink_overlay(ink);

        // 1) RunDemoTask exposes active_annotations so Clear Ink works, and ClearAnnotations clears it.
        let vm_demo = ctrl
            .handle_command(HudCommand::RunDemoTask, 2_009)
            .unwrap_or_else(|e| panic!("err: {e}"));
        assert_eq!(vm_demo.active_annotations.len(), 1);
        let vm_cleared = ctrl
            .handle_command(HudCommand::ClearAnnotations, 2_010)
            .unwrap_or_else(|e| panic!("err: {e}"));
        assert!(vm_cleared.active_annotations.is_empty());

        // 2) Stale worker progress after GlobalInterrupt is dropped by run_epoch.
        let epoch = ctrl.begin_run_epoch();
        let _ = ctrl
            .handle_command(HudCommand::GlobalInterrupt, 2_011)
            .unwrap_or_else(|e| panic!("err: {e}"));
        ctrl.apply_multistep_progress_for_epoch(
            epoch,
            &pony_vesper_core::AgentProgressEvent::StepStarted {
                step: 1,
                max_steps: 4,
                window_title: "Inbox Bearer sk-secret1234567890".into(),
            },
        );
        assert_eq!(
            ctrl.refresh(2_012)
                .unwrap_or_else(|e| panic!("err: {e}"))
                .step_status,
            "Stopped"
        );

        // 3) Active epoch progress redacts secrets in window_title and auto-expands on NeedsConfirmation.
        let _ = ctrl.handle_command(HudCommand::SubmitText("scroll down".into()), 2_014);
        let active_epoch = ctrl.begin_run_epoch();
        ctrl.apply_multistep_progress_for_epoch(
            active_epoch,
            &pony_vesper_core::AgentProgressEvent::StepStarted {
                step: 1,
                max_steps: 3,
                window_title: "Mail api_key=sk-live-secret99999".into(),
            },
        );
        let vm_redacted = ctrl.refresh(2_015).unwrap_or_else(|e| panic!("err: {e}"));
        assert!(!vm_redacted.step_status.contains("sk-live-secret99999"));

        let _ = ctrl
            .handle_command(HudCommand::FinishOnboarding, 2_016)
            .unwrap_or_else(|e| panic!("err: {e}"));
        assert_eq!(
            ctrl.refresh(2_016)
                .unwrap_or_else(|e| panic!("err: {e}"))
                .panel_mode,
            HudPanelMode::CollapsedPill
        );
        let tok = pony_vesper_safety::ConfirmationToken {
            token_id: "tok-99".into(),
            summary: "Confirm action".into(),
            expires_at_secs: 2_046,
        };
        ctrl.apply_multistep_progress_for_epoch(
            active_epoch,
            &pony_vesper_core::AgentProgressEvent::NeedsConfirmation(tok),
        );
        assert_eq!(
            ctrl.refresh(2_017)
                .unwrap_or_else(|e| panic!("err: {e}"))
                .panel_mode,
            HudPanelMode::ExpandedDrawer
        );

        // 4) ApplySettings restores panel_mode out of Settings to ExpandedDrawer.
        let _ = ctrl
            .handle_command(HudCommand::OpenSettings, 2_018)
            .unwrap_or_else(|e| panic!("err: {e}"));
        let sv = ctrl.settings_view().clone();
        let draft = SettingsDraft {
            endpoint_url: sv.endpoint_url,
            model: sv.model,
            zero_data_retention: sv.zero_data_retention,
            daily_budget_micros: sv.daily_budget_micros,
            wake_word: sv.wake_word,
            sleep_timeout_secs: sv.sleep_timeout_secs,
            mic_mode: sv.mic_mode,
            vad_end_grace_ms: sv.vad_end_grace_ms,
        };
        let vm_saved = ctrl
            .handle_command(
                HudCommand::ApplySettings {
                    draft,
                    new_api_key: None,
                },
                2_019,
            )
            .unwrap_or_else(|e| panic!("err: {e}"));
        assert_eq!(vm_saved.panel_mode, HudPanelMode::ExpandedDrawer);
        assert!(!vm_saved.settings_open);
    }

    #[test]
    fn phase3_waveform_heard_line_tiling_shortcuts_and_watch_eye_lifecycle() {
        let platform = Arc::new(MockPlatformDriver::new());
        let gate = Arc::new(SafetyGate::new("phase3-ui", true, 30));
        let privacy = Arc::new(PrivacyShield::default());
        let cost = Arc::new(
            CostGuard::new(5_000_000, 3_000, None).unwrap_or_else(|e| panic!("cost init: {e:?}")),
        );
        let llm = Arc::new(MockLlmTransport::new(LlmPlanResponse {
            assistant_reply: "ok".into(),
            proposed_action: None,
            actual_cost_micros: Some(0),
            ..Default::default()
        }));
        let engine = Arc::new(AgentEngine::new(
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
                max_tokens: 512,
            },
            llm,
        ));
        let loaded = engine
            .load_shortcuts_markdown("- \"morning\" => key Ctrl+T\n")
            .unwrap_or_else(|e| panic!("load shortcuts: {e}"));
        assert_eq!(loaded, 1);

        let overlay = Arc::new(MockOverlayWindow::new(true));
        let tray = Arc::new(MockTrayAdapter::new(true));
        let tts = Arc::new(MockTts::default());
        let voice = VoiceController::new(VoiceConfig::default());
        let mut ctrl = UiController::new(engine.clone(), voice, tts, overlay, tray)
            .unwrap_or_else(|e| panic!("ui init: {e}"));

        // 1) RMS waveform clamping + HeardLine secret redaction
        ctrl.set_mic_rms_level(0.72);
        let _ = ctrl.on_voice_partial("vesper check Bearer sk-secret-token-9999", 3_001);
        let vm = ctrl.refresh(3_001).unwrap_or_else(|e| panic!("err: {e}"));
        assert_eq!(vm.mic_rms_percent, 72);
        assert!(!vm.heard_line_redacted.contains("sk-secret-token-9999"));
        assert!(!vm.heard_line_redacted.is_empty());

        // 2) WatchEye activation & cancellation through HUD command
        engine.start_watch(
            "Wait for build",
            pony_vesper_core::WatchCondition::TitleContains("Build Succeeded".into()),
            3_002,
            120,
        );
        let vm_watching = ctrl.refresh(3_003).unwrap_or_else(|e| panic!("err: {e}"));
        assert!(vm_watching.is_watching);

        let vm_cancelled = ctrl
            .handle_command(HudCommand::CancelWatch, 3_004)
            .unwrap_or_else(|e| panic!("err: {e}"));
        assert!(!vm_cancelled.is_watching);
        assert!(ctrl.take_pending_watch_tts().is_none());

        // 3) ToggleMute clears HeardLine and resets mic_rms_percent, and muted partials are ignored.
        let vm_muted = ctrl
            .handle_command(HudCommand::ToggleMute, 3_005)
            .unwrap_or_else(|e| panic!("err: {e}"));
        assert!(vm_muted.voice_muted);
        assert_eq!(vm_muted.mic_rms_percent, 0);
        assert!(vm_muted.heard_line_redacted.is_empty());
        let vm_after_muted_partial = ctrl
            .on_voice_partial("ambient speech while muted", 3_006)
            .unwrap_or_else(|e| panic!("err: {e}"));
        assert!(vm_after_muted_partial.heard_line_redacted.is_empty());

        // 4) apply_watch_outcome sets step_status & pending_watch_tts cleanly.
        ctrl.apply_watch_outcome(pony_vesper_core::WatchPollOutcome::Triggered {
            notification_redacted: "Watch complete: build done".into(),
        });
        assert_eq!(
            ctrl.take_pending_watch_tts().as_deref(),
            Some("Watch complete: build done")
        );
    }

    #[test]
    fn v021_phase3_ptt_barge_in_steer_dock_budget_watch_and_shortcuts() {
        use crate::DockPosition;
        use pony_vesper_platform::GlobalHotkeyEvent;
        use pony_vesper_voice::{TtsEngine, VoiceState};
        use std::sync::atomic::Ordering;

        let provider = ProviderConfig {
            kind: LlmProviderKind::OpenRouter,
            endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
            model: "anthropic/claude-sonnet-4".into(),
            api_key: Redacted::new("sk-or-v1-phase3test1234567890".into()),
            prompt_caching: true,
            zero_data_retention: true,
            max_tokens: 512,
        };
        let llm = Arc::new(MockLlmTransport::new(LlmPlanResponse {
            proposed_action: None,
            proposed_actions: vec![],
            annotations: vec![],
            done: true,
            assistant_reply: "Done".into(),
            actual_cost_micros: Some(100_000),
        }));
        let platform = Arc::new(MockPlatformDriver::new());
        let engine = Arc::new(AgentEngine::new(
            Arc::new(SafetyGate::new("phase3-session", true, 30)),
            Arc::new(PrivacyShield::default()),
            platform.clone(),
            Arc::new(
                CostGuard::new(5_000_000, 1_000, None).unwrap_or_else(|e| panic!("cost: {e}")),
            ),
            provider,
            llm,
        ));
        let voice = VoiceController::new(VoiceConfig::default());
        let tts = Arc::new(MockTts::default());
        let overlay = Arc::new(MockOverlayWindow::new(true));
        let tray = Arc::new(MockTrayAdapter::new(true));

        let mut ui = UiController::new(engine.clone(), voice, tts.clone(), overlay.clone(), tray)
            .unwrap_or_else(|e| panic!("ui: {e}"))
            .with_mic_settings(MicMode::HoldToTalk, 1_400);

        // 1) HoldToTalk: VoiceCapture wakes, ReleasePushToTalk returns to Sleeping.
        platform.push_hotkey(GlobalHotkeyEvent::VoiceCapture);
        let _ = ui.poll_platform_events(1_001);
        assert!(matches!(
            ui.voice_state(),
            VoiceState::ActiveListening { .. }
        ));
        let _ = ui
            .handle_command(HudCommand::ReleasePushToTalk, 1_002)
            .unwrap_or_else(|e| panic!("ptt release: {e}"));
        assert_eq!(ui.voice_state(), VoiceState::Sleeping);

        // 2) ToggleTap: VoiceCapture toggles ActiveListening <-> Sleeping.
        let sv = ui.settings_view().clone();
        let mut toggle_draft = SettingsDraft {
            endpoint_url: sv.endpoint_url,
            model: sv.model,
            zero_data_retention: sv.zero_data_retention,
            daily_budget_micros: sv.daily_budget_micros,
            wake_word: sv.wake_word,
            sleep_timeout_secs: sv.sleep_timeout_secs,
            mic_mode: MicMode::ToggleTap,
            vad_end_grace_ms: 900,
        };
        let _ = ui
            .handle_command(
                HudCommand::ApplySettings {
                    draft: toggle_draft.clone(),
                    new_api_key: None,
                },
                1_003,
            )
            .unwrap_or_else(|e| panic!("apply toggle: {e}"));
        platform.push_hotkey(GlobalHotkeyEvent::VoiceCapture);
        let _ = ui.poll_platform_events(1_004);
        assert!(matches!(
            ui.voice_state(),
            VoiceState::ActiveListening { .. }
        ));
        platform.push_hotkey(GlobalHotkeyEvent::VoiceCapture);
        let _ = ui.poll_platform_events(1_005);
        assert_eq!(ui.voice_state(), VoiceState::Sleeping);

        // 3) Invalid vad_end_grace_ms rejected fail-closed.
        toggle_draft.vad_end_grace_ms = 599;
        assert!(ui
            .handle_command(
                HudCommand::ApplySettings {
                    draft: toggle_draft.clone(),
                    new_api_key: None,
                },
                1_006,
            )
            .is_err());
        toggle_draft.vad_end_grace_ms = 2_501;
        assert!(ui
            .handle_command(
                HudCommand::ApplySettings {
                    draft: toggle_draft,
                    new_api_key: None,
                },
                1_007,
            )
            .is_err());

        // 4) Muted state is preserved on VoiceCapture hotkey in ToggleTap/HoldToTalk.
        let _ = ui
            .handle_command(HudCommand::ToggleMute, 1_007)
            .unwrap_or_else(|e| panic!("mute: {e}"));
        assert_eq!(ui.voice_state(), VoiceState::Muted);
        platform.push_hotkey(GlobalHotkeyEvent::VoiceCapture);
        let _ = ui.poll_platform_events(1_007);
        assert_eq!(ui.voice_state(), VoiceState::Muted);
        let _ = ui
            .handle_command(HudCommand::ToggleMute, 1_007)
            .unwrap_or_else(|e| panic!("unmute: {e}"));

        // 4b) Full-duplex barge-in ignores Sleeping ambient noise, silences TTS when ActiveListening without bumping run_epoch.
        let epoch_before = ui.begin_run_epoch();
        tts.speak("Reading long response")
            .unwrap_or_else(|e| panic!("speak: {e}"));
        assert!(!tts.stopped.load(Ordering::SeqCst));
        ui.set_mic_rms_level(0.30);
        assert!(!tts.stopped.load(Ordering::SeqCst));
        platform.push_hotkey(GlobalHotkeyEvent::VoiceCapture);
        let _ = ui.poll_platform_events(1_007);
        tts.speak("Reading active response")
            .unwrap_or_else(|e| panic!("speak2: {e}"));
        ui.set_mic_rms_level(0.30);
        assert!(tts.stopped.load(Ordering::SeqCst));
        assert!(ui.is_run_epoch_current(epoch_before));

        // 5) SteerGoal sets distinct "Steered: ..." status.
        let vm_steer = ui
            .handle_command(HudCommand::SteerGoal("use dark theme".into()), 1_008)
            .unwrap_or_else(|e| panic!("steer: {e}"));
        assert!(vm_steer.step_status.starts_with("Steered: "));

        // 6) CycleDockPosition updates overlay dock code (TopCenter -> TopRight = 2).
        let vm_dock = ui
            .handle_command(HudCommand::CycleDockPosition, 1_009)
            .unwrap_or_else(|e| panic!("dock: {e}"));
        assert_eq!(vm_dock.dock_position, DockPosition::TopRight);
        assert_eq!(overlay.dock_code.load(Ordering::SeqCst), 2);

        // 7) WatchEye badge populated & budget cost_ratio_pct computed.
        let vm_watch = ui
            .handle_command(
                HudCommand::SubmitText("notify me when title contains Build Passed".into()),
                1_010,
            )
            .unwrap_or_else(|e| panic!("watch: {e}"));
        assert!(vm_watch.is_watching);
        let badge = vm_watch
            .watch_badge
            .unwrap_or_else(|| panic!("expected watch_badge"));
        assert_eq!(badge.condition_label, "Title Match");
        assert!(vm_watch.cost_ratio_pct <= 100);

        // 8) ReloadShortcuts loads new shortcut markdown cleanly.
        let vm_reload = ui
            .handle_command(
                HudCommand::ReloadShortcuts("- \"quick note\" => open notepad\n".into()),
                1_011,
            )
            .unwrap_or_else(|e| panic!("reload shortcuts: {e}"));
        assert!(vm_reload.step_status.contains("Reloaded 1 shortcut(s)"));
    }

    #[test]
    fn v022_item2_amber_red_bar_tone_persistent_draggable_annotations_and_zero_cost_guide() {
        let platform = Arc::new(MockPlatformDriver::new());
        let gate = Arc::new(SafetyGate::new("v022-item2-ui", true, 30));
        let privacy = Arc::new(PrivacyShield::default());
        let cost = Arc::new(
            CostGuard::new(5_000_000, 1_000, None).unwrap_or_else(|e| panic!("cost: {e:?}")),
        );
        let llm = Arc::new(MockLlmTransport::new(LlmPlanResponse {
            assistant_reply: "ok".into(),
            ..Default::default()
        }));
        let engine = Arc::new(AgentEngine::new(
            gate,
            privacy,
            platform,
            cost,
            ProviderConfig {
                kind: LlmProviderKind::OpenRouter,
                endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
                model: "anthropic/claude-sonnet-4".into(),
                api_key: Redacted::new("sk-or-secret".into()),
                prompt_caching: true,
                zero_data_retention: true,
                max_tokens: 1024,
            },
            llm,
        ));
        let mut ctrl = UiController::new(
            engine.clone(),
            VoiceController::new(VoiceConfig::default()),
            Arc::new(MockTts::default()),
            Arc::new(MockOverlayWindow::new(true)),
            Arc::new(MockTrayAdapter::new(true)),
        )
        .unwrap_or_else(|e| panic!("ui: {e}"));

        // 1) Neutral by default
        let vm = ctrl.refresh(1000).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(vm.bar_tone, crate::HudBarTone::Neutral);

        // 2) Red on failure, Neutral after GlobalInterrupt, Amber when waiting for confirmation
        ctrl.apply_multistep_progress(&pony_vesper_core::AgentProgressEvent::Failed {
            reason: "upstream error".into(),
        });
        assert_eq!(
            ctrl.refresh(1001)
                .unwrap_or_else(|e| panic!("{e}"))
                .bar_tone,
            crate::HudBarTone::Red
        );
        let vm_cleared = ctrl
            .handle_command(HudCommand::GlobalInterrupt, 1002)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(vm_cleared.bar_tone, crate::HudBarTone::Neutral);
        assert!(!vm_cleared.thinking_harder);

        let _ = engine.evaluate_and_execute(
            pony_vesper_safety::Action::RunCommand {
                program: "ls".into(),
                args: vec![],
            },
            pony_vesper_safety::TriggerSource::TextUi,
            1002,
        );
        assert_eq!(
            ctrl.refresh(1002)
                .unwrap_or_else(|e| panic!("{e}"))
                .bar_tone,
            crate::HudBarTone::Amber
        );
        let _ = ctrl
            .handle_command(HudCommand::RejectConfirmation, 1002)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            ctrl.refresh(1002)
                .unwrap_or_else(|e| panic!("{e}"))
                .bar_tone,
            crate::HudBarTone::Neutral
        );

        // 3) Adaptive black/white contrast & persistent draggable/dismissible drawings (up to 100)
        assert_eq!(crate::adaptive_contrast_rgb(250, 250, 250), 0x111111);
        assert_eq!(crate::adaptive_contrast_rgb(15, 18, 24), 0xFFFFFF);
        assert_eq!(crate::MAX_OVERLAY_ANNOTATIONS, 100);

        let shield = pony_vesper_safety::PrivacyShield::default();
        let id = ctrl.overlay_canvas_mut().push_persistent(
            crate::OverlayRect {
                x: 100,
                y: 200,
                width: 80,
                height: 40,
            },
            "Click here",
            0xFFFFFF,
            &shield,
        );
        ctrl.overlay_canvas_mut().prune_expired(9_999_999_999);
        assert_eq!(ctrl.overlay_canvas().annotations().len(), 1);

        let _ = ctrl
            .handle_command(
                HudCommand::MoveAnnotation {
                    id,
                    dx: 25,
                    dy: -10,
                },
                1003,
            )
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(ctrl.overlay_canvas().annotations()[0].rect.x, 125);
        assert_eq!(ctrl.overlay_canvas().annotations()[0].rect.y, 190);

        let _ = ctrl
            .handle_command(HudCommand::DismissAnnotation { id }, 1004)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(ctrl.overlay_canvas().annotations().is_empty());

        // 4) $0 local Guide navigation (next / back / done) and "clear the drawings"
        ctrl.start_guide_session(vec![
            pony_vesper_core::GuideAnnotation {
                kind: pony_vesper_core::AnnotationKind::HighlightBox,
                x: 10,
                y: 20,
                width: 50,
                height: 30,
                label: "Step 1".into(),
                color_hex: 0,
            },
            pony_vesper_core::GuideAnnotation {
                kind: pony_vesper_core::AnnotationKind::Arrow,
                x: 80,
                y: 90,
                width: 50,
                height: 30,
                label: "Step 2".into(),
                color_hex: 0,
            },
        ]);
        let g1 = ctrl.refresh(1005).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(g1.guide_step_index, Some(0));
        assert_eq!(g1.guide_step_total, 2);

        let g2 = ctrl
            .handle_command(HudCommand::SubmitText("next".into()), 1006)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(g2.guide_step_index, Some(1));
        assert!(g2.step_status.contains("Guide 2/2"));

        let g_back = ctrl
            .handle_command(HudCommand::SubmitText("上一步".into()), 1007)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(g_back.guide_step_index, Some(0));

        let g_done = ctrl
            .handle_command(HudCommand::SubmitText("done".into()), 1008)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(g_done.guide_step_index, None);
        assert_eq!(g_done.guide_step_total, 0);

        let _ = ctrl.overlay_canvas_mut().push_persistent(
            crate::OverlayRect {
                x: 1,
                y: 2,
                width: 3,
                height: 4,
            },
            "Keep",
            0xFFFFFF,
            &shield,
        );
        let cleared = ctrl
            .handle_command(HudCommand::SubmitText("clear the drawings".into()), 1009)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(ctrl.overlay_canvas().annotations().is_empty());
        assert_eq!(cleared.step_status, "Drawings cleared");
    }

    #[test]
    fn v022_item4_ui_meta_controls_mute_tts_effort_and_memory() {
        let platform = Arc::new(MockPlatformDriver::new());
        let gate = Arc::new(SafetyGate::new("v022-item2-ui", true, 30));
        let privacy = Arc::new(PrivacyShield::default());
        let cost = Arc::new(
            CostGuard::new(5_000_000, 1_000, None).unwrap_or_else(|e| panic!("cost: {e:?}")),
        );
        let llm = Arc::new(MockLlmTransport::new(LlmPlanResponse {
            assistant_reply: "ok".into(),
            ..Default::default()
        }));
        let engine = Arc::new(AgentEngine::new(
            gate,
            privacy,
            platform,
            cost,
            ProviderConfig {
                kind: LlmProviderKind::OpenRouter,
                endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
                model: "anthropic/claude-sonnet-4".into(),
                api_key: Redacted::new("sk-or-secret".into()),
                prompt_caching: true,
                zero_data_retention: true,
                max_tokens: 1024,
            },
            llm,
        ));
        let mut ctrl = UiController::new(
            engine.clone(),
            VoiceController::new(VoiceConfig::default()),
            Arc::new(MockTts::default()),
            Arc::new(MockOverlayWindow::new(true)),
            Arc::new(MockTrayAdapter::new(true)),
        )
        .unwrap_or_else(|e| panic!("ui: {e}"));
        let vm_mute = ctrl
            .handle_command(HudCommand::SubmitText("stop talking back".into()), 10)
            .unwrap_or_else(|e| panic!("mute meta failed: {e}"));
        assert!(vm_mute.tts_muted);
        assert!(ctrl.is_tts_muted());

        let vm_low = ctrl
            .handle_command(HudCommand::SubmitText("lower your effort".into()), 11)
            .unwrap_or_else(|e| panic!("effort meta failed: {e}"));
        assert_eq!(vm_low.reasoning_effort_label, "Low");

        let _ = ctrl
            .handle_command(
                HudCommand::SubmitText("remember that I use vim keybindings".into()),
                12,
            )
            .unwrap_or_else(|e| panic!("remember meta failed: {e}"));
        assert_eq!(
            ctrl.engine_arc().meta_notes(),
            vec!["I use vim keybindings"]
        );

        let _ = ctrl
            .handle_command(HudCommand::SubmitText("forget vim".into()), 13)
            .unwrap_or_else(|e| panic!("forget meta failed: {e}"));
        assert!(ctrl.engine_arc().meta_notes().is_empty());

        let vm_unmute = ctrl
            .handle_command(HudCommand::SubmitText("start talking back".into()), 14)
            .unwrap_or_else(|e| panic!("unmute meta failed: {e}"));
        assert!(!vm_unmute.tts_muted);
    }

    #[test]
    fn open_settings_resets_active_tab_to_model_and_keys() {
        let platform = Arc::new(MockPlatformDriver::new());
        let gate = Arc::new(SafetyGate::new("v022-item7-ui", true, 30));
        let privacy = Arc::new(PrivacyShield::default());
        let cost = Arc::new(
            CostGuard::new(5_000_000, 1_000, None).unwrap_or_else(|e| panic!("cost: {e:?}")),
        );
        let llm = Arc::new(MockLlmTransport::new(LlmPlanResponse {
            assistant_reply: "ok".into(),
            ..Default::default()
        }));
        let engine = Arc::new(AgentEngine::new(
            gate,
            privacy,
            platform,
            cost,
            ProviderConfig {
                kind: LlmProviderKind::OpenRouter,
                endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
                model: "anthropic/claude-sonnet-4".into(),
                api_key: Redacted::new("sk-or-secret".into()),
                prompt_caching: true,
                zero_data_retention: true,
                max_tokens: 1024,
            },
            llm,
        ));
        let mut ctrl = UiController::new(
            engine,
            VoiceController::new(VoiceConfig::default()),
            Arc::new(MockTts::default()),
            Arc::new(MockOverlayWindow::new(true)),
            Arc::new(MockTrayAdapter::new(true)),
        )
        .unwrap_or_else(|e| panic!("ui: {e}"));
        let opened = ctrl
            .handle_command(HudCommand::OpenSettings, 2_050)
            .unwrap_or_else(|e| panic!("open settings failed: {e}"));
        assert!(opened.settings_open);
        assert_eq!(opened.active_settings_tab, SettingsTab::ModelAndKeys);

        let moved = ctrl
            .handle_command(
                HudCommand::SelectSettingsTab(SettingsTab::CostLedger),
                2_051,
            )
            .unwrap_or_else(|e| panic!("select tab failed: {e}"));
        assert_eq!(moved.active_settings_tab, SettingsTab::CostLedger);

        let closed = ctrl
            .handle_command(HudCommand::CloseSettings, 2_052)
            .unwrap_or_else(|e| panic!("close settings failed: {e}"));
        assert!(!closed.settings_open);

        let reopened = ctrl
            .handle_command(HudCommand::OpenSettings, 2_053)
            .unwrap_or_else(|e| panic!("reopen settings failed: {e}"));
        assert!(reopened.settings_open);
        assert_eq!(reopened.active_settings_tab, SettingsTab::ModelAndKeys);
    }

    #[test]
    fn v022_item9_mascot_moods_toggle_and_vector_frame_animation() {
        use crate::{
            MascotMood, OverlayFrameAnimation, OverlayRect, MAX_ANIMATION_FRAMES,
            MAX_FRAME_INTERVAL_MS, MIN_FRAME_INTERVAL_MS,
        };
        use pony_vesper_core::{AgentState, AnnotationKind};
        use pony_vesper_voice::VoiceState;

        assert_eq!(
            MascotMood::derive(&AgentState::Idle, VoiceState::Sleeping, false, false),
            MascotMood::Sleeping
        );
        assert_eq!(
            MascotMood::derive(
                &AgentState::Listening,
                VoiceState::ActiveListening {
                    last_activity_secs: 1
                },
                false,
                false
            ),
            MascotMood::Listening
        );
        assert_eq!(
            MascotMood::derive(
                &AgentState::Planning { retries: 0 },
                VoiceState::ActiveListening {
                    last_activity_secs: 1
                },
                false,
                true
            ),
            MascotMood::Thinking
        );
        assert_eq!(
            MascotMood::derive(
                &AgentState::Executing { generation_id: 1 },
                VoiceState::ActiveListening {
                    last_activity_secs: 1
                },
                false,
                true
            ),
            MascotMood::Working
        );
        assert_eq!(
            MascotMood::derive(
                &AgentState::Paused,
                VoiceState::ActiveListening {
                    last_activity_secs: 1
                },
                false,
                false
            ),
            MascotMood::Asking
        );
        assert_eq!(
            MascotMood::derive(&AgentState::Idle, VoiceState::Sleeping, true, false),
            MascotMood::Asking
        );

        let platform = Arc::new(MockPlatformDriver::new());
        let gate = Arc::new(SafetyGate::new("v022-item9-ui", true, 30));
        let privacy = Arc::new(PrivacyShield::default());
        let cost = Arc::new(
            CostGuard::new(5_000_000, 1_000, None).unwrap_or_else(|e| panic!("cost: {e:?}")),
        );
        let llm = Arc::new(MockLlmTransport::new(LlmPlanResponse {
            assistant_reply: "ok".into(),
            ..Default::default()
        }));
        let engine = Arc::new(AgentEngine::new(
            gate,
            privacy.clone(),
            platform,
            cost,
            ProviderConfig {
                kind: LlmProviderKind::OpenRouter,
                endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
                model: "anthropic/claude-sonnet-4".into(),
                api_key: Redacted::new("sk-or-secret".into()),
                prompt_caching: true,
                zero_data_retention: true,
                max_tokens: 1024,
            },
            llm,
        ));
        let mut ctrl = UiController::new(
            engine,
            VoiceController::new(VoiceConfig::default()),
            Arc::new(MockTts::default()),
            Arc::new(MockOverlayWindow::new(true)),
            Arc::new(MockTrayAdapter::new(true)),
        )
        .unwrap_or_else(|e| panic!("ui: {e}"));

        let initial = ctrl
            .refresh(3_000)
            .unwrap_or_else(|e| panic!("refresh: {e}"));
        assert!(initial.mascot_enabled);
        assert_eq!(initial.mascot_mood, MascotMood::Sleeping);
        let disabled = ctrl
            .handle_command(HudCommand::SetMascotEnabled(false), 3_001)
            .unwrap_or_else(|e| panic!("disable mascot: {e}"));
        assert!(!disabled.mascot_enabled);

        let raw_frames: Vec<_> = (0..(MAX_ANIMATION_FRAMES + 10))
            .map(|i| {
                (
                    AnnotationKind::HighlightBox,
                    OverlayRect {
                        x: i as i32,
                        y: 10,
                        width: 40,
                        height: 20,
                    },
                    0xFFFFFF,
                    format!("frame {i} sk-1234567890abcdefghijklmnop"),
                )
            })
            .collect();
        let anim = OverlayFrameAnimation::new(raw_frames, 5, true, 1_000, &privacy);
        assert_eq!(anim.frame_count(), MAX_ANIMATION_FRAMES);
        assert_eq!(anim.frame_interval_ms(), MIN_FRAME_INTERVAL_MS);
        let f0 = anim
            .frame_at(1_000)
            .unwrap_or_else(|| panic!("expected frame 0"));
        assert!(!f0.label_redacted.contains("sk-1234567890"));
        assert_eq!(
            anim.current_frame_index(1_000 + MIN_FRAME_INTERVAL_MS * 2),
            Some(2)
        );
        assert_eq!(
            anim.current_frame_index(1_000 + MIN_FRAME_INTERVAL_MS * (MAX_ANIMATION_FRAMES as u64)),
            Some(0)
        );

        let oneshot = OverlayFrameAnimation::new(
            vec![
                (
                    AnnotationKind::Arrow,
                    OverlayRect {
                        x: 0,
                        y: 0,
                        width: 10,
                        height: 10,
                    },
                    0x111111,
                    "a".into(),
                ),
                (
                    AnnotationKind::Arrow,
                    OverlayRect {
                        x: 5,
                        y: 5,
                        width: 10,
                        height: 10,
                    },
                    0x111111,
                    "b".into(),
                ),
            ],
            99_999,
            false,
            500,
            &privacy,
        );
        assert_eq!(oneshot.frame_interval_ms(), MAX_FRAME_INTERVAL_MS);
        assert_eq!(
            oneshot.current_frame_index(500 + MAX_FRAME_INTERVAL_MS * 10),
            Some(1)
        );

        ctrl.set_overlay_frame_animation(anim);
        let with_anim = ctrl
            .refresh(3_002)
            .unwrap_or_else(|e| panic!("refresh: {e}"));
        assert_eq!(
            with_anim.overlay_animation_frame_count,
            MAX_ANIMATION_FRAMES
        );

        let cleared = ctrl
            .handle_command(HudCommand::ClearAnnotations, 3_003)
            .unwrap_or_else(|e| panic!("clear: {e}"));
        assert_eq!(cleared.overlay_animation_frame_count, 0);
    }
}
