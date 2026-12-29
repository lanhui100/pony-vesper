//! Settings ViewModel with strict secret masking (never stores or renders raw API keys).

use std::fmt;

use pony_vesper_core::is_zdr_verified_endpoint;

pub const MIN_DAILY_BUDGET_MICROS: u64 = 10_000; // $0.01
pub const MAX_DAILY_BUDGET_MICROS: u64 = 100_000_000; // $100.00

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsError {
    BudgetOutOfRange,
    InvalidWakeWord,
    EndpointNotZdrVerified,
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BudgetOutOfRange => write!(f, "daily budget must be between $0.01 and $100.00"),
            Self::InvalidWakeWord => write!(f, "wake word must be 2..=32 ASCII/Unicode word chars"),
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsViewModel {
    pub endpoint_url: String,
    pub model: String,
    pub zero_data_retention: bool,
    pub daily_budget_micros: u64,
    pub wake_word: String,
    pub sleep_timeout_secs: u64,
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
        Ok(())
    }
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
    if draft.zero_data_retention && !is_zdr_verified_endpoint(&draft.endpoint_url) {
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
        };
        assert_eq!(
            SettingsViewModel::from_masked(bad, 42),
            Err(SettingsError::EndpointNotZdrVerified)
        );

        let good = SettingsDraft {
            endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
            model: "anthropic/claude-sonnet-4".into(),
            zero_data_retention: true,
            daily_budget_micros: 5_000_000,
            wake_word: "vesper".into(),
            sleep_timeout_secs: 30,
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
}
