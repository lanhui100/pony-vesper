#![forbid(unsafe_code)]

//! Embeddable library facade for Pony-Vesper:
//! - Exposes explicit `AppConfig`, structured `AppError`, and composable entrypoints
//!   (`build_engine`, `run_mcp`, `build_hud_controller`, `run_hud`) for Super App integration.
//! - Standalone CLI argument parsing and dispatch (`CliMode`, `parse_args`, `run_cli`) are
//!   strictly isolated behind `#[cfg(feature = "cli")]`.
//! - Zero `std::env` reads, zero global logging/runtime initialization, zero `process::exit`,
//!   and zero direct `stdout`/`stderr` writes.

pub mod config_store;
pub mod http_llm;

#[cfg(feature = "self-update")]
pub mod self_update;

use std::fmt;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use pony_vesper_core::{AgentEngine, CostError, CostGuard, LlmProviderKind, ProviderConfig};
#[cfg(not(feature = "http-llm"))]
use pony_vesper_core::{LlmPlanResponse, MockLlmTransport};
use pony_vesper_mcp::McpServer;
use pony_vesper_platform::{
    overlay_policy_for, MockOverlayWindow, MockPlatformDriver, MockTrayAdapter, OsBackendKind,
};
use pony_vesper_safety::{
    DiagLevel, DiagnosticsSink, NoopDiagnosticsSink, PrivacyShield, Redacted, SafetyGate,
    ShutdownToken,
};
use pony_vesper_ui::{HudViewModel, UiController, UiError};
use pony_vesper_voice::{MockTts, VoiceConfig, VoiceController};

pub const DEFAULT_DAILY_BUDGET_MICROS: u64 = 5_000_000; // $5.00/day
pub const DEFAULT_CONFIRMATION_TTL_SECS: u64 = 30;

/// Explicit runtime configuration injected by the host application or thin `main.rs`.
pub struct AppConfig {
    pub session_id: String,
    pub has_interactive_ui: bool,
    pub confirmation_ttl_secs: u64,
    pub daily_budget_micros: u64,
    pub provider: ProviderConfig,
    pub voice: VoiceConfig,
    pub os_backend: OsBackendKind,
    pub diagnostics: Arc<dyn DiagnosticsSink>,
    /// Optional path for persisting non-secret `SettingsDraft` values (never API keys).
    pub config_path: Option<PathBuf>,
}

impl fmt::Debug for AppConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppConfig")
            .field("session_id", &self.session_id)
            .field("has_interactive_ui", &self.has_interactive_ui)
            .field("confirmation_ttl_secs", &self.confirmation_ttl_secs)
            .field("daily_budget_micros", &self.daily_budget_micros)
            .field("provider", &self.provider)
            .field("voice", &self.voice)
            .field("os_backend", &self.os_backend)
            .field("config_path", &self.config_path)
            .finish_non_exhaustive()
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            session_id: "pony-vesper-embedded".to_string(),
            has_interactive_ui: false,
            confirmation_ttl_secs: DEFAULT_CONFIRMATION_TTL_SECS,
            daily_budget_micros: DEFAULT_DAILY_BUDGET_MICROS,
            provider: ProviderConfig {
                kind: LlmProviderKind::OpenRouter,
                endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
                model: "anthropic/claude-sonnet-4".into(),
                api_key: Redacted::new(String::new()),
                prompt_caching: true,
                zero_data_retention: true,
                max_tokens: 1024,
            },
            voice: VoiceConfig::default(),
            os_backend: OsBackendKind::Headless,
            diagnostics: Arc::new(NoopDiagnosticsSink),
            config_path: None,
        }
    }
}

/// Structured top-level error type for host applications embedding Pony-Vesper.
#[derive(Debug)]
pub enum AppError {
    Cost(CostError),
    Ui(UiError),
    Io(io::Error),
    #[cfg(feature = "self-update")]
    Update(pony_vesper_core::UpdateError),
    #[cfg(feature = "cli")]
    InvalidArgs(String),
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cost(e) => write!(f, "cost guard error: {e}"),
            Self::Ui(e) => write!(f, "HUD controller error: {e}"),
            Self::Io(e) => write!(f, "stdio I/O error: {e}"),
            #[cfg(feature = "self-update")]
            Self::Update(e) => write!(f, "update check error: {e}"),
            #[cfg(feature = "cli")]
            Self::InvalidArgs(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for AppError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Cost(e) => Some(e),
            Self::Ui(e) => Some(e),
            Self::Io(e) => Some(e),
            #[cfg(feature = "self-update")]
            Self::Update(e) => Some(e),
            #[cfg(feature = "cli")]
            Self::InvalidArgs(_) => None,
        }
    }
}

impl From<CostError> for AppError {
    fn from(e: CostError) -> Self {
        Self::Cost(e)
    }
}

impl From<UiError> for AppError {
    fn from(e: UiError) -> Self {
        Self::Ui(e)
    }
}

#[cfg(feature = "self-update")]
impl From<pony_vesper_core::UpdateError> for AppError {
    fn from(e: pony_vesper_core::UpdateError) -> Self {
        Self::Update(e)
    }
}

impl From<io::Error> for AppError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Returns current UTC unix timestamp in seconds.
pub fn now_utc_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Assembles an `AgentEngine` strictly from explicit `AppConfig`.
pub fn build_engine(config: &AppConfig, now_secs: u64) -> Result<Arc<AgentEngine>, AppError> {
    let gate = Arc::new(SafetyGate::new(
        config.session_id.clone(),
        config.has_interactive_ui,
        config.confirmation_ttl_secs,
    ));
    let privacy = Arc::new(PrivacyShield::default());
    let platform = Arc::new(MockPlatformDriver::new());
    let cost = Arc::new(
        CostGuard::new(config.daily_budget_micros, now_secs, None)?
            .with_diagnostics(config.diagnostics.clone()),
    );
    let shared_provider = Arc::new(Mutex::new(config.provider.clone()));

    #[cfg(feature = "http-llm")]
    let llm: Arc<dyn pony_vesper_core::LlmTransport> =
        Arc::new(http_llm::DynamicHttpLlmTransport::new(
            Arc::clone(&shared_provider),
            pony_vesper_core::HttpTransportConfig::default(),
            Arc::clone(&privacy),
            http_llm::UreqHttpExecutor::new(),
        ));

    #[cfg(not(feature = "http-llm"))]
    let llm: Arc<dyn pony_vesper_core::LlmTransport> =
        Arc::new(MockLlmTransport::new(LlmPlanResponse {
            assistant_reply: "Ready (offline mock transport)".into(),
            proposed_action: None,
            actual_cost_micros: Some(0),
        }));

    Ok(Arc::new(AgentEngine::new_with_shared_config(
        gate,
        privacy,
        platform,
        cost,
        shared_provider,
        llm,
    )))
}

/// Runs the strictly headless MCP JSON-RPC 2.0 server over caller-provided I/O streams
/// until EOF or `shutdown.is_cancelled()`.
pub fn run_mcp<R: BufRead, W: Write>(
    config: &AppConfig,
    reader: R,
    writer: W,
    shutdown: &ShutdownToken,
    mut now_secs: impl FnMut() -> u64,
) -> Result<(), AppError> {
    // Strictly headless invariant: MCP mode never enables interactive UI.
    let mcp_cfg = AppConfig {
        session_id: config.session_id.clone(),
        has_interactive_ui: false,
        confirmation_ttl_secs: config.confirmation_ttl_secs,
        daily_budget_micros: config.daily_budget_micros,
        provider: config.provider.clone(),
        voice: config.voice.clone(),
        os_backend: config.os_backend,
        diagnostics: config.diagnostics.clone(),
        config_path: None,
    };

    let engine = build_engine(&mcp_cfg, now_secs())?;
    let server = McpServer::new(engine).with_diagnostics(config.diagnostics.clone());
    server.serve_stdio_with_shutdown(reader, writer, shutdown, now_secs)?;
    Ok(())
}

/// Builds a headless-testable `UiController` from explicit `AppConfig`.
///
/// Note: hosts expecting out-of-band confirmation cards in HUD mode should set
/// `config.has_interactive_ui = true` (default is `false` for fail-closed headless safety).
pub fn build_hud_controller(config: &AppConfig, now_secs: u64) -> Result<UiController, AppError> {
    let engine = build_engine(config, now_secs)?;
    let voice = VoiceController::new(config.voice.clone());
    let tts = Arc::new(MockTts::default());
    let policy = overlay_policy_for(config.os_backend);
    let overlay = Arc::new(MockOverlayWindow::new(
        policy.supports_native_capture_exclusion,
    ));
    let tray = Arc::new(MockTrayAdapter::new(true));

    let mut controller = UiController::new(engine, voice, tts, overlay, tray)?
        .with_diagnostics(config.diagnostics.clone());
    if let Some(save_path) = config.config_path.clone() {
        let diag = config.diagnostics.clone();
        controller = controller.with_settings_callback(Arc::new(move |draft| {
            if let Err(e) = config_store::save_settings(&save_path, draft) {
                diag.emit(
                    DiagLevel::Warn,
                    "pony-vesper-cli",
                    &format!("failed to persist settings: {e}"),
                );
            }
        }));
    }
    Ok(controller)
}

/// Runs HUD mode: launches native GPUI `=0.3.0` window when `gpui-native` is enabled,
/// or refreshes and returns the deterministic `HudViewModel` otherwise.
/// Honors `shutdown` before launching any native event loop.
pub fn run_hud(
    config: &AppConfig,
    shutdown: &ShutdownToken,
    now_secs: u64,
) -> Result<HudViewModel, AppError> {
    let mut controller = build_hud_controller(config, now_secs)?;
    let vm = controller.refresh(now_secs)?;

    #[cfg(feature = "gpui-native")]
    if !shutdown.is_cancelled() {
        let shared = Arc::new(std::sync::Mutex::new(controller));
        pony_vesper_ui::gpui_app::run_gpui_hud(shared, shutdown.clone());
    }

    #[cfg(not(feature = "gpui-native"))]
    let _ = shutdown;

    Ok(vm)
}

/// CLI execution modes parsed from host argument iterators (isolated behind `feature = "cli"`).
#[cfg(feature = "cli")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliMode {
    Hud,
    Mcp,
    Help,
    Version,
    CheckUpdate,
}

/// Pure argument parser (never touches `std::env::args()`; isolated behind `feature = "cli"`).
#[cfg(feature = "cli")]
pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<CliMode, AppError> {
    let mut iter = args.into_iter().skip(1);
    match iter.next().as_deref() {
        None | Some("--hud") => {
            if let Some(extra) = iter.next() {
                return Err(AppError::InvalidArgs(format!(
                    "unexpected argument: {extra}"
                )));
            }
            Ok(CliMode::Hud)
        }
        Some("--mcp") => {
            if let Some(extra) = iter.next() {
                return Err(AppError::InvalidArgs(format!(
                    "unexpected argument: {extra}"
                )));
            }
            Ok(CliMode::Mcp)
        }
        Some("--help" | "-h") => Ok(CliMode::Help),
        Some("--version" | "-V") => Ok(CliMode::Version),
        Some("--check-update") => Ok(CliMode::CheckUpdate),
        Some(other) => Err(AppError::InvalidArgs(format!("unknown option: {other}"))),
    }
}

/// Explicit standalone CLI runner taking injected streams and pre-loaded config
/// so `src/main.rs` remains a minimal (<30 lines) shell.
#[cfg(feature = "cli")]
pub fn run_cli<I, R, W, E>(
    args: I,
    mut base_config: AppConfig,
    reader: R,
    mut stdout: W,
    mut stderr: E,
    shutdown: &ShutdownToken,
) -> Result<(), AppError>
where
    I: IntoIterator<Item = String>,
    R: BufRead,
    W: Write,
    E: Write,
{
    match parse_args(args)? {
        CliMode::Mcp => {
            base_config.has_interactive_ui = false;
            run_mcp(&base_config, reader, stdout, shutdown, now_utc_secs)
        }
        CliMode::Hud => {
            base_config.has_interactive_ui = true;
            let vm = run_hud(&base_config, shutdown, now_utc_secs())?;
            let _ = writeln!(
                stderr,
                "[pony-vesper] HUD ready (state={}, cost={})",
                vm.state_label, vm.cost_display
            );
            Ok(())
        }
        CliMode::CheckUpdate => {
            #[cfg(feature = "self-update")]
            {
                let receipt = self_update::check_now(env!("CARGO_PKG_VERSION"))?;
                writeln!(stdout, "{}", self_update::receipt_to_json(&receipt))?;
                Ok(())
            }
            #[cfg(not(feature = "self-update"))]
            {
                let _ = &mut stdout;
                Err(AppError::InvalidArgs(
                    "--check-update 需要以 --features self-update 构建（默认构建保持纯 std 零外部依赖）"
                        .into(),
                ))
            }
        }
        CliMode::Help => {
            writeln!(
                stdout,
                "pony-vesper {} - Usage: pony-vesper [--hud | --mcp | --check-update | --help | --version]",
                env!("CARGO_PKG_VERSION")
            )?;
            Ok(())
        }
        CliMode::Version => {
            writeln!(stdout, "pony-vesper {}", env!("CARGO_PKG_VERSION"))?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pony_vesper_ui::{HudCommand, SettingsDraft};

    #[cfg(feature = "cli")]
    #[test]
    fn cli_arg_parsing_validates_modes_and_rejects_unknown_flags() {
        assert_eq!(parse_args(["pony-vesper".into()]).ok(), Some(CliMode::Hud));
        assert_eq!(
            parse_args(["pony-vesper".into(), "--mcp".into()]).ok(),
            Some(CliMode::Mcp)
        );
        assert_eq!(
            parse_args(["pony-vesper".into(), "--hud".into()]).ok(),
            Some(CliMode::Hud)
        );
        assert!(parse_args(["pony-vesper".into(), "--unknown".into()]).is_err());
        assert!(parse_args(["pony-vesper".into(), "--mcp".into(), "extra".into()]).is_err());
    }

    #[test]
    fn run_mcp_honors_external_shutdown_token_and_app_config_redacts_debug() {
        let mut cfg = AppConfig::default();
        cfg.provider.api_key = Redacted::new("sk-or-secret-999".into());
        assert!(!format!("{cfg:?}").contains("sk-or-secret-999"));

        let shutdown = ShutdownToken::new();
        shutdown.cancel();

        let input = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n";
        let mut output = Vec::new();
        let res = run_mcp(&cfg, &input[..], &mut output, &shutdown, || 1_000);
        assert!(res.is_ok());
        assert!(
            output.is_empty(),
            "cancelled shutdown token must exit before processing frames"
        );
    }

    #[test]
    fn hud_controller_persists_non_secret_settings_via_config_path() {
        let dir = std::env::temp_dir().join(format!(
            "pony_vesper_hud_persist_test_{}",
            std::process::id()
        ));
        let path = dir.join("settings.json");
        let _ = std::fs::remove_dir_all(&dir);

        let cfg = AppConfig {
            has_interactive_ui: true,
            config_path: Some(path.clone()),
            ..AppConfig::default()
        };
        let mut ui = build_hud_controller(&cfg, 1_000).unwrap_or_else(|e| panic!("init: {e}"));
        let draft = SettingsDraft {
            endpoint_url: "https://api.openai.com/v1/chat/completions".into(),
            model: "gpt-4o".into(),
            zero_data_retention: true,
            daily_budget_micros: 9_000_000,
            wake_word: "vesper".into(),
            sleep_timeout_secs: 60,
        };
        let _ = ui
            .handle_command(
                HudCommand::ApplySettings {
                    draft: draft.clone(),
                    new_api_key: Some(Redacted::new("sk-proj-never-written-123456".into())),
                },
                1_001,
            )
            .unwrap_or_else(|e| panic!("apply settings: {e}"));

        let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read: {e}"));
        assert!(!raw.contains("never-written-123456"));
        let loaded = config_store::load_settings(&path)
            .unwrap_or_else(|e| panic!("load: {e}"))
            .unwrap_or_else(|| panic!("expected saved settings"));
        assert_eq!(loaded, draft);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
