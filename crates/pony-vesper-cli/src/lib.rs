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
pub mod tinyasr_download;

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
#[cfg(not(feature = "os-native"))]
use pony_vesper_platform::MockPlatformDriver;
#[cfg(feature = "os-native")]
use pony_vesper_platform::NativePlatformDriver;
use pony_vesper_platform::{overlay_policy_for, OsBackendKind, PlatformDriver};
#[cfg(not(all(feature = "os-native", target_os = "windows")))]
use pony_vesper_platform::{MockOverlayWindow, MockTrayAdapter};
use pony_vesper_safety::{
    DiagLevel, DiagnosticsSink, NoopDiagnosticsSink, PrivacyShield, Redacted, SafetyGate,
    ShutdownToken,
};
use pony_vesper_ui::{HudViewModel, MicMode, UiController, UiError, DEFAULT_VAD_END_GRACE_MS};
#[cfg(not(feature = "os-native"))]
use pony_vesper_voice::MockTts;
#[cfg(feature = "os-native")]
use pony_vesper_voice::NativeTtsEngine;
use pony_vesper_voice::{TinyAsrConfig, TtsEngine, VoiceConfig, VoiceController};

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
    /// Pre-filtered non-secret environment variables safe to forward to OS child processes.
    pub safe_child_env: Vec<(String, String)>,
    /// Optional explicit local TinyASR model/VAD paths for CPU-only offline microphone transcription.
    pub tinyasr: Option<TinyAsrConfig>,
    /// Optional models directory for automatic pinned-SHA256 TinyASR + Silero VAD download.
    pub tinyasr_models_dir: Option<PathBuf>,
    /// Optional preferred TinyASR language hint (e.g. `zh`, `en`, `ja`, `ko`, `yue`).
    pub tinyasr_language: Option<String>,
    /// Microphone activation mode (wake word, hold-to-talk, or toggle-tap).
    pub mic_mode: MicMode,
    /// Trailing silence grace window (ms) before finalizing voice capture.
    pub vad_end_grace_ms: u32,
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
            .field("tinyasr", &self.tinyasr)
            .field("tinyasr_models_dir", &self.tinyasr_models_dir)
            .field("tinyasr_language", &self.tinyasr_language)
            .field("mic_mode", &self.mic_mode)
            .field("vad_end_grace_ms", &self.vad_end_grace_ms)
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
            safe_child_env: Vec::new(),
            tinyasr: None,
            tinyasr_models_dir: None,
            tinyasr_language: None,
            mic_mode: MicMode::WakeWord,
            vad_end_grace_ms: DEFAULT_VAD_END_GRACE_MS,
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

    #[cfg(feature = "os-native")]
    let platform: Arc<dyn PlatformDriver> =
        Arc::new(NativePlatformDriver::with_safe_env_and_privacy(
            config.safe_child_env.clone(),
            Arc::clone(&privacy),
        ));
    #[cfg(not(feature = "os-native"))]
    let platform: Arc<dyn PlatformDriver> = Arc::new(MockPlatformDriver::new());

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
            ..Default::default()
        }));

    let engine = Arc::new(AgentEngine::new_with_shared_config(
        gate,
        privacy,
        platform,
        cost,
        shared_provider,
        llm,
    ));
    if let Some(cfg_path) = config.config_path.as_ref() {
        if let Some(parent) = cfg_path.parent() {
            if !parent.as_os_str().is_empty() {
                let shortcuts_path = parent.join("shortcuts.md");
                load_optional_shortcuts_file(&shortcuts_path, &engine, &config.diagnostics);
            }
        }
    }
    Ok(engine)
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
        safe_child_env: config.safe_child_env.clone(),
        tinyasr: None,
        tinyasr_models_dir: None,
        tinyasr_language: None,
        mic_mode: config.mic_mode,
        vad_end_grace_ms: config.vad_end_grace_ms,
    };

    let engine = build_engine(&mcp_cfg, now_secs())?;
    let server = McpServer::new(engine).with_diagnostics(config.diagnostics.clone());
    server.serve_stdio_with_shutdown(reader, writer, shutdown, now_secs)?;
    Ok(())
}

/// Safely loads an optional user `shortcuts.md` file using no-follow open flags,
/// post-open `fstat` regular-file verification (no TOCTOU), and a 64 KiB read cap.
fn load_optional_shortcuts_file(
    path: &std::path::Path,
    engine: &AgentEngine,
    diagnostics: &Arc<dyn DiagnosticsSink>,
) {
    use std::io::Read;
    const MAX_SHORTCUTS_BYTES: u64 = 64 * 1024;
    let Ok(pre_meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        diagnostics.emit(
            DiagLevel::Warn,
            "pony-vesper-cli",
            "ignoring shortcuts.md: must be a regular non-symlink file",
        );
        return;
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0o400_000;
        const O_NONBLOCK: i32 = 0o4_000;
        opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0o100_000;
        const O_NONBLOCK: i32 = 0o4_000;
        opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0x0100;
        const O_NONBLOCK: i32 = 0x0004;
        opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let Ok(file) = opts.open(path) else {
        diagnostics.emit(
            DiagLevel::Warn,
            "pony-vesper-cli",
            "ignoring shortcuts.md: failed to open regular file safely",
        );
        return;
    };
    let Ok(fd_meta) = file.metadata() else {
        return;
    };
    if fd_meta.file_type().is_symlink() || !fd_meta.file_type().is_file() {
        diagnostics.emit(
            DiagLevel::Warn,
            "pony-vesper-cli",
            "ignoring shortcuts.md: opened descriptor is not a regular file",
        );
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fd_meta.dev(), fd_meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
            diagnostics.emit(
                DiagLevel::Warn,
                "pony-vesper-cli",
                "ignoring shortcuts.md: file changed during open",
            );
            return;
        }
    }

    let mut buf = Vec::new();
    if file
        .take(MAX_SHORTCUTS_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
    {
        diagnostics.emit(
            DiagLevel::Warn,
            "pony-vesper-cli",
            "ignoring shortcuts.md: failed to read file",
        );
        return;
    }
    if buf.len() as u64 > MAX_SHORTCUTS_BYTES {
        diagnostics.emit(
            DiagLevel::Warn,
            "pony-vesper-cli",
            "ignoring shortcuts.md: exceeds 64 KiB safety limit",
        );
        return;
    }
    match String::from_utf8(buf) {
        Ok(text) => {
            if let Ok(count) = engine.load_shortcuts_markdown(&text) {
                if count > 0 {
                    diagnostics.emit(
                        DiagLevel::Warn,
                        "pony-vesper-cli",
                        &format!("loaded {count} user shortcuts from shortcuts.md"),
                    );
                }
            }
        }
        Err(_) => {
            diagnostics.emit(
                DiagLevel::Warn,
                "pony-vesper-cli",
                "ignoring shortcuts.md: file is not valid UTF-8",
            );
        }
    }
}

/// Builds a headless-testable `UiController` from explicit `AppConfig`.
///
/// Note: hosts expecting out-of-band confirmation cards in HUD mode should set
/// `config.has_interactive_ui = true` (default is `false` for fail-closed headless safety).
pub fn build_hud_controller(config: &AppConfig, now_secs: u64) -> Result<UiController, AppError> {
    let engine = build_engine(config, now_secs)?;
    let voice = VoiceController::new(config.voice.clone());

    #[cfg(feature = "os-native")]
    let tts: Arc<dyn TtsEngine> = Arc::new(NativeTtsEngine::with_safe_env(
        config.safe_child_env.clone(),
    ));
    #[cfg(not(feature = "os-native"))]
    let tts: Arc<dyn TtsEngine> = Arc::new(MockTts::default());

    let _policy = overlay_policy_for(config.os_backend);
    #[cfg(all(feature = "os-native", target_os = "windows"))]
    let overlay: Arc<dyn pony_vesper_platform::OverlayWindowExt> =
        Arc::new(pony_vesper_platform::Win32OverlayWindow::unbound());
    #[cfg(not(all(feature = "os-native", target_os = "windows")))]
    let overlay: Arc<dyn pony_vesper_platform::OverlayWindowExt> =
        // Fail safe: without a bound native OS overlay handle, require CaptureHideGuard.
        Arc::new(MockOverlayWindow::new(false));

    #[cfg(all(feature = "os-native", target_os = "windows"))]
    let tray: Arc<dyn pony_vesper_platform::TrayAdapter> =
        Arc::new(pony_vesper_platform::Win32TrayAdapter::new());
    #[cfg(not(all(feature = "os-native", target_os = "windows")))]
    let tray: Arc<dyn pony_vesper_platform::TrayAdapter> = Arc::new(MockTrayAdapter::new(true));

    #[cfg(all(feature = "os-native", target_os = "windows"))]
    let ink_overlay: Arc<dyn pony_vesper_platform::InkOverlayExt> =
        Arc::new(pony_vesper_platform::Win32InkOverlay::new());
    #[cfg(not(all(feature = "os-native", target_os = "windows")))]
    let ink_overlay: Arc<dyn pony_vesper_platform::InkOverlayExt> =
        Arc::new(pony_vesper_platform::NoopInkOverlay);

    let mut controller = UiController::new(engine, voice, tts, overlay, tray)?
        .with_ink_overlay(ink_overlay)
        .with_diagnostics(config.diagnostics.clone())
        .with_mic_settings(config.mic_mode, config.vad_end_grace_ms);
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

#[cfg(all(feature = "gpui-native", feature = "os-native", feature = "tinyasr"))]
fn spawn_voice_capture_worker(
    controller: Arc<Mutex<UiController>>,
    explicit_cfg: Option<TinyAsrConfig>,
    models_dir: Option<PathBuf>,
    language: Option<String>,
    safe_env: Vec<(String, String)>,
    diagnostics: Arc<dyn DiagnosticsSink>,
    shutdown: ShutdownToken,
) {
    use pony_vesper_platform::{NativeAudioInput, CAPTURE_FRAME_SAMPLES};
    use pony_vesper_voice::{
        compute_pcm16_rms_normalized, TinyAsrEngine, VadConfig, VoiceCaptureAccumulator,
        VoiceCaptureEvent, VoiceState,
    };

    let _ = std::thread::Builder::new()
        .name("pony-vesper-mic".into())
        .spawn(move || {
            let set_status = |msg: &str| {
                if let Ok(mut ctrl) = controller.lock() {
                    ctrl.set_voice_status(msg);
                }
            };

            let resolved_cfg = match explicit_cfg {
                Some(cfg) => cfg,
                None => {
                    let Some(dir) = models_dir else {
                        set_status("TinyASR not configured");
                        return;
                    };
                    set_status("Checking TinyASR models...");
                    match tinyasr_download::ensure_tinyasr_models(
                        &dir,
                        language.as_deref(),
                        |status| {
                            set_status(status);
                        },
                    ) {
                        Ok(cfg) => cfg,
                        Err(err) => {
                            diagnostics.emit(
                                DiagLevel::Warn,
                                "pony-vesper-voice",
                                &format!("TinyASR auto-download failed: {err}"),
                            );
                            set_status("TinyASR download failed");
                            return;
                        }
                    }
                }
            };

            set_status("Loading TinyASR...");
            let asr = match TinyAsrEngine::load(&resolved_cfg) {
                Ok(engine) => {
                    set_status("TinyASR Ready");
                    engine
                }
                Err(err) => {
                    diagnostics.emit(
                        DiagLevel::Warn,
                        "pony-vesper-voice",
                        &format!("TinyASR disabled: {err}"),
                    );
                    set_status("TinyASR load failed");
                    return;
                }
            };

            let mut mic = match NativeAudioInput::open_default(&safe_env) {
                Ok(m) => m,
                Err(err) => {
                    diagnostics.emit(
                        DiagLevel::Warn,
                        "pony-vesper-voice",
                        &format!("microphone capture unavailable: {err}"),
                    );
                    return;
                }
            };

            let mut acc = VoiceCaptureAccumulator::new(
                VadConfig::default(),
                CAPTURE_FRAME_SAMPLES,
                25, // ~500 ms partial preview interval at 20 ms/frame
            );
            let mut frame = vec![0i16; CAPTURE_FRAME_SAMPLES];

            let worker_busy = controller
                .lock()
                .map(|c| c.worker_busy_arc())
                .unwrap_or_else(|_| Arc::new(std::sync::atomic::AtomicBool::new(false)));
            let mut rms_frame_tick: u8 = 0;
            let mut last_rms_pct: u8 = 0;
            while !shutdown.is_cancelled() {
                let is_muted = controller
                    .lock()
                    .map(|mut c| {
                        let muted = c.voice_state() == VoiceState::Muted;
                        if muted {
                            c.set_mic_rms_level(0.0);
                        }
                        muted
                    })
                    .unwrap_or(true);
                if is_muted {
                    acc.reset();
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                }

                let n = match mic.read_frame(&mut frame) {
                    Ok(n) if n > 0 => n,
                    Ok(_) => continue,
                    Err(err) => {
                        diagnostics.emit(
                            DiagLevel::Warn,
                            "pony-vesper-voice",
                            &format!("microphone frame error: {err}"),
                        );
                        std::thread::sleep(std::time::Duration::from_millis(200));
                        continue;
                    }
                };

                rms_frame_tick = rms_frame_tick.wrapping_add(1);
                if rms_frame_tick % 4 == 0 {
                    let rms = compute_pcm16_rms_normalized(&frame[..n]);
                    let pct = (rms.clamp(0.0, 1.0) * 100.0).round() as u8;
                    if pct != last_rms_pct {
                        last_rms_pct = pct;
                        if let Ok(mut ctrl) = controller.lock() {
                            ctrl.set_mic_rms_level(rms);
                        }
                    }
                }

                match acc.push_frame(&frame[..n], &asr) {
                    Ok(Some(VoiceCaptureEvent::Partial(text))) => {
                        let engine_opt = controller.lock().ok().map(|mut ctrl| {
                            let _ = ctrl.on_voice_partial(&text, now_utc_secs());
                            ctrl.engine_arc()
                        });
                        if let Some(engine) = engine_opt {
                            if !worker_busy.load(std::sync::atomic::Ordering::Acquire) {
                                // Strictly read-only speculative preview (never executes side effects).
                                let _ = engine.prepare_early_start_partial(&text);
                            }
                        }
                    }
                    Ok(Some(VoiceCaptureEvent::Final(text))) => {
                        let now = now_utc_secs();
                        let prepared = controller.lock().ok().and_then(|mut ctrl| {
                            let engine = ctrl.engine_arc();
                            let tts = ctrl.tts_arc();
                            ctrl.prepare_voice_final(&text, now)
                                .map(|(cmd, src)| (engine, tts, cmd, src))
                        });
                        if let Some((engine, tts, cmd, src)) = prepared {
                            // Urgent "stop"/"cancel" must ALWAYS trigger kill-switch immediately,
                            // never be swallowed into `steering_queue` while a goal is running.
                            if engine.is_urgent_stop_command(&cmd) {
                                if let Ok(mut c) = controller.lock() {
                                    let _ = c.handle_command(
                                        pony_vesper_ui::HudCommand::GlobalInterrupt,
                                        now_utc_secs(),
                                    );
                                } else {
                                    engine.global_kill_switch();
                                }
                            } else if engine.is_running_goal()
                                || worker_busy.swap(true, std::sync::atomic::Ordering::AcqRel)
                            {
                                engine.steer_active_goal(&cmd);
                            } else {
                                struct BusyGuard(Arc<std::sync::atomic::AtomicBool>);
                                impl Drop for BusyGuard {
                                    fn drop(&mut self) {
                                        self.0.store(false, std::sync::atomic::Ordering::Release);
                                    }
                                }
                                let guard = BusyGuard(Arc::clone(&worker_busy));
                                let ctrl_bg = Arc::clone(&controller);
                                let run_epoch =
                                    ctrl_bg.lock().map(|c| c.begin_run_epoch()).unwrap_or(0);
                                let diag_bg = Arc::clone(&diagnostics);
                                let spawn_res = std::thread::Builder::new()
                                    .name("vesper-voice-agent".into())
                                    .spawn(move || {
                                        let ctrl_prog = Arc::clone(&ctrl_bg);
                                        let res = engine.run_multistep_goal(
                                            &cmd,
                                            src,
                                            now,
                                            pony_vesper_core::DEFAULT_MAX_MULTISTEP_TURNS,
                                            50_000,
                                            move |ev| {
                                                if let Ok(mut c) = ctrl_prog.lock() {
                                                    c.apply_multistep_progress_for_epoch(
                                                        run_epoch, &ev,
                                                    );
                                                }
                                            },
                                        );
                                        let speak_opt = ctrl_bg.lock().ok().and_then(|mut c| {
                                            c.finish_multistep_result_for_epoch(
                                                run_epoch,
                                                res,
                                                true,
                                                now_utc_secs(),
                                            )
                                        });
                                        // Release busy guard BEFORE blocking TTS playback so new commands aren't misrouted.
                                        drop(guard);
                                        let still_current = ctrl_bg
                                            .lock()
                                            .map(|c| c.is_run_epoch_current(run_epoch))
                                            .unwrap_or(false);
                                        if still_current {
                                            if let Some(reply) = speak_opt {
                                                if let Err(err) = tts.speak(&reply) {
                                                    diag_bg.emit(
                                                        DiagLevel::Warn,
                                                        "pony-vesper-ui",
                                                        &format!("TTS speak failed: {err}"),
                                                    );
                                                }
                                            }
                                        }
                                    });
                                if let Err(err) = spawn_res {
                                    diagnostics.emit(
                                        DiagLevel::Warn,
                                        "pony-vesper-voice",
                                        &format!("failed to spawn voice agent worker: {err}"),
                                    );
                                }
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(err) => {
                        diagnostics.emit(
                            DiagLevel::Warn,
                            "pony-vesper-voice",
                            &format!("TinyASR transcription error: {err}"),
                        );
                    }
                }
            }
        });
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
        #[cfg(all(feature = "os-native", feature = "tinyasr"))]
        if config.tinyasr.is_some() || config.tinyasr_models_dir.is_some() {
            spawn_voice_capture_worker(
                Arc::clone(&shared),
                config.tinyasr.clone(),
                config.tinyasr_models_dir.clone(),
                config.tinyasr_language.clone(),
                config.safe_child_env.clone(),
                config.diagnostics.clone(),
                shutdown.clone(),
            );
        }
        pony_vesper_ui::gpui_app::run_gpui_hud(shared, shutdown.clone());
        shutdown.cancel();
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
            mic_mode: MicMode::ToggleTap,
            vad_end_grace_ms: 1_200,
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
