#![forbid(unsafe_code)]
#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

use pony_vesper_cli::{
    config_store::{apply_settings_draft_to_config, default_config_path_from, load_settings},
    now_utc_secs, run_hud, AppConfig,
};
use pony_vesper_core::{LlmProviderKind, SecretKeyId};
use pony_vesper_platform::{detect_os_backend_from, SAFE_CHILD_ENV_ALLOWLIST};
use pony_vesper_safety::{DiagLevel, DiagnosticsSink, PrivacyShield, Redacted, ShutdownToken};
use pony_vesper_voice::{discover_tinyasr_in_dir, TinyAsrConfig};
use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};

/// Redacting diagnostics sink that appends to a temp log file so fatal startup or window-open
/// errors remain observable under Windows `windows_subsystem = "windows"` without panicking.
struct DesktopLogSink {
    log_path: PathBuf,
    privacy: PrivacyShield,
}

impl DesktopLogSink {
    fn new() -> Self {
        Self {
            log_path: std::env::temp_dir().join("pony-vesper-desktop.log"),
            privacy: PrivacyShield::default(),
        }
    }
}

impl DiagnosticsSink for DesktopLogSink {
    fn emit(&self, lvl: DiagLevel, tgt: &'static str, msg: &str) {
        let safe = self.privacy.redact_text(msg);
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)
        {
            let _ = writeln!(file, "[{tgt}][{lvl:?}] {safe}");
        }
        #[cfg(debug_assertions)]
        eprintln!("[{tgt}][{lvl:?}] {safe}");
    }
}

fn read_non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn collect_safe_child_env() -> Vec<(String, String)> {
    let mut env = Vec::new();
    for &key in SAFE_CHILD_ENV_ALLOWLIST {
        if let Some(val) = read_non_empty_env(key) {
            env.push((key.to_string(), val));
        }
    }
    env
}

fn resolve_api_key_for(kind: LlmProviderKind) -> String {
    SecretKeyId::LlmApiKey(kind)
        .env_var_name()
        .ok()
        .as_deref()
        .and_then(read_non_empty_env)
        .or_else(|| read_non_empty_env("PONY_VESPER_API_KEY"))
        .unwrap_or_default()
}

fn resolve_tinyasr_models_dir(config_path: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = read_non_empty_env("PONY_VESPER_TINYASR_DIR") {
        return Some(PathBuf::from(dir));
    }
    config_path.and_then(Path::parent).map(|p| p.join("models"))
}

fn resolve_tinyasr_config(
    models_dir: Option<&Path>,
    language: Option<String>,
) -> Option<TinyAsrConfig> {
    if let (Some(asr_model_path), Some(vad_model_path)) = (
        read_non_empty_env("PONY_VESPER_TINYASR_MODEL"),
        read_non_empty_env("PONY_VESPER_TINYASR_VAD"),
    ) {
        return Some(TinyAsrConfig {
            asr_model_path: PathBuf::from(asr_model_path),
            vad_model_path: PathBuf::from(vad_model_path),
            language,
        });
    }
    discover_tinyasr_in_dir(models_dir?, language)
}

fn main() -> ExitCode {
    let (wl, x11) = (
        read_non_empty_env("WAYLAND_DISPLAY"),
        read_non_empty_env("DISPLAY"),
    );
    let sink = Arc::new(DesktopLogSink::new());
    let appdata = if cfg!(windows) {
        read_non_empty_env("APPDATA")
    } else {
        None
    };
    let config_path = default_config_path_from(
        appdata.as_deref(),
        read_non_empty_env("XDG_CONFIG_HOME").as_deref(),
        read_non_empty_env("HOME").as_deref(),
    );

    let tinyasr_language = read_non_empty_env("PONY_VESPER_TINYASR_LANG");
    let tinyasr_models_dir = resolve_tinyasr_models_dir(config_path.as_deref());
    let tinyasr = resolve_tinyasr_config(tinyasr_models_dir.as_deref(), tinyasr_language.clone());

    let mut cfg = AppConfig {
        session_id: format!("pony-vesper-desktop-pid-{}", std::process::id()),
        has_interactive_ui: true,
        os_backend: detect_os_backend_from(wl.as_deref(), x11.as_deref()),
        diagnostics: sink.clone(),
        config_path: config_path.clone(),
        safe_child_env: collect_safe_child_env(),
        tinyasr,
        tinyasr_models_dir,
        tinyasr_language,
        ..AppConfig::default()
    };

    if let Some(ref path) = config_path {
        match load_settings(path) {
            Ok(Some(draft)) => apply_settings_draft_to_config(&mut cfg, draft),
            Ok(None) => {}
            Err(e) => sink.emit(
                DiagLevel::Warn,
                "pony-vesper-desktop",
                &format!("ignoring invalid persisted settings, using defaults: {e}"),
            ),
        }
    }

    let key = resolve_api_key_for(cfg.provider.kind);
    cfg.provider.api_key = Redacted::new(key);

    let stop = ShutdownToken::new();
    match run_hud(&cfg, &stop, now_utc_secs()) {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            sink.emit(
                DiagLevel::Error,
                "pony-vesper-desktop",
                &format!("startup failed: {e}"),
            );
            ExitCode::FAILURE
        }
    }
}
