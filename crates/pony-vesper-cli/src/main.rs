#![forbid(unsafe_code)]
use pony_vesper_cli::{run_cli, AppConfig};
use pony_vesper_core::{LlmProviderKind, SecretKeyId};
use pony_vesper_platform::{detect_os_backend_from, SAFE_CHILD_ENV_ALLOWLIST};
use pony_vesper_safety::{DiagLevel, DiagnosticsSink, Redacted, ShutdownToken};
use std::{io, process::ExitCode, sync::Arc};

struct StderrSink;
impl DiagnosticsSink for StderrSink {
    fn emit(&self, lvl: DiagLevel, tgt: &'static str, msg: &str) {
        eprintln!("[{tgt}][{lvl:?}] {msg}");
    }
}

fn collect_safe_child_env() -> Vec<(String, String)> {
    SAFE_CHILD_ENV_ALLOWLIST
        .iter()
        .filter_map(|&k| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .map(|v| (k.to_string(), v))
        })
        .collect()
}

fn main() -> ExitCode {
    let key = SecretKeyId::LlmApiKey(LlmProviderKind::OpenRouter)
        .env_var_name()
        .ok()
        .and_then(|k| std::env::var(k).ok())
        .or_else(|| std::env::var("PONY_VESPER_API_KEY").ok())
        .map(|v| v.trim().to_string())
        .unwrap_or_default();
    let (wl, x11) = (
        std::env::var("WAYLAND_DISPLAY").ok(),
        std::env::var("DISPLAY").ok(),
    );
    let mut cfg = AppConfig {
        session_id: format!("pony-vesper-pid-{}", std::process::id()),
        os_backend: detect_os_backend_from(wl.as_deref(), x11.as_deref()),
        diagnostics: Arc::new(StderrSink),
        safe_child_env: collect_safe_child_env(),
        ..AppConfig::default()
    };
    cfg.provider.api_key = Redacted::new(key);
    let (si, so, se, stop) = (
        io::stdin(),
        io::stdout(),
        io::stderr(),
        ShutdownToken::new(),
    );
    match run_cli(
        std::env::args(),
        cfg,
        si.lock(),
        so.lock(),
        se.lock(),
        &stop,
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
