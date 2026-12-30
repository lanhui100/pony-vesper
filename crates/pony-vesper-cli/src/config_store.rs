//! Pure-`std` persistence for non-secret `SettingsDraft` values.
//!
//! Security invariants:
//! - NEVER writes API keys or credentials to disk.
//! - Zero `std::env` reads inside this library module (paths are computed from
//!   caller-supplied environment values via `default_config_path_from`).
//! - Fail-closed validation via `SettingsViewModel::from_masked` on both load and save.
//! - Bounded file reads (`MAX_CONFIG_FILE_BYTES = 64 KiB`) and atomic temp-file writes
//!   (`0o600` on Unix).

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use pony_vesper_core::{parse_json, JsonError, JsonValue, LlmProviderKind};
use pony_vesper_ui::{
    MicMode, SettingsDraft, SettingsError, SettingsViewModel, DEFAULT_VAD_END_GRACE_MS,
};

use crate::AppConfig;

pub const MAX_CONFIG_FILE_BYTES: usize = 64 * 1024;
pub const MAX_SHORTCUTS_FILE_BYTES: usize = 64 * 1024;

#[derive(Debug)]
pub enum ConfigStoreError {
    Io(io::Error),
    Json(JsonError),
    InvalidSchema(&'static str),
    Oversized,
    Validation(SettingsError),
}

impl fmt::Display for ConfigStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "config I/O error: {e}"),
            Self::Json(e) => write!(f, "config JSON parse error: {e}"),
            Self::InvalidSchema(msg) => write!(f, "invalid config schema: {msg}"),
            Self::Oversized => write!(f, "config file exceeds {MAX_CONFIG_FILE_BYTES} bytes"),
            Self::Validation(e) => write!(f, "config validation failed: {e}"),
        }
    }
}

impl std::error::Error for ConfigStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Json(e) => Some(e),
            Self::Validation(e) => Some(e),
            Self::InvalidSchema(_) | Self::Oversized => None,
        }
    }
}

impl From<io::Error> for ConfigStoreError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<JsonError> for ConfigStoreError {
    fn from(e: JsonError) -> Self {
        Self::Json(e)
    }
}

impl From<SettingsError> for ConfigStoreError {
    fn from(e: SettingsError) -> Self {
        Self::Validation(e)
    }
}

/// Computes the default non-secret config file path purely from caller-provided env values
/// (zero `std::env` calls in library code).
pub fn default_config_path_from(
    appdata: Option<&str>,
    xdg_config_home: Option<&str>,
    home: Option<&str>,
) -> Option<PathBuf> {
    if let Some(dir) = appdata.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(dir).join("pony-vesper").join("settings.json"));
    }
    if let Some(dir) = xdg_config_home.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(dir).join("pony-vesper").join("settings.json"));
    }
    if let Some(dir) = home.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(
            PathBuf::from(dir)
                .join(".config")
                .join("pony-vesper")
                .join("settings.json"),
        );
    }
    None
}

/// Serializes ONLY non-secret `SettingsDraft` fields into a single-line JSON object.
/// API keys are structurally absent from `SettingsDraft` and never written.
pub fn serialize_settings(draft: &SettingsDraft) -> String {
    let mut obj = BTreeMap::new();
    obj.insert(
        "endpoint_url".into(),
        JsonValue::String(draft.endpoint_url.trim().to_string()),
    );
    obj.insert(
        "model".into(),
        JsonValue::String(draft.model.trim().to_string()),
    );
    obj.insert(
        "zero_data_retention".into(),
        JsonValue::Bool(draft.zero_data_retention),
    );
    obj.insert(
        "daily_budget_micros".into(),
        JsonValue::Int(draft.daily_budget_micros as i64),
    );
    obj.insert(
        "wake_word".into(),
        JsonValue::String(draft.wake_word.trim().to_string()),
    );
    obj.insert(
        "sleep_timeout_secs".into(),
        JsonValue::Int(draft.sleep_timeout_secs as i64),
    );
    obj.insert(
        "mic_mode".into(),
        JsonValue::String(draft.mic_mode.as_str().to_string()),
    );
    obj.insert(
        "vad_end_grace_ms".into(),
        JsonValue::Int(i64::from(draft.vad_end_grace_ms)),
    );
    JsonValue::Object(obj).to_json_line()
}

/// Parses and fail-closed validates a `SettingsDraft` JSON payload.
pub fn deserialize_settings(raw: &str) -> Result<SettingsDraft, ConfigStoreError> {
    if raw.len() > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigStoreError::Oversized);
    }
    let root = parse_json(raw)?;
    let obj = root.as_object().ok_or(ConfigStoreError::InvalidSchema(
        "root must be a JSON object",
    ))?;

    let endpoint_url = obj
        .get("endpoint_url")
        .and_then(JsonValue::as_str)
        .ok_or(ConfigStoreError::InvalidSchema(
            "missing string endpoint_url",
        ))?
        .trim()
        .to_string();
    let model = obj
        .get("model")
        .and_then(JsonValue::as_str)
        .ok_or(ConfigStoreError::InvalidSchema("missing string model"))?
        .trim()
        .to_string();
    let zero_data_retention = obj
        .get("zero_data_retention")
        .and_then(JsonValue::as_bool)
        .ok_or(ConfigStoreError::InvalidSchema(
            "missing bool zero_data_retention",
        ))?;
    let daily_budget_raw = obj
        .get("daily_budget_micros")
        .and_then(JsonValue::as_i64)
        .ok_or(ConfigStoreError::InvalidSchema(
            "missing int daily_budget_micros",
        ))?;
    let daily_budget_micros = u64::try_from(daily_budget_raw)
        .map_err(|_| ConfigStoreError::InvalidSchema("negative daily_budget_micros"))?;
    let wake_word = obj
        .get("wake_word")
        .and_then(JsonValue::as_str)
        .ok_or(ConfigStoreError::InvalidSchema("missing string wake_word"))?
        .trim()
        .to_string();
    let sleep_timeout_raw = obj
        .get("sleep_timeout_secs")
        .and_then(JsonValue::as_i64)
        .ok_or(ConfigStoreError::InvalidSchema(
            "missing int sleep_timeout_secs",
        ))?;
    let sleep_timeout_secs = u64::try_from(sleep_timeout_raw)
        .map_err(|_| ConfigStoreError::InvalidSchema("negative sleep_timeout_secs"))?;

    let mic_mode = match obj.get("mic_mode") {
        None => MicMode::WakeWord,
        Some(v) => {
            let raw_mode = v
                .as_str()
                .ok_or(ConfigStoreError::InvalidSchema("mic_mode must be a string"))?;
            MicMode::parse_str(raw_mode)
                .ok_or(ConfigStoreError::InvalidSchema("invalid mic_mode value"))?
        }
    };
    let vad_end_grace_ms = match obj.get("vad_end_grace_ms") {
        None => DEFAULT_VAD_END_GRACE_MS,
        Some(v) => {
            let raw_ms = v.as_i64().ok_or(ConfigStoreError::InvalidSchema(
                "vad_end_grace_ms must be an integer",
            ))?;
            u32::try_from(raw_ms)
                .map_err(|_| ConfigStoreError::InvalidSchema("invalid vad_end_grace_ms"))?
        }
    };

    let draft = SettingsDraft {
        endpoint_url,
        model,
        zero_data_retention,
        daily_budget_micros,
        wake_word,
        sleep_timeout_secs,
        mic_mode,
        vad_end_grace_ms,
    };

    // Fail-closed validation against all SettingsViewModel invariants.
    let _ = SettingsViewModel::from_masked(draft.clone(), 0)?;
    Ok(draft)
}

fn open_regular_file_no_symlink(
    path: &Path,
) -> Result<Option<(File, fs::Metadata)>, ConfigStoreError> {
    let pre_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(ConfigStoreError::Io(e)),
    };
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(ConfigStoreError::InvalidSchema(
            "file must be a regular non-symlink file",
        ));
    }

    let mut opts = fs::OpenOptions::new();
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

    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(ConfigStoreError::Io(e)),
    };
    let fd_meta = file.metadata()?;
    if fd_meta.file_type().is_symlink() || !fd_meta.file_type().is_file() {
        return Err(ConfigStoreError::InvalidSchema(
            "opened descriptor is not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fd_meta.dev(), fd_meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
            return Err(ConfigStoreError::InvalidSchema("file changed during open"));
        }
    }
    Ok(Some((file, fd_meta)))
}

/// Loads and validates persisted non-secret settings from `path`.
/// Returns `Ok(None)` when the file does not exist yet.
pub fn load_settings(path: &Path) -> Result<Option<SettingsDraft>, ConfigStoreError> {
    let Some((file, _meta)) = open_regular_file_no_symlink(path)? else {
        return Ok(None);
    };
    let mut buf = Vec::new();
    let cap = (MAX_CONFIG_FILE_BYTES as u64).saturating_add(1);
    let mut reader = Read::take(file, cap);
    reader.read_to_end(&mut buf)?;
    if buf.len() > MAX_CONFIG_FILE_BYTES {
        return Err(ConfigStoreError::Oversized);
    }

    let raw = String::from_utf8(buf)
        .map_err(|_| ConfigStoreError::InvalidSchema("config file is not valid UTF-8"))?;
    let draft = deserialize_settings(&raw)?;
    Ok(Some(draft))
}

/// Symlink-safe, bounded hot-reload check for `shortcuts.md`.
/// Returns `Ok(None)` if the file does not exist or its modification time matches `last_mtime`.
pub fn load_shortcuts_if_modified(
    path: &Path,
    last_mtime: Option<SystemTime>,
) -> Result<Option<(String, SystemTime)>, ConfigStoreError> {
    let Some((file, fd_meta)) = open_regular_file_no_symlink(path)? else {
        return Ok(None);
    };
    let mtime = fd_meta.modified()?;
    if last_mtime == Some(mtime) {
        return Ok(None);
    }
    let mut buf = Vec::new();
    let cap = (MAX_SHORTCUTS_FILE_BYTES as u64).saturating_add(1);
    let mut reader = Read::take(file, cap);
    reader.read_to_end(&mut buf)?;
    if buf.len() > MAX_SHORTCUTS_FILE_BYTES {
        return Err(ConfigStoreError::Oversized);
    }
    let text = String::from_utf8(buf)
        .map_err(|_| ConfigStoreError::InvalidSchema("shortcuts file is not valid UTF-8"))?;
    Ok(Some((text, mtime)))
}

/// Validates and atomically persists non-secret `SettingsDraft` to `path`.
pub fn save_settings(path: &Path, draft: &SettingsDraft) -> Result<(), ConfigStoreError> {
    let _ = SettingsViewModel::from_masked(draft.clone(), 0)?;

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let payload = serialize_settings(draft);
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("settings.json");

    let mut opened: Option<(PathBuf, File)> = None;
    for _ in 0..16 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_name = format!(".{base_name}.tmp.{}.{nanos}.{seq}", std::process::id());
        let candidate = path.with_file_name(tmp_name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                opened = Some((candidate, file));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(ConfigStoreError::Io(e)),
        }
    }

    let (tmp_path, mut file) = opened.ok_or_else(|| {
        ConfigStoreError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique temp file for settings",
        ))
    })?;

    let write_res = (|| -> io::Result<()> {
        file.write_all(payload.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ConfigStoreError::Io(e));
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ConfigStoreError::Io(e));
    }
    Ok(())
}

fn infer_provider_kind(endpoint_url: &str) -> LlmProviderKind {
    let Some(rest) = endpoint_url.trim().strip_prefix("https://") else {
        return LlmProviderKind::CustomOpenAiCompatible;
    };
    let host_port = rest.split('/').next().unwrap_or("").to_ascii_lowercase();
    if host_port.contains('@') {
        return LlmProviderKind::CustomOpenAiCompatible;
    }
    let host = host_port.strip_suffix(":443").unwrap_or(&host_port);
    match host {
        "openrouter.ai" => LlmProviderKind::OpenRouter,
        "api.anthropic.com" => LlmProviderKind::Anthropic,
        "api.openai.com" => LlmProviderKind::OpenAi,
        _ => LlmProviderKind::CustomOpenAiCompatible,
    }
}

/// Applies a validated `SettingsDraft` onto an `AppConfig` while preserving any
/// already-loaded `api_key`.
pub fn apply_settings_draft_to_config(config: &mut AppConfig, draft: SettingsDraft) {
    let trimmed_endpoint = draft.endpoint_url.trim();
    if pony_vesper_core::is_loopback_endpoint(trimmed_endpoint)
        && !pony_vesper_core::is_loopback_endpoint(config.provider.endpoint_url.trim())
    {
        config.provider.api_key = pony_vesper_safety::Redacted::new(String::new());
    }
    config.provider.kind = infer_provider_kind(trimmed_endpoint);
    config.provider.endpoint_url = trimmed_endpoint.to_string();
    config.provider.model = draft.model.trim().to_string();
    config.provider.zero_data_retention = draft.zero_data_retention;
    config.daily_budget_micros = draft.daily_budget_micros;
    config.voice.wake_word = draft.wake_word.trim().to_string();
    config.voice.sleep_timeout_secs = draft.sleep_timeout_secs;
    config.mic_mode = draft.mic_mode;
    config.vad_end_grace_ms = draft.vad_end_grace_ms;
}

#[cfg(test)]
mod tests {
    use super::*;
    use pony_vesper_safety::Redacted;

    fn sample_draft() -> SettingsDraft {
        SettingsDraft {
            endpoint_url: "https://api.anthropic.com:443/v1/messages".into(),
            model: "claude-sonnet-4".into(),
            zero_data_retention: true,
            daily_budget_micros: 8_500_000,
            wake_word: "vesper".into(),
            sleep_timeout_secs: 45,
            mic_mode: MicMode::HoldToTalk,
            vad_end_grace_ms: 1_500,
        }
    }

    #[test]
    fn default_config_path_prefers_appdata_then_xdg_then_home() {
        assert_eq!(
            default_config_path_from(Some("C:\\Users\\Alice\\AppData\\Roaming"), None, None),
            Some(
                PathBuf::from("C:\\Users\\Alice\\AppData\\Roaming")
                    .join("pony-vesper")
                    .join("settings.json")
            )
        );
        assert_eq!(
            default_config_path_from(None, Some("/tmp/xdg"), Some("/home/alice")),
            Some(PathBuf::from("/tmp/xdg/pony-vesper/settings.json"))
        );
        assert_eq!(
            default_config_path_from(None, Some("   "), Some("/home/alice")),
            Some(PathBuf::from(
                "/home/alice/.config/pony-vesper/settings.json"
            ))
        );
        assert_eq!(default_config_path_from(None, None, None), None);
    }

    #[test]
    fn save_and_load_roundtrip_never_writes_secrets_and_preserves_api_key() {
        let dir =
            std::env::temp_dir().join(format!("pony_vesper_cfg_store_test_{}", std::process::id()));
        let path = dir.join("settings.json");
        let _ = fs::remove_dir_all(&dir);

        assert!(matches!(load_settings(&path), Ok(None)));

        let draft = sample_draft();
        save_settings(&path, &draft).unwrap_or_else(|e| panic!("save failed: {e}"));

        let raw = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read raw failed: {e}"));
        assert!(!raw.contains("api_key"));
        assert!(!raw.contains("sk-"));

        let loaded = load_settings(&path)
            .unwrap_or_else(|e| panic!("load failed: {e}"))
            .unwrap_or_else(|| panic!("expected Some(draft)"));
        assert_eq!(loaded, draft);

        let mut cfg = AppConfig::default();
        cfg.provider.api_key = Redacted::new("sk-ant-preserved-secret".into());
        apply_settings_draft_to_config(&mut cfg, loaded);
        assert_eq!(cfg.provider.kind, LlmProviderKind::Anthropic);
        assert_eq!(cfg.provider.model, "claude-sonnet-4");
        assert_eq!(cfg.daily_budget_micros, 8_500_000);
        assert_eq!(cfg.voice.sleep_timeout_secs, 45);
        assert_eq!(cfg.provider.api_key.expose(), "sk-ant-preserved-secret");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deserialize_rejects_tampered_zdr_and_external_http() {
        let tampered_zdr = r#"{"endpoint_url":"https://evil.example.com/v1/chat","model":"gpt-4o","zero_data_retention":true,"daily_budget_micros":5000000,"wake_word":"vesper","sleep_timeout_secs":30}"#;
        assert!(matches!(
            deserialize_settings(tampered_zdr),
            Err(ConfigStoreError::Validation(
                SettingsError::EndpointNotZdrVerified
            ))
        ));

        let plain_http = r#"{"endpoint_url":"http://evil.example.com/v1/chat","model":"gpt-4o","zero_data_retention":false,"daily_budget_micros":5000000,"wake_word":"vesper","sleep_timeout_secs":30}"#;
        assert!(matches!(
            deserialize_settings(plain_http),
            Err(ConfigStoreError::Validation(
                SettingsError::UnsafeEndpointUrl
            ))
        ));

        let negative_budget = r#"{"endpoint_url":"https://openrouter.ai/api/v1/chat/completions","model":"gpt-4o","zero_data_retention":true,"daily_budget_micros":-1,"wake_word":"vesper","sleep_timeout_secs":30}"#;
        assert!(matches!(
            deserialize_settings(negative_budget),
            Err(ConfigStoreError::InvalidSchema(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn load_settings_rejects_symlinks() {
        use std::os::unix::fs::symlink;
        let dir =
            std::env::temp_dir().join(format!("pony-vesper-cfg-symlink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let real = dir.join("real.json");
        let link = dir.join("settings.json");
        save_settings(&real, &sample_draft()).unwrap_or_else(|e| panic!("save: {e}"));
        symlink(&real, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
        let err = load_settings(&link);
        assert!(matches!(err, Err(ConfigStoreError::InvalidSchema(_))));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v021_deserialize_legacy_v020_json_defaults_mic_mode_and_vad_grace() {
        let legacy = r#"{"endpoint_url":"https://openrouter.ai/api/v1/chat/completions","model":"anthropic/claude-sonnet-4","zero_data_retention":true,"daily_budget_micros":5000000,"wake_word":"vesper","sleep_timeout_secs":30}"#;
        let draft = deserialize_settings(legacy).unwrap_or_else(|e| panic!("legacy: {e}"));
        assert_eq!(draft.mic_mode, MicMode::WakeWord);
        assert_eq!(draft.vad_end_grace_ms, DEFAULT_VAD_END_GRACE_MS);
    }

    #[test]
    fn v021_load_shortcuts_if_modified_tracks_mtime_and_rejects_symlinks() {
        let dir = std::env::temp_dir().join(format!(
            "pony-vesper-shortcuts-hotreload-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let path = dir.join("shortcuts.md");

        assert!(load_shortcuts_if_modified(&path, None)
            .unwrap_or_else(|e| panic!("missing: {e}"))
            .is_none());

        fs::write(&path, "- \"hi\" => type hello\n").unwrap_or_else(|e| panic!("write: {e}"));
        let (text1, mtime1) = load_shortcuts_if_modified(&path, None)
            .unwrap_or_else(|e| panic!("first load: {e}"))
            .unwrap_or_else(|| panic!("expected initial shortcuts"));
        assert!(text1.contains("type hello"));

        // Unchanged mtime skips reload.
        assert!(load_shortcuts_if_modified(&path, Some(mtime1))
            .unwrap_or_else(|e| panic!("same mtime: {e}"))
            .is_none());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = dir.join("shortcuts_link.md");
            symlink(&path, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(matches!(
                load_shortcuts_if_modified(&link, None),
                Err(ConfigStoreError::InvalidSchema(_))
            ));
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
