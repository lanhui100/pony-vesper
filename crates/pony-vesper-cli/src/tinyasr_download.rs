#![forbid(unsafe_code)]

//! Automatic pinned-SHA256 downloader for local Telegram TinyASR model packs and
//! Silero VAD weights (`--features tinyasr`).
//!
//! - Verification and atomic write helpers are pure-`std` and always unit-tested.
//! - Live HTTPS downloading (`ensure_tinyasr_models`) reuses the already-locked
//!   `ureq` 2.x + `rustls` dependency under `#[cfg(feature = "tinyasr")]`, trying
//!   Hugging Face primary and `hf-mirror.com` fallback with strict size + SHA-256 checks.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use pony_vesper_safety::{hex_encode, sha256};

/// Maximum permitted download size for any single TinyASR model artifact (64 MiB).
pub const MAX_TINYASR_DOWNLOAD_BYTES: u64 = 64 * 1024 * 1024;

/// Verifies that `bytes` match both exact `expected_size` and lowercase `expected_sha256`.
pub fn verify_bytes_digest(
    bytes: &[u8],
    expected_size: u64,
    expected_sha256: &str,
) -> Result<(), String> {
    if bytes.len() as u64 != expected_size {
        return Err(format!(
            "size mismatch: expected {expected_size} bytes, got {}",
            bytes.len()
        ));
    }
    let actual_hex = hex_encode(&sha256(bytes));
    if !actual_hex.eq_ignore_ascii_case(expected_sha256) {
        return Err(format!(
            "SHA-256 mismatch: expected {expected_sha256}, got {actual_hex}"
        ));
    }
    Ok(())
}

/// Checks whether an existing file on disk already matches `expected_size` and `expected_sha256`.
pub fn is_verified_file(path: &Path, expected_size: u64, expected_sha256: &str) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() != expected_size {
        return false;
    }
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    verify_bytes_digest(&bytes, expected_size, expected_sha256).is_ok()
}

/// Verifies `bytes` against `expected_size` + `expected_sha256` and atomically writes `dest`.
pub fn write_verified_atomic(
    dest: &Path,
    bytes: &[u8],
    expected_size: u64,
    expected_sha256: &str,
) -> Result<(), String> {
    verify_bytes_digest(bytes, expected_size, expected_sha256)?;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create models directory: {e}"))?;
    }
    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "invalid destination filename".to_string())?;
    let tmp_path = dest.with_file_name(format!(".{file_name}.part.{}", std::process::id()));
    let write_res = (|| -> Result<(), String> {
        let mut f = File::create(&tmp_path)
            .map_err(|e| format!("failed to create temp model file: {e}"))?;
        f.write_all(bytes)
            .map_err(|e| format!("failed to write temp model file: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("failed to sync temp model file: {e}"))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to finalize model file: {err}"));
    }
    Ok(())
}

#[cfg(feature = "tinyasr")]
const DOWNLOAD_CONNECT_TIMEOUT_SECS: u64 = 20;
#[cfg(feature = "tinyasr")]
const DOWNLOAD_READ_TIMEOUT_SECS: u64 = 120;

#[cfg(feature = "tinyasr")]
fn download_verified_file(
    dest: &Path,
    remote_filename: &str,
    expected_size: u64,
    expected_sha256: &str,
    on_status: &mut dyn FnMut(&str),
) -> Result<(), String> {
    use std::io::Read;

    if expected_size > MAX_TINYASR_DOWNLOAD_BYTES {
        return Err(format!(
            "model artifact exceeds max allowed size ({expected_size} > {MAX_TINYASR_DOWNLOAD_BYTES})"
        ));
    }
    if is_verified_file(dest, expected_size, expected_sha256) {
        return Ok(());
    }

    let local_name = pony_vesper_voice::tinyasr_local_filename(remote_filename);
    let urls = pony_vesper_voice::tinyasr_download_urls(remote_filename);
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(std::time::Duration::from_secs(
            DOWNLOAD_CONNECT_TIMEOUT_SECS,
        ))
        .timeout_read(std::time::Duration::from_secs(DOWNLOAD_READ_TIMEOUT_SECS))
        .build();

    let mut errors = Vec::new();
    for url in urls {
        if !url.starts_with("https://") {
            errors.push(format!("refusing non-https URL: {url}"));
            continue;
        }
        on_status(&format!(
            "Downloading {local_name} ({:.1} MB)...",
            expected_size as f64 / (1024.0 * 1024.0)
        ));
        let resp = match agent.get(&url).call() {
            Ok(r) => r,
            Err(err) => {
                errors.push(format!("{url}: {err}"));
                continue;
            }
        };
        let mut buf = Vec::with_capacity(expected_size as usize);
        let mut limited = resp.into_reader().take(expected_size.saturating_add(1));
        if let Err(err) = limited.read_to_end(&mut buf) {
            errors.push(format!("{url}: read error: {err}"));
            continue;
        }
        match write_verified_atomic(dest, &buf, expected_size, expected_sha256) {
            Ok(()) => return Ok(()),
            Err(err) => errors.push(format!("{url}: {err}")),
        }
    }

    Err(format!(
        "failed to download {local_name} from all mirrors: {}",
        errors.join("; ")
    ))
}

/// Ensures local TinyASR language pack + Silero VAD weights exist in `models_dir`,
/// automatically downloading and SHA-256-verifying any missing files.
#[cfg(feature = "tinyasr")]
pub fn ensure_tinyasr_models(
    models_dir: &Path,
    language: Option<&str>,
    mut on_status: impl FnMut(&str),
) -> Result<pony_vesper_voice::TinyAsrConfig, String> {
    if let Some(existing) =
        pony_vesper_voice::discover_tinyasr_in_dir(models_dir, language.map(str::to_string))
    {
        return Ok(existing);
    }

    fs::create_dir_all(models_dir)
        .map_err(|e| format!("failed to create TinyASR models directory: {e}"))?;

    let vad_dest = models_dir.join(pony_vesper_voice::tinyasr_local_filename(
        pony_vesper_voice::TINYASR_VAD.filename,
    ));
    download_verified_file(
        &vad_dest,
        pony_vesper_voice::TINYASR_VAD.filename,
        pony_vesper_voice::TINYASR_VAD.size_bytes,
        pony_vesper_voice::TINYASR_VAD.sha256,
        &mut on_status,
    )?;

    let pack = pony_vesper_voice::select_tinyasr_pack(language);
    let asr_dest = models_dir.join(pony_vesper_voice::tinyasr_local_filename(pack.filename));
    download_verified_file(
        &asr_dest,
        pack.filename,
        pack.size_bytes,
        pack.sha256,
        &mut on_status,
    )?;

    Ok(pony_vesper_voice::TinyAsrConfig {
        asr_model_path: asr_dest,
        vad_model_path: vad_dest,
        language: language.map(str::to_string),
    })
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn write_verified_atomic_validates_digest_and_rejects_corruption() {
        let payload = b"tinyasr-test-payload";
        let expected_sha = hex_encode(&sha256(payload));
        let dir = std::env::temp_dir().join(format!(
            "pony_vesper_tinyasr_dl_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let dest = dir.join("zh.tzf.gz");

        assert!(write_verified_atomic(
            &dest,
            payload,
            payload.len() as u64,
            "0".repeat(64).as_str()
        )
        .is_err());
        assert!(!dest.exists());

        write_verified_atomic(&dest, payload, payload.len() as u64, &expected_sha)
            .expect("verified write");
        assert!(is_verified_file(&dest, payload.len() as u64, &expected_sha));
        assert!(!is_verified_file(
            &dest,
            payload.len() as u64 + 1,
            &expected_sha
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
