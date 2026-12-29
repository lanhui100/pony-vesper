//! Whisper-compatible HTTP multipart ASR client (`AsrEngine`).
//!
//! Pure-`std` endpoint validation, multipart/form-data encoding, and JSON transcript parsing
//! are always compiled and unit-tested offline. Live HTTP delivery (`HttpWhisperAsr`) is
//! gated behind `#[cfg(feature = "http-llm")]` reusing `ureq`.

use std::fmt;

use pony_vesper_core::parse_json;
use pony_vesper_safety::Redacted;
use pony_vesper_voice::VoiceError;

#[cfg(feature = "http-llm")]
use std::io::Read;
#[cfg(feature = "http-llm")]
use std::sync::Arc;
#[cfg(feature = "http-llm")]
use std::time::Duration;

#[cfg(feature = "http-llm")]
use pony_vesper_safety::PrivacyShield;
#[cfg(feature = "http-llm")]
use pony_vesper_voice::{encode_pcm16_wav, AsrEngine};

/// Maximum Whisper JSON response body size (256 KiB).
pub const MAX_ASR_RESPONSE_BYTES: usize = 256 * 1024;

/// Configuration for a Whisper-compatible HTTP transcription endpoint
/// (local `whisper.cpp` server on loopback or remote HTTPS endpoint).
#[derive(Clone)]
pub struct AsrConfig {
    pub endpoint_url: String,
    pub model: String,
    pub api_key: Redacted<String>,
    pub sample_rate_hz: u32,
}

impl fmt::Debug for AsrConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsrConfig")
            .field("endpoint_url", &self.endpoint_url)
            .field("model", &self.model)
            .field("api_key", &"[REDACTED]")
            .field("sample_rate_hz", &self.sample_rate_hz)
            .finish()
    }
}

/// Validates that an ASR endpoint is HTTPS or a local loopback HTTP address,
/// with no userinfo (`@`) or path traversal tokens.
pub fn validate_asr_endpoint(raw_url: &str) -> Result<(), VoiceError> {
    let url = raw_url.trim();
    if url.is_empty() {
        return Err(VoiceError::AsrFailed("ASR endpoint URL is empty".into()));
    }
    let lower = url.to_ascii_lowercase();
    if lower.contains("..") || lower.contains("%2e") || lower.contains("%5c") {
        return Err(VoiceError::AsrFailed(
            "ASR endpoint URL contains forbidden traversal sequence".into(),
        ));
    }
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(VoiceError::AsrFailed(
            "ASR endpoint URL must use https:// or loopback http://".into(),
        ));
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(VoiceError::AsrFailed(
            "ASR endpoint URL has invalid authority".into(),
        ));
    }
    if !is_https {
        let host = if let Some(bracketed) = authority.strip_prefix('[') {
            bracketed.split(']').next().unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        let is_loopback =
            host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1";
        if !is_loopback {
            return Err(VoiceError::AsrFailed(
                "plaintext http:// ASR endpoints are allowed only on loopback".into(),
            ));
        }
    }
    Ok(())
}

/// Builds a `multipart/form-data` request body carrying `file` (`audio.wav`) and `model`.
pub fn build_whisper_multipart_body(wav_bytes: &[u8], model: &str, boundary: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(wav_bytes.len() + 512);
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        b"Content-Disposition: form-data; name=\"file\"; filename=\"audio.wav\"\r\n",
    );
    body.extend_from_slice(b"Content-Type: audio/wav\r\n\r\n");
    body.extend_from_slice(wav_bytes);
    body.extend_from_slice(b"\r\n");

    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(b"Content-Disposition: form-data; name=\"model\"\r\n\r\n");
    body.extend_from_slice(model.as_bytes());
    body.extend_from_slice(b"\r\n");

    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    body
}

/// Parses `{"text": "..."}` from a Whisper-compatible JSON transcription response.
pub fn parse_whisper_text_response(raw_json: &str) -> Result<String, VoiceError> {
    let val = parse_json(raw_json)
        .map_err(|e| VoiceError::AsrFailed(format!("invalid ASR JSON response: {e}")))?;
    let text = val
        .as_object()
        .and_then(|obj| obj.get("text"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| VoiceError::AsrFailed("ASR JSON response missing 'text' field".into()))?;
    Ok(text.trim().to_string())
}

/// Live Whisper HTTP ASR client using `ureq` (`#[cfg(feature = "http-llm")]`).
#[cfg(feature = "http-llm")]
pub struct HttpWhisperAsr {
    cfg: AsrConfig,
    privacy: Arc<PrivacyShield>,
}

#[cfg(feature = "http-llm")]
impl HttpWhisperAsr {
    pub fn new(cfg: AsrConfig, privacy: Arc<PrivacyShield>) -> Result<Self, VoiceError> {
        validate_asr_endpoint(&cfg.endpoint_url)?;
        Ok(Self { cfg, privacy })
    }

    fn transcribe_pcm(&self, pcm: &[i16]) -> Result<String, VoiceError> {
        if pcm.is_empty() {
            return Err(VoiceError::EmptyAudio);
        }
        validate_asr_endpoint(&self.cfg.endpoint_url)?;

        let wav = encode_pcm16_wav(pcm, self.cfg.sample_rate_hz.max(8_000));
        let boundary = "----PonyVesperWhisperBoundary7MA4YWxkTrZu0gW";
        let payload = build_whisper_multipart_body(&wav, &self.cfg.model, boundary);
        let content_type = format!("multipart/form-data; boundary={boundary}");

        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_secs(5))
            .timeout_read(Duration::from_secs(20))
            .timeout(Duration::from_secs(25))
            .build();

        let mut req = agent
            .post(&self.cfg.endpoint_url)
            .set("Content-Type", &content_type)
            .set("Accept", "application/json");
        let key = self.cfg.api_key.expose().trim();
        if !key.is_empty() {
            req = req.set("Authorization", &format!("Bearer {key}"));
        }

        let resp = match req.send_bytes(&payload) {
            Ok(r) => r,
            Err(ureq::Error::Status(code, _)) => {
                return Err(VoiceError::AsrFailed(format!(
                    "ASR endpoint returned HTTP {code}"
                )));
            }
            Err(ureq::Error::Transport(t)) => {
                let safe = self.privacy.redact_text(&t.to_string());
                return Err(VoiceError::AsrFailed(format!(
                    "ASR transport error: {safe}"
                )));
            }
        };

        let status = resp.status();
        if (300..400).contains(&status) {
            return Err(VoiceError::AsrFailed(format!(
                "ASR endpoint attempted redirect (HTTP {status})"
            )));
        }

        let mut buf = Vec::new();
        resp.into_reader()
            .take((MAX_ASR_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| {
                let safe = self.privacy.redact_text(&e.to_string());
                VoiceError::AsrFailed(format!("failed reading ASR response: {safe}"))
            })?;
        if buf.len() > MAX_ASR_RESPONSE_BYTES {
            return Err(VoiceError::AsrFailed(
                "ASR response exceeded size cap".into(),
            ));
        }
        let body = String::from_utf8(buf)
            .map_err(|_| VoiceError::AsrFailed("ASR response was not valid UTF-8".into()))?;
        parse_whisper_text_response(&body)
    }
}

#[cfg(feature = "http-llm")]
impl AsrEngine for HttpWhisperAsr {
    fn transcribe_partial(&self, pcm: &[i16]) -> Result<String, VoiceError> {
        self.transcribe_pcm(pcm)
    }

    fn transcribe_final(&self, pcm: &[i16]) -> Result<String, VoiceError> {
        self.transcribe_pcm(pcm)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn validate_asr_endpoint_allows_https_and_loopback_only() {
        assert!(validate_asr_endpoint("http://127.0.0.1:8080/v1/audio/transcriptions").is_ok());
        assert!(validate_asr_endpoint("http://localhost:8080/inference").is_ok());
        assert!(validate_asr_endpoint("https://api.openai.com/v1/audio/transcriptions").is_ok());
        assert!(validate_asr_endpoint("http://example.com/v1/audio/transcriptions").is_err());
        assert!(validate_asr_endpoint("https://user@api.openai.com/v1/audio").is_err());
        assert!(validate_asr_endpoint("https://api.openai.com/v1/../etc").is_err());
    }

    #[test]
    fn multipart_body_and_json_parser_work_together() {
        let body = build_whisper_multipart_body(b"RIFF", "whisper-1", "BOUND");
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("filename=\"audio.wav\""));
        assert!(text.contains("name=\"model\"\r\n\r\nwhisper-1"));

        let parsed =
            parse_whisper_text_response(r#"{"text":"  vesper open notes  "}"#).expect("ok");
        assert_eq!(parsed, "vesper open notes");
    }
}
