#![forbid(unsafe_code)]

//! Pure-`std` voice front-end for Pony-Vesper:
//! - Energy-based Voice Activity Detection (VAD) with bounded utterance length.
//! - Wake-word state machine (`Sleeping` -> `ActiveListening` -> idle timeout).
//! - Strict security invariants:
//!   1. Partial transcripts are READ-ONLY previews and NEVER execute actions.
//!   2. Voice transcripts NEVER approve `HighRisk` confirmation tokens (enforced both
//!      by `VoiceController` and structurally by `SafetyGate::approve`).
//! - Pluggable `AsrEngine` and `TtsEngine` traits, VAD capture accumulator,
//!   safe OS-native `NativeTtsEngine`, and optional local CPU-only `TinyAsrEngine`
//!   (`--features tinyasr`).

pub(crate) mod capture;
pub(crate) mod native_tts;
pub(crate) mod pipeline;
pub(crate) mod tinyasr_engine;
pub(crate) mod vad;

pub use capture::{
    compute_pcm16_rms_normalized, encode_pcm16_wav, VoiceCaptureAccumulator, VoiceCaptureEvent,
};
pub use native_tts::{
    sanitize_for_speech, NativeTtsEngine, TTS_ENV_ALLOWLIST, WINDOWS_SAPI_WORKER_SCRIPT,
};
pub use pipeline::{
    AsrEngine, MockAsr, MockTts, TtsEngine, VoiceAction, VoiceConfig, VoiceController, VoiceError,
    VoiceState,
};
#[cfg(feature = "tinyasr")]
pub use tinyasr_engine::TinyAsrEngine;
pub use tinyasr_engine::{
    discover_tinyasr_in_dir, format_word_pieces, is_valid_tzf_magic, normalize_quiet_pcm_for_vad,
    p90_frame_rms, pcm_i16_to_f32, resolve_language_from_list, select_tinyasr_pack,
    tinyasr_download_urls, tinyasr_local_filename, TinyAsrConfig, TinyAsrFileSpec, TinyAsrPackSpec,
    TINYASR_PACKS, TINYASR_REPO_ID, TINYASR_REVISION, TINYASR_SAMPLE_RATE_HZ, TINYASR_VAD,
};
pub use vad::{EnergyVad, VadConfig, VadEvent};
