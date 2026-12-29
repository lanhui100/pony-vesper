#![forbid(unsafe_code)]

//! Pure-`std` voice front-end for Pony-Vesper:
//! - Energy-based Voice Activity Detection (VAD) with bounded utterance length.
//! - Wake-word state machine (`Sleeping` -> `ActiveListening` -> idle timeout).
//! - Strict security invariants:
//!   1. Partial transcripts are READ-ONLY previews and NEVER execute actions.
//!   2. Voice transcripts NEVER approve `HighRisk` confirmation tokens (enforced both
//!      by `VoiceController` and structurally by `SafetyGate::approve`).
//! - Pluggable `AsrEngine` and `TtsEngine` traits for offline local models
//!   (e.g., Sherpa-ONNX / Whisper / Kokoro) without coupling to native audio libs.

pub(crate) mod pipeline;
pub(crate) mod vad;

pub use pipeline::{
    AsrEngine, MockAsr, MockTts, TtsEngine, VoiceAction, VoiceConfig, VoiceController, VoiceError,
    VoiceState,
};
pub use vad::{EnergyVad, VadConfig, VadEvent};
