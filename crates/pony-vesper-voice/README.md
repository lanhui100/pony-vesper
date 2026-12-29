# pony-vesper-voice

Pure-`std` voice front-end: energy VAD, wake-word state machine, and pluggable ASR/TTS seams.

## Config

- Pure `std`, no feature flags, `#![forbid(unsafe_code)]`.
- Native audio/ASR/TTS engines are injected via the `AsrEngine` and `TtsEngine` traits.

## Semantics

- `VoiceController` moves through `Sleeping` → `ActiveListening` with an idle timeout and bounded utterance length.
- Partial transcripts are read-only previews and never execute actions.
- Voice transcripts never approve high-risk confirmation tokens (enforced in `VoiceController` and structurally in `SafetyGate`).

## Limitations

- VAD is energy-based, not a neural model; no microphone capture or audio device management in this crate.
- No bundled ASR/TTS engine; callers must supply a local or remote implementation.
