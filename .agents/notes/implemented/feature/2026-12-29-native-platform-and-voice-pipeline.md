# Agent Note: Real OS-native platform driver, native TTS, and microphone-to-Whisper voice pipeline

Status: implemented

## Problem

Under `--features os-native`, `crates/pony-vesper-cli/src/lib.rs` still injected `MockPlatformDriver` into `build_engine` and `MockTts` into `build_hud_controller`, and no live microphone capture or Whisper ASR transport was wired into `run_hud`. As a result, desktop builds could not inspect real active windows, capture screens, inject approved OS actions, speak replies aloud, or capture live microphone speech.

## Decision

- Implement `NativePlatformDriver` (`crates/pony-vesper-platform/src/native_driver.rs`, enabled under `#[cfg(feature = "os-native")]`):
  - Enforces generation checking, live `PrivacyShield::check_window_allowed`, and full TOCTOU (`pid + window_id + ui_state_hash`) verification before dispatching any `ApprovedAction`.
  - Uses direct Win32 FFI (`user32`, `gdi32`, `kernel32`) on Windows (`GetForegroundWindow`, `QueryFullProcessImageNameW`, GDI `BitBlt`/`GetDIBits` with RAII guards, `SendInput` tagged with `dwExtraInfo = synthetic_tag`, and argv-only `Command::new` with `env_clear()` + `SAFE_CHILD_ENV_ALLOWLIST`).
  - Uses `osascript`/`screencapture` + pure-Rust BMP decoding on macOS and `xdotool`/`/proc/<pid>/exe` on Linux.
- Implement `NativeAudioInput` (`crates/pony-vesper-platform/src/audio_capture.rs`, enabled under `#[cfg(feature = "os-native")]`):
  - Captures 16 kHz 16-bit mono PCM via WinMM `waveIn*` on Windows and `arecord`/`rec` on Unix, with RAII cleanup on `Drop`.
- Implement safe, zero-`unsafe` voice components in `pony-vesper-voice`:
  - `NativeTtsEngine` (`crates/pony-vesper-voice/src/native_tts.rs`): speaks sanitized text via stdin (never shell-interpolated) using Windows SAPI5 (`System.Speech`), macOS `say`, or Linux `espeak-ng`/`espeak`/`spd-say`, with immediate `stop()` child termination.
  - `encode_pcm16_wav` and `VoiceCaptureAccumulator` (`crates/pony-vesper-voice/src/capture.rs`): pure-`std` 44-byte RIFF/WAVE encoder and bounded VAD-driven utterance accumulator.
- Implement `HttpWhisperAsr` (`crates/pony-vesper-cli/src/http_asr.rs`, live client gated behind `#[cfg(feature = "http-llm")]`) reusing `ureq` with `.redirects(0)`, endpoint validation (HTTPS or loopback HTTP only), and bounded response parsing.
- Wire `NativePlatformDriver`, `NativeTtsEngine`, and the background microphone capture worker in `crates/pony-vesper-cli/src/lib.rs`, and pass `SAFE_CHILD_ENV_ALLOWLIST` + optional `PONY_VESPER_ASR_ENDPOINT` / `PONY_VESPER_ASR_MODEL` / `PONY_VESPER_ASR_API_KEY` from `desktop_main.rs` and `main.rs`.

## Alternatives considered

- **Add `cpal`, `enigo`, and `xcap` external crates**: Rejected because the workspace has offline pure-`std` MSRV 1.91 CI gates and a locked `Cargo.lock`; direct Win32/WinMM FFI under `os-native` and stdin-piped OS TTS/capture backends provide native Windows/macOS/Linux support with zero new crates.
- **Pass TTS text as a CLI argument**: Rejected because command-line interpolation risks shell injection and leaks spoken content in process listings; delivering sanitized text via child `stdin` avoids both.

## Consequences

- Builds with `--features os-native` (including the Windows release binary) execute real desktop inspection, screenshots, input injection, native TTS playback, and optional live microphone-to-Whisper transcription while preserving all compile-time safety, TOCTOU, and `PrivacyShield` invariants.
- Default workspace builds (`cargo test --workspace --locked`, MSRV 1.91) remain 100% pure-`std` with zero external crates and zero `std::env` reads inside library crates.
