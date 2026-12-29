# Agent Note: Real OS-native platform driver, native TTS, and microphone-to-TinyASR voice pipeline

Status: implemented

## Problem

Under `--features os-native`, `crates/pony-vesper-cli/src/lib.rs` still injected `MockPlatformDriver` into `build_engine` and `MockTts` into `build_hud_controller`, and no live microphone capture or local ASR backend was wired into `run_hud`. As a result, desktop builds could not inspect real active windows, capture screens, inject approved OS actions, speak replies aloud, or transcribe live microphone speech locally.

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
  - `TinyAsrEngine` (`crates/pony-vesper-voice/src/tinyasr_engine.rs`, live engine gated behind `#[cfg(feature = "tinyasr")]`, pure-`std` catalog/TZF/CJK helpers always compiled): integrates `dkaraush/tinyasr` (pinned to the same commit as `pony-speak`) with `TelegramMessenger/TinyASR` model pins, `TZF1`..=`TZF7` magic validation, quiet-microphone VAD gain rescue, and CJK no-space word-piece formatting.
- Wire `NativePlatformDriver`, `NativeTtsEngine`, and the background microphone-to-TinyASR capture worker in `crates/pony-vesper-cli/src/lib.rs`, and pass `SAFE_CHILD_ENV_ALLOWLIST` + local TinyASR model resolution (`PONY_VESPER_TINYASR_MODEL` + `PONY_VESPER_TINYASR_VAD`, `PONY_VESPER_TINYASR_DIR`, or `<config_dir>/models`, plus optional `PONY_VESPER_TINYASR_LANG`) from `desktop_main.rs`.

## Alternatives considered

- **Remote Whisper-compatible HTTP ASR**: Rejected per user requirement — local offline CPU-only `tinyasr` (matching `pony-speak`) avoids external audio uploads, API keys, and cloud latency.
- **Add `cpal`, `enigo`, and `xcap` external crates**: Rejected because the workspace has offline pure-`std` MSRV 1.91 CI gates and a locked `Cargo.lock`; direct Win32/WinMM FFI under `os-native` and stdin-piped OS TTS/capture backends provide native Windows/macOS/Linux support with zero new crates in default features.
- **Pass TTS text as a CLI argument**: Rejected because command-line interpolation risks shell injection and leaks spoken content in process listings; delivering sanitized text via child `stdin` avoids both.

## Consequences

- Builds with `--features os-native,tinyasr` (including the Windows release binary) execute real desktop inspection, screenshots, input injection, native TTS playback, and local CPU-only microphone-to-TinyASR transcription while preserving all compile-time safety, TOCTOU, and `PrivacyShield` invariants.
- Default workspace builds (`cargo test --workspace --locked`, MSRV 1.91) remain 100% pure-`std` with zero external crates and zero `std::env` reads inside library crates.
