<p align="left"><img src="assets/pony-vesper-logo-dark.svg" width="64" height="64" alt="Pony-Vesper Logo" /></p>

# Pony-Vesper

Rust + GPUI (`=0.3.0`) implementation of **Pony-Vesper**, a voice-first desktop AI assistant with compile-time safety capabilities, fail-closed privacy shielding, ZDR-enforced BYOK LLM routing, and a strictly headless MCP JSON-RPC 2.0 stdio server.

## Highlights in v0.2.2

- **Progress-Gated Long Tasks, Effort Escalation & Adaptive Visual Guide**: Up to `200` progress-gated multi-step turns with transient LLM retries, malformed-response recovery, and `"Thinking harder"` `ReasoningEffort` escalation; semantic `HudBarTone` (`Neutral`/`Amber`/`Red`); persistent draggable overlay annotations (100 cap, Rec. 709 adaptive black/white contrast); and `$0` voice-driven `GuideSession` (`next`/`back`/`done`/`clear the drawings`).
- **DRM Capture Pause, Human-Message Confirmation & Unsaved-Work Guard**: Automatic capture pause on DRM-protected media (`PrivacyError::ProtectedMediaPlayback`, including `WatchEye`); Allow/Deny confirmation before sending human messages (`Enter`/Send click, while keeping `Shift+Enter` for newlines) vs terminal `split_terminal_type_and_enter`; and auto-pause on unsaved-work dialogs.
- **`$0` Meta-Controls, Voice-Recorded Skills & Opt-In Personal Memory**: Say-it-at-any-time meta-controls (`stop talking back`, `lower your effort` / `think harder`, `remember that ...`, `forget ...`) and `$0` tab-by-position / switch-back-to-app fast-paths; voice-recorded `$0` Skills (`save that as a skill called ...`, `delete skill ...`, 3x repetition auto-suggest, live password-field exclusion, kill-switch barriers); and opt-in (`enabled: false` default) utterance-only redacted Personal Memory (viewable/undoable/deletable).
- **90-Day Cost Attribution, Input Hardening & Expressive HUD**: 90-day per-provider cost ledger with atomic `0600` persistence and priority-ordered Settings tabs (always opening at `Model & Keys`); web form date segmented input & placeholder verification plus Windows legacy console (`conhost`/`cmd`/`powershell`) long-text chunking & tighter `SendInput` pacing; and Pony status Mascot (`Listening`/`Thinking`/`Working`/`Asking`/`Sleeping` + Settings toggle) with bounded vector overlay frame animations.

## Highlights in v0.2.1

- **P0 Security & Protocol Hardening**: Strict URL host/userinfo/port validation for `shortcuts.md` `open` targets; fail-closed domain re-check & paused-goal cleanup on OOB confirmation rejection/approval; lock-free `WatchEye` & non-blocking `SafetyGate` checks; hardened symlink/FIFO-safe config & `shortcuts.md` loading (`O_NOFOLLOW | O_NONBLOCK`, `FILE_FLAG_OPEN_REPARSE_POINT`, post-open regular-file/inode verification); and UTF-8-safe truncation & untrusted-delimiter escaping.
- **Prompt Cache Fix, Keyless Local Loopback VLM & Smart Vision Loop**: Static `system_prompt` prefix for high KV cache hit rates (per-request nonce moved into user payload with `[UNTRUSTED_SCREEN_DELIMITER: ...]` framing); zero-key local loopback VLM support (`127.0.0.1` / `localhost` / `[::1]` for Ollama/LM Studio/vLLM with automatic key clearing on provider switch); cursor-centered `CloseUp` cropping for deictic queries; and `dHash` unchanged-frame skip + 2-step `[VERIFY]` hint + 3-step clean auto-pause.
- **High-Frequency Voice, WatchEye & HUD Polish**: `MicMode` (`WakeWord` / `HoldToTalk` / `ToggleTap`) with mute preservation and configurable `vad_end_grace_ms` (`600–2500 ms`); full-duplex active barge-in (silences TTS without cancelling the active goal); 4 natural-language `WatchEye` presets (`TitleContains`, `TitleChanged`, `ScreenChanged`, `ScreenStabilized`) with live countdown badge; real Win32 `SetWindowPos` HUD edge docking; color-coded daily budget progress bar; and symlink-safe `shortcuts.md` mtime hot-reload.

## Highlights in v0.2.0

- **Multimodal Vision & Multi-Step Agent Loop**: Pure-`std` adaptive PNG/Deflate/Base64 screenshot encoder (`1024px` routine / `1280px` detail / `CloseUp` crop with `crop_origin` desktop coordinate mapping), `dHash` screen-change detection, structured batch action & guide-annotation JSON planning, mid-task steering, pause/resume, and fail-closed browser-domain privacy blocking.
- **Floating StatusPill HUD, Click-Through InkOverlay & First-Run Onboarding**: Compact collapsible floating capsule (`CollapsedPill` / `ExpandedDrawer` / `Settings` / `Onboarding`) with live 5-bar RMS voice waveform, redacted `HeardLine` caption, draining OOB confirmation countdown with inline `Approve`/`Reject`, Win32 layered click-through `Win32InkOverlay` (`WS_EX_TRANSPARENT` + `WDA_EXCLUDEFROMCAPTURE`), native system tray menu, and a keyless `$0` Try Demo onboarding flow.
- **$0 Local Fast-Paths, `shortcuts.md` Macros & `WatchEye`**: Instant cross-platform window tiling (`snap left/right`, `maximize`, `minimize`, `switch window` + Chinese aliases), symlink-safe `shortcuts.md` macro loading (all actions routed through `SafetyGate` with `HighRisk` escalation for URLs/paths), and epoch-guarded lock-free `WatchEye` background screen/window monitoring with fail-closed `PrivacyShield`.

## Architecture (Strict Acyclic DAG)

```text
pony-vesper-safety
   ├── pony-vesper-platform (depends on safety)
   ├── pony-vesper-voice    (depends on safety)
   └── pony-vesper-core     (depends on safety + platform)
          ├── pony-vesper-mcp (depends on safety + platform + core; strictly headless: ZERO UI dependency)
          └── pony-vesper-ui  (depends on safety + platform + core + voice; pure-std ViewModel + optional GPUI 0.3.0)
                 └── pony-vesper-cli (`pony-vesper` binary)
```

### Core Security & Reliability Invariants
- **Compile-Time Capability Pattern**: `PlatformDriver::execute` only accepts move-only `pony_vesper_safety::ApprovedAction` (private constructor, no `Clone`/`Copy`), wrapped in RAII `InputGuard`.
- **Contextual Risk & Out-of-Band Confirmation**: `SafetyGate` evaluates `Action × TargetContext × TriggerSource` with HMAC-SHA256 tokens (TTL ≤ 30s, bounded pending queue, single-use `consume_once`, full `pid + window_id + ui_state_hash` TOCTOU check, and live `HardBlocked` re-verification). Only `pony-vesper-ui` can emit `ApprovalChannel::OutOfBandUiClick`; `McpClient` and `VoiceTranscript` approvals are categorically rejected.
- **Fail-Closed PrivacyShield**: Password managers and sensitive windows are blocked before cost reservation or LLM invocation; screenshots black out sensitive pixel rects; secrets/keys/cards/JSON KV credentials are redacted in linear time.
- **Strict ZDR Enforcement**: `is_zdr_verified_endpoint` validates HTTPS scheme, exact allowlisted hosts/paths, port 443, and rejects `@` userinfo, `..`/`%2e`/`%2f`/`%5c` traversal, external plaintext `http://`, and redirects (`follow_redirects: false` + 3xx rejection).
- **Pure-`std` Hardened MCP Server**: `pony-vesper --mcp` runs with `has_interactive_ui = false`, MCP `2024-11-05` `inputSchema`, bounded 1 MiB frames (`fill_buf`/`consume` newline sync), max JSON depth 32, duplicate-key rejection, self-approval rejection (`-32004`), and pure JSONL `stdout`.

## Release and Update Check

- Release artifacts are built from `vX.Y.Z` tags by `.github/workflows/release.yml` (Windows x64 only): `pony-vesper_<version>_x64.zip` + `.sha256` + `latest.json`.
- Distribution is **MinIO first, GitHub Releases fallback**: the manifest is mirrored to `https://s3.ponyjob.top/pony-vesper/latest.json` and the client tries that endpoint before `https://github.com/lanhui100/pony-vesper/releases/latest/download/latest.json`.
- Check for updates: `pony-vesper --check-update` (build with `--features self-update`; prints one JSON line). Default builds stay pure `std` with zero external crates.

## Toolchain Requirements (MSRV)
- **Offline Pure-`std` Workspace (`default` features)**: `rustc >= 1.91` (zero external crates, zero GPU required).
- **Desktop Native HUD (`gpui-native,os-native,tinyasr`)**: `rustc >= 1.95` (required by GPUI `=0.3.0` transitive dependency `oo7@0.7.3`) plus desktop display/GPU libraries.

## Quick Start

### 1. Run Offline Pure-`std` Tests & Lints (`rustc >= 1.91`)
```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

### 2. Run Headless MCP Server (`stdio`)
```bash
cargo run --bin pony-vesper -- --mcp
```

Example MCP client configuration (Claude Desktop / Cursor):
```json
{
  "mcpServers": {
    "pony-vesper": {
      "command": "pony-vesper",
      "args": ["--mcp"],
      "env": {
        "PONY_VESPER_OPENROUTER_API_KEY": "sk-or-..."
      }
    }
  }
}
```

### 3. Build Native Desktop App with GPUI `=0.3.0` + Local TinyASR (`rustc >= 1.95`)
```bash
cargo build --release -p pony-vesper-cli --features gpui-native,os-native,http-llm,tinyasr
./target/release/pony-vesper-desktop
```
- `pony-vesper-desktop` (`windows_subsystem = "windows"` on Windows release builds) opens the normal GPUI desktop window without spawning a console window.
- `pony-vesper` remains the console CLI/MCP binary (`--hud`, `--mcp`, `--check-update`, `--version`).
- Non-secret desktop settings (endpoint, model, ZDR toggle, daily budget, wake word, sleep timeout) persist to `%APPDATA%\pony-vesper\settings.json` (Windows) or `$XDG_CONFIG_HOME/pony-vesper/settings.json` / `$HOME/.config/pony-vesper/settings.json` (Unix); API keys stay in memory/env and are never written to disk.
- Under `--features os-native`, `pony-vesper` uses `NativePlatformDriver` (on Windows: Per-Monitor V2 DPI, virtual-desktop `SendInput`/`BitBlt` with pre+post `EnumWindows` privacy masking, DWM bounds, pure-Rust COM `IUIAutomation` password/URL detection, `WH_MOUSE_LL`/`WH_KEYBOARD_LL` human-override & global hotkeys, plus native `Win32OverlayWindow`/`Win32TrayAdapter`; `osascript`/`screencapture` on macOS; `xdotool` on Linux), `NativeTtsEngine` (persistent `CREATE_NO_WINDOW` SAPI5 async worker on Windows, `say` on macOS, `espeak-ng`/`espeak`/`spd-say` on Linux via stdin), and `NativeAudioInput` (6-slot `CALLBACK_EVENT` WinMM ring buffer on Windows, `arecord`/`rec` on Unix).
- Under `--features tinyasr`, local CPU-only INT4 streaming ASR uses **Telegram TinyASR** (aligned with `pony-speak`'s pinned `TelegramMessenger/TinyASR` packs and `silero_vad.onnx.gz`). On first launch, `pony-vesper-desktop` automatically downloads and SHA-256-verifies the selected language pack + `silero_vad.onnx.gz` (`huggingface.co` primary, `hf-mirror.com` fallback) into `%APPDATA%\pony-vesper\models` (or `$XDG_CONFIG_HOME/pony-vesper/models`). Override via `PONY_VESPER_TINYASR_DIR`, `PONY_VESPER_TINYASR_MODEL` + `PONY_VESPER_TINYASR_VAD`, or `PONY_VESPER_TINYASR_LANG`.
