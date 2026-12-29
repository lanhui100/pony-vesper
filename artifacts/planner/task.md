# Pony-Vesper v0.2.0 (Skydive + Benson) Implementation Plan

- [/] Phase 1: Multimodal Vision Pipeline + Async Multi-Step Observe-Plan-Act-Verify Orchestrator
  - [ ] Pure-std screenshot downscaler + PNG encoder (`1024px` routine / `1280px` detail + `CloseUp` crop + `ScreenChange` diff hash)
  - [ ] Sensitive browser domain full-window fail-closed check in `PrivacyShield` (bank/payment/password manager domains)
  - [ ] Multimodal `LlmPlanRequest` (base64 PNG `image_url` + pointer pos + step history with `ScreenHistoryPolicy` budget pruning) & `LlmPlanResponse` (multi-action batch, `done` flag, `guide_annotations` for InkOverlay)
  - [ ] `AgentState::Paused` + async multi-step `Observe -> Plan -> Act -> Verify` loop (`handle_final_command_multistep` / background worker + `AgentProgressEvent` stream + `pause` / `resume` / `steer` + `Early Start` + transient retry & optional model escalation)
  - [ ] Update `pony-vesper-cli/src/http_llm.rs` & wire async non-blocking execution in `cli/src/lib.rs`
  - [ ] Unit tests + `cargo fmt`, `cargo test --workspace --locked`, `cargo clippy`
  - [ ] 3-Way Parallel Adversarial Audit (Phase 1) -> ALL 3 `VERDICT: PASS`

- [ ] Phase 2: Skydive/Benson Floating HUD (`StatusPill`), Independent Settings/Onboarding, Full-Screen `InkOverlay` & Global Hotkeys/Tray Menu
  - [ ] `pony-vesper-platform`: Full-screen click-through `Win32InkOverlay` (`WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST`) for highlight boxes, click ripples, virtual cursor, and Guide Mode circles/arrows/labels + Win32 Tray right-click context menu (`TrackPopupMenu`)
  - [ ] `pony-vesper-ui`: Replace `880x660` opaque box with frameless always-on-top `StatusPill` floating capsule (draggable dock Left/Center/Right, auto-bound `WDA_EXCLUDEFROMCAPTURE`) + expandable compact streaming reply/step card (draining countdown bar on Undo/Confirm, hover-to-pause, 1-click copy/Resume/Stop) + separate `SettingsWindow` & 3-step `OnboardingWindow` (with keyless Try Demo)
  - [ ] Wire `poll_global_hotkey()` (`Alt+Space`, `Ctrl+Alt+B`, `Ctrl+Alt+M`, `Esc x 2`) and tray menu actions into live runtime loop
  - [ ] 3-Way Parallel Adversarial Audit (Phase 2) -> ALL 3 `VERDICT: PASS`

- [ ] Phase 3: Desktop UX Polish, IME/Waveform, `$0` Local Fast-Path Expansion & `WatchEye`
  - [ ] Native IME / clipboard / cursor text input polish + live mic level waveform & streaming `HeardLine` captions in `StatusPill`
  - [ ] `$0` local fast-path expansion: window tiling (`left`/`right`/`maximize`), custom `shortcuts.md` voice macros, and cursor-aware "what is this?"
  - [ ] Lightweight `WatchEye` background window watcher ("tell me when this build/download finishes")
  - [ ] 3-Way Parallel Adversarial Audit (Phase 3) -> ALL 3 `VERDICT: PASS`

- [ ] Final Release Gate (`v0.2.0`)
  - [ ] Bump workspace version to `0.2.0` (`Cargo.toml` + `Cargo.lock` + `node scripts/check-version-sync.mjs`) + update README & ADR
  - [ ] 3-Way Parallel Global Adversarial Audit across `origin/main..HEAD` -> ALL 3 `VERDICT: PASS`
  - [ ] Push PR, verify all Windows/Linux CI green, merge to `main`, push tag `v0.2.0`, monitor Release workflow until `v0.2.0` published
