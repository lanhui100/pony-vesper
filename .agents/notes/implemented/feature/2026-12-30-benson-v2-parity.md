# Agent Note: Benson v2.0.0 Parity Release (v0.2.2)

Status: implemented

## Problem

Pony-Vesper v0.2.1 shipped core safety, privacy, vision, and voice foundations, while Benson v2.0.0 introduced major usability, reliability, and safety ergonomics across long-running tasks, visual guidance, human-message confirmation, `$0` local voice controls/skills, opt-in personal memory, 90-day cost attribution, web-form/console input hardening, and expressive HUD feedback. Adopting these capabilities in Pony-Vesper must preserve all compile-time safety capabilities (`ApprovedAction` + `SafetyGate`), fail-closed `PrivacyShield`, ZDR routing, `#![forbid(unsafe_code)]`, and zero-external-crate pure-`std` default builds.

## Decision

Implement all 9 applicable v2.0.0 parity capabilities across `pony-vesper-safety`, `pony-vesper-platform`, `pony-vesper-core`, and `pony-vesper-ui`, bumping the workspace version to `0.2.2`:

1. **Progress-Gated Long Tasks & Effort Escalation**: Raise `MAX_MULTISTEP_TURNS` to `200`, add transient LLM retry, malformed-response/step error recovery, and automatic `"Thinking harder"` `ReasoningEffort` escalation.
2. **HUD Bar Tone, Persistent Adaptive Annotations & `$0` Voice Guide**: Add semantic `HudBarTone` (`Neutral`/`Amber`/`Red`), persistent draggable annotations capped at 100 with Rec. 709 `adaptive_contrast_rgb`, and `$0` local `GuideSession` voice commands (`next`/`back`/`done`/`clear the drawings`).
3. **DRM Capture Pause, Human-Message Allow/Deny vs Terminal Split & Unsaved-Work Pause**: Pause capture on DRM protected media (`PrivacyError::ProtectedMediaPlayback`, including `WatchEye`), gate human-message submission (`Enter`/Send click, while allowing `Shift+Enter`) separately from terminal `split_terminal_type_and_enter`, and auto-pause on unsaved-work dialogs (`detect_unsaved_work_dialog`).
4. **Say-It-At-Any-Time `$0` Meta-Controls & Tab/App Fast-Paths**: Add `MetaControlCommand` (`stop talking back` / `tts_muted`, `lower your effort` / `think harder`, `remember that ...`, `forget ...`) and `$0` tab-by-position / switch-back-to-app fast-paths in `router.rs`.
5. **Voice-Recorded `$0` Skills & 3x Repetition Auto-Suggest**: Add `SkillStore` (`save that as a skill called ...`, `delete skill ...`, 3x repetition auto-suggest) with live password-field exclusion and `expected_gen` kill-switch barriers between replayed actions.
6. **Opt-In Utterance-Only Personal Memory**: Add `PersonalMemoryStore` (`enabled: false` by default, `MemoryOrigin::UserUtterance` only, redacted & byte-bounded, viewable/undoable/deletable/clearable, injected only when opted in).
7. **90-Day Per-Provider Cost Ledger & Priority Settings Order**: Extend `CostGuard` with 90-day per-provider attribution (`LEDGER_RETENTION_DAYS = 90`, `MAX_HISTORY_ENTRIES = 1024`, atomic `0600` persistence backwards-compatible with 1-line ledgers) and priority-ordered `SettingsTab` always opening on `Model & Keys`.
8. **Web Form Date Segmented Input & Windows Legacy Console Hardening**: Add `detect_date_field_spec`, `normalize_date_segments_for_spec`, `expand_segmented_date_type_actions`, `verify_date_field_placeholder_replaced`, plus `harden_legacy_console_long_text` (32-char UTF-8 chunks) and `type_text_pacing_for_process` (`12` UTF-16 units / `12 ms` for `conhost`/`cmd`/`powershell`).
9. **Pony Status Mascot & Bounded Vector Overlay Frame Animation**: Add `MascotMood` (`Listening`/`Thinking`/`Working`/`Asking`/`Sleeping`) with `HudCommand::SetMascotEnabled` toggle and `OverlayFrameAnimation` (`MAX_ANIMATION_FRAMES = 60`, clamped `16..=2000 ms`, redacted labels).

## Alternatives considered

- **Add external crates for date parsing (`chrono`/`time`), persistence (`serde_json`), or animations**: Rejected to preserve the zero-external-crate pure-`std` default workspace, offline buildability, and minimal supply-chain surface.
- **Auto-enable Personal Memory from screen/LLM context**: Rejected in favor of strict opt-in (`enabled: false` default) and `MemoryOrigin::UserUtterance`-only storage with `PrivacyShield` redaction so untrusted screen text can never poison persistent memory.
- **Bypass `SafetyGate` during Skill replay or legacy-console chunking**: Rejected; every replayed Skill step, date segment, and console text chunk continues to flow through `SafetyGate`, `InputGuard`, and `expected_gen` kill-switch checks.

## Consequences

- Workspace version advances from `0.2.1` to `0.2.2` with 147 passing pure-`std` tests and zero `clippy -D warnings` diagnostics.
- All new features remain headless-testable and enforce existing compile-time capability, privacy, and ZDR invariants without adding default dependencies.
