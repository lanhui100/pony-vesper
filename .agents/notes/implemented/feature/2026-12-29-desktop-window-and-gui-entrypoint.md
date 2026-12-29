# Agent Note: Normal desktop window and dedicated Windows GUI entrypoint

Status: implemented

## Problem

Double-clicking the released `pony-vesper.exe` on Windows opens a console terminal window with no usable desktop interface:

- `crates/pony-vesper-cli/src/main.rs` builds under the default Windows `console` subsystem, so launching from Explorer always spawns a terminal window.
- `crates/pony-vesper-ui/src/gpui_app.rs` opens a 420×220 `WindowKind::PopUp` without a titlebar or standard window controls and discarded the `Task` returned by `gpui 0.3.0`'s `cx.open_window(...)` via `let _ = ...` (cancelling the async window creation task on drop) as well as swallowing `handle_command(...)` errors.
- Switching `pony-vesper.exe` itself to `windows_subsystem = "windows"` would break stdio JSONL piping for `--mcp`, `--version`, and `--check-update` smoke tests in `.github/workflows/release.yml`.

## Decision

- Keep `pony-vesper` (`crates/pony-vesper-cli/src/main.rs`) as the console-subsystem CLI/MCP binary so `--mcp`, `--version`, and `--check-update` preserve clean stdin/stdout behavior.
- Add a dedicated desktop binary `pony-vesper-desktop` (`crates/pony-vesper-cli/src/desktop_main.rs`, gated on `required-features = ["cli", "gpui-native"]`) with `#![cfg_attr(all(target_os = "windows", not(debug_assertions)), windows_subsystem = "windows")]` and a redacting file-backed `DesktopLogSink` (`<temp_dir>/pony-vesper-desktop.log`) so startup/window errors remain observable without a console.
- Upgrade `crates/pony-vesper-ui/src/gpui_app.rs` from `WindowKind::PopUp` (420×220) to a standard resizable `WindowKind::Normal` desktop window (840×620, min 520×400, system titlebar `"Pony-Vesper"`, focused and shown on launch) with explicit `QuitMode::LastWindowClosed`, awaiting `cx.open_window(...)` inside `cx.spawn(...).detach()` and routing failures through `UiController::report_error` (redacted via `PrivacyShield::redact_text`). Surface redacted `UiController::handle_command` errors in the view.
- Build with `--features cli,gpui-native,os-native,self-update` and package both `pony-vesper-desktop.exe` and `pony-vesper.exe` into the Windows release zip in `.github/workflows/release.yml`.

## Alternatives considered

- **Set `windows_subsystem = "windows"` directly on `pony-vesper.exe`**: Rejected because Windows GUI-subsystem binaries detach from parent console stdout/stderr unless `AttachConsole` (requiring `unsafe` FFI, forbidden by `#![forbid(unsafe_code)]`) is used, which would break `--mcp`, `--version`, and CI smoke tests.
- **Keep `WindowKind::PopUp` and only increase size**: Rejected because popup windows lack normal taskbar presence, window chrome, and predictable focus behavior on Windows desktops.

## Consequences

- Windows release archives contain two executables: `pony-vesper-desktop.exe` for double-click desktop usage and `pony-vesper.exe` for CLI/MCP usage.
- Default pure-`std` builds (`cargo test --workspace --locked`, MSRV 1.91) remain unaffected because `pony-vesper-desktop` is gated behind `gpui-native`.
