# Agent Note: Minimalist brand logo and Windows PE icon embedding

Status: implemented

## Problem

Released Windows executables (`pony-vesper-desktop.exe` and `pony-vesper.exe`) shipped with the generic default OS application icon, and the repository had no canonical brand logo assets for docs, taskbar, or Explorer presentation.

## Decision

- Add canonical minimalist dual-stroke pony logo assets (no star/sparkle motif, warm alabaster `#F4F1EC` on twilight obsidian `#0E1015`) under `assets/`:
  - `assets/pony-vesper-logo.svg` (transparent monochrome vector mark)
  - `assets/pony-vesper-logo-dark.svg` (rounded-square app icon vector)
  - `assets/pony-vesper-logo-512.png` and `assets/pony-vesper-logo-transparent-512.png`
  - `assets/pony-vesper.ico` (7-resolution Windows icon: `16`, `24`, `32`, `48`, `64`, `128`, `256` px)
- Add `crates/pony-vesper-cli/windows/pony-vesper.rc` (`1 ICON "pony-vesper.ico"`) and a pure-`std` `#![forbid(unsafe_code)]` `crates/pony-vesper-cli/build.rs` that compiles the resource script via `rc.exe` on `windows/msvc` targets (searching `PATH` and Windows Kits `10/bin/<latest>/<arch>/rc.exe`) and passes `cargo:rustc-link-arg-bin=...=<OUT_DIR>/pony-vesper.res` for `pony-vesper` (when `cli` is enabled) and `pony-vesper-desktop` (when both `cli` and `gpui-native` are enabled).
- Display `assets/pony-vesper-logo-dark.svg` at the top of `README.md`.

## Alternatives considered

- **Add `winresource` or `embed-resource` build dependency**: Rejected because adding an external build crate would introduce new transitive dependencies into `Cargo.lock` and complicate the zero-external-crate pure-`std` default workspace promise.
- **Embed a star/sparkle AI motif**: Rejected in favor of a more restrained, timeless two-stroke geometric pony silhouette with stronger small-size legibility at 16×16 px.

## Consequences

- Windows MSVC builds automatically embed the multi-resolution Pony-Vesper icon into `pony-vesper-desktop.exe` and `pony-vesper.exe` with zero new Rust dependencies.
- Non-Windows builds and offline pure-`std` workspace checks return early in `build.rs` with zero impact on MSRV 1.91.
