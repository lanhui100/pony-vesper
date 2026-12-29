# pony-vesper-cli

Embeddable facade library (`pony_vesper_cli`) and thin `pony-vesper` binary.

## Config

- Features: `default = ["cli"]`; `cli` builds the binary; `gpui-native` forwards to `pony-vesper-ui`; `os-native` forwards to `pony-vesper-platform`; `self-update` adds the `ureq` HTTPS transport for `--check-update` (optional, default build stays pure `std`).
- Binary requires feature `cli`; library builds with `--no-default-features`.

## Semantics

- Exposes `AppConfig`, structured `AppError`, and composable entrypoints (`build_engine`, `run_mcp`, `build_hud_controller`, `run_hud`) for Super App integration.
- CLI argument parsing/dispatch (`CliMode`, `parse_args`, `run_cli`) is isolated behind `#[cfg(feature = "cli")]`.
- Library code performs no `std::env` reads, no global logging init, no `process::exit`, and no direct stdout/stderr writes.

## Limitations

- Modes: MCP stdio server, native HUD, and `--check-update` (needs `self-update` feature; prints one JSON line: `up-to-date` or `available` with url/sha256/size/source).
- Modes are limited to MCP stdio server, native HUD and update check; no daemon or remote-control socket.
- `run_hud` needs `gpui-native` to render; without it the pure-`std` controller runs headless.
