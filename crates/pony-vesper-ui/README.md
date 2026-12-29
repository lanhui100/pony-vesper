# pony-vesper-ui

Desktop UI layer: pure-`std` deterministic ViewModel/Controller plus optional GPUI 0.3.0 native rendering.

## Config

- Features: `default = []` (headless ViewModel only); `gpui-native` enables GPUI `=0.3.0` + `gpui_platform = "=0.3.0"` (needs `rustc >= 1.95`).
- `#![forbid(unsafe_code)]`.

## Semantics

- `hud`, `overlay`, and `settings` consume read-only `HudSnapshot` DTOs so UI logic is unit-testable headless.
- UI never calls `PlatformDriver::execute` directly.
- UI is the only layer allowed to construct `ApprovalChannel::OutOfBandUiClick` on an explicit human click.
- All displayed text passes through `PrivacyShield::redact_text`; raw API keys never enter UI state.

## Limitations

- GPUI native rendering is optional and untested in pure-`std` CI; requires a GPU/display environment.
- No accessibility tree or screen-reader support beyond native GPUI defaults.
