# pony-vesper-platform

OS abstraction layer: `PlatformDriver`, overlay/tray adapters, and RAII `InputGuard`.

## Config

- Features: `default = []` (pure-`std` mock driver); `os-native` enables the OS backend (`OsBackendKind`, `NativeOverlayPolicy`) and allows platform FFI.
- `#![cfg_attr(not(feature = "os-native"), forbid(unsafe_code))]`.

## Semantics

- `PlatformDriver::execute` only accepts a move-only `ApprovedAction`; every execution is wrapped in an RAII `InputGuard` and returns an `ExecutionReceipt`.
- `OverlayWindowExt` and `TrayAdapter` define the window/tray seams consumed by UI and CLI layers.
- `MockPlatformDriver` / `MockOverlayWindow` / `MockTrayAdapter` provide deterministic headless testing doubles.

## Limitations

- The `os-native` backend provides policy detection and platform scaffolding; real desktop input injection needs an OS-capable runtime and is gated behind the feature.
- `MockPlatformDriver` is for tests and smoke flows only; it performs no real input synthesis.
