# Agent Note: Live HTTP LLM transport and non-secret desktop config persistence

Status: implemented

## Problem

Even with a normal GPUI desktop window and interactive chat/settings controls, `crates/pony-vesper-cli/src/lib.rs` still injected `MockLlmTransport` unconditionally into `build_engine`, so desktop users always received `"Ready (offline mock transport)"` instead of real LLM replies. In addition, settings changed in the GPUI Settings panel were only held in memory and lost on restart.

## Decision

- Add `AgentEngine::new_with_shared_config` in `crates/pony-vesper-core/src/agent.rs` so `AgentEngine` and the live LLM transport share a single `Arc<Mutex<ProviderConfig>>` and runtime Settings updates take effect on the very next request without restarting.
- Add an optional `http-llm = ["dep:ureq"]` feature to `crates/pony-vesper-cli/Cargo.toml` reusing the already-locked `ureq 2.x` (`default-features = false, features = ["tls"]`) dependency so default builds remain 100% pure-`std` (MSRV 1.91).
- Implement `crates/pony-vesper-cli/src/http_llm.rs`:
  - `DynamicHttpLlmTransport<E: RawHttpExecutor>` (pure-`std`) reads the latest `ProviderConfig`, releases the mutex before network I/O, delegates wire encoding/ZDR validation/reply parsing to `pony-vesper-core`, and redacts transport errors and replies via `PrivacyShield`.
  - `UreqHttpExecutor` (`#[cfg(feature = "http-llm")]`) enforces `.redirects(0)`, explicit connect/read timeouts, bounded response reads (`max_response_bytes + 1`), and preserves status/location headers for `validate_http_response`.
- Implement `crates/pony-vesper-cli/src/config_store.rs` (pure-`std`, zero `std::env` reads) to atomically persist ONLY non-secret `SettingsDraft` fields (`endpoint_url`, `model`, `zero_data_retention`, `daily_budget_micros`, `wake_word`, `sleep_timeout_secs`) with `0o600` permissions on Unix and fail-closed validation via `SettingsViewModel::from_masked` on both load and save. API keys are structurally excluded and never written to disk.
- Wire `DynamicHttpLlmTransport<UreqHttpExecutor>` in `build_engine` under `#[cfg(feature = "http-llm")]`, attach the persistence callback in `build_hud_controller` when `AppConfig::config_path` is set, and load persisted settings in `desktop_main.rs` on startup.
- Update `.github/workflows/ci.yml` (`--features self-update,http-llm` clippy + `--features gpui-native,os-native,http-llm` check) and `.github/workflows/release.yml` (`--features cli,gpui-native,os-native,self-update,http-llm`).

## Alternatives considered

- **Add `reqwest` + `tokio` for live HTTP**: Rejected because it would introduce a large async runtime and dozens of new locked crates when `ureq 2.12.1` + `rustls` is already locked in `Cargo.lock` and fits `LlmTransport::plan`'s synchronous signature cleanly.
- **Persist API keys into `settings.json`**: Rejected because storing plaintext secrets in user config JSON violates the repository's secret-handling invariants; API keys remain in environment variables or in-memory `Redacted<String>`.

## Consequences

- Release builds of `pony-vesper-desktop.exe` and `pony-vesper.exe` now send real ZDR-enforced HTTPS requests to OpenRouter, Anthropic, OpenAI, or local loopback OpenAI-compatible endpoints and persist non-secret settings across restarts.
- Default workspace builds (`cargo test --workspace --locked`, MSRV 1.91) and embeddable `--no-default-features` builds remain pure-`std` with zero external crates and zero `std::env` calls in library code.
