# pony-vesper-core

Executor-agnostic agent runtime: `AgentLoop`, fast-path router, ZDR-enforced LLM layer, reserve-reconcile `CostGuard`, and secrets/state-machine helpers.

## Config

- Pure `std`, no feature flags, `#![forbid(unsafe_code)]`.
- LLM endpoints are configured through `llm` / `http_transport` types; API keys live in `secrets` and never reach UI state.

## Semantics

- `AgentEngine` drives the deterministic state machine and emits read-only `HudSnapshot` views.
- `is_zdr_verified_endpoint` requires HTTPS, allowlisted hosts/paths, port 443, and rejects userinfo, path traversal, plaintext `http://`, and redirects.
- `CostGuard` reserves budget before calling an LLM and reconciles actual usage afterwards.
- Fast-path routing handles direct intents without an LLM round-trip.

## Limitations

- HTTP transport is a minimal pure-`std` client; no connection pooling or streaming responses.
- `update` module only parses/validates manifests, compares versions and orders endpoints (MinIO mirror first, GitHub fallback); network I/O is injected via `UpdateHttp`, so it stays pure `std`. It enforces https-only endpoints and `.signature` is absent: integrity rests on HTTPS plus the manifest `sha256`, not on a cryptographic signature.
- ZDR verification is an allowlist check, not an attestation against a compromised endpoint.
