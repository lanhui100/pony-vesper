# pony-vesper-safety

Zero-dependency safety core: compile-time capability token, contextual risk gate, and fail-closed privacy shield.

## Config

- Pure `std`, no feature flags, no external crates, `#![forbid(unsafe_code)]`.

## Semantics

- `SafetyGate::evaluate` scores `Action × TargetContext × TriggerSource` into `GateDecision` (`Allow`, `Confirm`, `Block`, `HardBlocked`).
- `ApprovedAction` is move-only (private constructor, no `Clone`/`Copy`) and only obtainable through `SafetyGate`.
- `ConfirmationToken` is HMAC-SHA256 bound, TTL ≤ 30s, single-use (`consume_once`), bounded pending queue.
- `PrivacyShield` blocks sensitive windows (password managers) before cost reservation, blackouts sensitive pixel rects, and redacts secrets/keys/cards/JSON KV credentials in linear time.
- `ApprovalChannel::VoiceTranscript` / `McpExternal` can never approve high-risk confirmations.

## Limitations

- No OS or network I/O; randomness/crypto are pure-`std` implementations intended for local process integrity, not FIPS-certified cryptography.
- Redaction is pattern/heuristic based and does not replace user review of outbound payloads.
