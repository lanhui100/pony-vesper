# pony-vesper-mcp

Headless MCP JSON-RPC 2.0 server over `stdio`, with zero UI dependency.

## Config

- Pure `std`, no feature flags, `#![forbid(unsafe_code)]`.
- Entry point is `pony-vesper --mcp` (`has_interactive_ui = false`).

## Semantics

- Framing: bounded 1 MiB newline-delimited JSON (`MAX_FRAME_BYTES`), max JSON depth 32, duplicate-key rejection, UTF-16 surrogate validation, strict unknown-field rejection.
- MCP `2024-11-05` `inputSchema` tool definitions; stdout is pure JSONL.
- All tool calls route through `AgentEngine` / `SafetyGate` / `PrivacyShield` tagged `TriggerSource::McpExternal`; self-approval fields are rejected (`-32004`).
- In headless mode `HighRisk` actions fail closed.

## Limitations

- No interactive approval path in this crate; out-of-band confirmation requires a UI layer.
- Transport is stdio only; no TCP/WebSocket listener.
