#![forbid(unsafe_code)]

//! Headless MCP (Model Context Protocol) JSON-RPC 2.0 server over `stdio`.
//!
//! Security & architectural invariants:
//! - Strictly headless: zero dependency on `pony-vesper-ui` or any GUI crate.
//! - Pure `std` JSON parser with hard nesting depth cap (`MAX_JSON_DEPTH = 32`),
//!   1 MiB bounded line/frame reader (`MAX_FRAME_BYTES`), duplicate-key rejection,
//!   UTF-16 surrogate pair validation, and strict unknown-field rejection.
//! - All tool calls route through `AgentEngine` / `SafetyGate` / `PrivacyShield`
//!   tagged with `TriggerSource::McpExternal`.
//! - Self-approval (`confirm=true`, `approve=true`, `approval_token`, etc.) is
//!   categorically rejected (`MCP_SELF_APPROVAL_FORBIDDEN`).
//! - In headless mode (`!has_interactive_ui`), `HighRisk` actions fail closed
//!   with `CONFIRMATION_REQUIRED_UNAVAILABLE`.
//! - `stdout` is reserved exclusively for single-line JSON-RPC 2.0 responses (JSONL).

pub(crate) mod json;
pub(crate) mod protocol;
pub(crate) mod server;

pub use json::{parse_json, JsonError, JsonValue, MAX_FRAME_BYTES, MAX_JSON_DEPTH};
pub use protocol::{
    JsonRpcError, JsonRpcId, JsonRpcRequest, JsonRpcResponse, ERR_CONFIRMATION_UNAVAILABLE,
    ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_MCP_SELF_APPROVAL_FORBIDDEN,
    ERR_METHOD_NOT_FOUND, ERR_PARSE_ERROR, ERR_PRIVACY_BLOCKED, ERR_SAFETY_HARD_BLOCKED,
};
pub use server::McpServer;
