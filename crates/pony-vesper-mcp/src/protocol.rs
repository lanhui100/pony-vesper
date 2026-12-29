//! JSON-RPC 2.0 request/response framing and Pony-Vesper MCP error code definitions.

use std::collections::BTreeMap;

use crate::json::{parse_json, JsonError, JsonValue};

pub const ERR_PARSE_ERROR: i64 = -32700;
pub const ERR_INVALID_REQUEST: i64 = -32600;
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
pub const ERR_INVALID_PARAMS: i64 = -32602;
pub const ERR_INTERNAL: i64 = -32603;

/// Pony-Vesper safety & privacy application error codes (-32000..-32099 reserved by JSON-RPC 2.0).
pub const ERR_PRIVACY_BLOCKED: i64 = -32001;
pub const ERR_SAFETY_HARD_BLOCKED: i64 = -32002;
pub const ERR_CONFIRMATION_UNAVAILABLE: i64 = -32003;
pub const ERR_MCP_SELF_APPROVAL_FORBIDDEN: i64 = -32004;

const MAX_ECHO_KEY_BYTES: usize = 64;

fn truncate_echo(s: &str) -> &str {
    if s.len() <= MAX_ECHO_KEY_BYTES {
        return s;
    }
    let mut end = MAX_ECHO_KEY_BYTES;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonRpcId {
    Int(i64),
    String(String),
    Null,
}

impl JsonRpcId {
    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::Int(n) => JsonValue::Int(*n),
            Self::String(s) => JsonValue::String(s.clone()),
            Self::Null => JsonValue::Null,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcRequest {
    /// `None` denotes a JSON-RPC 2.0 notification (MUST NOT emit a response).
    pub id: Option<JsonRpcId>,
    pub method: String,
    pub params: Option<JsonValue>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcResponse {
    pub id: JsonRpcId,
    pub result: Option<JsonValue>,
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    pub fn ok(id: JsonRpcId, result: JsonValue) -> Self {
        Self {
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: JsonRpcId, code: i64, message: impl Into<String>) -> Self {
        Self {
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }

    pub fn to_json_line(&self) -> String {
        let mut obj = BTreeMap::new();
        obj.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
        obj.insert("id".into(), self.id.to_json());
        if let Some(res) = &self.result {
            obj.insert("result".into(), res.clone());
        } else if let Some(err) = &self.error {
            let mut err_obj = BTreeMap::new();
            err_obj.insert("code".into(), JsonValue::Int(err.code));
            err_obj.insert("message".into(), JsonValue::String(err.message.clone()));
            obj.insert("error".into(), JsonValue::Object(err_obj));
        }
        JsonValue::Object(obj).to_json_line()
    }
}

/// Parses and validates a single JSON-RPC 2.0 request/notification line.
/// Rejects unknown top-level fields beyond `jsonrpc`, `id`, `method`, `params`.
pub fn parse_rpc_request(line: &str) -> Result<JsonRpcRequest, JsonRpcResponse> {
    let val = match parse_json(line) {
        Ok(v) => v,
        Err(JsonError::FrameTooLarge) => {
            return Err(JsonRpcResponse::err(
                JsonRpcId::Null,
                ERR_INVALID_REQUEST,
                "request frame exceeds 1 MiB limit",
            ));
        }
        Err(JsonError::DuplicateKey(key)) => {
            return Err(JsonRpcResponse::err(
                JsonRpcId::Null,
                ERR_PARSE_ERROR,
                format!("parse error: duplicate JSON key '{}'", truncate_echo(&key)),
            ));
        }
        Err(e) => {
            return Err(JsonRpcResponse::err(
                JsonRpcId::Null,
                ERR_PARSE_ERROR,
                format!("parse error: {e}"),
            ));
        }
    };

    let map = match val {
        JsonValue::Object(m) => m,
        _ => {
            return Err(JsonRpcResponse::err(
                JsonRpcId::Null,
                ERR_INVALID_REQUEST,
                "request must be a JSON object",
            ));
        }
    };

    // Extract id early if present so validation errors echo the request id when valid.
    let id = match map.get("id") {
        None => None,
        Some(JsonValue::Int(n)) => Some(JsonRpcId::Int(*n)),
        Some(JsonValue::String(s)) => Some(JsonRpcId::String(s.clone())),
        Some(JsonValue::Null) => Some(JsonRpcId::Null),
        Some(_) => {
            return Err(JsonRpcResponse::err(
                JsonRpcId::Null,
                ERR_INVALID_REQUEST,
                "invalid JSON-RPC id type",
            ));
        }
    };
    let err_id = id.clone().unwrap_or(JsonRpcId::Null);

    for k in map.keys() {
        if !matches!(k.as_str(), "jsonrpc" | "id" | "method" | "params") {
            return Err(JsonRpcResponse::err(
                err_id,
                ERR_INVALID_REQUEST,
                format!("unknown top-level field: {}", truncate_echo(k)),
            ));
        }
    }

    if map.get("jsonrpc").and_then(JsonValue::as_str) != Some("2.0") {
        return Err(JsonRpcResponse::err(
            err_id,
            ERR_INVALID_REQUEST,
            "jsonrpc must be \"2.0\"",
        ));
    }

    let method = match map.get("method").and_then(JsonValue::as_str) {
        Some(m) if !m.is_empty() => m.to_string(),
        _ => {
            return Err(JsonRpcResponse::err(
                err_id,
                ERR_INVALID_REQUEST,
                "method must be a non-empty string",
            ));
        }
    };

    let params = map.get("params").cloned();
    Ok(JsonRpcRequest { id, method, params })
}
