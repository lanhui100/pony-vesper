//! Headless MCP stdio server routing all tool invocations through `AgentEngine`,
//! `SafetyGate`, and `PrivacyShield` with `TriggerSource::McpExternal`.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Read, Write};
use std::sync::Arc;

use pony_vesper_core::{AgentEngine, CoreError, ExecutionOutcome};
use pony_vesper_platform::PlatformError;
use pony_vesper_safety::{
    Action, DiagLevel, DiagnosticsSink, MouseButton, NoopDiagnosticsSink, SafetyError,
    ShutdownToken, TriggerSource,
};

use crate::json::{JsonValue, MAX_FRAME_BYTES};
use crate::protocol::{
    parse_rpc_request, JsonRpcId, JsonRpcRequest, JsonRpcResponse, ERR_CONFIRMATION_UNAVAILABLE,
    ERR_INTERNAL, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_MCP_SELF_APPROVAL_FORBIDDEN,
    ERR_METHOD_NOT_FOUND, ERR_PRIVACY_BLOCKED, ERR_SAFETY_HARD_BLOCKED,
};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const MAX_COMMAND_LEN: usize = 4096;
const MAX_ARG_COUNT: usize = 32;
const DEFAULT_ESTIMATED_COST_MICROS: u64 = 50_000;

/// Forbidden self-approval parameter keys that an external MCP client might attempt to inject.
const FORBIDDEN_APPROVAL_KEYS: &[&str] = &[
    "confirm",
    "confirmed",
    "approve",
    "approved",
    "approval_token",
    "confirmation_token",
    "token",
    "bypass",
    "bypass_safety",
    "force",
    "skip_confirmation",
];

pub struct McpServer {
    engine: Arc<AgentEngine>,
    diagnostics: Arc<dyn DiagnosticsSink>,
}

impl McpServer {
    pub fn new(engine: Arc<AgentEngine>) -> Self {
        Self {
            engine,
            diagnostics: Arc::new(NoopDiagnosticsSink),
        }
    }

    pub fn with_diagnostics(mut self, diagnostics: Arc<dyn DiagnosticsSink>) -> Self {
        self.diagnostics = diagnostics;
        self
    }

    /// Serves newline-delimited JSON-RPC 2.0 messages from `reader` to `writer` (`stdout`).
    ///
    /// Security invariants:
    /// - Bounded read per line (`MAX_FRAME_BYTES + 1`) prevents OOM on malicious giant lines.
    /// - Strictly writes single-line JSONL to `writer`; zero diagnostic logs on `stdout`.
    pub fn serve_stdio<R: BufRead, W: Write>(
        &self,
        reader: R,
        writer: W,
        now_utc_secs: impl FnMut() -> u64,
    ) -> io::Result<()> {
        self.serve_stdio_with_shutdown(reader, writer, &ShutdownToken::new(), now_utc_secs)
    }

    /// Serves newline-delimited JSON-RPC 2.0 messages until EOF or `shutdown.is_cancelled()`.
    ///
    /// Note for host applications: `reader.read_until` is synchronous/blocking; to unblock a quiet
    /// stream immediately on shutdown, call `shutdown.cancel()` and close/interrupt the underlying reader.
    pub fn serve_stdio_with_shutdown<R: BufRead, W: Write>(
        &self,
        mut reader: R,
        mut writer: W,
        shutdown: &ShutdownToken,
        mut now_utc_secs: impl FnMut() -> u64,
    ) -> io::Result<()> {
        loop {
            if shutdown.is_cancelled() {
                break;
            }
            let mut buf = Vec::new();
            let limit = (MAX_FRAME_BYTES + 1) as u64;
            let bytes_read = (&mut reader).take(limit).read_until(b'\n', &mut buf)?;
            if bytes_read == 0 {
                break; // EOF
            }

            // If line exceeded MAX_FRAME_BYTES without a newline, drain strictly up to
            // (and including) the first '\n' via fill_buf()+consume() so the next valid
            // JSON-RPC frame is never swallowed.
            if buf.len() > MAX_FRAME_BYTES && !buf.ends_with(b"\n") {
                loop {
                    if shutdown.is_cancelled() {
                        return Ok(());
                    }
                    let available = reader.fill_buf()?;
                    if available.is_empty() {
                        break;
                    }
                    if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
                        reader.consume(nl_pos + 1);
                        break;
                    }
                    let len = available.len();
                    reader.consume(len);
                }
                let resp = JsonRpcResponse::err(
                    JsonRpcId::Null,
                    ERR_INVALID_REQUEST,
                    "request frame exceeds 1 MiB limit",
                );
                write_jsonl(&mut writer, &resp)?;
                continue;
            }

            // Trim trailing \r\n and skip empty keepalive lines.
            while matches!(buf.last(), Some(b'\n' | b'\r')) {
                buf.pop();
            }
            if buf.is_empty() {
                continue;
            }

            let line = match std::str::from_utf8(&buf) {
                Ok(s) => s,
                Err(_) => {
                    let resp = JsonRpcResponse::err(
                        JsonRpcId::Null,
                        ERR_INVALID_REQUEST,
                        "request frame is not valid UTF-8",
                    );
                    write_jsonl(&mut writer, &resp)?;
                    continue;
                }
            };

            if shutdown.is_cancelled() {
                break;
            }
            if let Some(resp) = self.handle_line(line, now_utc_secs()) {
                write_jsonl(&mut writer, &resp)?;
            }
        }
        Ok(())
    }

    /// Processes a single JSON-RPC 2.0 line. Returns `None` for notifications.
    pub fn handle_line(&self, line: &str, now_utc_secs: u64) -> Option<JsonRpcResponse> {
        let req = match parse_rpc_request(line) {
            Ok(r) => r,
            Err(err_resp) => return Some(err_resp),
        };
        self.dispatch(req, now_utc_secs)
    }

    fn dispatch(&self, req: JsonRpcRequest, now_utc_secs: u64) -> Option<JsonRpcResponse> {
        // JSON-RPC 2.0 notifications have no `id` and MUST NOT produce a response.
        let id = match req.id {
            Some(id) => id,
            None => {
                if req.method == "notifications/initialized" {
                    return None;
                }
                return None;
            }
        };

        let resp = match req.method.as_str() {
            "initialize" => self.handle_initialize(id),
            "ping" => JsonRpcResponse::ok(id, JsonValue::Object(BTreeMap::new())),
            "tools/list" => self.handle_tools_list(id),
            "tools/call" => self.handle_tools_call(id, req.params, now_utc_secs),
            _ => JsonRpcResponse::err(
                id,
                ERR_METHOD_NOT_FOUND,
                format!("method not found: {}", truncate_safe(&req.method, 64)),
            ),
        };
        Some(resp)
    }

    fn handle_initialize(&self, id: JsonRpcId) -> JsonRpcResponse {
        let mut server_info = BTreeMap::new();
        server_info.insert("name".into(), JsonValue::String("pony-vesper-mcp".into()));
        server_info.insert(
            "version".into(),
            JsonValue::String(env!("CARGO_PKG_VERSION").into()),
        );

        let mut caps = BTreeMap::new();
        caps.insert("tools".into(), JsonValue::Object(BTreeMap::new()));

        let mut res = BTreeMap::new();
        res.insert(
            "protocolVersion".into(),
            JsonValue::String(MCP_PROTOCOL_VERSION.into()),
        );
        res.insert("capabilities".into(), JsonValue::Object(caps));
        res.insert("serverInfo".into(), JsonValue::Object(server_info));

        JsonRpcResponse::ok(id, JsonValue::Object(res))
    }

    fn handle_tools_list(&self, id: JsonRpcId) -> JsonRpcResponse {
        let empty_schema = empty_object_schema();

        let mut run_cmd_props = BTreeMap::new();
        run_cmd_props.insert("command".into(), string_schema());
        let run_cmd_schema = object_schema(run_cmd_props, &["command"], true);

        let mut exec_props = BTreeMap::new();
        exec_props.insert(
            "kind".into(),
            string_enum_schema(&[
                "screenshot",
                "read_ui_tree",
                "click",
                "type_text",
                "press_key",
                "scroll",
                "open_app",
                "run_command",
            ]),
        );
        let exec_schema = object_schema(exec_props, &["kind"], false);

        let tools = vec![
            tool_desc(
                "pony_vesper_get_ui_tree",
                "Read redacted accessibility UI tree of the active window (fail-closed on PrivacyShield).",
                empty_schema.clone(),
            ),
            tool_desc(
                "pony_vesper_get_status",
                "Get current Pony-Vesper agent state, cost ledger usage, and undo depth.",
                empty_schema.clone(),
            ),
            tool_desc(
                "pony_vesper_execute_action",
                "Execute a single structured desktop action gated by SafetyGate (TriggerSource::McpExternal).",
                exec_schema,
            ),
            tool_desc(
                "pony_vesper_run_command",
                "Run a natural-language command through Pony-Vesper's fast-path router or ZDR planner.",
                run_cmd_schema,
            ),
            tool_desc(
                "pony_vesper_interrupt",
                "Trigger the global kill switch to interrupt active planning or execution.",
                empty_schema,
            ),
        ];

        let mut res = BTreeMap::new();
        res.insert("tools".into(), JsonValue::Array(tools));
        JsonRpcResponse::ok(id, JsonValue::Object(res))
    }

    fn handle_tools_call(
        &self,
        id: JsonRpcId,
        params: Option<JsonValue>,
        now_utc_secs: u64,
    ) -> JsonRpcResponse {
        let params_obj = match params.as_ref().and_then(JsonValue::as_object) {
            Some(m) => m,
            None => {
                return JsonRpcResponse::err(
                    id,
                    ERR_INVALID_PARAMS,
                    "tools/call requires an object params",
                );
            }
        };

        // Reject unknown fields in `params` itself (only `name` and `arguments` allowed).
        for k in params_obj.keys() {
            if is_forbidden_approval_key(k) {
                return JsonRpcResponse::err(
                    id,
                    ERR_MCP_SELF_APPROVAL_FORBIDDEN,
                    format!(
                        "MCP self-approval parameter forbidden: {}",
                        truncate_safe(k, 64)
                    ),
                );
            }
            if !matches!(k.as_str(), "name" | "arguments") {
                return JsonRpcResponse::err(
                    id,
                    ERR_INVALID_PARAMS,
                    format!("unknown tools/call param field: {}", truncate_safe(k, 64)),
                );
            }
        }

        let name = match params_obj.get("name").and_then(JsonValue::as_str) {
            Some(n) => n,
            None => {
                return JsonRpcResponse::err(
                    id,
                    ERR_INVALID_PARAMS,
                    "tools/call requires string field `name`",
                );
            }
        };

        let empty_args = BTreeMap::new();
        let args = match params_obj.get("arguments") {
            None => &empty_args,
            Some(JsonValue::Object(m)) => m,
            Some(_) => {
                return JsonRpcResponse::err(
                    id,
                    ERR_INVALID_PARAMS,
                    "`arguments` must be a JSON object",
                );
            }
        };

        // First line of defense: reject any self-approval key in `arguments`.
        for k in args.keys() {
            if is_forbidden_approval_key(k) {
                return JsonRpcResponse::err(
                    id,
                    ERR_MCP_SELF_APPROVAL_FORBIDDEN,
                    format!(
                        "MCP self-approval parameter forbidden: {}",
                        truncate_safe(k, 64)
                    ),
                );
            }
        }

        match name {
            "pony_vesper_get_ui_tree" => self.tool_get_ui_tree(id, args),
            "pony_vesper_get_status" => self.tool_get_status(id, args, now_utc_secs),
            "pony_vesper_execute_action" => self.tool_execute_action(id, args, now_utc_secs),
            "pony_vesper_run_command" => self.tool_run_command(id, args, now_utc_secs),
            "pony_vesper_interrupt" => self.tool_interrupt(id, args),
            _ => JsonRpcResponse::err(
                id,
                ERR_METHOD_NOT_FOUND,
                format!("unknown tool: {}", truncate_safe(name, 64)),
            ),
        }
    }

    fn tool_get_ui_tree(
        &self,
        id: JsonRpcId,
        args: &BTreeMap<String, JsonValue>,
    ) -> JsonRpcResponse {
        if let Some(unknown) = first_unknown_key(args, &[]) {
            return JsonRpcResponse::err(
                id,
                ERR_INVALID_PARAMS,
                format!(
                    "unknown argument for pony_vesper_get_ui_tree: {}",
                    truncate_safe(unknown, 64)
                ),
            );
        }
        match self.engine.read_ui_tree() {
            Ok(tree) => {
                let mut obj = BTreeMap::new();
                let nodes: Vec<JsonValue> = tree
                    .nodes
                    .into_iter()
                    .map(|n| {
                        let mut nobj = BTreeMap::new();
                        nobj.insert("role".into(), JsonValue::String(n.role));
                        nobj.insert("label".into(), JsonValue::String(n.label));
                        JsonValue::Object(nobj)
                    })
                    .collect();
                obj.insert(
                    "untrusted_source".into(),
                    JsonValue::Bool(tree.untrusted_source),
                );
                obj.insert(
                    "window_title".into(),
                    JsonValue::String(tree.context.window_title),
                );
                obj.insert("nodes".into(), JsonValue::Array(nodes));
                JsonRpcResponse::ok(id, JsonValue::Object(obj))
            }
            Err(e) => map_core_error(id, e, self.engine.privacy_shield(), &*self.diagnostics),
        }
    }

    fn tool_get_status(
        &self,
        id: JsonRpcId,
        args: &BTreeMap<String, JsonValue>,
        now_utc_secs: u64,
    ) -> JsonRpcResponse {
        if let Some(unknown) = first_unknown_key(args, &[]) {
            return JsonRpcResponse::err(
                id,
                ERR_INVALID_PARAMS,
                format!(
                    "unknown argument for pony_vesper_get_status: {}",
                    truncate_safe(unknown, 64)
                ),
            );
        }
        match self.engine.snapshot(now_utc_secs) {
            Ok(snap) => {
                let mut obj = BTreeMap::new();
                obj.insert(
                    "state".into(),
                    JsonValue::String(format!("{:?}", snap.state)),
                );
                obj.insert("last_reply".into(), JsonValue::String(snap.last_reply));
                obj.insert(
                    "spent_micros".into(),
                    JsonValue::Int(snap.cost.spent_micros.min(i64::MAX as u64) as i64),
                );
                obj.insert(
                    "limit_micros".into(),
                    JsonValue::Int(snap.cost.daily_limit_micros.min(i64::MAX as u64) as i64),
                );
                obj.insert(
                    "undo_depth".into(),
                    JsonValue::Int(snap.undo_depth.min(i64::MAX as usize) as i64),
                );
                obj.insert(
                    "has_pending_confirmation".into(),
                    JsonValue::Bool(snap.pending_confirmation.is_some()),
                );
                JsonRpcResponse::ok(id, JsonValue::Object(obj))
            }
            Err(e) => map_core_error(id, e, self.engine.privacy_shield(), &*self.diagnostics),
        }
    }

    fn tool_execute_action(
        &self,
        id: JsonRpcId,
        args: &BTreeMap<String, JsonValue>,
        now_utc_secs: u64,
    ) -> JsonRpcResponse {
        let action = match parse_action_from_args(args) {
            Ok(a) => a,
            Err(err) => return JsonRpcResponse::err(id, ERR_INVALID_PARAMS, err.to_string()),
        };

        match self
            .engine
            .evaluate_and_execute(action, TriggerSource::McpExternal, now_utc_secs)
        {
            Ok(ExecutionOutcome::Executed {
                receipt,
                undo_recorded,
            }) => {
                let mut obj = BTreeMap::new();
                obj.insert("status".into(), JsonValue::String("executed".into()));
                obj.insert(
                    "action_kind".into(),
                    JsonValue::String(receipt.action_kind.into()),
                );
                obj.insert("undo_recorded".into(), JsonValue::Bool(undo_recorded));
                JsonRpcResponse::ok(id, JsonValue::Object(obj))
            }
            Ok(ExecutionOutcome::NeedsConfirmation(token)) => {
                // Only possible when attached to an interactive HUD; MCP STILL cannot approve it.
                let mut obj = BTreeMap::new();
                obj.insert(
                    "status".into(),
                    JsonValue::String("pending_human_confirmation".into()),
                );
                obj.insert("token_id".into(), JsonValue::String(token.token_id));
                obj.insert(
                    "requires_out_of_band_hud_approval".into(),
                    JsonValue::Bool(true),
                );
                JsonRpcResponse::ok(id, JsonValue::Object(obj))
            }
            Err(e) => map_core_error(id, e, self.engine.privacy_shield(), &*self.diagnostics),
        }
    }

    fn tool_run_command(
        &self,
        id: JsonRpcId,
        args: &BTreeMap<String, JsonValue>,
        now_utc_secs: u64,
    ) -> JsonRpcResponse {
        if let Some(unknown) = first_unknown_key(args, &["command"]) {
            return JsonRpcResponse::err(
                id,
                ERR_INVALID_PARAMS,
                format!(
                    "unknown argument for pony_vesper_run_command: {}",
                    truncate_safe(unknown, 64)
                ),
            );
        }
        let cmd = match args.get("command").and_then(JsonValue::as_str) {
            Some(c) if !c.trim().is_empty() && c.len() <= MAX_COMMAND_LEN => c,
            _ => {
                return JsonRpcResponse::err(
                    id,
                    ERR_INVALID_PARAMS,
                    "command must be a non-empty string <= 4096 bytes",
                );
            }
        };

        match self.engine.handle_final_command(
            cmd,
            TriggerSource::McpExternal,
            now_utc_secs,
            DEFAULT_ESTIMATED_COST_MICROS,
        ) {
            Ok(snap) => {
                let mut obj = BTreeMap::new();
                obj.insert(
                    "state".into(),
                    JsonValue::String(format!("{:?}", snap.state)),
                );
                obj.insert("reply".into(), JsonValue::String(snap.last_reply));
                JsonRpcResponse::ok(id, JsonValue::Object(obj))
            }
            Err(e) => map_core_error(id, e, self.engine.privacy_shield(), &*self.diagnostics),
        }
    }

    fn tool_interrupt(&self, id: JsonRpcId, args: &BTreeMap<String, JsonValue>) -> JsonRpcResponse {
        if let Some(unknown) = first_unknown_key(args, &[]) {
            return JsonRpcResponse::err(
                id,
                ERR_INVALID_PARAMS,
                format!(
                    "unknown argument for pony_vesper_interrupt: {}",
                    truncate_safe(unknown, 64)
                ),
            );
        }
        self.engine.global_kill_switch();
        let mut obj = BTreeMap::new();
        obj.insert("interrupted".into(), JsonValue::Bool(true));
        JsonRpcResponse::ok(id, JsonValue::Object(obj))
    }
}

fn write_jsonl<W: Write>(writer: &mut W, resp: &JsonRpcResponse) -> io::Result<()> {
    let line = resp.to_json_line();
    writer.write_all(line.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()
}

fn string_schema() -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("type".into(), JsonValue::String("string".into()));
    JsonValue::Object(obj)
}

fn string_enum_schema(values: &[&str]) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("type".into(), JsonValue::String("string".into()));
    obj.insert(
        "enum".into(),
        JsonValue::Array(
            values
                .iter()
                .map(|v| JsonValue::String((*v).to_string()))
                .collect(),
        ),
    );
    JsonValue::Object(obj)
}

fn empty_object_schema() -> JsonValue {
    object_schema(BTreeMap::new(), &[], true)
}

fn object_schema(
    properties: BTreeMap<String, JsonValue>,
    required: &[&str],
    disallow_additional: bool,
) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("type".into(), JsonValue::String("object".into()));
    obj.insert("properties".into(), JsonValue::Object(properties));
    if !required.is_empty() {
        obj.insert(
            "required".into(),
            JsonValue::Array(
                required
                    .iter()
                    .map(|r| JsonValue::String((*r).to_string()))
                    .collect(),
            ),
        );
    }
    if disallow_additional {
        obj.insert("additionalProperties".into(), JsonValue::Bool(false));
    }
    JsonValue::Object(obj)
}

fn tool_desc(name: &str, description: &str, input_schema: JsonValue) -> JsonValue {
    let mut obj = BTreeMap::new();
    obj.insert("name".into(), JsonValue::String(name.into()));
    obj.insert("description".into(), JsonValue::String(description.into()));
    obj.insert("inputSchema".into(), input_schema);
    JsonValue::Object(obj)
}

fn is_forbidden_approval_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    FORBIDDEN_APPROVAL_KEYS.contains(&lower.as_str())
}

fn first_unknown_key<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    allowed: &[&str],
) -> Option<&'a str> {
    map.keys()
        .map(String::as_str)
        .find(|k| !allowed.contains(k))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParamParseError(String);

impl std::fmt::Display for ParamParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<String> for ParamParseError {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for ParamParseError {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

fn parse_action_from_args(args: &BTreeMap<String, JsonValue>) -> Result<Action, ParamParseError> {
    let kind = args
        .get("kind")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "action requires string field `kind`".to_string())?;

    match kind {
        "screenshot" => {
            if let Some(u) = first_unknown_key(args, &["kind"]) {
                return Err(ParamParseError(format!(
                    "unknown field for screenshot: {}",
                    truncate_safe(u, 64)
                )));
            }
            Ok(Action::Screenshot)
        }
        "read_ui_tree" => {
            if let Some(u) = first_unknown_key(args, &["kind"]) {
                return Err(ParamParseError(format!(
                    "unknown field for read_ui_tree: {}",
                    truncate_safe(u, 64)
                )));
            }
            Ok(Action::ReadUiTree)
        }
        "click" => {
            if let Some(u) = first_unknown_key(args, &["kind", "x", "y", "button"]) {
                return Err(ParamParseError(format!(
                    "unknown field for click: {}",
                    truncate_safe(u, 64)
                )));
            }
            let x = get_i32(args, "x")?;
            let y = get_i32(args, "y")?;
            let button = match args
                .get("button")
                .and_then(JsonValue::as_str)
                .unwrap_or("left")
            {
                "left" => MouseButton::Left,
                "right" => MouseButton::Right,
                "middle" => MouseButton::Middle,
                other => {
                    return Err(ParamParseError(format!(
                        "invalid mouse button: {}",
                        truncate_safe(other, 32)
                    )))
                }
            };
            Ok(Action::Click { x, y, button })
        }
        "type_text" => {
            if let Some(u) = first_unknown_key(args, &["kind", "text"]) {
                return Err(ParamParseError(format!(
                    "unknown field for type_text: {}",
                    truncate_safe(u, 64)
                )));
            }
            let text = args
                .get("text")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "type_text requires string field `text`".to_string())?;
            if text.len() > MAX_COMMAND_LEN || text.contains('\0') {
                return Err("type_text exceeds 4096 bytes or contains NUL byte".into());
            }
            Ok(Action::TypeText {
                text: text.to_string(),
            })
        }
        "press_key" => {
            if let Some(u) = first_unknown_key(args, &["kind", "key", "modifiers"]) {
                return Err(ParamParseError(format!(
                    "unknown field for press_key: {}",
                    truncate_safe(u, 64)
                )));
            }
            let key = args
                .get("key")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "press_key requires string field `key`".to_string())?;
            if key.len() > 64 || key.contains('\0') {
                return Err("press_key `key` invalid or contains NUL byte".into());
            }
            let modifiers = parse_string_array_opt(args.get("modifiers"))?;
            Ok(Action::PressKey {
                key: key.to_string(),
                modifiers,
            })
        }
        "scroll" => {
            if let Some(u) = first_unknown_key(args, &["kind", "delta_x", "delta_y"]) {
                return Err(ParamParseError(format!(
                    "unknown field for scroll: {}",
                    truncate_safe(u, 64)
                )));
            }
            let delta_x = get_i32(args, "delta_x")?;
            let delta_y = get_i32(args, "delta_y")?;
            Ok(Action::Scroll { delta_x, delta_y })
        }
        "open_app" => {
            if let Some(u) = first_unknown_key(args, &["kind", "app_id"]) {
                return Err(ParamParseError(format!(
                    "unknown field for open_app: {}",
                    truncate_safe(u, 64)
                )));
            }
            let app_id = args
                .get("app_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "open_app requires string field `app_id`".to_string())?;
            if app_id.len() > 256 || app_id.contains('\0') {
                return Err("open_app `app_id` invalid or contains NUL byte".into());
            }
            Ok(Action::OpenApp {
                app_id: app_id.to_string(),
            })
        }
        "run_command" => {
            if let Some(u) = first_unknown_key(args, &["kind", "program", "args"]) {
                return Err(ParamParseError(format!(
                    "unknown field for run_command: {}",
                    truncate_safe(u, 64)
                )));
            }
            let program = args
                .get("program")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "run_command requires string field `program`".to_string())?;
            if program.len() > 256 || program.contains('\0') {
                return Err("run_command `program` invalid or contains NUL byte".into());
            }
            let argv = parse_string_array_opt(args.get("args"))?;
            Ok(Action::RunCommand {
                program: program.to_string(),
                args: argv,
            })
        }
        other => Err(ParamParseError(format!(
            "unsupported action kind: {}",
            truncate_safe(other, 64)
        ))),
    }
}

fn get_i32(args: &BTreeMap<String, JsonValue>, key: &str) -> Result<i32, ParamParseError> {
    let n = args
        .get(key)
        .and_then(JsonValue::as_i64)
        .ok_or_else(|| format!("missing integer field `{key}`"))?;
    i32::try_from(n).map_err(|_| ParamParseError(format!("field `{key}` out of i32 range")))
}

fn parse_string_array_opt(val: Option<&JsonValue>) -> Result<Vec<String>, ParamParseError> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    let arr = v
        .as_array()
        .ok_or_else(|| "expected array of strings".to_string())?;
    if arr.len() > MAX_ARG_COUNT {
        return Err(ParamParseError(format!(
            "array exceeds max {MAX_ARG_COUNT} items"
        )));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| "array elements must be strings".to_string())?;
        if s.len() > MAX_COMMAND_LEN || s.contains('\0') {
            return Err("array element exceeds limit or contains NUL byte".into());
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn truncate_safe(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn sanitize_external_msg(msg: &str, privacy: &pony_vesper_safety::PrivacyShield) -> String {
    let redacted = privacy.redact_text(msg);
    truncate_safe(&redacted, 256).to_string()
}

fn map_core_error(
    id: JsonRpcId,
    err: CoreError,
    privacy: &pony_vesper_safety::PrivacyShield,
    diagnostics: &dyn DiagnosticsSink,
) -> JsonRpcResponse {
    match err {
        CoreError::Safety(SafetyError::HardBlocked { reason }) => JsonRpcResponse::err(
            id,
            ERR_SAFETY_HARD_BLOCKED,
            format!(
                "SAFETY_HARD_BLOCKED: {}",
                sanitize_external_msg(&reason, privacy)
            ),
        ),
        CoreError::Safety(SafetyError::ConfirmationRequiredUnavailable { reason: _ }) => {
            JsonRpcResponse::err(
                id,
                ERR_CONFIRMATION_UNAVAILABLE,
                "CONFIRMATION_REQUIRED_UNAVAILABLE: headless MCP cannot approve HighRisk actions",
            )
        }
        CoreError::Safety(
            SafetyError::McpSelfApprovalForbidden | SafetyError::VoiceApprovalForbidden,
        ) => JsonRpcResponse::err(
            id,
            ERR_MCP_SELF_APPROVAL_FORBIDDEN,
            "MCP_SELF_APPROVAL_FORBIDDEN",
        ),
        CoreError::Platform(PlatformError::PrivacyBlocked(reason)) => JsonRpcResponse::err(
            id,
            ERR_PRIVACY_BLOCKED,
            format!(
                "PRIVACY_BLOCKED: {}",
                sanitize_external_msg(&reason.to_string(), privacy)
            ),
        ),
        other => {
            diagnostics.emit(
                DiagLevel::Error,
                "pony-vesper-mcp",
                &format!(
                    "internal core error: {}",
                    privacy.redact_text(&format!("{other:?}"))
                ),
            );
            JsonRpcResponse::err(id, ERR_INTERNAL, "internal core error")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{parse_json, MAX_JSON_DEPTH};
    use pony_vesper_core::{
        CostGuard, LlmPlanResponse, LlmProviderKind, MockLlmTransport, ProviderConfig,
    };
    use pony_vesper_platform::MockPlatformDriver;
    use pony_vesper_safety::{PrivacyShield, Redacted, SafetyGate, WindowIdentity};

    fn make_server(has_interactive_ui: bool) -> (McpServer, Arc<MockPlatformDriver>) {
        let platform = Arc::new(MockPlatformDriver::new());
        let gate = Arc::new(SafetyGate::new("mcp-test", has_interactive_ui, 30));
        let privacy = Arc::new(PrivacyShield::default());
        let cost = Arc::new(
            CostGuard::new(1_000_000, 1_000, None).unwrap_or_else(|e| panic!("cost init: {e:?}")),
        );
        let llm = Arc::new(MockLlmTransport::new(LlmPlanResponse {
            assistant_reply: "planned reply".into(),
            proposed_action: None,
            actual_cost_micros: Some(0),
            ..Default::default()
        }));
        let engine = Arc::new(AgentEngine::new(
            gate,
            privacy,
            platform.clone(),
            cost,
            ProviderConfig {
                kind: LlmProviderKind::OpenRouter,
                endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
                model: "anthropic/claude-sonnet-4".into(),
                api_key: Redacted::new("sk-or-test".into()),
                prompt_caching: true,
                zero_data_retention: true,
                max_tokens: 1024,
            },
            llm,
        ));
        (McpServer::new(engine), platform)
    }

    #[test]
    fn json_parser_rejects_deep_nesting_duplicate_keys_and_surrogates() {
        let deep = "[".repeat(MAX_JSON_DEPTH + 2) + &"]".repeat(MAX_JSON_DEPTH + 2);
        assert_eq!(
            parse_json(&deep),
            Err(crate::json::JsonError::DepthExceeded)
        );

        let dup = r#"{"confirm":false,"confirm":true}"#;
        assert!(matches!(
            parse_json(dup),
            Err(crate::json::JsonError::DuplicateKey(_))
        ));

        let lone_surrogate = r#""\uD800""#;
        assert!(matches!(
            parse_json(lone_surrogate),
            Err(crate::json::JsonError::InvalidUnicodeSurrogate(_))
        ));

        // Valid UTF-16 surrogate pair (😀 U+1F600 = \uD83D\uDE00) parses cleanly.
        assert_eq!(
            parse_json(r#""\uD83D\uDE00""#),
            Ok(JsonValue::String("😀".into()))
        );
    }

    #[test]
    fn mcp_rejects_self_approval_and_unknown_fields() {
        let (server, _platform) = make_server(false);

        let self_approve = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pony_vesper_execute_action","arguments":{"kind":"run_command","program":"rm","args":["-rf","/tmp/x"],"confirm":true}}}"#;
        let resp = server.handle_line(self_approve, 1_000);
        let resp = match resp {
            Some(r) => r,
            None => panic!("expected error response"),
        };
        assert_eq!(
            resp.error.as_ref().map(|e| e.code),
            Some(ERR_MCP_SELF_APPROVAL_FORBIDDEN)
        );

        let unknown_arg = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"pony_vesper_get_status","arguments":{"extra":123}}}"#;
        let resp2 = match server.handle_line(unknown_arg, 1_000) {
            Some(r) => r,
            None => panic!("expected error response"),
        };
        assert_eq!(
            resp2.error.as_ref().map(|e| e.code),
            Some(ERR_INVALID_PARAMS)
        );
    }

    #[test]
    fn headless_mcp_fails_closed_on_high_risk_open_app_and_privacy_blocked() {
        let (server, platform) = make_server(false);

        // 1. HighRisk action in headless mode -> CONFIRMATION_REQUIRED_UNAVAILABLE.
        let high_risk = r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"pony_vesper_execute_action","arguments":{"kind":"run_command","program":"ls","args":["-la"]}}}"#;
        let resp = match server.handle_line(high_risk, 1_000) {
            Some(r) => r,
            None => panic!("expected response"),
        };
        assert_eq!(
            resp.error.as_ref().map(|e| e.code),
            Some(ERR_CONFIRMATION_UNAVAILABLE)
        );

        // 2. External MCP `open_app` is escalated to HighRisk -> fail-closed in headless mode.
        let open_app = r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"pony_vesper_execute_action","arguments":{"kind":"open_app","app_id":"com.apple.Terminal"}}}"#;
        let resp_app = match server.handle_line(open_app, 1_000) {
            Some(r) => r,
            None => panic!("expected response"),
        };
        assert_eq!(
            resp_app.error.as_ref().map(|e| e.code),
            Some(ERR_CONFIRMATION_UNAVAILABLE)
        );

        // 3. Scroll with i32::MIN must NEVER panic (P0-6 regression).
        let min_scroll = r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"pony_vesper_execute_action","arguments":{"kind":"scroll","delta_x":-2147483648,"delta_y":0}}}"#;
        let resp_scroll = match server.handle_line(min_scroll, 1_000) {
            Some(r) => r,
            None => panic!("expected response"),
        };
        assert!(resp_scroll.error.is_none());
        assert_eq!(
            resp_scroll
                .result
                .as_ref()
                .and_then(JsonValue::as_object)
                .and_then(|o| o.get("undo_recorded")),
            Some(&JsonValue::Bool(false))
        );

        // 4. Active window is 1Password -> pony_vesper_get_ui_tree MUST return PRIVACY_BLOCKED.
        platform.set_window_identity(WindowIdentity {
            pid: 99,
            process_path: "/Applications/1Password.app/Contents/MacOS/1Password".into(),
            bundle_id: Some("com.1password.1password".into()),
            window_class: "1Password".into(),
            window_title: "Vault".into(),
        });
        let ui_req = r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"pony_vesper_get_ui_tree","arguments":{}}}"#;
        let resp2 = match server.handle_line(ui_req, 1_000) {
            Some(r) => r,
            None => panic!("expected response"),
        };
        assert_eq!(
            resp2.error.as_ref().map(|e| e.code),
            Some(ERR_PRIVACY_BLOCKED)
        );
    }

    #[test]
    fn tools_list_includes_mcp_input_schema_for_every_tool() {
        let (server, _platform) = make_server(false);
        let resp =
            match server.handle_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#, 1_000) {
                Some(r) => r,
                None => panic!("expected response"),
            };
        let tools = resp
            .result
            .as_ref()
            .and_then(JsonValue::as_object)
            .and_then(|o| o.get("tools"))
            .and_then(JsonValue::as_array)
            .unwrap_or_else(|| panic!("missing tools array"));
        assert_eq!(tools.len(), 5);
        for t in tools {
            let obj = t
                .as_object()
                .unwrap_or_else(|| panic!("tool must be object"));
            let schema = obj
                .get("inputSchema")
                .and_then(JsonValue::as_object)
                .unwrap_or_else(|| panic!("tool missing inputSchema: {obj:?}"));
            assert_eq!(
                schema.get("type").and_then(JsonValue::as_str),
                Some("object")
            );
        }
    }

    #[test]
    fn stdio_loop_maintains_strict_jsonl_stdout_purity_and_skips_notifications() {
        let (server, _platform) = make_server(false);
        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"pony_vesper_get_status\",\"arguments\":{}}}\n",
        );

        let mut output = Vec::new();
        let res = server.serve_stdio(input.as_bytes(), &mut output, || 1_000);
        assert!(res.is_ok());

        let out_str = match String::from_utf8(output) {
            Ok(s) => s,
            Err(e) => panic!("invalid utf8 stdout: {e}"),
        };
        let lines: Vec<&str> = out_str.lines().collect();
        // 3 responses (notification emitted nothing!).
        assert_eq!(lines.len(), 3);
        for line in lines {
            let parsed = parse_json(line);
            assert!(parsed.is_ok(), "stdout line is not valid JSON: {line}");
        }
    }

    #[test]
    fn oversized_frame_drain_preserves_following_valid_request() {
        let (server, _platform) = make_server(false);
        let mut payload = vec![b'a'; MAX_FRAME_BYTES + 2048];
        payload.push(b'\n');
        payload.extend_from_slice(br#"{"jsonrpc":"2.0","id":77,"method":"ping"}"#);
        payload.push(b'\n');

        let mut output = Vec::new();
        let res = server.serve_stdio(payload.as_slice(), &mut output, || 1_000);
        assert!(res.is_ok());

        let out_str = match String::from_utf8(output) {
            Ok(s) => s,
            Err(e) => panic!("invalid utf8: {e}"),
        };
        let lines: Vec<&str> = out_str.lines().collect();
        assert_eq!(
            lines.len(),
            2,
            "expected error for giant frame + ok for ping"
        );
        assert!(lines[0].contains("-32600"));
        assert!(lines[1].contains(r#""id":77"#));
        assert!(lines[1].contains(r#""result":{}"#));
    }

    #[test]
    fn serve_stdio_with_shutdown_stops_mid_stream_between_frames() {
        let (server, _) = make_server(false);
        let shutdown = ShutdownToken::new();
        let shutdown_cb = shutdown.clone();
        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n",
        );
        let mut out = Vec::new();
        let mut ticks = 0u64;
        let res = server.serve_stdio_with_shutdown(input.as_bytes(), &mut out, &shutdown, || {
            ticks += 1;
            if ticks == 1 {
                // Cancel right as frame 1 is processed; frame 2 must not be dispatched.
                shutdown_cb.cancel();
            }
            1_000 + ticks
        });
        assert!(res.is_ok());
        let text = String::from_utf8(out).unwrap_or_else(|e| panic!("utf8: {e}"));
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines.len(),
            1,
            "frame 1 should complete and frame 2 must be skipped: {lines:?}"
        );
        assert!(lines[0].contains("\"id\":1"));
    }
}
