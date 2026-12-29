//! Full cross-crate End-to-End integration tests verifying:
//! 1. Voice wake -> partial preview (redacted, zero execution) -> final command ->
//!    HighRisk OOB HUD confirmation -> voice approval rejected -> OutOfBandUiClick approval ->
//!    execution -> global kill-switch interrupt.
//! 2. Headless `--mcp` stdio flow with `has_interactive_ui = false`:
//!    self-approval `-32004`, HighRisk fail-closed `-32003`, PrivacyShield `-32001`,
//!    structured JSON error-code assertions, and 100% pure JSONL `stdout`.
//! 3. Real `pony-vesper --mcp` subprocess black-box acceptance test (including `i32::MIN` scroll
//!    DoS regression, `tools/list` `inputSchema`, and `open_app` headless escalation).

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use pony_vesper_core::{
    AgentEngine, CoreError, CostGuard, LlmPlanResponse, LlmProviderKind, MockLlmTransport,
    ProviderConfig,
};
use pony_vesper_mcp::{
    parse_json, JsonValue, McpServer, ERR_CONFIRMATION_UNAVAILABLE,
    ERR_MCP_SELF_APPROVAL_FORBIDDEN, ERR_PRIVACY_BLOCKED,
};
use pony_vesper_platform::{MockOverlayWindow, MockPlatformDriver, MockTrayAdapter, TrayStatus};
use pony_vesper_safety::{
    Action, ApprovalChannel, PrivacyShield, Redacted, SafetyError, SafetyGate, WindowIdentity,
};
use pony_vesper_ui::{HudCommand, UiController};
use pony_vesper_voice::{MockTts, VoiceConfig, VoiceController};

fn make_e2e_engine(
    has_interactive_ui: bool,
    proposed_action: Option<Action>,
) -> (Arc<AgentEngine>, Arc<MockPlatformDriver>) {
    let platform = Arc::new(MockPlatformDriver::new());
    let gate = Arc::new(SafetyGate::new("e2e-session", has_interactive_ui, 30));
    let privacy = Arc::new(PrivacyShield::default());
    let cost = Arc::new(
        CostGuard::new(5_000_000, 1_000, None).unwrap_or_else(|e| panic!("cost init: {e:?}")),
    );
    let llm = Arc::new(MockLlmTransport::new(LlmPlanResponse {
        assistant_reply: "Prepared action for user review".into(),
        proposed_action,
        actual_cost_micros: Some(12_500),
        ..Default::default()
    }));
    let cfg = ProviderConfig {
        kind: LlmProviderKind::OpenRouter,
        endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
        model: "anthropic/claude-sonnet-4".into(),
        api_key: Redacted::new("sk-or-v1-supersecretkey".into()),
        prompt_caching: true,
        zero_data_retention: true,
        max_tokens: 1024,
    };
    let engine = Arc::new(AgentEngine::new(
        gate,
        privacy,
        platform.clone(),
        cost,
        cfg,
        llm,
    ));
    (engine, platform)
}

fn json_error_code(line: &str) -> Option<i64> {
    let val = parse_json(line).ok()?;
    val.as_object()?
        .get("error")?
        .as_object()?
        .get("code")?
        .as_i64()
}

#[test]
fn e2e_voice_to_hud_oob_confirmation_and_interrupt_flow() {
    let (engine, _platform) = make_e2e_engine(
        true,
        Some(Action::RunCommand {
            program: "git".into(),
            args: vec!["status".into()],
        }),
    );

    let overlay = Arc::new(MockOverlayWindow::new(true));
    let tray = Arc::new(MockTrayAdapter::new(true));
    let tts = Arc::new(MockTts::default());
    let voice = VoiceController::new(VoiceConfig::default());

    let mut ui = match UiController::new(
        engine.clone(),
        voice,
        tts.clone(),
        overlay.clone(),
        tray.clone(),
    ) {
        Ok(c) => c,
        Err(e) => panic!("ui init failed: {e}"),
    };

    // 1. Streaming partial transcript with secret -> preview only, NEVER executes.
    let vm_partial = match ui.on_voice_partial("Vesper check sk-ant-secret99999999", 1_000) {
        Ok(v) => v,
        Err(e) => panic!("partial failed: {e}"),
    };
    assert_eq!(vm_partial.state_label, "Idle");
    assert!(vm_partial.pending_confirmation.is_none());

    // 2. Final voice transcript with wake word -> LLM proposes HighRisk `RunCommand` ->
    //    blocks on AwaitingConfirmation and makes HUD interactive (click_through = false).
    let vm_confirm = match ui.on_voice_final("Hey Vesper, check git status", 1_002) {
        Ok(v) => v,
        Err(e) => panic!("final failed: {e}"),
    };
    assert_eq!(vm_confirm.state_label, "Awaiting Confirmation");
    assert!(!overlay.click_through.load(Ordering::SeqCst));
    assert_eq!(tray.current_status(), TrayStatus::Working);

    let token_id = match vm_confirm.pending_confirmation {
        Some(ref card) => card.token_id.clone(),
        None => panic!("expected confirmation card"),
    };

    // 3. Voice channel attempting to approve MUST fail with VoiceApprovalForbidden
    //    without clearing the pending confirmation card.
    let voice_approve =
        engine.approve_pending_confirmation(&token_id, ApprovalChannel::VoiceTranscript, 1_004);
    assert!(matches!(
        voice_approve,
        Err(CoreError::Safety(SafetyError::VoiceApprovalForbidden))
    ));

    // 4. Out-of-band human HUD click approves -> executes -> restores click-through + Idle tray.
    let vm_done = match ui.handle_command(HudCommand::ApproveConfirmation { token_id }, 1_005) {
        Ok(v) => v,
        Err(e) => panic!("approve failed: {e}"),
    };
    assert_eq!(vm_done.state_label, "Done");
    assert!(vm_done.pending_confirmation.is_none());
    assert!(overlay.click_through.load(Ordering::SeqCst));
    assert_eq!(tray.current_status(), TrayStatus::Idle);

    // 5. Global interrupt stops TTS, clears overlay, and sets state to Interrupted.
    let vm_int = match ui.handle_command(HudCommand::GlobalInterrupt, 1_010) {
        Ok(v) => v,
        Err(e) => panic!("interrupt failed: {e}"),
    };
    assert_eq!(vm_int.state_label, "Interrupted");
    assert!(tts.stopped.load(Ordering::SeqCst));
}

#[test]
fn e2e_headless_mcp_stdio_enforces_safety_privacy_and_jsonl_purity() {
    let (engine, platform) = make_e2e_engine(false, None);
    let server = McpServer::new(engine);

    let script = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"pony_vesper_execute_action\",\"arguments\":{\"kind\":\"run_command\",\"program\":\"rm\",\"args\":[\"-rf\",\"/tmp/a\"],\"confirm\":true}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"pony_vesper_execute_action\",\"arguments\":{\"kind\":\"run_command\",\"program\":\"ls\",\"args\":[]}}}\n",
    );

    let mut out = Vec::new();
    assert!(server
        .serve_stdio(script.as_bytes(), &mut out, || 2_000)
        .is_ok());

    let out_str = match String::from_utf8(out) {
        Ok(s) => s,
        Err(e) => panic!("invalid utf8: {e}"),
    };
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines.len(), 3);
    for l in &lines {
        assert!(parse_json(l).is_ok(), "non-JSON line on stdout: {l}");
    }
    assert_eq!(
        json_error_code(lines[1]),
        Some(ERR_MCP_SELF_APPROVAL_FORBIDDEN)
    );
    assert_eq!(
        json_error_code(lines[2]),
        Some(ERR_CONFIRMATION_UNAVAILABLE)
    );

    // PrivacyShield blocks sensitive password manager window over MCP too.
    platform.set_window_identity(WindowIdentity {
        pid: 42,
        process_path: "/Applications/1Password.app/Contents/MacOS/1Password".into(),
        bundle_id: Some("com.1password.1password".into()),
        window_class: "1Password".into(),
        window_title: "Secrets".into(),
    });
    let resp = server.handle_line(
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"pony_vesper_get_ui_tree","arguments":{}}}"#,
        2_005,
    );
    assert_eq!(
        resp.and_then(|r| r.error).map(|e| e.code),
        Some(ERR_PRIVACY_BLOCKED)
    );
}

#[test]
fn e2e_real_pony_vesper_mcp_binary_blackbox_acceptance() {
    let bin = env!("CARGO_BIN_EXE_pony-vesper");
    let mut child = match Command::new(bin)
        .arg("--mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => panic!("failed to spawn pony-vesper --mcp: {e}"),
    };

    let frames = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"pony_vesper_execute_action\",\"arguments\":{\"kind\":\"scroll\",\"delta_x\":-2147483648,\"delta_y\":0}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"pony_vesper_execute_action\",\"arguments\":{\"kind\":\"open_app\",\"app_id\":\"Terminal\"}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"ping\"}\n",
    );

    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(frames.as_bytes()) {
            panic!("failed writing stdin: {e}");
        }
    }

    let output = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => panic!("failed waiting on pony-vesper --mcp: {e}"),
    };
    assert!(
        output.status.success(),
        "pony-vesper --mcp exited abnormally: {:?}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_str = match String::from_utf8(output.stdout) {
        Ok(s) => s,
        Err(e) => panic!("invalid utf8 stdout: {e}"),
    };
    let lines: Vec<&str> = stdout_str.lines().collect();
    // 5 responses for 6 frames (notification emits nothing)
    assert_eq!(lines.len(), 5, "unexpected stdout lines: {stdout_str}");
    for l in &lines {
        assert!(parse_json(l).is_ok(), "non-JSON stdout line: {l}");
    }

    // Frame id=2: tools/list must include inputSchema
    let tools_val = parse_json(lines[1]).unwrap_or_else(|e| panic!("parse tools/list: {e}"));
    let tools = tools_val
        .as_object()
        .and_then(|o| o.get("result"))
        .and_then(JsonValue::as_object)
        .and_then(|r| r.get("tools"))
        .and_then(JsonValue::as_array)
        .unwrap_or_else(|| panic!("missing tools array"));
    assert_eq!(tools.len(), 5);
    assert!(tools
        .iter()
        .all(|t| t.as_object().and_then(|o| o.get("inputSchema")).is_some()));

    // Frame id=3: scroll i32::MIN must NOT crash and must return executed with undo_recorded=false
    let scroll_val = parse_json(lines[2]).unwrap_or_else(|e| panic!("parse scroll: {e}"));
    assert_eq!(
        scroll_val
            .as_object()
            .and_then(|o| o.get("result"))
            .and_then(JsonValue::as_object)
            .and_then(|r| r.get("undo_recorded")),
        Some(&JsonValue::Bool(false))
    );

    // Frame id=4: open_app over headless MCP must be fail-closed (-32003)
    assert_eq!(
        json_error_code(lines[3]),
        Some(ERR_CONFIRMATION_UNAVAILABLE)
    );

    // Frame id=5: ping still healthy
    let ping_val = parse_json(lines[4]).unwrap_or_else(|e| panic!("parse ping: {e}"));
    assert_eq!(
        ping_val
            .as_object()
            .and_then(|o| o.get("id"))
            .and_then(JsonValue::as_i64),
        Some(5)
    );
}
