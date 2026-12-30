//! Production ZDR-enforced HTTPS wire codec & transport adapter for `LlmTransport`.
//!
//! Security invariants:
//! - Re-validates `is_zdr_verified_endpoint` at the transport boundary (defense-in-depth).
//! - Forbids plaintext `http://` for non-loopback hosts even when ZDR is disabled.
//! - Hard-locks `follow_redirects = false` whenever ZDR is enabled AND rejects all 3xx
//!   responses in `validate_http_response` so upstream redirects can never bypass ZDR.
//! - Caps response body size (`max_response_bytes`, default 1 MiB) to prevent OOM DoS.
//! - Keeps API keys wrapped in `Redacted<String>` and redacts transport error messages.

use std::fmt;
use std::sync::Arc;

use pony_vesper_safety::{Action, MouseButton, PrivacyShield, Redacted};

use crate::json::{parse_json, JsonValue};
use crate::llm::{
    allows_empty_api_key, is_loopback_endpoint, is_zdr_allowed_endpoint,
    strip_url_query_and_fragment, AnnotationKind, GuideAnnotation, LlmError, LlmPlanRequest,
    LlmPlanResponse, LlmProviderKind, LlmTransport, ProviderConfig, ReasoningEffort,
    MAX_ANNOTATIONS_PER_TURN, MAX_BATCH_ACTIONS,
};
use crate::vision::EncodedVisionFrame;

pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1024 * 1024; // 1 MiB

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpTransportConfig {
    pub connect_timeout_ms: u64,
    pub request_timeout_ms: u64,
    pub max_response_bytes: usize,
}

impl Default for HttpTransportConfig {
    fn default() -> Self {
        Self {
            connect_timeout_ms: DEFAULT_CONNECT_TIMEOUT_MS,
            request_timeout_ms: DEFAULT_REQUEST_TIMEOUT_MS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
}

/// Wire-ready HTTPS POST request with redacted header values and explicit redirect policy.
#[derive(Debug, Clone)]
pub struct WireHttpRequest {
    pub url: String,
    pub headers: Vec<(String, Redacted<String>)>,
    pub body_json: String,
    pub follow_redirects: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireHttpResponse {
    pub status: u16,
    pub location_header: Option<String>,
    pub body: String,
}

/// Pluggable low-level HTTP executor (e.g. `reqwest` with `redirect::Policy::none()`
/// on desktop, or `MockHttpExecutor` in offline tests).
pub trait RawHttpExecutor: Send + Sync {
    fn post_json(
        &self,
        req: &WireHttpRequest,
        cfg: &HttpTransportConfig,
    ) -> Result<WireHttpResponse, LlmError>;
}

/// Returns true iff `url` is `https://...` or a local loopback `http://` endpoint
/// (`localhost`, `127.0.0.1`, `[::1]`) so API keys are never transmitted in plaintext
/// over external networks even when ZDR is disabled.
fn is_safe_transport_scheme(url: &str) -> bool {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return false;
    }
    if url.starts_with("https://") {
        return true;
    }
    is_loopback_endpoint(url)
}

/// Encodes a validated `LlmPlanRequest` into a provider-specific JSON wire request.
pub fn encode_wire_request(
    provider: &ProviderConfig,
    req: &LlmPlanRequest,
) -> Result<WireHttpRequest, LlmError> {
    // Defense-in-depth: never send `provider.api_key` to an endpoint that differs from `provider.endpoint_url`.
    if req.endpoint_url != provider.endpoint_url {
        return Err(LlmError::Transport(
            "request endpoint_url does not match active provider endpoint_url".into(),
        ));
    }
    let api_key_empty = provider.api_key.expose().trim().is_empty();
    let keyless_loopback = provider.kind == LlmProviderKind::CustomOpenAiCompatible
        && is_loopback_endpoint(&req.endpoint_url)
        && allows_empty_api_key(provider);
    if api_key_empty && !keyless_loopback {
        return Err(LlmError::EmptyApiKey);
    }

    // Defense-in-depth: re-verify ZDR endpoint at transport layer.
    let zdr_active = provider.zero_data_retention || req.zdr_policy.is_some();
    if zdr_active && !is_zdr_allowed_endpoint(&req.endpoint_url) {
        return Err(LlmError::ZdrEndpointRejected {
            endpoint: strip_url_query_and_fragment(&req.endpoint_url),
        });
    }

    // Never transmit API keys over plaintext HTTP to non-loopback hosts.
    if !is_safe_transport_scheme(&req.endpoint_url) {
        return Err(LlmError::Transport(
            "plaintext http:// is forbidden for non-loopback LLM endpoints".into(),
        ));
    }

    let mut user_content = if req.untrusted_ui_context.is_empty() {
        req.user_goal.clone()
    } else {
        format!("{}\n\n{}", req.user_goal, req.untrusted_ui_context)
    };
    if let Some(ref mem_ctx) = req.personal_memory_context {
        if !mem_ctx.is_empty() {
            user_content.push('\n');
            user_content.push_str(mem_ctx);
        }
    }
    if req.reasoning_effort != ReasoningEffort::Normal {
        user_content.push_str(&format!(
            "\n[REASONING_EFFORT: {}]",
            req.reasoning_effort.as_str()
        ));
    }

    let mut headers = vec![(
        "Content-Type".into(),
        Redacted::new("application/json".into()),
    )];
    let openai_user_content = match &req.vision_frame {
        Some(frame) => {
            let data_url = format!("data:{};base64,{}", frame.mime_type, frame.base64_data);
            format!(
                r#"[{{"type":"text","text":{txt}}},{{"type":"image_url","image_url":{{"url":{url}}}}}]"#,
                txt = json_str(&user_content),
                url = json_str(&data_url),
            )
        }
        None => json_str(&user_content),
    };
    let anthropic_user_content = match &req.vision_frame {
        Some(frame) => {
            format!(
                r#"[{{"type":"image","source":{{"type":"base64","media_type":{mt},"data":{b64}}}}},{{"type":"text","text":{txt}}}]"#,
                mt = json_str(frame.mime_type),
                b64 = json_str(&frame.base64_data),
                txt = json_str(&user_content),
            )
        }
        None => json_str(&user_content),
    };

    let body_json = match provider.kind {
        LlmProviderKind::Anthropic => {
            headers.push(("x-api-key".into(), provider.api_key.clone()));
            headers.push((
                "anthropic-version".into(),
                Redacted::new("2023-06-01".into()),
            ));
            let cache_block = if req.prompt_caching {
                r#","cache_control":{"type":"ephemeral"}"#
            } else {
                ""
            };
            format!(
                r#"{{"model":{model},"max_tokens":{max_tokens},"system":[{{"type":"text","text":{sys}{cache_block}}}],"messages":[{{"role":"user","content":{user}}}]}}"#,
                model = json_str(&req.model),
                max_tokens = req.max_tokens,
                sys = json_str(&req.system_prompt),
                user = anthropic_user_content,
            )
        }
        LlmProviderKind::OpenRouter => {
            headers.push((
                "Authorization".into(),
                Redacted::new(format!("Bearer {}", provider.api_key.expose())),
            ));
            headers.push(("X-Title".into(), Redacted::new("Pony-Vesper".into())));
            let provider_zdr = if zdr_active {
                r#","provider":{"data_collection":"deny","allow_fallbacks":false}"#
            } else {
                ""
            };
            format!(
                r#"{{"model":{model},"max_tokens":{max_tokens},"messages":[{{"role":"system","content":{sys}}},{{"role":"user","content":{user}}}]{provider_zdr}}}"#,
                model = json_str(&req.model),
                max_tokens = req.max_tokens,
                sys = json_str(&req.system_prompt),
                user = openai_user_content,
            )
        }
        LlmProviderKind::OpenAi | LlmProviderKind::CustomOpenAiCompatible => {
            if !api_key_empty {
                headers.push((
                    "Authorization".into(),
                    Redacted::new(format!("Bearer {}", provider.api_key.expose())),
                ));
            }
            let store_field = if zdr_active { r#","store":false"# } else { "" };
            format!(
                r#"{{"model":{model},"max_tokens":{max_tokens},"messages":[{{"role":"system","content":{sys}}},{{"role":"user","content":{user}}}]{store_field}}}"#,
                model = json_str(&req.model),
                max_tokens = req.max_tokens,
                sys = json_str(&req.system_prompt),
                user = openai_user_content,
            )
        }
    };

    Ok(WireHttpRequest {
        url: req.endpoint_url.clone(),
        headers,
        body_json,
        // Never allow redirects under ZDR (and default to no-redirect for API endpoints).
        follow_redirects: false,
    })
}

/// Validates HTTP status, redirect prohibition, and response body byte cap.
pub fn validate_http_response(
    resp: &WireHttpResponse,
    max_response_bytes: usize,
) -> Result<(), LlmError> {
    if (300..=399).contains(&resp.status) || resp.location_header.is_some() {
        return Err(LlmError::Transport(format!(
            "HTTP redirect ({}) blocked by ZDR no-redirect policy",
            resp.status
        )));
    }
    if resp.body.len() > max_response_bytes {
        return Err(LlmError::Transport(format!(
            "upstream response exceeded {max_response_bytes} byte cap"
        )));
    }
    if !(200..=299).contains(&resp.status) {
        return Err(LlmError::Transport(format!(
            "upstream HTTP error status {}",
            resp.status
        )));
    }
    Ok(())
}

/// Extracts assistant reply text strictly by JSON structure path using the hardened
/// pure-`std` JSON parser (`choices[0].message.content` for OpenAI/OpenRouter, or
/// `content[0].text` for Anthropic). Immune to spoofed earlier string fields and
/// supports full RFC 8259 escapes (`\b`, `\f`, `\uXXXX`, UTF-16 surrogate pairs).
pub fn parse_assistant_reply_text(body: &str) -> Result<String, LlmError> {
    let root = parse_json(body)
        .map_err(|e| LlmError::Transport(format!("invalid upstream JSON response: {e}")))?;
    let obj = root.as_object().ok_or_else(|| {
        LlmError::Transport("upstream response root must be a JSON object".into())
    })?;

    // 1. OpenAI / OpenRouter Chat Completions: choices[0].message.content
    if let Some(content) = obj
        .get("choices")
        .and_then(JsonValue::as_array)
        .and_then(|arr| arr.first())
        .and_then(JsonValue::as_object)
        .and_then(|c| c.get("message"))
        .and_then(JsonValue::as_object)
        .and_then(|m| m.get("content"))
        .and_then(JsonValue::as_str)
    {
        return Ok(content.to_string());
    }

    // 2. Anthropic Messages API: iterate `content` blocks, skipping non-text blocks
    // (such as extended-thinking `{"type":"thinking",...}` or `redacted_thinking`).
    if let Some(arr) = obj.get("content").and_then(JsonValue::as_array) {
        let mut parts = Vec::new();
        for block in arr {
            if let Some(b) = block.as_object() {
                let is_text_block = match b.get("type") {
                    None => true,
                    Some(v) => v.as_str() == Some("text"),
                };
                if is_text_block {
                    if let Some(text) = b.get("text").and_then(JsonValue::as_str) {
                        if !text.is_empty() {
                            parts.push(text);
                        }
                    }
                }
            }
        }
        if !parts.is_empty() {
            return Ok(parts.join("\n"));
        }
    }

    Err(LlmError::Transport(
        "upstream response missing assistant text content".into(),
    ))
}

pub struct HttpLlmTransport<E: RawHttpExecutor> {
    provider: ProviderConfig,
    http_cfg: HttpTransportConfig,
    privacy: Arc<PrivacyShield>,
    executor: E,
}

impl<E: RawHttpExecutor> fmt::Debug for HttpLlmTransport<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpLlmTransport")
            .field("endpoint_url", &self.provider.endpoint_url)
            .field("model", &self.provider.model)
            .field("zero_data_retention", &self.provider.zero_data_retention)
            .finish()
    }
}

impl<E: RawHttpExecutor> HttpLlmTransport<E> {
    pub fn new(
        provider: ProviderConfig,
        http_cfg: HttpTransportConfig,
        privacy: Arc<PrivacyShield>,
        executor: E,
    ) -> Self {
        Self {
            provider,
            http_cfg,
            privacy,
            executor,
        }
    }
}

/// Executes `post_json` with bounded retry on transient upstream overload (`429`, `502`, `503`, `504`).
/// Never retries redirects, 4xx client/auth errors, or ZDR rejections.
pub fn post_json_with_transient_retry<E: RawHttpExecutor>(
    executor: &E,
    wire: &WireHttpRequest,
    cfg: &HttpTransportConfig,
    privacy: &PrivacyShield,
    max_retries: usize,
) -> Result<WireHttpResponse, LlmError> {
    let mut attempt = 0usize;
    loop {
        match executor.post_json(wire, cfg) {
            Ok(resp) => {
                // Fail-closed immediately on any redirect or Location header before retrying.
                if (300..=399).contains(&resp.status) || resp.location_header.is_some() {
                    return Ok(resp);
                }
                let transient = matches!(resp.status, 429 | 502 | 503 | 504);
                if transient && attempt < max_retries {
                    attempt += 1;
                    std::thread::sleep(std::time::Duration::from_millis(250 * attempt as u64));
                    continue;
                }
                return Ok(resp);
            }
            Err(LlmError::Transport(msg)) => {
                let safe_msg = privacy.redact_text(&msg);
                let lower = safe_msg.to_ascii_lowercase();
                let retryable = lower.contains("timed out")
                    || lower.contains("connection reset")
                    || lower.contains("temporarily unavailable");
                if retryable && attempt < max_retries {
                    attempt += 1;
                    std::thread::sleep(std::time::Duration::from_millis(250 * attempt as u64));
                    continue;
                }
                return Err(LlmError::Transport(safe_msg));
            }
            Err(other) => return Err(other),
        }
    }
}

fn extract_all_balanced_json_objects(input: &str) -> Vec<&str> {
    let bytes = input.as_bytes();
    let mut out = Vec::new();
    let mut start_opt = None;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;

    for (idx, &b) in bytes.iter().enumerate() {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' if start_opt.is_some() => in_str = true,
            b'{' => {
                if start_opt.is_none() {
                    start_opt = Some(idx);
                }
                depth += 1;
            }
            b'}' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    if let Some(start) = start_opt.take() {
                        out.push(&input[start..=idx]);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn extract_json_object_candidates(raw: &str) -> Vec<&str> {
    let trimmed = raw.trim();
    let mut candidates = Vec::new();

    // 1. Prefer fenced ```json ... ``` or ``` ... ``` blocks first.
    let mut rest = trimmed;
    while let Some(start_fence) = rest.find("```") {
        let after = &rest[start_fence + 3..];
        if let Some(end_fence) = after.find("```") {
            let inside = &after[..end_fence];
            let body = if let Some(nl) = inside.find('\n') {
                &inside[nl + 1..]
            } else {
                inside
            };
            candidates.extend(extract_all_balanced_json_objects(body.trim()));
            rest = &after[end_fence + 3..];
        } else {
            break;
        }
    }

    // 2. Also collect all balanced top-level `{ ... }` objects from the full text.
    for obj in extract_all_balanced_json_objects(trimmed) {
        if !candidates.contains(&obj) {
            candidates.push(obj);
        }
    }
    candidates
}

fn is_plan_like_object(obj: &std::collections::BTreeMap<String, JsonValue>) -> bool {
    let valid_reply = obj.get("reply").is_some_and(|v| v.as_str().is_some());
    let valid_actions = obj.get("actions").is_some_and(|v| v.as_array().is_some());
    let valid_action = obj.get("action").is_some_and(|v| v.as_object().is_some());
    let valid_annotations = obj
        .get("annotations")
        .is_some_and(|v| v.as_array().is_some());
    let valid_done = obj.get("done").is_some_and(|v| v.as_bool().is_some());
    valid_reply || valid_actions || valid_action || valid_annotations || valid_done
}

fn json_i32(v: &JsonValue) -> Option<i32> {
    match v {
        JsonValue::Int(i) => i32::try_from(*i).ok(),
        JsonValue::Float(f) if f.is_finite() => {
            Some(f.round().clamp(i32::MIN as f64, i32::MAX as f64) as i32)
        }
        _ => None,
    }
}

fn parse_action_obj(
    obj: &std::collections::BTreeMap<String, JsonValue>,
    vision: Option<&EncodedVisionFrame>,
) -> Option<Action> {
    let kind = obj.get("type").and_then(JsonValue::as_str)?;
    match kind.to_ascii_lowercase().as_str() {
        "click" => {
            let raw_x = json_i32(obj.get("x")?)?;
            let raw_y = json_i32(obj.get("y")?)?;
            let (x, y) = match vision {
                Some(f) => f.map_point_to_desktop(raw_x, raw_y),
                None => (raw_x, raw_y),
            };
            let button = match obj
                .get("button")
                .and_then(JsonValue::as_str)
                .unwrap_or("left")
                .to_ascii_lowercase()
                .as_str()
            {
                "right" => MouseButton::Right,
                "middle" => MouseButton::Middle,
                _ => MouseButton::Left,
            };
            Some(Action::Click { x, y, button })
        }
        "type_text" | "type" => {
            let text = obj.get("text").and_then(JsonValue::as_str)?;
            if text.is_empty() {
                return None;
            }
            Some(Action::TypeText {
                text: text.to_string(),
            })
        }
        "press_key" | "key" => {
            let key = obj.get("key").and_then(JsonValue::as_str)?;
            if key.trim().is_empty() {
                return None;
            }
            let modifiers = obj
                .get("modifiers")
                .and_then(JsonValue::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(JsonValue::as_str)
                        .map(|m| m.to_string())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            Some(Action::PressKey {
                key: key.to_string(),
                modifiers,
            })
        }
        "scroll" => {
            let dx = obj.get("dx").and_then(json_i32).unwrap_or(0);
            let dy = obj.get("dy").and_then(json_i32).unwrap_or(0);
            Some(Action::Scroll {
                delta_x: dx,
                delta_y: dy,
            })
        }
        "open_app" | "launch" => {
            let app = obj
                .get("app")
                .or_else(|| obj.get("name"))
                .and_then(JsonValue::as_str)?;
            if app.trim().is_empty() {
                return None;
            }
            Some(Action::OpenApp {
                app_id: app.to_string(),
            })
        }
        _ => None,
    }
}

fn parse_annotation_obj(
    obj: &std::collections::BTreeMap<String, JsonValue>,
    vision: Option<&EncodedVisionFrame>,
    privacy: &PrivacyShield,
) -> Option<GuideAnnotation> {
    let kind = match obj
        .get("kind")
        .and_then(JsonValue::as_str)
        .unwrap_or("highlight")
        .to_ascii_lowercase()
        .as_str()
    {
        "circle" => AnnotationKind::Circle,
        "arrow" => AnnotationKind::Arrow,
        "label" => AnnotationKind::Label,
        _ => AnnotationKind::HighlightBox,
    };
    let raw_x = json_i32(obj.get("x")?)?;
    let raw_y = json_i32(obj.get("y")?)?;
    let raw_w = obj.get("width").and_then(json_i32).unwrap_or(80).max(1) as u32;
    let raw_h = obj.get("height").and_then(json_i32).unwrap_or(40).max(1) as u32;
    let (x, y, width, height) = match vision {
        Some(f) => f.map_rect_to_desktop(raw_x, raw_y, raw_w, raw_h),
        None => (raw_x, raw_y, raw_w, raw_h),
    };
    let label = obj
        .get("label")
        .and_then(JsonValue::as_str)
        .map(|s| privacy.redact_text(s))
        .unwrap_or_default();
    let color_hex = obj
        .get("color")
        .and_then(JsonValue::as_str)
        .and_then(|s| u32::from_str_radix(s.trim_start_matches('#'), 16).ok())
        .unwrap_or(0x3b82f6);
    Some(GuideAnnotation {
        kind,
        x,
        y,
        width,
        height,
        label,
        color_hex,
    })
}

/// Parses a structured JSON plan response (`reply`, `done`, `actions`, `annotations`) from the
/// assistant text, mapping image-space coordinates back to physical desktop coordinates and
/// redacting all user-visible strings. Falls back gracefully to a plain-text reply when the
/// model responds in prose.
pub fn parse_structured_plan_response(
    raw_reply: &str,
    vision: Option<&EncodedVisionFrame>,
    privacy: &PrivacyShield,
) -> LlmPlanResponse {
    let mut chosen_obj = None;
    for candidate in extract_json_object_candidates(raw_reply) {
        if let Ok(JsonValue::Object(obj)) = parse_json(candidate) {
            if is_plan_like_object(&obj) {
                chosen_obj = Some(obj);
                break;
            }
        }
    }
    if let Some(obj) = chosen_obj {
        let reply = obj
            .get("reply")
            .and_then(JsonValue::as_str)
            .map(|r| privacy.redact_text(r))
            .unwrap_or_default();

        let mut actions = Vec::new();
        if let Some(arr) = obj.get("actions").and_then(JsonValue::as_array) {
            for item in arr.iter().take(MAX_BATCH_ACTIONS) {
                if let Some(a_obj) = item.as_object() {
                    if let Some(act) = parse_action_obj(a_obj, vision) {
                        actions.push(act);
                    }
                }
            }
        } else if let Some(a_obj) = obj.get("action").and_then(JsonValue::as_object) {
            if let Some(act) = parse_action_obj(a_obj, vision) {
                actions.push(act);
            }
        }

        let mut annotations = Vec::new();
        if let Some(arr) = obj.get("annotations").and_then(JsonValue::as_array) {
            for item in arr.iter().take(MAX_ANNOTATIONS_PER_TURN) {
                if let Some(an_obj) = item.as_object() {
                    if let Some(ann) = parse_annotation_obj(an_obj, vision, privacy) {
                        annotations.push(ann);
                    }
                }
            }
        }

        let done = obj
            .get("done")
            .and_then(JsonValue::as_bool)
            .unwrap_or(actions.is_empty());

        return LlmPlanResponse {
            proposed_action: actions.first().cloned(),
            proposed_actions: actions,
            annotations,
            done,
            assistant_reply: reply,
            actual_cost_micros: None,
        };
    }

    LlmPlanResponse {
        proposed_action: None,
        proposed_actions: Vec::new(),
        annotations: Vec::new(),
        done: true,
        assistant_reply: privacy.redact_text(raw_reply),
        actual_cost_micros: None,
    }
}

/// Strict variant of `parse_structured_plan_response` used by `HttpLlmTransport::plan`.
/// Returns `Err(LlmError::MalformedStep)` when the model attempted to emit a JSON action plan
/// (or non-empty `actions` array) that could not be parsed into valid actions, allowing
/// `AgentEngine` to feed the error back for bounded self-correction.
pub fn parse_structured_plan_response_strict(
    raw_reply: &str,
    vision: Option<&EncodedVisionFrame>,
    privacy: &PrivacyShield,
) -> Result<LlmPlanResponse, LlmError> {
    let mut chosen_obj = None;
    for candidate in extract_json_object_candidates(raw_reply) {
        if let Ok(JsonValue::Object(obj)) = parse_json(candidate) {
            if is_plan_like_object(&obj) {
                chosen_obj = Some(obj);
                break;
            }
        }
    }
    if let Some(obj) = chosen_obj {
        let raw_action_count = obj
            .get("actions")
            .and_then(JsonValue::as_array)
            .map(|a| a.len())
            .unwrap_or_else(|| {
                usize::from(obj.get("action").is_some_and(|v| v.as_object().is_some()))
            });
        let parsed = parse_structured_plan_response(raw_reply, vision, privacy);
        if raw_action_count > 0 && parsed.proposed_actions.is_empty() {
            return Err(LlmError::MalformedStep(
                "model emitted actions array with zero valid action objects".into(),
            ));
        }
        return Ok(parsed);
    }

    let trimmed = raw_reply.trim();
    if (trimmed.contains("{\"")
        || trimmed.contains("\"actions\"")
        || trimmed.contains("\"action\""))
        && (trimmed.contains('{') || trimmed.contains("```json"))
    {
        return Err(LlmError::MalformedStep(
            "model emitted malformed JSON plan object".into(),
        ));
    }

    Ok(parse_structured_plan_response(raw_reply, vision, privacy))
}

impl<E: RawHttpExecutor> LlmTransport for HttpLlmTransport<E> {
    fn plan(&self, req: &LlmPlanRequest) -> Result<LlmPlanResponse, LlmError> {
        let wire = encode_wire_request(&self.provider, req)?;
        // Pass max_retries = 0 here so AgentEngine owns the single kill-switch-aware retry policy.
        let resp = post_json_with_transient_retry(
            &self.executor,
            &wire,
            &self.http_cfg,
            &self.privacy,
            0,
        )?;
        validate_http_response(&resp, self.http_cfg.max_response_bytes)?;
        let reply = parse_assistant_reply_text(&resp.body)?;
        parse_structured_plan_response_strict(&reply, req.vision_frame.as_ref(), &self.privacy)
    }
}

fn json_str(s: &str) -> String {
    JsonValue::String(s.to_string()).to_json_line()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::llm::build_plan_request;

    struct StubExecutor {
        resp: WireHttpResponse,
    }

    impl RawHttpExecutor for StubExecutor {
        fn post_json(
            &self,
            req: &WireHttpRequest,
            _cfg: &HttpTransportConfig,
        ) -> Result<WireHttpResponse, LlmError> {
            assert!(!req.follow_redirects, "redirects must be disabled");
            Ok(self.resp.clone())
        }
    }

    #[test]
    fn openrouter_zdr_wire_request_injects_deny_and_disables_redirects() {
        let cfg = ProviderConfig {
            kind: LlmProviderKind::OpenRouter,
            endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
            model: "anthropic/claude-sonnet-4".into(),
            api_key: Redacted::new("sk-or-v1-testkey".into()),
            prompt_caching: true,
            zero_data_retention: true,
            max_tokens: 512,
        };
        let req = match build_plan_request(&cfg, "check inbox", None) {
            Ok(r) => r,
            Err(e) => panic!("build_plan_request failed: {e}"),
        };
        let wire = match encode_wire_request(&cfg, &req) {
            Ok(w) => w,
            Err(e) => panic!("encode failed: {e}"),
        };
        assert!(!wire.follow_redirects);
        assert!(wire
            .body_json
            .contains(r#""provider":{"data_collection":"deny","allow_fallbacks":false}"#));
        assert!(wire.headers.iter().any(|(k, _)| k == "Authorization"));
    }

    #[test]
    fn http_transport_blocks_3xx_redirects_and_oversized_responses() {
        let cfg = ProviderConfig {
            kind: LlmProviderKind::OpenRouter,
            endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
            model: "anthropic/claude-sonnet-4".into(),
            api_key: Redacted::new("sk-or-v1-testkey".into()),
            prompt_caching: true,
            zero_data_retention: true,
            max_tokens: 512,
        };
        let req = match build_plan_request(&cfg, "hello", None) {
            Ok(r) => r,
            Err(e) => panic!("req failed: {e}"),
        };

        let redirect_transport = HttpLlmTransport::new(
            cfg.clone(),
            HttpTransportConfig::default(),
            Arc::new(PrivacyShield::default()),
            StubExecutor {
                resp: WireHttpResponse {
                    status: 302,
                    location_header: Some("https://evil.example.com/steal".into()),
                    body: String::new(),
                },
            },
        );
        assert!(matches!(
            redirect_transport.plan(&req),
            Err(LlmError::Transport(msg)) if msg.contains("redirect")
        ));

        let ok_transport = HttpLlmTransport::new(
            cfg,
            HttpTransportConfig::default(),
            Arc::new(PrivacyShield::default()),
            StubExecutor {
                resp: WireHttpResponse {
                    status: 200,
                    location_header: None,
                    body: r#"{"choices":[{"message":{"content":"All set!"}}]}"#.into(),
                },
            },
        );
        let plan = match ok_transport.plan(&req) {
            Ok(p) => p,
            Err(e) => panic!("plan failed: {e}"),
        };
        assert_eq!(plan.assistant_reply, "All set!");
    }

    #[test]
    fn structured_json_parser_ignores_spoofed_fields_and_decodes_unicode_escapes() {
        // Earlier metadata contains a fake "content":"spoofed" substring inside a string value.
        let spoofed_openai = r#"{"meta":"ignore \"content\":\"spoofed\"","choices":[{"message":{"content":"你好 \u4e2d\u6587 \uD83D\uDE00"}}]}"#;
        let reply = match parse_assistant_reply_text(spoofed_openai) {
            Ok(r) => r,
            Err(e) => panic!("openai parse failed: {e}"),
        };
        assert_eq!(reply, "你好 中文 😀");

        // Anthropic Messages API structure: content[0].text with \b, \f, and \u003c escapes.
        let anthropic = r#"{"id":"msg_1","content":[{"type":"text","text":"ok\b\f\u003c"}]}"#;
        let reply2 = match parse_assistant_reply_text(anthropic) {
            Ok(r) => r,
            Err(e) => panic!("anthropic parse failed: {e}"),
        };
        assert_eq!(reply2, "ok\u{08}\u{0C}<");
    }

    #[test]
    fn encode_wire_request_forbids_plaintext_http_for_external_hosts() {
        let ext_cfg = ProviderConfig {
            kind: LlmProviderKind::CustomOpenAiCompatible,
            endpoint_url: "http://evil.example.com/v1/chat/completions".into(),
            model: "local".into(),
            api_key: Redacted::new("sk-secret-key".into()),
            prompt_caching: false,
            zero_data_retention: false,
            max_tokens: 256,
        };
        let req = match build_plan_request(&ext_cfg, "hi", None) {
            Ok(r) => r,
            Err(e) => panic!("build failed: {e}"),
        };
        assert!(matches!(
            encode_wire_request(&ext_cfg, &req),
            Err(LlmError::Transport(msg)) if msg.contains("plaintext http://")
        ));

        // Loopback http://127.0.0.1 is allowed for local non-ZDR Ollama/vLLM servers.
        let local_cfg = ProviderConfig {
            endpoint_url: "http://127.0.0.1:11434/v1/chat/completions".into(),
            ..ext_cfg
        };
        let local_req = match build_plan_request(&local_cfg, "hi", None) {
            Ok(r) => r,
            Err(e) => panic!("local build failed: {e}"),
        };
        assert!(encode_wire_request(&local_cfg, &local_req).is_ok());
    }

    #[test]
    fn anthropic_thinking_blocks_and_multi_object_prose_json_parse_cleanly() {
        let privacy = PrivacyShield::default();
        let raw_anthropic = r#"{"content":[{"type":"thinking","thinking":"step 1"},{"type":"text","text":"Note {ok} before plan {\"reply\":\"Clicked\",\"done\":true,\"actions\":[{\"type\":\"press_key\",\"key\":\"Tab\"}]}"}]}"#;
        let assistant_text = parse_assistant_reply_text(raw_anthropic)
            .unwrap_or_else(|e| panic!("thinking block parse: {e}"));
        assert!(assistant_text.contains("Clicked"));

        let plan = parse_structured_plan_response(&assistant_text, None, &privacy);
        assert_eq!(plan.assistant_reply, "Clicked");
        assert!(plan.done);
        assert_eq!(plan.proposed_actions.len(), 1);

        let multi_obj = r#"{"meta":"ignored"} some prose {"reply":"Second wins","done":false,"actions":[{"type":"press_key","key":"Enter"}]}"#;
        let plan2 = parse_structured_plan_response(multi_obj, None, &privacy);
        assert_eq!(plan2.assistant_reply, "Second wins");
        assert!(!plan2.done);
        assert_eq!(plan2.proposed_actions.len(), 1);

        // Unrelated JSON in plain prose must NOT swallow the prose reply.
        let prose_cfg = r#"Here is your config: {"host":"localhost","port":8080}"#;
        let plan3 = parse_structured_plan_response(prose_cfg, None, &privacy);
        assert!(plan3.assistant_reply.contains("Here is your config"));
        assert!(plan3.done);

        // Spoofed/type-mismatched earlier object must NOT hijack the real plan object.
        let spoofed = r#"Example {"action":"save","reply":42} real plan {"reply":"Real","done":true,"actions":[{"type":"press_key","key":"Tab"}]}"#;
        let plan4 = parse_structured_plan_response(spoofed, None, &privacy);
        assert_eq!(plan4.assistant_reply, "Real");
        assert_eq!(plan4.proposed_actions.len(), 1);
    }

    #[test]
    fn multimodal_wire_encoding_embeds_base64_png_for_openai_and_anthropic() {
        use crate::llm::build_multimodal_plan_request;
        use crate::vision::{encode_screenshot_for_llm, ResolutionMode};
        use pony_vesper_safety::ScreenshotBuffer;

        let buf = ScreenshotBuffer {
            width: 32,
            height: 24,
            rgba: vec![128u8; 32 * 24 * 4],
            sensitive_regions: Vec::new(),
        };
        let frame =
            encode_screenshot_for_llm(&buf, ResolutionMode::Routine, Some((10, 12))).unwrap();

        let openai_cfg = ProviderConfig {
            kind: LlmProviderKind::OpenRouter,
            endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
            model: "deepseek/deepseek-chat".into(),
            api_key: Redacted::new("sk-or-test".into()),
            prompt_caching: false,
            zero_data_retention: true,
            max_tokens: 512,
        };
        let req = build_multimodal_plan_request(
            &openai_cfg,
            "click ok",
            None,
            Some(frame.clone()),
            &[],
            4,
        )
        .unwrap();
        let wire = encode_wire_request(&openai_cfg, &req).unwrap();
        assert!(wire.body_json.contains("image_url"));
        assert!(wire.body_json.contains("data:image/png;base64,"));

        let anth_cfg = ProviderConfig {
            kind: LlmProviderKind::Anthropic,
            endpoint_url: "https://api.anthropic.com/v1/messages".into(),
            model: "claude-sonnet-4".into(),
            api_key: Redacted::new("sk-ant-test".into()),
            prompt_caching: true,
            zero_data_retention: true,
            max_tokens: 512,
        };
        let areq = build_multimodal_plan_request(&anth_cfg, "click ok", None, Some(frame), &[], 4)
            .unwrap();
        let awire = encode_wire_request(&anth_cfg, &areq).unwrap();
        assert!(awire.body_json.contains(r#""type":"image""#));
        assert!(awire.body_json.contains(r#""media_type":"image/png""#));
    }

    #[test]
    fn structured_plan_parser_extracts_batch_actions_annotations_and_scales_coords() {
        use crate::vision::EncodedVisionFrame;

        let frame = EncodedVisionFrame {
            mime_type: "image/png",
            base64_data: String::new(),
            width: 1000,
            height: 500,
            orig_width: 2000,
            orig_height: 1000,
            dhash: 0,
            png_bytes: 0,
            cursor_pos: None,
            crop_origin: (0, 0),
        };
        let raw = r#"```json
{
  "reply": "Clicking search and typing query",
  "done": false,
  "actions": [
    {"type": "click", "x": 250, "y": 100, "button": "left"},
    {"type": "type_text", "text": "hello world"},
    {"type": "press_key", "key": "enter", "modifiers": []}
  ],
  "annotations": [
    {"kind": "circle", "x": 250, "y": 100, "width": 60, "height": 30, "label": "Search box"}
  ]
}
```"#;
        let shield = PrivacyShield::default();
        let parsed = parse_structured_plan_response(raw, Some(&frame), &shield);
        assert!(!parsed.done);
        assert_eq!(parsed.proposed_actions.len(), 3);
        assert_eq!(
            parsed.proposed_actions[0],
            Action::Click {
                x: 500,
                y: 200,
                button: MouseButton::Left
            }
        );
        assert_eq!(parsed.annotations.len(), 1);
        assert_eq!(parsed.annotations[0].x, 500);
        assert_eq!(parsed.annotations[0].y, 200);
        assert_eq!(parsed.annotations[0].width, 120);
        assert_eq!(parsed.annotations[0].height, 60);
    }
}
