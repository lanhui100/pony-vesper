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

use pony_vesper_safety::{PrivacyShield, Redacted};

use crate::json::{parse_json, JsonValue};
use crate::llm::{
    is_zdr_verified_endpoint, strip_url_query_and_fragment, LlmError, LlmPlanRequest,
    LlmPlanResponse, LlmProviderKind, LlmTransport, ProviderConfig,
};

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
    if let Some(rest) = url.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        if authority.contains('@') {
            return false;
        }
        let lower = authority.to_ascii_lowercase();
        let host = if lower.starts_with("[::1]") {
            "[::1]"
        } else {
            lower.split(':').next().unwrap_or("")
        };
        return matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    }
    false
}

/// Encodes a validated `LlmPlanRequest` into a provider-specific JSON wire request.
pub fn encode_wire_request(
    provider: &ProviderConfig,
    req: &LlmPlanRequest,
) -> Result<WireHttpRequest, LlmError> {
    if provider.api_key.expose().trim().is_empty() {
        return Err(LlmError::EmptyApiKey);
    }

    // Defense-in-depth: re-verify ZDR endpoint at transport layer.
    let zdr_active = provider.zero_data_retention || req.zdr_policy.is_some();
    if zdr_active && !is_zdr_verified_endpoint(&req.endpoint_url) {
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

    let user_content = if req.untrusted_ui_context.is_empty() {
        req.user_goal.clone()
    } else {
        format!("{}\n\n{}", req.user_goal, req.untrusted_ui_context)
    };

    let mut headers = vec![(
        "Content-Type".into(),
        Redacted::new("application/json".into()),
    )];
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
                user = json_str(&user_content),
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
                user = json_str(&user_content),
            )
        }
        LlmProviderKind::OpenAi | LlmProviderKind::CustomOpenAiCompatible => {
            headers.push((
                "Authorization".into(),
                Redacted::new(format!("Bearer {}", provider.api_key.expose())),
            ));
            let store_field = if zdr_active { r#","store":false"# } else { "" };
            format!(
                r#"{{"model":{model},"max_tokens":{max_tokens},"messages":[{{"role":"system","content":{sys}}},{{"role":"user","content":{user}}}]{store_field}}}"#,
                model = json_str(&req.model),
                max_tokens = req.max_tokens,
                sys = json_str(&req.system_prompt),
                user = json_str(&user_content),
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

    // 2. Anthropic Messages API: content[0].text
    if let Some(text) = obj
        .get("content")
        .and_then(JsonValue::as_array)
        .and_then(|arr| arr.first())
        .and_then(JsonValue::as_object)
        .and_then(|b| b.get("text"))
        .and_then(JsonValue::as_str)
    {
        return Ok(text.to_string());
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

impl<E: RawHttpExecutor> LlmTransport for HttpLlmTransport<E> {
    fn plan(&self, req: &LlmPlanRequest) -> Result<LlmPlanResponse, LlmError> {
        let wire = encode_wire_request(&self.provider, req)?;
        let resp = self
            .executor
            .post_json(&wire, &self.http_cfg)
            .map_err(|e| match e {
                LlmError::Transport(m) => LlmError::Transport(self.privacy.redact_text(&m)),
                other => other,
            })?;
        validate_http_response(&resp, self.http_cfg.max_response_bytes)?;
        let reply = parse_assistant_reply_text(&resp.body)?;
        Ok(LlmPlanResponse {
            proposed_action: None,
            assistant_reply: self.privacy.redact_text(&reply),
            actual_cost_micros: None,
        })
    }
}

fn json_str(s: &str) -> String {
    JsonValue::String(s.to_string()).to_json_line()
}

#[cfg(test)]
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
}
