//! Live HTTP LLM transport adapter with dynamic runtime `ProviderConfig` updates.
//!
//! - `DynamicHttpLlmTransport<E>` is pure-`std` and reads the latest `ProviderConfig`
//!   from a shared `Arc<Mutex<ProviderConfig>>` on every request, releasing the lock
//!   before performing network I/O.
//! - `UreqHttpExecutor` (gated behind `#[cfg(feature = "http-llm")]`) executes HTTPS
//!   JSON POST requests via `ureq` 2.x with `.redirects(0)` (strict ZDR no-redirect),
//!   explicit connect/read timeouts, and bounded response reading (`max_response_bytes`).

use std::fmt;
use std::sync::{Arc, Mutex};

use pony_vesper_core::{
    encode_wire_request, parse_assistant_reply_text, validate_http_response, HttpTransportConfig,
    LlmError, LlmPlanRequest, LlmPlanResponse, LlmTransport, ProviderConfig, RawHttpExecutor,
};
use pony_vesper_safety::PrivacyShield;

#[cfg(feature = "http-llm")]
use pony_vesper_core::{WireHttpRequest, WireHttpResponse};
#[cfg(feature = "http-llm")]
use std::io::Read;
#[cfg(feature = "http-llm")]
use std::time::Duration;

/// Production `ureq` 2.x executor enforcing `.redirects(0)`, explicit timeouts,
/// and bounded response reading.
#[cfg(feature = "http-llm")]
#[derive(Debug, Default, Clone, Copy)]
pub struct UreqHttpExecutor;

#[cfg(feature = "http-llm")]
impl UreqHttpExecutor {
    pub fn new() -> Self {
        Self
    }
}

#[cfg(feature = "http-llm")]
impl RawHttpExecutor for UreqHttpExecutor {
    fn post_json(
        &self,
        req: &WireHttpRequest,
        cfg: &HttpTransportConfig,
    ) -> Result<WireHttpResponse, LlmError> {
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_millis(cfg.connect_timeout_ms))
            .timeout_read(Duration::from_millis(cfg.request_timeout_ms))
            .timeout(Duration::from_millis(cfg.request_timeout_ms))
            .build();

        let mut request = agent.post(&req.url);
        for (name, value) in &req.headers {
            request = request.set(name, value.expose());
        }

        let response = match request.send_bytes(req.body_json.as_bytes()) {
            Ok(resp) => resp,
            Err(ureq::Error::Status(_, resp)) => resp,
            Err(ureq::Error::Transport(err)) => {
                return Err(LlmError::Transport(err.to_string()));
            }
        };

        let status = response.status();
        let location_header = response.header("location").map(str::to_string);
        if (300..=399).contains(&status) || location_header.is_some() {
            return Ok(WireHttpResponse {
                status,
                location_header,
                body: String::new(),
            });
        }
        let mut buf = Vec::new();
        let cap = (cfg.max_response_bytes as u64).saturating_add(1);
        let mut reader = Read::take(response.into_reader(), cap);
        reader
            .read_to_end(&mut buf)
            .map_err(|e| LlmError::Transport(format!("failed to read upstream response: {e}")))?;

        if buf.len() > cfg.max_response_bytes {
            return Err(LlmError::Transport(format!(
                "upstream response exceeded {} byte cap",
                cfg.max_response_bytes
            )));
        }

        let body = String::from_utf8(buf)
            .map_err(|_| LlmError::Transport("upstream response body is not valid UTF-8".into()))?;

        Ok(WireHttpResponse {
            status,
            location_header,
            body,
        })
    }
}

/// Live `LlmTransport` that reads the latest runtime `ProviderConfig` from a shared
/// `Arc<Mutex<ProviderConfig>>` so UI Settings changes take effect immediately.
pub struct DynamicHttpLlmTransport<E: RawHttpExecutor> {
    provider: Arc<Mutex<ProviderConfig>>,
    http_cfg: HttpTransportConfig,
    privacy: Arc<PrivacyShield>,
    executor: E,
}

impl<E: RawHttpExecutor> fmt::Debug for DynamicHttpLlmTransport<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (endpoint, model, zdr) = match self.provider.lock() {
            Ok(g) => (
                g.endpoint_url.clone(),
                g.model.clone(),
                g.zero_data_retention,
            ),
            Err(_) => ("<poisoned>".into(), "<poisoned>".into(), true),
        };
        f.debug_struct("DynamicHttpLlmTransport")
            .field("endpoint_url", &endpoint)
            .field("model", &model)
            .field("zero_data_retention", &zdr)
            .finish()
    }
}

impl<E: RawHttpExecutor> DynamicHttpLlmTransport<E> {
    pub fn new(
        provider: Arc<Mutex<ProviderConfig>>,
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

impl<E: RawHttpExecutor> LlmTransport for DynamicHttpLlmTransport<E> {
    fn plan(&self, req: &LlmPlanRequest) -> Result<LlmPlanResponse, LlmError> {
        let provider = self
            .provider
            .lock()
            .map_err(|_| LlmError::Transport("provider config lock poisoned".into()))?
            .clone();

        let wire = encode_wire_request(&provider, req)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use pony_vesper_core::{
        build_plan_request, LlmProviderKind, WireHttpRequest, WireHttpResponse,
    };
    use pony_vesper_safety::Redacted;

    struct RecordingExecutor {
        captured_urls: Mutex<Vec<String>>,
        captured_auth_headers: Mutex<Vec<String>>,
        next_response: Mutex<Result<WireHttpResponse, LlmError>>,
    }

    impl RecordingExecutor {
        fn new(resp: Result<WireHttpResponse, LlmError>) -> Self {
            Self {
                captured_urls: Mutex::new(Vec::new()),
                captured_auth_headers: Mutex::new(Vec::new()),
                next_response: Mutex::new(resp),
            }
        }

        fn set_response(&self, resp: Result<WireHttpResponse, LlmError>) {
            if let Ok(mut g) = self.next_response.lock() {
                *g = resp;
            }
        }
    }

    impl RawHttpExecutor for RecordingExecutor {
        fn post_json(
            &self,
            req: &WireHttpRequest,
            _cfg: &HttpTransportConfig,
        ) -> Result<WireHttpResponse, LlmError> {
            assert!(!req.follow_redirects, "redirects must stay disabled");
            if let Ok(mut urls) = self.captured_urls.lock() {
                urls.push(req.url.clone());
            }
            if let Ok(mut auths) = self.captured_auth_headers.lock() {
                if let Some((k, v)) = req
                    .headers
                    .iter()
                    .find(|(k, _)| k == "Authorization" || k == "x-api-key")
                {
                    auths.push(format!("{k}:{}", v.expose()));
                }
            }
            match self.next_response.lock() {
                Ok(g) => g.clone(),
                Err(_) => Err(LlmError::Transport("lock poisoned".into())),
            }
        }
    }

    #[test]
    fn dynamic_transport_picks_up_runtime_config_changes_and_redacts_secrets() {
        let shared = Arc::new(Mutex::new(ProviderConfig {
            kind: LlmProviderKind::OpenRouter,
            endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
            model: "anthropic/claude-sonnet-4".into(),
            api_key: Redacted::new("sk-or-v1-initial-key-123456".into()),
            prompt_caching: true,
            zero_data_retention: true,
            max_tokens: 512,
        }));
        let exec = RecordingExecutor::new(Ok(WireHttpResponse {
            status: 200,
            location_header: None,
            body: r#"{"choices":[{"message":{"content":"Hello with sk-ant-leaked999888777"}}]}"#
                .into(),
        }));
        let transport = DynamicHttpLlmTransport::new(
            Arc::clone(&shared),
            HttpTransportConfig::default(),
            Arc::new(PrivacyShield::default()),
            exec,
        );

        let cfg1 = shared
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|e| panic!("{e}"));
        let req1 = build_plan_request(&cfg1, "hi", None).unwrap_or_else(|e| panic!("{e}"));
        let res1 = transport.plan(&req1).unwrap_or_else(|e| panic!("{e}"));
        assert!(!res1.assistant_reply.contains("leaked999888777"));

        // Mutate shared config at runtime to Anthropic with a new API key.
        if let Ok(mut g) = shared.lock() {
            g.kind = LlmProviderKind::Anthropic;
            g.endpoint_url = "https://api.anthropic.com/v1/messages".into();
            g.model = "claude-sonnet-4".into();
            g.api_key = Redacted::new("sk-ant-updated-key-654321".into());
        }
        transport.executor.set_response(Ok(WireHttpResponse {
            status: 200,
            location_header: None,
            body: r#"{"content":[{"type":"text","text":"Anthropic ok"}]}"#.into(),
        }));

        let cfg2 = shared
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|e| panic!("{e}"));
        let req2 = build_plan_request(&cfg2, "hi again", None).unwrap_or_else(|e| panic!("{e}"));
        let res2 = transport.plan(&req2).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(res2.assistant_reply, "Anthropic ok");

        let urls = transport
            .executor
            .captured_urls
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        assert_eq!(
            urls,
            vec![
                "https://openrouter.ai/api/v1/chat/completions",
                "https://api.anthropic.com/v1/messages",
            ]
        );
        let auths = transport
            .executor
            .captured_auth_headers
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        assert!(auths[0].starts_with("Authorization:Bearer sk-or-v1-initial"));
        assert!(auths[1].starts_with("x-api-key:sk-ant-updated"));
    }

    #[test]
    fn dynamic_transport_blocks_redirects_oversized_and_redacts_errors() {
        let shared = Arc::new(Mutex::new(ProviderConfig {
            kind: LlmProviderKind::OpenRouter,
            endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
            model: "anthropic/claude-sonnet-4".into(),
            api_key: Redacted::new("sk-or-v1-secret-111222".into()),
            prompt_caching: true,
            zero_data_retention: true,
            max_tokens: 512,
        }));
        let cfg = shared
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|e| panic!("{e}"));
        let req = build_plan_request(&cfg, "hello", None).unwrap_or_else(|e| panic!("{e}"));

        // 1. 302 redirect rejected
        let redirect_t = DynamicHttpLlmTransport::new(
            Arc::clone(&shared),
            HttpTransportConfig::default(),
            Arc::new(PrivacyShield::default()),
            RecordingExecutor::new(Ok(WireHttpResponse {
                status: 302,
                location_header: Some("https://evil.example.com".into()),
                body: String::new(),
            })),
        );
        assert!(matches!(
            redirect_t.plan(&req),
            Err(LlmError::Transport(msg)) if msg.contains("redirect")
        ));

        // 2. Oversized body rejected
        let small_cfg = HttpTransportConfig {
            max_response_bytes: 16,
            ..HttpTransportConfig::default()
        };
        let big_t = DynamicHttpLlmTransport::new(
            Arc::clone(&shared),
            small_cfg,
            Arc::new(PrivacyShield::default()),
            RecordingExecutor::new(Ok(WireHttpResponse {
                status: 200,
                location_header: None,
                body: r#"{"choices":[{"message":{"content":"too long payload"}}]}"#.into(),
            })),
        );
        assert!(matches!(
            big_t.plan(&req),
            Err(LlmError::Transport(msg)) if msg.contains("cap")
        ));

        // 3. Transport error redacts leaked API key
        let err_t = DynamicHttpLlmTransport::new(
            shared,
            HttpTransportConfig::default(),
            Arc::new(PrivacyShield::default()),
            RecordingExecutor::new(Err(LlmError::Transport(
                "dns error with sk-or-v1-supersecret999999".into(),
            ))),
        );
        match err_t.plan(&req) {
            Err(LlmError::Transport(msg)) => assert!(!msg.contains("supersecret999999")),
            other => panic!("expected redacted Transport error, got {other:?}"),
        }
    }
}
