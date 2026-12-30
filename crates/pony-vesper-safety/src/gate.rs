//! SafetyGate with Compile-Time Capability Pattern (`ApprovedAction`),
//! Contextual Risk Classification (`Action x TargetContext x TriggerSource`),
//! Cryptographically Bound ConfirmationTokens (Anti-Replay & Anti-TOCTOU),
//! and Fail-Closed MCP enforcement.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use crate::crypto::{ct_eq, generate_random_bytes_32, hex_encode, hmac_sha256, CanonicalEncoder};

/// Maximum allowed TTL for a HighRisk confirmation token (30 seconds).
pub const MAX_CONFIRMATION_TTL_SECS: u64 = 30;

/// Maximum number of concurrently pending confirmation tokens (anti-memory-exhaustion).
pub const MAX_PENDING_CONFIRMATIONS: usize = 64;

/// Origin of an action request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerSource {
    /// Confirmed final ASR transcript.
    VoiceFinal,
    /// Streaming partial ASR transcript (strictly read-only/idempotent preview).
    VoicePartial,
    /// User typed command directly in Pony-Vesper HUD.
    TextUi,
    /// External MCP tool call over stdio.
    McpExternal,
    /// Saved local shortcut.
    Shortcut,
}

/// Risk classification tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskLevel {
    ReadOnly,
    LowRisk,
    HighRisk,
    HardBlocked,
}

/// Reversibility contract: irreversible side effects must NEVER rely on Undo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reversibility {
    Reversible { inverse: Box<Action> },
    Irreversible,
}

/// Concrete desktop action. Note: `RunCommand` uses an argv array (never raw shell string).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Screenshot,
    ReadUiTree,
    Click { x: i32, y: i32, button: MouseButton },
    TypeText { text: String },
    PressKey { key: String, modifiers: Vec<String> },
    Scroll { delta_x: i32, delta_y: i32 },
    OpenApp { app_id: String },
    RunCommand { program: String, args: Vec<String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

impl Action {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Screenshot => "screenshot",
            Self::ReadUiTree => "read_ui_tree",
            Self::Click { .. } => "click",
            Self::TypeText { .. } => "type_text",
            Self::PressKey { .. } => "press_key",
            Self::Scroll { .. } => "scroll",
            Self::OpenApp { .. } => "open_app",
            Self::RunCommand { .. } => "run_command",
        }
    }

    pub fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.push_str(self.kind_name());
        match self {
            Self::Screenshot | Self::ReadUiTree => {}
            Self::Click { x, y, button } => {
                enc.push_i64(i64::from(*x));
                enc.push_i64(i64::from(*y));
                enc.push_str(match button {
                    MouseButton::Left => "left",
                    MouseButton::Right => "right",
                    MouseButton::Middle => "middle",
                });
            }
            Self::TypeText { text } => enc.push_str(text),
            Self::PressKey { key, modifiers } => {
                enc.push_str(key);
                enc.push_u64(modifiers.len() as u64);
                for m in modifiers {
                    enc.push_str(m);
                }
            }
            Self::Scroll { delta_x, delta_y } => {
                enc.push_i64(i64::from(*delta_x));
                enc.push_i64(i64::from(*delta_y));
            }
            Self::OpenApp { app_id } => enc.push_str(app_id),
            Self::RunCommand { program, args } => {
                enc.push_str(program);
                enc.push_u64(args.len() as u64);
                for a in args {
                    enc.push_str(a);
                }
            }
        }
    }

    pub fn reversibility(&self) -> Reversibility {
        match self {
            Self::Scroll { delta_x, delta_y } => {
                if let (Some(inv_x), Some(inv_y)) = (delta_x.checked_neg(), delta_y.checked_neg()) {
                    Reversibility::Reversible {
                        inverse: Box::new(Self::Scroll {
                            delta_x: inv_x,
                            delta_y: inv_y,
                        }),
                    }
                } else {
                    Reversibility::Irreversible
                }
            }
            Self::Screenshot
            | Self::ReadUiTree
            | Self::Click { .. }
            | Self::TypeText { .. }
            | Self::PressKey { .. }
            | Self::OpenApp { .. }
            | Self::RunCommand { .. } => Reversibility::Irreversible,
        }
    }
}

/// Live UI & OS context at the moment an action is evaluated or executed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TargetContext {
    pub pid: u32,
    pub process_path: String,
    pub window_id: u64,
    pub window_title: String,
    pub url_domain: Option<String>,
    pub element_role: Option<String>,
    pub element_label: Option<String>,
    pub is_password_field: bool,
    pub ui_state_hash: String,
}

/// Capability token proving an `Action` has passed `SafetyGate`.
/// Private fields guarantee no external crate can construct or mutate it.
#[derive(Debug, PartialEq, Eq)]
pub struct ApprovedAction {
    action: Action,
    risk: RiskLevel,
    reversibility: Reversibility,
    target_pid: u32,
    window_id: u64,
    ui_state_hash: String,
}

impl ApprovedAction {
    pub fn action(&self) -> &Action {
        &self.action
    }

    pub fn risk(&self) -> RiskLevel {
        self.risk
    }

    pub fn reversibility(&self) -> &Reversibility {
        &self.reversibility
    }

    pub fn target_pid(&self) -> u32 {
        self.target_pid
    }

    pub fn window_id(&self) -> u64 {
        self.window_id
    }

    pub fn ui_state_hash(&self) -> &str {
        &self.ui_state_hash
    }
}

/// Opaque HMAC-authenticated confirmation token issued for a `HighRisk` action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmationToken {
    pub token_id: String,
    pub expires_at_secs: u64,
    pub summary: String,
}

#[derive(Debug, Clone)]
struct PendingConfirmation {
    action: Action,
    action_digest: [u8; 32],
    target_pid: u32,
    window_id: u64,
    ui_state_hash: String,
    expires_at_secs: u64,
}

/// Result of submitting an action to `SafetyGate::evaluate`.
#[derive(Debug, PartialEq, Eq)]
pub enum GateDecision {
    Approved(ApprovedAction),
    ConfirmationRequired(ConfirmationToken),
}

/// Explicit security denial reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafetyError {
    HardBlocked { reason: String },
    PartialTranscriptSideEffectForbidden,
    McpSelfApprovalForbidden,
    VoiceApprovalForbidden,
    ConfirmationRequiredUnavailable { reason: String },
    InvalidOrUnknownToken,
    TokenExpired,
    ToctouStateChanged { expected: String, actual: String },
    InternalLockPoisoned,
}

impl fmt::Display for SafetyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HardBlocked { reason } => write!(f, "HARD_BLOCKED: {reason}"),
            Self::PartialTranscriptSideEffectForbidden => {
                write!(f, "PARTIAL_TRANSCRIPT_SIDE_EFFECT_FORBIDDEN")
            }
            Self::McpSelfApprovalForbidden => write!(f, "MCP_SELF_APPROVAL_FORBIDDEN"),
            Self::VoiceApprovalForbidden => write!(f, "VOICE_APPROVAL_FORBIDDEN_FOR_HIGH_RISK"),
            Self::ConfirmationRequiredUnavailable { reason } => {
                write!(f, "CONFIRMATION_REQUIRED_UNAVAILABLE: {reason}")
            }
            Self::InvalidOrUnknownToken => write!(f, "INVALID_OR_CONSUMED_TOKEN"),
            Self::TokenExpired => write!(f, "CONFIRMATION_TOKEN_EXPIRED"),
            Self::ToctouStateChanged { expected, actual } => {
                write!(f, "TOCTOU_STATE_CHANGED: expected {expected}, got {actual}")
            }
            Self::InternalLockPoisoned => write!(f, "SAFETY_GATE_LOCK_POISONED"),
        }
    }
}

impl std::error::Error for SafetyError {}

/// Trusted out-of-band human confirmation source.
/// Neither MCP nor Voice ASR can construct `OutOfBandUiClick`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalChannel {
    /// Physical click/hotkey on Pony-Vesper's native HUD confirmation card.
    OutOfBandUiClick,
    /// Attempted approval via Voice ASR (always rejected for HighRisk).
    VoiceTranscript,
    /// Attempted approval via MCP client (always rejected).
    McpClient,
}

/// Central SafetyGate enforcing contextual classification and TOCTOU-safe confirmation.
pub struct SafetyGate {
    session_id: String,
    hmac_key: [u8; 32],
    has_interactive_ui: bool,
    ttl_secs: u64,
    pending: Mutex<HashMap<String, PendingConfirmation>>,
}

impl SafetyGate {
    pub fn new(session_id: impl Into<String>, has_interactive_ui: bool, ttl_secs: u64) -> Self {
        Self {
            session_id: session_id.into(),
            hmac_key: generate_random_bytes_32(),
            has_interactive_ui,
            ttl_secs: ttl_secs.clamp(1, MAX_CONFIRMATION_TTL_SECS),
            pending: Mutex::new(HashMap::new()),
        }
    }

    /// Classify `Action x TargetContext` (with default local `TriggerSource::TextUi`).
    pub fn classify(&self, action: &Action, ctx: &TargetContext) -> RiskLevel {
        self.classify_with_source(action, ctx, TriggerSource::TextUi)
    }

    /// Classify `Action x TargetContext x TriggerSource`.
    pub fn classify_with_source(
        &self,
        action: &Action,
        ctx: &TargetContext,
        source: TriggerSource,
    ) -> RiskLevel {
        // 1. Hard-blocked invariants (never overridable)
        if ctx.is_password_field {
            match action {
                Action::TypeText { .. } => return RiskLevel::HardBlocked,
                Action::PressKey { key, modifiers }
                    if !is_allowed_password_field_key(key, modifiers) =>
                {
                    return RiskLevel::HardBlocked;
                }
                _ => {}
            }
        }
        if let Action::RunCommand { program, args } = action {
            if is_destructive_protected_command(program, args) {
                return RiskLevel::HardBlocked;
            }
            return RiskLevel::HighRisk;
        }

        // 2. Read-only actions
        if matches!(action, Action::Screenshot | Action::ReadUiTree) {
            return RiskLevel::ReadOnly;
        }

        // 3. Escalate OpenApp to HighRisk for external MCP, URL launches, paths, or flag-like args
        //    (blocks OpenApp -> arbitrary URI/path/command bypass without OOB confirmation).
        if let Action::OpenApp { app_id } = action {
            let trimmed = app_id.trim();
            if source == TriggerSource::McpExternal
                || trimmed.contains("://")
                || trimmed.contains('/')
                || trimmed.contains('\\')
                || trimmed.starts_with('-')
            {
                return RiskLevel::HighRisk;
            }
        }

        // 4. Contextual escalation to HighRisk (prevents low-risk composition bypass)
        if is_terminal_process(&ctx.process_path)
            && matches!(action, Action::TypeText { .. } | Action::PressKey { .. })
        {
            return RiskLevel::HighRisk;
        }

        if is_sensitive_domain(ctx.url_domain.as_deref())
            && matches!(
                action,
                Action::Click { .. } | Action::TypeText { .. } | Action::PressKey { .. }
            )
        {
            return RiskLevel::HighRisk;
        }

        if is_high_risk_ui_control(ctx.element_role.as_deref(), ctx.element_label.as_deref())
            && matches!(action, Action::Click { .. } | Action::PressKey { .. })
        {
            return RiskLevel::HighRisk;
        }

        // Messages to a human (chat/email apps or webmail) ALWAYS require OOB confirmation
        // on Enter/Return (excluding Shift+Enter newline) or Send/Submit click, even when dictated.
        if is_human_messaging_target(ctx) {
            match action {
                Action::PressKey { key, modifiers }
                    if (key.eq_ignore_ascii_case("enter")
                        || key.eq_ignore_ascii_case("return")
                        || key.eq_ignore_ascii_case("numpadenter")
                        || key.eq_ignore_ascii_case("kp_enter"))
                        && !modifiers.iter().any(|m| m.eq_ignore_ascii_case("shift")) =>
                {
                    return RiskLevel::HighRisk;
                }
                Action::TypeText { text } if text.contains('\n') || text.contains('\r') => {
                    return RiskLevel::HighRisk;
                }
                Action::Click { .. }
                    if ctx.element_label.as_deref().is_some_and(|lbl| {
                        let l = lbl.to_ascii_lowercase();
                        l.contains("send")
                            || l.contains("reply")
                            || l.contains("发送")
                            || l.contains("回复")
                    }) =>
                {
                    return RiskLevel::HighRisk;
                }
                _ => {}
            }
        }

        if let Action::PressKey { key, .. } = action {
            if (key.eq_ignore_ascii_case("enter") || key.eq_ignore_ascii_case("return"))
                && is_sensitive_window_title(&ctx.window_title)
            {
                return RiskLevel::HighRisk;
            }
        }

        RiskLevel::LowRisk
    }

    /// Evaluate an action request. Returns `ApprovedAction` for safe actions,
    /// `ConfirmationRequired(token)` for HighRisk when interactive UI is available,
    /// or `Err` on HardBlocked / Partial side-effect / headless HighRisk fail-closed.
    pub fn evaluate(
        &self,
        action: Action,
        ctx: &TargetContext,
        source: TriggerSource,
        now_secs: u64,
    ) -> Result<GateDecision, SafetyError> {
        let risk = self.classify_with_source(&action, ctx, source);

        if risk == RiskLevel::HardBlocked {
            return Err(SafetyError::HardBlocked {
                reason: format!("action '{}' blocked in current context", action.kind_name()),
            });
        }

        // Partial transcripts may NEVER execute side effects.
        if source == TriggerSource::VoicePartial && risk != RiskLevel::ReadOnly {
            return Err(SafetyError::PartialTranscriptSideEffectForbidden);
        }

        match risk {
            RiskLevel::ReadOnly | RiskLevel::LowRisk => {
                Ok(GateDecision::Approved(ApprovedAction {
                    reversibility: action.reversibility(),
                    action,
                    risk,
                    target_pid: ctx.pid,
                    window_id: ctx.window_id,
                    ui_state_hash: ctx.ui_state_hash.clone(),
                }))
            }
            RiskLevel::HighRisk => {
                if !self.has_interactive_ui {
                    return Err(SafetyError::ConfirmationRequiredUnavailable {
                        reason: "no trusted interactive UI channel available (fail-closed)".into(),
                    });
                }
                let expires_at_secs = now_secs.saturating_add(self.ttl_secs);
                let action_digest = self.compute_action_digest(&action, ctx, expires_at_secs);
                let nonce = generate_random_bytes_32();
                let mut token_input = Vec::with_capacity(64);
                token_input.extend_from_slice(&action_digest);
                token_input.extend_from_slice(&nonce);
                let token_id = hex_encode(&hmac_sha256(&self.hmac_key, &token_input));

                let summary = format!(
                    "HighRisk '{}' targeting pid={} window={}",
                    action.kind_name(),
                    ctx.pid,
                    ctx.window_id
                );

                let pending_entry = PendingConfirmation {
                    action,
                    action_digest,
                    target_pid: ctx.pid,
                    window_id: ctx.window_id,
                    ui_state_hash: ctx.ui_state_hash.clone(),
                    expires_at_secs,
                };

                let mut map = self
                    .pending
                    .lock()
                    .map_err(|_| SafetyError::InternalLockPoisoned)?;
                // Prune expired entries before enforcing bounded pending capacity.
                map.retain(|_, v| now_secs < v.expires_at_secs);
                if map.len() >= MAX_PENDING_CONFIRMATIONS {
                    return Err(SafetyError::ConfirmationRequiredUnavailable {
                        reason: "pending confirmation queue at capacity (fail-closed)".into(),
                    });
                }
                map.insert(token_id.clone(), pending_entry);

                Ok(GateDecision::ConfirmationRequired(ConfirmationToken {
                    token_id,
                    expires_at_secs,
                    summary,
                }))
            }
            RiskLevel::HardBlocked => Err(SafetyError::HardBlocked {
                reason: "action hard-blocked by safety policy".into(),
            }),
        }
    }

    /// Atomically consume a `ConfirmationToken`, enforcing:
    /// 1. Trusted Out-of-Band UI channel only (rejects MCP & Voice self-approval)
    /// 2. Single-use atomic removal (anti-replay)
    /// 3. TTL expiry check (`now_secs >= expires_at_secs`, unified with HUD)
    /// 4. Live target PID / window_id / ui_state_hash TOCTOU verification
    /// 5. Re-classification check ensuring action has not become `HardBlocked`
    pub fn approve_with_token(
        &self,
        token_id: &str,
        live_ctx: &TargetContext,
        channel: ApprovalChannel,
        now_secs: u64,
    ) -> Result<ApprovedAction, SafetyError> {
        match channel {
            ApprovalChannel::McpClient => return Err(SafetyError::McpSelfApprovalForbidden),
            ApprovalChannel::VoiceTranscript => return Err(SafetyError::VoiceApprovalForbidden),
            ApprovalChannel::OutOfBandUiClick => {}
        }

        // Atomic single-use take
        let entry = {
            let mut map = self
                .pending
                .lock()
                .map_err(|_| SafetyError::InternalLockPoisoned)?;
            map.remove(token_id)
                .ok_or(SafetyError::InvalidOrUnknownToken)?
        };

        if now_secs >= entry.expires_at_secs {
            return Err(SafetyError::TokenExpired);
        }

        // Re-verify live context to prevent TOCTOU / Clickjacking / focus switch attacks
        if live_ctx.pid != entry.target_pid
            || live_ctx.window_id != entry.window_id
            || live_ctx.ui_state_hash != entry.ui_state_hash
        {
            return Err(SafetyError::ToctouStateChanged {
                expected: format!(
                    "pid={} win={} hash={}",
                    entry.target_pid, entry.window_id, entry.ui_state_hash
                ),
                actual: format!(
                    "pid={} win={} hash={}",
                    live_ctx.pid, live_ctx.window_id, live_ctx.ui_state_hash
                ),
            });
        }

        let live_digest =
            self.compute_action_digest(&entry.action, live_ctx, entry.expires_at_secs);
        if !ct_eq(&live_digest, &entry.action_digest) {
            return Err(SafetyError::InvalidOrUnknownToken);
        }

        // Defense-in-depth: re-verify action is not HardBlocked under live context
        // (e.g., if target element transitioned into a password field).
        if self.classify(&entry.action, live_ctx) == RiskLevel::HardBlocked {
            return Err(SafetyError::HardBlocked {
                reason: format!(
                    "action '{}' became hard-blocked in live context",
                    entry.action.kind_name()
                ),
            });
        }

        Ok(ApprovedAction {
            reversibility: entry.action.reversibility(),
            action: entry.action,
            risk: RiskLevel::HighRisk,
            target_pid: live_ctx.pid,
            window_id: live_ctx.window_id,
            ui_state_hash: live_ctx.ui_state_hash.clone(),
        })
    }

    /// Global Kill Switch helper: immediately invalidate all pending confirmation tokens.
    pub fn revoke_all_pending(&self) -> usize {
        if let Ok(mut map) = self.pending.lock() {
            let count = map.len();
            map.clear();
            count
        } else {
            0
        }
    }

    fn compute_action_digest(
        &self,
        action: &Action,
        ctx: &TargetContext,
        expires_at_secs: u64,
    ) -> [u8; 32] {
        let mut enc = CanonicalEncoder::new();
        enc.push_str(&self.session_id);
        action.encode_canonical(&mut enc);
        enc.push_u64(u64::from(ctx.pid));
        enc.push_u64(ctx.window_id);
        enc.push_str(&ctx.ui_state_hash);
        enc.push_u64(expires_at_secs);
        hmac_sha256(&self.hmac_key, &enc.into_bytes())
    }
}

fn is_allowed_password_field_key(key: &str, modifiers: &[String]) -> bool {
    if !modifiers.is_empty() {
        return false;
    }
    key.eq_ignore_ascii_case("tab")
        || key.eq_ignore_ascii_case("escape")
        || key.eq_ignore_ascii_case("esc")
}

/// Returns true when `ctx` targets a human-to-human messaging or email application/domain
/// (where sending a message must always require explicit OOB Allow/Deny confirmation).
pub fn is_human_messaging_target(ctx: &TargetContext) -> bool {
    const MESSAGING_PROCS: &[&str] = &[
        "slack",
        "discord",
        "teams",
        "ms-teams",
        "wechat",
        "weixin",
        "telegram",
        "whatsapp",
        "messages",
        "imessage",
        "signal",
        "outlook",
        "thunderbird",
        "mail",
        "lark",
        "feishu",
        "dingtalk",
    ];
    const MESSAGING_DOMAINS: &[&str] = &[
        "slack.com",
        "discord.com",
        "web.whatsapp.com",
        "web.telegram.org",
        "mail.google.com",
        "outlook.live.com",
        "outlook.office.com",
        "teams.microsoft.com",
        "messages.google.com",
        "mail.yahoo.com",
        "mail.proton.me",
    ];

    let proc_lower = ctx.process_path.to_ascii_lowercase();
    let file_name = proc_lower.rsplit(['/', '\\']).next().unwrap_or(&proc_lower);
    let stem = file_name.strip_suffix(".exe").unwrap_or(file_name);
    if MESSAGING_PROCS
        .iter()
        .any(|p| stem == *p || stem.starts_with(&format!("{p}-")))
    {
        return true;
    }

    if let Some(raw_domain) = ctx.url_domain.as_deref() {
        let trimmed = raw_domain.trim().to_ascii_lowercase();
        let without_scheme = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .unwrap_or(&trimmed);
        let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
        let host_port = authority.rsplit('@').next().unwrap_or("");
        let host = host_port
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches('.');
        if MESSAGING_DOMAINS
            .iter()
            .any(|d| host == *d || host.ends_with(&format!(".{d}")))
        {
            return true;
        }
    }
    false
}

pub fn is_terminal_process(process_path: &str) -> bool {
    let lower = process_path.to_ascii_lowercase();
    let base = lower.rsplit(['/', '\\']).next().unwrap_or(lower.as_str());
    let stem = base.strip_suffix(".exe").unwrap_or(base);

    const EXACT_OR_INTERPRETER: &[&str] = &[
        "sh", "bash", "zsh", "fish", "dash", "cmd", "wt", "vim", "nvim", "emacs", "tmux", "screen",
        "node", "ruby", "perl", "code", "cursor", "xterm", "mintty", "kitty", "warp",
    ];
    if EXACT_OR_INTERPRETER.contains(&stem) || stem.starts_with("python") {
        return true;
    }

    const SUBSTRING_TERMINALS: &[&str] = &[
        "terminal",
        "iterm",
        "alacritty",
        "wezterm",
        "ghostty",
        "powershell",
        "pwsh",
        "windowsterminal",
        "gnome-terminal",
        "konsole",
    ];
    SUBSTRING_TERMINALS.iter().any(|t| base.contains(t))
}

fn is_sensitive_domain(domain: Option<&str>) -> bool {
    let Some(d) = domain else { return false };
    let lower = d.to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
        "bank",
        "paypal",
        "stripe",
        "checkout",
        "billing",
        "pay.",
        "oauth",
        "login.",
        "accounts.google",
        "mail.google",
        "outlook.live",
    ];
    PATTERNS.iter().any(|p| lower.contains(p))
}

fn is_high_risk_ui_control(role: Option<&str>, label: Option<&str>) -> bool {
    let role_is_clickable = role.is_some_and(|r| {
        let rl = r.to_ascii_lowercase();
        rl.contains("button") || rl.contains("menuitem") || rl.contains("submit")
    });
    if !role_is_clickable {
        return false;
    }
    let Some(lbl) = label else { return false };
    let ll = lbl.to_ascii_lowercase();
    const KEYWORDS: &[&str] = &[
        "delete",
        "remove",
        "erase",
        "pay",
        "checkout",
        "purchase",
        "confirm order",
        "send",
        "transfer",
        "wire",
        "删除",
        "付款",
        "支付",
        "发送",
        "转账",
    ];
    KEYWORDS.iter().any(|kw| ll.contains(kw))
}

fn is_sensitive_window_title(title: &str) -> bool {
    let lower = title.to_ascii_lowercase();
    const KEYWORDS: &[&str] = &[
        "checkout",
        "payment",
        "compose",
        "delete",
        "system settings",
        "sudo",
        "支付",
        "删除",
    ];
    KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn normalize_posix_path(raw: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

fn is_protected_path_token(raw: &str) -> bool {
    let trimmed = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '`');
    if trimmed.is_empty() {
        return false;
    }

    // Handle dd-style `of=/dev/sda` or `--target=/etc`
    let candidate = if let Some((_, rhs)) = trimmed.split_once('=') {
        rhs.trim_matches(|c| c == '"' || c == '\'')
    } else {
        trimmed
    };

    // Windows protected paths (case-insensitive, normalize slashes)
    let win_norm = candidate.replace('/', "\\").to_ascii_lowercase();
    let mut win_collapsed = String::with_capacity(win_norm.len());
    let mut prev_bs = false;
    for ch in win_norm.chars() {
        if ch == '\\' {
            if !prev_bs {
                win_collapsed.push('\\');
            }
            prev_bs = true;
        } else {
            win_collapsed.push(ch);
            prev_bs = false;
        }
    }
    let win_clean = win_collapsed.trim_end_matches('\\');
    if win_clean == "c:"
        || win_clean == "c:\\windows"
        || win_clean.starts_with("c:\\windows\\")
        || win_clean == "c:\\program files"
        || win_clean.starts_with("c:\\program files\\")
    {
        return true;
    }

    // POSIX protected paths (normalize `//`, `.`, `..`, and case-fold)
    if candidate.starts_with('/') {
        let lower = candidate.to_ascii_lowercase();
        let norm = normalize_posix_path(&lower);
        if norm == "/" || norm == "/*" {
            return true;
        }
        const PROTECTED_PREFIXES: &[&str] = &[
            "/etc", "/system", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var", "/boot", "/dev",
            "/proc", "/sys",
        ];
        for prefix in PROTECTED_PREFIXES {
            if norm == *prefix || norm.starts_with(&format!("{prefix}/")) {
                return true;
            }
        }
    }

    false
}

fn is_destructive_verb(stem: &str) -> bool {
    matches!(
        stem,
        "rm" | "rmdir" | "mkfs" | "dd" | "diskutil" | "del" | "erase" | "rd" | "format"
    ) || stem.starts_with("mkfs.")
}

fn is_shell_wrapper(stem: &str) -> bool {
    matches!(
        stem,
        "sh" | "bash" | "zsh" | "dash" | "fish" | "cmd" | "powershell" | "pwsh"
    )
}

fn shell_payload_is_destructive(payload: &str) -> bool {
    for subcmd in payload.split([';', '&', '|', '\n']) {
        let tokens: Vec<&str> = subcmd.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        let mut saw_destructive = false;
        for tok in tokens {
            let clean = tok
                .trim_matches(|c| c == '"' || c == '\'' || c == '`')
                .to_ascii_lowercase();
            let base = clean.rsplit(['/', '\\']).next().unwrap_or(clean.as_str());
            let stem = base.strip_suffix(".exe").unwrap_or(base);
            if is_destructive_verb(stem) {
                saw_destructive = true;
            } else if saw_destructive && is_protected_path_token(tok) {
                return true;
            }
        }
    }
    false
}

fn is_destructive_protected_command(program: &str, args: &[String]) -> bool {
    let lower = program.to_ascii_lowercase();
    let base = lower.rsplit(['/', '\\']).next().unwrap_or("");
    let stem = base.strip_suffix(".exe").unwrap_or(base);

    if is_destructive_verb(stem) {
        return args.iter().any(|arg| is_protected_path_token(arg));
    }

    if is_shell_wrapper(stem) {
        return args.iter().any(|arg| shell_payload_is_destructive(arg));
    }

    false
}
