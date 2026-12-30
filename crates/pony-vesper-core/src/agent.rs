//! Executor-agnostic AgentEngine with explicit `ExecutionOutcome`, fail-closed PrivacyShield
//! check before LLM/CostGuard, RAII `InputGuard` around OS execution, lock-free snapshot
//! composition, and guaranteed error-state recovery.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use pony_vesper_platform::{
    ExecutionReceipt, InputGuard, ObservedInputEvent, PlatformDriver, PlatformError, UiTreeSnapshot,
};
use pony_vesper_safety::{
    is_terminal_process, Action, ApprovalChannel, ConfirmationToken, GateDecision, PrivacyShield,
    SafetyError, SafetyGate, TriggerSource,
};

use crate::cost::{CostError, CostGuard, CostSnapshot};
use crate::llm::{
    build_multimodal_plan_request, is_transient_transport_error, is_zdr_allowed_endpoint,
    strip_url_query_and_fragment, GuideAnnotation, LlmError, LlmTransport, ProviderConfig,
    ReasoningEffort, StepHistoryEntry,
};
use crate::router::{FastPathCommand, FastPathPreview, FastPathRouter, UndoError, UndoStack};
use crate::state_machine::{transition, AgentEvent, AgentState, TransitionError};
use crate::vision::{
    encode_screenshot_for_llm, screen_changed, ResolutionMode, DEFAULT_SCREEN_CHANGE_THRESHOLD,
};

pub const DEFAULT_MAX_MULTISTEP_TURNS: u8 = 12;
/// Progress-gated upper bound for long multi-step tasks (pauses to ask user to continue once reached).
pub const MAX_MULTISTEP_TURNS: u8 = 200;
/// Hard cap on utterance-only remembered facts stored in memory.
pub const MAX_META_NOTES: usize = 32;
/// Maximum automatic retries on transient LLM transport errors within a single planning step.
pub const MAX_TRANSIENT_LLM_RETRIES: u8 = 1;
/// Maximum consecutive recoverable single-step errors (malformed step or non-security execution failure)
/// before aborting or pausing the multi-step loop.
pub const MAX_CONSECUTIVE_STEP_ERRORS: u8 = 2;

/// Detects an unsaved-work confirmation prompt ("leave without saving", "unsaved changes", etc.)
/// in the active window title or accessibility tree so the agent pauses and asks the user
/// (`leave` or `stay`) instead of autonomously dismissing unsaved changes.
pub fn detect_unsaved_work_dialog(ui_tree: &UiTreeSnapshot, window_title: &str) -> Option<String> {
    const PATTERNS: &[&str] = &[
        "unsaved changes",
        "leave without saving",
        "don't save",
        "do not save",
        "discard changes",
        "save changes before",
        "changes you made may not be saved",
        "leave site?",
        "未保存的更改",
        "不保存",
        "放弃更改",
        "离开此网站",
    ];
    let title_lower = window_title.to_ascii_lowercase();
    for pat in PATTERNS {
        if title_lower.contains(pat) {
            return Some(format!("dialog title matched '{pat}'"));
        }
    }
    for node in &ui_tree.nodes {
        let lbl = node.label.to_ascii_lowercase();
        for pat in PATTERNS {
            if lbl.contains(pat) {
                return Some(format!("UI element matched '{pat}'"));
            }
        }
    }
    None
}

/// When targeting a terminal process, splits any `TypeText` ending with `\n`/`\r\n` into a
/// separate `TypeText` (without trailing newline) followed by `PressKey("Enter")` so text is
/// guaranteed to land in the terminal before Enter submits it.
pub fn split_terminal_type_and_enter(actions: Vec<Action>, is_terminal: bool) -> Vec<Action> {
    if !is_terminal {
        return actions;
    }
    let mut out = Vec::with_capacity(actions.len());
    for act in actions {
        if let Action::TypeText { text } = act {
            let trimmed = text.trim_end_matches(['\r', '\n']);
            let had_newline = trimmed.len() < text.len();
            if had_newline && !trimmed.is_empty() {
                out.push(Action::TypeText {
                    text: trimmed.to_string(),
                });
                out.push(Action::PressKey {
                    key: "Enter".to_string(),
                    modifiers: Vec::new(),
                });
            } else {
                out.push(Action::TypeText { text });
            }
        } else {
            out.push(act);
        }
    }
    out
}

/// Maximum characters per `TypeText` chunk when targeting Windows legacy console hosts
/// (`conhost.exe`, `cmd.exe`, `powershell.exe`) to prevent dropped characters.
pub const LEGACY_CONSOLE_CHUNK_CHARS: usize = 32;

/// Returns `true` when `process_path` refers to a Windows legacy console host
/// (`conhost.exe`, `cmd.exe`, or `powershell.exe`) that can drop rapid long `SendInput` bursts.
pub fn is_windows_legacy_console_process(process_path: &str) -> bool {
    let base = process_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(process_path)
        .trim()
        .to_ascii_lowercase();
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    matches!(stem, "conhost" | "cmd" | "powershell")
}

/// Splits long `TypeText` actions into bounded UTF-8-safe chunks when targeting Windows legacy
/// consoles so every chunk is individually gated and paced without dropping characters.
pub fn harden_legacy_console_long_text(
    actions: Vec<Action>,
    is_legacy_console: bool,
) -> Vec<Action> {
    if !is_legacy_console {
        return actions;
    }
    let mut out = Vec::with_capacity(actions.len());
    for act in actions {
        match act {
            Action::TypeText { text } => {
                if text.chars().count() <= LEGACY_CONSOLE_CHUNK_CHARS {
                    out.push(Action::TypeText { text });
                } else {
                    let mut chunk = String::new();
                    let mut count = 0usize;
                    for ch in text.chars() {
                        chunk.push(ch);
                        count += 1;
                        if count == LEGACY_CONSOLE_CHUNK_CHARS {
                            out.push(Action::TypeText {
                                text: std::mem::take(&mut chunk),
                            });
                            count = 0;
                        }
                    }
                    if !chunk.is_empty() {
                        out.push(Action::TypeText { text: chunk });
                    }
                }
            }
            other => out.push(other),
        }
    }
    out
}

/// Segment order expected by an HTML/web form date input field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DateInputOrder {
    MonthDayYear,
    DayMonthYear,
    YearMonthDay,
}

/// Detected web form date input placeholder specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DateFieldSpec {
    pub order: DateInputOrder,
    pub placeholder: String,
}

fn match_date_placeholder(label_lower: &str) -> Option<(DateInputOrder, &'static str)> {
    const PATTERNS: &[(&str, DateInputOrder)] = &[
        ("mm/dd/yyyy", DateInputOrder::MonthDayYear),
        ("mm-dd-yyyy", DateInputOrder::MonthDayYear),
        ("dd/mm/yyyy", DateInputOrder::DayMonthYear),
        ("dd-mm-yyyy", DateInputOrder::DayMonthYear),
        ("yyyy-mm-dd", DateInputOrder::YearMonthDay),
        ("yyyy/mm/dd", DateInputOrder::YearMonthDay),
    ];
    for &(pat, order) in PATTERNS {
        if label_lower.contains(pat) {
            return Some((order, pat));
        }
    }
    None
}

/// Detects an active non-password web form date field placeholder in `ui_tree`.
/// Respects the currently focused element (`context.is_password_field` / `context.element_label`)
/// when available so non-date fields on a page containing a date input are never rewritten.
pub fn detect_date_field_spec(ui_tree: &UiTreeSnapshot) -> Option<DateFieldSpec> {
    if ui_tree.context.is_password_field {
        return None;
    }
    if let Some(focused_label) = ui_tree.context.element_label.as_deref() {
        let lbl_lower = focused_label.to_ascii_lowercase();
        return match_date_placeholder(&lbl_lower).map(|(order, pat)| DateFieldSpec {
            order,
            placeholder: pat.to_string(),
        });
    }
    for node in &ui_tree.nodes {
        if node.is_password_field {
            continue;
        }
        let lbl_lower = node.label.to_ascii_lowercase();
        if let Some((order, pat)) = match_date_placeholder(&lbl_lower) {
            return Some(DateFieldSpec {
                order,
                placeholder: pat.to_string(),
            });
        }
    }
    None
}

fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn validate_ymd(year: u16, month: u8, day: u8) -> Option<(u16, u8, u8)> {
    if !(1900..=2100).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return None;
    }
    Some((year, month, day))
}

/// Parses an ISO (`YYYY-MM-DD` / `YYYY/MM/DD`) or spec-ordered delimited date string into three
/// zero-padded numeric segments matching `spec.order`, validating calendar bounds (including leap years).
pub fn normalize_date_segments_for_spec(text: &str, spec: &DateFieldSpec) -> Option<[String; 3]> {
    let trimmed = text.trim();
    let sep = if trimmed.contains('-') && !trimmed.contains('/') {
        '-'
    } else if trimmed.contains('/') && !trimmed.contains('-') {
        '/'
    } else {
        return None;
    };
    let parts: Vec<&str> = trimmed.split(sep).collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let (year, month, day) = if parts[0].len() == 4 && parts[1].len() <= 2 && parts[2].len() <= 2 {
        let y: u16 = parts[0].parse().ok()?;
        let m: u8 = parts[1].parse().ok()?;
        let d: u8 = parts[2].parse().ok()?;
        validate_ymd(y, m, d)?
    } else if parts[2].len() == 4 && parts[0].len() <= 2 && parts[1].len() <= 2 {
        let a: u8 = parts[0].parse().ok()?;
        let b: u8 = parts[1].parse().ok()?;
        let y: u16 = parts[2].parse().ok()?;
        match spec.order {
            DateInputOrder::MonthDayYear => validate_ymd(y, a, b)?,
            DateInputOrder::DayMonthYear => validate_ymd(y, b, a)?,
            DateInputOrder::YearMonthDay => return None,
        }
    } else {
        return None;
    };

    let y_s = format!("{year:04}");
    let m_s = format!("{month:02}");
    let d_s = format!("{day:02}");
    Some(match spec.order {
        DateInputOrder::MonthDayYear => [m_s, d_s, y_s],
        DateInputOrder::DayMonthYear => [d_s, m_s, y_s],
        DateInputOrder::YearMonthDay => [y_s, m_s, d_s],
    })
}

/// Expands date-formatted `TypeText` actions into three zero-padded numeric segment `TypeText`
/// actions when an active web form date field placeholder is detected.
pub fn expand_segmented_date_type_actions(
    actions: Vec<Action>,
    date_spec: Option<&DateFieldSpec>,
) -> Vec<Action> {
    let Some(spec) = date_spec else {
        return actions;
    };
    let mut out = Vec::with_capacity(actions.len());
    for act in actions {
        match act {
            Action::TypeText { text } => {
                if let Some(segments) = normalize_date_segments_for_spec(&text, spec) {
                    for seg in segments {
                        out.push(Action::TypeText { text: seg });
                    }
                } else {
                    out.push(Action::TypeText { text });
                }
            }
            other => out.push(other),
        }
    }
    out
}

/// Verifies after typing that the date field placeholder (`mm/dd/yyyy`, etc.) has been replaced
/// and all three expected numeric segments are present in a non-password accessibility node.
pub fn verify_date_field_placeholder_replaced(
    ui_tree: &UiTreeSnapshot,
    expected_segments: &[String; 3],
) -> bool {
    let mut found_expected = false;
    for node in &ui_tree.nodes {
        if node.is_password_field {
            continue;
        }
        let lbl_lower = node.label.to_ascii_lowercase();
        if match_date_placeholder(&lbl_lower).is_some() {
            return false;
        }
        if expected_segments
            .iter()
            .all(|seg| node.label.contains(seg.as_str()))
        {
            found_expected = true;
        }
    }
    found_expected
}

/// Live progress events emitted during multi-step Observe -> Plan -> Act -> Verify execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentProgressEvent {
    StepStarted {
        step: usize,
        max_steps: usize,
        window_title: String,
    },
    VisionCaptured {
        step: usize,
        width: u32,
        height: u32,
        png_bytes: usize,
        screen_changed: bool,
    },
    PlanReceived {
        step: usize,
        reply: String,
        action_count: usize,
        annotation_count: usize,
        done: bool,
    },
    ActionExecuted {
        step: usize,
        action_kind: &'static str,
    },
    AnnotationsUpdated(Vec<GuideAnnotation>),
    Retrying {
        step: usize,
        reason: String,
    },
    ThinkingHarder {
        step: usize,
        effort: ReasoningEffort,
        reason: String,
    },
    Paused {
        reason: String,
        step: usize,
    },
    NeedsConfirmation(ConfirmationToken),
    Completed {
        reply: String,
        steps_executed: usize,
    },
    Failed {
        reason: String,
    },
}

/// Resumable multi-step task state saved when human moves mouse or pauses execution.
#[derive(Debug, Clone)]
pub struct PausedGoal {
    pub goal: String,
    pub source: TriggerSource,
    pub step_history: Vec<StepHistoryEntry>,
    pub remaining_steps: u8,
    pub last_dhash: Option<u64>,
    pub estimated_cost_per_step: u64,
    pub reason: String,
}

/// Explicit, mutually-exclusive outcome of `evaluate_and_execute` (no empty-token sentinel).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionOutcome {
    Executed {
        receipt: ExecutionReceipt,
        undo_recorded: bool,
    },
    NeedsConfirmation(ConfirmationToken),
}

/// Read-only snapshot consumed by `pony-vesper-ui` (prevents UI/Core lock contention).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HudSnapshot {
    pub state: AgentState,
    pub partial_preview: Option<FastPathPreview>,
    pub pending_confirmation: Option<ConfirmationToken>,
    pub last_reply: String,
    pub cost: CostSnapshot,
    pub undo_depth: usize,
}

#[derive(Debug)]
pub enum CoreError {
    Safety(SafetyError),
    Platform(PlatformError),
    Llm(LlmError),
    Cost(CostError),
    Transition(TransitionError),
    Undo(UndoError),
    InterruptedDuringPlanning,
    EngineBusy,
    LockPoisoned,
}

impl std::fmt::Display for CoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Safety(e) => write!(f, "safety error: {e}"),
            Self::Platform(e) => write!(f, "platform error: {e}"),
            Self::Llm(e) => write!(f, "llm error: {e}"),
            Self::Cost(e) => write!(f, "cost guard error: {e}"),
            Self::Transition(e) => write!(f, "state transition error: {e}"),
            Self::Undo(e) => write!(f, "undo error: {e}"),
            Self::InterruptedDuringPlanning => write!(f, "interrupted during planning"),
            Self::EngineBusy => write!(f, "agent engine is already executing a multi-step goal"),
            Self::LockPoisoned => write!(f, "internal engine lock poisoned"),
        }
    }
}

impl std::error::Error for CoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Safety(e) => Some(e),
            Self::Platform(e) => Some(e),
            Self::Llm(e) => Some(e),
            Self::Cost(e) => Some(e),
            Self::Transition(e) => Some(e),
            Self::Undo(e) => Some(e),
            Self::InterruptedDuringPlanning | Self::EngineBusy | Self::LockPoisoned => None,
        }
    }
}

impl From<SafetyError> for CoreError {
    fn from(e: SafetyError) -> Self {
        Self::Safety(e)
    }
}
impl From<PlatformError> for CoreError {
    fn from(e: PlatformError) -> Self {
        Self::Platform(e)
    }
}
impl From<LlmError> for CoreError {
    fn from(e: LlmError) -> Self {
        Self::Llm(e)
    }
}
impl From<CostError> for CoreError {
    fn from(e: CostError) -> Self {
        Self::Cost(e)
    }
}
impl From<TransitionError> for CoreError {
    fn from(e: TransitionError) -> Self {
        Self::Transition(e)
    }
}
impl From<UndoError> for CoreError {
    fn from(e: UndoError) -> Self {
        Self::Undo(e)
    }
}

struct EngineInner {
    state: AgentState,
    partial_preview: Option<FastPathPreview>,
    pending_confirmation: Option<ConfirmationToken>,
    last_reply: String,
    active_annotations: Vec<GuideAnnotation>,
    paused_goal: Option<PausedGoal>,
    steering_queue: Vec<String>,
    early_started_app: Option<String>,
    pause_reason: Option<String>,
    undo: UndoStack,
    router: FastPathRouter,
    reasoning_effort: ReasoningEffort,
    personal_memory: crate::memory::PersonalMemoryStore,
    skills: crate::skills::SkillStore,
    llm_retry_delay_ms: u64,
}

pub struct AgentEngine {
    gate: Arc<SafetyGate>,
    privacy: Arc<PrivacyShield>,
    platform: Arc<dyn PlatformDriver>,
    cost: Arc<CostGuard>,
    llm_cfg: Arc<Mutex<ProviderConfig>>,
    llm_transport: Arc<dyn LlmTransport>,
    active_run: AtomicBool,
    pause_requested: AtomicBool,
    watch_eye: crate::watch::WatchEye,
    inner: Mutex<EngineInner>,
}

struct ActiveRunGuard<'a>(&'a AtomicBool);
impl Drop for ActiveRunGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl AgentEngine {
    pub fn new(
        gate: Arc<SafetyGate>,
        privacy: Arc<PrivacyShield>,
        platform: Arc<dyn PlatformDriver>,
        cost: Arc<CostGuard>,
        llm_cfg: ProviderConfig,
        llm_transport: Arc<dyn LlmTransport>,
    ) -> Self {
        Self::new_with_shared_config(
            gate,
            privacy,
            platform,
            cost,
            Arc::new(Mutex::new(llm_cfg)),
            llm_transport,
        )
    }

    pub fn new_with_shared_config(
        gate: Arc<SafetyGate>,
        privacy: Arc<PrivacyShield>,
        platform: Arc<dyn PlatformDriver>,
        cost: Arc<CostGuard>,
        llm_cfg: Arc<Mutex<ProviderConfig>>,
        llm_transport: Arc<dyn LlmTransport>,
    ) -> Self {
        Self {
            gate,
            privacy,
            platform,
            cost,
            llm_cfg,
            llm_transport,
            active_run: AtomicBool::new(false),
            pause_requested: AtomicBool::new(false),
            watch_eye: crate::watch::WatchEye::new(),
            inner: Mutex::new(EngineInner {
                state: AgentState::Idle,
                partial_preview: None,
                pending_confirmation: None,
                last_reply: String::new(),
                active_annotations: Vec::new(),
                paused_goal: None,
                steering_queue: Vec::new(),
                early_started_app: None,
                pause_reason: None,
                undo: UndoStack::new(),
                router: FastPathRouter::new(),
                reasoning_effort: ReasoningEffort::Normal,
                personal_memory: crate::memory::PersonalMemoryStore::new(),
                skills: crate::skills::SkillStore::new(),
                llm_retry_delay_ms: 0,
            }),
        }
    }

    pub fn safety_gate(&self) -> &Arc<SafetyGate> {
        &self.gate
    }

    pub fn privacy_shield(&self) -> &Arc<PrivacyShield> {
        &self.privacy
    }

    pub fn shared_provider_config(&self) -> Arc<Mutex<ProviderConfig>> {
        Arc::clone(&self.llm_cfg)
    }

    pub fn provider_config(&self) -> Result<ProviderConfig, CoreError> {
        self.llm_cfg
            .lock()
            .map(|g| g.clone())
            .map_err(|_| CoreError::LockPoisoned)
    }

    /// Updates runtime LLM provider settings while re-enforcing ZDR endpoint validation.
    pub fn update_provider_config(&self, cfg: ProviderConfig) -> Result<(), CoreError> {
        if cfg.zero_data_retention && !is_zdr_allowed_endpoint(&cfg.endpoint_url) {
            return Err(CoreError::Llm(LlmError::ZdrEndpointRejected {
                endpoint: strip_url_query_and_fragment(&cfg.endpoint_url),
            }));
        }
        let mut guard = self.llm_cfg.lock().map_err(|_| CoreError::LockPoisoned)?;
        *guard = cfg;
        Ok(())
    }

    pub fn daily_limit_micros(&self) -> u64 {
        self.cost.daily_limit_micros()
    }

    pub fn update_daily_budget(&self, daily_limit_micros: u64) {
        self.cost.set_daily_limit_micros(daily_limit_micros);
    }

    /// Encapsulated read-only UI tree fetch enforced through `PrivacyShield`.
    pub fn read_ui_tree(&self) -> Result<UiTreeSnapshot, CoreError> {
        self.platform
            .read_ui_tree(&self.privacy)
            .map_err(CoreError::Platform)
    }

    pub fn handle_partial_transcript(
        &self,
        partial: &str,
    ) -> Result<Option<FastPathPreview>, CoreError> {
        let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
        let preview = inner.router.preview_partial(partial);
        inner.partial_preview = preview.clone();
        Ok(preview)
    }

    fn transition_on_plan_failure(&self, reason: String) {
        if let Ok(mut inner) = self.inner.lock() {
            if matches!(inner.state, AgentState::Planning { .. }) {
                if let Ok(next) = transition(&inner.state, AgentEvent::PlanFailed { reason }) {
                    inner.state = next;
                }
            }
        }
    }

    fn transition_on_execution_error(&self, err: &PlatformError) {
        let event = if matches!(err, PlatformError::InterruptedStaleGeneration { .. }) {
            AgentEvent::GlobalKillSwitch
        } else {
            AgentEvent::ExecutionFailed {
                reason: self.privacy.redact_text(&err.to_string()),
            }
        };
        if let Ok(mut inner) = self.inner.lock() {
            inner.paused_goal = None;
            inner.pause_reason = None;
            if let Ok(next) = transition(&inner.state, event) {
                inner.state = next;
            }
        }
    }

    /// Execute a finalized user command (fast-path local or LLM planning loop).
    /// Fail-closed: if `read_ui_tree` is blocked by PrivacyShield, aborts BEFORE
    /// reserving budget or contacting any LLM provider.
    pub fn handle_final_command(
        &self,
        command_text: &str,
        source: TriggerSource,
        now_utc_secs: u64,
        estimated_max_cost_micros: u64,
    ) -> Result<HudSnapshot, CoreError> {
        let fast_cmds = {
            let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
            inner.partial_preview = None;
            inner.router.resolve_final(command_text)
        };

        if let Some(cmds) = fast_cmds {
            for cmd in cmds {
                match cmd {
                    FastPathCommand::Stop => {
                        self.global_kill_switch();
                        return self.snapshot(now_utc_secs);
                    }
                    FastPathCommand::Sleep => {
                        let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                        inner.state = transition(&inner.state, AgentEvent::ResetToIdle)?;
                        return self.snapshot(now_utc_secs);
                    }
                    FastPathCommand::UndoLast => {
                        let entry = {
                            let mut inner =
                                self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                            inner.undo.pop()?
                        };
                        if matches!(
                            self.evaluate_and_execute(entry.inverse_action, source, now_utc_secs)?,
                            ExecutionOutcome::NeedsConfirmation(_)
                        ) {
                            return self.snapshot(now_utc_secs);
                        }
                    }
                    FastPathCommand::Action(act) => {
                        if matches!(
                            self.evaluate_and_execute(act, source, now_utc_secs)?,
                            ExecutionOutcome::NeedsConfirmation(_)
                        ) {
                            return self.snapshot(now_utc_secs);
                        }
                    }
                }
            }
            return self.snapshot(now_utc_secs);
        }

        self.run_multistep_goal(
            command_text,
            source,
            now_utc_secs,
            1,
            estimated_max_cost_micros,
            |_| {},
        )
    }

    /// Returns the currently active screen guide annotations emitted by the model.
    pub fn active_annotations(&self) -> Vec<GuideAnnotation> {
        self.inner
            .lock()
            .map(|g| g.active_annotations.clone())
            .unwrap_or_default()
    }

    /// Returns the configured baseline reasoning effort tier.
    pub fn reasoning_effort(&self) -> ReasoningEffort {
        self.inner
            .lock()
            .map(|i| i.reasoning_effort)
            .unwrap_or(ReasoningEffort::Normal)
    }

    /// Updates the baseline reasoning effort tier (`Low` / `Normal` / `High`).
    pub fn set_reasoning_effort(&self, effort: ReasoningEffort) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.reasoning_effort = effort;
        }
    }

    /// Stores an explicit user-spoken fact (redacted via `PrivacyShield`, utterance-only).
    pub fn remember_meta_note(&self, raw_fact: &str) -> bool {
        self.remember_utterance_at(raw_fact, 0).is_ok()
    }

    /// Stores an explicit user-spoken fact with timestamp into opt-in `PersonalMemoryStore`.
    pub fn remember_utterance_at(
        &self,
        raw_fact: &str,
        now_utc_secs: u64,
    ) -> Result<crate::memory::MemoryEntry, &'static str> {
        let mut inner = self.inner.lock().map_err(|_| "engine lock poisoned")?;
        inner
            .personal_memory
            .remember_utterance(raw_fact, now_utc_secs, &self.privacy)
    }

    /// Removes remembered facts matching `query` (case-insensitive substring), returning count removed.
    pub fn forget_meta_note(&self, query: &str) -> usize {
        self.inner
            .lock()
            .map(|mut i| i.personal_memory.forget_matching(query))
            .unwrap_or(0)
    }

    pub fn meta_notes(&self) -> Vec<String> {
        self.inner
            .lock()
            .map(|i| {
                i.personal_memory
                    .entries()
                    .into_iter()
                    .map(|e| e.text_redacted)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn set_personal_memory_enabled(&self, enabled: bool) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.personal_memory.set_enabled(enabled);
        }
    }

    pub fn is_personal_memory_enabled(&self) -> bool {
        self.inner
            .lock()
            .map(|i| i.personal_memory.is_enabled())
            .unwrap_or(false)
    }

    pub fn personal_memory_entries(&self) -> Vec<crate::memory::MemoryEntry> {
        self.inner
            .lock()
            .map(|i| i.personal_memory.entries())
            .unwrap_or_default()
    }

    pub fn delete_personal_memory(&self, id: u64) -> bool {
        self.inner
            .lock()
            .map(|mut i| i.personal_memory.delete_by_id(id))
            .unwrap_or(false)
    }

    pub fn undo_personal_memory(&self) -> bool {
        self.inner
            .lock()
            .map(|mut i| i.personal_memory.undo_last())
            .unwrap_or(false)
    }

    pub fn clear_personal_memory(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.personal_memory.clear_all();
        }
    }

    pub fn cost_history_summary(
        &self,
        now_utc_secs: u64,
    ) -> Result<crate::cost::CostHistorySummary, CoreError> {
        self.cost
            .history_summary(now_utc_secs)
            .map_err(CoreError::Cost)
    }

    pub fn save_last_as_skill(
        &self,
        raw_name: &str,
        now_utc_secs: u64,
    ) -> Result<crate::skills::SavedSkill, &'static str> {
        let mut inner = self.inner.lock().map_err(|_| "engine lock poisoned")?;
        inner
            .skills
            .save_last_as_skill(raw_name, now_utc_secs, &self.privacy)
    }

    pub fn delete_skill(&self, raw_name: &str) -> bool {
        self.inner
            .lock()
            .map(|mut i| i.skills.delete_skill(raw_name))
            .unwrap_or(false)
    }

    pub fn saved_skills(&self) -> Vec<crate::skills::SavedSkill> {
        self.inner
            .lock()
            .map(|i| i.skills.list_skills())
            .unwrap_or_default()
    }

    pub fn pending_skill_suggestion(&self) -> Option<crate::skills::SkillSuggestion> {
        self.inner
            .lock()
            .ok()
            .and_then(|i| i.skills.pending_suggestion().cloned())
    }

    pub fn accept_skill_suggestion(
        &self,
        custom_name: Option<&str>,
        now_utc_secs: u64,
    ) -> Result<crate::skills::SavedSkill, &'static str> {
        let mut inner = self.inner.lock().map_err(|_| "engine lock poisoned")?;
        inner
            .skills
            .accept_pending_suggestion(custom_name, now_utc_secs, &self.privacy)
    }

    pub fn dismiss_skill_suggestion(&self) -> bool {
        self.inner
            .lock()
            .map(|mut i| i.skills.dismiss_pending_suggestion())
            .unwrap_or(false)
    }

    /// Configures the delay (in milliseconds) before retrying a transient LLM transport failure.
    /// Clamped to `0..=5_000` ms; retry sleeps are chunked so kill-switch/pause remain responsive.
    pub fn set_llm_retry_delay_ms(&self, delay_ms: u64) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.llm_retry_delay_ms = delay_ms.min(5_000);
        }
    }

    /// Clears all active screen guide annotations.
    pub fn clear_annotations(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.active_annotations.clear();
        }
    }

    /// Returns true if a multi-step goal is currently paused and resumable.
    pub fn has_paused_goal(&self) -> bool {
        self.inner
            .lock()
            .map(|g| g.paused_goal.is_some())
            .unwrap_or(false)
    }

    /// Returns true if a multi-step goal is currently executing on this engine.
    pub fn platform_driver(&self) -> Arc<dyn PlatformDriver> {
        Arc::clone(&self.platform)
    }

    pub fn is_running_goal(&self) -> bool {
        self.active_run.load(Ordering::Acquire)
    }

    pub fn is_interrupted(&self) -> bool {
        self.inner
            .lock()
            .map(|g| matches!(g.state, AgentState::Interrupted))
            .unwrap_or(false)
    }

    /// Loads `$0` local voice macros from a `shortcuts.md` string into the fast-path router.
    pub fn load_shortcuts_markdown(&self, markdown: &str) -> Result<usize, CoreError> {
        let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
        Ok(inner.router.load_shortcuts_markdown(markdown))
    }

    /// Starts a `$0` local `WatchEye` monitor with fail-closed `PrivacyShield` gating.
    pub fn start_watch(
        &self,
        label: impl Into<String>,
        condition: crate::watch::WatchCondition,
        now_utc_secs: u64,
        ttl_secs: u64,
    ) {
        let safe_label = self.privacy.redact_text(&label.into());
        self.watch_eye
            .start(safe_label, condition, now_utc_secs, ttl_secs);
    }

    /// Cancels any active `WatchEye` monitor.
    pub fn cancel_watch(&self) {
        self.watch_eye.cancel();
    }

    /// Returns `true` if a `WatchEye` monitor is currently active.
    pub fn is_watching(&self) -> bool {
        self.watch_eye.is_active()
    }

    pub fn watch_status(&self, now_utc_secs: u64) -> Option<crate::watch::WatchStatusSnapshot> {
        self.watch_eye.status_snapshot(&self.privacy, now_utc_secs)
    }

    /// Polls `WatchEye` once (rate-limited + fail-closed on sensitive windows).
    pub fn poll_watch(&self, now_utc_secs: u64) -> crate::watch::WatchPollOutcome {
        self.watch_eye
            .poll_once(self.platform.as_ref(), self.privacy.as_ref(), now_utc_secs)
    }

    /// Checks whether `command_text` is an urgent stop/cancel fast-path command.
    pub fn is_urgent_stop_command(&self, command_text: &str) -> bool {
        self.inner
            .lock()
            .ok()
            .and_then(|inner| inner.router.resolve_final(command_text))
            .map(|cmds| cmds.iter().any(|c| matches!(c, FastPathCommand::Stop)))
            .unwrap_or(false)
    }

    /// Queues a mid-task steering instruction that the running multi-step loop will pick up
    /// on its next turn without interrupting or restarting from scratch.
    /// Sanitizes control characters and redacts secrets.
    pub fn steer_active_goal(&self, instruction: &str) {
        let cleaned: String = instruction
            .trim()
            .chars()
            .filter(|c| !c.is_control() || *c == ' ')
            .collect();
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            return;
        }
        if let Ok(mut inner) = self.inner.lock() {
            if inner.steering_queue.len() < 8 {
                inner.steering_queue.push(self.privacy.redact_text(trimmed));
            }
        }
    }

    /// Requests a soft pause of the currently active multi-step goal (e.g. human mouse takeover).
    /// Bumps the platform generation so in-flight planning/actions stop cleanly and save a
    /// resumable `PausedGoal` without losing progress.
    pub fn pause_active_goal(&self, reason: &str) {
        let safe_reason = self.privacy.redact_text(reason);
        self.pause_requested.store(true, Ordering::SeqCst);
        if let Ok(mut inner) = self.inner.lock() {
            inner.pause_reason = Some(safe_reason.clone());
            if let Some(ref mut paused) = inner.paused_goal {
                paused.reason = safe_reason;
            }
        }
        let _ = self
            .platform
            .handle_observed_input(ObservedInputEvent::MouseMoved {
                x: 64,
                y: 0,
                tag: None,
            });
    }

    /// Resumes a previously paused multi-step goal from its saved step history.
    pub fn resume_paused_goal<F>(
        &self,
        now_utc_secs: u64,
        on_progress: F,
    ) -> Result<HudSnapshot, CoreError>
    where
        F: FnMut(AgentProgressEvent),
    {
        if self
            .active_run
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(CoreError::EngineBusy);
        }
        let _run_guard = ActiveRunGuard(&self.active_run);
        self.pause_requested.store(false, Ordering::SeqCst);

        let paused = {
            let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
            let Some(p) = inner.paused_goal.take() else {
                return Err(CoreError::Transition(TransitionError::IllegalTransition {
                    state: format!("{:?}", inner.state),
                    event: "Resume(no paused goal)".into(),
                }));
            };
            if matches!(inner.state, AgentState::Paused) {
                inner.state = transition(&inner.state, AgentEvent::Resume)?;
            }
            p
        };
        self.run_multistep_loop(
            paused.goal,
            paused.source,
            now_utc_secs,
            paused.remaining_steps.max(1),
            paused.estimated_cost_per_step,
            paused.step_history,
            paused.last_dhash,
            on_progress,
        )
    }

    /// Read-only speculative Early Start preview for partial voice transcripts:
    /// detects an allowlisted safe app name (e.g. `"open notepad and ..."`) and records it
    /// as a read-only preview without executing any side effects (`VoicePartial` invariant).
    pub fn prepare_early_start_partial(&self, partial: &str) -> Option<String> {
        const ALLOWLISTED_APPS: &[&str] = &[
            "notepad",
            "calculator",
            "calc",
            "chrome",
            "edge",
            "firefox",
            "browser",
            "explorer",
            "settings",
            "code",
            "vscode",
            "spotify",
            "slack",
            "teams",
        ];
        let lower = partial.trim().to_ascii_lowercase();
        let rest = lower
            .strip_prefix("open ")
            .or_else(|| lower.strip_prefix("launch "))?;
        let sep_idx = rest
            .find(" and ")
            .or_else(|| rest.find(" then "))
            .or_else(|| rest.find(','))?;
        let app_name = rest[..sep_idx].trim();
        if !ALLOWLISTED_APPS.contains(&app_name) {
            return None;
        }
        let mut inner = self.inner.lock().ok()?;
        if inner.early_started_app.as_deref() == Some(app_name) {
            return None;
        }
        inner.early_started_app = Some(app_name.to_string());
        Some(app_name.to_string())
    }

    /// Executes a full multimodal Observe -> Plan -> Act -> Verify loop (up to `max_steps` turns).
    ///
    /// Security & concurrency guarantees:
    /// - Fail-closed `PrivacyShield` check on both active window AND active browser domain
    ///   BEFORE capturing screenshot, reserving budget, or calling any LLM provider.
    /// - Releases `self.inner` lock before every screenshot capture and HTTP LLM call so
    ///   UI rendering, pause/interrupt, and mid-task steering never block.
    /// - Every proposed action in a batch passes through `SafetyGate::evaluate` and `InputGuard`.
    pub fn run_multistep_goal<F>(
        &self,
        command_text: &str,
        source: TriggerSource,
        now_utc_secs: u64,
        max_steps: u8,
        estimated_max_cost_micros: u64,
        mut on_progress: F,
    ) -> Result<HudSnapshot, CoreError>
    where
        F: FnMut(AgentProgressEvent),
    {
        let fast_cmds = {
            let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
            inner.partial_preview = None;
            inner.early_started_app = None;
            inner.router.resolve_final(command_text)
        };

        if let Some(cmds) = fast_cmds {
            for cmd in cmds {
                match cmd {
                    FastPathCommand::Stop => {
                        self.global_kill_switch();
                        return self.snapshot(now_utc_secs);
                    }
                    FastPathCommand::Sleep => {
                        let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                        inner.state = transition(&inner.state, AgentEvent::ResetToIdle)?;
                        return self.snapshot(now_utc_secs);
                    }
                    FastPathCommand::UndoLast => {
                        let entry = {
                            let mut inner =
                                self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                            inner.undo.pop()?
                        };
                        if matches!(
                            self.evaluate_and_execute(entry.inverse_action, source, now_utc_secs)?,
                            ExecutionOutcome::NeedsConfirmation(_)
                        ) {
                            return self.snapshot(now_utc_secs);
                        }
                    }
                    FastPathCommand::Action(act) => {
                        if matches!(
                            self.evaluate_and_execute(act, source, now_utc_secs)?,
                            ExecutionOutcome::NeedsConfirmation(_)
                        ) {
                            return self.snapshot(now_utc_secs);
                        }
                    }
                }
            }
            return self.snapshot(now_utc_secs);
        }

        let skill_actions = {
            let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
            inner.skills.resolve_skill(command_text)
        };
        if let Some(actions) = skill_actions {
            let expected_gen = self.platform.current_generation();
            for act in actions {
                if self.pause_requested.load(Ordering::SeqCst)
                    || self.platform.current_generation() != expected_gen
                {
                    return Err(CoreError::Platform(
                        PlatformError::InterruptedStaleGeneration {
                            expected: expected_gen,
                            current: self.platform.current_generation(),
                        },
                    ));
                }
                if matches!(
                    self.evaluate_and_execute_with_gen(
                        act,
                        source,
                        now_utc_secs,
                        Some(expected_gen),
                    )?,
                    ExecutionOutcome::NeedsConfirmation(_)
                ) {
                    return self.snapshot(now_utc_secs);
                }
            }
            return self.snapshot(now_utc_secs);
        }

        if self
            .active_run
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(CoreError::EngineBusy);
        }
        let _run_guard = ActiveRunGuard(&self.active_run);
        self.pause_requested.store(false, Ordering::SeqCst);

        {
            let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
            // Validate transition legality before clearing any saved state.
            let _ = transition(&inner.state, AgentEvent::StartPlanning)?;
            inner.paused_goal = None;
            inner.pause_reason = None;
            inner.active_annotations.clear();
            inner.steering_queue.clear();
        }

        let bounded_steps = max_steps.clamp(1, MAX_MULTISTEP_TURNS);
        self.run_multistep_loop(
            self.privacy.redact_text(command_text),
            source,
            now_utc_secs,
            bounded_steps,
            estimated_max_cost_micros,
            Vec::new(),
            None,
            &mut on_progress,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_multistep_loop<F>(
        &self,
        mut active_goal: String,
        source: TriggerSource,
        now_utc_secs: u64,
        max_steps: u8,
        estimated_cost_per_step: u64,
        mut step_history: Vec<StepHistoryEntry>,
        mut last_dhash: Option<u64>,
        mut on_progress: F,
    ) -> Result<HudSnapshot, CoreError>
    where
        F: FnMut(AgentProgressEvent),
    {
        let mut last_screen_changed = true;
        let mut consecutive_no_change_steps: u8 = 0;
        let mut consecutive_step_errors: u8 = 0;
        let mut steps_executed = 0usize;
        let mut recorded_actions: Vec<Action> = Vec::new();

        let is_unsaved_answer = |raw: &str| {
            let trimmed = raw.trim().trim_end_matches(['.', '!', '。', '！']).trim();
            matches!(
                trimmed.to_ascii_lowercase().as_str(),
                "leave"
                    | "stay"
                    | "don't save"
                    | "discard"
                    | "save"
                    | "离开"
                    | "留下"
                    | "不保存"
                    | "保存"
            )
        };

        for step_idx in 0..(max_steps as usize) {
            // Drain any mid-task user steering instructions queued while executing.
            let mut steering_answered_unsaved = false;
            {
                if let Ok(mut inner) = self.inner.lock() {
                    if !inner.steering_queue.is_empty() {
                        for steer in inner.steering_queue.drain(..) {
                            if is_unsaved_answer(&steer) {
                                steering_answered_unsaved = true;
                            }
                            active_goal.push_str("\n[USER_STEERING]: ");
                            active_goal.push_str(&steer);
                        }
                    }
                }
            }

            let gen_before_plan = self.platform.current_generation();
            let ui_tree = self.platform.read_ui_tree(&self.privacy)?;
            // Fail-closed on sensitive banking/payment/password browser domains BEFORE capture/LLM.
            self.privacy
                .check_browser_domain_allowed(
                    &ui_tree.context.process_path,
                    ui_tree.context.url_domain.as_deref(),
                )
                .map_err(|e| CoreError::Platform(PlatformError::PrivacyBlocked(e)))?;

            // DRM protected media check BEFORE any screenshot capture (including WatchEye ScreenChanged).
            let active_win_id = pony_vesper_safety::WindowIdentity {
                pid: ui_tree.context.pid,
                process_path: ui_tree.context.process_path.clone(),
                bundle_id: None,
                window_class: String::new(),
                window_title: ui_tree.context.window_title.clone(),
            };
            let drm_media_reason = self
                .privacy
                .is_protected_media_window(&active_win_id, ui_tree.context.url_domain.as_deref());
            let drm_media_paused = drm_media_reason.is_some();

            on_progress(AgentProgressEvent::StepStarted {
                step: step_idx + 1,
                max_steps: max_steps as usize,
                window_title: self.privacy.redact_text(&ui_tree.context.window_title),
            });

            // `$0` local WatchEye trigger (all 4 presets: TitleContains, TitleChanged, ScreenChanged, ScreenStabilized).
            if step_idx == 0 {
                if let Some(intent) = crate::shortcuts::parse_watch_command(&active_goal) {
                    let (condition, reply) = match intent {
                        crate::shortcuts::ParsedWatchIntent::TitleContains(needle) => {
                            let safe_needle = self.privacy.redact_text(&needle);
                            (
                                crate::watch::WatchCondition::TitleContains(needle),
                                format!(
                                    "Watching locally ($0) — I'll notify you when the window title contains '{safe_needle}'."
                                ),
                            )
                        }
                        crate::shortcuts::ParsedWatchIntent::TitleChanged => (
                            crate::watch::WatchCondition::TitleChanged {
                                baseline_title: ui_tree.context.window_title.clone(),
                            },
                            "Watching locally ($0) — I'll notify you as soon as the window title changes."
                                .to_string(),
                        ),
                        crate::shortcuts::ParsedWatchIntent::ScreenChanged => {
                            if let Some(reason) = drm_media_reason {
                                return Err(CoreError::Platform(PlatformError::PrivacyBlocked(
                                    pony_vesper_safety::PrivacyError::ProtectedMediaPlayback {
                                        reason,
                                    },
                                )));
                            }
                            let buf = self
                                .platform
                                .capture_screenshot(&self.privacy, None)
                                .map_err(CoreError::Platform)?;
                            let baseline_dhash = crate::vision::compute_frame_dhash(&buf)
                                .map_err(|_| {
                                    CoreError::Platform(PlatformError::Io(
                                        "failed to compute baseline screen hash".into(),
                                    ))
                                })?;
                            (
                                crate::watch::WatchCondition::ScreenChanged { baseline_dhash },
                                "Watching locally ($0) — I'll notify you as soon as the screen changes."
                                    .to_string(),
                            )
                        }
                        crate::shortcuts::ParsedWatchIntent::ScreenStabilized {
                            stable_polls_required,
                        } => (
                            crate::watch::WatchCondition::ScreenStabilized {
                                stable_polls_required,
                            },
                            "Watching this window locally ($0) — I'll notify you once activity stabilizes."
                                .to_string(),
                        ),
                    };
                    self.watch_eye.start(
                        self.privacy.redact_text(&active_goal),
                        condition,
                        now_utc_secs,
                        crate::watch::DEFAULT_WATCH_TTL_SECS,
                    );
                    {
                        let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                        inner.last_reply = reply.clone();
                        if let Ok(next) = transition(&inner.state, AgentEvent::ResetToIdle) {
                            inner.state = next;
                        }
                    }
                    on_progress(AgentProgressEvent::Completed {
                        reply,
                        steps_executed: 0,
                    });
                    return self.snapshot(now_utc_secs);
                }
            }

            // Unsaved-work dialog detection: pause and ask user ("leave" or "stay") unless
            // this step received an explicit leave/stay steering answer or top-level single-line goal.
            let user_answered_unsaved = steering_answered_unsaved
                || (step_idx == 0
                    && !active_goal.contains('\n')
                    && is_unsaved_answer(&active_goal));
            if !user_answered_unsaved {
                if let Some(_unsaved_hint) =
                    detect_unsaved_work_dialog(&ui_tree, &ui_tree.context.window_title)
                {
                    let pause_reason =
                        "Unsaved work dialog detected — say 'leave' or 'stay'".to_string();
                    let paused_ok = {
                        let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                        if matches!(inner.state, AgentState::Interrupted)
                            || self.platform.current_generation() != gen_before_plan
                        {
                            false
                        } else {
                            let planning_state = if matches!(
                                inner.state,
                                AgentState::Idle
                                    | AgentState::Listening
                                    | AgentState::Failed { .. }
                            ) {
                                transition(&inner.state, AgentEvent::StartPlanning).ok()
                            } else {
                                Some(inner.state.clone())
                            };
                            if let Some(next) = planning_state
                                .and_then(|s| transition(&s, AgentEvent::HumanPause).ok())
                            {
                                inner.state = next;
                                inner.last_reply = pause_reason.clone();
                                inner.pause_reason = Some(pause_reason.clone());
                                inner.paused_goal = Some(PausedGoal {
                                    goal: active_goal,
                                    source,
                                    step_history,
                                    remaining_steps: max_steps
                                        .saturating_sub(step_idx as u8)
                                        .max(1),
                                    last_dhash,
                                    estimated_cost_per_step,
                                    reason: pause_reason.clone(),
                                });
                                true
                            } else {
                                false
                            }
                        }
                    };
                    if paused_ok {
                        on_progress(AgentProgressEvent::Paused {
                            reason: pause_reason,
                            step: step_idx + 1,
                        });
                    }
                    return self.snapshot(now_utc_secs);
                }
            }

            // Capture redacted screenshot when available; fail-closed on PrivacyBlocked.
            let is_deictic =
                step_idx == 0 && crate::shortcuts::is_deictic_closeup_query(&active_goal);
            let res_mode = if is_deictic {
                ResolutionMode::Detail
            } else if last_screen_changed {
                ResolutionMode::Routine
            } else {
                ResolutionMode::Detail
            };
            let cursor_pos = self.platform.cursor_position();
            let remaining = max_steps.saturating_sub(step_idx as u8);
            let vision_frame = if drm_media_paused {
                None
            } else {
                match self.platform.capture_screenshot(&self.privacy, None) {
                    Ok(buf) => {
                        let pre_dhash = crate::vision::compute_frame_dhash(&buf).ok();
                        let changed = pre_dhash
                            .map(|dh| {
                                screen_changed(last_dhash, dh, DEFAULT_SCREEN_CHANGE_THRESHOLD)
                            })
                            .unwrap_or(true);
                        last_screen_changed = changed;
                        if let Some(dh) = pre_dhash {
                            last_dhash = Some(dh);
                        }

                        if step_idx > 0 && !changed && !is_deictic {
                            consecutive_no_change_steps =
                                consecutive_no_change_steps.saturating_add(1);
                            on_progress(AgentProgressEvent::VisionCaptured {
                                step: step_idx + 1,
                                width: 0,
                                height: 0,
                                png_bytes: 0,
                                screen_changed: false,
                            });
                            if consecutive_no_change_steps >= 3 {
                                let pause_reason =
                                    "No screen change after 3 consecutive steps".to_string();
                                {
                                    let mut inner =
                                        self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                                    if let Ok(next) =
                                        transition(&inner.state, AgentEvent::HumanPause)
                                    {
                                        inner.state = next;
                                        inner.last_reply = pause_reason.clone();
                                        inner.paused_goal = Some(PausedGoal {
                                            goal: active_goal,
                                            source,
                                            step_history,
                                            remaining_steps: remaining.max(1),
                                            last_dhash,
                                            estimated_cost_per_step,
                                            reason: pause_reason.clone(),
                                        });
                                    }
                                }
                                on_progress(AgentProgressEvent::Paused {
                                    reason: pause_reason,
                                    step: step_idx + 1,
                                });
                                return self.snapshot(now_utc_secs);
                            }
                            if consecutive_no_change_steps == 2
                                && step_history
                                    .last()
                                    .is_none_or(|e| e.action_summary != "VERIFY")
                            {
                                step_history.push(StepHistoryEntry {
                                step_index: step_idx,
                                action_summary: "VERIFY".to_string(),
                                outcome: "Screen unchanged for 2 consecutive steps; verify target or ask user before retrying"
                                    .to_string(),
                                screen_changed: false,
                            });
                            }
                            None
                        } else {
                            consecutive_no_change_steps = 0;
                            let encoded = if is_deictic {
                                let (cx, cy) = match cursor_pos {
                                    Some((x, y)) if buf.width > 0 && buf.height > 0 => {
                                        let max_x = i32::try_from(buf.width.saturating_sub(1))
                                            .unwrap_or(i32::MAX);
                                        let max_y = i32::try_from(buf.height.saturating_sub(1))
                                            .unwrap_or(i32::MAX);
                                        (x.clamp(0, max_x) as u32, y.clamp(0, max_y) as u32)
                                    }
                                    _ => (buf.width / 2, buf.height / 2),
                                };
                                crate::vision::encode_closeup_for_llm(&buf, cx, cy, 640, 480)
                            } else {
                                encode_screenshot_for_llm(&buf, res_mode, cursor_pos)
                            };
                            match encoded {
                                Ok(frame) => {
                                    last_dhash = Some(frame.dhash);
                                    on_progress(AgentProgressEvent::VisionCaptured {
                                        step: step_idx + 1,
                                        width: frame.width,
                                        height: frame.height,
                                        png_bytes: frame.png_bytes,
                                        screen_changed: changed,
                                    });
                                    Some(frame)
                                }
                                Err(_) => None,
                            }
                        }
                    }
                    Err(PlatformError::PrivacyBlocked(pe)) => {
                        return Err(CoreError::Platform(PlatformError::PrivacyBlocked(pe)));
                    }
                    Err(_) => None,
                }
            };

            let reservation = self.cost.reserve(estimated_cost_per_step, now_utc_secs)?;
            let active_cfg = match self.provider_config() {
                Ok(c) => c,
                Err(e) => {
                    let _ = self.cost.cancel(reservation);
                    return Err(e);
                }
            };
            let (base_effort, retry_delay_ms) = self
                .inner
                .lock()
                .map(|i| (i.reasoning_effort, i.llm_retry_delay_ms))
                .unwrap_or((ReasoningEffort::Normal, 0));
            let is_stuck = consecutive_no_change_steps >= 1 || consecutive_step_errors >= 1;
            let effective_effort = if is_stuck {
                base_effort.escalate()
            } else {
                base_effort
            };

            let req = match build_multimodal_plan_request(
                &active_cfg,
                &active_goal,
                Some(&ui_tree),
                vision_frame,
                &step_history,
                remaining,
            ) {
                Ok(r) => {
                    let personal_mem_ctx = self
                        .inner
                        .lock()
                        .ok()
                        .and_then(|i| i.personal_memory.render_for_prompt());
                    r.with_reasoning_effort(effective_effort)
                        .with_personal_memory_context(personal_mem_ctx)
                }
                Err(e) => {
                    let _ = self.cost.cancel(reservation);
                    return Err(CoreError::Llm(e));
                }
            };

            if is_stuck && effective_effort != base_effort {
                let reason = if consecutive_step_errors >= 1 {
                    "Recovering from step error".to_string()
                } else {
                    "Screen unchanged; thinking harder".to_string()
                };
                on_progress(AgentProgressEvent::ThinkingHarder {
                    step: step_idx + 1,
                    effort: effective_effort,
                    reason,
                });
            }

            {
                let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                match transition(&inner.state, AgentEvent::StartPlanning) {
                    Ok(next) => inner.state = next,
                    Err(e) => {
                        drop(inner);
                        let _ = self.cost.cancel(reservation);
                        return Err(CoreError::Transition(e));
                    }
                }
            }

            // Network I/O runs completely lock-free, with a single bounded transient retry
            // on `LlmError::Transport` (never retrying ZDR/key rejections or after kill-switch).
            let mut plan_result = self.llm_transport.plan(&req);
            let mut retry_attempts: u8 = 0;
            while let Err(LlmError::Transport(ref raw_msg)) = plan_result {
                if retry_attempts >= MAX_TRANSIENT_LLM_RETRIES
                    || !is_transient_transport_error(raw_msg)
                    || self.pause_requested.load(Ordering::SeqCst)
                    || self.platform.current_generation() != gen_before_plan
                {
                    break;
                }
                retry_attempts = retry_attempts.saturating_add(1);
                let safe_reason = self.privacy.redact_text(raw_msg);
                on_progress(AgentProgressEvent::Retrying {
                    step: step_idx + 1,
                    reason: safe_reason,
                });
                if retry_delay_ms > 0 {
                    let mut slept = 0u64;
                    while slept < retry_delay_ms {
                        if self.pause_requested.load(Ordering::SeqCst)
                            || self.platform.current_generation() != gen_before_plan
                        {
                            break;
                        }
                        let chunk = (retry_delay_ms - slept).min(50);
                        std::thread::sleep(std::time::Duration::from_millis(chunk));
                        slept = slept.saturating_add(chunk);
                    }
                }
                if self.pause_requested.load(Ordering::SeqCst)
                    || self.platform.current_generation() != gen_before_plan
                {
                    break;
                }
                plan_result = self.llm_transport.plan(&req);
            }

            let resp = match plan_result {
                Ok(r) => r,
                Err(LlmError::MalformedStep(msg))
                    if max_steps > 1
                        && consecutive_step_errors < MAX_CONSECUTIVE_STEP_ERRORS
                        && step_idx + 1 < max_steps as usize =>
                {
                    let _ = self.cost.reconcile(reservation, None);
                    // Honor kill-switch and soft-pause barrier BEFORE resetting state or continuing.
                    let was_soft_pause = self.pause_requested.swap(false, Ordering::SeqCst);
                    if was_soft_pause || self.platform.current_generation() != gen_before_plan {
                        let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                        let is_killed = matches!(inner.state, AgentState::Interrupted);
                        if was_soft_pause && !is_killed {
                            let pause_reason = inner
                                .pause_reason
                                .take()
                                .unwrap_or_else(|| "Paused by human input".into());
                            inner.paused_goal = Some(PausedGoal {
                                goal: active_goal,
                                source,
                                step_history,
                                remaining_steps: remaining,
                                last_dhash,
                                estimated_cost_per_step,
                                reason: pause_reason.clone(),
                            });
                            if let Ok(next) = transition(&inner.state, AgentEvent::HumanPause) {
                                inner.state = next;
                            }
                            drop(inner);
                            on_progress(AgentProgressEvent::Paused {
                                reason: pause_reason,
                                step: step_idx + 1,
                            });
                            return self.snapshot(now_utc_secs);
                        }
                        if !is_killed {
                            if let Ok(next) = transition(&inner.state, AgentEvent::GlobalKillSwitch)
                            {
                                inner.state = next;
                            }
                        }
                        return Err(CoreError::InterruptedDuringPlanning);
                    }
                    consecutive_step_errors = consecutive_step_errors.saturating_add(1);
                    let safe_msg = self.privacy.redact_text(&msg);
                    step_history.push(StepHistoryEntry {
                        step_index: step_idx,
                        action_summary: "MALFORMED_STEP".to_string(),
                        outcome: format!(
                            "malformed_step ({safe_msg}); emit a single valid JSON action object"
                        ),
                        screen_changed: false,
                    });
                    {
                        let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                        if matches!(inner.state, AgentState::Interrupted)
                            || self.platform.current_generation() != gen_before_plan
                        {
                            return Err(CoreError::InterruptedDuringPlanning);
                        }
                        if let Ok(next) = transition(&inner.state, AgentEvent::ResetToIdle) {
                            inner.state = next;
                        }
                    }
                    continue;
                }
                Err(e) => {
                    let _ = self.cost.reconcile(reservation, None);
                    let safe_err = match e {
                        crate::llm::LlmError::Transport(msg) => {
                            crate::llm::LlmError::Transport(self.privacy.redact_text(&msg))
                        }
                        crate::llm::LlmError::MalformedStep(msg) => {
                            crate::llm::LlmError::MalformedStep(self.privacy.redact_text(&msg))
                        }
                        other => other,
                    };
                    let reason = self.privacy.redact_text(&safe_err.to_string());
                    self.transition_on_plan_failure(reason.clone());
                    on_progress(AgentProgressEvent::Failed { reason });
                    return Err(CoreError::Llm(safe_err));
                }
            };
            let provider_label = match active_cfg.kind {
                crate::llm::LlmProviderKind::Anthropic => "anthropic",
                crate::llm::LlmProviderKind::OpenAi => "openai",
                crate::llm::LlmProviderKind::OpenRouter => "openrouter",
                crate::llm::LlmProviderKind::CustomOpenAiCompatible => "customopenaicompatible",
            };
            if let Err(e) = self.cost.reconcile_for_provider(
                reservation,
                provider_label,
                resp.actual_cost_micros,
            ) {
                let reason = self.privacy.redact_text(&e.to_string());
                self.transition_on_plan_failure(reason.clone());
                on_progress(AgentProgressEvent::Failed { reason });
                return Err(CoreError::Cost(e));
            }

            // Re-check generation / soft pause after LLM returns.
            // Emergency kill-switch (`Interrupted`) MUST NEVER save a resumable `PausedGoal`.
            let was_soft_pause = self.pause_requested.swap(false, Ordering::SeqCst);
            if was_soft_pause || self.platform.current_generation() != gen_before_plan {
                let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                let is_killed = matches!(inner.state, AgentState::Interrupted);
                if was_soft_pause && !is_killed && max_steps > 1 {
                    let pause_reason = inner
                        .pause_reason
                        .take()
                        .unwrap_or_else(|| "Paused by human input".into());
                    inner.paused_goal = Some(PausedGoal {
                        goal: active_goal,
                        source,
                        step_history,
                        remaining_steps: remaining,
                        last_dhash,
                        estimated_cost_per_step,
                        reason: pause_reason.clone(),
                    });
                    if let Ok(next) = transition(&inner.state, AgentEvent::HumanPause) {
                        inner.state = next;
                    }
                    drop(inner);
                    on_progress(AgentProgressEvent::Paused {
                        reason: pause_reason,
                        step: step_idx + 1,
                    });
                    return self.snapshot(now_utc_secs);
                }
                if !is_killed {
                    if let Ok(next) = transition(&inner.state, AgentEvent::GlobalKillSwitch) {
                        inner.state = next;
                    }
                }
                return Err(CoreError::InterruptedDuringPlanning);
            }

            let safe_reply = self.privacy.redact_text(&resp.assistant_reply);
            let actions = split_terminal_type_and_enter(
                resp.all_actions(),
                is_terminal_process(&ui_tree.context.process_path),
            );
            let actions = harden_legacy_console_long_text(
                actions,
                is_windows_legacy_console_process(&ui_tree.context.process_path),
            );
            let date_spec = detect_date_field_spec(&ui_tree);
            let actions = expand_segmented_date_type_actions(actions, date_spec.as_ref());
            let annotations: Vec<GuideAnnotation> = resp
                .annotations
                .iter()
                .map(|a| {
                    let mut cloned = a.clone();
                    cloned.label = self.privacy.redact_text(&a.label);
                    cloned
                })
                .collect();

            {
                let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                if matches!(inner.state, AgentState::Interrupted)
                    || self.platform.current_generation() != gen_before_plan
                {
                    if !matches!(inner.state, AgentState::Interrupted) {
                        if let Ok(next) = transition(&inner.state, AgentEvent::GlobalKillSwitch) {
                            inner.state = next;
                        }
                    }
                    return Err(CoreError::InterruptedDuringPlanning);
                }
                inner.last_reply = safe_reply.clone();
                if !annotations.is_empty() {
                    inner.active_annotations = annotations.clone();
                }
            }
            if !annotations.is_empty() {
                on_progress(AgentProgressEvent::AnnotationsUpdated(annotations.clone()));
            }
            on_progress(AgentProgressEvent::PlanReceived {
                step: step_idx + 1,
                reply: safe_reply.clone(),
                action_count: actions.len(),
                annotation_count: annotations.len(),
                done: resp.done,
            });

            if actions.is_empty() {
                let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                if matches!(inner.state, AgentState::Interrupted)
                    || self.platform.current_generation() != gen_before_plan
                {
                    return Err(CoreError::InterruptedDuringPlanning);
                }
                inner.state = transition(&inner.state, AgentEvent::ResetToIdle)?;
                let mut final_reply = safe_reply;
                if !recorded_actions.is_empty() {
                    if let Some(suggestion) = inner.skills.record_completed_task(
                        &active_goal,
                        &recorded_actions,
                        &self.privacy,
                    ) {
                        let tip = format!(
                            " (Tip: repeated {}x — say 'yes save skill' to save '{}' as a $0 Skill.)",
                            suggestion.repeat_count, suggestion.suggested_name
                        );
                        inner.last_reply.push_str(&tip);
                        final_reply.push_str(&tip);
                    }
                }
                drop(inner);
                on_progress(AgentProgressEvent::Completed {
                    reply: final_reply,
                    steps_executed,
                });
                return self.snapshot(now_utc_secs);
            }

            let mut broke_on_step_error = false;
            for action in actions {
                // Mid-batch soft-pause or emergency kill-switch check (strict TOCTOU barrier).
                let mid_pause = self.pause_requested.swap(false, Ordering::SeqCst);
                if mid_pause || self.platform.current_generation() != gen_before_plan {
                    let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                    let is_killed = matches!(inner.state, AgentState::Interrupted);
                    if mid_pause && !is_killed && max_steps > 1 {
                        let pause_reason = inner
                            .pause_reason
                            .take()
                            .unwrap_or_else(|| "Paused by human input".into());
                        inner.paused_goal = Some(PausedGoal {
                            goal: active_goal,
                            source,
                            step_history,
                            remaining_steps: remaining.saturating_sub(1).max(1),
                            last_dhash,
                            estimated_cost_per_step,
                            reason: pause_reason.clone(),
                        });
                        if let Ok(next) = transition(&inner.state, AgentEvent::HumanPause) {
                            inner.state = next;
                        }
                        drop(inner);
                        on_progress(AgentProgressEvent::Paused {
                            reason: pause_reason,
                            step: step_idx + 1,
                        });
                        return self.snapshot(now_utc_secs);
                    }
                    return Err(CoreError::Platform(
                        PlatformError::InterruptedStaleGeneration {
                            expected: gen_before_plan,
                            current: self.platform.current_generation(),
                        },
                    ));
                }

                let kind_name = action.kind_name();
                let action_for_skill = action.clone();
                match self.evaluate_and_execute_with_gen(
                    action,
                    source,
                    now_utc_secs,
                    Some(gen_before_plan),
                ) {
                    Ok(ExecutionOutcome::Executed { .. }) => {
                        let live_is_password = self
                            .platform
                            .read_ui_tree(&self.privacy)
                            .map(|t| t.context.is_password_field)
                            .unwrap_or(true);
                        if !ui_tree.context.is_password_field
                            && !live_is_password
                            && recorded_actions.len() < crate::skills::MAX_SKILL_ACTIONS
                        {
                            recorded_actions.push(action_for_skill);
                        }
                        consecutive_step_errors = 0;
                        steps_executed += 1;
                        on_progress(AgentProgressEvent::ActionExecuted {
                            step: step_idx + 1,
                            action_kind: kind_name,
                        });
                        step_history.push(StepHistoryEntry {
                            step_index: step_idx,
                            action_summary: kind_name.to_string(),
                            outcome: "ok".to_string(),
                            screen_changed: last_screen_changed,
                        });
                    }
                    Ok(ExecutionOutcome::NeedsConfirmation(tok)) => {
                        if max_steps > 1 {
                            if let Ok(mut inner) = self.inner.lock() {
                                inner.paused_goal = Some(PausedGoal {
                                    goal: active_goal,
                                    source,
                                    step_history,
                                    remaining_steps: remaining.saturating_sub(1),
                                    last_dhash,
                                    estimated_cost_per_step,
                                    reason: "Waiting for human confirmation".into(),
                                });
                            }
                        }
                        on_progress(AgentProgressEvent::NeedsConfirmation(tok));
                        return self.snapshot(now_utc_secs);
                    }
                    Err(CoreError::Platform(
                        ref pe @ (PlatformError::Io(_) | PlatformError::OverlayUnavailable(_)),
                    )) if max_steps > 1
                        && consecutive_step_errors < MAX_CONSECUTIVE_STEP_ERRORS
                        && step_idx + 1 < max_steps as usize =>
                    {
                        if self.pause_requested.load(Ordering::SeqCst)
                            || self.platform.current_generation() != gen_before_plan
                        {
                            return Err(CoreError::Platform(
                                PlatformError::InterruptedStaleGeneration {
                                    expected: gen_before_plan,
                                    current: self.platform.current_generation(),
                                },
                            ));
                        }
                        consecutive_step_errors = consecutive_step_errors.saturating_add(1);
                        let safe_err = self.privacy.redact_text(&pe.to_string());
                        step_history.push(StepHistoryEntry {
                            step_index: step_idx,
                            action_summary: kind_name.to_string(),
                            outcome: format!(
                                "step_error ({safe_err}); adjust target or arguments and retry"
                            ),
                            screen_changed: false,
                        });
                        // Reset Failed -> Idle (only if not Interrupted) so subsequent StartPlanning
                        // or HumanPause transitions remain legal.
                        {
                            let mut inner =
                                self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                            if matches!(inner.state, AgentState::Interrupted)
                                || self.platform.current_generation() != gen_before_plan
                            {
                                return Err(CoreError::Platform(
                                    PlatformError::InterruptedStaleGeneration {
                                        expected: gen_before_plan,
                                        current: self.platform.current_generation(),
                                    },
                                ));
                            }
                            if let Ok(next) = transition(&inner.state, AgentEvent::ResetToIdle) {
                                inner.state = next;
                            }
                        }
                        broke_on_step_error = true;
                        // Break out of this batch so the next turn re-observes and replans.
                        break;
                    }
                    Err(err) => return Err(err),
                }
            }

            if broke_on_step_error {
                continue;
            }

            if resp.done {
                let mut final_reply = safe_reply;
                if !recorded_actions.is_empty() {
                    let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                    if let Some(suggestion) = inner.skills.record_completed_task(
                        &active_goal,
                        &recorded_actions,
                        &self.privacy,
                    ) {
                        let tip = format!(
                            " (Tip: repeated {}x — say 'yes save skill' to save '{}' as a $0 Skill.)",
                            suggestion.repeat_count, suggestion.suggested_name
                        );
                        inner.last_reply.push_str(&tip);
                        final_reply.push_str(&tip);
                    }
                }
                on_progress(AgentProgressEvent::Completed {
                    reply: final_reply,
                    steps_executed,
                });
                return self.snapshot(now_utc_secs);
            }

            if step_idx + 1 >= max_steps as usize {
                // For long tasks (>= 20 steps) that are still making progress, pause cleanly
                // with a resumable `PausedGoal` so the user can choose to continue.
                if max_steps >= 20 {
                    let pause_reason = format!(
                        "Reached {max_steps} steps — say continue or click Resume to keep going"
                    );
                    let paused_ok = {
                        let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                        if matches!(inner.state, AgentState::Interrupted)
                            || self.platform.current_generation() != gen_before_plan
                        {
                            false
                        } else if let Ok(next) = transition(&inner.state, AgentEvent::HumanPause) {
                            inner.state = next;
                            inner.last_reply = pause_reason.clone();
                            inner.paused_goal = Some(PausedGoal {
                                goal: active_goal,
                                source,
                                step_history,
                                remaining_steps: max_steps,
                                last_dhash,
                                estimated_cost_per_step,
                                reason: pause_reason.clone(),
                            });
                            true
                        } else {
                            false
                        }
                    };
                    if paused_ok {
                        on_progress(AgentProgressEvent::Paused {
                            reason: pause_reason,
                            step: step_idx + 1,
                        });
                    }
                    return self.snapshot(now_utc_secs);
                }
                on_progress(AgentProgressEvent::Completed {
                    reply: safe_reply,
                    steps_executed,
                });
                return self.snapshot(now_utc_secs);
            }
        }

        self.snapshot(now_utc_secs)
    }

    pub fn evaluate_and_execute(
        &self,
        action: Action,
        source: TriggerSource,
        now_utc_secs: u64,
    ) -> Result<ExecutionOutcome, CoreError> {
        self.evaluate_and_execute_with_gen(action, source, now_utc_secs, None)
    }

    fn evaluate_and_execute_with_gen(
        &self,
        action: Action,
        source: TriggerSource,
        now_utc_secs: u64,
        expected_gen: Option<u64>,
    ) -> Result<ExecutionOutcome, CoreError> {
        let ctx = match self.platform.active_target_context() {
            Ok(c) => c,
            Err(e) => {
                self.transition_on_plan_failure(self.privacy.redact_text(&e.to_string()));
                return Err(CoreError::Platform(e));
            }
        };
        if let Err(e) = self
            .privacy
            .check_browser_domain_allowed(&ctx.process_path, ctx.url_domain.as_deref())
        {
            self.transition_on_plan_failure(self.privacy.redact_text(&e.to_string()));
            return Err(CoreError::Platform(PlatformError::PrivacyBlocked(e)));
        }
        let gen_id = match expected_gen {
            Some(expected) => {
                let actual = self.platform.current_generation();
                if actual != expected {
                    return Err(CoreError::Platform(
                        PlatformError::InterruptedStaleGeneration {
                            expected,
                            current: actual,
                        },
                    ));
                }
                expected
            }
            None => self.platform.current_generation(),
        };
        let decision = match self.gate.evaluate(action, &ctx, source, now_utc_secs) {
            Ok(d) => d,
            Err(e) => {
                self.transition_on_plan_failure(self.privacy.redact_text(&e.to_string()));
                return Err(CoreError::Safety(e));
            }
        };

        match decision {
            GateDecision::Approved(approved) => {
                let kind = approved.action().kind_name();
                let rev = approved.reversibility().clone();
                {
                    let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                    if matches!(
                        inner.state,
                        AgentState::Idle
                            | AgentState::Done
                            | AgentState::Interrupted
                            | AgentState::Failed { .. }
                    ) {
                        inner.state = transition(&inner.state, AgentEvent::StartPlanning)?;
                    }
                    inner.state = transition(
                        &inner.state,
                        AgentEvent::StartExecuting {
                            generation_id: gen_id,
                        },
                    )?;
                }

                // RAII InputGuard ensures modifiers/buttons are released on error or unwind.
                let mut input_guard = InputGuard::acquire(self.platform.clone());
                let exec_res = self.platform.execute(approved, gen_id);
                let _ = input_guard.release_now();

                let receipt = match exec_res {
                    Ok(r) => r,
                    Err(e) => {
                        self.transition_on_execution_error(&e);
                        return Err(CoreError::Platform(e));
                    }
                };

                let undo_recorded = {
                    let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                    let recorded = inner.undo.push(kind, &rev, kind, &self.privacy).is_ok();
                    inner.state = transition(&inner.state, AgentEvent::ExecutionComplete)?;
                    recorded
                };
                Ok(ExecutionOutcome::Executed {
                    receipt,
                    undo_recorded,
                })
            }
            GateDecision::ConfirmationRequired(token) => {
                let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                if !matches!(inner.state, AgentState::Planning { .. }) {
                    inner.state = transition(&inner.state, AgentEvent::StartPlanning)?;
                }
                inner.state = transition(
                    &inner.state,
                    AgentEvent::RequireConfirmation {
                        token_id: token.token_id.clone(),
                        expires_at_secs: token.expires_at_secs,
                    },
                )?;
                inner.pending_confirmation = Some(token.clone());
                Ok(ExecutionOutcome::NeedsConfirmation(token))
            }
        }
    }

    pub fn approve_pending_confirmation(
        &self,
        token_id: &str,
        channel: ApprovalChannel,
        now_utc_secs: u64,
    ) -> Result<HudSnapshot, CoreError> {
        // Validate engine is in Confirming state with matching token BEFORE consuming the
        // one-time SafetyGate ConfirmationToken.
        {
            let inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
            match &inner.state {
                AgentState::Confirming {
                    token_id: expected, ..
                } if expected == token_id => {}
                AgentState::Confirming { .. } => {
                    return Err(CoreError::Safety(SafetyError::InvalidOrUnknownToken));
                }
                other => {
                    return Err(CoreError::Transition(TransitionError::IllegalTransition {
                        state: format!("{other:?}"),
                        event: "ConfirmationApproved".into(),
                    }));
                }
            }
        }

        let live_ctx = self.platform.active_target_context()?;
        if let Err(e) = self
            .privacy
            .check_browser_domain_allowed(&live_ctx.process_path, live_ctx.url_domain.as_deref())
        {
            let _ = self.gate.revoke_all_pending();
            if let Ok(mut inner) = self.inner.lock() {
                inner.pending_confirmation = None;
                inner.paused_goal = None;
                inner.pause_reason = None;
                let ev = AgentEvent::ExecutionFailed {
                    reason: self.privacy.redact_text(&e.to_string()),
                };
                if let Ok(next) = transition(&inner.state, ev) {
                    inner.state = next;
                }
            }
            return Err(CoreError::Platform(PlatformError::PrivacyBlocked(e)));
        }
        let gen_id = self.platform.current_generation();
        let approved =
            match self
                .gate
                .approve_with_token(token_id, &live_ctx, channel, now_utc_secs)
            {
                Ok(a) => a,
                Err(e) => {
                    // Unauthorized channels (Voice/MCP) never consume the token and must not
                    // disturb an active human confirmation card.
                    if !matches!(
                        e,
                        SafetyError::McpSelfApprovalForbidden | SafetyError::VoiceApprovalForbidden
                    ) {
                        if let Ok(mut inner) = self.inner.lock() {
                            inner.pending_confirmation = None;
                            inner.paused_goal = None;
                            inner.pause_reason = None;
                            let ev = if matches!(e, SafetyError::TokenExpired) {
                                AgentEvent::ConfirmationTimeout
                            } else {
                                AgentEvent::ExecutionFailed {
                                    reason: self.privacy.redact_text(&e.to_string()),
                                }
                            };
                            if let Ok(next) = transition(&inner.state, ev) {
                                inner.state = next;
                            }
                        }
                    }
                    return Err(CoreError::Safety(e));
                }
            };

        {
            let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
            inner.pending_confirmation = None;
            inner.state = transition(
                &inner.state,
                AgentEvent::ConfirmationApproved {
                    generation_id: gen_id,
                },
            )?;
        }

        let mut input_guard = InputGuard::acquire(self.platform.clone());
        let exec_res = self.platform.execute(approved, gen_id);
        let _ = input_guard.release_now();

        if let Err(e) = exec_res {
            self.transition_on_execution_error(&e);
            return Err(CoreError::Platform(e));
        }

        {
            let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
            inner.state = transition(&inner.state, AgentEvent::ExecutionComplete)?;
        }

        self.snapshot(now_utc_secs)
    }

    pub fn reject_pending_confirmation(&self, now_utc_secs: u64) -> Result<HudSnapshot, CoreError> {
        let _ = self.gate.revoke_all_pending();
        {
            let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
            inner.pending_confirmation = None;
            inner.paused_goal = None;
            inner.pause_reason = None;
            if matches!(inner.state, AgentState::Confirming { .. }) {
                inner.state = transition(&inner.state, AgentEvent::ConfirmationRejected)?;
            }
        }
        self.snapshot(now_utc_secs)
    }

    pub fn global_kill_switch(&self) {
        self.pause_requested.store(false, Ordering::SeqCst);
        let _ = self
            .platform
            .handle_observed_input(ObservedInputEvent::DoubleEscape { tag: None });
        let _ = self.platform.release_all_modifiers_and_buttons();
        let _ = self.gate.revoke_all_pending();
        self.watch_eye.cancel();
        if let Ok(mut inner) = self.inner.lock() {
            inner.pending_confirmation = None;
            inner.partial_preview = None;
            inner.paused_goal = None;
            inner.pause_reason = None;
            inner.steering_queue.clear();
            inner.active_annotations.clear();
            inner.early_started_app = None;
            inner.state = AgentState::Interrupted;
        }
    }

    pub fn snapshot(&self, now_utc_secs: u64) -> Result<HudSnapshot, CoreError> {
        // Release `inner` lock BEFORE acquiring `cost` lock to eliminate lock-order nesting.
        let (state, partial_preview, pending_confirmation, last_reply, undo_depth) = {
            let inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
            (
                inner.state.clone(),
                inner.partial_preview.clone(),
                inner.pending_confirmation.clone(),
                inner.last_reply.clone(),
                inner.undo.len(),
            )
        };
        let cost = self.cost.snapshot(now_utc_secs)?;
        Ok(HudSnapshot {
            state,
            partial_preview,
            pending_confirmation,
            last_reply,
            cost,
            undo_depth,
        })
    }
}
