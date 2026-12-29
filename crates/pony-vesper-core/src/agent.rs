//! Executor-agnostic AgentEngine with explicit `ExecutionOutcome`, fail-closed PrivacyShield
//! check before LLM/CostGuard, RAII `InputGuard` around OS execution, lock-free snapshot
//! composition, and guaranteed error-state recovery.

use std::sync::{Arc, Mutex};

use pony_vesper_platform::{
    ExecutionReceipt, InputGuard, ObservedInputEvent, PlatformDriver, PlatformError, UiTreeSnapshot,
};
use pony_vesper_safety::{
    Action, ApprovalChannel, ConfirmationToken, GateDecision, PrivacyShield, SafetyError,
    SafetyGate, TriggerSource,
};

use crate::cost::{CostError, CostGuard, CostSnapshot};
use crate::llm::{
    build_multimodal_plan_request, is_zdr_verified_endpoint, strip_url_query_and_fragment,
    GuideAnnotation, LlmError, LlmTransport, ProviderConfig, StepHistoryEntry,
};
use crate::router::{FastPathCommand, FastPathPreview, FastPathRouter, UndoError, UndoStack};
use crate::state_machine::{transition, AgentEvent, AgentState, TransitionError};
use crate::vision::{
    encode_screenshot_for_llm, screen_changed, ResolutionMode, DEFAULT_SCREEN_CHANGE_THRESHOLD,
};

pub const DEFAULT_MAX_MULTISTEP_TURNS: u8 = 12;
pub const MAX_MULTISTEP_TURNS: u8 = 20;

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
            Self::InterruptedDuringPlanning | Self::LockPoisoned => None,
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
    undo: UndoStack,
    router: FastPathRouter,
}

pub struct AgentEngine {
    gate: Arc<SafetyGate>,
    privacy: Arc<PrivacyShield>,
    platform: Arc<dyn PlatformDriver>,
    cost: Arc<CostGuard>,
    llm_cfg: Arc<Mutex<ProviderConfig>>,
    llm_transport: Arc<dyn LlmTransport>,
    inner: Mutex<EngineInner>,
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
            inner: Mutex::new(EngineInner {
                state: AgentState::Idle,
                partial_preview: None,
                pending_confirmation: None,
                last_reply: String::new(),
                active_annotations: Vec::new(),
                paused_goal: None,
                steering_queue: Vec::new(),
                early_started_app: None,
                undo: UndoStack::new(),
                router: FastPathRouter::new(),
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
        if cfg.zero_data_retention && !is_zdr_verified_endpoint(&cfg.endpoint_url) {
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

    /// Queues a mid-task steering instruction that the running multi-step loop will pick up
    /// on its next turn without interrupting or restarting from scratch.
    pub fn steer_active_goal(&self, instruction: &str) {
        let trimmed = instruction.trim();
        if trimmed.is_empty() {
            return;
        }
        if let Ok(mut inner) = self.inner.lock() {
            if inner.steering_queue.len() < 8 {
                inner.steering_queue.push(self.privacy.redact_text(trimmed));
            }
        }
    }

    /// Transitions an active Planning/Executing goal into `Paused` (human mouse takeover).
    pub fn pause_active_goal(&self, reason: &str) {
        if let Ok(mut inner) = self.inner.lock() {
            if let Ok(next) = transition(&inner.state, AgentEvent::HumanPause) {
                inner.state = next;
                if let Some(ref mut paused) = inner.paused_goal {
                    paused.reason = self.privacy.redact_text(reason);
                }
            }
        }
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

    /// Benson-style Early Start: when partial voice transcript begins with a safe local
    /// app-open prefix (e.g. `"open notepad and ..."`), pre-launch once at `$0` before
    /// the user finishes speaking.
    pub fn try_early_start_partial(
        &self,
        partial: &str,
        source: TriggerSource,
        now_utc_secs: u64,
    ) -> Result<Option<String>, CoreError> {
        let trimmed = partial.trim();
        let lower = trimmed.to_ascii_lowercase();
        let rest = lower
            .strip_prefix("open ")
            .or_else(|| lower.strip_prefix("launch "));
        let Some(rest) = rest else {
            return Ok(None);
        };
        // Only trigger early start when followed by a clause connector ("and", "then", ",")
        // indicating the user is still speaking a longer multi-step instruction.
        let sep_idx = rest
            .find(" and ")
            .or_else(|| rest.find(" then "))
            .or_else(|| rest.find(','));
        let Some(idx) = sep_idx else {
            return Ok(None);
        };
        let app_name = rest[..idx].trim();
        if app_name.is_empty() || app_name.len() > 40 {
            return Ok(None);
        }
        {
            let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
            if inner.early_started_app.as_deref() == Some(app_name) {
                return Ok(None);
            }
            inner.early_started_app = Some(app_name.to_string());
        }
        let outcome = self.evaluate_and_execute(
            Action::OpenApp {
                app_id: app_name.to_string(),
            },
            source,
            now_utc_secs,
        )?;
        match outcome {
            ExecutionOutcome::Executed { .. } => Ok(Some(app_name.to_string())),
            ExecutionOutcome::NeedsConfirmation(_) => Ok(None),
        }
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

        {
            let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
            inner.paused_goal = None;
            inner.active_annotations.clear();
            inner.steering_queue.clear();
        }

        let bounded_steps = max_steps.clamp(1, MAX_MULTISTEP_TURNS);
        self.run_multistep_loop(
            command_text.to_string(),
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
        let mut steps_executed = 0usize;

        for step_idx in 0..(max_steps as usize) {
            // Drain any mid-task user steering instructions queued while executing.
            {
                if let Ok(mut inner) = self.inner.lock() {
                    if !inner.steering_queue.is_empty() {
                        for steer in inner.steering_queue.drain(..) {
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
                .check_domain_allowed(ui_tree.context.url_domain.as_deref())
                .map_err(|e| CoreError::Platform(PlatformError::PrivacyBlocked(e)))?;

            on_progress(AgentProgressEvent::StepStarted {
                step: step_idx + 1,
                max_steps: max_steps as usize,
                window_title: self.privacy.redact_text(&ui_tree.context.window_title),
            });

            // Capture redacted screenshot when available; fail-closed on PrivacyBlocked.
            let res_mode = if last_screen_changed {
                ResolutionMode::Routine
            } else {
                ResolutionMode::Detail
            };
            let vision_frame = match self.platform.capture_screenshot(&self.privacy, None) {
                Ok(buf) => match encode_screenshot_for_llm(&buf, res_mode, None) {
                    Ok(frame) => {
                        let changed = screen_changed(
                            last_dhash,
                            frame.dhash,
                            DEFAULT_SCREEN_CHANGE_THRESHOLD,
                        );
                        last_screen_changed = changed;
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
                },
                Err(PlatformError::PrivacyBlocked(pe)) => {
                    return Err(CoreError::Platform(PlatformError::PrivacyBlocked(pe)));
                }
                Err(_) => None,
            };

            let reservation = self.cost.reserve(estimated_cost_per_step, now_utc_secs)?;
            let active_cfg = match self.provider_config() {
                Ok(c) => c,
                Err(e) => {
                    let _ = self.cost.cancel(reservation);
                    return Err(e);
                }
            };
            let remaining = max_steps.saturating_sub(step_idx as u8);
            let req = match build_multimodal_plan_request(
                &active_cfg,
                &active_goal,
                Some(&ui_tree),
                vision_frame,
                &step_history,
                remaining,
            ) {
                Ok(r) => r,
                Err(e) => {
                    let _ = self.cost.cancel(reservation);
                    return Err(CoreError::Llm(e));
                }
            };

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

            // Network I/O runs completely lock-free.
            let resp = match self.llm_transport.plan(&req) {
                Ok(r) => r,
                Err(e) => {
                    let _ = self.cost.reconcile(reservation, None);
                    let safe_err = match e {
                        crate::llm::LlmError::Transport(msg) => {
                            crate::llm::LlmError::Transport(self.privacy.redact_text(&msg))
                        }
                        other => other,
                    };
                    let reason = self.privacy.redact_text(&safe_err.to_string());
                    self.transition_on_plan_failure(reason.clone());
                    on_progress(AgentProgressEvent::Failed { reason });
                    return Err(CoreError::Llm(safe_err));
                }
            };
            if let Err(e) = self.cost.reconcile(reservation, resp.actual_cost_micros) {
                let reason = self.privacy.redact_text(&e.to_string());
                self.transition_on_plan_failure(reason.clone());
                on_progress(AgentProgressEvent::Failed { reason });
                return Err(CoreError::Cost(e));
            }

            // Re-check generation after LLM returns in case human interrupted or nudged mouse.
            if self.platform.current_generation() != gen_before_plan {
                if max_steps > 1 {
                    let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
                    inner.paused_goal = Some(PausedGoal {
                        goal: active_goal,
                        source,
                        step_history,
                        remaining_steps: remaining,
                        last_dhash,
                        estimated_cost_per_step,
                        reason: "Paused by human input".into(),
                    });
                    if let Ok(next) = transition(&inner.state, AgentEvent::HumanPause) {
                        inner.state = next;
                    }
                    drop(inner);
                    on_progress(AgentProgressEvent::Paused {
                        reason: "Paused by human input".into(),
                        step: step_idx + 1,
                    });
                    return self.snapshot(now_utc_secs);
                }
                if let Ok(mut inner) = self.inner.lock() {
                    if let Ok(next) = transition(&inner.state, AgentEvent::GlobalKillSwitch) {
                        inner.state = next;
                    }
                }
                return Err(CoreError::InterruptedDuringPlanning);
            }

            let safe_reply = self.privacy.redact_text(&resp.assistant_reply);
            let actions = resp.all_actions();
            let annotations = resp.annotations.clone();

            {
                let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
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
                inner.state = transition(&inner.state, AgentEvent::ResetToIdle)?;
                drop(inner);
                on_progress(AgentProgressEvent::Completed {
                    reply: safe_reply,
                    steps_executed,
                });
                return self.snapshot(now_utc_secs);
            }

            for action in actions {
                let kind_name = action.kind_name();
                match self.evaluate_and_execute(action, source, now_utc_secs)? {
                    ExecutionOutcome::Executed { .. } => {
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
                    ExecutionOutcome::NeedsConfirmation(tok) => {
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
                }
            }

            if resp.done || step_idx + 1 >= max_steps as usize {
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
        let ctx = match self.platform.active_target_context() {
            Ok(c) => c,
            Err(e) => {
                self.transition_on_plan_failure(self.privacy.redact_text(&e.to_string()));
                return Err(CoreError::Platform(e));
            }
        };
        let gen_id = self.platform.current_generation();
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
            if matches!(inner.state, AgentState::Confirming { .. }) {
                inner.state = transition(&inner.state, AgentEvent::ConfirmationRejected)?;
            }
        }
        self.snapshot(now_utc_secs)
    }

    pub fn global_kill_switch(&self) {
        let _ = self
            .platform
            .handle_observed_input(ObservedInputEvent::DoubleEscape { tag: None });
        let _ = self.platform.release_all_modifiers_and_buttons();
        let _ = self.gate.revoke_all_pending();
        if let Ok(mut inner) = self.inner.lock() {
            inner.pending_confirmation = None;
            inner.partial_preview = None;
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
