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
    build_plan_request, is_zdr_verified_endpoint, strip_url_query_and_fragment, LlmError,
    LlmTransport, ProviderConfig,
};
use crate::router::{FastPathCommand, FastPathPreview, FastPathRouter, UndoError, UndoStack};
use crate::state_machine::{transition, AgentEvent, AgentState, TransitionError};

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

        // Fail-closed PrivacyShield check BEFORE reserving cost or calling LLM.
        let gen_before_plan = self.platform.current_generation();
        let ui_tree = self.platform.read_ui_tree(&self.privacy)?;

        // Reserve budget & validate ZDR request BEFORE entering Planning state so
        // pre-flight errors never leave the engine stuck in Planning.
        let reservation = self.cost.reserve(estimated_max_cost_micros, now_utc_secs)?;
        let active_cfg = match self.provider_config() {
            Ok(c) => c,
            Err(e) => {
                let _ = self.cost.cancel(reservation);
                return Err(e);
            }
        };
        let req = match build_plan_request(&active_cfg, command_text, Some(&ui_tree)) {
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
                self.transition_on_plan_failure(self.privacy.redact_text(&safe_err.to_string()));
                return Err(CoreError::Llm(safe_err));
            }
        };
        if let Err(e) = self.cost.reconcile(reservation, resp.actual_cost_micros) {
            self.transition_on_plan_failure(self.privacy.redact_text(&e.to_string()));
            return Err(CoreError::Cost(e));
        }

        // Re-check generation after LLM returns in case human triggered KillSwitch/Interrupt.
        if self.platform.current_generation() != gen_before_plan {
            if let Ok(mut inner) = self.inner.lock() {
                if let Ok(next) = transition(&inner.state, AgentEvent::GlobalKillSwitch) {
                    inner.state = next;
                }
            }
            return Err(CoreError::InterruptedDuringPlanning);
        }

        {
            let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
            inner.last_reply = self.privacy.redact_text(&resp.assistant_reply);
        }

        if let Some(action) = resp.proposed_action {
            self.evaluate_and_execute(action, source, now_utc_secs)?;
        } else {
            let mut inner = self.inner.lock().map_err(|_| CoreError::LockPoisoned)?;
            inner.state = transition(&inner.state, AgentEvent::ResetToIdle)?;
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
