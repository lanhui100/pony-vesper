//! Table-driven AgentLoop state machine with explicit timeout, error, and kill-switch edges.

use std::fmt;

pub const MAX_TOCTOU_RETRIES: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentState {
    Idle,
    Listening,
    Planning {
        retries: u8,
    },
    Confirming {
        token_id: String,
        expires_at_secs: u64,
    },
    Executing {
        generation_id: u64,
    },
    Paused,
    Interrupted,
    Done,
    Failed {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentEvent {
    Wake,
    StartPlanning,
    PlanRetryOnToctou,
    PlanTimeout,
    PlanFailed {
        reason: String,
    },
    RequireConfirmation {
        token_id: String,
        expires_at_secs: u64,
    },
    ConfirmationApproved {
        generation_id: u64,
    },
    ConfirmationRejected,
    ConfirmationTimeout,
    StartExecuting {
        generation_id: u64,
    },
    ExecutionComplete,
    ExecutionFailed {
        reason: String,
    },
    HumanPause,
    Resume,
    HumanInterrupt,
    GlobalKillSwitch,
    ResetToIdle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitionError {
    IllegalTransition { state: String, event: String },
    RetryLimitExceeded { max: u8 },
}

impl fmt::Display for TransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IllegalTransition { state, event } => {
                write!(f, "illegal transition from {state} on {event}")
            }
            Self::RetryLimitExceeded { max } => {
                write!(f, "TOCTOU replan retry limit exceeded (max {max})")
            }
        }
    }
}

impl std::error::Error for TransitionError {}

/// Exhaustive table-driven state transition function.
pub fn transition(state: &AgentState, event: AgentEvent) -> Result<AgentState, TransitionError> {
    // GlobalKillSwitch and ResetToIdle are valid from EVERY state.
    match event {
        AgentEvent::GlobalKillSwitch => return Ok(AgentState::Interrupted),
        AgentEvent::ResetToIdle => return Ok(AgentState::Idle),
        _ => {}
    }

    match (state, event) {
        (
            AgentState::Idle
            | AgentState::Done
            | AgentState::Interrupted
            | AgentState::Failed { .. },
            AgentEvent::Wake,
        ) => Ok(AgentState::Listening),
        (
            AgentState::Idle
            | AgentState::Listening
            | AgentState::Done
            | AgentState::Interrupted
            | AgentState::Failed { .. },
            AgentEvent::StartPlanning,
        ) => Ok(AgentState::Planning { retries: 0 }),
        (AgentState::Planning { retries }, AgentEvent::PlanRetryOnToctou) => {
            if *retries >= MAX_TOCTOU_RETRIES {
                Err(TransitionError::RetryLimitExceeded {
                    max: MAX_TOCTOU_RETRIES,
                })
            } else {
                Ok(AgentState::Planning {
                    retries: retries + 1,
                })
            }
        }
        (AgentState::Planning { .. }, AgentEvent::PlanTimeout) => Ok(AgentState::Failed {
            reason: "planning timed out".into(),
        }),
        (AgentState::Planning { .. }, AgentEvent::PlanFailed { reason }) => {
            Ok(AgentState::Failed { reason })
        }
        (
            AgentState::Planning { .. },
            AgentEvent::RequireConfirmation {
                token_id,
                expires_at_secs,
            },
        ) => Ok(AgentState::Confirming {
            token_id,
            expires_at_secs,
        }),
        (
            AgentState::Planning { .. } | AgentState::Listening,
            AgentEvent::StartExecuting { generation_id },
        ) => Ok(AgentState::Executing { generation_id }),
        (AgentState::Confirming { .. }, AgentEvent::ConfirmationApproved { generation_id }) => {
            Ok(AgentState::Executing { generation_id })
        }
        (AgentState::Confirming { .. }, AgentEvent::ConfirmationRejected) => {
            Ok(AgentState::Interrupted)
        }
        (AgentState::Confirming { .. }, AgentEvent::ConfirmationTimeout) => {
            Ok(AgentState::Failed {
                reason: "confirmation timed out (fail-closed)".into(),
            })
        }
        (AgentState::Executing { .. }, AgentEvent::ExecutionComplete) => Ok(AgentState::Done),
        (
            AgentState::Executing { .. } | AgentState::Confirming { .. },
            AgentEvent::ExecutionFailed { reason },
        ) => Ok(AgentState::Failed { reason }),
        (
            AgentState::Executing { .. }
            | AgentState::Planning { .. }
            | AgentState::Done
            | AgentState::Listening,
            AgentEvent::HumanPause,
        ) => Ok(AgentState::Paused),
        (AgentState::Paused, AgentEvent::Resume) => Ok(AgentState::Listening),
        (
            AgentState::Listening
            | AgentState::Planning { .. }
            | AgentState::Confirming { .. }
            | AgentState::Executing { .. }
            | AgentState::Paused,
            AgentEvent::HumanInterrupt,
        ) => Ok(AgentState::Interrupted),
        (s, e) => Err(TransitionError::IllegalTransition {
            state: format!("{s:?}"),
            event: format!("{e:?}"),
        }),
    }
}
