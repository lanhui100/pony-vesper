//! Local Instant Fast-Path Router (zero AI credits), Shortcuts, Skills, and bounded Undo stack.

use std::collections::{HashMap, VecDeque};

use pony_vesper_safety::{Action, PrivacyShield, Reversibility};

pub const MAX_UNDO_ENTRIES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastPathPreview {
    pub matched_intent: String,
    pub will_use_llm: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FastPathCommand {
    Action(Action),
    UndoLast,
    Stop,
    Sleep,
}

#[derive(Debug, Default)]
pub struct FastPathRouter {
    shortcuts: HashMap<String, Vec<Action>>,
}

impl FastPathRouter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_shortcut(&mut self, phrase: impl Into<String>, actions: Vec<Action>) {
        self.shortcuts
            .insert(phrase.into().trim().to_ascii_lowercase(), actions);
    }

    /// Loads `$0` local voice shortcuts parsed from a `shortcuts.md` document.
    pub fn load_shortcuts_markdown(&mut self, markdown: &str) -> usize {
        let parsed = crate::shortcuts::parse_shortcuts_markdown(markdown);
        let count = parsed.len();
        for sc in parsed {
            self.register_shortcut(sc.trigger, sc.actions);
        }
        count
    }

    pub fn preview_partial(&self, partial_text: &str) -> Option<FastPathPreview> {
        let lower = partial_text.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        if lower.starts_with("open ")
            || lower.starts_with("scroll ")
            || lower == "undo"
            || lower == "stop"
            || lower == "sleep"
            || is_window_tiling_command(&lower)
            || crate::shortcuts::is_watch_command(&lower)
            || self.shortcuts.contains_key(&lower)
        {
            return Some(FastPathPreview {
                matched_intent: lower,
                will_use_llm: false,
            });
        }
        None
    }

    pub fn resolve_final(&self, text: &str) -> Option<Vec<FastPathCommand>> {
        let trimmed = text.trim();
        let lower = trimmed.to_ascii_lowercase();

        if lower == "stop" {
            return Some(vec![FastPathCommand::Stop]);
        }
        if lower == "sleep" {
            return Some(vec![FastPathCommand::Sleep]);
        }
        if lower == "undo" || lower == "undo that" {
            return Some(vec![FastPathCommand::UndoLast]);
        }
        if lower == "scroll down" {
            return Some(vec![FastPathCommand::Action(Action::Scroll {
                delta_x: 0,
                delta_y: -300,
            })]);
        }
        if lower == "scroll up" {
            return Some(vec![FastPathCommand::Action(Action::Scroll {
                delta_x: 0,
                delta_y: 300,
            })]);
        }
        if let Some(tiling_action) = resolve_window_tiling_action(&lower) {
            return Some(vec![FastPathCommand::Action(tiling_action)]);
        }
        if let Some(app) = lower.strip_prefix("open ") {
            let app_id = app.trim();
            if app_id.len() <= 64 && crate::shortcuts::is_valid_open_target(app_id) {
                return Some(vec![FastPathCommand::Action(Action::OpenApp {
                    app_id: app_id.to_string(),
                })]);
            }
        }
        if let Some(actions) = self.shortcuts.get(&lower) {
            return Some(
                actions
                    .iter()
                    .cloned()
                    .map(FastPathCommand::Action)
                    .collect(),
            );
        }
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UndoError {
    Empty,
    NotReversible { action_kind: &'static str },
}

impl std::fmt::Display for UndoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "undo stack is empty"),
            Self::NotReversible { action_kind } => {
                write!(f, "action `{action_kind}` is not reversible")
            }
        }
    }
}

impl std::error::Error for UndoError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoEntry {
    pub sanitized_description: String,
    pub inverse_action: Action,
}

/// Bounded Undo stack (FIFO eviction at `MAX_UNDO_ENTRIES`) that ONLY stores
/// explicitly reversible actions with redacted descriptions.
#[derive(Debug, Default)]
pub struct UndoStack {
    entries: VecDeque<UndoEntry>,
}

impl UndoStack {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(
        &mut self,
        action_kind: &'static str,
        reversibility: &Reversibility,
        description: &str,
        privacy: &PrivacyShield,
    ) -> Result<(), UndoError> {
        match reversibility {
            Reversibility::Reversible { inverse } => {
                if self.entries.len() >= MAX_UNDO_ENTRIES {
                    self.entries.pop_front();
                }
                self.entries.push_back(UndoEntry {
                    sanitized_description: privacy.redact_text(description),
                    inverse_action: (**inverse).clone(),
                });
                Ok(())
            }
            Reversibility::Irreversible => Err(UndoError::NotReversible { action_kind }),
        }
    }

    pub fn pop(&mut self) -> Result<UndoEntry, UndoError> {
        self.entries.pop_back().ok_or(UndoError::Empty)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn is_window_tiling_command(lower: &str) -> bool {
    resolve_window_tiling_action(lower).is_some()
}

fn resolve_window_tiling_action(lower: &str) -> Option<Action> {
    if matches!(
        lower,
        "snap left" | "tile left" | "dock left" | "左分屏" | "窗口左分屏"
    ) {
        #[cfg(target_os = "macos")]
        let modifiers = vec!["Ctrl".into(), "Alt".into()];
        #[cfg(not(target_os = "macos"))]
        let modifiers = vec!["Meta".into()];
        return Some(Action::PressKey {
            key: "Left".into(),
            modifiers,
        });
    }
    if matches!(
        lower,
        "snap right" | "tile right" | "dock right" | "右分屏" | "窗口右分屏"
    ) {
        #[cfg(target_os = "macos")]
        let modifiers = vec!["Ctrl".into(), "Alt".into()];
        #[cfg(not(target_os = "macos"))]
        let modifiers = vec!["Meta".into()];
        return Some(Action::PressKey {
            key: "Right".into(),
            modifiers,
        });
    }
    if matches!(lower, "maximize" | "maximize window" | "最大化") {
        #[cfg(target_os = "macos")]
        return Some(Action::PressKey {
            key: "f".into(),
            modifiers: vec!["Ctrl".into(), "Cmd".into()],
        });
        #[cfg(not(target_os = "macos"))]
        return Some(Action::PressKey {
            key: "Up".into(),
            modifiers: vec!["Meta".into()],
        });
    }
    if matches!(lower, "minimize" | "minimize window" | "最小化") {
        #[cfg(target_os = "macos")]
        return Some(Action::PressKey {
            key: "m".into(),
            modifiers: vec!["Cmd".into()],
        });
        #[cfg(not(target_os = "macos"))]
        return Some(Action::PressKey {
            key: "Down".into(),
            modifiers: vec!["Meta".into()],
        });
    }
    if matches!(lower, "switch window" | "切换窗口") {
        #[cfg(target_os = "macos")]
        let modifiers = vec!["Cmd".into()];
        #[cfg(not(target_os = "macos"))]
        let modifiers = vec!["Alt".into()];
        return Some(Action::PressKey {
            key: "Tab".into(),
            modifiers,
        });
    }
    None
}
