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
            || resolve_tab_position_action(&lower).is_some()
            || resolve_switch_back_app_action(&lower).is_some()
            || crate::shortcuts::parse_meta_control_command(&lower).is_some()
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
        if let Some(tab_action) = resolve_tab_position_action(&lower) {
            return Some(vec![FastPathCommand::Action(tab_action)]);
        }
        if let Some(switch_action) = resolve_switch_back_app_action(&lower) {
            return Some(vec![FastPathCommand::Action(switch_action)]);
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

fn tab_modifier() -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        vec!["Cmd".into()]
    }
    #[cfg(not(target_os = "macos"))]
    {
        vec!["Ctrl".into()]
    }
}

/// Resolves `$0` local tab-by-position voice commands (e.g. `"go to the second tab"`,
/// `"open the last terminal tab"`, `"tab 3"`, `"next tab"`, `"切到第二个标签页"`).
fn resolve_tab_position_action(raw_lower: &str) -> Option<Action> {
    let lower = raw_lower
        .trim()
        .trim_end_matches(['.', '!', '?', '。', '！', '？'])
        .trim();

    if matches!(
        lower,
        "next tab" | "go to next tab" | "switch to next tab" | "下一个标签页" | "下个标签页"
    ) {
        return Some(Action::PressKey {
            key: "Tab".into(),
            modifiers: vec!["Ctrl".into()],
        });
    }
    if matches!(
        lower,
        "previous tab"
            | "prev tab"
            | "go to previous tab"
            | "switch to previous tab"
            | "上一个标签页"
            | "上个标签页"
    ) {
        return Some(Action::PressKey {
            key: "Tab".into(),
            modifiers: vec!["Ctrl".into(), "Shift".into()],
        });
    }

    // Must explicitly refer to a tab (English or Chinese)
    let is_en_tab = lower.ends_with(" tab") || lower.starts_with("tab ") || lower.contains(" tab ");
    let is_zh_tab = lower.contains("标签页") || lower.contains("标签");
    if !is_en_tab && !is_zh_tab {
        return None;
    }

    // Check explicit "last ... tab" / "最后一个标签页" -> shortcut digit 9
    if lower.contains("last ") || lower.contains("最后一个") || lower.contains("末尾") {
        return Some(Action::PressKey {
            key: "9".into(),
            modifiers: tab_modifier(),
        });
    }

    let digit = if lower.contains("first")
        || lower.contains("1st")
        || lower.contains("第一")
        || lower.contains("第1")
        || lower.ends_with("tab 1")
        || lower == "tab 1"
    {
        Some("1")
    } else if lower.contains("second")
        || lower.contains("2nd")
        || lower.contains("第二")
        || lower.contains("第2")
        || lower.ends_with("tab 2")
        || lower == "tab 2"
    {
        Some("2")
    } else if lower.contains("third")
        || lower.contains("3rd")
        || lower.contains("第三")
        || lower.contains("第3")
        || lower.ends_with("tab 3")
        || lower == "tab 3"
    {
        Some("3")
    } else if lower.contains("fourth")
        || lower.contains("4th")
        || lower.contains("第四")
        || lower.contains("第4")
        || lower.ends_with("tab 4")
        || lower == "tab 4"
    {
        Some("4")
    } else if lower.contains("fifth")
        || lower.contains("5th")
        || lower.contains("第五")
        || lower.contains("第5")
        || lower.ends_with("tab 5")
        || lower == "tab 5"
    {
        Some("5")
    } else if lower.contains("sixth")
        || lower.contains("6th")
        || lower.contains("第六")
        || lower.contains("第6")
        || lower.ends_with("tab 6")
        || lower == "tab 6"
    {
        Some("6")
    } else if lower.contains("seventh")
        || lower.contains("7th")
        || lower.contains("第七")
        || lower.contains("第7")
        || lower.ends_with("tab 7")
        || lower == "tab 7"
    {
        Some("7")
    } else if lower.contains("eighth")
        || lower.contains("8th")
        || lower.contains("第八")
        || lower.contains("第8")
        || lower.ends_with("tab 8")
        || lower == "tab 8"
    {
        Some("8")
    } else if lower.contains("ninth")
        || lower.contains("9th")
        || lower.contains("第九")
        || lower.contains("第9")
        || lower.ends_with("tab 9")
        || lower == "tab 9"
    {
        Some("9")
    } else {
        None
    };

    digit.map(|k| Action::PressKey {
        key: k.into(),
        modifiers: tab_modifier(),
    })
}

/// Resolves `$0` app switch-back phrases (e.g. `"switch back to vscode"`, `"go back to terminal"`).
fn resolve_switch_back_app_action(raw_lower: &str) -> Option<Action> {
    let lower = raw_lower
        .trim()
        .trim_end_matches(['.', '!', '?', '。', '！', '？'])
        .trim();
    for prefix in [
        "switch back to ",
        "go back to ",
        "back to ",
        "switch to ",
        "切回 ",
        "切回到 ",
        "切换到 ",
    ] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            let app_id = rest
                .trim()
                .strip_prefix("the ")
                .unwrap_or(rest.trim())
                .trim();
            if !app_id.is_empty()
                && app_id.len() <= 64
                && !app_id.contains("tab")
                && !app_id.contains("标签")
                && crate::shortcuts::is_valid_open_target(app_id)
            {
                return Some(Action::OpenApp {
                    app_id: app_id.to_string(),
                });
            }
        }
    }
    None
}
