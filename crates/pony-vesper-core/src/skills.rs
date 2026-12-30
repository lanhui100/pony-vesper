//! Voice-recorded `$0` Skills & 3x repetition auto-suggestion store (pure `std`).
//!
//! Security & privacy invariants:
//! - Every recorded `TypeText` payload is redacted via `PrivacyShield::redact_text` before storage;
//!   actions performed while a password field is focused are NEVER recorded.
//! - Playback always yields standard `pony_vesper_safety::Action` values that flow through
//!   `SafetyGate::evaluate`, `PrivacyShield`, and `InputGuard` (no security bypass).
//! - All collections are strictly bounded (`MAX_SAVED_SKILLS`, `MAX_SKILL_ACTIONS`,
//!   `MAX_TRACKED_TASK_PATTERNS`).

use std::collections::HashMap;

use pony_vesper_safety::{Action, PrivacyShield};

/// Hard upper bound on saved voice-recorded skills.
pub const MAX_SAVED_SKILLS: usize = 64;
/// Hard upper bound on actions recorded in a single skill.
pub const MAX_SKILL_ACTIONS: usize = 16;
/// Hard upper bound on tracked recurring task patterns.
pub const MAX_TRACKED_TASK_PATTERNS: usize = 64;
/// Number of identical completed tasks before automatically suggesting saving as a Skill.
pub const SKILL_SUGGEST_THRESHOLD: u8 = 3;

/// A reusable `$0` local skill recorded from a completed task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedSkill {
    pub name: String,
    pub trigger: String,
    pub actions: Vec<Action>,
    pub created_at_secs: u64,
    pub use_count: u32,
}

/// An automatic suggestion emitted after the user repeats the same task 3 times.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillSuggestion {
    pub suggested_name: String,
    pub goal_summary: String,
    pub repeat_count: u8,
    pub actions: Vec<Action>,
}

/// Voice/text commands for creating, deleting, or accepting `$0` Skills.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkillVoiceCommand {
    /// `"save that as a skill called <name>"`
    SaveLastAs(String),
    /// `"delete skill <name>"`
    DeleteSkill(String),
    /// `"save that skill"` / `"yes save skill"` (accepts pending 3x suggestion)
    AcceptSuggestion(Option<String>),
    /// `"dismiss skill suggestion"` / `"no thanks"` (only consumed when a suggestion is pending)
    DismissSuggestion,
}

/// Parses a user utterance into a [`SkillVoiceCommand`] if it matches a skill management phrase.
pub fn parse_skill_voice_command(raw: &str) -> Option<SkillVoiceCommand> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 200 || trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    let clean = trimmed
        .trim_end_matches(['.', '!', '?', '。', '！', '？'])
        .trim();
    let lower = clean.to_ascii_lowercase();

    for prefix in [
        "save that as a skill called ",
        "save this as a skill called ",
        "save as a skill called ",
        "save that as a skill named ",
        "save that as skill ",
        "save skill ",
        "把刚才的保存为技能 ",
        "保存为技能 ",
    ] {
        if lower.starts_with(prefix) {
            let name = clean[prefix.len()..]
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim();
            if is_valid_skill_name(name) {
                return Some(SkillVoiceCommand::SaveLastAs(name.to_string()));
            }
            return None;
        }
    }

    for prefix in [
        "delete skill ",
        "remove skill ",
        "forget skill ",
        "删除技能 ",
    ] {
        if lower.starts_with(prefix) {
            let name = clean[prefix.len()..]
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim();
            if is_valid_skill_name(name) {
                return Some(SkillVoiceCommand::DeleteSkill(name.to_string()));
            }
            return None;
        }
    }

    if matches!(
        lower.as_str(),
        "yes save skill"
            | "yes, save skill"
            | "save that skill"
            | "accept skill suggestion"
            | "保存这个技能"
            | "保存技能"
    ) {
        return Some(SkillVoiceCommand::AcceptSuggestion(None));
    }

    if matches!(
        lower.as_str(),
        "dismiss skill suggestion"
            | "skip skill suggestion"
            | "no thanks"
            | "不用了"
            | "忽略技能建议"
    ) {
        return Some(SkillVoiceCommand::DismissSuggestion);
    }

    None
}

fn is_valid_skill_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && !name.chars().any(|c| c.is_control())
}

fn sanitize_recorded_actions(actions: &[Action], privacy: &PrivacyShield) -> Vec<Action> {
    actions
        .iter()
        .take(MAX_SKILL_ACTIONS)
        .cloned()
        .map(|act| match act {
            Action::TypeText { text } => Action::TypeText {
                text: privacy.redact_text(&text),
            },
            other => other,
        })
        .collect()
}

fn normalize_goal_pattern(goal: &str) -> String {
    goal.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .trim_end_matches(['.', '!', '?', '。', '！', '？'])
        .trim()
        .to_ascii_lowercase()
}

fn derive_suggested_name(normalized_goal: &str) -> String {
    let words: Vec<&str> = normalized_goal.split_whitespace().take(4).collect();
    let joined = words.join(" ");
    if joined.len() <= 48 {
        return joined;
    }
    let mut end = 0usize;
    for (idx, ch) in joined.char_indices() {
        let next = idx + ch.len_utf8();
        if next > 48 {
            break;
        }
        end = next;
    }
    joined[..end].trim().to_string()
}

/// Bounded in-memory store for voice-recorded `$0` skills and 3x repetition suggestions.
#[derive(Debug, Default)]
pub struct SkillStore {
    skills: Vec<SavedSkill>,
    last_executed_actions: Vec<Action>,
    task_patterns: HashMap<String, (u8, Vec<Action>)>,
    pending_suggestion: Option<SkillSuggestion>,
}

impl SkillStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a completed task's executed actions (redacted) and returns a [`SkillSuggestion`]
    /// if the same normalized goal has now been completed `SKILL_SUGGEST_THRESHOLD` (3) times
    /// and is not already saved as a skill.
    pub fn record_completed_task(
        &mut self,
        goal: &str,
        actions: &[Action],
        privacy: &PrivacyShield,
    ) -> Option<SkillSuggestion> {
        let sanitized = sanitize_recorded_actions(actions, privacy);
        if sanitized.is_empty() {
            return None;
        }
        self.last_executed_actions = sanitized.clone();

        let safe_goal = privacy.redact_text(goal);
        let pattern = normalize_goal_pattern(&safe_goal);
        if pattern.is_empty() || pattern.len() > 160 {
            return None;
        }
        // Do not suggest if already saved under this trigger.
        if self.skills.iter().any(|s| s.trigger == pattern) {
            return None;
        }

        if !self.task_patterns.contains_key(&pattern)
            && self.task_patterns.len() >= MAX_TRACKED_TASK_PATTERNS
        {
            if let Some(evict_key) = self.task_patterns.keys().next().cloned() {
                self.task_patterns.remove(&evict_key);
            }
        }
        let entry = self
            .task_patterns
            .entry(pattern.clone())
            .or_insert_with(|| (0, Vec::new()));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = sanitized.clone();

        if entry.0 == SKILL_SUGGEST_THRESHOLD {
            let suggestion = SkillSuggestion {
                suggested_name: derive_suggested_name(&pattern),
                goal_summary: safe_goal,
                repeat_count: entry.0,
                actions: sanitized,
            };
            self.pending_suggestion = Some(suggestion.clone());
            return Some(suggestion);
        }
        None
    }

    /// Saves the most recently completed task's actions as a named `$0` Skill.
    pub fn save_last_as_skill(
        &mut self,
        raw_name: &str,
        now_utc_secs: u64,
        privacy: &PrivacyShield,
    ) -> Result<SavedSkill, &'static str> {
        if self.last_executed_actions.is_empty() {
            return Err("No recent completed actions to save as a skill.");
        }
        let actions = self.last_executed_actions.clone();
        self.save_skill_with_actions(raw_name, actions, now_utc_secs, privacy)
    }

    /// Saves an explicit action sequence as a named `$0` Skill.
    pub fn save_skill_with_actions(
        &mut self,
        raw_name: &str,
        actions: Vec<Action>,
        now_utc_secs: u64,
        privacy: &PrivacyShield,
    ) -> Result<SavedSkill, &'static str> {
        let safe_name = privacy.redact_text(raw_name).trim().to_string();
        if !is_valid_skill_name(&safe_name) {
            return Err("Skill name must be 1–64 characters without control characters.");
        }
        let sanitized = sanitize_recorded_actions(&actions, privacy);
        if sanitized.is_empty() {
            return Err("Skill must contain at least one action.");
        }
        let trigger = safe_name.to_ascii_lowercase();
        if let Some(existing) = self.skills.iter_mut().find(|s| s.trigger == trigger) {
            existing.name = safe_name;
            existing.actions = sanitized;
            existing.created_at_secs = now_utc_secs;
            return Ok(existing.clone());
        }
        if self.skills.len() >= MAX_SAVED_SKILLS {
            self.skills.remove(0);
        }
        let skill = SavedSkill {
            name: safe_name,
            trigger,
            actions: sanitized,
            created_at_secs: now_utc_secs,
            use_count: 0,
        };
        self.skills.push(skill.clone());
        Ok(skill)
    }

    /// Accepts the pending 3x-repetition suggestion, optionally overriding its name.
    pub fn accept_pending_suggestion(
        &mut self,
        custom_name: Option<&str>,
        now_utc_secs: u64,
        privacy: &PrivacyShield,
    ) -> Result<SavedSkill, &'static str> {
        let suggestion = self
            .pending_suggestion
            .take()
            .ok_or("No pending skill suggestion to save.")?;
        let name = custom_name.unwrap_or(&suggestion.suggested_name);
        self.save_skill_with_actions(name, suggestion.actions, now_utc_secs, privacy)
    }

    pub fn dismiss_pending_suggestion(&mut self) -> bool {
        self.pending_suggestion.take().is_some()
    }

    pub fn pending_suggestion(&self) -> Option<&SkillSuggestion> {
        self.pending_suggestion.as_ref()
    }

    pub fn delete_skill(&mut self, raw_name: &str) -> bool {
        let needle = raw_name.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return false;
        }
        let before = self.skills.len();
        self.skills.retain(|s| s.trigger != needle);
        self.skills.len() < before
    }

    /// Resolves a `$0` skill by exact trigger or `"run skill <name>"` / `"运行技能 <name>"`.
    pub fn resolve_skill(&mut self, utterance: &str) -> Option<Vec<Action>> {
        let clean = utterance
            .trim()
            .trim_end_matches(['.', '!', '?', '。', '！', '？'])
            .trim()
            .to_ascii_lowercase();
        if clean.is_empty() {
            return None;
        }
        let candidate = clean
            .strip_prefix("run skill ")
            .or_else(|| clean.strip_prefix("run the skill "))
            .or_else(|| clean.strip_prefix("运行技能 "))
            .unwrap_or(&clean)
            .trim();
        let skill = self.skills.iter_mut().find(|s| s.trigger == candidate)?;
        skill.use_count = skill.use_count.saturating_add(1);
        Some(skill.actions.clone())
    }

    pub fn list_skills(&self) -> Vec<SavedSkill> {
        self.skills.clone()
    }

    pub fn len(&self) -> usize {
        self.skills.len()
    }

    pub fn is_empty(&self) -> bool {
        self.skills.is_empty()
    }
}
