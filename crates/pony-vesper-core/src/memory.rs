//! Opt-in, utterance-only Personal Memory store (pure `std`).
//!
//! Privacy & safety invariants:
//! - Strictly opt-in (`enabled: false` by default): `render_for_prompt()` returns `None`
//!   unless the user has explicitly opted in.
//! - Utterance-only provenance (`MemoryOrigin::UserUtterance`): NEVER ingests screenshots,
//!   OCR text, window titles, or UI accessibility trees.
//! - Every entry is redacted via `PrivacyShield::redact_text` BEFORE storage, stripped of
//!   control characters, byte-bounded (`MAX_MEMORY_TEXT_BYTES`), and capped at
//!   `MAX_PERSONAL_MEMORIES`.
//! - Every mutation (add, forget, delete) is visible and undoable via `undo_last()`.

use std::collections::VecDeque;

use pony_vesper_safety::PrivacyShield;

/// Hard upper bound on stored personal memory entries.
pub const MAX_PERSONAL_MEMORIES: usize = 64;
/// Hard upper bound on UTF-8 bytes per personal memory entry.
pub const MAX_MEMORY_TEXT_BYTES: usize = 240;
/// Hard upper bound on undoable memory operations.
pub const MAX_MEMORY_UNDO: usize = 32;

/// Provenance tag guaranteeing memories originate strictly from user utterances.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryOrigin {
    UserUtterance,
}

/// A single visible, redacted personal memory item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryEntry {
    pub id: u64,
    pub text_redacted: String,
    pub created_at_secs: u64,
    pub origin: MemoryOrigin,
}

#[derive(Debug, Clone)]
enum MemoryUndoOp {
    Added { id: u64 },
    Removed { entries: Vec<MemoryEntry> },
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    s[..end].trim().to_string()
}

/// Opt-in, visible, undoable personal memory store backed strictly by user utterances.
#[derive(Debug, Default)]
pub struct PersonalMemoryStore {
    enabled: bool,
    next_id: u64,
    entries: Vec<MemoryEntry>,
    undo_stack: VecDeque<MemoryUndoOp>,
}

impl PersonalMemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    fn push_undo(&mut self, op: MemoryUndoOp) {
        if self.undo_stack.len() >= MAX_MEMORY_UNDO {
            self.undo_stack.pop_front();
        }
        self.undo_stack.push_back(op);
    }

    /// Stores a fact explicitly spoken by the user (redacted via `PrivacyShield`).
    /// Never accepts screen/UI data.
    pub fn remember_utterance(
        &mut self,
        raw_utterance: &str,
        now_utc_secs: u64,
        privacy: &PrivacyShield,
    ) -> Result<MemoryEntry, &'static str> {
        let redacted = privacy.redact_text(raw_utterance);
        let cleaned = redacted.trim();
        if cleaned.is_empty() || cleaned.chars().any(|c| c.is_control()) {
            return Err("Memory text cannot be empty or contain control characters.");
        }
        let bounded = truncate_utf8_bytes(cleaned, MAX_MEMORY_TEXT_BYTES);
        if bounded.is_empty() {
            return Err("Memory text is empty after sanitization.");
        }
        let lower = bounded.to_ascii_lowercase();
        if let Some(existing) = self
            .entries
            .iter()
            .find(|e| e.text_redacted.to_ascii_lowercase() == lower)
        {
            return Ok(existing.clone());
        }
        if self.entries.len() >= MAX_PERSONAL_MEMORIES {
            self.entries.remove(0);
        }
        self.next_id = self.next_id.saturating_add(1);
        let entry = MemoryEntry {
            id: self.next_id,
            text_redacted: bounded,
            created_at_secs: now_utc_secs,
            origin: MemoryOrigin::UserUtterance,
        };
        self.entries.push(entry.clone());
        self.push_undo(MemoryUndoOp::Added { id: entry.id });
        Ok(entry)
    }

    /// Removes all entries matching `query` (case-insensitive substring), recording undo state.
    pub fn forget_matching(&mut self, query: &str) -> usize {
        let needle = query.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return 0;
        }
        let mut removed = Vec::new();
        let mut kept = Vec::with_capacity(self.entries.len());
        for entry in self.entries.drain(..) {
            if entry.text_redacted.to_ascii_lowercase().contains(&needle) {
                removed.push(entry);
            } else {
                kept.push(entry);
            }
        }
        self.entries = kept;
        let count = removed.len();
        if count > 0 {
            self.push_undo(MemoryUndoOp::Removed { entries: removed });
        }
        count
    }

    /// Deletes a single memory entry by ID, recording undo state.
    pub fn delete_by_id(&mut self, id: u64) -> bool {
        let Some(pos) = self.entries.iter().position(|e| e.id == id) else {
            return false;
        };
        let entry = self.entries.remove(pos);
        self.push_undo(MemoryUndoOp::Removed {
            entries: vec![entry],
        });
        true
    }

    /// Undoes the most recent memory addition or removal.
    pub fn undo_last(&mut self) -> bool {
        let Some(op) = self.undo_stack.pop_back() else {
            return false;
        };
        match op {
            MemoryUndoOp::Added { id } => {
                let before = self.entries.len();
                self.entries.retain(|e| e.id != id);
                self.entries.len() < before
            }
            MemoryUndoOp::Removed { entries } => {
                for e in entries {
                    if self.entries.len() >= MAX_PERSONAL_MEMORIES {
                        self.entries.remove(0);
                    }
                    if !self.entries.iter().any(|cur| cur.id == e.id) {
                        self.entries.push(e);
                    }
                }
                self.entries.sort_by_key(|e| e.id);
                true
            }
        }
    }

    pub fn clear_all(&mut self) {
        self.entries.clear();
        self.undo_stack.clear();
    }

    pub fn entries(&self) -> Vec<MemoryEntry> {
        self.entries.clone()
    }

    /// Renders a compact, redacted user-memory context block for LLM planning ONLY when
    /// the user has explicitly opted in (`enabled == true`).
    pub fn render_for_prompt(&self) -> Option<String> {
        if !self.enabled || self.entries.is_empty() {
            return None;
        }
        let mut out = String::from("[USER_PERSONAL_MEMORY (utterance-only, opt-in)]:\n");
        for entry in &self.entries {
            out.push_str("- ");
            out.push_str(&entry.text_redacted);
            out.push('\n');
        }
        Some(out)
    }
}
