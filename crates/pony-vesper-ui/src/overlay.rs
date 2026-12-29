//! Click-through transparent overlay canvas state (bounded annotations with TTL expiry).

use pony_vesper_safety::PrivacyShield;

pub const MAX_OVERLAY_ANNOTATIONS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverlayRect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayAnnotation {
    pub id: u64,
    pub rect: OverlayRect,
    pub label_redacted: String,
    pub expires_at_utc_secs: u64,
}

#[derive(Debug, Default, Clone)]
pub struct OverlayCanvasModel {
    next_id: u64,
    annotations: Vec<OverlayAnnotation>,
}

impl OverlayCanvasModel {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(
        &mut self,
        rect: OverlayRect,
        label: &str,
        expires_at_utc_secs: u64,
        privacy: &PrivacyShield,
    ) -> u64 {
        if self.annotations.len() >= MAX_OVERLAY_ANNOTATIONS {
            self.annotations.remove(0);
        }
        self.next_id = self.next_id.saturating_add(1);
        let id = self.next_id;
        self.annotations.push(OverlayAnnotation {
            id,
            rect,
            label_redacted: privacy.redact_text(label),
            expires_at_utc_secs,
        });
        id
    }

    pub fn prune_expired(&mut self, now_utc_secs: u64) {
        self.annotations
            .retain(|a| a.expires_at_utc_secs > now_utc_secs);
    }

    pub fn clear(&mut self) {
        self.annotations.clear();
    }

    pub fn annotations(&self) -> &[OverlayAnnotation] {
        &self.annotations
    }
}
