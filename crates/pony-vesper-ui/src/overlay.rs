//! Click-through transparent overlay canvas state:
//! - Bounded up to 100 annotations (persistent across app switches until dismissed/cleared, or TTL-expiring).
//! - Drag-to-move (`move_by`) and single-item dismiss (`dismiss`).
//! - Adaptive black/white contrast selection (`adaptive_contrast_rgb`) based on Rec. 709 luminance.
//! - `$0` local voice-driven `GuideSession` (`next` / `back` / `done` / `clear the drawings`).

use pony_vesper_core::{AnnotationKind, GuideAnnotation};
use pony_vesper_safety::PrivacyShield;

pub const MAX_OVERLAY_ANNOTATIONS: usize = 100;
pub const MAX_ANIMATION_FRAMES: usize = 60;
pub const MIN_FRAME_INTERVAL_MS: u64 = 16;
pub const MAX_FRAME_INTERVAL_MS: u64 = 2_000;

/// Adaptive black/white ink color (`0x111111` on light backgrounds, `0xFFFFFF` on dark backgrounds)
/// using Rec. 709 integer relative luminance.
pub fn adaptive_contrast_rgb(bg_r: u8, bg_g: u8, bg_b: u8) -> u32 {
    let luma =
        (2126u32 * u32::from(bg_r) + 7152u32 * u32::from(bg_g) + 722u32 * u32::from(bg_b)) / 10_000;
    if luma >= 140 {
        0x111111
    } else {
        0xFFFFFF
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuideVoiceCommand {
    Next,
    Back,
    Done,
    ClearDrawings,
}

/// Parses `$0` local voice/text commands for step-by-step Guide navigation and clearing drawings.
pub fn parse_guide_voice_command(raw: &str) -> Option<GuideVoiceCommand> {
    let norm: String = raw
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| !matches!(c, '.' | '!' | '?' | ',' | '。' | '！' | '？' | '，'))
        .collect();
    let trimmed = norm.trim();
    match trimmed {
        "next" | "next step" | "continue guide" | "下一步" | "下一个" | "继续引导" => {
            Some(GuideVoiceCommand::Next)
        }
        "back" | "previous" | "previous step" | "go back" | "上一步" | "上一个" | "返回上一步" => {
            Some(GuideVoiceCommand::Back)
        }
        "done" | "finish guide" | "stop guide" | "exit guide" | "完成" | "结束引导"
        | "退出引导" => Some(GuideVoiceCommand::Done),
        "clear drawings"
        | "clear the drawings"
        | "clear annotations"
        | "clear screen drawings"
        | "清除标注"
        | "清除画图"
        | "清除屏幕标注" => Some(GuideVoiceCommand::ClearDrawings),
        _ => None,
    }
}

/// Local `$0` step-by-step Guide session navigated immediately via `next` / `back` / `done`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GuideSession {
    steps: Vec<GuideAnnotation>,
    current_index: usize,
}

impl GuideSession {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn start(&mut self, steps: Vec<GuideAnnotation>) {
        self.steps = steps.into_iter().take(MAX_OVERLAY_ANNOTATIONS).collect();
        self.current_index = 0;
    }

    pub fn is_active(&self) -> bool {
        !self.steps.is_empty()
    }

    pub fn len(&self) -> usize {
        self.steps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    pub fn current_index(&self) -> Option<usize> {
        if self.steps.is_empty() {
            None
        } else {
            Some(self.current_index)
        }
    }

    pub fn current_step(&self) -> Option<&GuideAnnotation> {
        self.steps.get(self.current_index)
    }

    /// Advances to the next step; returns `false` if already at the last step or inactive.
    pub fn advance(&mut self) -> bool {
        if self.current_index + 1 < self.steps.len() {
            self.current_index += 1;
            true
        } else {
            false
        }
    }

    /// Moves back to the previous step; returns `false` if already at step 0 or inactive.
    pub fn back(&mut self) -> bool {
        if self.current_index > 0 {
            self.current_index -= 1;
            true
        } else {
            false
        }
    }

    pub fn clear(&mut self) {
        self.steps.clear();
        self.current_index = 0;
    }
}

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
    pub kind: AnnotationKind,
    pub rect: OverlayRect,
    pub label_redacted: String,
    pub expires_at_utc_secs: u64,
    /// When true, the drawing stays visible across app switches until explicitly dismissed or cleared.
    pub persistent: bool,
    /// Effective RGB color (`0xRRGGBB`), defaulting to adaptive black/white contrast.
    pub color_rgb: u32,
}

/// A single lightweight vector drawing frame for overlay animation playback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VectorFrame {
    pub kind: AnnotationKind,
    pub rect: OverlayRect,
    pub color_rgb: u32,
    pub label_redacted: String,
}

/// Bounded pure-vector frame animation sequence rendered on the transparent overlay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayFrameAnimation {
    frames: Vec<VectorFrame>,
    frame_interval_ms: u64,
    looping: bool,
    started_at_ms: u64,
}

impl OverlayFrameAnimation {
    pub fn new(
        frames: Vec<(AnnotationKind, OverlayRect, u32, String)>,
        frame_interval_ms: u64,
        looping: bool,
        started_at_ms: u64,
        privacy: &PrivacyShield,
    ) -> Self {
        let clamped_interval =
            frame_interval_ms.clamp(MIN_FRAME_INTERVAL_MS, MAX_FRAME_INTERVAL_MS);
        let bounded = frames
            .into_iter()
            .take(MAX_ANIMATION_FRAMES)
            .map(|(kind, rect, color_rgb, label)| VectorFrame {
                kind,
                rect,
                color_rgb,
                label_redacted: privacy.redact_text(&label),
            })
            .collect();
        Self {
            frames: bounded,
            frame_interval_ms: clamped_interval,
            looping,
            started_at_ms,
        }
    }

    pub fn frame_count(&self) -> usize {
        self.frames.len()
    }

    pub fn frame_interval_ms(&self) -> u64 {
        self.frame_interval_ms
    }

    pub fn is_looping(&self) -> bool {
        self.looping
    }

    pub fn current_frame_index(&self, now_ms: u64) -> Option<usize> {
        let len = self.frames.len();
        if len == 0 {
            return None;
        }
        let elapsed = now_ms.saturating_sub(self.started_at_ms);
        let step = (elapsed / self.frame_interval_ms) as usize;
        if self.looping {
            Some(step % len)
        } else {
            Some(step.min(len - 1))
        }
    }

    pub fn frame_at(&self, now_ms: u64) -> Option<&VectorFrame> {
        let idx = self.current_frame_index(now_ms)?;
        self.frames.get(idx)
    }
}

#[derive(Debug, Default, Clone)]
pub struct OverlayCanvasModel {
    next_id: u64,
    annotations: Vec<OverlayAnnotation>,
    active_animation: Option<OverlayFrameAnimation>,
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
        self.push_with_options(rect, label, expires_at_utc_secs, false, 0xFFFFFF, privacy)
    }

    pub fn push_persistent(
        &mut self,
        rect: OverlayRect,
        label: &str,
        color_rgb: u32,
        privacy: &PrivacyShield,
    ) -> u64 {
        self.push_persistent_with_kind(
            AnnotationKind::HighlightBox,
            rect,
            label,
            color_rgb,
            privacy,
        )
    }

    pub fn push_persistent_with_kind(
        &mut self,
        kind: AnnotationKind,
        rect: OverlayRect,
        label: &str,
        color_rgb: u32,
        privacy: &PrivacyShield,
    ) -> u64 {
        self.push_with_kind_and_options(kind, rect, label, u64::MAX, true, color_rgb, privacy)
    }

    pub fn push_with_options(
        &mut self,
        rect: OverlayRect,
        label: &str,
        expires_at_utc_secs: u64,
        persistent: bool,
        color_rgb: u32,
        privacy: &PrivacyShield,
    ) -> u64 {
        self.push_with_kind_and_options(
            AnnotationKind::HighlightBox,
            rect,
            label,
            expires_at_utc_secs,
            persistent,
            color_rgb,
            privacy,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn push_with_kind_and_options(
        &mut self,
        kind: AnnotationKind,
        rect: OverlayRect,
        label: &str,
        expires_at_utc_secs: u64,
        persistent: bool,
        color_rgb: u32,
        privacy: &PrivacyShield,
    ) -> u64 {
        if self.annotations.len() >= MAX_OVERLAY_ANNOTATIONS {
            self.annotations.remove(0);
        }
        self.next_id = self.next_id.saturating_add(1);
        let id = self.next_id;
        self.annotations.push(OverlayAnnotation {
            id,
            kind,
            rect,
            label_redacted: privacy.redact_text(label),
            expires_at_utc_secs,
            persistent,
            color_rgb,
        });
        id
    }

    /// Drags an annotation by `(dx, dy)` using saturating arithmetic.
    pub fn move_by(&mut self, id: u64, dx: i32, dy: i32) -> bool {
        if let Some(ann) = self.annotations.iter_mut().find(|a| a.id == id) {
            ann.rect.x = ann.rect.x.saturating_add(dx);
            ann.rect.y = ann.rect.y.saturating_add(dy);
            true
        } else {
            false
        }
    }

    /// Dismisses a single annotation by ID (equivalent to clicking its `X` button).
    pub fn dismiss(&mut self, id: u64) -> bool {
        let before = self.annotations.len();
        self.annotations.retain(|a| a.id != id);
        self.annotations.len() != before
    }

    /// Prunes expired non-persistent annotations; persistent drawings remain until dismissed/cleared.
    pub fn prune_expired(&mut self, now_utc_secs: u64) {
        self.annotations
            .retain(|a| a.persistent || a.expires_at_utc_secs > now_utc_secs);
    }

    pub fn clear(&mut self) {
        self.annotations.clear();
        self.active_animation = None;
    }

    pub fn set_frame_animation(&mut self, animation: OverlayFrameAnimation) {
        if animation.frame_count() == 0 {
            self.active_animation = None;
        } else {
            self.active_animation = Some(animation);
        }
    }

    pub fn clear_frame_animation(&mut self) {
        self.active_animation = None;
    }

    pub fn active_frame_animation(&self) -> Option<&OverlayFrameAnimation> {
        self.active_animation.as_ref()
    }

    pub fn annotations(&self) -> &[OverlayAnnotation] {
        &self.annotations
    }
}
