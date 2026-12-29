//! Native GPUI `=0.3.0` + `gpui_platform = "=0.3.0"` desktop HUD entrypoint.
//!
//! Compiled only when `--features gpui-native` is enabled on a desktop toolchain
//! (`rustc >= 1.95` with online crates.io access and a GPU/display server).

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use gpui::{
    div, prelude::*, px, rgb, App, Context, Render, Window, WindowBounds, WindowKind, WindowOptions,
};

use pony_vesper_safety::ShutdownToken;

use crate::hud::{HudCommand, HudViewModel, UiController};

fn now_utc_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct PonyVesperHudView {
    controller: Arc<Mutex<UiController>>,
    snapshot: HudViewModel,
}

impl PonyVesperHudView {
    pub fn new(controller: Arc<Mutex<UiController>>) -> Self {
        let snapshot = controller
            .lock()
            .ok()
            .and_then(|mut c| c.refresh(now_utc_secs()).ok())
            .unwrap_or(HudViewModel {
                state_label: "Idle",
                voice_muted: false,
                settings_open: false,
                partial_preview_redacted: None,
                last_reply_redacted: String::new(),
                cost_display: "$0.0000 / $5.0000".into(),
                undo_depth: 0,
                pending_confirmation: None,
            });
        Self {
            controller,
            snapshot,
        }
    }

    fn dispatch(&mut self, cmd: HudCommand, cx: &mut Context<Self>) {
        if let Ok(mut ctrl) = self.controller.lock() {
            if let Ok(vm) = ctrl.handle_command(cmd, now_utc_secs()) {
                self.snapshot = vm;
                cx.notify();
            }
        }
    }
}

impl Render for PonyVesperHudView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut root = div()
            .flex()
            .flex_col()
            .gap(px(8.0))
            .p(px(14.0))
            .bg(rgb(0x16181d))
            .text_color(rgb(0xe8eaed))
            .rounded(px(12.0))
            .child(
                div()
                    .flex()
                    .justify_between()
                    .child(format!("Pony-Vesper · {}", self.snapshot.state_label))
                    .child(self.snapshot.cost_display.clone()),
            );

        if let Some(ref preview) = self.snapshot.partial_preview_redacted {
            root = root.child(div().text_color(rgb(0x9aa0a6)).child(preview.clone()));
        }

        if !self.snapshot.last_reply_redacted.is_empty() {
            root = root.child(div().child(self.snapshot.last_reply_redacted.clone()));
        }

        if let Some(ref card) = self.snapshot.pending_confirmation {
            let token_id = card.token_id.clone();
            root = root.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .p(px(10.0))
                    .bg(rgb(0x2b1d1d))
                    .rounded(px(8.0))
                    .child(format!(
                        "Confirm High-Risk Action ({}s): {}",
                        card.expires_in_secs, card.summary_redacted
                    ))
                    .child(
                        div()
                            .flex()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("btn-approve")
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .bg(rgb(0x1e8e3e))
                                    .rounded(px(6.0))
                                    .child("Approve")
                                    .on_click(cx.listener(move |this, _ev, _win, cx| {
                                        this.dispatch(
                                            HudCommand::ApproveConfirmation {
                                                token_id: token_id.clone(),
                                            },
                                            cx,
                                        );
                                    })),
                            )
                            .child(
                                div()
                                    .id("btn-reject")
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .bg(rgb(0xd93025))
                                    .rounded(px(6.0))
                                    .child("Reject")
                                    .on_click(cx.listener(|this, _ev, _win, cx| {
                                        this.dispatch(HudCommand::RejectConfirmation, cx);
                                    })),
                            ),
                    ),
            );
        }

        root
    }
}

/// Launches the non-activating GPUI `=0.3.0` floating HUD window.
/// Launches the GPUI `=0.3.0` HUD window, returning immediately if `shutdown` is already cancelled.
pub fn run_gpui_hud(controller: Arc<Mutex<UiController>>, shutdown: ShutdownToken) {
    if shutdown.is_cancelled() {
        return;
    }
    gpui_platform::application().run(move |cx: &mut App| {
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(gpui::Bounds::centered(
                None,
                gpui::size(px(420.0), px(220.0)),
                cx,
            ))),
            kind: WindowKind::PopUp,
            ..Default::default()
        };
        let _ = cx.open_window(options, |_window, cx| {
            cx.new(|_cx| PonyVesperHudView::new(controller))
        });
    });
}
