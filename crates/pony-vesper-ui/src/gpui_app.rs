//! Native GPUI `=0.3.0` + `gpui_platform = "=0.3.0"` desktop application entrypoint.
//!
//! Compiled only when `--features gpui-native` is enabled on a desktop toolchain
//! (`rustc >= 1.95` with online crates.io access and a GPU/display server).

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use gpui::{
    div, prelude::*, px, rgb, App, AsyncApp, Context, QuitMode, Render, TitlebarOptions, Window,
    WindowBounds, WindowKind, WindowOptions,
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
    last_error_redacted: Option<String>,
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
            last_error_redacted: None,
        }
    }

    fn dispatch(&mut self, cmd: HudCommand, cx: &mut Context<Self>) {
        match self.controller.lock() {
            Ok(mut ctrl) => match ctrl.handle_command(cmd, now_utc_secs()) {
                Ok(vm) => {
                    self.snapshot = vm;
                    self.last_error_redacted = None;
                    cx.notify();
                }
                Err(err) => {
                    let safe_err = ctrl.redact_text(&err.to_string());
                    self.last_error_redacted = Some(safe_err);
                    if let Ok(vm) = ctrl.refresh(now_utc_secs()) {
                        self.snapshot = vm;
                    }
                    cx.notify();
                }
            },
            Err(_) => {
                self.last_error_redacted = Some("UI controller lock poisoned".into());
                cx.notify();
            }
        }
    }
}

impl Render for PonyVesperHudView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut root = div()
            .size_full()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .p(px(16.0))
            .bg(rgb(0x16181d))
            .text_color(rgb(0xe8eaed))
            .child(
                div()
                    .flex()
                    .justify_between()
                    .child(format!("Pony-Vesper · {}", self.snapshot.state_label))
                    .child(self.snapshot.cost_display.clone()),
            );

        if let Some(ref err_msg) = self.last_error_redacted {
            root = root.child(
                div()
                    .p(px(8.0))
                    .bg(rgb(0x3a1d1d))
                    .text_color(rgb(0xf28b82))
                    .rounded(px(6.0))
                    .child(format!("Error: {err_msg}")),
            );
        }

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

/// Launches the GPUI `=0.3.0` desktop window, returning immediately if `shutdown` is already cancelled.
pub fn run_gpui_hud(controller: Arc<Mutex<UiController>>, shutdown: ShutdownToken) {
    if shutdown.is_cancelled() {
        return;
    }
    gpui_platform::application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(gpui::Bounds::centered(
                    None,
                    gpui::size(px(840.0), px(620.0)),
                    cx,
                ))),
                window_min_size: Some(gpui::size(px(520.0), px(400.0))),
                titlebar: Some(TitlebarOptions {
                    title: Some("Pony-Vesper".into()),
                    appears_transparent: false,
                    traffic_light_position: None,
                }),
                focus: true,
                show: true,
                kind: WindowKind::Normal,
                is_movable: true,
                is_resizable: true,
                is_minimizable: true,
                app_id: Some("pony-vesper".into()),
                ..Default::default()
            };
            let ctrl_for_err = Arc::clone(&controller);
            let opening = cx.open_window(options, move |_window, cx| {
                cx.new(|_cx| PonyVesperHudView::new(controller))
            });
            cx.spawn(async move |_cx: &mut AsyncApp| {
                if let Err(err) = opening.await {
                    if let Ok(ctrl) = ctrl_for_err.lock() {
                        ctrl.report_error(
                            "pony-vesper-ui",
                            &format!("failed to open GPUI window: {err}"),
                        );
                    }
                }
            })
            .detach();
        });
}
