//! Native GPUI `=0.3.0` + `gpui_platform = "=0.3.0"` desktop application entrypoint.
//!
//! Compiled only when `--features gpui-native` is enabled on a desktop toolchain
//! (`rustc >= 1.95` with online crates.io access and a GPU/display server).

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use gpui::{
    div, prelude::*, px, rgb, App, AsyncApp, Context, FocusHandle, Focusable, KeyDownEvent,
    QuitMode, Render, TitlebarOptions, Window, WindowBounds, WindowKind, WindowOptions,
};

use pony_vesper_safety::{Redacted, ShutdownToken};

use crate::hud::{ChatRole, HudCommand, HudViewModel, UiController};
use crate::settings::{SettingsDraft, SettingsViewModel};

const MAX_INPUT_CHARS: usize = 2_048;

fn now_utc_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveField {
    ChatInput,
    SettingsEndpoint,
    SettingsModel,
    SettingsBudgetUsd,
    SettingsWakeWord,
    SettingsSleepTimeout,
    SettingsApiKey,
}

struct SettingsForm {
    endpoint_url: String,
    model: String,
    zero_data_retention: bool,
    daily_budget_usd: String,
    wake_word: String,
    sleep_timeout_secs: String,
    /// Temporary user-entered API key draft wrapped in `Redacted`; never rendered in plain text.
    api_key_draft: Redacted<String>,
}

impl SettingsForm {
    fn from_view_model(vm: &SettingsViewModel) -> Self {
        let dollars = vm.daily_budget_micros / 1_000_000;
        let cents = (vm.daily_budget_micros % 1_000_000) / 10_000;
        Self {
            endpoint_url: vm.endpoint_url.clone(),
            model: vm.model.clone(),
            zero_data_retention: vm.zero_data_retention,
            daily_budget_usd: format!("{dollars}.{cents:02}"),
            wake_word: vm.wake_word.clone(),
            sleep_timeout_secs: vm.sleep_timeout_secs.to_string(),
            api_key_draft: Redacted::new(String::new()),
        }
    }

    fn parse_draft(&self) -> Result<(SettingsDraft, Option<Redacted<String>>), String> {
        let daily_budget_micros = parse_usd_to_micros(&self.daily_budget_usd)
            .ok_or_else(|| "Daily budget must be a valid USD amount (e.g. 5.00)".to_string())?;
        let sleep_timeout_secs =
            self.sleep_timeout_secs.trim().parse::<u64>().map_err(|_| {
                "Sleep timeout must be a non-negative integer (seconds)".to_string()
            })?;
        let draft = SettingsDraft {
            endpoint_url: self.endpoint_url.trim().to_string(),
            model: self.model.trim().to_string(),
            zero_data_retention: self.zero_data_retention,
            daily_budget_micros,
            wake_word: self.wake_word.trim().to_string(),
            sleep_timeout_secs,
        };
        let new_api_key = {
            let trimmed = self.api_key_draft.expose().trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(Redacted::new(trimmed.to_string()))
            }
        };
        Ok((draft, new_api_key))
    }
}

fn parse_usd_to_micros(raw: &str) -> Option<u64> {
    let s = raw.trim().trim_start_matches('$');
    if s.is_empty() {
        return None;
    }
    let mut parts = s.split('.');
    let whole_str = parts.next()?;
    let frac_str = parts.next();
    if parts.next().is_some() {
        return None;
    }
    let whole: u64 = if whole_str.is_empty() {
        0
    } else {
        whole_str.parse().ok()?
    };
    let frac_micros: u64 = match frac_str {
        None | Some("") => 0,
        Some(f) => {
            if f.len() > 6 || !f.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let mut padded = String::from(f);
            while padded.len() < 6 {
                padded.push('0');
            }
            padded.parse().ok()?
        }
    };
    whole.checked_mul(1_000_000)?.checked_add(frac_micros)
}

pub struct PonyVesperHudView {
    controller: Arc<Mutex<UiController>>,
    focus_handle: FocusHandle,
    snapshot: HudViewModel,
    last_error_redacted: Option<String>,
    active_field: ActiveField,
    chat_input: String,
    settings_form: SettingsForm,
}

impl Focusable for PonyVesperHudView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl PonyVesperHudView {
    pub fn new(controller: Arc<Mutex<UiController>>, cx: &mut Context<Self>) -> Self {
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
                chat_history: Vec::new(),
                settings: SettingsViewModel {
                    endpoint_url: "https://openrouter.ai/api/v1/chat/completions".into(),
                    model: "anthropic/claude-sonnet-4".into(),
                    zero_data_retention: true,
                    daily_budget_micros: 5_000_000,
                    wake_word: "vesper".into(),
                    sleep_timeout_secs: 30,
                    api_key_masked: "(not configured)".into(),
                },
                cost_display: "$0.0000 / $5.0000".into(),
                undo_depth: 0,
                pending_confirmation: None,
            });
        let settings_form = SettingsForm::from_view_model(&snapshot.settings);
        Self {
            controller,
            focus_handle: cx.focus_handle(),
            snapshot,
            last_error_redacted: None,
            active_field: ActiveField::ChatInput,
            chat_input: String::new(),
            settings_form,
        }
    }

    fn dispatch(&mut self, cmd: HudCommand, cx: &mut Context<Self>) -> bool {
        match self.controller.lock() {
            Ok(mut ctrl) => match ctrl.handle_command(cmd, now_utc_secs()) {
                Ok(vm) => {
                    self.snapshot = vm;
                    self.last_error_redacted = None;
                    cx.notify();
                    true
                }
                Err(err) => {
                    let safe_err = ctrl.redact_text(&err.to_string());
                    self.last_error_redacted = Some(safe_err);
                    if let Ok(vm) = ctrl.refresh(now_utc_secs()) {
                        self.snapshot = vm;
                    }
                    cx.notify();
                    false
                }
            },
            Err(_) => {
                self.last_error_redacted = Some("UI controller lock poisoned".into());
                cx.notify();
                false
            }
        }
    }

    fn open_settings(&mut self, cx: &mut Context<Self>) {
        self.settings_form = SettingsForm::from_view_model(&self.snapshot.settings);
        self.active_field = ActiveField::SettingsEndpoint;
        let _ = self.dispatch(HudCommand::OpenSettings, cx);
    }

    fn close_settings(&mut self, cx: &mut Context<Self>) {
        self.settings_form.api_key_draft = Redacted::new(String::new());
        self.active_field = ActiveField::ChatInput;
        let _ = self.dispatch(HudCommand::CloseSettings, cx);
    }

    fn submit_chat(&mut self, cx: &mut Context<Self>) {
        let text = self.chat_input.trim().to_string();
        if text.is_empty() {
            return;
        }
        self.chat_input.clear();
        let _ = self.dispatch(HudCommand::SubmitText(text), cx);
    }

    fn save_settings(&mut self, cx: &mut Context<Self>) {
        match self.settings_form.parse_draft() {
            Ok((draft, new_api_key)) => {
                if self.dispatch(HudCommand::ApplySettings { draft, new_api_key }, cx) {
                    self.settings_form = SettingsForm::from_view_model(&self.snapshot.settings);
                    self.active_field = ActiveField::ChatInput;
                }
            }
            Err(msg) => {
                let safe_msg = self
                    .controller
                    .lock()
                    .map(|ctrl| ctrl.redact_text(&msg))
                    .unwrap_or(msg);
                self.last_error_redacted = Some(safe_msg);
                cx.notify();
            }
        }
    }

    fn append_to_active_field(&mut self, text: &str) {
        let clean: String = text
            .chars()
            .filter(|&c| !c.is_control() && c != '\n' && c != '\r')
            .collect();
        if clean.is_empty() {
            return;
        }
        match self.active_field {
            ActiveField::ChatInput => push_bounded(&mut self.chat_input, &clean),
            ActiveField::SettingsEndpoint => {
                push_bounded(&mut self.settings_form.endpoint_url, &clean)
            }
            ActiveField::SettingsModel => push_bounded(&mut self.settings_form.model, &clean),
            ActiveField::SettingsBudgetUsd => {
                push_bounded(&mut self.settings_form.daily_budget_usd, &clean)
            }
            ActiveField::SettingsWakeWord => {
                push_bounded(&mut self.settings_form.wake_word, &clean)
            }
            ActiveField::SettingsSleepTimeout => {
                push_bounded(&mut self.settings_form.sleep_timeout_secs, &clean)
            }
            ActiveField::SettingsApiKey => {
                let mut next = self.settings_form.api_key_draft.expose().to_string();
                push_bounded(&mut next, &clean);
                self.settings_form.api_key_draft = Redacted::new(next);
            }
        }
    }

    fn backspace_active_field(&mut self) {
        match self.active_field {
            ActiveField::ChatInput => {
                self.chat_input.pop();
            }
            ActiveField::SettingsEndpoint => {
                self.settings_form.endpoint_url.pop();
            }
            ActiveField::SettingsModel => {
                self.settings_form.model.pop();
            }
            ActiveField::SettingsBudgetUsd => {
                self.settings_form.daily_budget_usd.pop();
            }
            ActiveField::SettingsWakeWord => {
                self.settings_form.wake_word.pop();
            }
            ActiveField::SettingsSleepTimeout => {
                self.settings_form.sleep_timeout_secs.pop();
            }
            ActiveField::SettingsApiKey => {
                let mut next = self.settings_form.api_key_draft.expose().to_string();
                next.pop();
                self.settings_form.api_key_draft = Redacted::new(next);
            }
        }
    }

    fn handle_key_down(&mut self, ev: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let ks = &ev.keystroke;
        if (ks.modifiers.control || ks.modifiers.platform)
            && !ks.modifiers.alt
            && ks.key.eq_ignore_ascii_case("v")
        {
            if let Some(clip) = cx.read_from_clipboard().and_then(|item| item.text()) {
                self.append_to_active_field(&clip);
                cx.notify();
            }
            return;
        }

        match ks.key.as_str() {
            "backspace" => {
                self.backspace_active_field();
                cx.notify();
            }
            "enter" => {
                if self.snapshot.settings_open {
                    self.save_settings(cx);
                } else {
                    self.submit_chat(cx);
                }
            }
            "escape" => {
                if self.snapshot.settings_open {
                    self.close_settings(cx);
                } else {
                    let _ = self.dispatch(HudCommand::GlobalInterrupt, cx);
                }
            }
            _ => {
                if !ks.modifiers.control && !ks.modifiers.platform && !ks.modifiers.alt {
                    if let Some(ref ch) = ks.key_char {
                        self.append_to_active_field(ch);
                        cx.notify();
                    }
                }
            }
        }
    }

    fn render_top_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let mute_label = if self.snapshot.voice_muted {
            "Unmute"
        } else {
            "Mute"
        };
        let mute_bg = if self.snapshot.voice_muted {
            rgb(0x5f4318)
        } else {
            rgb(0x282c34)
        };
        let settings_label = if self.snapshot.settings_open {
            "Back"
        } else {
            "Settings"
        };
        let settings_open = self.snapshot.settings_open;

        div()
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.0))
            .pb(px(10.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .child(format!("Pony-Vesper · {}", self.snapshot.state_label))
                    .child(
                        div()
                            .px(px(8.0))
                            .py(px(2.0))
                            .bg(rgb(0x232730))
                            .text_color(rgb(0x9aa0a6))
                            .rounded(px(6.0))
                            .child(self.snapshot.cost_display.clone()),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .child(
                        div()
                            .id("btn-mute")
                            .px(px(10.0))
                            .py(px(5.0))
                            .bg(mute_bg)
                            .rounded(px(6.0))
                            .child(mute_label)
                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                let _ = this.dispatch(HudCommand::ToggleMute, cx);
                            })),
                    )
                    .child(
                        div()
                            .id("btn-interrupt")
                            .px(px(10.0))
                            .py(px(5.0))
                            .bg(rgb(0x6b2121))
                            .rounded(px(6.0))
                            .child("Stop")
                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                let _ = this.dispatch(HudCommand::GlobalInterrupt, cx);
                            })),
                    )
                    .child(
                        div()
                            .id("btn-settings")
                            .px(px(10.0))
                            .py(px(5.0))
                            .bg(rgb(0x2b3a55))
                            .rounded(px(6.0))
                            .child(settings_label)
                            .on_click(cx.listener(move |this, _ev, _win, cx| {
                                if settings_open {
                                    this.close_settings(cx);
                                } else {
                                    this.open_settings(cx);
                                }
                            })),
                    ),
            )
    }

    fn render_field(
        &self,
        id: &'static str,
        label: &'static str,
        display_value: String,
        placeholder: &'static str,
        field: ActiveField,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let is_active = self.active_field == field;
        let bg = if is_active {
            rgb(0x262c38)
        } else {
            rgb(0x1e222a)
        };
        let shown = if display_value.is_empty() {
            placeholder.to_string()
        } else {
            display_value
        };
        let text_col = if is_active {
            rgb(0xffffff)
        } else {
            rgb(0xd0d4dc)
        };

        div()
            .flex()
            .flex_col()
            .gap(px(4.0))
            .child(div().text_color(rgb(0x9aa0a6)).child(label))
            .child(
                div()
                    .id(id)
                    .w_full()
                    .px(px(10.0))
                    .py(px(7.0))
                    .bg(bg)
                    .text_color(text_col)
                    .rounded(px(6.0))
                    .child(shown)
                    .on_click(cx.listener(move |this, _ev, window, cx| {
                        this.active_field = field;
                        window.focus(&this.focus_handle, cx);
                        cx.notify();
                    })),
            )
    }

    fn render_settings_view(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let zdr_label = if self.settings_form.zero_data_retention {
            "Zero Data Retention (ZDR): ON"
        } else {
            "Zero Data Retention (ZDR): OFF"
        };
        let zdr_bg = if self.settings_form.zero_data_retention {
            rgb(0x1e5e3e)
        } else {
            rgb(0x4b3b22)
        };
        let api_key_dots = if self.settings_form.api_key_draft.expose().is_empty() {
            String::new()
        } else {
            "•".repeat(self.settings_form.api_key_draft.expose().chars().count())
        };

        div()
            .flex()
            .flex_col()
            .flex_1()
            .gap(px(10.0))
            .p(px(12.0))
            .bg(rgb(0x1b1e25))
            .rounded(px(8.0))
            .child(div().text_color(rgb(0x9aa0a6)).child(format!(
                "Current API Key: {}",
                self.snapshot.settings.api_key_masked
            )))
            .child(self.render_field(
                "field-endpoint",
                "LLM Endpoint URL",
                self.settings_form.endpoint_url.clone(),
                "https://openrouter.ai/api/v1/chat/completions",
                ActiveField::SettingsEndpoint,
                cx,
            ))
            .child(self.render_field(
                "field-model",
                "Model",
                self.settings_form.model.clone(),
                "anthropic/claude-sonnet-4",
                ActiveField::SettingsModel,
                cx,
            ))
            .child(self.render_field(
                "field-api-key",
                "New API Key (leave empty to keep existing; Ctrl+V supported)",
                api_key_dots,
                "Paste API key (masked)...",
                ActiveField::SettingsApiKey,
                cx,
            ))
            .child(
                div()
                    .flex()
                    .gap(px(10.0))
                    .child(div().flex_1().child(self.render_field(
                        "field-budget",
                        "Daily Budget (USD)",
                        self.settings_form.daily_budget_usd.clone(),
                        "5.00",
                        ActiveField::SettingsBudgetUsd,
                        cx,
                    )))
                    .child(div().flex_1().child(self.render_field(
                        "field-wake",
                        "Wake Word",
                        self.settings_form.wake_word.clone(),
                        "vesper",
                        ActiveField::SettingsWakeWord,
                        cx,
                    )))
                    .child(div().flex_1().child(self.render_field(
                        "field-timeout",
                        "Sleep Timeout (s)",
                        self.settings_form.sleep_timeout_secs.clone(),
                        "30",
                        ActiveField::SettingsSleepTimeout,
                        cx,
                    ))),
            )
            .child(
                div()
                    .id("btn-toggle-zdr")
                    .px(px(12.0))
                    .py(px(7.0))
                    .bg(zdr_bg)
                    .rounded(px(6.0))
                    .child(zdr_label)
                    .on_click(cx.listener(|this, _ev, _win, cx| {
                        this.settings_form.zero_data_retention =
                            !this.settings_form.zero_data_retention;
                        cx.notify();
                    })),
            )
            .child(
                div()
                    .flex()
                    .gap(px(8.0))
                    .pt(px(6.0))
                    .child(
                        div()
                            .id("btn-save-settings")
                            .px(px(14.0))
                            .py(px(7.0))
                            .bg(rgb(0x1e8e3e))
                            .rounded(px(6.0))
                            .child("Save Settings")
                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                this.save_settings(cx);
                            })),
                    )
                    .child(
                        div()
                            .id("btn-cancel-settings")
                            .px(px(14.0))
                            .py(px(7.0))
                            .bg(rgb(0x303642))
                            .rounded(px(6.0))
                            .child("Cancel")
                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                this.close_settings(cx);
                            })),
                    ),
            )
    }

    fn render_chat_view(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let mut messages = div()
            .id("chat-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .gap(px(8.0))
            .p(px(12.0))
            .bg(rgb(0x1b1e25))
            .rounded(px(8.0))
            .min_h(px(0.0))
            .overflow_y_scroll();

        if self.snapshot.chat_history.is_empty() {
            messages = messages.child(
                div()
                    .text_color(rgb(0x9aa0a6))
                    .child("Welcome to Pony-Vesper. Type a command below and press Enter, or open Settings to configure your API key and model."),
            );
        } else {
            for entry in &self.snapshot.chat_history {
                let (prefix, bg, color) = match entry.role {
                    ChatRole::User => ("You", rgb(0x24344d), rgb(0xe8eaed)),
                    ChatRole::Assistant => ("Vesper", rgb(0x232730), rgb(0xe8eaed)),
                    ChatRole::System => ("System", rgb(0x262930), rgb(0x9aa0a6)),
                };
                messages = messages.child(
                    div()
                        .p(px(8.0))
                        .bg(bg)
                        .text_color(color)
                        .rounded(px(6.0))
                        .child(format!("{prefix}: {}", entry.text_redacted)),
                );
            }
        }

        let mut container = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .gap(px(10.0))
            .child(messages);

        if let Some(ref preview) = self.snapshot.partial_preview_redacted {
            container = container.child(
                div()
                    .px(px(10.0))
                    .py(px(6.0))
                    .bg(rgb(0x20242c))
                    .text_color(rgb(0x9aa0a6))
                    .rounded(px(6.0))
                    .child(format!("Preview: {preview}")),
            );
        }

        if let Some(ref card) = self.snapshot.pending_confirmation {
            let token_id = card.token_id.clone();
            container = container.child(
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
                                    .px(px(12.0))
                                    .py(px(5.0))
                                    .bg(rgb(0x1e8e3e))
                                    .rounded(px(6.0))
                                    .child("Approve")
                                    .on_click(cx.listener(move |this, _ev, _win, cx| {
                                        let _ = this.dispatch(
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
                                    .px(px(12.0))
                                    .py(px(5.0))
                                    .bg(rgb(0xd93025))
                                    .rounded(px(6.0))
                                    .child("Reject")
                                    .on_click(cx.listener(|this, _ev, _win, cx| {
                                        let _ = this.dispatch(HudCommand::RejectConfirmation, cx);
                                    })),
                            ),
                    ),
            );
        }

        let input_shown = if self.chat_input.is_empty() {
            "Type a message or command, then press Enter...".to_string()
        } else {
            self.chat_input.clone()
        };
        let input_color = if self.chat_input.is_empty() {
            rgb(0x7c8490)
        } else {
            rgb(0xffffff)
        };

        container.child(
            div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(
                    div()
                        .id("chat-input")
                        .flex_1()
                        .px(px(12.0))
                        .py(px(9.0))
                        .bg(rgb(0x222630))
                        .text_color(input_color)
                        .rounded(px(6.0))
                        .child(input_shown)
                        .on_click(cx.listener(|this, _ev, window, cx| {
                            this.active_field = ActiveField::ChatInput;
                            window.focus(&this.focus_handle, cx);
                            cx.notify();
                        })),
                )
                .child(
                    div()
                        .id("btn-send")
                        .px(px(16.0))
                        .py(px(9.0))
                        .bg(rgb(0x1a73e8))
                        .rounded(px(6.0))
                        .child("Send")
                        .on_click(cx.listener(|this, _ev, _win, cx| {
                            this.submit_chat(cx);
                        })),
                ),
        )
    }
}

fn push_bounded(buf: &mut String, extra: &str) {
    let remaining = MAX_INPUT_CHARS.saturating_sub(buf.chars().count());
    if remaining == 0 {
        return;
    }
    for ch in extra.chars().take(remaining) {
        buf.push(ch);
    }
}

impl Render for PonyVesperHudView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut root = div()
            .size_full()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::handle_key_down))
            .flex()
            .flex_col()
            .gap(px(10.0))
            .p(px(16.0))
            .bg(rgb(0x16181d))
            .text_color(rgb(0xe8eaed))
            .child(self.render_top_bar(cx));

        if let Some(ref err_msg) = self.last_error_redacted {
            root = root.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .p(px(8.0))
                    .bg(rgb(0x3a1d1d))
                    .text_color(rgb(0xf28b82))
                    .rounded(px(6.0))
                    .child(format!("Error: {err_msg}"))
                    .child(
                        div()
                            .id("btn-dismiss-error")
                            .px(px(8.0))
                            .py(px(2.0))
                            .bg(rgb(0x522a2a))
                            .rounded(px(4.0))
                            .child("Dismiss")
                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                this.last_error_redacted = None;
                                cx.notify();
                            })),
                    ),
            );
        }

        if self.snapshot.settings_open {
            root = root.child(self.render_settings_view(cx));
        } else {
            root = root.child(self.render_chat_view(cx));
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
            let opening = cx.open_window(options, move |window, cx| {
                let view = cx.new(|cx| PonyVesperHudView::new(controller, cx));
                let handle = view.read(cx).focus_handle(cx);
                window.focus(&handle, cx);
                view
            });
            cx.spawn(async move |cx: &mut AsyncApp| {
                if let Err(err) = opening.await {
                    if let Ok(ctrl) = ctrl_for_err.lock() {
                        ctrl.report_error(
                            "pony-vesper-ui",
                            &format!("failed to open GPUI window: {err}"),
                        );
                    }
                    cx.update(|cx| cx.quit());
                }
            })
            .detach();
        });
}
