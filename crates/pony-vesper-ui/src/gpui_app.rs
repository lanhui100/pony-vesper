//! Native GPUI `=0.3.0` + `gpui_platform = "=0.3.0"` desktop application entrypoint.
//!
//! Compiled only when `--features gpui-native` is enabled on a desktop toolchain
//! (`rustc >= 1.95` with online crates.io access and a GPU/display server).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gpui::{
    div, prelude::*, px, rgb, App, AsyncApp, Context, FocusHandle, Focusable, KeyDownEvent,
    QuitMode, Render, Window, WindowBounds, WindowKind, WindowOptions,
};

use pony_vesper_safety::{Redacted, ShutdownToken};

use crate::hud::{
    ChatRole, DockPosition, HudBarTone, HudCommand, HudPanelMode, HudViewModel, OnboardingStep,
    UiController,
};
use crate::settings::{MicMode, SettingsDraft, SettingsViewModel, DEFAULT_VAD_END_GRACE_MS};

const MAX_INPUT_CHARS: usize = 2_048;
const UI_POLL_INTERVAL_MS: u64 = 100;

// Refined dark obsidian palette
const BG_CANVAS: u32 = 0x0f1117;
const BG_SURFACE: u32 = 0x161a23;
const BG_ELEVATED: u32 = 0x1d2230;
const BG_INPUT: u32 = 0x131720;
const BG_INPUT_ACTIVE: u32 = 0x192030;
const BORDER_SUBTLE: u32 = 0x252b3b;
const BORDER_FOCUS: u32 = 0x3b82f6;
const TEXT_PRIMARY: u32 = 0xf1f5f9;
const TEXT_SECONDARY: u32 = 0x94a3b8;
const TEXT_MUTED: u32 = 0x64748b;
const ACCENT_BLUE: u32 = 0x2563eb;
const ACCENT_BLUE_HOVER: u32 = 0x3b82f6;
const ACCENT_GREEN: u32 = 0x16a34a;
const ACCENT_AMBER: u32 = 0xd97706;
const ACCENT_RED: u32 = 0xdc2626;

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
    SettingsApiKey,
    SettingsBudgetUsd,
    SettingsWakeWord,
    SettingsSleepTimeout,
}

impl ActiveField {
    const SETTINGS_ORDER: [Self; 6] = [
        Self::SettingsEndpoint,
        Self::SettingsModel,
        Self::SettingsApiKey,
        Self::SettingsBudgetUsd,
        Self::SettingsWakeWord,
        Self::SettingsSleepTimeout,
    ];

    fn cycle_settings(self, backwards: bool) -> Self {
        let pos = Self::SETTINGS_ORDER
            .iter()
            .position(|&f| f == self)
            .unwrap_or(0);
        let len = Self::SETTINGS_ORDER.len();
        let next = if backwards {
            (pos + len - 1) % len
        } else {
            (pos + 1) % len
        };
        Self::SETTINGS_ORDER[next]
    }
}

struct SettingsForm {
    endpoint_url: String,
    model: String,
    zero_data_retention: bool,
    daily_budget_usd: String,
    wake_word: String,
    sleep_timeout_secs: String,
    mic_mode: MicMode,
    vad_end_grace_ms: u32,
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
            mic_mode: vm.mic_mode,
            vad_end_grace_ms: vm.vad_end_grace_ms,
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
            mic_mode: self.mic_mode,
            vad_end_grace_ms: self.vad_end_grace_ms,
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
    ui_worker_busy: Arc<AtomicBool>,
    last_window_size: (u32, u32),
}

impl Focusable for PonyVesperHudView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl PonyVesperHudView {
    pub fn new(
        controller: Arc<Mutex<UiController>>,
        shutdown: ShutdownToken,
        cx: &mut Context<Self>,
    ) -> Self {
        let snapshot = controller
            .lock()
            .ok()
            .and_then(|mut c| c.refresh(now_utc_secs()).ok())
            .unwrap_or(HudViewModel {
                state_label: "Idle",
                bar_tone: HudBarTone::Neutral,
                voice_muted: false,
                tts_muted: false,
                reasoning_effort_label: "Normal",
                voice_status_redacted: "Voice Idle".into(),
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
                    mic_mode: MicMode::WakeWord,
                    vad_end_grace_ms: DEFAULT_VAD_END_GRACE_MS,
                    api_key_masked: "(not configured)".into(),
                },
                cost_display: "$0.0000 / $5.0000".into(),
                cost_ratio_pct: 0,
                undo_depth: 0,
                pending_confirmation: None,
                step_status: String::new(),
                has_paused_goal: false,
                is_running_goal: false,
                thinking_harder: false,
                active_annotations: Vec::new(),
                panel_mode: HudPanelMode::CollapsedPill,
                dock_position: DockPosition::TopCenter,
                onboarding_step: OnboardingStep::Welcome,
                onboarding_completed: true,
                hud_visible: true,
                mic_rms_percent: 0,
                heard_line_redacted: String::new(),
                is_watching: false,
                watch_badge: None,
                guide_step_index: None,
                guide_step_total: 0,
                saved_skill_count: 0,
                pending_skill_suggestion_redacted: None,
                personal_memory_enabled: false,
                personal_memory_entries: Vec::new(),
                active_settings_tab: crate::SettingsTab::ModelAndKeys,
                cost_by_provider_90d: Vec::new(),
                mascot_enabled: true,
                mascot_mood: crate::MascotMood::Sleeping,
                overlay_animation_frame_count: 0,
            });
        let settings_form = SettingsForm::from_view_model(&snapshot.settings);

        // Background UI sync loop: reflects live TinyASR downloads, voice partials,
        // agent replies, and confirmation countdowns without requiring user clicks.
        cx.spawn(async move |this, cx| {
            while !shutdown.is_cancelled() {
                cx.background_executor()
                    .timer(Duration::from_millis(UI_POLL_INTERVAL_MS))
                    .await;
                // Poll WatchEye strictly off the GPUI UI thread without holding controller lock.
                let watch_engine = this
                    .read_with(cx, |view, _| {
                        view.controller
                            .lock()
                            .ok()
                            .filter(|c| c.engine_arc().is_watching())
                            .map(|c| c.engine_arc())
                    })
                    .ok()
                    .flatten();
                let watch_outcome = if let Some(eng) = watch_engine {
                    let now_w = now_utc_secs();
                    Some(
                        cx.background_executor()
                            .spawn(async move { eng.poll_watch(now_w) })
                            .await,
                    )
                } else {
                    None
                };

                let mut should_quit = false;
                let updated = this.update(cx, |view, cx| {
                    if let Ok(mut ctrl) = view.controller.lock() {
                        let now = now_utc_secs();
                        if let Some(outcome) = watch_outcome {
                            ctrl.apply_watch_outcome(outcome);
                        }
                        if matches!(
                            ctrl.poll_platform_events(now),
                            Some(pony_vesper_platform::TrayMenuAction::Quit)
                        ) {
                            should_quit = true;
                            return;
                        }
                        if let Some(watch_tts) = ctrl.take_pending_watch_tts() {
                            let tts = ctrl.tts_arc();
                            let eng = ctrl.engine_arc();
                            let run_epoch = ctrl.run_epoch_arc();
                            let captured_epoch =
                                run_epoch.load(std::sync::atomic::Ordering::Acquire);
                            let _ = std::thread::Builder::new()
                                .name("vesper-watch-tts".into())
                                .spawn(move || {
                                    if run_epoch.load(std::sync::atomic::Ordering::Acquire)
                                        == captured_epoch
                                        && !eng.is_interrupted()
                                    {
                                        let _ = tts.speak(&watch_tts);
                                    }
                                });
                        }
                        if let Ok(vm) = ctrl.refresh(now) {
                            if vm != view.snapshot {
                                let entered_settings = view.snapshot.panel_mode
                                    != HudPanelMode::Settings
                                    && vm.panel_mode == HudPanelMode::Settings;
                                view.snapshot = vm;
                                if entered_settings {
                                    view.settings_form =
                                        SettingsForm::from_view_model(&view.snapshot.settings);
                                    view.active_field = ActiveField::SettingsEndpoint;
                                }
                                cx.notify();
                            }
                        }
                    }
                });
                if should_quit {
                    let _ = cx.update(|cx| cx.quit());
                    break;
                }
                if updated.is_err() {
                    break;
                }
            }
        })
        .detach();

        let ui_worker_busy = controller
            .lock()
            .map(|c| c.worker_busy_arc())
            .unwrap_or_else(|_| Arc::new(AtomicBool::new(false)));

        Self {
            controller,
            focus_handle: cx.focus_handle(),
            snapshot,
            last_error_redacted: None,
            active_field: ActiveField::ChatInput,
            chat_input: String::new(),
            settings_form,
            ui_worker_busy,
            last_window_size: (560, 72),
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

    fn spawn_async_resume(&mut self, cx: &mut Context<Self>) {
        let prepared = self
            .controller
            .lock()
            .ok()
            .map(|c| (c.engine_arc(), c.tts_arc()));
        let Some((engine, tts)) = prepared else {
            return;
        };
        if engine.is_running_goal() || self.ui_worker_busy.swap(true, Ordering::AcqRel) {
            return;
        }
        struct UiBusyGuard(Arc<AtomicBool>);
        impl Drop for UiBusyGuard {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let guard = UiBusyGuard(Arc::clone(&self.ui_worker_busy));
        let ctrl_bg = Arc::clone(&self.controller);
        let run_epoch = ctrl_bg.lock().map(|c| c.begin_run_epoch()).unwrap_or(0);
        let spawn_res = std::thread::Builder::new()
            .name("vesper-ui-resume".into())
            .spawn(move || {
                let ctrl_prog = Arc::clone(&ctrl_bg);
                let res = engine.resume_paused_goal(now_utc_secs(), move |ev| {
                    if let Ok(mut c) = ctrl_prog.lock() {
                        c.apply_multistep_progress_for_epoch(run_epoch, &ev);
                    }
                });
                let speak_opt = ctrl_bg.lock().ok().and_then(|mut c| {
                    c.finish_multistep_result_for_epoch(run_epoch, res, false, now_utc_secs())
                });
                drop(guard);
                let still_current = ctrl_bg
                    .lock()
                    .map(|c| c.is_run_epoch_current(run_epoch))
                    .unwrap_or(false);
                if still_current {
                    if let Some(reply) = speak_opt {
                        let _ = tts.speak(&reply);
                    }
                }
            });
        if spawn_res.is_err() {
            self.last_error_redacted = Some("Failed to spawn resume worker".into());
        }
        cx.notify();
    }

    fn submit_chat(&mut self, cx: &mut Context<Self>) {
        let text = self.chat_input.trim().to_string();
        if text.is_empty() {
            return;
        }
        self.chat_input.clear();
        self.submit_chat_text(text, cx);
    }

    fn submit_chat_text(&mut self, text: String, cx: &mut Context<Self>) {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return;
        }

        let now = now_utc_secs();
        let mut handled_locally_vm = None;
        let prepared = self.controller.lock().ok().and_then(|mut ctrl| {
            if let Some(local_res) = ctrl.try_handle_local_voice_or_meta(trimmed, now) {
                if let Ok(vm) = local_res {
                    handled_locally_vm = Some(vm);
                }
                return None;
            }
            let engine = ctrl.engine_arc();
            let tts = ctrl.tts_arc();
            ctrl.prepare_text_command(trimmed)
                .ok()
                .map(|(cmd, source)| (engine, tts, cmd, source))
        });
        if let Some(vm) = handled_locally_vm {
            self.snapshot = vm;
            cx.notify();
            return;
        }

        let Some((engine, tts, cmd, source)) = prepared else {
            return;
        };

        if engine.is_urgent_stop_command(&cmd) {
            let _ = self.dispatch(HudCommand::GlobalInterrupt, cx);
            return;
        }

        if engine.is_running_goal() || self.ui_worker_busy.swap(true, Ordering::AcqRel) {
            engine.steer_active_goal(&cmd);
            cx.notify();
            return;
        }

        struct UiBusyGuard(Arc<AtomicBool>);
        impl Drop for UiBusyGuard {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let guard = UiBusyGuard(Arc::clone(&self.ui_worker_busy));
        let ctrl_bg = Arc::clone(&self.controller);
        let run_epoch = ctrl_bg.lock().map(|c| c.begin_run_epoch()).unwrap_or(0);
        let spawn_res = std::thread::Builder::new()
            .name("vesper-ui-agent".into())
            .spawn(move || {
                let ctrl_prog = Arc::clone(&ctrl_bg);
                let res = engine.run_multistep_goal(
                    &cmd,
                    source,
                    now,
                    pony_vesper_core::DEFAULT_MAX_MULTISTEP_TURNS,
                    50_000,
                    move |ev| {
                        if let Ok(mut c) = ctrl_prog.lock() {
                            c.apply_multistep_progress_for_epoch(run_epoch, &ev);
                        }
                    },
                );
                let speak_opt = ctrl_bg.lock().ok().and_then(|mut c| {
                    c.finish_multistep_result_for_epoch(run_epoch, res, false, now_utc_secs())
                });
                drop(guard);
                let still_current = ctrl_bg
                    .lock()
                    .map(|c| c.is_run_epoch_current(run_epoch))
                    .unwrap_or(false);
                if still_current {
                    if let Some(reply) = speak_opt {
                        let _ = tts.speak(&reply);
                    }
                }
            });
        if spawn_res.is_err() {
            self.last_error_redacted = Some("Failed to spawn background agent worker".into());
        }
        cx.notify();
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

    fn clear_active_field(&mut self) {
        match self.active_field {
            ActiveField::ChatInput => self.chat_input.clear(),
            ActiveField::SettingsEndpoint => self.settings_form.endpoint_url.clear(),
            ActiveField::SettingsModel => self.settings_form.model.clear(),
            ActiveField::SettingsBudgetUsd => self.settings_form.daily_budget_usd.clear(),
            ActiveField::SettingsWakeWord => self.settings_form.wake_word.clear(),
            ActiveField::SettingsSleepTimeout => self.settings_form.sleep_timeout_secs.clear(),
            ActiveField::SettingsApiKey => {
                self.settings_form.api_key_draft = Redacted::new(String::new());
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
        let cmd_or_ctrl = (ks.modifiers.control || ks.modifiers.platform) && !ks.modifiers.alt;

        if cmd_or_ctrl {
            if ks.key.eq_ignore_ascii_case("v") {
                if let Some(clip) = cx.read_from_clipboard().and_then(|item| item.text()) {
                    self.append_to_active_field(&clip);
                    cx.notify();
                }
                return;
            }
            if ks.key == "," {
                if self.snapshot.settings_open {
                    self.close_settings(cx);
                } else {
                    self.open_settings(cx);
                }
                return;
            }
            if ks.key.eq_ignore_ascii_case("k") && !self.snapshot.settings_open {
                self.active_field = ActiveField::ChatInput;
                cx.notify();
                return;
            }
            if ks.key == "backspace" {
                self.clear_active_field();
                cx.notify();
                return;
            }
        }

        match ks.key.as_str() {
            "tab" => {
                if self.snapshot.settings_open {
                    self.active_field = self.active_field.cycle_settings(ks.modifiers.shift);
                } else {
                    self.active_field = ActiveField::ChatInput;
                }
                cx.notify();
            }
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

    fn status_dot_color(&self) -> u32 {
        if self.snapshot.voice_muted {
            return ACCENT_AMBER;
        }
        match self.snapshot.state_label {
            "Listening" | "Planning" | "Executing" => ACCENT_BLUE_HOVER,
            "Awaiting Confirmation" => ACCENT_AMBER,
            "Failed" | "Interrupted" => ACCENT_RED,
            _ => ACCENT_GREEN,
        }
    }

    fn render_top_bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let mute_label = if self.snapshot.voice_muted {
            "Unmute Mic"
        } else {
            "Mute Mic"
        };
        let mute_bg = if self.snapshot.voice_muted {
            rgb(0x452d0d)
        } else {
            rgb(BG_ELEVATED)
        };
        let mute_border = if self.snapshot.voice_muted {
            rgb(ACCENT_AMBER)
        } else {
            rgb(BORDER_SUBTLE)
        };
        let settings_label = if self.snapshot.settings_open {
            "Back to Chat"
        } else {
            "Settings"
        };
        let settings_open = self.snapshot.settings_open;
        let dot_color = self.status_dot_color();
        let short_model = self
            .snapshot
            .settings
            .model
            .rsplit('/')
            .next()
            .unwrap_or(&self.snapshot.settings.model)
            .to_string();

        div()
            .flex()
            .items_center()
            .justify_between()
            .gap(px(10.0))
            .px(px(14.0))
            .py(px(10.0))
            .bg(rgb(BG_SURFACE))
            .border_1()
            .border_color(rgb(BORDER_SUBTLE))
            .rounded(px(12.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .child(
                        div()
                            .w(px(10.0))
                            .h(px(10.0))
                            .rounded(px(99.0))
                            .bg(rgb(dot_color)),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(rgb(TEXT_PRIMARY))
                                            .child("Pony-Vesper"),
                                    )
                                    .child(
                                        div()
                                            .px(px(8.0))
                                            .py(px(2.0))
                                            .bg(rgb(BG_ELEVATED))
                                            .border_1()
                                            .border_color(rgb(BORDER_SUBTLE))
                                            .text_color(rgb(TEXT_SECONDARY))
                                            .rounded(px(99.0))
                                            .child(self.snapshot.state_label),
                                    )
                                    .child(
                                        div()
                                            .px(px(8.0))
                                            .py(px(2.0))
                                            .bg(rgb(0x132238))
                                            .text_color(rgb(0x93c5fd))
                                            .rounded(px(99.0))
                                            .child(short_model),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(10.0))
                                    .pt(px(2.0))
                                    .text_color(rgb(TEXT_MUTED))
                                    .child(format!("ASR: {}", self.snapshot.voice_status_redacted))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .child(format!(
                                                "Budget: {}",
                                                self.snapshot.cost_display
                                            ))
                                            .child(
                                                div()
                                                    .w(px(56.0))
                                                    .h(px(6.0))
                                                    .bg(rgb(BG_ELEVATED))
                                                    .rounded(px(99.0))
                                                    .overflow_hidden()
                                                    .child(
                                                        div()
                                                            .h(px(6.0))
                                                            .w(px((f32::from(
                                                                self.snapshot
                                                                    .cost_ratio_pct
                                                                    .min(100),
                                                            ) * 0.56)
                                                                .max(
                                                                    if self.snapshot.cost_ratio_pct
                                                                        > 0
                                                                    {
                                                                        2.0
                                                                    } else {
                                                                        0.0
                                                                    },
                                                                )))
                                                            .bg(rgb(
                                                                if self.snapshot.cost_ratio_pct
                                                                    >= 95
                                                                {
                                                                    ACCENT_RED
                                                                } else if self
                                                                    .snapshot
                                                                    .cost_ratio_pct
                                                                    >= 80
                                                                {
                                                                    ACCENT_AMBER
                                                                } else {
                                                                    ACCENT_GREEN
                                                                },
                                                            ))
                                                            .rounded(px(99.0)),
                                                    ),
                                            ),
                                    ),
                            ),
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
                            .py(px(6.0))
                            .bg(mute_bg)
                            .border_1()
                            .border_color(mute_border)
                            .rounded(px(8.0))
                            .text_color(rgb(TEXT_PRIMARY))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(0x283044)))
                            .child(mute_label)
                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                let _ = this.dispatch(HudCommand::ToggleMute, cx);
                            })),
                    )
                    .child(
                        div()
                            .id("btn-interrupt")
                            .px(px(10.0))
                            .py(px(6.0))
                            .bg(rgb(0x451a1a))
                            .border_1()
                            .border_color(rgb(0x7f1d1d))
                            .rounded(px(8.0))
                            .text_color(rgb(0xfecaca))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(0x7f1d1d)))
                            .child("Stop")
                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                let _ = this.dispatch(HudCommand::GlobalInterrupt, cx);
                            })),
                    )
                    .child(
                        div()
                            .id("btn-clear")
                            .px(px(10.0))
                            .py(px(6.0))
                            .bg(rgb(BG_ELEVATED))
                            .border_1()
                            .border_color(rgb(BORDER_SUBTLE))
                            .rounded(px(8.0))
                            .text_color(rgb(TEXT_SECONDARY))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(0x283044)))
                            .child("Clear")
                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                let _ = this.dispatch(HudCommand::ClearHistory, cx);
                            })),
                    )
                    .child(
                        div()
                            .id("btn-settings")
                            .px(px(12.0))
                            .py(px(6.0))
                            .bg(rgb(0x1e3a5f))
                            .border_1()
                            .border_color(rgb(0x2563eb))
                            .rounded(px(8.0))
                            .text_color(rgb(0xe0f2fe))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(ACCENT_BLUE)))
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
            rgb(BG_INPUT_ACTIVE)
        } else {
            rgb(BG_INPUT)
        };
        let border = if is_active {
            rgb(BORDER_FOCUS)
        } else {
            rgb(BORDER_SUBTLE)
        };
        let is_empty = display_value.is_empty();
        let shown = if is_empty {
            if is_active {
                "▎".to_string()
            } else {
                placeholder.to_string()
            }
        } else if is_active {
            format!("{display_value}▎")
        } else {
            display_value
        };
        let text_col = if is_empty && !is_active {
            rgb(TEXT_MUTED)
        } else {
            rgb(TEXT_PRIMARY)
        };

        div()
            .flex()
            .flex_col()
            .gap(px(5.0))
            .child(div().text_color(rgb(TEXT_SECONDARY)).child(label))
            .child(
                div()
                    .id(id)
                    .w_full()
                    .px(px(12.0))
                    .py(px(8.0))
                    .bg(bg)
                    .border_1()
                    .border_color(border)
                    .text_color(text_col)
                    .rounded(px(8.0))
                    .cursor_text()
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
            "Zero Data Retention (ZDR): ON — strict allowlisted HTTPS only"
        } else {
            "Zero Data Retention (ZDR): OFF — custom endpoint allowed"
        };
        let zdr_bg = if self.settings_form.zero_data_retention {
            rgb(0x103324)
        } else {
            rgb(0x3b2a12)
        };
        let zdr_border = if self.settings_form.zero_data_retention {
            rgb(ACCENT_GREEN)
        } else {
            rgb(ACCENT_AMBER)
        };
        let api_key_dots = if self.settings_form.api_key_draft.expose().is_empty() {
            String::new()
        } else {
            "•".repeat(self.settings_form.api_key_draft.expose().chars().count())
        };

        div()
            .id("settings-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .min_h(px(0.0))
            .overflow_y_scroll()
            .gap(px(12.0))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .p(px(14.0))
                    .bg(rgb(BG_SURFACE))
                    .border_1()
                    .border_color(rgb(BORDER_SUBTLE))
                    .rounded(px(12.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .child("LLM Provider & Privacy"),
                            )
                            .child(div().text_color(rgb(TEXT_MUTED)).child(format!(
                                "API Key: {}",
                                self.snapshot.settings.api_key_masked
                            ))),
                    )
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
                        "New API Key (memory only, never written to disk; Ctrl+V supported)",
                        api_key_dots,
                        "Paste API key (masked)...",
                        ActiveField::SettingsApiKey,
                        cx,
                    ))
                    .child(
                        div()
                            .id("btn-toggle-zdr")
                            .px(px(12.0))
                            .py(px(8.0))
                            .bg(zdr_bg)
                            .border_1()
                            .border_color(zdr_border)
                            .rounded(px(8.0))
                            .text_color(rgb(TEXT_PRIMARY))
                            .cursor_pointer()
                            .child(zdr_label)
                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                this.settings_form.zero_data_retention =
                                    !this.settings_form.zero_data_retention;
                                cx.notify();
                            })),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .p(px(14.0))
                    .bg(rgb(BG_SURFACE))
                    .border_1()
                    .border_color(rgb(BORDER_SUBTLE))
                    .rounded(px(12.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .child("Local Voice (TinyASR) & Budget"),
                            )
                            .child(div().text_color(rgb(TEXT_MUTED)).child(format!(
                                "Status: {}",
                                self.snapshot.voice_status_redacted
                            ))),
                    )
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
                            .text_color(rgb(TEXT_MUTED))
                            .child("Shortcuts: Tab / Shift+Tab switch field · Enter save · Esc cancel · Ctrl+Backspace clear field"),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_end()
                    .gap(px(8.0))
                    .child(
                        div()
                            .id("btn-cancel-settings")
                            .px(px(16.0))
                            .py(px(8.0))
                            .bg(rgb(BG_ELEVATED))
                            .border_1()
                            .border_color(rgb(BORDER_SUBTLE))
                            .rounded(px(8.0))
                            .text_color(rgb(TEXT_SECONDARY))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(0x283044)))
                            .child("Cancel")
                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                this.close_settings(cx);
                            })),
                    )
                    .child(
                        div()
                            .id("btn-save-settings")
                            .px(px(18.0))
                            .py(px(8.0))
                            .bg(rgb(ACCENT_GREEN))
                            .rounded(px(8.0))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(rgb(0xffffff))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(0x22c55e)))
                            .child("Save Settings")
                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                this.save_settings(cx);
                            })),
                    ),
            )
    }

    fn render_quick_chip(
        &self,
        id: &'static str,
        label: &'static str,
        prompt: &'static str,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        div()
            .id(id)
            .px(px(12.0))
            .py(px(7.0))
            .bg(rgb(BG_ELEVATED))
            .border_1()
            .border_color(rgb(BORDER_SUBTLE))
            .rounded(px(99.0))
            .text_color(rgb(TEXT_PRIMARY))
            .cursor_pointer()
            .hover(|s| s.bg(rgb(0x243047)).border_color(rgb(BORDER_FOCUS)))
            .child(label)
            .on_click(cx.listener(move |this, _ev, _win, cx| {
                this.submit_chat_text(prompt.to_string(), cx);
            }))
    }

    fn render_chat_view(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let mut messages = div()
            .id("chat-scroll")
            .flex()
            .flex_col()
            .flex_1()
            .gap(px(10.0))
            .p(px(14.0))
            .bg(rgb(BG_SURFACE))
            .border_1()
            .border_color(rgb(BORDER_SUBTLE))
            .rounded(px(12.0))
            .min_h(px(0.0))
            .overflow_y_scroll();

        if self.snapshot.chat_history.is_empty() {
            messages = messages.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(12.0))
                    .p(px(16.0))
                    .bg(rgb(BG_INPUT))
                    .border_1()
                    .border_color(rgb(BORDER_SUBTLE))
                    .rounded(px(10.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .child("Ready to assist on your desktop"),
                            )
                            .child(
                                div()
                                    .id("btn-open-onboarding-empty")
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .bg(rgb(0x16382b))
                                    .border_1()
                                    .border_color(rgb(ACCENT_GREEN))
                                    .rounded(px(99.0))
                                    .text_color(rgb(0xa7f3d0))
                                    .cursor_pointer()
                                    .child("Quick Tour / $0 Demo")
                                    .on_click(cx.listener(|this, _ev, _win, cx| {
                                        let _ = this.dispatch(HudCommand::OpenOnboarding, cx);
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .text_color(rgb(TEXT_SECONDARY))
                            .child(format!(
                                "Speak your wake word (\"{}\") with local TinyASR, or type a command below. High-risk actions always pause for out-of-band approval.",
                                self.snapshot.settings.wake_word
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(px(8.0))
                            .child(self.render_quick_chip(
                                "chip-screen",
                                "What is on my screen?",
                                "Describe the active window on my screen.",
                                cx,
                            ))
                            .child(self.render_quick_chip(
                                "chip-notepad",
                                "Open Notepad",
                                "Open Notepad for quick notes.",
                                cx,
                            ))
                            .child(
                                div()
                                    .id("chip-settings")
                                    .px(px(12.0))
                                    .py(px(7.0))
                                    .bg(rgb(0x17253b))
                                    .border_1()
                                    .border_color(rgb(0x2563eb))
                                    .rounded(px(99.0))
                                    .text_color(rgb(0xbfdbfe))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(ACCENT_BLUE)))
                                    .child("Configure API Key & Model")
                                    .on_click(cx.listener(|this, _ev, _win, cx| {
                                        this.open_settings(cx);
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .text_color(rgb(TEXT_MUTED))
                            .child("Shortcuts: Enter send · Esc interrupt · Ctrl+, settings · Ctrl+K focus input"),
                    ),
            );
        } else {
            for entry in &self.snapshot.chat_history {
                match entry.role {
                    ChatRole::User => {
                        messages = messages.child(
                            div().flex().justify_end().child(
                                div()
                                    .max_w(px(580.0))
                                    .px(px(12.0))
                                    .py(px(9.0))
                                    .bg(rgb(0x1d3557))
                                    .border_1()
                                    .border_color(rgb(0x2b4c7e))
                                    .text_color(rgb(TEXT_PRIMARY))
                                    .rounded(px(10.0))
                                    .child(entry.text_redacted.clone()),
                            ),
                        );
                    }
                    ChatRole::Assistant => {
                        messages = messages.child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(4.0))
                                .max_w(px(640.0))
                                .px(px(12.0))
                                .py(px(10.0))
                                .bg(rgb(BG_ELEVATED))
                                .border_1()
                                .border_color(rgb(BORDER_SUBTLE))
                                .rounded(px(10.0))
                                .child(
                                    div()
                                        .text_color(rgb(0x93c5fd))
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                        .child("Vesper"),
                                )
                                .child(
                                    div()
                                        .text_color(rgb(TEXT_PRIMARY))
                                        .child(entry.text_redacted.clone()),
                                ),
                        );
                    }
                    ChatRole::System => {
                        messages = messages.child(
                            div().flex().justify_center().child(
                                div()
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .bg(rgb(BG_INPUT))
                                    .border_1()
                                    .border_color(rgb(BORDER_SUBTLE))
                                    .text_color(rgb(TEXT_MUTED))
                                    .rounded(px(99.0))
                                    .child(entry.text_redacted.clone()),
                            ),
                        );
                    }
                }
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
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .px(px(12.0))
                    .py(px(7.0))
                    .bg(rgb(0x132033))
                    .border_1()
                    .border_color(rgb(0x1e40af))
                    .text_color(rgb(0xbfdbfe))
                    .rounded(px(10.0))
                    .child(
                        div()
                            .w(px(8.0))
                            .h(px(8.0))
                            .rounded(px(99.0))
                            .bg(rgb(ACCENT_BLUE_HOVER)),
                    )
                    .child(format!("Hearing: {preview}")),
            );
        }

        if let Some(ref card) = self.snapshot.pending_confirmation {
            let token_id = card.token_id.clone();
            container = container.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .p(px(12.0))
                    .bg(rgb(0x2a1815))
                    .border_1()
                    .border_color(rgb(ACCENT_AMBER))
                    .rounded(px(12.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(rgb(0xfde68a))
                                    .child("Out-of-Band Approval Required"),
                            )
                            .child(
                                div()
                                    .px(px(8.0))
                                    .py(px(2.0))
                                    .bg(rgb(0x451a03))
                                    .text_color(rgb(0xfcd34d))
                                    .rounded(px(99.0))
                                    .child(format!("{}s remaining", card.expires_in_secs)),
                            ),
                    )
                    .child(
                        div()
                            .text_color(rgb(TEXT_PRIMARY))
                            .child(card.summary_redacted.clone()),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("btn-approve")
                                    .px(px(14.0))
                                    .py(px(6.0))
                                    .bg(rgb(ACCENT_GREEN))
                                    .rounded(px(8.0))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(rgb(0xffffff))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(0x22c55e)))
                                    .child("Approve Action")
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
                                    .px(px(14.0))
                                    .py(px(6.0))
                                    .bg(rgb(ACCENT_RED))
                                    .rounded(px(8.0))
                                    .text_color(rgb(0xffffff))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(0xef4444)))
                                    .child("Reject")
                                    .on_click(cx.listener(|this, _ev, _win, cx| {
                                        let _ = this.dispatch(HudCommand::RejectConfirmation, cx);
                                    })),
                            ),
                    ),
            );
        }

        let input_focused = self.active_field == ActiveField::ChatInput;
        let input_shown = if self.chat_input.is_empty() {
            if input_focused {
                "▎Type a command or ask about your screen...".to_string()
            } else {
                "Type a command or ask about your screen...".to_string()
            }
        } else if input_focused {
            format!("{}▎", self.chat_input)
        } else {
            self.chat_input.clone()
        };
        let input_color = if self.chat_input.is_empty() {
            rgb(TEXT_MUTED)
        } else {
            rgb(TEXT_PRIMARY)
        };
        let input_border = if input_focused {
            rgb(BORDER_FOCUS)
        } else {
            rgb(BORDER_SUBTLE)
        };

        container.child(
            div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .p(px(6.0))
                .bg(rgb(BG_SURFACE))
                .border_1()
                .border_color(input_border)
                .rounded(px(12.0))
                .child(
                    div()
                        .id("chat-input")
                        .flex_1()
                        .px(px(10.0))
                        .py(px(8.0))
                        .text_color(input_color)
                        .cursor_text()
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
                        .px(px(18.0))
                        .py(px(8.0))
                        .bg(rgb(ACCENT_BLUE))
                        .rounded(px(8.0))
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(rgb(0xffffff))
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(ACCENT_BLUE_HOVER)))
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

impl PonyVesperHudView {
    /// Compact Skydive/Benson floating `StatusPill` capsule header.
    fn render_status_pill(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let dot_color = if self.snapshot.pending_confirmation.is_some() {
            ACCENT_RED
        } else if self.snapshot.is_running_goal {
            ACCENT_AMBER
        } else if self.snapshot.has_paused_goal {
            0x8b5cf6
        } else if !self.snapshot.voice_muted {
            ACCENT_GREEN
        } else {
            TEXT_MUTED
        };

        let status_text = if !self.snapshot.step_status.is_empty() {
            self.snapshot.step_status.clone()
        } else if let Some(ref p) = self.snapshot.partial_preview_redacted {
            format!("Hearing: {p}")
        } else {
            format!(
                "{} · {}",
                self.snapshot.state_label, self.snapshot.voice_status_redacted
            )
        };

        let expanded = self.snapshot.panel_mode != HudPanelMode::CollapsedPill;
        let mut pill = div()
            .flex()
            .items_center()
            .justify_between()
            .gap(px(8.0))
            .px(px(12.0))
            .py(px(8.0))
            .bg(rgb(BG_SURFACE))
            .border_1()
            .border_color(rgb(BORDER_SUBTLE))
            .rounded(px(99.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .flex_1()
                    .min_w(px(0.0))
                    .child(
                        div()
                            .w(px(10.0))
                            .h(px(10.0))
                            .rounded(px(99.0))
                            .bg(rgb(dot_color)),
                    )
                    .child({
                        // Live 5-bar RMS voice waveform indicator (muted/idle = subtle baseline).
                        let rms = if self.snapshot.voice_muted {
                            0u8
                        } else {
                            self.snapshot.mic_rms_percent.min(100)
                        };
                        let weights: [f32; 5] = [0.45, 0.80, 1.0, 0.75, 0.50];
                        let bar_color = if rms > 5 {
                            rgb(ACCENT_GREEN)
                        } else {
                            rgb(BORDER_SUBTLE)
                        };
                        let mut wave = div().flex().items_center().gap(px(2.0)).h(px(14.0));
                        for w in weights {
                            let h_px = (3.0 + (f32::from(rms) / 100.0) * 11.0 * w).clamp(3.0, 14.0);
                            wave = wave
                                .child(div().w(px(2.5)).h(px(h_px)).rounded(px(2.0)).bg(bar_color));
                        }
                        wave
                    })
                    .child(
                        div()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(rgb(TEXT_PRIMARY))
                            .child("Vesper"),
                    )
                    .child(div().text_color(rgb(TEXT_SECONDARY)).truncate().child(
                        if !self.snapshot.heard_line_redacted.is_empty()
                            && !self.snapshot.voice_muted
                            && !self.snapshot.is_running_goal
                        {
                            format!("“{}”", self.snapshot.heard_line_redacted)
                        } else {
                            status_text
                        },
                    )),
            );

        let mut actions = div().flex().items_center().flex_shrink_0().gap(px(6.0));

        if self.snapshot.is_running_goal {
            actions = actions
                .child(
                    div()
                        .id("pill-pause")
                        .px(px(8.0))
                        .py(px(4.0))
                        .bg(rgb(ACCENT_AMBER))
                        .rounded(px(99.0))
                        .text_color(rgb(0xffffff))
                        .cursor_pointer()
                        .child("Pause")
                        .on_click(cx.listener(|this, _ev, _win, cx| {
                            let _ = this.dispatch(HudCommand::PauseGoal, cx);
                        })),
                )
                .child(
                    div()
                        .id("pill-stop")
                        .px(px(8.0))
                        .py(px(4.0))
                        .bg(rgb(ACCENT_RED))
                        .rounded(px(99.0))
                        .text_color(rgb(0xffffff))
                        .cursor_pointer()
                        .child("Stop")
                        .on_click(cx.listener(|this, _ev, _win, cx| {
                            let _ = this.dispatch(HudCommand::GlobalInterrupt, cx);
                        })),
                );
        } else if self.snapshot.has_paused_goal {
            actions = actions.child(
                div()
                    .id("pill-resume")
                    .px(px(9.0))
                    .py(px(4.0))
                    .bg(rgb(ACCENT_GREEN))
                    .rounded(px(99.0))
                    .text_color(rgb(0xffffff))
                    .cursor_pointer()
                    .child("Resume")
                    .on_click(cx.listener(|this, _ev, _win, cx| {
                        this.spawn_async_resume(cx);
                    })),
            );
        }

        if self.snapshot.is_watching {
            let watch_text = match &self.snapshot.watch_badge {
                Some(badge) => {
                    let mins = badge.remaining_secs / 60;
                    let secs = badge.remaining_secs % 60;
                    format!("Eye: {} ({mins:02}:{secs:02}) ×", badge.condition_label)
                }
                None => "Watch ×".to_string(),
            };
            actions = actions.child(
                div()
                    .id("pill-cancel-watch")
                    .px(px(8.0))
                    .py(px(4.0))
                    .bg(rgb(0x1e3a5f))
                    .border_1()
                    .border_color(rgb(ACCENT_BLUE))
                    .rounded(px(99.0))
                    .text_color(rgb(0xe0f2fe))
                    .cursor_pointer()
                    .child(watch_text)
                    .on_click(cx.listener(|this, _ev, _win, cx| {
                        let _ = this.dispatch(HudCommand::CancelWatch, cx);
                    })),
            );
        }

        if !self.snapshot.active_annotations.is_empty() {
            actions = actions.child(
                div()
                    .id("pill-clear-ink")
                    .px(px(8.0))
                    .py(px(4.0))
                    .bg(rgb(BG_ELEVATED))
                    .border_1()
                    .border_color(rgb(BORDER_SUBTLE))
                    .rounded(px(99.0))
                    .text_color(rgb(TEXT_SECONDARY))
                    .cursor_pointer()
                    .child("Clear Ink")
                    .on_click(cx.listener(|this, _ev, _win, cx| {
                        let _ = this.dispatch(HudCommand::ClearAnnotations, cx);
                    })),
            );
        }

        actions = actions
            .child(
                div()
                    .id("pill-mic")
                    .px(px(8.0))
                    .py(px(4.0))
                    .bg(rgb(if self.snapshot.voice_muted {
                        BG_ELEVATED
                    } else {
                        0x143326
                    }))
                    .border_1()
                    .border_color(rgb(BORDER_SUBTLE))
                    .rounded(px(99.0))
                    .text_color(rgb(if self.snapshot.voice_muted {
                        TEXT_MUTED
                    } else {
                        0x86efac
                    }))
                    .cursor_pointer()
                    .child(if self.snapshot.voice_muted {
                        "Muted"
                    } else {
                        "Mic On"
                    })
                    .on_click(cx.listener(|this, _ev, _win, cx| {
                        let _ = this.dispatch(HudCommand::ToggleMute, cx);
                    })),
            )
            .child(
                div()
                    .id("pill-dock")
                    .px(px(7.0))
                    .py(px(4.0))
                    .bg(rgb(BG_ELEVATED))
                    .rounded(px(99.0))
                    .text_color(rgb(TEXT_SECONDARY))
                    .cursor_pointer()
                    .child(self.snapshot.dock_position.label())
                    .on_click(cx.listener(|this, _ev, _win, cx| {
                        let _ = this.dispatch(HudCommand::CycleDockPosition, cx);
                    })),
            )
            .child(
                div()
                    .id("pill-expand")
                    .px(px(8.0))
                    .py(px(4.0))
                    .bg(rgb(ACCENT_BLUE))
                    .rounded(px(99.0))
                    .text_color(rgb(0xffffff))
                    .cursor_pointer()
                    .child(if expanded { "Collapse" } else { "Open" })
                    .on_click(cx.listener(|this, _ev, _win, cx| {
                        let _ = this.dispatch(HudCommand::ToggleExpand, cx);
                    })),
            )
            .child(
                div()
                    .id("pill-settings")
                    .px(px(8.0))
                    .py(px(4.0))
                    .bg(rgb(BG_ELEVATED))
                    .border_1()
                    .border_color(rgb(BORDER_SUBTLE))
                    .rounded(px(99.0))
                    .text_color(rgb(TEXT_SECONDARY))
                    .cursor_pointer()
                    .child("Settings")
                    .on_click(cx.listener(|this, _ev, _win, cx| {
                        this.open_settings(cx);
                    })),
            );

        pill = pill.child(actions);
        pill
    }

    /// 3-step Benson/Skydive first-run onboarding wizard with keyless $0 Try Demo.
    fn render_onboarding_view(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let (title, body, primary_label) = match self.snapshot.onboarding_step {
            OnboardingStep::Welcome => (
                "Step 1/3 — Meet Pony-Vesper Floating Copilot",
                "Vesper floats unobtrusively above your workspace with capture exclusion (WDA_EXCLUDEFROMCAPTURE), click-through Guide annotations, and instant Esc×2 emergency stop.",
                "Next: Provider & Voice",
            ),
            OnboardingStep::ProviderSetup => (
                "Step 2/3 — Privacy-First Multimodal Brain",
                "Configure OpenRouter (ZDR locked), OpenAI, Anthropic, or local Ollama in Settings anytime. Banking, payment, and password-manager tabs are blocked fail-closed.",
                "Next: Keyless Try Demo",
            ),
            OnboardingStep::TryDemo => (
                "Step 3/3 — Try Demo ($0, No API Key Required)",
                "Test the floating capsule, InkOverlay screen highlight, and local fast-path commands right now without entering an API key.",
                "Run $0 Try Demo",
            ),
        };

        let is_demo = self.snapshot.onboarding_step == OnboardingStep::TryDemo;
        div()
            .flex()
            .flex_col()
            .gap(px(14.0))
            .p(px(16.0))
            .bg(rgb(BG_SURFACE))
            .border_1()
            .border_color(rgb(BORDER_SUBTLE))
            .rounded(px(14.0))
            .child(
                div()
                    .font_weight(gpui::FontWeight::BOLD)
                    .text_color(rgb(TEXT_PRIMARY))
                    .child(title),
            )
            .child(div().text_color(rgb(TEXT_SECONDARY)).child(body))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .child(
                        div()
                            .id("onboard-skip")
                            .px(px(12.0))
                            .py(px(7.0))
                            .bg(rgb(BG_ELEVATED))
                            .rounded(px(8.0))
                            .text_color(rgb(TEXT_SECONDARY))
                            .cursor_pointer()
                            .child("Skip")
                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                let _ = this.dispatch(HudCommand::FinishOnboarding, cx);
                            })),
                    )
                    .child(
                        div()
                            .id("onboard-next")
                            .px(px(14.0))
                            .py(px(7.0))
                            .bg(rgb(if is_demo { ACCENT_GREEN } else { ACCENT_BLUE }))
                            .rounded(px(8.0))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(rgb(0xffffff))
                            .cursor_pointer()
                            .child(primary_label)
                            .on_click(cx.listener(move |this, _ev, _win, cx| {
                                if is_demo {
                                    let _ = this.dispatch(HudCommand::RunDemoTask, cx);
                                } else {
                                    let _ = this.dispatch(HudCommand::NextOnboardingStep, cx);
                                }
                            })),
                    ),
            )
    }
}

impl Render for PonyVesperHudView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // Defer floating window resize out of Render::render when panel mode or banner height changes.
        let extra_banner_h: u32 = if self.snapshot.pending_confirmation.is_some() {
            96
        } else if self.last_error_redacted.is_some() {
            52
        } else {
            0
        };
        let extra_pill_w: u32 = (if self.snapshot.is_running_goal {
            110
        } else {
            0
        }) + (if self.snapshot.is_watching { 76 } else { 0 })
            + (if !self.snapshot.active_annotations.is_empty() {
                80
            } else {
                0
            });
        let target_wh = match self.snapshot.panel_mode {
            HudPanelMode::CollapsedPill => (580u32 + extra_pill_w, 72u32 + extra_banner_h),
            HudPanelMode::ExpandedDrawer => (580u32, 460u32),
            HudPanelMode::Settings | HudPanelMode::Onboarding => (620u32, 560u32),
        };
        if target_wh != self.last_window_size {
            self.last_window_size = target_wh;
            let target_size = gpui::size(px(target_wh.0 as f32), px(target_wh.1 as f32));
            window.defer(cx, move |window, _cx| {
                window.resize(target_size);
            });
        }

        let mut root = div()
            .size_full()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::handle_key_down))
            .flex()
            .flex_col()
            .gap(px(10.0))
            .p(px(10.0))
            .bg(rgb(BG_CANVAS))
            .text_color(rgb(TEXT_PRIMARY))
            .child(self.render_status_pill(cx));

        if let Some(ref err_msg) = self.last_error_redacted {
            root = root.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .px(px(12.0))
                    .py(px(8.0))
                    .bg(rgb(0x311518))
                    .border_1()
                    .border_color(rgb(0x991b1b))
                    .text_color(rgb(0xfca5a5))
                    .rounded(px(10.0))
                    .child(format!("Error: {err_msg}"))
                    .child(
                        div()
                            .id("btn-dismiss-error")
                            .px(px(10.0))
                            .py(px(4.0))
                            .bg(rgb(0x5c2329))
                            .rounded(px(6.0))
                            .text_color(rgb(0xfee2e2))
                            .cursor_pointer()
                            .child("Dismiss")
                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                this.last_error_redacted = None;
                                cx.notify();
                            })),
                    ),
            );
        }

        // Draining countdown bar for any pending High-Risk OOB confirmation (with direct Approve/Reject).
        if let Some(ref card) = self.snapshot.pending_confirmation {
            let ratio = if card.total_ttl_secs > 0 {
                ((card.expires_in_secs.min(card.total_ttl_secs) as f32)
                    / (card.total_ttl_secs as f32))
                    .clamp(0.0, 1.0)
            } else {
                0.0
            };
            let token_id = card.token_id.clone();
            root = root.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .px(px(12.0))
                    .py(px(8.0))
                    .bg(rgb(0x2a1815))
                    .border_1()
                    .border_color(rgb(ACCENT_AMBER))
                    .rounded(px(10.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.0))
                                    .truncate()
                                    .text_color(rgb(0xfde68a))
                                    .child(format!(
                                        "Confirm ({}s): {}",
                                        card.expires_in_secs, card.summary_redacted
                                    )),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .id("btn-banner-approve")
                                            .px(px(10.0))
                                            .py(px(3.0))
                                            .bg(rgb(0x166534))
                                            .rounded(px(6.0))
                                            .text_color(rgb(0xdcfce7))
                                            .cursor_pointer()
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
                                            .id("btn-banner-reject")
                                            .px(px(10.0))
                                            .py(px(3.0))
                                            .bg(rgb(0x7f1d1d))
                                            .rounded(px(6.0))
                                            .text_color(rgb(0xfee2e2))
                                            .cursor_pointer()
                                            .child("Reject")
                                            .on_click(cx.listener(|this, _ev, _win, cx| {
                                                let _ = this
                                                    .dispatch(HudCommand::RejectConfirmation, cx);
                                            })),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .h(px(4.0))
                            .bg(rgb(0x451a03))
                            .rounded(px(99.0))
                            .child(
                                div()
                                    .w(gpui::relative(ratio))
                                    .h(px(4.0))
                                    .bg(rgb(ACCENT_AMBER))
                                    .rounded(px(99.0)),
                            ),
                    ),
            );
        }

        match self.snapshot.panel_mode {
            HudPanelMode::CollapsedPill => {}
            HudPanelMode::ExpandedDrawer => {
                root = root.child(self.render_chat_view(cx));
            }
            HudPanelMode::Settings => {
                root = root.child(self.render_settings_view(cx));
            }
            HudPanelMode::Onboarding => {
                root = root.child(self.render_onboarding_view(cx));
            }
        }

        root
    }
}

/// Launches the GPUI `=0.3.0` floating Skydive/Benson `StatusPill` HUD window,
/// returning immediately if `shutdown` is already cancelled.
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
                    gpui::size(px(560.0), px(72.0)),
                    cx,
                ))),
                window_min_size: Some(gpui::size(px(420.0), px(64.0))),
                titlebar: None,
                focus: true,
                show: true,
                kind: WindowKind::PopUp,
                is_movable: true,
                is_resizable: true,
                is_minimizable: false,
                app_id: Some("pony-vesper".into()),
                ..Default::default()
            };
            let ctrl_for_err = Arc::clone(&controller);
            let stop_for_view = shutdown.clone();
            let opening = cx.open_window(options, move |window, cx| {
                let view = cx.new(|cx| PonyVesperHudView::new(controller, stop_for_view, cx));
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
