//! Custom `shortcuts.md` voice macro loader and deictic/watch query helpers (pure `std`).
//!
//! Every parsed shortcut compiles down to standard [`pony_vesper_safety::Action`] values so
//! custom macros ALWAYS flow through `SafetyGate`, `PrivacyShield`, and TOCTOU verification.

use pony_vesper_safety::Action;

/// Hard upper bound on shortcuts loaded from a single `shortcuts.md` file.
pub const MAX_SHORTCUTS: usize = 128;
/// Hard upper bound on a single line in `shortcuts.md`.
pub const MAX_SHORTCUT_LINE_BYTES: usize = 512;
/// Hard upper bound on chained actions in a single shortcut.
pub const MAX_SHORTCUT_ACTIONS: usize = 8;

/// A user-defined `$0` local voice/text shortcut parsed from `shortcuts.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceShortcut {
    pub trigger: String,
    pub actions: Vec<Action>,
}

/// Parses a Markdown `shortcuts.md` document into validated [`VoiceShortcut`] entries.
///
/// Supported line format (bullet optional, quotes around trigger optional, `;` chains actions):
/// - `- "screenshot" => key Ctrl+Shift+S`
/// - `- "standup" => open https://meet.google.com`
/// - `- "focus mode" => key Meta+Down ; scroll down`
/// - `- "run tests" => type cargo test`
///
/// Invalid lines, control characters, comments, and headings are safely ignored.
pub fn parse_shortcuts_markdown(markdown: &str) -> Vec<VoiceShortcut> {
    let mut out = Vec::new();
    for raw_line in markdown.lines() {
        if out.len() >= MAX_SHORTCUTS {
            break;
        }
        if raw_line.len() > MAX_SHORTCUT_LINE_BYTES {
            continue;
        }
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with("//")
            || line.starts_with("<!--")
        {
            continue;
        }
        let stripped = line
            .strip_prefix("- ")
            .or_else(|| line.strip_prefix("* "))
            .unwrap_or(line)
            .trim();
        let Some((raw_trigger, raw_spec)) = stripped.split_once("=>") else {
            continue;
        };
        let trigger = raw_trigger
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim()
            .to_ascii_lowercase();
        if trigger.is_empty() || trigger.len() > 80 || trigger.chars().any(|c| c.is_control()) {
            continue;
        }
        let mut actions = Vec::new();
        let mut valid = true;
        for part in raw_spec.split(';') {
            if actions.len() >= MAX_SHORTCUT_ACTIONS {
                break;
            }
            let step = part.trim();
            if step.is_empty() {
                continue;
            }
            match parse_shortcut_action(step) {
                Some(act) => actions.push(act),
                None => {
                    valid = false;
                    break;
                }
            }
        }
        if valid && !actions.is_empty() {
            out.push(VoiceShortcut { trigger, actions });
        }
    }
    out
}

fn parse_shortcut_action(spec: &str) -> Option<Action> {
    if spec.chars().any(|c| c.is_control()) {
        return None;
    }
    let lower = spec.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("key ") {
        let tokens: Vec<&str> = rest
            .split('+')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let (&last, mods) = tokens.split_last()?;
        let key = normalize_key_token(last);
        let modifiers = mods.iter().map(|m| normalize_mod_token(m)).collect();
        return Some(Action::PressKey { key, modifiers });
    }
    if lower == "scroll down" {
        return Some(Action::Scroll {
            delta_x: 0,
            delta_y: -300,
        });
    }
    if lower == "scroll up" {
        return Some(Action::Scroll {
            delta_x: 0,
            delta_y: 300,
        });
    }
    if lower == "scroll left" {
        return Some(Action::Scroll {
            delta_x: -240,
            delta_y: 0,
        });
    }
    if lower == "scroll right" {
        return Some(Action::Scroll {
            delta_x: 240,
            delta_y: 0,
        });
    }
    if let Some(prefix_len) = if lower.starts_with("open_app ") {
        Some("open_app ".len())
    } else if lower.starts_with("open ") {
        Some("open ".len())
    } else {
        None
    } {
        let app_id = spec[prefix_len..].trim();
        if is_valid_open_target(app_id) {
            return Some(Action::OpenApp {
                app_id: app_id.to_string(),
            });
        }
        return None;
    }
    if lower.starts_with("type ") {
        let text = spec["type ".len()..].trim();
        if !text.is_empty() && text.len() <= 240 {
            return Some(Action::TypeText {
                text: text.to_string(),
            });
        }
        return None;
    }
    None
}

/// Validates an `open` / `open_app` target:
/// - Allows only `https://` or `http://` URLs with a non-empty host and no whitespace/control chars
///   (blocks `file://`, `javascript:`, `ms-msdt:`, `search-ms:`, etc.).
/// - Otherwise allows only clean app identifiers/basenames (no path separators, `:`, or leading `-`).
pub fn is_valid_open_target(raw: &str) -> bool {
    let target = raw.trim();
    if target.is_empty() || target.len() > 160 || target.chars().any(|c| c.is_control()) {
        return false;
    }
    if target.starts_with('-') {
        return false;
    }
    let lower = target.to_ascii_lowercase();
    if lower.contains("://") {
        let rest = if let Some(r) = lower.strip_prefix("https://") {
            r
        } else if let Some(r) = lower.strip_prefix("http://") {
            r
        } else {
            return false;
        };
        if target.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return false;
        }
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return false;
        }
        let host = if let Some(after_open) = authority.strip_prefix('[') {
            let Some((v6, after_close)) = after_open.split_once(']') else {
                return false;
            };
            if v6.is_empty() || !v6.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
                return false;
            }
            if !after_close.is_empty() {
                let Some(port) = after_close.strip_prefix(':') else {
                    return false;
                };
                if !port.bytes().all(|b| b.is_ascii_digit())
                    || port.parse::<u16>().ok().filter(|&p| p > 0).is_none()
                {
                    return false;
                }
            }
            return true;
        } else if let Some((h, port)) = authority.split_once(':') {
            if !port.bytes().all(|b| b.is_ascii_digit())
                || port.parse::<u16>().ok().filter(|&p| p > 0).is_none()
            {
                return false;
            }
            h
        } else {
            authority
        };
        return !host.is_empty()
            && !host.starts_with('.')
            && !host.ends_with('.')
            && !host.contains("..")
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    }
    !(target.contains(':') || target.contains('/') || target.contains('\\'))
}

fn normalize_mod_token(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ctrl" | "control" => "Ctrl".into(),
        "alt" | "option" => "Alt".into(),
        "shift" => "Shift".into(),
        "cmd" | "command" => "Cmd".into(),
        "win" | "meta" | "super" => "Meta".into(),
        other => other.to_string(),
    }
}

fn normalize_key_token(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "left" => "Left".into(),
        "right" => "Right".into(),
        "up" => "Up".into(),
        "down" => "Down".into(),
        "tab" => "Tab".into(),
        "enter" | "return" => "Enter".into(),
        "esc" | "escape" => "Escape".into(),
        "space" => "Space".into(),
        other => other.to_ascii_uppercase(),
    }
}

/// Detects deictic / cursor-aware inspection queries that benefit from a high-res `CloseUp` crop.
pub fn is_deictic_closeup_query(text: &str) -> bool {
    let lower = text.trim().to_ascii_lowercase();
    lower.contains("what is this")
        || lower.contains("what's this")
        || lower.contains("what is that")
        || lower.contains("look here")
        || lower.contains("zoom in")
        || lower.contains("read this")
        || text.contains("这是什么")
        || text.contains("看看这里")
        || text.contains("放大看")
}

/// Parsed natural-language `WatchEye` intent covering all four `$0` local watch presets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedWatchIntent {
    TitleContains(String),
    TitleChanged,
    ScreenChanged,
    ScreenStabilized { stable_polls_required: u8 },
}

fn extract_watch_needle(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim_matches('「')
        .trim_matches('」')
        .trim();
    if trimmed.is_empty() || trimmed.chars().count() > 80 || trimmed.chars().any(|c| c.is_control())
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Parses natural-language commands asking Vesper to watch the active window/screen locally (`$0`).
pub fn parse_watch_command(text: &str) -> Option<ParsedWatchIntent> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();

    // 1) TitleContains presets (EN / ZH)
    for prefix in [
        "watch until title contains ",
        "watch for title containing ",
        "tell me when title says ",
        "tell me when title contains ",
        "notify me when title contains ",
        "watch for ",
    ] {
        if lower.starts_with(prefix) {
            let rest = &trimmed[prefix.len()..];
            // Avoid stealing "watch for title change" / "watch for screen change"
            let rest_lower = rest.trim().to_ascii_lowercase();
            if rest_lower.starts_with("title change") || rest_lower.starts_with("screen change") {
                break;
            }
            if let Some(needle) = extract_watch_needle(rest) {
                return Some(ParsedWatchIntent::TitleContains(needle));
            }
        }
    }
    for prefix in ["盯住标题出现", "等标题包含", "标题出现", "标题包含"] {
        if let Some(idx) = trimmed.find(prefix) {
            let rest = &trimmed[idx + prefix.len()..];
            let rest = rest
                .trim_end_matches("告诉我")
                .trim_end_matches("提醒我")
                .trim_end_matches("时")
                .trim();
            if let Some(needle) = extract_watch_needle(rest) {
                return Some(ParsedWatchIntent::TitleContains(needle));
            }
        }
    }

    // 2) TitleChanged presets (EN / ZH)
    if lower.contains("title change")
        || lower.contains("title changes")
        || trimmed.contains("标题变化")
        || trimmed.contains("标题变了")
    {
        return Some(ParsedWatchIntent::TitleChanged);
    }

    // 3) ScreenChanged presets (EN / ZH)
    if lower.contains("screen change")
        || lower.contains("screen changes")
        || lower.contains("something changes")
        || lower.contains("when anything changes")
        || trimmed.contains("屏幕变化")
        || trimmed.contains("画面变化")
        || trimmed.contains("画面变了")
    {
        return Some(ParsedWatchIntent::ScreenChanged);
    }

    // 4) ScreenStabilized presets (EN / ZH)
    if lower.starts_with("watch this")
        || lower.contains("tell me when this finishes")
        || lower.contains("tell me when it finishes")
        || lower.contains("notify me when done")
        || trimmed.contains("盯住这个")
        || trimmed.contains("完成后告诉我")
        || trimmed.contains("结束时提醒我")
    {
        return Some(ParsedWatchIntent::ScreenStabilized {
            stable_polls_required: 3,
        });
    }

    None
}

/// Detects natural-language commands asking Vesper to watch the active window/screen locally (`$0`).
pub fn is_watch_command(text: &str) -> bool {
    parse_watch_command(text).is_some()
}

/// Say-it-at-any-time `$0` local meta-control commands that adjust assistant behavior
/// without spending an LLM turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetaControlCommand {
    /// Mute or unmute spoken TTS replies (`"stop talking back"` / `"start talking back"`).
    SetTtsMuted(bool),
    /// Adjust default reasoning effort (`"lower your effort"` / `"think harder"` / `"normal effort"`).
    SetReasoningEffort(crate::llm::ReasoningEffort),
    /// Store a user-spoken fact in personal memory (`"remember that ..."`).
    RememberFact(String),
    /// Remove matching user-spoken facts from personal memory (`"forget ..."`).
    ForgetFact(String),
}

/// Parses a user utterance into a `$0` local [`MetaControlCommand`] if it matches a
/// say-it-at-any-time meta-control phrase.
pub fn parse_meta_control_command(raw: &str) -> Option<MetaControlCommand> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 300 || trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    let clean = trimmed
        .trim_end_matches(['.', '!', '?', '。', '！', '？'])
        .trim();
    let lower = clean.to_ascii_lowercase();

    // 1. TTS mute / unmute
    if matches!(
        lower.as_str(),
        "stop talking back"
            | "stop talking"
            | "mute voice"
            | "mute replies"
            | "mute speech"
            | "quiet mode"
            | "be quiet"
            | "别说话了"
            | "停止播报"
            | "关闭语音回复"
            | "静音回复"
    ) {
        return Some(MetaControlCommand::SetTtsMuted(true));
    }
    if matches!(
        lower.as_str(),
        "start talking back"
            | "unmute voice"
            | "unmute replies"
            | "unmute speech"
            | "speak again"
            | "打开语音回复"
            | "恢复语音播报"
    ) {
        return Some(MetaControlCommand::SetTtsMuted(false));
    }

    // 2. Reasoning effort control
    if matches!(
        lower.as_str(),
        "lower your effort"
            | "lower effort"
            | "use low effort"
            | "low effort"
            | "faster mode"
            | "降低思考深度"
            | "快速模式"
    ) {
        return Some(MetaControlCommand::SetReasoningEffort(
            crate::llm::ReasoningEffort::Low,
        ));
    }
    if matches!(
        lower.as_str(),
        "normal effort"
            | "default effort"
            | "reset effort"
            | "standard effort"
            | "正常模式"
            | "默认思考深度"
    ) {
        return Some(MetaControlCommand::SetReasoningEffort(
            crate::llm::ReasoningEffort::Normal,
        ));
    }
    if matches!(
        lower.as_str(),
        "higher effort"
            | "high effort"
            | "use high effort"
            | "raise your effort"
            | "think harder"
            | "提高思考深度"
            | "深度思考模式"
    ) {
        return Some(MetaControlCommand::SetReasoningEffort(
            crate::llm::ReasoningEffort::High,
        ));
    }

    // 3. Explicit spoken remember / forget memory commands
    for prefix in [
        "remember that ",
        "remember to ",
        "remember ",
        "记住我",
        "记住 ",
        "请记住 ",
    ] {
        if lower.starts_with(prefix) {
            let fact = clean[prefix.len()..].trim();
            if !fact.is_empty() && fact.len() <= 240 {
                let normalized = if prefix == "记住我" {
                    format!("我{fact}")
                } else {
                    fact.to_string()
                };
                return Some(MetaControlCommand::RememberFact(normalized));
            }
            return None;
        }
    }
    for prefix in [
        "forget that ",
        "forget about ",
        "forget ",
        "忘掉 ",
        "忘记 ",
        "删除记忆 ",
    ] {
        if lower.starts_with(prefix) {
            let query = clean[prefix.len()..].trim();
            if !query.is_empty() && query.len() <= 240 {
                return Some(MetaControlCommand::ForgetFact(query.to_string()));
            }
            return None;
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_shortcuts_markdown_handles_valid_chained_and_malformed_lines() {
        let mut md = String::from(
            "# My Voice Shortcuts\n\
             - \"screenshot\" => key Ctrl+Shift+S\n\
             * \"focus mode\" => key Win+Down ; scroll down\n\
             - \"notes\" => open notepad\n\
             - \"greet\" => type hello world\n\
             - \"unknown\" => frobnicate something\n",
        );
        md.push_str("- \"bad_ctrl\" => type hello");
        md.push('\x07');
        md.push_str("world\n");

        let parsed = parse_shortcuts_markdown(&md);
        assert_eq!(parsed.len(), 4);
        assert_eq!(parsed[0].trigger, "screenshot");
        assert_eq!(
            parsed[0].actions,
            vec![Action::PressKey {
                key: "S".into(),
                modifiers: vec!["Ctrl".into(), "Shift".into()],
            }]
        );
        assert_eq!(parsed[1].trigger, "focus mode");
        assert_eq!(parsed[1].actions.len(), 2);
        assert_eq!(parsed[2].trigger, "notes");
        assert_eq!(
            parsed[2].actions,
            vec![Action::OpenApp {
                app_id: "notepad".into()
            }]
        );
        assert_eq!(parsed[3].trigger, "greet");
    }

    #[test]
    fn open_target_rejects_userinfo_query_fragment_and_invalid_ports() {
        let md = r#"
- "bad1" => open https://user@evil.example/path
- "bad2" => open https://?q=1
- "bad3" => open https://#frag
- "bad4" => open https://:443
- "bad5" => open https://example.com:0
- "ok1" => open https://example.com:8443/docs?x=1#top
- "ok2" => open http://[::1]:11434/v1
"#;
        let parsed = parse_shortcuts_markdown(md);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].trigger, "ok1");
        assert_eq!(parsed[1].trigger, "ok2");
    }

    #[test]
    fn deictic_and_watch_detectors_match_english_and_chinese() {
        assert!(is_deictic_closeup_query("What is this icon?"));
        assert!(is_deictic_closeup_query("帮我看看这里是什么"));
        assert!(!is_deictic_closeup_query("scroll down"));

        assert!(is_watch_command("tell me when this finishes"));
        assert!(is_watch_command("完成后告诉我"));
        assert!(!is_watch_command("open calculator"));
    }

    #[test]
    fn v021_parse_watch_command_covers_all_four_presets_en_and_zh() {
        assert_eq!(
            parse_watch_command("notify me when title contains Build Passed"),
            Some(ParsedWatchIntent::TitleContains("Build Passed".into()))
        );
        assert_eq!(
            parse_watch_command("标题包含 编译完成 告诉我"),
            Some(ParsedWatchIntent::TitleContains("编译完成".into()))
        );
        assert_eq!(
            parse_watch_command("tell me when title changes"),
            Some(ParsedWatchIntent::TitleChanged)
        );
        assert_eq!(
            parse_watch_command("标题变化时提醒我"),
            Some(ParsedWatchIntent::TitleChanged)
        );
        assert_eq!(
            parse_watch_command("notify me when screen changes"),
            Some(ParsedWatchIntent::ScreenChanged)
        );
        assert_eq!(
            parse_watch_command("画面变化提醒我"),
            Some(ParsedWatchIntent::ScreenChanged)
        );
        assert_eq!(
            parse_watch_command("watch this and tell me when it finishes"),
            Some(ParsedWatchIntent::ScreenStabilized {
                stable_polls_required: 3
            })
        );
        assert_eq!(parse_watch_command("open firefox"), None);
    }
}
