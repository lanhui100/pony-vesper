//! Cross-platform OS-native `TtsEngine` (Windows SAPI5 via PowerShell, macOS `say`,
//! Linux `espeak-ng`/`espeak`/`spd-say`) with zero `unsafe` code and zero shell interpolation.
//!
//! Speech text is always delivered over child `stdin` (never interpolated into a command string),
//! and `stop()` immediately terminates the active child process.

use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use crate::pipeline::{TtsEngine, VoiceError};

const MAX_SPEECH_CHARS: usize = 2_048;

const TTS_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "LANG",
    "TERM",
    "XDG_RUNTIME_DIR",
    "PULSE_SERVER",
    "SYSTEMROOT",
    "WINDIR",
    "TEMP",
    "TMP",
];

/// Cleans markdown markers and control characters so spoken replies sound natural.
pub fn sanitize_for_speech(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_SPEECH_CHARS));
    let mut last_was_space = true;
    let mut count = 0usize;

    for ch in raw.chars() {
        if count >= MAX_SPEECH_CHARS {
            break;
        }
        if ch == '\0' || (ch.is_control() && ch != '\n' && ch != '\t') {
            continue;
        }
        if matches!(ch, '`' | '*' | '#' | '_') {
            continue;
        }
        if ch.is_whitespace() {
            if !last_was_space {
                out.push(' ');
                last_was_space = true;
                count += 1;
            }
        } else {
            out.push(ch);
            last_was_space = false;
            count += 1;
        }
    }
    out.trim().to_string()
}

/// Real OS-native TTS engine implementing `TtsEngine`.
pub struct NativeTtsEngine {
    safe_env: Vec<(String, String)>,
    active_child: Arc<Mutex<Option<Child>>>,
}

impl Default for NativeTtsEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeTtsEngine {
    pub fn new() -> Self {
        Self::with_safe_env(Vec::new())
    }

    pub fn with_safe_env(safe_env: Vec<(String, String)>) -> Self {
        Self {
            safe_env,
            active_child: Arc::new(Mutex::new(None)),
        }
    }

    fn apply_safe_env(&self, cmd: &mut Command) {
        cmd.env_clear();
        for (k, v) in &self.safe_env {
            if TTS_ENV_ALLOWLIST
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(k))
            {
                cmd.env(k, v);
            }
        }
    }

    fn spawn_backend(&self) -> Result<Child, VoiceError> {
        #[cfg(target_os = "windows")]
        {
            const SAPI_SCRIPT: &str = concat!(
                "Add-Type -AssemblyName System.Speech; ",
                "$s = New-Object System.Speech.Synthesis.SpeechSynthesizer; ",
                "$t = [Console]::In.ReadToEnd(); ",
                "if ($t) { $s.Speak($t) }"
            );
            let mut cmd = Command::new("powershell.exe");
            cmd.args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                SAPI_SCRIPT,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
            self.apply_safe_env(&mut cmd);
            cmd.spawn()
                .map_err(|e| VoiceError::TtsFailed(format!("Windows SAPI TTS spawn failed: {e}")))
        }
        #[cfg(target_os = "macos")]
        {
            let mut cmd = Command::new("/usr/bin/say");
            cmd.args(["-f", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            self.apply_safe_env(&mut cmd);
            cmd.spawn()
                .map_err(|e| VoiceError::TtsFailed(format!("macOS say spawn failed: {e}")))
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            let candidates: &[(&str, &[&str])] = &[
                ("espeak-ng", &["--stdin"]),
                ("espeak", &["--stdin"]),
                ("spd-say", &["-e"]),
            ];
            for &(prog, args) in candidates {
                let mut cmd = Command::new(prog);
                cmd.args(args)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                self.apply_safe_env(&mut cmd);
                if let Ok(child) = cmd.spawn() {
                    return Ok(child);
                }
            }
            Err(VoiceError::TtsFailed(
                "no Linux TTS backend found (install espeak-ng, espeak, or speech-dispatcher)"
                    .into(),
            ))
        }
    }
}

impl TtsEngine for NativeTtsEngine {
    fn speak(&self, text: &str) -> Result<(), VoiceError> {
        let clean = sanitize_for_speech(text);
        if clean.is_empty() {
            return Ok(());
        }

        // Stop any in-flight utterance before starting a new one.
        self.stop();

        let mut child = self.spawn_backend()?;
        if let Some(mut stdin) = child.stdin.take() {
            if let Err(err) = stdin.write_all(clean.as_bytes()) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(VoiceError::TtsFailed(format!(
                    "failed writing text to TTS stdin: {err}"
                )));
            }
            // Drop stdin so the TTS backend sees EOF and starts speaking immediately.
        }

        if let Ok(mut guard) = self.active_child.lock() {
            *guard = Some(child);
        } else {
            let _ = child.kill();
            let _ = child.wait();
        }
        Ok(())
    }

    fn stop(&self) {
        if let Ok(mut guard) = self.active_child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

impl Drop for NativeTtsEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_for_speech_strips_markdown_and_controls() {
        let cleaned = sanitize_for_speech("### **Hello**\n`world`\x00   test!");
        assert_eq!(cleaned, "Hello world test!");
    }

    #[test]
    fn sanitize_for_speech_respects_char_bound() {
        let huge = "a".repeat(MAX_SPEECH_CHARS + 500);
        assert_eq!(sanitize_for_speech(&huge).chars().count(), MAX_SPEECH_CHARS);
    }
}
