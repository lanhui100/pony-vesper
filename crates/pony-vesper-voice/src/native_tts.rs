//! Cross-platform OS-native `TtsEngine` (Windows SAPI5 via persistent UTF-8 PowerShell worker,
//! macOS `say`, Linux `espeak-ng`/`espeak`/`spd-say`) with zero `unsafe` code and zero shell
//! interpolation.
//!
//! Speech text is always delivered over child `stdin` (never interpolated into a command string),
//! and `stop()` immediately terminates the active child process.

use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use crate::pipeline::{TtsEngine, VoiceError};

const MAX_SPEECH_CHARS: usize = 2_048;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Allowlisted non-secret environment variables safe to forward to OS TTS backends.
pub const TTS_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "LANG",
    "TERM",
    "XDG_RUNTIME_DIR",
    "PULSE_SERVER",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
];

/// PowerShell SAPI5 persistent UTF-8 line-reader script (always compiled for unit testing).
pub const WINDOWS_SAPI_WORKER_SCRIPT: &str = concat!(
    "Add-Type -AssemblyName System.Speech; ",
    "$s = New-Object System.Speech.Synthesis.SpeechSynthesizer; ",
    "$r = [System.IO.StreamReader]::new([Console]::OpenStandardInput(), [System.Text.UTF8Encoding]::new($false)); ",
    "while (($line = $r.ReadLine()) -ne $null) { ",
    "$s.SpeakAsyncCancelAll(); ",
    "if ($line.Length -gt 0) { [void]$s.SpeakAsync($line) } ",
    "}"
);

/// Cleans markdown markers and control characters so spoken replies sound natural
/// and fit on a single UTF-8 line for persistent stdin workers.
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
            use std::os::windows::process::CommandExt;

            let mut cmd = Command::new("powershell.exe");
            cmd.args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                WINDOWS_SAPI_WORKER_SCRIPT,
            ])
            .creation_flags(CREATE_NO_WINDOW)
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

        #[cfg(target_os = "windows")]
        {
            let mut guard = self
                .active_child
                .lock()
                .map_err(|_| VoiceError::TtsFailed("TTS worker lock poisoned".into()))?;
            let needs_spawn = match guard.as_mut() {
                Some(child) => matches!(child.try_wait(), Ok(Some(_)) | Err(_)),
                None => true,
            };
            if needs_spawn {
                if let Some(mut old) = guard.take() {
                    let _ = old.kill();
                    let _ = old.wait();
                }
                *guard = Some(self.spawn_backend()?);
            }
            if let Some(child) = guard.as_mut() {
                if let Some(stdin) = child.stdin.as_mut() {
                    let mut line = String::with_capacity(clean.len() + 1);
                    line.push_str(&clean);
                    line.push('\n');
                    if stdin.write_all(line.as_bytes()).is_ok() && stdin.flush().is_ok() {
                        return Ok(());
                    }
                }
            }
            // Retry once with a fresh worker if the persistent pipe closed unexpectedly.
            if let Some(mut old) = guard.take() {
                let _ = old.kill();
                let _ = old.wait();
            }
            let mut fresh = self.spawn_backend()?;
            if let Some(stdin) = fresh.stdin.as_mut() {
                let mut line = String::with_capacity(clean.len() + 1);
                line.push_str(&clean);
                line.push('\n');
                if let Err(err) = stdin
                    .write_all(line.as_bytes())
                    .and_then(|()| stdin.flush())
                {
                    let _ = fresh.kill();
                    let _ = fresh.wait();
                    return Err(VoiceError::TtsFailed(format!(
                        "failed writing text to Windows TTS stdin: {err}"
                    )));
                }
            }
            *guard = Some(fresh);
            Ok(())
        }

        #[cfg(not(target_os = "windows"))]
        {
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
        assert!(!cleaned.contains('\n'));
    }

    #[test]
    fn sanitize_for_speech_respects_char_bound() {
        let huge = "a".repeat(MAX_SPEECH_CHARS + 500);
        assert_eq!(sanitize_for_speech(&huge).chars().count(), MAX_SPEECH_CHARS);
    }

    #[test]
    fn windows_sapi_script_sets_utf8_input_encoding_and_allowlist_has_comspec() {
        assert!(WINDOWS_SAPI_WORKER_SCRIPT.contains("OpenStandardInput()"));
        assert!(WINDOWS_SAPI_WORKER_SCRIPT.contains("UTF8Encoding"));
        assert!(WINDOWS_SAPI_WORKER_SCRIPT.contains("SpeakAsyncCancelAll()"));
        assert!(WINDOWS_SAPI_WORKER_SCRIPT.contains("SpeakAsync($line)"));
        assert!(TTS_ENV_ALLOWLIST.contains(&"COMSPEC"));
        assert!(TTS_ENV_ALLOWLIST.contains(&"APPDATA"));
    }
}
