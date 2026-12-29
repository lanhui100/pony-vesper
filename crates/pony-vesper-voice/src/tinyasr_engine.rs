//! Local CPU-only INT4 streaming ASR via Telegram TinyASR (`--features tinyasr`),
//! aligned with `pony-speak`'s TinyASR catalog pins, TZF header validation,
//! CJK word-piece spacing, and quiet-mic VAD rescue heuristics.

use std::path::{Path, PathBuf};

use crate::pipeline::VoiceError;

#[cfg(feature = "tinyasr")]
use std::fs::File;
#[cfg(feature = "tinyasr")]
use std::io::{BufRead, BufReader, Read};

#[cfg(feature = "tinyasr")]
use flate2::read::GzDecoder;

#[cfg(feature = "tinyasr")]
use crate::pipeline::AsrEngine;

/// Official Hugging Face repository hosting TinyASR `.tzf.gz` packs and Silero VAD weights.
pub const TINYASR_REPO_ID: &str = "TelegramMessenger/TinyASR";

/// Pinned immutable commit SHA for verified TinyASR model packs.
pub const TINYASR_REVISION: &str = "7a22af6ecb5b28aab96afb92be6b528b079a4d7d";

/// Native 16 kHz sample rate expected by TinyASR.
pub const TINYASR_SAMPLE_RATE_HZ: u32 = 16_000;

/// Companion Silero VAD ONNX model descriptor required by `tinyasr::Models::load`.
pub struct TinyAsrFileSpec {
    pub filename: &'static str,
    pub size_bytes: u64,
    pub sha256: &'static str,
}

pub const TINYASR_VAD: TinyAsrFileSpec = TinyAsrFileSpec {
    filename: "models/silero_vad.onnx.gz",
    size_bytes: 1_936_861,
    sha256: "4f4fd094f7d05a852d037c5c190c91fd2c0b87047f4f788da63ad7322e7fbc13",
};

/// Pinned TinyASR language pack metadata.
pub struct TinyAsrPackSpec {
    pub name: &'static str,
    pub filename: &'static str,
    pub size_bytes: u64,
    pub sha256: &'static str,
    pub languages: &'static [&'static str],
}

pub const TINYASR_PACKS: &[TinyAsrPackSpec] = &[
    TinyAsrPackSpec {
        name: "TinyASR Chinese",
        filename: "models/zh.tzf.gz",
        size_bytes: 37_248_428,
        sha256: "533cd1ccf30fc6f4e0308dfa81f80f0323bacc51a927c1850a24e7a8e176bb59",
        languages: &["zh-Hans", "zh-Hant"],
    },
    TinyAsrPackSpec {
        name: "TinyASR English / Russian / Ukrainian",
        filename: "models/en-ru-uk.tzf.gz",
        size_bytes: 33_400_935,
        sha256: "5215d4e6c90b9c119f1267862d83833ba5b6ea9c28c5df4ebefe4265e26f2f53",
        languages: &["en", "ru", "uk"],
    },
    TinyAsrPackSpec {
        name: "TinyASR Cantonese",
        filename: "models/yue.tzf.gz",
        size_bytes: 39_728_127,
        sha256: "8e7cce5aed5c546930259bb7f0eb5073b72194c2a403775b5b30e00c32fec29e",
        languages: &["yue"],
    },
    TinyAsrPackSpec {
        name: "TinyASR Japanese",
        filename: "models/ja.tzf.gz",
        size_bytes: 38_764_152,
        sha256: "a45ae9ceefd835f445129186d305162ee40a2c7603b2c8bd762e4a51cbb303d7",
        languages: &["ja"],
    },
    TinyAsrPackSpec {
        name: "TinyASR Korean",
        filename: "models/ko.tzf.gz",
        size_bytes: 37_771_646,
        sha256: "90628502ceb88b0d06f7d47a0d01f2a2c5be7ff5df940050c8a58837396a24f0",
        languages: &["ko"],
    },
];

/// Local file paths and optional target language for `TinyAsrEngine`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TinyAsrConfig {
    pub asr_model_path: PathBuf,
    pub vad_model_path: PathBuf,
    pub language: Option<String>,
}

/// Ordered HTTPS mirrors for downloading pinned `TelegramMessenger/TinyASR` files.
pub const TINYASR_DOWNLOAD_HOSTS: &[&str] = &["https://huggingface.co", "https://hf-mirror.com"];

/// Selects the pinned TinyASR language pack matching an optional language hint
/// (defaults to Chinese `zh.tzf.gz` when unspecified or unrecognized).
pub fn select_tinyasr_pack(language: Option<&str>) -> &'static TinyAsrPackSpec {
    if let Some(req) = language.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = req.to_ascii_lowercase();
        let prefix = lower.split(['-', '_']).next().unwrap_or(&lower);
        for pack in TINYASR_PACKS {
            if pack.languages.iter().any(|&lang| {
                let lp = lang.to_ascii_lowercase();
                lp == lower || lp.split(['-', '_']).next() == Some(prefix)
            }) {
                return pack;
            }
        }
    }
    &TINYASR_PACKS[0]
}

/// Strips the remote `models/` prefix to produce a safe flat local filename.
pub fn tinyasr_local_filename(remote_filename: &str) -> &str {
    remote_filename
        .rsplit('/')
        .next()
        .unwrap_or(remote_filename)
}

/// Builds ordered pinned HTTPS download URLs (Hugging Face primary, hf-mirror fallback).
pub fn tinyasr_download_urls(remote_filename: &str) -> Vec<String> {
    let trimmed = remote_filename.trim_start_matches('/');
    TINYASR_DOWNLOAD_HOSTS
        .iter()
        .map(|host| format!("{host}/{TINYASR_REPO_ID}/resolve/{TINYASR_REVISION}/{trimmed}"))
        .collect()
}

/// Discovers local TinyASR model + Silero VAD files inside `models_dir`, if present.
pub fn discover_tinyasr_in_dir(
    models_dir: &Path,
    language: Option<String>,
) -> Option<TinyAsrConfig> {
    let vad_candidates = ["silero_vad.onnx.gz", "silero_vad.onnx"];
    let vad_model_path = vad_candidates
        .iter()
        .map(|name| models_dir.join(name))
        .find(|p| p.is_file())?;

    let asr_candidates = [
        "zh.tzf.gz",
        "zh.tzf",
        "en-ru-uk.tzf.gz",
        "en-ru-uk.tzf",
        "yue.tzf.gz",
        "yue.tzf",
        "ja.tzf.gz",
        "ja.tzf",
        "ko.tzf.gz",
        "ko.tzf",
    ];
    let asr_model_path = asr_candidates
        .iter()
        .map(|name| models_dir.join(name))
        .find(|p| p.is_file())?;

    Some(TinyAsrConfig {
        asr_model_path,
        vad_model_path,
        language,
    })
}

const TZF_MAGICS: &[[u8; 4]] = &[
    *b"TZF1", *b"TZF2", *b"TZF3", *b"TZF4", *b"TZF5", *b"TZF6", *b"TZF7",
];

/// Checks whether uncompressed bytes start with a valid TinyASR `TZF1`..=`TZF7` magic header.
pub fn is_valid_tzf_magic(header: &[u8]) -> bool {
    header.len() >= 4 && TZF_MAGICS.iter().any(|m| &header[..4] == m)
}

/// Converts 16-bit signed PCM samples into normalized `f32` samples in `[-1.0, 1.0]`.
pub fn pcm_i16_to_f32(pcm: &[i16]) -> Vec<f32> {
    pcm.iter().map(|&s| f32::from(s) / 32_768.0).collect()
}

/// Resolves an optional requested language code against the loaded pack's supported languages.
pub fn resolve_language_from_list(
    supported: &[&str],
    requested: Option<&str>,
) -> Result<String, VoiceError> {
    if supported.is_empty() {
        return Err(VoiceError::AsrFailed(
            "TinyASR pack reports no supported languages".into(),
        ));
    }
    let Some(req) = requested.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(supported[0].to_string());
    };
    if let Some(&exact) = supported.iter().find(|&&s| s.eq_ignore_ascii_case(req)) {
        return Ok(exact.to_string());
    }
    let req_lower = req.to_ascii_lowercase();
    let req_prefix = req_lower.split(['-', '_']).next().unwrap_or(&req_lower);
    if let Some(&matched) = supported.iter().find(|&&s| {
        let s_lower = s.to_ascii_lowercase();
        let s_prefix = s_lower.split(['-', '_']).next().unwrap_or(&s_lower);
        s_prefix == req_prefix
    }) {
        return Ok(matched.to_string());
    }
    // Fallback to the pack's primary language if a single-family pack is loaded.
    Ok(supported[0].to_string())
}

const RMS_FRAME_SAMPLES: usize = (TINYASR_SAMPLE_RATE_HZ as usize) / 50;
const QUIET_VAD_RESCUE_MIN_RMS: f32 = 0.006;
const QUIET_VAD_RESCUE_MAX_RMS: f32 = 0.08;
const QUIET_VAD_RESCUE_TARGET_RMS: f32 = 0.15;
const QUIET_VAD_RESCUE_MAX_GAIN: f32 = 4.0;

#[cfg(feature = "tinyasr")]
const MAX_TINYASR_THREADS: usize = 4;
#[cfg(feature = "tinyasr")]
const QUIET_VAD_RESCUE_MIN_SECS: f32 = 2.8;

/// Computes 90th-percentile 20 ms frame RMS (spike-resistant quiet-mic estimation).
pub fn p90_frame_rms(pcm: &[f32]) -> f32 {
    if pcm.is_empty() {
        return 0.0;
    }
    let mut rms_values: Vec<f32> = pcm
        .chunks(RMS_FRAME_SAMPLES)
        .map(|frame| {
            let energy: f32 = frame.iter().map(|&s| s * s).sum();
            (energy / frame.len() as f32).sqrt()
        })
        .collect();
    rms_values.sort_by(|a, b| a.total_cmp(b));
    let idx = ((rms_values.len().saturating_sub(1)) * 9) / 10;
    rms_values[idx]
}

/// Boosts quiet speech (up to +12 dB) so TinyASR's internal Silero VAD does not drop soft speech.
pub fn normalize_quiet_pcm_for_vad(pcm: &[f32]) -> Option<Vec<f32>> {
    let active_rms = p90_frame_rms(pcm);
    if !(QUIET_VAD_RESCUE_MIN_RMS..QUIET_VAD_RESCUE_MAX_RMS).contains(&active_rms) {
        return None;
    }
    let gain = (QUIET_VAD_RESCUE_TARGET_RMS / active_rms).min(QUIET_VAD_RESCUE_MAX_GAIN);
    Some(pcm.iter().map(|&s| (s * gain).clamp(-1.0, 1.0)).collect())
}

fn is_no_space_script(c: char) -> bool {
    matches!(
        c,
        '\u{2E80}'..='\u{2EFF}'
            | '\u{2F00}'..='\u{2FDF}'
            | '\u{3000}'..='\u{303F}'
            | '\u{3040}'..='\u{309F}'
            | '\u{30A0}'..='\u{30FF}'
            | '\u{3100}'..='\u{312F}'
            | '\u{3400}'..='\u{4DBF}'
            | '\u{4E00}'..='\u{9FFF}'
            | '\u{F900}'..='\u{FAFF}'
            | '\u{FF00}'..='\u{FFEF}'
            | '\u{20000}'..='\u{2EBEF}'
            | '\u{0E00}'..='\u{0E7F}'
            | '\u{0E80}'..='\u{0EFF}'
            | '\u{1000}'..='\u{109F}'
            | '\u{1780}'..='\u{17FF}'
    )
}

fn is_closing_or_stop_punct(c: char) -> bool {
    matches!(
        c,
        ',' | '.'
            | ';'
            | ':'
            | '!'
            | '?'
            | ')'
            | ']'
            | '}'
            | '，'
            | '。'
            | '！'
            | '？'
            | '：'
            | '；'
            | '、'
            | '）'
            | '】'
            | '》'
            | '」'
            | '』'
    )
}

fn is_opening_bracket(c: char) -> bool {
    matches!(c, '(' | '[' | '{' | '（' | '【' | '《' | '「' | '『')
}

fn should_insert_space(prev_char: Option<char>, text: &str, join: bool) -> bool {
    let Some(prev) = prev_char else {
        return false;
    };
    let Some(next) = text.chars().next() else {
        return false;
    };
    if join || prev.is_whitespace() || next.is_whitespace() {
        return false;
    }
    if is_closing_or_stop_punct(next) || is_opening_bracket(prev) {
        return false;
    }
    !(is_no_space_script(prev) && is_no_space_script(next))
}

/// Joins `(text, join)` word pieces into natural text, suppressing spurious ASCII spaces
/// between CJK / no-space-script characters.
pub fn format_word_pieces(pieces: &[(&str, bool)]) -> String {
    let mut out = String::new();
    for &(text, join) in pieces {
        if text.is_empty() {
            continue;
        }
        if should_insert_space(out.chars().next_back(), text, join) {
            out.push(' ');
        }
        out.push_str(text);
    }
    out.trim().to_string()
}

#[cfg(feature = "tinyasr")]
fn read_maybe_gzip(path: &Path) -> Result<Vec<u8>, VoiceError> {
    let file = File::open(path)
        .map_err(|e| VoiceError::AsrFailed(format!("failed to open '{}': {e}", path.display())))?;
    let mut reader = BufReader::new(file);
    let head = reader
        .fill_buf()
        .map_err(|e| VoiceError::AsrFailed(format!("failed to read '{}': {e}", path.display())))?;
    let is_gzip = head.len() >= 2 && head[0] == 0x1f && head[1] == 0x8b;

    let mut out = Vec::new();
    if is_gzip {
        let mut decoder = GzDecoder::new(reader);
        decoder.read_to_end(&mut out).map_err(|e| {
            VoiceError::AsrFailed(format!("failed to decompress '{}': {e}", path.display()))
        })?;
    } else {
        reader.read_to_end(&mut out).map_err(|e| {
            VoiceError::AsrFailed(format!("failed to read '{}': {e}", path.display()))
        })?;
    }
    Ok(out)
}

#[cfg(feature = "tinyasr")]
fn run_tinyasr_pass(
    models: &tinyasr::Models,
    lang: &str,
    pcm: &[f32],
    beam: usize,
) -> Result<Vec<tinyasr::Word>, VoiceError> {
    let mut transcription = tinyasr::Transcription::new(models, lang, beam)
        .map_err(|e| VoiceError::AsrFailed(format!("TinyASR init failed: {e}")))?;
    transcription.push(pcm);
    transcription.finish();
    let mut all_words = Vec::new();
    for chunk in transcription {
        all_words.extend(chunk);
    }
    Ok(all_words)
}

#[cfg(feature = "tinyasr")]
fn format_tinyasr_words(words: &[tinyasr::Word]) -> String {
    let pieces: Vec<(&str, bool)> = words.iter().map(|w| (w.text.as_str(), w.join)).collect();
    format_word_pieces(&pieces)
}

#[cfg(feature = "tinyasr")]
fn non_whitespace_char_count(words: &[tinyasr::Word]) -> usize {
    words
        .iter()
        .flat_map(|w| w.text.chars())
        .filter(|c| !c.is_whitespace())
        .count()
}

#[cfg(feature = "tinyasr")]
fn rescued_extends(base: &[tinyasr::Word], rescued: &[tinyasr::Word]) -> bool {
    let base_text: String = base
        .iter()
        .flat_map(|w| w.text.chars())
        .filter(|c| !c.is_whitespace())
        .collect();
    let rescued_text: String = rescued
        .iter()
        .flat_map(|w| w.text.chars())
        .filter(|c| !c.is_whitespace())
        .collect();
    !base_text.is_empty()
        && rescued_text.len() > base_text.len()
        && rescued_text.starts_with(&base_text)
}

/// Live local CPU-only TinyASR engine implementing `AsrEngine` (`--features tinyasr`).
#[cfg(feature = "tinyasr")]
pub struct TinyAsrEngine {
    models: tinyasr::Models,
    language: String,
}

#[cfg(feature = "tinyasr")]
impl TinyAsrEngine {
    pub fn load(cfg: &TinyAsrConfig) -> Result<Self, VoiceError> {
        let asr_bytes = read_maybe_gzip(&cfg.asr_model_path)?;
        if !is_valid_tzf_magic(&asr_bytes) {
            return Err(VoiceError::AsrFailed(format!(
                "invalid TinyASR header in '{}': expected TZF1..TZF7",
                cfg.asr_model_path.display()
            )));
        }
        let vad_bytes = read_maybe_gzip(&cfg.vad_model_path)?;

        let mut models = tinyasr::Models::load(tinyasr::Files {
            asr: &asr_bytes,
            vad: &vad_bytes,
        })
        .map_err(|e| {
            VoiceError::AsrFailed(format!(
                "failed to load TinyASR model '{}': {e}",
                cfg.asr_model_path.display()
            ))
        })?;

        let threads = std::thread::available_parallelism()
            .map(|n| n.get().clamp(1, MAX_TINYASR_THREADS))
            .unwrap_or(2);
        models.set_threads(threads);

        let langs = models.langs();
        let language = resolve_language_from_list(&langs, cfg.language.as_deref())?;
        Ok(Self { models, language })
    }

    pub fn language(&self) -> &str {
        &self.language
    }
}

#[cfg(feature = "tinyasr")]
impl AsrEngine for TinyAsrEngine {
    fn transcribe_partial(&self, pcm: &[i16]) -> Result<String, VoiceError> {
        if pcm.is_empty() {
            return Err(VoiceError::EmptyAudio);
        }
        let samples = pcm_i16_to_f32(pcm);
        let words = run_tinyasr_pass(&self.models, &self.language, &samples, 1)?;
        Ok(format_tinyasr_words(&words))
    }

    fn transcribe_final(&self, pcm: &[i16]) -> Result<String, VoiceError> {
        if pcm.is_empty() {
            return Err(VoiceError::EmptyAudio);
        }
        let samples = pcm_i16_to_f32(pcm);
        let mut words = run_tinyasr_pass(
            &self.models,
            &self.language,
            &samples,
            tinyasr::DEFAULT_BEAM,
        )?;

        let audio_secs = samples.len() as f32 / TINYASR_SAMPLE_RATE_HZ as f32;
        if audio_secs >= QUIET_VAD_RESCUE_MIN_SECS
            && (non_whitespace_char_count(&words) as f32) < (audio_secs * 1.5)
        {
            if let Some(boosted) = normalize_quiet_pcm_for_vad(&samples) {
                if let Ok(rescued) = run_tinyasr_pass(
                    &self.models,
                    &self.language,
                    &boosted,
                    tinyasr::DEFAULT_BEAM,
                ) {
                    if rescued_extends(&words, &rescued) {
                        words = rescued;
                    }
                }
            }
        }
        Ok(format_tinyasr_words(&words))
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn tzf_magic_and_catalog_pins_are_valid() {
        assert!(is_valid_tzf_magic(b"TZF1rest"));
        assert!(is_valid_tzf_magic(b"TZF7rest"));
        assert!(!is_valid_tzf_magic(b"TZF9rest"));
        assert!(!is_valid_tzf_magic(b"RIFF"));
        assert_eq!(TINYASR_REVISION.len(), 40);
        assert_eq!(TINYASR_VAD.sha256.len(), 64);
        assert_eq!(TINYASR_PACKS.len(), 5);
        for p in TINYASR_PACKS {
            assert_eq!(p.sha256.len(), 64);
            assert!(p.size_bytes > 0);
        }
    }

    #[test]
    fn format_word_pieces_suppresses_cjk_spaces_but_preserves_latin() {
        let zh = format_word_pieces(&[("打开", false), ("记事本", false), ("。", false)]);
        assert_eq!(zh, "打开记事本。");

        let en = format_word_pieces(&[("open", false), ("notepad", false), (".", false)]);
        assert_eq!(en, "open notepad.");

        let mixed = format_word_pieces(&[("打开", false), ("Chrome", false), ("浏览器", false)]);
        assert_eq!(mixed, "打开 Chrome 浏览器");
    }

    #[test]
    fn resolve_language_matches_exact_and_prefix() {
        let langs = ["zh-Hans", "zh-Hant"];
        assert_eq!(
            resolve_language_from_list(&langs, Some("zh")).expect("ok"),
            "zh-Hans"
        );
        assert_eq!(
            resolve_language_from_list(&langs, Some("zh-Hant")).expect("ok"),
            "zh-Hant"
        );
        assert_eq!(
            resolve_language_from_list(&langs, None).expect("ok"),
            "zh-Hans"
        );
    }

    #[test]
    fn quiet_pcm_normalization_boosts_soft_speech_only() {
        let silence = vec![0.0f32; 640];
        assert!(normalize_quiet_pcm_for_vad(&silence).is_none());

        let loud = vec![0.3f32; 640];
        assert!(normalize_quiet_pcm_for_vad(&loud).is_none());

        let quiet = vec![0.02f32; 640];
        let boosted = normalize_quiet_pcm_for_vad(&quiet).expect("boosted");
        assert!(p90_frame_rms(&boosted) > 0.07);
    }

    #[test]
    fn select_pack_and_download_urls_are_pinned_https() {
        assert_eq!(select_tinyasr_pack(None).filename, "models/zh.tzf.gz");
        assert_eq!(
            select_tinyasr_pack(Some("en-US")).filename,
            "models/en-ru-uk.tzf.gz"
        );
        assert_eq!(select_tinyasr_pack(Some("ja")).filename, "models/ja.tzf.gz");
        assert_eq!(select_tinyasr_pack(Some("ko")).filename, "models/ko.tzf.gz");
        assert_eq!(
            select_tinyasr_pack(Some("yue")).filename,
            "models/yue.tzf.gz"
        );
        assert_eq!(
            tinyasr_local_filename("models/silero_vad.onnx.gz"),
            "silero_vad.onnx.gz"
        );

        let urls = tinyasr_download_urls(TINYASR_VAD.filename);
        assert_eq!(urls.len(), 2);
        assert!(urls[0].starts_with("https://huggingface.co/TelegramMessenger/TinyASR/resolve/"));
        assert!(urls[1].starts_with("https://hf-mirror.com/TelegramMessenger/TinyASR/resolve/"));
        assert!(urls.iter().all(|u| u.contains(TINYASR_REVISION)));
    }
}
