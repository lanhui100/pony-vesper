//! Pure-`std` PCM16 WAV encoder and bounded VAD-driven voice capture accumulator.

use crate::pipeline::{AsrEngine, VoiceError};
use crate::vad::{EnergyVad, VadConfig, VadEvent};

/// Computes a normalized `[0.0, 1.0]` microphone RMS level from 16-bit signed PCM samples
/// for live HUD waveform visualization (pure `std`, NaN-safe).
pub fn compute_pcm16_rms_normalized(samples: &[i16]) -> f32 {
    if samples.is_empty() {
        return 0.0;
    }
    let sum_sq: f64 = samples
        .iter()
        .map(|&s| {
            let v = f64::from(s);
            v * v
        })
        .sum();
    let rms = (sum_sq / (samples.len() as f64)).sqrt();
    // 8000.0 corresponds to comfortable close-mic speech ceiling (~-12 dBFS).
    let normalized = (rms / 8_000.0).clamp(0.0, 1.0);
    normalized as f32
}

/// Encodes 16-bit signed mono PCM samples into a standard 44-byte header RIFF/WAVE payload.
pub fn encode_pcm16_wav(samples: &[i16], sample_rate_hz: u32) -> Vec<u8> {
    let num_channels: u16 = 1;
    let bits_per_sample: u16 = 16;
    let byte_rate = sample_rate_hz.saturating_mul(u32::from(num_channels) * 2);
    let block_align = num_channels * (bits_per_sample / 8);
    let data_bytes = (samples.len().saturating_mul(2)).min(u32::MAX as usize - 36) as u32;
    let riff_size = 36u32.saturating_add(data_bytes);

    let mut wav = Vec::with_capacity(44 + data_bytes as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_size.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes()); // PCM fmt chunk size
    wav.extend_from_slice(&1u16.to_le_bytes()); // AudioFormat = PCM (1)
    wav.extend_from_slice(&num_channels.to_le_bytes());
    wav.extend_from_slice(&sample_rate_hz.to_le_bytes());
    wav.extend_from_slice(&byte_rate.to_le_bytes());
    wav.extend_from_slice(&block_align.to_le_bytes());
    wav.extend_from_slice(&bits_per_sample.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_bytes.to_le_bytes());

    let max_samples = (data_bytes / 2) as usize;
    for &sample in samples.iter().take(max_samples) {
        wav.extend_from_slice(&sample.to_le_bytes());
    }
    wav
}

/// Output event emitted by `VoiceCaptureAccumulator` from incoming microphone PCM frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoiceCaptureEvent {
    /// Intermediate partial transcript (strictly read-only HUD preview).
    Partial(String),
    /// Finalized utterance transcript ready for `VoiceController::on_final_transcript`.
    Final(String),
}

/// Stateful VAD + bounded PCM utterance accumulator driving any `AsrEngine`.
pub struct VoiceCaptureAccumulator {
    vad: EnergyVad,
    utterance_pcm: Vec<i16>,
    max_samples: usize,
    frames_in_utterance: usize,
    partial_every_frames: usize,
}

impl VoiceCaptureAccumulator {
    pub fn new(vad_cfg: VadConfig, frame_samples: usize, partial_every_frames: usize) -> Self {
        let max_samples = vad_cfg
            .max_utterance_frames
            .max(1)
            .saturating_mul(frame_samples.max(1));
        Self {
            vad: EnergyVad::new(vad_cfg),
            utterance_pcm: Vec::new(),
            max_samples,
            frames_in_utterance: 0,
            partial_every_frames,
        }
    }

    pub fn reset(&mut self) {
        self.vad.reset();
        self.utterance_pcm.clear();
        self.frames_in_utterance = 0;
    }

    /// Feeds one PCM frame into VAD and invokes `asr` on partial intervals or utterance end.
    pub fn push_frame(
        &mut self,
        frame: &[i16],
        asr: &dyn AsrEngine,
    ) -> Result<Option<VoiceCaptureEvent>, VoiceError> {
        if frame.is_empty() {
            return Ok(None);
        }
        match self.vad.process_frame(frame) {
            VadEvent::Silence => Ok(None),
            VadEvent::SpeechStart => {
                self.utterance_pcm.clear();
                self.frames_in_utterance = 1;
                self.append_bounded(frame);
                Ok(None)
            }
            VadEvent::SpeechContinue => {
                self.frames_in_utterance = self.frames_in_utterance.saturating_add(1);
                self.append_bounded(frame);
                if self.partial_every_frames > 0
                    && self
                        .frames_in_utterance
                        .is_multiple_of(self.partial_every_frames)
                {
                    let partial = asr.transcribe_partial(&self.utterance_pcm)?;
                    let trimmed = partial.trim();
                    if !trimmed.is_empty() {
                        return Ok(Some(VoiceCaptureEvent::Partial(trimmed.to_string())));
                    }
                }
                Ok(None)
            }
            VadEvent::SpeechEnd => {
                self.append_bounded(frame);
                let pcm = std::mem::take(&mut self.utterance_pcm);
                self.frames_in_utterance = 0;
                if pcm.is_empty() {
                    return Ok(None);
                }
                let final_text = asr.transcribe_final(&pcm)?;
                let trimmed = final_text.trim();
                if trimmed.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(VoiceCaptureEvent::Final(trimmed.to_string())))
                }
            }
        }
    }

    fn append_bounded(&mut self, frame: &[i16]) {
        let remaining = self.max_samples.saturating_sub(self.utterance_pcm.len());
        if remaining > 0 {
            let take = remaining.min(frame.len());
            self.utterance_pcm.extend_from_slice(&frame[..take]);
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::pipeline::MockAsr;

    #[test]
    fn encode_pcm16_wav_produces_valid_riff_wave_header_and_payload() {
        let samples = [0i16, 1000, -1000, 32767];
        let wav = encode_pcm16_wav(&samples, 16_000);
        assert_eq!(wav.len(), 44 + samples.len() * 2);
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(&wav[12..16], b"fmt ");
        assert_eq!(&wav[36..40], b"data");
        assert_eq!(
            u32::from_le_bytes([wav[24], wav[25], wav[26], wav[27]]),
            16_000
        );
        assert_eq!(
            u32::from_le_bytes([wav[40], wav[41], wav[42], wav[43]]),
            (samples.len() * 2) as u32
        );
    }

    #[test]
    fn accumulator_emits_partial_and_final_on_speech_lifecycle() {
        let cfg = VadConfig {
            speech_rms_threshold: 500.0,
            min_speech_frames: 1,
            silence_hangover_frames: 2,
            max_utterance_frames: 20,
        };
        let mut acc = VoiceCaptureAccumulator::new(cfg, 4, 2);
        let asr = MockAsr {
            partial: "vesper open".into(),
            final_text: "vesper open notepad".into(),
        };

        let loud = [2000i16; 4];
        let quiet = [0i16; 4];

        // SpeechStart
        assert_eq!(acc.push_frame(&loud, &asr).expect("ok"), None);
        // Frame 2 -> triggers partial
        assert_eq!(
            acc.push_frame(&loud, &asr).expect("ok"),
            Some(VoiceCaptureEvent::Partial("vesper open".into()))
        );
        // Hangover frame 1
        assert_eq!(acc.push_frame(&quiet, &asr).expect("ok"), None);
        // Hangover frame 2 -> SpeechEnd -> Final
        assert_eq!(
            acc.push_frame(&quiet, &asr).expect("ok"),
            Some(VoiceCaptureEvent::Final("vesper open notepad".into()))
        );
    }

    #[test]
    fn compute_pcm16_rms_normalized_handles_silence_speech_and_clipping() {
        assert_eq!(compute_pcm16_rms_normalized(&[]), 0.0);
        assert_eq!(compute_pcm16_rms_normalized(&[0, 0, 0]), 0.0);
        assert!(compute_pcm16_rms_normalized(&[4000, -4000, 4000, -4000]) >= 0.49);
        assert_eq!(compute_pcm16_rms_normalized(&[i16::MAX, i16::MIN]), 1.0);
    }
}
