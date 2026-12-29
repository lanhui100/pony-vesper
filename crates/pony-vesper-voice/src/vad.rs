//! Bounded energy-based Voice Activity Detection (VAD) over 16-bit PCM frames.

#[derive(Debug, Clone, PartialEq)]
pub struct VadConfig {
    /// Minimum RMS amplitude (0.0..=32768.0) considered speech.
    pub speech_rms_threshold: f64,
    /// Consecutive speech frames required before emitting `SpeechStart`.
    pub min_speech_frames: usize,
    /// Consecutive silence frames required to end an active utterance.
    pub silence_hangover_frames: usize,
    /// Hard cap on frames per utterance (prevents unbounded audio buffer growth / DoS).
    pub max_utterance_frames: usize,
}

impl Default for VadConfig {
    fn default() -> Self {
        Self {
            speech_rms_threshold: 600.0,
            min_speech_frames: 2,
            silence_hangover_frames: 15,
            max_utterance_frames: 1500, // e.g., 30s at 20ms/frame
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VadEvent {
    Silence,
    SpeechStart,
    SpeechContinue,
    SpeechEnd,
}

#[derive(Debug, Clone)]
pub struct EnergyVad {
    cfg: VadConfig,
    in_speech: bool,
    speech_run: usize,
    silence_run: usize,
    utterance_frames: usize,
}

impl EnergyVad {
    pub fn new(cfg: VadConfig) -> Self {
        Self {
            cfg,
            in_speech: false,
            speech_run: 0,
            silence_run: 0,
            utterance_frames: 0,
        }
    }

    pub fn reset(&mut self) {
        self.in_speech = false;
        self.speech_run = 0;
        self.silence_run = 0;
        self.utterance_frames = 0;
    }

    pub fn is_in_speech(&self) -> bool {
        self.in_speech
    }

    /// Processes one PCM frame (`&[i16]`) and returns the VAD transition event.
    pub fn process_frame(&mut self, samples: &[i16]) -> VadEvent {
        let rms = frame_rms(samples);
        let is_speech = rms >= self.cfg.speech_rms_threshold;

        if !self.in_speech {
            if is_speech {
                self.speech_run = self.speech_run.saturating_add(1);
                if self.speech_run >= self.cfg.min_speech_frames.max(1) {
                    self.in_speech = true;
                    self.silence_run = 0;
                    self.utterance_frames = self.speech_run;
                    return VadEvent::SpeechStart;
                }
            } else {
                self.speech_run = 0;
            }
            return VadEvent::Silence;
        }

        self.utterance_frames = self.utterance_frames.saturating_add(1);
        if self.utterance_frames >= self.cfg.max_utterance_frames.max(1) {
            self.reset();
            return VadEvent::SpeechEnd;
        }

        if is_speech {
            self.silence_run = 0;
            VadEvent::SpeechContinue
        } else {
            self.silence_run = self.silence_run.saturating_add(1);
            if self.silence_run >= self.cfg.silence_hangover_frames.max(1) {
                self.reset();
                VadEvent::SpeechEnd
            } else {
                VadEvent::SpeechContinue
            }
        }
    }
}

pub fn frame_rms(samples: &[i16]) -> f64 {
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
    (sum_sq / (samples.len() as f64)).sqrt()
}
