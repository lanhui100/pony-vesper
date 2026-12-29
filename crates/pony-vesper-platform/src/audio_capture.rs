//! Native 16 kHz 16-bit mono PCM microphone capture (`#[cfg(feature = "os-native")]`).
//!
//! - Windows: WinMM `waveIn*` API (`winmm.dll`, zero external crates).
//! - Unix (macOS/Linux): bounded subprocess capture via `rec` (SoX) or `arecord` (ALSA).

#[cfg(feature = "os-native")]
use crate::driver::PlatformError;

/// Default PCM sample rate for Whisper-compatible voice capture (16 kHz mono).
pub const CAPTURE_SAMPLE_RATE_HZ: u32 = 16_000;

/// Default frame size: 20 ms at 16 kHz = 320 samples (`i16`).
pub const CAPTURE_FRAME_SAMPLES: usize = 320;

/// Converts little-endian PCM16 bytes into `i16` samples.
pub fn bytes_le_to_pcm16(bytes: &[u8], out: &mut [i16]) -> usize {
    let pairs = (bytes.len() / 2).min(out.len());
    for (i, dst) in out.iter_mut().take(pairs).enumerate() {
        *dst = i16::from_le_bytes([bytes[i * 2], bytes[i * 2 + 1]]);
    }
    pairs
}

#[cfg(all(feature = "os-native", target_os = "windows"))]
pub struct NativeAudioInput {
    handle: *mut std::ffi::c_void,
    sample_rate_hz: u32,
}

// SAFETY: `HWAVEIN` is only accessed through `&mut self` on a single capture thread
// and closed exclusively on `Drop`.
#[cfg(all(feature = "os-native", target_os = "windows"))]
unsafe impl Send for NativeAudioInput {}

#[cfg(all(feature = "os-native", target_os = "windows"))]
mod winmm {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::null_mut;
    use std::thread;
    use std::time::{Duration, Instant};

    use super::{bytes_le_to_pcm16, NativeAudioInput, CAPTURE_SAMPLE_RATE_HZ};
    use crate::driver::PlatformError;

    type Hwavein = *mut c_void;
    const WAVE_MAPPER: u32 = 0xFFFF_FFFF;
    const WAVE_FORMAT_PCM: u16 = 1;
    const CALLBACK_NULL: u32 = 0;
    const WHDR_DONE: u32 = 0x0000_0001;

    #[repr(C, packed)]
    struct WaveFormatEx {
        w_format_tag: u16,
        n_channels: u16,
        n_samples_per_sec: u32,
        n_avg_bytes_per_sec: u32,
        n_block_align: u16,
        w_bits_per_sample: u16,
        cb_size: u16,
    }

    #[repr(C)]
    struct WaveHdr {
        lp_data: *mut u8,
        dw_buffer_length: u32,
        dw_bytes_recorded: u32,
        dw_user: usize,
        dw_flags: u32,
        dw_loops: u32,
        lp_next: *mut WaveHdr,
        reserved: usize,
    }

    #[link(name = "winmm")]
    extern "system" {
        fn waveInOpen(
            phwi: *mut Hwavein,
            u_device_id: u32,
            pwfx: *const WaveFormatEx,
            dw_callback: usize,
            dw_instance: usize,
            fdw_open: u32,
        ) -> u32;
        fn waveInPrepareHeader(hwi: Hwavein, pwh: *mut WaveHdr, cbwh: u32) -> u32;
        fn waveInUnprepareHeader(hwi: Hwavein, pwh: *mut WaveHdr, cbwh: u32) -> u32;
        fn waveInAddBuffer(hwi: Hwavein, pwh: *mut WaveHdr, cbwh: u32) -> u32;
        fn waveInStart(hwi: Hwavein) -> u32;
        fn waveInReset(hwi: Hwavein) -> u32;
        fn waveInClose(hwi: Hwavein) -> u32;
    }

    impl NativeAudioInput {
        pub fn open_default(_safe_env: &[(String, String)]) -> Result<Self, PlatformError> {
            let sample_rate_hz = CAPTURE_SAMPLE_RATE_HZ;
            let fmt = WaveFormatEx {
                w_format_tag: WAVE_FORMAT_PCM,
                n_channels: 1,
                n_samples_per_sec: sample_rate_hz,
                n_avg_bytes_per_sec: sample_rate_hz * 2,
                n_block_align: 2,
                w_bits_per_sample: 16,
                cb_size: 0,
            };
            let mut handle: Hwavein = null_mut();
            // SAFETY: Valid pointers to stack-allocated `handle` and `WaveFormatEx`.
            let rc = unsafe { waveInOpen(&mut handle, WAVE_MAPPER, &fmt, 0, 0, CALLBACK_NULL) };
            if rc != 0 || handle.is_null() {
                return Err(PlatformError::Io(format!(
                    "winmm waveInOpen failed with code {rc}"
                )));
            }
            // SAFETY: `handle` is an open valid `HWAVEIN`.
            let start_rc = unsafe { waveInStart(handle) };
            if start_rc != 0 {
                // SAFETY: Close handle on failure.
                unsafe {
                    waveInClose(handle);
                }
                return Err(PlatformError::Io(format!(
                    "winmm waveInStart failed with code {start_rc}"
                )));
            }
            Ok(Self {
                handle,
                sample_rate_hz,
            })
        }

        pub fn sample_rate_hz(&self) -> u32 {
            self.sample_rate_hz
        }

        pub fn read_frame(&mut self, out: &mut [i16]) -> Result<usize, PlatformError> {
            if out.is_empty() {
                return Ok(0);
            }
            let byte_len = out.len().saturating_mul(2);
            let mut raw = vec![0u8; byte_len];
            let mut hdr = WaveHdr {
                lp_data: raw.as_mut_ptr(),
                dw_buffer_length: byte_len as u32,
                dw_bytes_recorded: 0,
                dw_user: 0,
                dw_flags: 0,
                dw_loops: 0,
                lp_next: null_mut(),
                reserved: 0,
            };
            let hdr_size = size_of::<WaveHdr>() as u32;

            // SAFETY: `raw` and `hdr` remain pinned on stack/heap for the full prepare/add/wait/unprepare cycle.
            unsafe {
                let rc = waveInPrepareHeader(self.handle, &mut hdr, hdr_size);
                if rc != 0 {
                    return Err(PlatformError::Io(format!(
                        "winmm waveInPrepareHeader failed: {rc}"
                    )));
                }
                let add_rc = waveInAddBuffer(self.handle, &mut hdr, hdr_size);
                if add_rc != 0 {
                    let _ = waveInUnprepareHeader(self.handle, &mut hdr, hdr_size);
                    return Err(PlatformError::Io(format!(
                        "winmm waveInAddBuffer failed: {add_rc}"
                    )));
                }

                let deadline = Instant::now() + Duration::from_secs(2);
                while (std::ptr::read_volatile(&hdr.dw_flags) & WHDR_DONE) == 0 {
                    if Instant::now() >= deadline {
                        let _ = waveInReset(self.handle);
                        let _ = waveInUnprepareHeader(self.handle, &mut hdr, hdr_size);
                        return Err(PlatformError::Io("winmm audio capture timed out".into()));
                    }
                    thread::sleep(Duration::from_millis(5));
                }

                let recorded = (hdr.dw_bytes_recorded as usize).min(raw.len());
                let _ = waveInUnprepareHeader(self.handle, &mut hdr, hdr_size);
                Ok(bytes_le_to_pcm16(&raw[..recorded], out))
            }
        }
    }

    impl Drop for NativeAudioInput {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: Resets and closes owned `HWAVEIN` exactly once.
                unsafe {
                    let _ = waveInReset(self.handle);
                    let _ = waveInClose(self.handle);
                }
                self.handle = null_mut();
            }
        }
    }
}

#[cfg(all(feature = "os-native", not(target_os = "windows")))]
pub struct NativeAudioInput {
    child: std::process::Child,
    stdout: std::process::ChildStdout,
    sample_rate_hz: u32,
}

#[cfg(all(feature = "os-native", not(target_os = "windows")))]
impl NativeAudioInput {
    pub fn open_default(safe_env: &[(String, String)]) -> Result<Self, PlatformError> {
        use std::process::{Command, Stdio};

        use crate::native_driver::SAFE_CHILD_ENV_ALLOWLIST;

        let candidates: &[(&str, &[&str])] = &[
            (
                "arecord",
                &["-q", "-f", "S16_LE", "-r", "16000", "-c", "1", "-t", "raw"],
            ),
            (
                "rec",
                &[
                    "-q",
                    "-t",
                    "raw",
                    "-b",
                    "16",
                    "-e",
                    "signed-integer",
                    "-r",
                    "16000",
                    "-c",
                    "1",
                    "-",
                ],
            ),
        ];

        for &(prog, args) in candidates {
            let mut cmd = Command::new(prog);
            cmd.args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .env_clear();
            for (k, v) in safe_env {
                if SAFE_CHILD_ENV_ALLOWLIST
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(k))
                {
                    cmd.env(k, v);
                }
            }
            if let Ok(mut child) = cmd.spawn() {
                if let Some(stdout) = child.stdout.take() {
                    return Ok(Self {
                        child,
                        stdout,
                        sample_rate_hz: CAPTURE_SAMPLE_RATE_HZ,
                    });
                }
                let _ = child.kill();
                let _ = child.wait();
            }
        }

        Err(PlatformError::Io(
            "no native microphone capture tool available (install arecord or sox)".into(),
        ))
    }

    pub fn sample_rate_hz(&self) -> u32 {
        self.sample_rate_hz
    }

    pub fn read_frame(&mut self, out: &mut [i16]) -> Result<usize, PlatformError> {
        use std::io::Read;

        if out.is_empty() {
            return Ok(0);
        }
        let mut raw = vec![0u8; out.len().saturating_mul(2)];
        self.stdout
            .read_exact(&mut raw)
            .map_err(|e| PlatformError::Io(format!("microphone read failed: {e}")))?;
        Ok(bytes_le_to_pcm16(&raw, out))
    }
}

#[cfg(all(feature = "os-native", not(target_os = "windows")))]
impl Drop for NativeAudioInput {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_le_to_pcm16_decodes_little_endian_samples() {
        let bytes = [0x01, 0x00, 0xFF, 0xFF, 0x00, 0x80];
        let mut out = [0i16; 3];
        let n = bytes_le_to_pcm16(&bytes, &mut out);
        assert_eq!(n, 3);
        assert_eq!(out, [1, -1, i16::MIN]);
    }
}
