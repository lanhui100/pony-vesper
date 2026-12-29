//! Native 16 kHz 16-bit mono PCM microphone capture (`#[cfg(feature = "os-native")]`).
//!
//! - Windows: WinMM `waveIn*` API (`winmm.dll`, zero external crates) using a persistent
//!   6-slot pinned ring buffer and `CALLBACK_EVENT` (`CreateEventW`/`WaitForSingleObject`)
//!   to avoid frame drops between `read_frame` calls.
//! - Unix (macOS/Linux): bounded subprocess capture via `rec` (SoX) or `arecord` (ALSA).

#[cfg(feature = "os-native")]
#[cfg(not(target_os = "windows"))]
use crate::driver::PlatformError;

/// Default PCM sample rate for local TinyASR voice capture (16 kHz mono).
pub const CAPTURE_SAMPLE_RATE_HZ: u32 = 16_000;

/// Default frame size: 20 ms at 16 kHz = 320 samples (`i16`).
pub const CAPTURE_FRAME_SAMPLES: usize = 320;

/// Number of pre-allocated WinMM ring buffers kept queued in flight (6 × 20 ms = 120 ms).
pub const WINMM_RING_BUFFERS: usize = 6;

/// Converts little-endian PCM16 bytes into `i16` samples.
pub fn bytes_le_to_pcm16(bytes: &[u8], out: &mut [i16]) -> usize {
    let pairs = (bytes.len() / 2).min(out.len());
    for (i, dst) in out.iter_mut().take(pairs).enumerate() {
        *dst = i16::from_le_bytes([bytes[i * 2], bytes[i * 2 + 1]]);
    }
    pairs
}

/// Maps common WinMM `MMRESULT` codes to actionable descriptions.
pub fn mmresult_description(code: u32) -> &'static str {
    match code {
        0 => "MMSYSERR_NOERROR",
        1 => "MMSYSERR_ERROR",
        2 => "MMSYSERR_BADDEVICEID",
        4 => "MMSYSERR_ALLOCATED (microphone in use by another application)",
        6 => "MMSYSERR_NODRIVER (no microphone driver available)",
        7 => "MMSYSERR_NOMEM",
        11 => "MMSYSERR_INVALPARAM",
        32 => "WAVERR_BADFORMAT (16kHz 16-bit mono PCM unsupported)",
        33 => "WAVERR_STILLPLAYING",
        34 => "WAVERR_UNPREPARED",
        _ => "MMRESULT_UNKNOWN",
    }
}

#[cfg(all(feature = "os-native", target_os = "windows"))]
struct RingSlot {
    hdr: Box<winmm::WaveHdr>,
    buf: Box<[u8]>,
}

#[cfg(all(feature = "os-native", target_os = "windows"))]
pub struct NativeAudioInput {
    handle: *mut std::ffi::c_void,
    event: *mut std::ffi::c_void,
    slots: Vec<RingSlot>,
    next_slot: usize,
    sample_rate_hz: u32,
}

// SAFETY: `HWAVEIN`, event `HANDLE`, and pinned `RingSlot`s are accessed exclusively via
// `&mut self` on a single capture thread and torn down in order on `Drop`.
#[cfg(all(feature = "os-native", target_os = "windows"))]
unsafe impl Send for NativeAudioInput {}

#[cfg(all(feature = "os-native", target_os = "windows"))]
mod winmm {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::null_mut;
    use std::time::{Duration, Instant};

    use super::{
        bytes_le_to_pcm16, mmresult_description, NativeAudioInput, RingSlot, CAPTURE_FRAME_SAMPLES,
        CAPTURE_SAMPLE_RATE_HZ, WINMM_RING_BUFFERS,
    };
    use crate::driver::PlatformError;

    type Hwavein = *mut c_void;
    type Handle = *mut c_void;
    const WAVE_MAPPER: u32 = 0xFFFF_FFFF;
    const WAVE_FORMAT_PCM: u16 = 1;
    const CALLBACK_EVENT: u32 = 0x0005_0000;
    const WHDR_DONE: u32 = 0x0000_0001;
    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;

    #[repr(C, packed)]
    pub(super) struct WaveFormatEx {
        w_format_tag: u16,
        n_channels: u16,
        n_samples_per_sec: u32,
        n_avg_bytes_per_sec: u32,
        n_block_align: u16,
        w_bits_per_sample: u16,
        cb_size: u16,
    }

    #[repr(C)]
    pub(super) struct WaveHdr {
        lp_data: *mut u8,
        dw_buffer_length: u32,
        dw_bytes_recorded: u32,
        dw_user: usize,
        dw_flags: u32,
        dw_loops: u32,
        lp_next: *mut WaveHdr,
        reserved: usize,
    }

    // Compile-time ABI guards against Win32 `mmreg.h` / `mmeapi.h`.
    const _: () = assert!(size_of::<WaveFormatEx>() == 18);
    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(size_of::<WaveHdr>() == 48);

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

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateEventW(
            lp_event_attributes: *mut c_void,
            b_manual_reset: i32,
            b_initial_state: i32,
            lp_name: *const u16,
        ) -> Handle;
        fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: u32) -> u32;
        fn CloseHandle(h_object: Handle) -> i32;
    }

    fn mm_err(op: &str, rc: u32) -> PlatformError {
        PlatformError::Io(format!(
            "winmm {op} failed: code {rc} ({})",
            mmresult_description(rc)
        ))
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

            // Auto-reset unnamed event signaled by WinMM whenever a buffer completes.
            // SAFETY: Valid null pointers for default security descriptor and unnamed event.
            let event = unsafe { CreateEventW(null_mut(), 0, 0, std::ptr::null()) };
            if event.is_null() {
                return Err(PlatformError::Io(
                    "winmm CreateEventW failed for audio capture".into(),
                ));
            }

            let mut handle: Hwavein = null_mut();
            // SAFETY: Valid pointers to stack `handle`/`fmt` and valid event `HANDLE`.
            let rc = unsafe {
                waveInOpen(
                    &mut handle,
                    WAVE_MAPPER,
                    &fmt,
                    event as usize,
                    0,
                    CALLBACK_EVENT,
                )
            };
            if rc != 0 || handle.is_null() {
                // SAFETY: Close owned event handle on failure.
                unsafe {
                    CloseHandle(event);
                }
                return Err(mm_err("waveInOpen", rc));
            }

            let slot_bytes = CAPTURE_FRAME_SAMPLES * 2;
            let hdr_size = size_of::<WaveHdr>() as u32;
            let mut input = Self {
                handle,
                event,
                slots: Vec::with_capacity(WINMM_RING_BUFFERS),
                next_slot: 0,
                sample_rate_hz,
            };

            for _ in 0..WINMM_RING_BUFFERS {
                let mut buf = vec![0u8; slot_bytes].into_boxed_slice();
                let mut hdr = Box::new(WaveHdr {
                    lp_data: buf.as_mut_ptr(),
                    dw_buffer_length: slot_bytes as u32,
                    dw_bytes_recorded: 0,
                    dw_user: 0,
                    dw_flags: 0,
                    dw_loops: 0,
                    lp_next: null_mut(),
                    reserved: 0,
                });
                // SAFETY: `hdr` and `buf` are heap-allocated and remain pinned inside `input.slots`
                // until `Drop` resets and unprepares every header before freeing.
                let prep_rc = unsafe { waveInPrepareHeader(input.handle, hdr.as_mut(), hdr_size) };
                if prep_rc != 0 {
                    return Err(mm_err("waveInPrepareHeader", prep_rc));
                }
                let add_rc = unsafe { waveInAddBuffer(input.handle, hdr.as_mut(), hdr_size) };
                if add_rc != 0 {
                    // Push so `Drop` unprepares this header cleanly.
                    input.slots.push(RingSlot { hdr, buf });
                    return Err(mm_err("waveInAddBuffer", add_rc));
                }
                input.slots.push(RingSlot { hdr, buf });
            }

            // SAFETY: `handle` is open and all ring buffers are queued.
            let start_rc = unsafe { waveInStart(input.handle) };
            if start_rc != 0 {
                return Err(mm_err("waveInStart", start_rc));
            }
            Ok(input)
        }

        pub fn sample_rate_hz(&self) -> u32 {
            self.sample_rate_hz
        }

        fn restart_ring(&mut self) -> Result<(), PlatformError> {
            let hdr_size = size_of::<WaveHdr>() as u32;
            self.next_slot = 0;
            // SAFETY: Stops in-flight recording, clears WHDR_DONE flags, re-queues all prepared buffers,
            // and restarts the device so subsequent `read_frame` calls recover cleanly.
            unsafe {
                let _ = waveInReset(self.handle);
                let mut first_err: Option<PlatformError> = None;
                for slot in &mut self.slots {
                    slot.hdr.dw_bytes_recorded = 0;
                    slot.hdr.dw_flags &= !WHDR_DONE;
                    let add_rc = waveInAddBuffer(self.handle, slot.hdr.as_mut(), hdr_size);
                    if add_rc != 0 && first_err.is_none() {
                        first_err = Some(mm_err("waveInAddBuffer(restart)", add_rc));
                    }
                }
                let start_rc = waveInStart(self.handle);
                if start_rc != 0 && first_err.is_none() {
                    first_err = Some(mm_err("waveInStart(restart)", start_rc));
                }
                if let Some(err) = first_err {
                    return Err(err);
                }
            }
            Ok(())
        }

        pub fn read_frame(&mut self, out: &mut [i16]) -> Result<usize, PlatformError> {
            if out.is_empty() || self.slots.is_empty() {
                return Ok(0);
            }
            let idx = self.next_slot;
            let hdr_size = size_of::<WaveHdr>() as u32;
            let deadline = Instant::now() + Duration::from_secs(2);

            loop {
                // SAFETY: Reading volatile completion flag updated by WinMM driver.
                let flags = unsafe { std::ptr::read_volatile(&self.slots[idx].hdr.dw_flags) };
                if (flags & WHDR_DONE) != 0 {
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    let _ = self.restart_ring();
                    return Err(PlatformError::Io("winmm audio capture timed out".into()));
                }
                let wait_ms = (deadline - now).as_millis().min(200) as u32;
                // SAFETY: Valid auto-reset event handle.
                let w = unsafe { WaitForSingleObject(self.event, wait_ms) };
                if w != WAIT_OBJECT_0 && w != WAIT_TIMEOUT {
                    let _ = self.restart_ring();
                    return Err(PlatformError::Io(format!(
                        "winmm WaitForSingleObject failed: {w:#x}"
                    )));
                }
            }

            let recorded =
                (self.slots[idx].hdr.dw_bytes_recorded as usize).min(self.slots[idx].buf.len());
            let samples = bytes_le_to_pcm16(&self.slots[idx].buf[..recorded], out);

            // Re-queue this prepared buffer immediately so the ring stays continuously full.
            self.slots[idx].hdr.dw_bytes_recorded = 0;
            self.slots[idx].hdr.dw_flags &= !WHDR_DONE;
            // SAFETY: Slot header is already prepared and owned by `self.slots`.
            let add_rc =
                unsafe { waveInAddBuffer(self.handle, self.slots[idx].hdr.as_mut(), hdr_size) };
            if add_rc != 0 {
                let _ = self.restart_ring();
                return Err(mm_err("waveInAddBuffer", add_rc));
            }

            self.next_slot = (idx + 1) % self.slots.len();
            Ok(samples)
        }
    }

    impl Drop for NativeAudioInput {
        fn drop(&mut self) {
            let hdr_size = size_of::<WaveHdr>() as u32;
            if !self.handle.is_null() {
                // SAFETY: Strict WinMM teardown order: reset -> unprepare all headers -> close -> drop buffers.
                unsafe {
                    let _ = waveInReset(self.handle);
                    for slot in &mut self.slots {
                        let _ = waveInUnprepareHeader(self.handle, slot.hdr.as_mut(), hdr_size);
                    }
                    let _ = waveInClose(self.handle);
                }
                self.handle = null_mut();
            }
            self.slots.clear();
            if !self.event.is_null() {
                // SAFETY: Close owned event handle after `waveInClose`.
                unsafe {
                    CloseHandle(self.event);
                }
                self.event = null_mut();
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

    #[test]
    fn mmresult_descriptions_cover_common_codes() {
        assert_eq!(mmresult_description(0), "MMSYSERR_NOERROR");
        assert!(mmresult_description(4).contains("ALLOCATED"));
        assert!(mmresult_description(32).contains("BADFORMAT"));
    }
}
