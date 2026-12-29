//! Pure-`std` multimodal vision pipeline for desktop screenshots:
//! - Adaptive downscaling (`1024px` routine / `1280px` detail) and `CloseUp` region cropping
//! - Fast 64-bit perceptual difference hash (`dHash`) for `ScreenChange` detection
//! - RFC 2083 RGB PNG encoder with RFC 1951 Fixed-Huffman LZ77 Deflate compression (zero external crates)
//! - RFC 4648 Base64 encoding and coordinate mapping back to physical desktop pixels

use std::fmt;

use pony_vesper_safety::ScreenshotBuffer;

pub const ROUTINE_MAX_EDGE: u32 = 1024;
pub const DETAIL_MAX_EDGE: u32 = 1280;
/// Maximum encoded PNG payload size before base64 expansion (1.5 MiB).
pub const MAX_ENCODED_PNG_BYTES: usize = 1_536 * 1024;
/// Default Hamming distance threshold on 64-bit dHash to consider the screen changed.
pub const DEFAULT_SCREEN_CHANGE_THRESHOLD: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolutionMode {
    Routine,
    Detail,
}

impl ResolutionMode {
    pub fn max_edge(self) -> u32 {
        match self {
            Self::Routine => ROUTINE_MAX_EDGE,
            Self::Detail => DETAIL_MAX_EDGE,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VisionError {
    InvalidBuffer { expected: usize, actual: usize },
    PayloadTooLarge { bytes: usize, max: usize },
}

impl fmt::Display for VisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBuffer { expected, actual } => {
                write!(
                    f,
                    "invalid RGBA screenshot buffer (expected {expected} bytes, got {actual})"
                )
            }
            Self::PayloadTooLarge { bytes, max } => {
                write!(
                    f,
                    "encoded screenshot ({bytes} bytes) exceeds {max} byte cap"
                )
            }
        }
    }
}

impl std::error::Error for VisionError {}

/// Encoded multimodal frame ready for OpenAI/OpenRouter/Anthropic vision requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedVisionFrame {
    pub mime_type: &'static str,
    pub base64_data: String,
    pub width: u32,
    pub height: u32,
    pub orig_width: u32,
    pub orig_height: u32,
    pub dhash: u64,
    pub png_bytes: usize,
    pub cursor_pos: Option<(i32, i32)>,
    /// Physical desktop origin `(x0, y0)` of this frame (`(0, 0)` for full-screen, non-zero for `CloseUp` crops).
    pub crop_origin: (u32, u32),
}

impl EncodedVisionFrame {
    /// Maps a point `(x, y)` in resized image space back to physical desktop pixel coordinates.
    pub fn map_point_to_desktop(&self, x: i32, y: i32) -> (i32, i32) {
        if self.width == 0 || self.height == 0 {
            return (
                x.saturating_add(self.crop_origin.0 as i32),
                y.saturating_add(self.crop_origin.1 as i32),
            );
        }
        let clamped_x = x.clamp(0, self.width as i32) as i64;
        let clamped_y = y.clamp(0, self.height as i32) as i64;
        let orig_x = (clamped_x * i64::from(self.orig_width) + i64::from(self.width / 2))
            / i64::from(self.width);
        let orig_y = (clamped_y * i64::from(self.orig_height) + i64::from(self.height / 2))
            / i64::from(self.height);
        (
            (orig_x.clamp(0, i64::from(self.orig_width)) as i32)
                .saturating_add(self.crop_origin.0 as i32),
            (orig_y.clamp(0, i64::from(self.orig_height)) as i32)
                .saturating_add(self.crop_origin.1 as i32),
        )
    }

    /// Maps a rectangle `(x, y, w, h)` in resized image space back to physical desktop coordinates.
    pub fn map_rect_to_desktop(&self, x: i32, y: i32, w: u32, h: u32) -> (i32, i32, u32, u32) {
        let (x0, y0) = self.map_point_to_desktop(x, y);
        let wi = i32::try_from(w).unwrap_or(i32::MAX);
        let hi = i32::try_from(h).unwrap_or(i32::MAX);
        let (x1, y1) = self.map_point_to_desktop(x.saturating_add(wi), y.saturating_add(hi));
        (
            x0,
            y0,
            x1.saturating_sub(x0).max(1) as u32,
            y1.saturating_sub(y0).max(1) as u32,
        )
    }
}

/// Validates RGBA buffer dimensions and returns expected byte length.
fn validate_rgba_buffer(buf: &ScreenshotBuffer) -> Result<usize, VisionError> {
    let expected = (buf.width as usize)
        .checked_mul(buf.height as usize)
        .and_then(|px| px.checked_mul(4))
        .unwrap_or(0);
    if expected == 0 || buf.rgba.len() != expected {
        return Err(VisionError::InvalidBuffer {
            expected,
            actual: buf.rgba.len(),
        });
    }
    Ok(expected)
}

/// Computes a 64-bit perceptual difference hash (`dHash`) over a 9x8 grayscale grid.
pub fn compute_frame_dhash(buf: &ScreenshotBuffer) -> Result<u64, VisionError> {
    validate_rgba_buffer(buf)?;
    let mut grid = [0u16; 9 * 8];
    let w = buf.width as usize;
    let h = buf.height as usize;

    for gy in 0..8usize {
        let sy = (gy * h + h / 16).min(h - 1);
        for gx in 0..9usize {
            let sx = (gx * w + w / 18).min(w - 1);
            let idx = (sy * w + sx) * 4;
            let r = u16::from(buf.rgba[idx]);
            let g = u16::from(buf.rgba[idx + 1]);
            let b = u16::from(buf.rgba[idx + 2]);
            // Rec.601 integer luma approximation: 77*R + 150*G + 29*B >> 8
            grid[gy * 9 + gx] = (77 * r + 150 * g + 29 * b) >> 8;
        }
    }

    let mut hash = 0u64;
    let mut bit = 0u32;
    for gy in 0..8usize {
        for gx in 0..8usize {
            if grid[gy * 9 + gx] > grid[gy * 9 + gx + 1] {
                hash |= 1u64 << bit;
            }
            bit += 1;
        }
    }
    Ok(hash)
}

/// Returns the Hamming distance between two 64-bit dHashes.
pub fn dhash_distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Returns true if two screenshots differ enough to represent a meaningful UI state change.
pub fn screen_changed(prev_dhash: Option<u64>, curr_dhash: u64, threshold: u32) -> bool {
    match prev_dhash {
        None => true,
        Some(prev) => dhash_distance(prev, curr_dhash) >= threshold,
    }
}

/// Downscales an RGBA screenshot to fit within `max_edge` on its longest side, outputting RGB24.
pub fn downscale_to_rgb24(
    buf: &ScreenshotBuffer,
    max_edge: u32,
) -> Result<(u32, u32, Vec<u8>), VisionError> {
    validate_rgba_buffer(buf)?;
    let max_edge = max_edge.max(1);
    let orig_w = buf.width;
    let orig_h = buf.height;

    let (dst_w, dst_h) = if orig_w <= max_edge && orig_h <= max_edge {
        (orig_w, orig_h)
    } else if orig_w >= orig_h {
        let h = ((u64::from(orig_h) * u64::from(max_edge) + u64::from(orig_w / 2))
            / u64::from(orig_w))
        .max(1) as u32;
        (max_edge, h)
    } else {
        let w = ((u64::from(orig_w) * u64::from(max_edge) + u64::from(orig_h / 2))
            / u64::from(orig_h))
        .max(1) as u32;
        (w, max_edge)
    };

    let mut rgb = Vec::with_capacity((dst_w as usize) * (dst_h as usize) * 3);
    if dst_w == orig_w && dst_h == orig_h {
        for px in buf.rgba.chunks_exact(4) {
            rgb.push(px[0]);
            rgb.push(px[1]);
            rgb.push(px[2]);
        }
        return Ok((dst_w, dst_h, rgb));
    }

    let src_w = orig_w as usize;
    let src_h = orig_h as usize;
    let dw = dst_w as usize;
    let dh = dst_h as usize;

    // Box-averaged 2x2 sampling per destination pixel keeps UI text crisp while remaining fast.
    for dy in 0..dh {
        let y0 = (dy * src_h) / dh;
        let y1 = (((dy + 1) * src_h) / dh).max(y0 + 1).min(src_h);
        let ym = (y0 + y1 - 1) / 2;
        for dx in 0..dw {
            let x0 = (dx * src_w) / dw;
            let x1 = (((dx + 1) * src_w) / dw).max(x0 + 1).min(src_w);
            let xm = (x0 + x1 - 1) / 2;

            let i00 = (y0 * src_w + x0) * 4;
            let i01 = (y0 * src_w + xm) * 4;
            let i10 = (ym * src_w + x0) * 4;
            let i11 = (ym * src_w + xm) * 4;

            let r = (u16::from(buf.rgba[i00])
                + u16::from(buf.rgba[i01])
                + u16::from(buf.rgba[i10])
                + u16::from(buf.rgba[i11])
                + 2)
                >> 2;
            let g = (u16::from(buf.rgba[i00 + 1])
                + u16::from(buf.rgba[i01 + 1])
                + u16::from(buf.rgba[i10 + 1])
                + u16::from(buf.rgba[i11 + 1])
                + 2)
                >> 2;
            let b = (u16::from(buf.rgba[i00 + 2])
                + u16::from(buf.rgba[i01 + 2])
                + u16::from(buf.rgba[i10 + 2])
                + u16::from(buf.rgba[i11 + 2])
                + 2)
                >> 2;
            rgb.push(r as u8);
            rgb.push(g as u8);
            rgb.push(b as u8);
        }
    }

    Ok((dst_w, dst_h, rgb))
}

/// Crops a `CloseUp` region centered at `(center_x, center_y)` for high-precision clicking/inspection.
pub fn crop_closeup_rgba(
    buf: &ScreenshotBuffer,
    center_x: u32,
    center_y: u32,
    crop_w: u32,
    crop_h: u32,
) -> Result<(u32, u32, ScreenshotBuffer), VisionError> {
    validate_rgba_buffer(buf)?;
    let cw = crop_w.max(1).min(buf.width);
    let ch = crop_h.max(1).min(buf.height);
    let x0 = center_x.saturating_sub(cw / 2).min(buf.width - cw);
    let y0 = center_y.saturating_sub(ch / 2).min(buf.height - ch);

    let mut rgba = Vec::with_capacity((cw as usize) * (ch as usize) * 4);
    let src_stride = (buf.width as usize) * 4;
    let row_bytes = (cw as usize) * 4;
    for row in 0..(ch as usize) {
        let start = ((y0 as usize) + row) * src_stride + (x0 as usize) * 4;
        rgba.extend_from_slice(&buf.rgba[start..start + row_bytes]);
    }
    Ok((
        x0,
        y0,
        ScreenshotBuffer {
            width: cw,
            height: ch,
            rgba,
            sensitive_regions: Vec::new(),
        },
    ))
}

/// Encodes an already-redacted `ScreenshotBuffer` into a resized, compressed PNG Base64 frame.
pub fn encode_screenshot_for_llm(
    buf: &ScreenshotBuffer,
    mode: ResolutionMode,
    cursor_pos: Option<(i32, i32)>,
) -> Result<EncodedVisionFrame, VisionError> {
    let dhash = compute_frame_dhash(buf)?;
    let (w, h, rgb) = downscale_to_rgb24(buf, mode.max_edge())?;
    let png = encode_png_rgb24(w, h, &rgb);
    if png.len() > MAX_ENCODED_PNG_BYTES && mode.max_edge() > 768 {
        // Fallback: retry at smaller 768px max edge so large noisy screenshots never blow up budget.
        let (sw, sh, srgb) = downscale_to_rgb24(buf, 768)?;
        let spng = encode_png_rgb24(sw, sh, &srgb);
        if spng.len() > MAX_ENCODED_PNG_BYTES {
            return Err(VisionError::PayloadTooLarge {
                bytes: spng.len(),
                max: MAX_ENCODED_PNG_BYTES,
            });
        }
        let png_bytes = spng.len();
        return Ok(EncodedVisionFrame {
            mime_type: "image/png",
            base64_data: base64_encode(&spng),
            width: sw,
            height: sh,
            orig_width: buf.width,
            orig_height: buf.height,
            dhash,
            png_bytes,
            cursor_pos,
            crop_origin: (0, 0),
        });
    }
    let png_bytes = png.len();
    Ok(EncodedVisionFrame {
        mime_type: "image/png",
        base64_data: base64_encode(&png),
        width: w,
        height: h,
        orig_width: buf.width,
        orig_height: buf.height,
        dhash,
        png_bytes,
        cursor_pos,
        crop_origin: (0, 0),
    })
}

/// Crops a `CloseUp` region around `(center_x, center_y)` and encodes it at `ResolutionMode::Detail`
/// while preserving `crop_origin` so `map_point_to_desktop` maps coordinates back to full desktop space.
pub fn encode_closeup_for_llm(
    buf: &ScreenshotBuffer,
    center_x: u32,
    center_y: u32,
    crop_w: u32,
    crop_h: u32,
) -> Result<EncodedVisionFrame, VisionError> {
    let full_dhash = compute_frame_dhash(buf)?;
    let (x0, y0, cropped) = crop_closeup_rgba(buf, center_x, center_y, crop_w, crop_h)?;
    let local_cursor = Some((
        center_x.saturating_sub(x0) as i32,
        center_y.saturating_sub(y0) as i32,
    ));
    let mut frame = encode_screenshot_for_llm(&cropped, ResolutionMode::Detail, local_cursor)?;
    frame.dhash = full_dhash;
    frame.crop_origin = (x0, y0);
    Ok(frame)
}

/// Standard RFC 4648 Base64 encoder (pure-`std`).
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for c in &mut chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Encodes an RGB24 pixel buffer (`width * height * 3` bytes) into a valid RFC 2083 PNG
/// using Sub scanline filtering and RFC 1951 Fixed-Huffman LZ77 Deflate compression.
pub fn encode_png_rgb24(width: u32, height: u32, rgb: &[u8]) -> Vec<u8> {
    let row_len = (width as usize) * 3;
    let mut raw = Vec::with_capacity((row_len + 1) * (height as usize));
    for y in 0..(height as usize) {
        let row = &rgb[y * row_len..(y + 1) * row_len];
        // PNG Filter Type 1 (Sub): makes flat UI regions become runs of 0x00 for high LZ77 ratio.
        raw.push(1u8);
        for i in 0..row_len {
            let left = if i >= 3 { row[i - 3] } else { 0 };
            raw.push(row[i].wrapping_sub(left));
        }
    }

    let compressed = zlib_compress_fixed_huffman(&raw);
    let mut png = Vec::with_capacity(64 + compressed.len());
    // PNG 8-byte signature
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

    // IHDR chunk
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 2; // color type: Truecolour RGB
    ihdr[10] = 0; // compression: deflate
    ihdr[11] = 0; // filter: adaptive
    ihdr[12] = 0; // interlace: none
    write_png_chunk(&mut png, b"IHDR", &ihdr);

    // IDAT chunk
    write_png_chunk(&mut png, b"IDAT", &compressed);

    // IEND chunk
    write_png_chunk(&mut png, b"IEND", &[]);
    png
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_two_slices(chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn crc32_two_slices(a: &[u8], b: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in a.iter().chain(b.iter()) {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320u32 & mask);
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in data {
        s1 += u32::from(b);
        if s1 >= MOD_ADLER {
            s1 -= MOD_ADLER;
        }
        s2 += s1;
        if s2 >= MOD_ADLER {
            s2 -= MOD_ADLER;
        }
    }
    (s2 << 16) | s1
}

struct BitWriter {
    buf: Vec<u8>,
    bit_buf: u64,
    bit_count: u32,
}

impl BitWriter {
    fn new(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
            bit_buf: 0,
            bit_count: 0,
        }
    }

    #[inline]
    fn write_bits_lsb(&mut self, value: u32, count: u32) {
        self.bit_buf |= u64::from(value) << self.bit_count;
        self.bit_count += count;
        while self.bit_count >= 8 {
            self.buf.push((self.bit_buf & 0xff) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
        }
    }

    #[inline]
    fn write_bits_msb(&mut self, value: u32, count: u32) {
        // Reverse `count` bits so Huffman codes (MSB-first in RFC 1951) are packed LSB-first.
        let mut rev = 0u32;
        for i in 0..count {
            if (value & (1 << (count - 1 - i))) != 0 {
                rev |= 1 << i;
            }
        }
        self.write_bits_lsb(rev, count);
    }

    #[inline]
    fn write_fixed_litlen(&mut self, sym: u32) {
        if sym <= 143 {
            self.write_bits_msb(0b0011_0000 + sym, 8);
        } else if sym <= 255 {
            self.write_bits_msb(0b1_1001_0000 + (sym - 144), 9);
        } else if sym <= 279 {
            self.write_bits_msb(sym - 256, 7);
        } else {
            self.write_bits_msb(0b1100_0000 + (sym - 280), 8);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bit_count > 0 {
            self.buf.push((self.bit_buf & 0xff) as u8);
        }
        self.buf
    }
}

/// Compresses `data` into a standard ZLIB stream (RFC 1950 + RFC 1951 Fixed-Huffman LZ77).
/// Achieves 10x–30x compression on desktop UI screenshots with zero external crates.
fn zlib_compress_fixed_huffman(data: &[u8]) -> Vec<u8> {
    // Length code table (RFC 1951 Section 3.2.5): (base_len, extra_bits) for codes 257..=285
    const LEN_TABLE: [(usize, u32); 29] = [
        (3, 0),
        (4, 0),
        (5, 0),
        (6, 0),
        (7, 0),
        (8, 0),
        (9, 0),
        (10, 0),
        (11, 1),
        (13, 1),
        (15, 1),
        (17, 1),
        (19, 2),
        (23, 2),
        (27, 2),
        (31, 2),
        (35, 3),
        (43, 3),
        (51, 3),
        (59, 3),
        (67, 4),
        (83, 4),
        (99, 4),
        (115, 4),
        (131, 5),
        (163, 5),
        (195, 5),
        (227, 5),
        (258, 0),
    ];
    // Distance code table (RFC 1951 Section 3.2.5): (base_dist, extra_bits) for codes 0..=29
    const DIST_TABLE: [(usize, u32); 30] = [
        (1, 0),
        (2, 0),
        (3, 0),
        (4, 0),
        (5, 1),
        (7, 1),
        (9, 2),
        (13, 2),
        (17, 3),
        (25, 3),
        (33, 4),
        (49, 4),
        (65, 5),
        (97, 5),
        (129, 6),
        (193, 6),
        (257, 7),
        (385, 7),
        (513, 8),
        (769, 8),
        (1025, 9),
        (1537, 9),
        (2049, 10),
        (3073, 10),
        (4097, 11),
        (6145, 11),
        (8193, 12),
        (12289, 12),
        (16385, 13),
        (24577, 13),
    ];

    let mut bw = BitWriter::new(data.len() / 4 + 32);
    // ZLIB header: CMF=0x78 (deflate, 32K window), FLG=0x01 (check bits: (0x78*256+1)%31 == 0)
    bw.buf.push(0x78);
    bw.buf.push(0x01);

    // Single final fixed-Huffman deflate block: BFINAL=1, BTYPE=01
    bw.write_bits_lsb(1, 1);
    bw.write_bits_lsb(1, 2);

    const HASH_BITS: usize = 14;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    let mut head = vec![u32::MAX; HASH_SIZE];

    let mut pos = 0usize;
    let len = data.len();
    while pos < len {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;

        if pos + 3 <= len {
            let h = (((usize::from(data[pos]) << 10)
                ^ (usize::from(data[pos + 1]) << 5)
                ^ usize::from(data[pos + 2]))
            .wrapping_mul(2654435761usize))
                >> (usize::BITS as usize - HASH_BITS);
            let prev = head[h];
            head[h] = pos as u32;

            if prev != u32::MAX {
                let p = prev as usize;
                let dist = pos - p;
                if dist > 0 && dist <= 32768 {
                    let max_m = (len - pos).min(258);
                    let mut m = 0usize;
                    while m < max_m && data[p + m] == data[pos + m] {
                        m += 1;
                    }
                    if m >= 3 {
                        best_len = m;
                        best_dist = dist;
                    }
                }
            }
        }

        if best_len >= 3 {
            // Emit length symbol + extra bits
            let mut l_code = 28usize;
            for (idx, &(base, _)) in LEN_TABLE.iter().enumerate() {
                let next_base = if idx + 1 < LEN_TABLE.len() {
                    LEN_TABLE[idx + 1].0
                } else {
                    259
                };
                if best_len >= base && best_len < next_base {
                    l_code = idx;
                    break;
                }
            }
            if best_len == 258 {
                l_code = 28;
            }
            let (l_base, l_extra) = LEN_TABLE[l_code];
            bw.write_fixed_litlen(257 + l_code as u32);
            if l_extra > 0 {
                bw.write_bits_lsb((best_len - l_base) as u32, l_extra);
            }

            // Emit distance symbol (5-bit MSB-first) + extra bits
            let mut d_code = 29usize;
            for (idx, &(base, _)) in DIST_TABLE.iter().enumerate() {
                let next_base = if idx + 1 < DIST_TABLE.len() {
                    DIST_TABLE[idx + 1].0
                } else {
                    32769
                };
                if best_dist >= base && best_dist < next_base {
                    d_code = idx;
                    break;
                }
            }
            let (d_base, d_extra) = DIST_TABLE[d_code];
            bw.write_bits_msb(d_code as u32, 5);
            if d_extra > 0 {
                bw.write_bits_lsb((best_dist - d_base) as u32, d_extra);
            }

            // Advance and seed hash table for skipped positions (sparse for speed)
            let end_pos = pos + best_len;
            pos += 1;
            while pos < end_pos && pos + 3 <= len {
                let h = (((usize::from(data[pos]) << 10)
                    ^ (usize::from(data[pos + 1]) << 5)
                    ^ usize::from(data[pos + 2]))
                .wrapping_mul(2654435761usize))
                    >> (usize::BITS as usize - HASH_BITS);
                head[h] = pos as u32;
                pos += 1;
            }
            pos = end_pos;
        } else {
            bw.write_fixed_litlen(u32::from(data[pos]));
            pos += 1;
        }
    }

    // End-of-block symbol 256
    bw.write_fixed_litlen(256);
    let mut out = bw.finish();
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn solid_screenshot(w: u32, h: u32, r: u8, g: u8, b: u8) -> ScreenshotBuffer {
        let mut rgba = Vec::with_capacity((w * h * 4) as usize);
        for _ in 0..(w * h) {
            rgba.extend_from_slice(&[r, g, b, 255]);
        }
        ScreenshotBuffer {
            width: w,
            height: h,
            rgba,
            sensitive_regions: Vec::new(),
        }
    }

    #[test]
    fn downscale_and_coordinate_mapping_preserve_aspect_and_roundtrip() {
        let buf = solid_screenshot(1920, 1080, 20, 40, 60);
        let frame =
            encode_screenshot_for_llm(&buf, ResolutionMode::Routine, Some((960, 540))).unwrap();
        assert_eq!(frame.width, 1024);
        assert_eq!(frame.height, 576);
        assert_eq!(frame.orig_width, 1920);
        assert_eq!(frame.orig_height, 1080);
        // Solid UI screenshot should compress dramatically with LZ77 fixed-Huffman PNG
        assert!(
            frame.png_bytes < 20_000,
            "expected high compression, got {} bytes",
            frame.png_bytes
        );
        let (dx, dy) = frame.map_point_to_desktop(512, 288);
        assert!((dx - 960).abs() <= 2);
        assert!((dy - 540).abs() <= 2);
    }

    #[test]
    fn dhash_detects_meaningful_screen_change() {
        let mut a = solid_screenshot(64, 64, 10, 10, 10);
        let mut b = solid_screenshot(64, 64, 10, 10, 10);
        // Add horizontal gradient to `a` and inverted gradient to `b`
        for y in 0..64u32 {
            for x in 0..64u32 {
                let idx = ((y * 64 + x) * 4) as usize;
                a.rgba[idx] = (x * 4) as u8;
                b.rgba[idx] = ((63 - x) * 4) as u8;
            }
        }
        let ha = compute_frame_dhash(&a).unwrap();
        let hb = compute_frame_dhash(&b).unwrap();
        assert!(!screen_changed(
            Some(ha),
            ha,
            DEFAULT_SCREEN_CHANGE_THRESHOLD
        ));
        assert!(screen_changed(
            Some(ha),
            hb,
            DEFAULT_SCREEN_CHANGE_THRESHOLD
        ));
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn closeup_crop_clamps_to_edges() {
        let buf = solid_screenshot(100, 80, 1, 2, 3);
        let (x0, y0, crop) = crop_closeup_rgba(&buf, 95, 75, 40, 30).unwrap();
        assert_eq!((x0, y0), (60, 50));
        assert_eq!((crop.width, crop.height), (40, 30));
    }
    #[test]
    fn encode_closeup_for_llm_crops_and_maps_desktop_coords() {
        let mut rgba = vec![0u8; 100 * 100 * 4];
        for px in rgba.chunks_exact_mut(4) {
            px[0] = 64;
            px[1] = 128;
            px[2] = 192;
            px[3] = 255;
        }
        let buf = ScreenshotBuffer {
            width: 100,
            height: 100,
            rgba,
            sensitive_regions: Vec::new(),
        };
        let encoded = encode_closeup_for_llm(&buf, 95, 95, 40, 40)
            .unwrap_or_else(|e| panic!("encode closeup: {e}"));
        assert_eq!(encoded.crop_origin, (60, 60));
        assert_eq!(encoded.width, 40);
        assert_eq!(encoded.height, 40);
        assert_eq!(encoded.map_point_to_desktop(10, 15), (70, 75));
    }
}
