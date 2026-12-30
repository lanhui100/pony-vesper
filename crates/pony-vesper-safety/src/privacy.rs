//! Privacy Shield:
//! - Redacted<T> wrapper preventing accidental secret leakage in Debug/Display logs
//! - Process/BundleID/WindowClass exclusion for password managers & keyrings
//! - Linear-time text redactor (zero ReDoS) with Luhn-validated credit card detection
//! - Irreversible pixel-level black-box masking on RGBA screenshots (fail-closed)
//! - Clean child-process environment whitelist (`env_clear` semantics)

use std::collections::BTreeMap;
use std::fmt;

/// Wrapper for sensitive strings (API keys, passwords, tokens) that never leaks
/// plaintext in `Debug` or `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct Redacted<T> {
    inner: T,
}

impl<T> Redacted<T> {
    pub fn new(inner: T) -> Self {
        Self { inner }
    }

    /// Explicitly access the underlying sensitive value at the boundary where needed.
    pub fn expose(&self) -> &T {
        &self.inner
    }
}

impl<T> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T> fmt::Display for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Axis-aligned rectangle in physical screenshot pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PixelRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Raw RGBA8 screenshot buffer.
#[derive(Clone, PartialEq, Eq)]
pub struct ScreenshotBuffer {
    pub width: u32,
    pub height: u32,
    /// RGBA8 pixels: `width * height * 4` bytes.
    pub rgba: Vec<u8>,
    /// Sensitive bounding boxes (e.g. password fields, masked windows) to black out.
    pub sensitive_regions: Vec<PixelRect>,
}

impl fmt::Debug for ScreenshotBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScreenshotBuffer")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("byte_len", &self.rgba.len())
            .field("sensitive_regions", &self.sensitive_regions.len())
            .finish()
    }
}

/// Process/window identity used for Privacy Shield exclusion.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WindowIdentity {
    pub pid: u32,
    pub process_path: String,
    pub bundle_id: Option<String>,
    pub window_class: String,
    pub window_title: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivacyError {
    /// Target window belongs to an excluded password manager or keyring process.
    ExcludedSensitiveProcess { reason: String },
    /// Screenshot buffer dimensions/length are invalid; fail-closed.
    InvalidScreenshotBuffer { expected: usize, actual: usize },
    /// Sensitive region lies completely out of bounds or overflows.
    InvalidMaskRegion,
    /// DRM-protected media playback detected; screen capture paused to avoid HDCP blackout.
    ProtectedMediaPlayback { reason: String },
}

impl fmt::Display for PrivacyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExcludedSensitiveProcess { reason } => {
                write!(
                    f,
                    "privacy shield blocked excluded sensitive process: {reason}"
                )
            }
            Self::InvalidScreenshotBuffer { expected, actual } => {
                write!(
                    f,
                    "privacy shield fail-closed: invalid screenshot buffer (expected {expected} bytes, got {actual})"
                )
            }
            Self::InvalidMaskRegion => {
                write!(
                    f,
                    "privacy shield fail-closed: invalid mask region coordinates"
                )
            }
            Self::ProtectedMediaPlayback { reason } => {
                write!(
                    f,
                    "privacy shield paused screen capture for protected media: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for PrivacyError {}

/// Central Privacy Shield policy & sanitizer.
#[derive(Debug, Clone)]
pub struct PrivacyShield {
    excluded_process_names: Vec<String>,
    excluded_bundle_ids: Vec<String>,
    excluded_window_classes: Vec<String>,
    excluded_domains: Vec<String>,
    env_whitelist: Vec<String>,
}

impl Default for PrivacyShield {
    fn default() -> Self {
        Self {
            excluded_process_names: vec![
                "1password".into(),
                "bitwarden".into(),
                "keepassxc".into(),
                "keepass".into(),
                "keychain access".into(),
                "seahorse".into(),
                "gnome-keyring".into(),
                "kwalletmanager".into(),
                "dashlane".into(),
                "lastpass".into(),
                "enpass".into(),
            ],
            excluded_bundle_ids: vec![
                "com.1password.1password".into(),
                "com.bitwarden.desktop".into(),
                "org.keepassxc.keepassxc".into(),
                "com.apple.keychainaccess".into(),
            ],
            excluded_window_classes: vec![
                "1password".into(),
                "bitwarden".into(),
                "keepassxc".into(),
                "seahorse".into(),
            ],
            excluded_domains: vec![
                "1password.com".into(),
                "bitwarden.com".into(),
                "lastpass.com".into(),
                "dashlane.com".into(),
                "paypal.com".into(),
                "stripe.com".into(),
                "chase.com".into(),
                "bankofamerica.com".into(),
                "wellsfargo.com".into(),
                "citi.com".into(),
                "icbc.com.cn".into(),
                "ccb.com".into(),
                "boc.cn".into(),
                "abchina.com".into(),
                "cmbchina.com".into(),
                "alipay.com".into(),
                "pay.weixin.qq.com".into(),
                "accounts.google.com".into(),
                "mail.google.com".into(),
                "outlook.live.com".into(),
            ],
            env_whitelist: vec![
                "PATH".into(),
                "HOME".into(),
                "USER".into(),
                "LANG".into(),
                "LC_ALL".into(),
                "TERM".into(),
                "DISPLAY".into(),
                "WAYLAND_DISPLAY".into(),
                "XDG_RUNTIME_DIR".into(),
                "SYSTEMROOT".into(),
                "WINDIR".into(),
                "COMSPEC".into(),
                "PATHEXT".into(),
                "USERPROFILE".into(),
                "APPDATA".into(),
                "LOCALAPPDATA".into(),
                "TEMP".into(),
                "TMP".into(),
                "PROGRAMFILES".into(),
                "PROGRAMFILES(X86)".into(),
                "COMMONPROGRAMFILES".into(),
                "PROGRAMDATA".into(),
                "SYSTEMDRIVE".into(),
                "HOMEDRIVE".into(),
                "HOMEPATH".into(),
                "PUBLIC".into(),
            ],
        }
    }
}

impl PrivacyShield {
    /// Check if a window/process must be excluded from screenshots and UI tree reads.
    /// Matches executable path/basename, Bundle ID, and window class (not just title).
    pub fn check_window_allowed(&self, id: &WindowIdentity) -> Result<(), PrivacyError> {
        let trimmed = id.process_path.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("<elevated-or-inaccessible>") {
            return Err(PrivacyError::ExcludedSensitiveProcess {
                reason: "process_path unavailable (elevated/UIPI protected or unresolved process, fail-closed)"
                    .into(),
            });
        }
        let proc_lower = trimmed.to_ascii_lowercase();
        let basename = proc_lower
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(proc_lower.as_str());

        for name in &self.excluded_process_names {
            if basename.contains(name) || proc_lower.contains(name) {
                return Err(PrivacyError::ExcludedSensitiveProcess {
                    reason: format!("process_path matched '{name}'"),
                });
            }
        }

        if let Some(bundle) = &id.bundle_id {
            let bundle_lower = bundle.to_ascii_lowercase();
            for blocked in &self.excluded_bundle_ids {
                if bundle_lower == *blocked || bundle_lower.starts_with(&format!("{blocked}.")) {
                    return Err(PrivacyError::ExcludedSensitiveProcess {
                        reason: format!("bundle_id matched '{blocked}'"),
                    });
                }
            }
        }

        let class_lower = id.window_class.to_ascii_lowercase();
        for blocked_class in &self.excluded_window_classes {
            if class_lower.contains(blocked_class) {
                return Err(PrivacyError::ExcludedSensitiveProcess {
                    reason: format!("window_class matched '{blocked_class}'"),
                });
            }
        }

        Ok(())
    }

    /// Normalizes a domain or URL string into a bare lowercase hostname:
    /// strips scheme (`http://`/`https://`), userinfo (`user@`), path/query/fragment,
    /// port (`:443`), brackets, whitespace, and trailing dots.
    fn normalize_domain_host(raw: &str) -> String {
        let mut s = raw.trim();
        if let Some((_, rest)) = s.split_once("://") {
            s = rest;
        }
        // Strip path, query, fragment
        if let Some(idx) = s.find(['/', '?', '#']) {
            s = &s[..idx];
        }
        // Strip userinfo (user:pass@host)
        if let Some((_, host)) = s.rsplit_once('@') {
            s = host;
        }
        // Strip port (handling bracketed IPv6 or host:port)
        if let Some(stripped) = s.strip_prefix('[') {
            if let Some(end) = stripped.find(']') {
                s = &stripped[..end];
            }
        } else if let Some((host, _port)) = s.split_once(':') {
            s = host;
        }
        s.trim().trim_end_matches('.').to_ascii_lowercase()
    }

    /// Add a custom browser domain to the fail-closed privacy exclusion list.
    pub fn exclude_domain(&mut self, domain: impl Into<String>) {
        let raw = domain.into();
        let normalized = Self::normalize_domain_host(&raw);
        if !normalized.is_empty() && !self.excluded_domains.contains(&normalized) {
            self.excluded_domains.push(normalized);
        }
    }

    /// Returns `Some(reason)` if the active window or browser domain is playing DRM-protected
    /// video (e.g. Apple TV, Netflix, Prime Video, HBO Max, Disney+, Hulu), signalling that
    /// screen capture should be paused to avoid triggering HDCP blackout.
    pub fn is_protected_media_window(
        &self,
        win: &WindowIdentity,
        url_domain: Option<&str>,
    ) -> Option<String> {
        const DRM_APP_TOKENS: &[&str] = &[
            "appletv",
            "com.apple.tv",
            "netflix",
            "primevideo",
            "prime video",
            "hbomax",
            "disneyplus",
            "disney+",
        ];
        const DRM_DOMAINS: &[&str] = &[
            "tv.apple.com",
            "netflix.com",
            "primevideo.com",
            "hbomax.com",
            "max.com",
            "disneyplus.com",
            "hulu.com",
            "peacocktv.com",
            "paramountplus.com",
            "crunchyroll.com",
        ];

        let proc_lower = win.process_path.to_ascii_lowercase();
        let file_name = proc_lower.rsplit(['/', '\\']).next().unwrap_or(&proc_lower);
        let title_lower = win.window_title.to_ascii_lowercase();
        let bundle_lower = win
            .bundle_id
            .as_deref()
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();

        for tok in DRM_APP_TOKENS {
            if file_name.contains(tok) || bundle_lower.contains(tok) || title_lower.contains(tok) {
                return Some(format!("protected media app/window ({tok})"));
            }
        }
        if file_name == "tv" || file_name == "tv.exe" {
            return Some("protected media app (Apple TV)".to_string());
        }

        if let Some(raw_domain) = url_domain {
            let host = Self::normalize_domain_host(raw_domain);
            if !host.is_empty() {
                for d in DRM_DOMAINS {
                    if host == *d || host.ends_with(&format!(".{d}")) {
                        return Some(format!("protected media domain ({d})"));
                    }
                }
            }
        }
        None
    }

    /// Returns true if `domain` matches an excluded banking, payment, auth, or password-manager
    /// domain (exact match, strict subdomain suffix match, or sensitive host prefix/label).
    pub fn is_sensitive_domain(&self, domain: &str) -> bool {
        let d = Self::normalize_domain_host(domain);
        if d.is_empty() {
            return false;
        }
        if self
            .excluded_domains
            .iter()
            .any(|blocked| d == *blocked || d.ends_with(&format!(".{blocked}")))
        {
            return true;
        }
        // Align with SafetyGate sensitive auth/payment/banking host labels.
        d.split('.').any(|label| {
            matches!(
                label,
                "login" | "signin" | "oauth" | "sso" | "billing" | "checkout" | "bank" | "banking"
            )
        })
    }

    /// Returns true if the process path belongs to a known desktop web browser.
    pub fn is_browser_process(process_path: &str) -> bool {
        let lower = process_path.trim().to_ascii_lowercase();
        let basename = lower.rsplit(['/', '\\']).next().unwrap_or(lower.as_str());
        let stem = basename.strip_suffix(".exe").unwrap_or(basename);
        matches!(
            stem,
            "chrome"
                | "chromium"
                | "msedge"
                | "firefox"
                | "brave"
                | "opera"
                | "vivaldi"
                | "safari"
                | "arc"
                | "zen"
        )
    }

    /// Fail-closed check for an active browser domain (blocks capture & LLM upload on
    /// banking, payment, auth, or password-manager tabs).
    pub fn check_domain_allowed(&self, domain: Option<&str>) -> Result<(), PrivacyError> {
        if let Some(d) = domain {
            if self.is_sensitive_domain(d) {
                return Err(PrivacyError::ExcludedSensitiveProcess {
                    reason: format!(
                        "sensitive browser domain '{}'",
                        Self::normalize_domain_host(d)
                    ),
                });
            }
        }
        Ok(())
    }

    /// Fail-closed browser check: if the active window is a web browser AND `url_domain`
    /// is missing/empty (e.g. UIA address-bar unreadable or loading tab) OR sensitive,
    /// deny capture and LLM upload.
    pub fn check_browser_domain_allowed(
        &self,
        process_path: &str,
        domain: Option<&str>,
    ) -> Result<(), PrivacyError> {
        self.check_domain_allowed(domain)?;
        if Self::is_browser_process(process_path) {
            let host = domain.map(Self::normalize_domain_host).unwrap_or_default();
            if host.is_empty() {
                return Err(PrivacyError::ExcludedSensitiveProcess {
                    reason: "browser domain unavailable (fail-closed)".into(),
                });
            }
        }
        Ok(())
    }

    /// Irreversibly black-out all `sensitive_regions` in an RGBA screenshot buffer.
    /// Fail-closed if buffer length or coordinates are malformed.
    pub fn redact_screenshot(
        &self,
        mut buf: ScreenshotBuffer,
    ) -> Result<ScreenshotBuffer, PrivacyError> {
        let expected = (buf.width as usize)
            .checked_mul(buf.height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or(PrivacyError::InvalidMaskRegion)?;

        if expected == 0 || buf.rgba.len() != expected {
            return Err(PrivacyError::InvalidScreenshotBuffer {
                expected,
                actual: buf.rgba.len(),
            });
        }

        for rect in &buf.sensitive_regions {
            let x_end = rect
                .x
                .checked_add(rect.width)
                .ok_or(PrivacyError::InvalidMaskRegion)?;
            let y_end = rect
                .y
                .checked_add(rect.height)
                .ok_or(PrivacyError::InvalidMaskRegion)?;
            let clamped_x_end = x_end.min(buf.width);
            let clamped_y_end = y_end.min(buf.height);
            if rect.x >= buf.width || rect.y >= buf.height {
                continue;
            }
            for y in rect.y..clamped_y_end {
                for x in rect.x..clamped_x_end {
                    let idx = ((y as usize) * (buf.width as usize) + (x as usize)) * 4;
                    buf.rgba[idx] = 0; // R
                    buf.rgba[idx + 1] = 0; // G
                    buf.rgba[idx + 2] = 0; // B
                    buf.rgba[idx + 3] = 255; // Opaque black
                }
            }
        }

        Ok(buf)
    }

    /// Build a strictly whitelisted child-process environment (`env_clear` + whitelist).
    /// Guarantees Pony-Vesper's own API keys and arbitrary secret env vars never leak to children.
    pub fn build_clean_env<'a, I>(&self, parent_env: I) -> BTreeMap<String, String>
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut clean = BTreeMap::new();
        for (k, v) in parent_env {
            if self
                .env_whitelist
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(k))
            {
                clean.insert(k.to_string(), v.to_string());
            }
        }
        clean
    }

    /// Linear-time text sanitizer (O(N), zero ReDoS):
    /// - Case-insensitive PEM private key blocks
    /// - Known API key prefixes (`sk-`, `AIza`, `xoxb-`, `hf_`, `glpat-`, `ghp_`, `AKIA`, etc.)
    /// - `Bearer <token>` headers (including multiple spaces/tabs)
    /// - Key-value credentials (including JSON `"password": "..."` and escaped quotes)
    /// - Luhn-validated credit card numbers (13-19 digits, allowing space/hyphen separators)
    pub fn redact_text(&self, input: &str) -> String {
        let step1 = redact_pem_blocks(input);
        let step2 = redact_bearer_and_api_keys(&step1);
        let step3 = redact_kv_credentials(&step2);
        redact_luhn_cards(&step3)
    }
}

fn redact_pem_blocks(input: &str) -> String {
    // ASCII lowercasing preserves byte length and UTF-8 char boundaries 1:1.
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;

    while let Some(rel_start) = lower[pos..].find("-----begin ") {
        let start = pos + rel_start;
        out.push_str(&input[pos..start]);
        let after_start = &lower[start..];
        if let Some(end_marker) = after_start.find("-----end ") {
            let after_end = &after_start[end_marker..];
            if let Some(tail) = after_end.find("-----") {
                let closing_start = tail + 5;
                if let Some(final_dashes) = after_end[closing_start..].find("-----") {
                    let block_end = start + end_marker + closing_start + final_dashes + 5;
                    out.push_str("[REDACTED_PRIVATE_KEY]");
                    pos = block_end;
                    continue;
                }
            }
        }
        // Unclosed PEM header: fail-closed redact to end of input.
        out.push_str("[REDACTED_PRIVATE_KEY]");
        return out;
    }

    out.push_str(&input[pos..]);
    out
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
}

fn redact_bearer_and_api_keys(input: &str) -> String {
    const PREFIXES: &[&str] = &[
        "sk-ant-",
        "sk-or-v1-",
        "sk-proj-",
        "sk_live_",
        "rk_live_",
        "sk-",
        "github_pat_",
        "ghp_",
        "gho_",
        "glpat-",
        "AIza",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "hf_",
        "ya29.",
        "AKIA",
        "ASIA",
    ];

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        // Check "Bearer" followed by 1+ horizontal whitespace (space or tab), case-insensitive.
        let at_word_boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if at_word_boundary
            && i + 7 <= bytes.len()
            && input[i..]
                .get(..6)
                .is_some_and(|s| s.eq_ignore_ascii_case("bearer"))
            && matches!(bytes[i + 6], b' ' | b'\t')
        {
            let mut token_start = i + 6;
            while token_start < bytes.len() && matches!(bytes[token_start], b' ' | b'\t') {
                token_start += 1;
            }
            let mut token_end = token_start;
            while token_end < bytes.len() && is_token_char(bytes[token_end]) {
                token_end += 1;
            }
            if token_end - token_start >= 12 {
                out.push_str(&input[i..token_start]);
                out.push_str("[REDACTED_TOKEN]");
                i = token_end;
                continue;
            }
        }

        // Check known API key prefixes at word boundaries
        let mut matched_prefix = false;
        if at_word_boundary {
            for &prefix in PREFIXES {
                if input[i..].starts_with(prefix) {
                    let mut end = i + prefix.len();
                    while end < bytes.len() && is_token_char(bytes[end]) {
                        end += 1;
                    }
                    let total_len = end - i;
                    let min_len = if prefix == "AKIA" || prefix == "ASIA" {
                        20
                    } else {
                        16
                    };
                    if total_len >= min_len {
                        out.push_str("[REDACTED_KEY]");
                        i = end;
                        matched_prefix = true;
                        break;
                    }
                }
            }
        }
        if matched_prefix {
            continue;
        }

        // Advance one UTF-8 character cleanly
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

/// Luhn checksum validation for 13..=19 digit card numbers.
pub fn luhn_valid(digits: &[u8]) -> bool {
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let mut sum: u32 = 0;
    let mut double = false;
    for &d in digits.iter().rev() {
        if d > 9 {
            return false;
        }
        let mut val = u32::from(d);
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum.is_multiple_of(10)
}

fn redact_luhn_cards(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        let at_digit_start =
            bytes[i].is_ascii_digit() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric());

        if at_digit_start {
            let mut j = i;
            let mut digits: Vec<u8> = Vec::with_capacity(20);
            let mut last_digit_end = i;
            let mut prev_was_sep = false;

            while j < bytes.len() && digits.len() <= 19 {
                if bytes[j].is_ascii_digit() {
                    digits.push(bytes[j] - b'0');
                    j += 1;
                    last_digit_end = j;
                    prev_was_sep = false;
                } else if matches!(bytes[j], b' ' | b'-') && !prev_was_sep {
                    prev_was_sep = true;
                    j += 1;
                } else {
                    break;
                }
            }

            let ends_cleanly =
                last_digit_end == bytes.len() || !bytes[last_digit_end].is_ascii_alphanumeric();

            if ends_cleanly && luhn_valid(&digits) {
                out.push_str("[REDACTED_CARD]");
                i = last_digit_end;
                continue;
            }
        }

        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

fn redact_kv_credentials(input: &str) -> String {
    const KEYS: &[&str] = &[
        "access_token",
        "api_key",
        "password",
        "passwd",
        "secret",
        "token",
    ];
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        let at_boundary = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        let mut matched = false;
        if at_boundary {
            // Allow optional leading quote for JSON/YAML keys (e.g. `"password": "s3cr3t"`).
            let (key_quote, key_start) = if matches!(bytes[i], b'"' | b'\'') {
                (Some(bytes[i]), i + 1)
            } else {
                (None, i)
            };

            for &key in KEYS {
                let klen = key.len();
                if key_start + klen < bytes.len()
                    && input[key_start..]
                        .get(..klen)
                        .is_some_and(|s| s.eq_ignore_ascii_case(key))
                {
                    let mut j = key_start + klen;
                    if let Some(kq) = key_quote {
                        if j < bytes.len() && bytes[j] == kq {
                            j += 1;
                        } else {
                            continue;
                        }
                    }
                    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                        j += 1;
                    }
                    if j < bytes.len() && matches!(bytes[j], b'=' | b':') {
                        j += 1;
                        while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                            j += 1;
                        }
                        let val_start = j;
                        let quote = if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
                            let q = bytes[j];
                            j += 1;
                            Some(q)
                        } else {
                            None
                        };
                        while j < bytes.len() {
                            let b = bytes[j];
                            if let Some(q) = quote {
                                if b == b'\\' && j + 1 < bytes.len() {
                                    // Skip escaped quote/character inside quoted string.
                                    j += 2;
                                    continue;
                                }
                                if b == q {
                                    j += 1;
                                    break;
                                }
                            } else if b.is_ascii_whitespace()
                                || matches!(b, b',' | b';' | b'&' | b')' | b']' | b'}')
                            {
                                break;
                            }
                            j += 1;
                        }
                        if j > val_start {
                            out.push_str(&input[i..val_start]);
                            out.push_str("[REDACTED_SECRET]");
                            i = j;
                            matched = true;
                            break;
                        }
                    }
                }
            }
        }
        if matched {
            continue;
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}
