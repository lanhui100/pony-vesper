//! Pure-`std` update check: manifest parsing, semantic version ordering and
//! mirror-first endpoint resolution (MinIO primary, GitHub Releases fallback).
//!
//! Network I/O is injected through [`UpdateHttp`] so this module stays offline-testable
//! and keeps the default workspace free of external crates. HTTPS-only endpoints are
//! enforced here (fail-closed: a plaintext `http://` endpoint is rejected).

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use pony_vesper_safety::{ct_eq, hex_encode, sha256};

use crate::json::{parse_json, JsonValue};

/// Primary manifest endpoint: MinIO mirror (checked first).
pub const UPDATE_ENDPOINT_MIRROR: &str = "https://s3.ponyjob.top/pony-vesper/latest.json";
/// Fallback manifest endpoint: GitHub Releases latest asset.
pub const UPDATE_ENDPOINT_GITHUB: &str =
    "https://github.com/lanhui100/pony-vesper/releases/latest/download/latest.json";
/// Endpoints in priority order: MinIO mirror first, GitHub fallback second.
pub const UPDATE_ENDPOINTS: [&str; 2] = [UPDATE_ENDPOINT_MIRROR, UPDATE_ENDPOINT_GITHUB];

/// Platform key for the Windows x64 release (the only published target today).
pub const PLATFORM_WINDOWS_X86_64: &str = "windows-x86_64";
/// Maximum manifest size accepted from a remote endpoint (64 KiB).
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateAsset {
    pub url: String,
    pub sha256: String,
    pub size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateManifest {
    pub version: String,
    pub pub_date: Option<String>,
    pub platforms: BTreeMap<String, UpdateAsset>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateReceipt {
    UpToDate {
        current: String,
        latest: String,
        source: String,
    },
    Available {
        current: String,
        version: String,
        url: String,
        sha256: String,
        size: Option<u64>,
        source: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    Transport(String),
    Malformed(&'static str),
    UnsupportedPlatform(String),
    NoEndpoint(String),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(msg) => write!(f, "update transport error: {msg}"),
            Self::Malformed(msg) => write!(f, "malformed update manifest: {msg}"),
            Self::UnsupportedPlatform(p) => write!(f, "no update asset for platform `{p}`"),
            Self::NoEndpoint(msg) => write!(f, "every update endpoint failed ({msg})"),
        }
    }
}

impl std::error::Error for UpdateError {}

/// Injected HTTP fetch surface; implementations must reject non-HTTPS URLs.
pub trait UpdateHttp: Send + Sync {
    fn get_text(&self, url: &str) -> Result<String, UpdateError>;
}

/// Parses an `X.Y.Z` (optional leading `v`) into a numeric triple; prereleases fail-closed.
pub fn parse_version(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim();
    let body = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let mut parts = body.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    if !body.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    Some((major, minor, patch))
}

/// Strict triple ordering; unparsable versions compare as equal (fail-closed: never offer).
pub fn compare_versions(candidate: &str, current: &str) -> Ordering {
    match (parse_version(candidate), parse_version(current)) {
        (Some(a), Some(b)) => a.cmp(&b),
        _ => Ordering::Equal,
    }
}

/// Parses and validates a `latest.json` manifest.
pub fn parse_manifest(text: &str) -> Result<UpdateManifest, UpdateError> {
    if text.len() > MAX_MANIFEST_BYTES {
        return Err(UpdateError::Malformed("manifest exceeds 64 KiB"));
    }
    let root = parse_json(text).map_err(|_| UpdateError::Malformed("invalid JSON"))?;
    let obj = root
        .as_object()
        .ok_or(UpdateError::Malformed("manifest root is not an object"))?;
    let version = obj
        .get("version")
        .and_then(JsonValue::as_str)
        .ok_or(UpdateError::Malformed("missing `version`"))?;
    if parse_version(version).is_none() {
        return Err(UpdateError::Malformed("`version` is not X.Y.Z"));
    }
    let pub_date = obj
        .get("pub_date")
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    let platforms_obj = obj
        .get("platforms")
        .and_then(JsonValue::as_object)
        .ok_or(UpdateError::Malformed("missing `platforms` object"))?;
    if platforms_obj.is_empty() {
        return Err(UpdateError::Malformed("`platforms` is empty"));
    }
    let mut platforms = BTreeMap::new();
    for (platform, value) in platforms_obj {
        let entry = value
            .as_object()
            .ok_or(UpdateError::Malformed("platform entry is not an object"))?;
        let url = entry
            .get("url")
            .and_then(JsonValue::as_str)
            .ok_or(UpdateError::Malformed("platform entry missing `url`"))?;
        if !url.starts_with("https://") {
            return Err(UpdateError::Malformed("platform `url` must be https"));
        }
        let digest = entry
            .get("sha256")
            .and_then(JsonValue::as_str)
            .ok_or(UpdateError::Malformed("platform entry missing `sha256`"))?;
        if !is_sha256_hex(digest) {
            return Err(UpdateError::Malformed(
                "platform `sha256` must be 64 hex chars",
            ));
        }
        let size = match entry.get("size") {
            None => None,
            Some(v) => Some(v.as_i64().filter(|n| *n > 0).ok_or(UpdateError::Malformed(
                "platform `size` must be a positive integer",
            ))? as u64),
        };
        platforms.insert(
            platform.clone(),
            UpdateAsset {
                url: url.to_string(),
                sha256: digest.to_ascii_lowercase(),
                size,
            },
        );
    }
    Ok(UpdateManifest {
        version: version.to_string(),
        pub_date,
        platforms,
    })
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Checks the configured endpoints in order (MinIO mirror first, GitHub fallback next)
/// and returns the first successfully parsed manifest that speaks about `platform`.
pub fn check_for_update(
    http: &dyn UpdateHttp,
    current_version: &str,
    platform: &str,
    endpoints: &[&str],
) -> Result<UpdateReceipt, UpdateError> {
    let mut failures: Vec<String> = Vec::new();
    for endpoint in endpoints {
        if !endpoint.starts_with("https://") {
            failures.push(format!("{endpoint}: non-https endpoint rejected"));
            continue;
        }
        let text = match http.get_text(endpoint) {
            Ok(t) => t,
            Err(e) => {
                failures.push(format!("{endpoint}: {e}"));
                continue;
            }
        };
        let manifest = match parse_manifest(&text) {
            Ok(m) => m,
            Err(e) => {
                failures.push(format!("{endpoint}: {e}"));
                continue;
            }
        };
        let asset = match manifest.platforms.get(platform) {
            Some(a) => a,
            None => {
                failures.push(format!("{endpoint}: platform `{platform}` missing"));
                continue;
            }
        };
        return Ok(match compare_versions(&manifest.version, current_version) {
            Ordering::Greater => UpdateReceipt::Available {
                current: current_version.to_string(),
                version: manifest.version,
                url: asset.url.clone(),
                sha256: asset.sha256.clone(),
                size: asset.size,
                source: endpoint.to_string(),
            },
            _ => UpdateReceipt::UpToDate {
                current: current_version.to_string(),
                latest: manifest.version,
                source: endpoint.to_string(),
            },
        });
    }
    Err(UpdateError::NoEndpoint(failures.join("; ")))
}

/// Verifies a downloaded artifact against the manifest digest (constant-string compare).
pub fn verify_artifact_sha256(bytes: &[u8], expected_hex: &str) -> bool {
    let actual = hex_encode(&sha256(bytes));
    let expected = expected_hex.trim().to_ascii_lowercase();
    is_sha256_hex(&expected) && ct_eq(actual.as_bytes(), expected.as_bytes())
}

/// Platform key of the running build; any target without a published asset maps to a
/// key no manifest declares, so unsupported builds fail closed instead of installing the
/// Windows package by mistake.
pub fn current_update_platform() -> &'static str {
    if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        PLATFORM_WINDOWS_X86_64
    } else {
        "unsupported"
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct MockHttp {
        responses: HashMap<String, Result<String, UpdateError>>,
        calls: std::sync::Mutex<Vec<String>>,
    }

    impl MockHttp {
        fn new(entries: &[(&str, Result<&str, &str>)]) -> Self {
            let mut responses = HashMap::new();
            for (url, result) in entries {
                responses.insert(
                    (*url).to_string(),
                    result
                        .as_ref()
                        .map(|s| (*s).to_string())
                        .map_err(|e| UpdateError::Transport((*e).to_string())),
                );
            }
            Self {
                responses,
                calls: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    impl UpdateHttp for MockHttp {
        fn get_text(&self, url: &str) -> Result<String, UpdateError> {
            if let Ok(mut guard) = self.calls.lock() {
                guard.push(url.to_string());
            }
            self.responses
                .get(url)
                .cloned()
                .unwrap_or_else(|| Err(UpdateError::Transport("no router entry".into())))
        }
    }

    fn manifest_json(version: &str) -> String {
        let digest = "a".repeat(64);
        format!(
            "{{\"version\":\"{version}\",\"pub_date\":\"2026-12-29T00:00:00Z\",\"platforms\":{{\"{PLATFORM_WINDOWS_X86_64}\":{{\"url\":\"https://s3.ponyjob.top/pony-vesper/pony-vesper_{version}_x64.zip\",\"sha256\":\"{digest}\",\"size\":42}}}}}}"
        )
    }

    #[test]
    fn parse_version_rejects_prerelease_and_garbage() {
        assert_eq!(parse_version("0.13.1"), Some((0, 13, 1)));
        assert_eq!(parse_version("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_version("1.2.3-rc1"), None);
        assert_eq!(parse_version("1.2"), None);
        assert_eq!(parse_version("1.2.3.4"), None);
        assert_eq!(parse_version("+1.2.3"), None);
    }

    #[test]
    fn semver_compare_orders_all_digits_numerically() {
        assert_eq!(compare_versions("0.10.0", "0.9.0"), Ordering::Greater);
        assert_eq!(compare_versions("0.9.0", "0.10.0"), Ordering::Less);
        assert_eq!(compare_versions("1.0.0", "1.0.0"), Ordering::Equal);
        assert_eq!(compare_versions("garbage", "1.0.0"), Ordering::Equal);
    }

    #[test]
    fn manifest_parses_and_rejects_broken_shapes() {
        let ok = parse_manifest(&manifest_json("0.2.0")).unwrap();
        assert_eq!(ok.version, "0.2.0");
        let asset = ok.platforms.get(PLATFORM_WINDOWS_X86_64).unwrap();
        assert_eq!(asset.size, Some(42));
        assert!(asset.url.starts_with("https://"));

        assert!(parse_manifest("not json").is_err());
        assert!(parse_manifest("{\"version\":\"1.0\"}").is_err());
        assert!(parse_manifest("{\"version\":\"1.0.0\",\"platforms\":{}}").is_err());
        let http_url = manifest_json("0.2.0").replace("https://", "http://");
        assert!(parse_manifest(&http_url).is_err());
        let bad_digest = manifest_json("0.2.0").replace("aaaaaaaa", "zzzzzzzz");
        assert!(parse_manifest(&bad_digest).is_err());
    }

    #[test]
    fn mirror_is_queried_first_and_fallback_only_after_failure() {
        let mirror_fail = MockHttp::new(&[
            (UPDATE_ENDPOINT_MIRROR, Err("timeout")),
            (UPDATE_ENDPOINT_GITHUB, Ok(&manifest_json("0.2.0"))),
        ]);
        let receipt = check_for_update(
            &mirror_fail,
            "0.1.0",
            PLATFORM_WINDOWS_X86_64,
            &UPDATE_ENDPOINTS,
        )
        .unwrap();
        match receipt {
            UpdateReceipt::Available {
                version, source, ..
            } => {
                assert_eq!(version, "0.2.0");
                assert_eq!(source, UPDATE_ENDPOINT_GITHUB);
            }
            other => panic!("expected Available, got {other:?}"),
        }
        assert_eq!(
            mirror_fail.calls.lock().unwrap().as_slice(),
            &[
                UPDATE_ENDPOINT_MIRROR.to_string(),
                UPDATE_ENDPOINT_GITHUB.to_string()
            ]
        );

        let mirror_ok = MockHttp::new(&[
            (UPDATE_ENDPOINT_MIRROR, Ok(&manifest_json("0.2.0"))),
            (UPDATE_ENDPOINT_GITHUB, Ok(&manifest_json("0.2.0"))),
        ]);
        let receipt = check_for_update(
            &mirror_ok,
            "0.1.0",
            PLATFORM_WINDOWS_X86_64,
            &UPDATE_ENDPOINTS,
        )
        .unwrap();
        match receipt {
            UpdateReceipt::Available { source, .. } => {
                assert_eq!(source, UPDATE_ENDPOINT_MIRROR)
            }
            other => panic!("expected Available, got {other:?}"),
        }
        assert_eq!(mirror_ok.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn up_to_date_and_unsupported_and_total_failure_behave_fail_closed() {
        let same = MockHttp::new(&[(UPDATE_ENDPOINT_MIRROR, Ok(&manifest_json("0.1.0")))]);
        let receipt =
            check_for_update(&same, "0.1.0", PLATFORM_WINDOWS_X86_64, &UPDATE_ENDPOINTS).unwrap();
        assert!(matches!(receipt, UpdateReceipt::UpToDate { .. }));

        let down = MockHttp::new(&[(UPDATE_ENDPOINT_MIRROR, Ok(&manifest_json("0.1.0")))]);
        let receipt =
            check_for_update(&down, "0.2.0", PLATFORM_WINDOWS_X86_64, &UPDATE_ENDPOINTS).unwrap();
        assert!(matches!(receipt, UpdateReceipt::UpToDate { .. }));

        let wrong_platform =
            MockHttp::new(&[(UPDATE_ENDPOINT_MIRROR, Ok(&manifest_json("0.3.0")))]);
        let err = check_for_update(&wrong_platform, "0.1.0", "linux-x86_64", &UPDATE_ENDPOINTS)
            .unwrap_err();
        assert!(matches!(err, UpdateError::NoEndpoint(_)));

        let dead = MockHttp::new(&[]);
        let err = check_for_update(&dead, "0.1.0", PLATFORM_WINDOWS_X86_64, &UPDATE_ENDPOINTS)
            .unwrap_err();
        assert!(matches!(err, UpdateError::NoEndpoint(_)));

        let plaintext = MockHttp::new(&[(
            "http://insecure.example/latest.json",
            Ok(&manifest_json("0.3.0")),
        )]);
        let err = check_for_update(
            &plaintext,
            "0.1.0",
            PLATFORM_WINDOWS_X86_64,
            &["http://insecure.example/latest.json"],
        )
        .unwrap_err();
        assert!(matches!(err, UpdateError::NoEndpoint(_)));
    }

    #[test]
    fn artifact_digest_must_match_manifest() {
        let bytes = b"pony-vesper-artifact";
        let expected = hex_encode(&sha256(bytes));
        assert!(verify_artifact_sha256(bytes, &expected));
        assert!(verify_artifact_sha256(bytes, &expected.to_uppercase()));
        assert!(!verify_artifact_sha256(b"tampered", &expected));
        assert!(!verify_artifact_sha256(bytes, "not-a-digest"));
    }
}
