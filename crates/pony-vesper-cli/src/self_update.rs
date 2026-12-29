//! `--check-update` implementation: HTTPS fetch of `latest.json` (MinIO mirror first,
//! GitHub Releases fallback) via `ureq` + `rustls`. Feature `self-update` only.

use std::io::Read;

use pony_vesper_core::{
    check_for_update, current_update_platform, JsonValue, UpdateError, UpdateHttp, UpdateReceipt,
    UPDATE_ENDPOINTS,
};

const FETCH_TIMEOUT_SECS: u64 = 15;
const MAX_BODY_BYTES: usize = 64 * 1024;

pub struct UreqHttp;

impl UpdateHttp for UreqHttp {
    fn get_text(&self, url: &str) -> Result<String, UpdateError> {
        if !url.starts_with("https://") {
            return Err(UpdateError::Transport(format!(
                "refusing non-https update endpoint: {url}"
            )));
        }
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(std::time::Duration::from_secs(FETCH_TIMEOUT_SECS))
            .timeout_read(std::time::Duration::from_secs(FETCH_TIMEOUT_SECS))
            .build();
        let response = agent
            .get(url)
            .set("Accept", "application/json")
            .call()
            .map_err(|e| UpdateError::Transport(e.to_string()))?;
        let mut body = Vec::new();
        let mut reader = std::io::Read::take(response.into_reader(), MAX_BODY_BYTES as u64 + 1);
        reader
            .read_to_end(&mut body)
            .map_err(|e| UpdateError::Transport(e.to_string()))?;
        if body.len() > MAX_BODY_BYTES {
            return Err(UpdateError::Malformed("manifest exceeds 64 KiB"));
        }
        String::from_utf8(body).map_err(|_| UpdateError::Malformed("manifest is not UTF-8"))
    }
}

/// Renders the check result as one compact JSON line (stable for scripts).
pub fn receipt_to_json(receipt: &UpdateReceipt) -> String {
    let mut obj = std::collections::BTreeMap::new();
    let mut put = |k: &str, v: JsonValue| {
        obj.insert(k.to_string(), v);
    };
    match receipt {
        UpdateReceipt::Available {
            current,
            version,
            url,
            sha256,
            size,
            source,
        } => {
            put("status", JsonValue::String("available".into()));
            put("current", JsonValue::String(current.clone()));
            put("version", JsonValue::String(version.clone()));
            put("url", JsonValue::String(url.clone()));
            put("sha256", JsonValue::String(sha256.clone()));
            if let Some(size) = size {
                put("size", JsonValue::Int(*size as i64));
            }
            put("source", JsonValue::String(source.clone()));
        }
        UpdateReceipt::UpToDate {
            current,
            latest,
            source,
        } => {
            put("status", JsonValue::String("up-to-date".into()));
            put("current", JsonValue::String(current.clone()));
            put("latest", JsonValue::String(latest.clone()));
            put("source", JsonValue::String(source.clone()));
        }
    }
    JsonValue::Object(obj).to_json_line()
}

/// Runs the update check against the default endpoint order (mirror → GitHub).
pub fn check_now(current_version: &str) -> Result<UpdateReceipt, UpdateError> {
    check_for_update(
        &UreqHttp,
        current_version,
        current_update_platform(),
        &UPDATE_ENDPOINTS,
    )
}
