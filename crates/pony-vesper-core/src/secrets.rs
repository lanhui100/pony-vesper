//! SecretStore abstraction for API keys (Env + 0600 File fallback + optional OS Keyring).
//!
//! Security invariants:
//! - Every secret is returned wrapped in `Redacted<String>` (zero Debug/Display leakage).
//! - Key identifiers are strictly validated (`[a-zA-Z0-9_-]{1,64}`) to prevent path traversal.
//! - Local file fallback rejects symlinks via `symlink_metadata`, enforces Unix `0o600` on
//!   file creation (`create_new(true)` / `O_CREAT|O_EXCL`), `0o700` on directory, atomic
//!   `.tmp.<pid>.<seq>` + `sync_all` + `rename`, and cleans up temp files on any error.

use pony_vesper_safety::{generate_random_bytes_32, hex_encode, Redacted};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::llm::LlmProviderKind;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretError {
    InvalidKeyName,
    ReadOnlyStore,
    Io(String),
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKeyName => write!(f, "invalid secret key identifier"),
            Self::ReadOnlyStore => write!(f, "secret store is read-only"),
            Self::Io(m) => write!(f, "secret store I/O error: {m}"),
        }
    }
}

impl std::error::Error for SecretError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretKeyId {
    LlmApiKey(LlmProviderKind),
    Custom(String),
}

impl SecretKeyId {
    pub fn canonical_name(&self) -> Result<String, SecretError> {
        let name = match self {
            Self::LlmApiKey(LlmProviderKind::OpenRouter) => "openrouter_api_key".to_string(),
            Self::LlmApiKey(LlmProviderKind::Anthropic) => "anthropic_api_key".to_string(),
            Self::LlmApiKey(LlmProviderKind::OpenAi) => "openai_api_key".to_string(),
            Self::LlmApiKey(LlmProviderKind::CustomOpenAiCompatible) => {
                "custom_llm_api_key".to_string()
            }
            Self::Custom(s) => s.clone(),
        };
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(SecretError::InvalidKeyName);
        }
        Ok(name)
    }

    pub fn env_var_name(&self) -> Result<String, SecretError> {
        let base = self.canonical_name()?;
        Ok(format!("PONY_VESPER_{}", base.to_ascii_uppercase()))
    }
}

pub trait SecretStore: Send + Sync {
    fn get(&self, id: &SecretKeyId) -> Result<Option<Redacted<String>>, SecretError>;
    fn set(&self, id: &SecretKeyId, value: &Redacted<String>) -> Result<(), SecretError>;
    fn delete(&self, id: &SecretKeyId) -> Result<(), SecretError>;
}

/// Pure in-memory secret store populated explicitly by the host/CLI config
/// (zero `std::env` reads inside library crates).
#[derive(Debug, Default)]
pub struct MemorySecretStore {
    entries: std::sync::RwLock<std::collections::BTreeMap<String, Redacted<String>>>,
}

impl MemorySecretStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for MemorySecretStore {
    fn get(&self, id: &SecretKeyId) -> Result<Option<Redacted<String>>, SecretError> {
        let name = id.canonical_name()?;
        let guard = self
            .entries
            .read()
            .map_err(|_| SecretError::Io("secret store lock poisoned".into()))?;
        Ok(guard.get(&name).and_then(|v| {
            let trimmed = v.expose().trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(Redacted::new(trimmed.to_string()))
            }
        }))
    }

    fn set(&self, id: &SecretKeyId, value: &Redacted<String>) -> Result<(), SecretError> {
        let name = id.canonical_name()?;
        let mut guard = self
            .entries
            .write()
            .map_err(|_| SecretError::Io("secret store lock poisoned".into()))?;
        let trimmed = value.expose().trim();
        if trimmed.is_empty() {
            guard.remove(&name);
        } else {
            guard.insert(name, Redacted::new(trimmed.to_string()));
        }
        Ok(())
    }

    fn delete(&self, id: &SecretKeyId) -> Result<(), SecretError> {
        let name = id.canonical_name()?;
        let mut guard = self
            .entries
            .write()
            .map_err(|_| SecretError::Io("secret store lock poisoned".into()))?;
        guard.remove(&name);
        Ok(())
    }
}

/// Hardened local file secret store (`0o700` dir, `0o600` file, symlink rejection, atomic rename)
/// used when OS Keyring is unavailable in headless/CI environments.
#[derive(Debug, Clone)]
pub struct FileSecretStore {
    root_dir: PathBuf,
}

impl FileSecretStore {
    pub fn new(root_dir: PathBuf) -> Self {
        Self { root_dir }
    }

    fn secret_path(&self, id: &SecretKeyId) -> Result<PathBuf, SecretError> {
        let name = id.canonical_name()?;
        Ok(self.root_dir.join(format!("{name}.secret")))
    }
}

fn reject_if_symlink(path: &Path) -> Result<(), SecretError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(SecretError::Io(
            "refusing to operate on symlink in secret store".into(),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SecretError::Io(e.to_string())),
    }
}

impl SecretStore for FileSecretStore {
    fn get(&self, id: &SecretKeyId) -> Result<Option<Redacted<String>>, SecretError> {
        use std::io::Read;

        const MAX_SECRET_BYTES: usize = 64 * 1024;
        reject_if_symlink(&self.root_dir)?;
        let path = self.secret_path(id)?;
        let pre_meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(SecretError::Io(e.to_string())),
        };
        if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
            return Err(SecretError::Io(
                "refusing to operate on symlink or non-regular file in secret store".into(),
            ));
        }

        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
        ))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            const O_NOFOLLOW: i32 = 0o400_000;
            const O_NONBLOCK: i32 = 0o4_000;
            opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);
        }
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            const O_NOFOLLOW: i32 = 0o100_000;
            const O_NONBLOCK: i32 = 0o4_000;
            opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            const O_NOFOLLOW: i32 = 0x0100;
            const O_NONBLOCK: i32 = 0x0004;
            opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }

        let file = match opts.open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(SecretError::Io(e.to_string())),
        };
        let fd_meta = file
            .metadata()
            .map_err(|e| SecretError::Io(e.to_string()))?;
        if fd_meta.file_type().is_symlink() || !fd_meta.file_type().is_file() {
            return Err(SecretError::Io(
                "opened secret descriptor is not a regular file".into(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (fd_meta.dev(), fd_meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
                return Err(SecretError::Io("secret file changed during open".into()));
            }
        }

        let mut buf = Vec::new();
        let cap = (MAX_SECRET_BYTES as u64).saturating_add(1);
        Read::take(file, cap)
            .read_to_end(&mut buf)
            .map_err(|e| SecretError::Io(e.to_string()))?;
        if buf.len() > MAX_SECRET_BYTES {
            return Err(SecretError::Io("secret file exceeds size limit".into()));
        }
        let raw = String::from_utf8(buf)
            .map_err(|_| SecretError::Io("secret file is not valid UTF-8".into()))?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            Ok(None)
        } else {
            Ok(Some(Redacted::new(trimmed.to_string())))
        }
    }

    fn set(&self, id: &SecretKeyId, value: &Redacted<String>) -> Result<(), SecretError> {
        reject_if_symlink(&self.root_dir)?;
        fs::create_dir_all(&self.root_dir).map_err(|e| SecretError::Io(e.to_string()))?;
        reject_if_symlink(&self.root_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.root_dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| SecretError::Io(e.to_string()))?;
        }

        let target = self.secret_path(id)?;
        reject_if_symlink(&target)?;
        let name = id.canonical_name()?;
        let tmp = self.root_dir.join(format!(
            "{name}.secret.tmp.{}.{}",
            std::process::id(),
            hex_encode(&generate_random_bytes_32()[..8])
        ));

        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp)
            .map_err(|e| SecretError::Io(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
                drop(file);
                let _ = fs::remove_file(&tmp);
                return Err(SecretError::Io(e.to_string()));
            }
        }
        if let Err(e) = file
            .write_all(value.expose().as_bytes())
            .and_then(|()| file.sync_all())
        {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(SecretError::Io(e.to_string()));
        }
        drop(file);

        if let Err(e) = fs::rename(&tmp, &target) {
            let _ = fs::remove_file(&tmp);
            return Err(SecretError::Io(e.to_string()));
        }
        Ok(())
    }

    fn delete(&self, id: &SecretKeyId) -> Result<(), SecretError> {
        reject_if_symlink(&self.root_dir)?;
        let path = self.secret_path(id)?;
        reject_if_symlink(&path)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(SecretError::Io(e.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_key_rejects_path_traversal_and_persists_with_0600() {
        let bad = SecretKeyId::Custom("../etc/passwd".into());
        assert_eq!(bad.canonical_name(), Err(SecretError::InvalidKeyName));

        let dir = std::env::temp_dir().join(format!("pony_vesper_sec_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = FileSecretStore::new(dir.clone());
        let key = SecretKeyId::LlmApiKey(LlmProviderKind::OpenRouter);

        assert!(store
            .set(&key, &Redacted::new("sk-or-secret-xyz".into()))
            .is_ok());
        let loaded = match store.get(&key) {
            Ok(Some(v)) => v,
            other => panic!("expected stored secret, got {other:?}"),
        };
        assert_eq!(loaded.expose(), "sk-or-secret-xyz");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = dir.join("openrouter_api_key.secret");
            let meta = match fs::metadata(&p) {
                Ok(m) => m,
                Err(e) => panic!("metadata err: {e}"),
            };
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        assert!(store.delete(&key).is_ok());
        assert!(matches!(store.get(&key), Ok(None)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn file_secret_store_rejects_symlinks() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("pony_vesper_sec_sym_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert!(fs::create_dir_all(&dir).is_ok());
        let target_file = dir.join("decoy.txt");
        assert!(fs::write(&target_file, "decoy-secret").is_ok());
        let link_path = dir.join("openai_api_key.secret");
        assert!(symlink(&target_file, &link_path).is_ok());

        let store = FileSecretStore::new(dir.clone());
        let key = SecretKeyId::LlmApiKey(LlmProviderKind::OpenAi);
        assert!(matches!(store.get(&key), Err(SecretError::Io(m)) if m.contains("symlink")));
        assert!(matches!(
            store.set(&key, &Redacted::new("sk-123".into())),
            Err(SecretError::Io(m)) if m.contains("symlink")
        ));
        assert!(matches!(store.delete(&key), Err(SecretError::Io(m)) if m.contains("symlink")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn memory_secret_store_trims_whitespace_treats_empty_as_none_and_redacts_debug() {
        let store = MemorySecretStore::new();
        let key = SecretKeyId::LlmApiKey(LlmProviderKind::OpenRouter);
        assert!(store
            .set(&key, &Redacted::new("  sk-or-test-123  \n".into()))
            .is_ok());

        let loaded = store.get(&key);
        match loaded {
            Ok(Some(v)) => assert_eq!(v.expose(), "sk-or-test-123"),
            other => panic!("expected trimmed secret, got {other:?}"),
        }

        let dbg = format!("{store:?}");
        assert!(
            !dbg.contains("sk-or-test-123"),
            "Debug output must redact secrets"
        );

        // Whitespace-only write behaves identically to FileSecretStore (None).
        assert!(store.set(&key, &Redacted::new("   \t\n".into())).is_ok());
        assert_eq!(
            store
                .get(&key)
                .ok()
                .flatten()
                .map(|v| v.expose().to_string()),
            None
        );

        assert!(matches!(
            store.get(&SecretKeyId::Custom("../bad".into())),
            Err(SecretError::InvalidKeyName)
        ));
    }
}
