//! Atomic Reserve-then-Reconcile CostGuard with integer microdollar accounting,
//! checked arithmetic, RAII Drop leak-protection, UTC 00:00 rollover, and 0600 atomic persistence.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use pony_vesper_safety::{DiagLevel, DiagnosticsSink, NoopDiagnosticsSink};

pub const SECONDS_PER_DAY: u64 = 86_400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CostError {
    DailyBudgetExceeded {
        daily_limit_micros: u64,
        committed_plus_reserved_micros: u64,
        requested_micros: u64,
    },
    PersistenceError(String),
    LockPoisoned,
}

impl fmt::Display for CostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DailyBudgetExceeded {
                daily_limit_micros,
                committed_plus_reserved_micros,
                requested_micros,
            } => write!(
                f,
                "DAILY_BUDGET_EXCEEDED: limit={daily_limit_micros}us used+reserved={committed_plus_reserved_micros}us req={requested_micros}us"
            ),
            Self::PersistenceError(e) => write!(f, "cost ledger persistence error: {e}"),
            Self::LockPoisoned => write!(f, "cost guard lock poisoned"),
        }
    }
}

impl std::error::Error for CostError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CostSnapshot {
    pub utc_day: u64,
    pub daily_limit_micros: u64,
    pub spent_micros: u64,
    pub reserved_micros: u64,
}

struct LedgerState {
    utc_day: u64,
    spent_micros: u64,
    reserved_micros: u64,
}

/// Move-only RAII reservation token returned by `CostGuard::reserve`.
/// If dropped without explicit `reconcile` or `cancel`, conservatively settles
/// the full reserved amount so budget is never permanently leaked on early `?`/panic.
pub struct CostReservation {
    utc_day: u64,
    reserved_micros: u64,
    settled: bool,
    state: Arc<Mutex<LedgerState>>,
    persist_lock: Arc<Mutex<()>>,
    persist_path: Option<PathBuf>,
    diagnostics: Arc<dyn DiagnosticsSink>,
}

impl fmt::Debug for CostReservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CostReservation")
            .field("utc_day", &self.utc_day)
            .field("reserved_micros", &self.reserved_micros)
            .field("settled", &self.settled)
            .finish()
    }
}

impl CostReservation {
    pub fn reserved_micros(&self) -> u64 {
        self.reserved_micros
    }
}

impl Drop for CostReservation {
    fn drop(&mut self) {
        if !self.settled {
            self.settled = true;
            // Release the in-memory ledger lock BEFORE performing synchronous disk I/O.
            let to_persist = if let Ok(mut st) = self.state.lock() {
                if st.utc_day == self.utc_day {
                    st.reserved_micros = st.reserved_micros.saturating_sub(self.reserved_micros);
                    st.spent_micros = st.spent_micros.saturating_add(self.reserved_micros);
                    Some((st.utc_day, st.spent_micros))
                } else {
                    None
                }
            } else {
                self.diagnostics.emit(
                    DiagLevel::Error,
                    "pony-vesper-core",
                    "CostReservation drop failed: ledger lock poisoned",
                );
                None
            };

            if let (Some((utc_day, spent_micros)), Some(ref path)) =
                (to_persist, &self.persist_path)
            {
                let _io_guard = self.persist_lock.lock();
                if let Err(err) = save_ledger_atomic(path, utc_day, spent_micros) {
                    self.diagnostics.emit(
                        DiagLevel::Error,
                        "pony-vesper-core",
                        &format!("CostReservation drop persist failed: {err}"),
                    );
                }
            }
        }
    }
}

pub struct CostGuard {
    daily_limit_micros: AtomicU64,
    persist_path: Option<PathBuf>,
    state: Arc<Mutex<LedgerState>>,
    persist_lock: Arc<Mutex<()>>,
    diagnostics: Arc<dyn DiagnosticsSink>,
}

impl CostGuard {
    pub fn new(
        daily_limit_micros: u64,
        now_utc_secs: u64,
        persist_path: Option<PathBuf>,
    ) -> Result<Self, CostError> {
        let current_day = now_utc_secs / SECONDS_PER_DAY;
        let mut initial = LedgerState {
            utc_day: current_day,
            spent_micros: 0,
            reserved_micros: 0,
        };

        if let Some(ref path) = persist_path {
            if path.exists() {
                let loaded = load_ledger(path)?;
                if loaded.0 == current_day {
                    initial.spent_micros = loaded.1;
                }
            }
        }

        Ok(Self {
            daily_limit_micros: AtomicU64::new(daily_limit_micros),
            persist_path,
            state: Arc::new(Mutex::new(initial)),
            persist_lock: Arc::new(Mutex::new(())),
            diagnostics: Arc::new(NoopDiagnosticsSink),
        })
    }

    pub fn with_diagnostics(mut self, diagnostics: Arc<dyn DiagnosticsSink>) -> Self {
        self.diagnostics = diagnostics;
        self
    }

    pub fn daily_limit_micros(&self) -> u64 {
        self.daily_limit_micros.load(Ordering::SeqCst)
    }

    pub fn set_daily_limit_micros(&self, limit: u64) {
        self.daily_limit_micros.store(limit, Ordering::SeqCst);
    }

    /// Atomically reserve conservative upper-bound cost BEFORE dispatching an LLM request.
    /// Uses checked arithmetic to prevent overflow bypass.
    pub fn reserve(
        &self,
        estimated_max_micros: u64,
        now_utc_secs: u64,
    ) -> Result<CostReservation, CostError> {
        let current_day = now_utc_secs / SECONDS_PER_DAY;
        let limit = self.daily_limit_micros();
        let mut st = self.state.lock().map_err(|_| CostError::LockPoisoned)?;

        if st.utc_day != current_day {
            st.utc_day = current_day;
            st.spent_micros = 0;
            st.reserved_micros = 0;
        }

        let committed_plus_reserved = st.spent_micros.checked_add(st.reserved_micros).ok_or(
            CostError::DailyBudgetExceeded {
                daily_limit_micros: limit,
                committed_plus_reserved_micros: u64::MAX,
                requested_micros: estimated_max_micros,
            },
        )?;

        let projected = committed_plus_reserved
            .checked_add(estimated_max_micros)
            .ok_or(CostError::DailyBudgetExceeded {
                daily_limit_micros: limit,
                committed_plus_reserved_micros: committed_plus_reserved,
                requested_micros: estimated_max_micros,
            })?;

        if projected > limit {
            return Err(CostError::DailyBudgetExceeded {
                daily_limit_micros: limit,
                committed_plus_reserved_micros: committed_plus_reserved,
                requested_micros: estimated_max_micros,
            });
        }

        st.reserved_micros = st.reserved_micros.saturating_add(estimated_max_micros);
        Ok(CostReservation {
            utc_day: current_day,
            reserved_micros: estimated_max_micros,
            settled: false,
            state: self.state.clone(),
            persist_lock: self.persist_lock.clone(),
            persist_path: self.persist_path.clone(),
            diagnostics: self.diagnostics.clone(),
        })
    }

    /// Settle a reservation after completion. Safely ignores cross-day reservations
    /// without underflowing the new day's ledger, and performs disk fsync outside
    /// the in-memory ledger lock.
    pub fn reconcile(
        &self,
        mut reservation: CostReservation,
        actual_micros: Option<u64>,
    ) -> Result<CostSnapshot, CostError> {
        reservation.settled = true;
        let snap = {
            let mut st = self.state.lock().map_err(|_| CostError::LockPoisoned)?;
            let charge = actual_micros.unwrap_or(reservation.reserved_micros);

            if st.utc_day == reservation.utc_day {
                st.reserved_micros = st
                    .reserved_micros
                    .saturating_sub(reservation.reserved_micros);
                st.spent_micros = st.spent_micros.saturating_add(charge);
            }

            CostSnapshot {
                utc_day: st.utc_day,
                daily_limit_micros: self.daily_limit_micros(),
                spent_micros: st.spent_micros,
                reserved_micros: st.reserved_micros,
            }
        };

        if let Some(ref path) = self.persist_path {
            let _io_guard = self
                .persist_lock
                .lock()
                .map_err(|_| CostError::LockPoisoned)?;
            save_ledger_atomic(path, snap.utc_day, snap.spent_micros)?;
        }

        Ok(snap)
    }

    /// Cancel an unused reservation (when request failed before leaving the machine).
    pub fn cancel(&self, mut reservation: CostReservation) -> Result<(), CostError> {
        reservation.settled = true;
        let mut st = self.state.lock().map_err(|_| CostError::LockPoisoned)?;
        if st.utc_day == reservation.utc_day {
            st.reserved_micros = st
                .reserved_micros
                .saturating_sub(reservation.reserved_micros);
        }
        Ok(())
    }

    pub fn snapshot(&self, now_utc_secs: u64) -> Result<CostSnapshot, CostError> {
        let current_day = now_utc_secs / SECONDS_PER_DAY;
        let mut st = self.state.lock().map_err(|_| CostError::LockPoisoned)?;
        if st.utc_day != current_day {
            st.utc_day = current_day;
            st.spent_micros = 0;
            st.reserved_micros = 0;
        }
        Ok(CostSnapshot {
            utc_day: st.utc_day,
            daily_limit_micros: self.daily_limit_micros(),
            spent_micros: st.spent_micros,
            reserved_micros: st.reserved_micros,
        })
    }
}

fn load_ledger(path: &Path) -> Result<(u64, u64), CostError> {
    let text = fs::read_to_string(path).map_err(|e| CostError::PersistenceError(e.to_string()))?;
    let mut parts = text.trim().split(':');
    let day = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| CostError::PersistenceError("malformed utc_day".into()))?;
    let spent = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| CostError::PersistenceError("malformed spent_micros".into()))?;
    Ok((day, spent))
}

fn save_ledger_atomic(path: &Path, utc_day: u64, spent_micros: u64) -> Result<(), CostError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| CostError::PersistenceError(e.to_string()))?;
    }
    // Same directory as target ensures atomic rename on same mountpoint;
    // PID suffix prevents collisions between concurrent processes (e.g. desktop + --mcp).
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("cost_ledger");
    let tmp = path.with_file_name(format!("{file_name}.tmp.{pid}"));

    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| CostError::PersistenceError(e.to_string()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(CostError::PersistenceError(e.to_string()));
        }
    }

    if let Err(e) = file
        .write_all(format!("{utc_day}:{spent_micros}\n").as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(CostError::PersistenceError(e.to_string()));
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(CostError::PersistenceError(e.to_string()));
    }
    Ok(())
}
