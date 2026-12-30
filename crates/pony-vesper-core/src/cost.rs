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
/// Retention window for per-provider historical cost ledger.
pub const LEDGER_RETENTION_DAYS: u64 = 90;
/// Hard cap on persisted `(utc_day, provider)` rows.
pub const MAX_HISTORY_ENTRIES: usize = 1024;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DailyProviderCost {
    pub utc_day: u64,
    pub provider: String,
    pub spent_micros: u64,
    pub request_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderCostSummary {
    pub provider: String,
    pub spent_micros: u64,
    pub request_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CostHistorySummary {
    pub retention_days: u64,
    pub total_spent_micros: u64,
    pub by_provider: Vec<ProviderCostSummary>,
    pub daily_entries: Vec<DailyProviderCost>,
}

fn sanitize_provider_label(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(32)
        .collect();
    if cleaned.is_empty() {
        "default".to_string()
    } else {
        cleaned
    }
}

fn prune_history(history: &mut Vec<DailyProviderCost>, current_day: u64) {
    let min_day = current_day.saturating_sub(LEDGER_RETENTION_DAYS.saturating_sub(1));
    history.retain(|e| e.utc_day >= min_day && e.utc_day <= current_day);
    if history.len() > MAX_HISTORY_ENTRIES {
        history.sort_by_key(|e| e.utc_day);
        let drop_n = history.len().saturating_sub(MAX_HISTORY_ENTRIES);
        history.drain(0..drop_n);
    }
}

fn record_provider_spend(
    history: &mut Vec<DailyProviderCost>,
    utc_day: u64,
    provider: &str,
    charge_micros: u64,
    current_day: u64,
) {
    let safe_provider = sanitize_provider_label(provider);
    if let Some(existing) = history
        .iter_mut()
        .find(|e| e.utc_day == utc_day && e.provider == safe_provider)
    {
        existing.spent_micros = existing.spent_micros.saturating_add(charge_micros);
        existing.request_count = existing.request_count.saturating_add(1);
    } else {
        history.push(DailyProviderCost {
            utc_day,
            provider: safe_provider,
            spent_micros: charge_micros,
            request_count: 1,
        });
    }
    prune_history(history, current_day.max(utc_day));
}

struct LedgerState {
    utc_day: u64,
    spent_micros: u64,
    reserved_micros: u64,
    history: Vec<DailyProviderCost>,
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
                    let day = st.utc_day;
                    record_provider_spend(
                        &mut st.history,
                        day,
                        "default",
                        self.reserved_micros,
                        day,
                    );
                    Some((st.utc_day, st.spent_micros, st.history.clone()))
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

            if let (Some((utc_day, spent_micros, history)), Some(ref path)) =
                (to_persist, &self.persist_path)
            {
                let _io_guard = self.persist_lock.lock();
                if let Err(err) = save_ledger_atomic(path, utc_day, spent_micros, &history) {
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
            history: Vec::new(),
        };

        if let Some(ref path) = persist_path {
            if path.exists() {
                let (loaded_day, loaded_spent, mut loaded_history) = load_ledger(path)?;
                if loaded_day == current_day {
                    initial.spent_micros = loaded_spent;
                }
                prune_history(&mut loaded_history, current_day);
                initial.history = loaded_history;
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
        reservation: CostReservation,
        actual_micros: Option<u64>,
    ) -> Result<CostSnapshot, CostError> {
        self.reconcile_for_provider(reservation, "default", actual_micros)
    }

    /// Settle a reservation and attribute actual spend to `provider_label` in the
    /// 90-day per-provider cost ledger.
    pub fn reconcile_for_provider(
        &self,
        mut reservation: CostReservation,
        provider_label: &str,
        actual_micros: Option<u64>,
    ) -> Result<CostSnapshot, CostError> {
        reservation.settled = true;
        let (snap, history_snapshot) = {
            let mut st = self.state.lock().map_err(|_| CostError::LockPoisoned)?;
            let charge = actual_micros.unwrap_or(reservation.reserved_micros);
            let cur_day = st.utc_day;

            if cur_day == reservation.utc_day {
                st.reserved_micros = st
                    .reserved_micros
                    .saturating_sub(reservation.reserved_micros);
                st.spent_micros = st.spent_micros.saturating_add(charge);
            }
            record_provider_spend(
                &mut st.history,
                reservation.utc_day,
                provider_label,
                charge,
                cur_day,
            );

            (
                CostSnapshot {
                    utc_day: st.utc_day,
                    daily_limit_micros: self.daily_limit_micros(),
                    spent_micros: st.spent_micros,
                    reserved_micros: st.reserved_micros,
                },
                st.history.clone(),
            )
        };

        if let Some(ref path) = self.persist_path {
            let _io_guard = self
                .persist_lock
                .lock()
                .map_err(|_| CostError::LockPoisoned)?;
            save_ledger_atomic(path, snap.utc_day, snap.spent_micros, &history_snapshot)?;
        }

        Ok(snap)
    }

    /// Returns the pruned 90-day cost ledger and per-provider totals sorted by spend descending.
    pub fn history_summary(&self, now_utc_secs: u64) -> Result<CostHistorySummary, CostError> {
        let current_day = now_utc_secs / SECONDS_PER_DAY;
        let mut st = self.state.lock().map_err(|_| CostError::LockPoisoned)?;
        prune_history(&mut st.history, current_day);

        let mut by_provider_map: std::collections::BTreeMap<String, (u64, u64)> =
            std::collections::BTreeMap::new();
        let mut total_spent_micros = 0u64;
        for row in &st.history {
            total_spent_micros = total_spent_micros.saturating_add(row.spent_micros);
            let agg = by_provider_map
                .entry(row.provider.clone())
                .or_insert((0, 0));
            agg.0 = agg.0.saturating_add(row.spent_micros);
            agg.1 = agg.1.saturating_add(row.request_count);
        }
        let mut by_provider: Vec<ProviderCostSummary> = by_provider_map
            .into_iter()
            .map(
                |(provider, (spent_micros, request_count))| ProviderCostSummary {
                    provider,
                    spent_micros,
                    request_count,
                },
            )
            .collect();
        by_provider.sort_by(|a, b| {
            b.spent_micros
                .cmp(&a.spent_micros)
                .then_with(|| a.provider.cmp(&b.provider))
        });

        Ok(CostHistorySummary {
            retention_days: LEDGER_RETENTION_DAYS,
            total_spent_micros,
            by_provider,
            daily_entries: st.history.clone(),
        })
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

fn load_ledger(path: &Path) -> Result<(u64, u64, Vec<DailyProviderCost>), CostError> {
    let text = fs::read_to_string(path).map_err(|e| CostError::PersistenceError(e.to_string()))?;
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let first = lines
        .next()
        .ok_or_else(|| CostError::PersistenceError("empty cost ledger".into()))?;
    let mut parts = first.split(':');
    let day = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| CostError::PersistenceError("malformed utc_day".into()))?;
    let spent = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| CostError::PersistenceError("malformed spent_micros".into()))?;

    let mut history = Vec::new();
    for line in lines.take(MAX_HISTORY_ENTRIES) {
        if let Some(rest) = line.strip_prefix("h:") {
            let mut hp = rest.split(':');
            if let (Some(h_day), Some(h_prov), Some(h_spent), Some(h_cnt)) = (
                hp.next().and_then(|s| s.parse::<u64>().ok()),
                hp.next(),
                hp.next().and_then(|s| s.parse::<u64>().ok()),
                hp.next().and_then(|s| s.parse::<u64>().ok()),
            ) {
                history.push(DailyProviderCost {
                    utc_day: h_day,
                    provider: sanitize_provider_label(h_prov),
                    spent_micros: h_spent,
                    request_count: h_cnt,
                });
            }
        }
    }
    Ok((day, spent, history))
}

fn save_ledger_atomic(
    path: &Path,
    utc_day: u64,
    spent_micros: u64,
    history: &[DailyProviderCost],
) -> Result<(), CostError> {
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

    let mut payload = format!("{utc_day}:{spent_micros}\n");
    for row in history.iter().take(MAX_HISTORY_ENTRIES) {
        let prov = sanitize_provider_label(&row.provider);
        payload.push_str(&format!(
            "h:{}:{}:{}:{}\n",
            row.utc_day, prov, row.spent_micros, row.request_count
        ));
    }
    if let Err(e) = file
        .write_all(payload.as_bytes())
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
