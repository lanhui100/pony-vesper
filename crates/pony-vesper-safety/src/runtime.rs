//! Zero-dependency runtime integration primitives for embeddable library crates:
//! - `DiagnosticsSink`: structured diagnostic sink replacing direct `stderr` writes in libs.
//! - `ShutdownToken`: cooperative external cancellation token for graceful shutdown.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Diagnostic severity level emitted by library crates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagLevel {
    Warn,
    Error,
}

/// Host-injectable diagnostic sink so library crates never write directly to `stdout`/`stderr`.
pub trait DiagnosticsSink: Send + Sync {
    /// Emit a structured diagnostic event.
    ///
    /// Implementations MUST NOT panic, as this method may be invoked from `Drop` guards.
    fn emit(&self, level: DiagLevel, target: &'static str, message: &str);
}

/// Default silent diagnostic sink (safe for embedded/headless Super App integration).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopDiagnosticsSink;

impl DiagnosticsSink for NoopDiagnosticsSink {
    fn emit(&self, _level: DiagLevel, _target: &'static str, _message: &str) {}
}

/// Cooperative external shutdown signal passed by host applications to long-running services.
#[derive(Debug, Clone, Default)]
pub struct ShutdownToken {
    cancelled: Arc<AtomicBool>,
}

impl ShutdownToken {
    pub fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Trigger graceful shutdown for all holders of this token.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    /// Returns `true` once `cancel()` has been invoked.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}
