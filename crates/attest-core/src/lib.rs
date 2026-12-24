//! Pure, deterministic acceptance evaluation kernel.
//!
//! This crate intentionally performs zero I/O, zero process spawning, zero
//! network calls, zero async execution, zero model calls, and zero wall-clock
//! reads. All decisions are pure functions of the supplied contract, evidence
//! store, workspace snapshot, and review records.

mod eval;
mod model;
mod workspace;

pub use eval::evaluate;
pub use model::*;
pub use workspace::{validate_forbidden_pattern, MAX_ALLOWED_PATHS, MAX_FORBIDDEN_PATTERNS};
