//! Differential Semantics & Boundary Fuzzer: Model vs. Reality (Spec 3).
//!
//! See `docs/specs/spec-3-differential-fuzzer.md` for normative oracle rules,
//! triage decision tree, and `rattle-diff-repro/v1` schema definitions.

pub mod campaign;
pub mod corpus;
pub mod json;
pub mod oracle;
pub mod repro;
pub mod sha256;
pub mod triage;
pub mod types;

pub use types::{ExitCode, TriageClass, REPRO_SCHEMA_VERSION};
