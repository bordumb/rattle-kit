//! Automated TCB & Axiom Auditor for Rattle/AnTT (Spec 1).
//!
//! See `docs/specs/spec-1-tcb-axiom-auditor.md` for normative CLI, exit codes,
//! policy gates, and `rattle-tcb-report/v1` schema definitions.

pub mod antt;
pub mod bazel;
pub mod elf;
pub mod evaluate;
pub mod hazards;
pub mod io;
pub mod json;
pub mod policy;
pub mod render;
pub mod sha256;
pub mod toml;
pub mod types;

pub use types::{ExitCode, SCHEMA_VERSION};
