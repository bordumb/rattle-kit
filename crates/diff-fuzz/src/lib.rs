//! Differential Semantics & Boundary Fuzzer: Model vs. Reality (Spec 3).
//!
//! See `docs/specs/spec-3-differential-fuzzer.md` for normative oracle rules,
//! triage decision tree, and `rattle-diff-repro/v1` schema definitions.

pub const REPRO_SCHEMA_VERSION: &str = "rattle-diff-repro/v1";

/// Normative triage classifications per Spec 3 §3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriageClass {
    TrueModelDivergence,
    CompilerOrAbiDivergence,
    RunnerChoiceOrLimitation,
    AssumptionViolationOrKernelDrift,
    HarnessNoise,
}

/// Normative exit codes per Spec 3 §3.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitCode {
    Clean = 0,
    InputOrEnvError = 2,
    InfraFailure = 3,
    TrueModelDivergence = 10,
    CompilerOrAbiDivergence = 11,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_spec_3() {
        assert_eq!(ExitCode::Clean as i32, 0);
        assert_eq!(ExitCode::TrueModelDivergence as i32, 10);
        assert_eq!(ExitCode::CompilerOrAbiDivergence as i32, 11);
    }
}
