//! Automated TCB & Axiom Auditor for Rattle/AnTT (Spec 1).
//!
//! See `docs/specs/spec-1-tcb-axiom-auditor.md` for normative CLI, exit codes,
//! policy gates, and `rattle-tcb-report/v1` schema definitions.

pub const SCHEMA_VERSION: &str = "rattle-tcb-report/v1";

/// Normative exit codes per Spec 1 §3.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitCode {
    Pass = 0,
    InputOrUsageError = 2,
    UpstreamToolLimitOrFail = 3,
    PolicyFailProofOrCache = 10,
    PolicyFailNewAxiom = 11,
    PolicyFailBoundaryChange = 12,
    PolicyFailStaticHazard = 13,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_spec_1() {
        assert_eq!(ExitCode::Pass as i32, 0);
        assert_eq!(ExitCode::InputOrUsageError as i32, 2);
        assert_eq!(ExitCode::UpstreamToolLimitOrFail as i32, 3);
        assert_eq!(ExitCode::PolicyFailProofOrCache as i32, 10);
        assert_eq!(ExitCode::PolicyFailNewAxiom as i32, 11);
        assert_eq!(ExitCode::PolicyFailBoundaryChange as i32, 12);
        assert_eq!(ExitCode::PolicyFailStaticHazard as i32, 13);
    }
}
