//! Attested boundary gateway and independent Unified Verifier (Spec 4).
//!
//! See `docs/specs/spec-4-verified-core-demo.md` for canonical wire frames
//! (`PolicyRequestFrame` = 256B, `PolicyResponseFrame` = 64B),
//! `execution-receipt/v1`, and `rattle-unified-verdict/v1` schema definitions.

pub mod diff_harness;
pub mod ed25519;
pub mod envelope;
pub mod json;
pub mod mutations;
pub mod portability;
pub mod receipt;
pub mod runtime_stress;
pub mod sha256;
pub mod verifier;
pub mod wire;

pub const VERDICT_SCHEMA_VERSION: &str = "rattle-unified-verdict/v1";
pub const REQUEST_MAGIC: [u8; 4] = *b"RTP1";
pub const RESPONSE_MAGIC: [u8; 4] = *b"RTR1";
pub const FRAME_VERSION: u16 = 1;
pub const REQUEST_FRAME_BYTES: usize = 256;
pub const RESPONSE_FRAME_BYTES: usize = 64;
pub const MAX_DELEGATION_HOPS: usize = 8;

/// Normative exit codes for `policy-boundary` per Spec 4 §3.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayExitCode {
    Success = 0,
    InputError = 2,
    ElfDigestMismatch = 10,
    InvalidSignatureOrEnvelope = 11,
    ContainmentFailed = 12,
    CoreExecutionFailed = 13,
}

/// Normative exit codes for `rattle-verify-bundle` per Spec 4 §3.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifierExitCode {
    VerifiedAccept = 0,
    InputError = 2,
    RejectCodeOrProofLayer = 20,
    RejectAuthOrBindingLayer = 21,
    RejectContainmentOrExecutionLayer = 22,
    RejectMachineClaimDrift = 23,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_and_exit_constants_match_spec_4() {
        assert_eq!(REQUEST_FRAME_BYTES, 256);
        assert_eq!(RESPONSE_FRAME_BYTES, 64);
        assert_eq!(MAX_DELEGATION_HOPS, 8);
        assert_eq!(GatewayExitCode::ElfDigestMismatch as i32, 10);
        assert_eq!(GatewayExitCode::InvalidSignatureOrEnvelope as i32, 11);
        assert_eq!(GatewayExitCode::ContainmentFailed as i32, 12);
        assert_eq!(GatewayExitCode::CoreExecutionFailed as i32, 13);
        assert_eq!(VerifierExitCode::RejectCodeOrProofLayer as i32, 20);
        assert_eq!(VerifierExitCode::RejectAuthOrBindingLayer as i32, 21);
        assert_eq!(VerifierExitCode::RejectContainmentOrExecutionLayer as i32, 22);
        assert_eq!(VerifierExitCode::RejectMachineClaimDrift as i32, 23);
    }
}
