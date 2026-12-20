//! Independent 3-layer Unified Verifier (`rattle-unified-verdict/v1`, Spec 4 §3).
//!
//! Independently verifies:
//! - Layer 1 (exit 20): Code & Proof layer via Spec 1 `rattle-tcb-report/v1` + ELF digest pin
//! - Layer 2 (exit 21): Authorization & Binding layer via Ed25519 chain + canonical 256B `stdin_sha256` + response prefix
//! - Layer 3 (exit 22): Runtime Containment & Execution layer via `execution-receipt/v1`
//! - Layer 4 (exit 23 under `--strict-machine-claim`): Linux 6.18.63–6.18.66 + x86-64-v3 claim alignment

use crate::envelope::{parse_pubkey_text, parse_state_json, ApprovalEnvelope};
use crate::json::{parse_json, JsonValue};
use crate::receipt::ExecutionReceipt;
use crate::sha256::Sha256Digest;
use crate::wire::PolicyResponseFrame;
use crate::{VerifierExitCode, RESPONSE_FRAME_BYTES, VERDICT_SCHEMA_VERSION};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyInputs<'a> {
    pub tcb_report_raw: &'a [u8],
    pub envelope_raw: &'a [u8],
    pub pubkey_text: &'a str,
    pub state_in_text: &'a str,
    pub receipt_raw: &'a [u8],
    pub strict_machine_claim: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeAndProofLayer {
    pub passed: bool,
    pub tcb_report_sha256: Sha256Digest,
    pub executable_sha256: Option<String>,
    pub binary_refinement: String,
    pub checker_independence: String,
    pub axiom_count: usize,
    pub guarantee_pinned_by_refl: bool,
    pub heap_oom_excluded: bool,
    pub failure_reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthAndBindingLayer {
    pub passed: bool,
    pub root_pubkey_sha256: Option<Sha256Digest>,
    pub signatures_verified: usize,
    pub envelope_sha256: Sha256Digest,
    pub recomputed_stdin_sha256: Option<Sha256Digest>,
    pub stdin_binding_matches: bool,
    pub response_digest_prefix_matches: bool,
    pub failure_reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeContainmentLayer {
    pub passed: bool,
    pub seccomp_enforced: bool,
    pub landlock_enforced: bool,
    pub fds_0_1_2_open: bool,
    pub tracer_pid_zero: bool,
    pub rlimits_within_headroom: bool,
    pub core_exit_code: i32,
    pub failure_reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineClaimLayer {
    pub matches_claim: bool,
    pub host_kernel: String,
    pub host_cpu_v3_ready: bool,
    pub strict_mode: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiedVerdict {
    pub exit_code: VerifierExitCode,
    pub core_decision: Option<PolicyResponseFrame>,
    pub code_and_proof: CodeAndProofLayer,
    pub authorization_and_binding: AuthAndBindingLayer,
    pub runtime_containment: RuntimeContainmentLayer,
    pub machine_claim_alignment: MachineClaimLayer,
    pub not_proved_or_out_of_scope: Vec<String>,
}

/// Evaluates all 4 layers independently and returns a `UnifiedVerdict` (or `Err` on
/// structurally unparseable input files -> exit 2).
pub fn verify_bundle(inputs: VerifyInputs<'_>) -> Result<UnifiedVerdict, String> {
    let tcb_str = std::str::from_utf8(inputs.tcb_report_raw)
        .map_err(|_| "tcb-report is not valid UTF-8".to_owned())?;
    let tcb_json = parse_json(tcb_str).map_err(|e| format!("invalid tcb-report JSON: {e}"))?;

    let receipt_str = std::str::from_utf8(inputs.receipt_raw)
        .map_err(|_| "execution-receipt is not valid UTF-8".to_owned())?;
    let receipt = ExecutionReceipt::from_json_str(receipt_str)
        .map_err(|e| format!("invalid execution-receipt: {e}"))?;

    let state_in = parse_state_json(inputs.state_in_text)
        .map_err(|e| format!("invalid state-in JSON: {e}"))?;

    let decoded_response = if receipt.stdout_bytes.len() == RESPONSE_FRAME_BYTES {
        PolicyResponseFrame::decode(&receipt.stdout_bytes).ok()
    } else {
        None
    };

    // Layer 1: Code & Proof (Spec 1 report + ELF digest pin)
    let code_and_proof = evaluate_code_and_proof(&tcb_json, inputs.tcb_report_raw, &receipt);

    // Layer 2: Authorization & Binding (independent Ed25519 + canonical 256B stdin + prefix)
    let authorization_and_binding = evaluate_auth_and_binding(
        inputs.pubkey_text,
        inputs.envelope_raw,
        state_in,
        &receipt,
        decoded_response.as_ref(),
    );

    // Layer 3: Runtime Containment & Execution
    let runtime_containment = evaluate_runtime_containment(&receipt, decoded_response.is_some());

    // Layer 4: Machine Claim Alignment
    let matches_claim =
        kernel_matches_rattle_6_18_claim(&receipt.host.uname_release) && receipt.host.cpu_v3_ready;
    let machine_claim_alignment = MachineClaimLayer {
        matches_claim,
        host_kernel: receipt.host.uname_release.clone(),
        host_cpu_v3_ready: receipt.host.cpu_v3_ready,
        strict_mode: inputs.strict_machine_claim,
    };

    // Priority-ordered exit code per Spec 4 §3: 20 -> 21 -> 22 -> 23 -> 0
    let exit_code = if !code_and_proof.passed {
        VerifierExitCode::RejectCodeOrProofLayer
    } else if !authorization_and_binding.passed {
        VerifierExitCode::RejectAuthOrBindingLayer
    } else if !runtime_containment.passed {
        VerifierExitCode::RejectContainmentOrExecutionLayer
    } else if inputs.strict_machine_claim && !machine_claim_alignment.matches_claim {
        VerifierExitCode::RejectMachineClaimDrift
    } else {
        VerifierExitCode::VerifiedAccept
    };

    Ok(UnifiedVerdict {
        exit_code,
        core_decision: decoded_response,
        code_and_proof,
        authorization_and_binding,
        runtime_containment,
        machine_claim_alignment,
        not_proved_or_out_of_scope: default_not_proved_disclosures(),
    })
}

fn evaluate_code_and_proof(
    tcb_json: &JsonValue,
    tcb_raw: &[u8],
    receipt: &ExecutionReceipt,
) -> CodeAndProofLayer {
    let tcb_report_sha256 = Sha256Digest::of(tcb_raw);
    let mut reasons = Vec::new();

    let schema = tcb_json
        .get("schema_version")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    if schema != "rattle-tcb-report/v1" {
        reasons.push(format!(
            "unexpected TCB report schema_version {schema:?} (expected \"rattle-tcb-report/v1\")"
        ));
    }

    let policy_passed = tcb_json
        .get("policy_evaluation")
        .and_then(|pe| pe.get("passed"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    if !policy_passed {
        reasons.push("Spec 1 policy_evaluation.passed is not true".to_owned());
    }

    let facets = tcb_json.get("facets");
    let proof_status = facets
        .and_then(|f| f.get("proof_acceptance"))
        .and_then(|p| p.get("status"))
        .and_then(JsonValue::as_str)
        .unwrap_or("MISSING");
    if proof_status != "ACCEPTED_CLEAN" {
        reasons.push(format!(
            "proof_acceptance.status is {proof_status:?} (required ACCEPTED_CLEAN)"
        ));
    }

    let guarantee_pinned_by_refl = facets
        .and_then(|f| f.get("proof_acceptance"))
        .and_then(|p| p.get("guarantee_pin"))
        .and_then(|g| g.get("checked_by_refl"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    if !guarantee_pinned_by_refl {
        reasons.push("proof_acceptance.guarantee_pin.checked_by_refl is not true".to_owned());
    }

    let checker_independence = facets
        .and_then(|f| f.get("checker_independence"))
        .and_then(|c| c.get("status"))
        .and_then(JsonValue::as_str)
        .unwrap_or("MISSING")
        .to_owned();
    if checker_independence != "ANTT_CORE_BOTH" {
        reasons.push(format!(
            "checker_independence.status is {checker_independence:?} (required ANTT_CORE_BOTH)"
        ));
    }

    let binary_refinement = facets
        .and_then(|f| f.get("binary_refinement"))
        .and_then(|b| b.get("status"))
        .and_then(JsonValue::as_str)
        .unwrap_or("MISSING")
        .to_owned();
    if binary_refinement != "FULL_EXECUTABLE_IS_BUILT_FROM" {
        reasons.push(format!(
            "binary_refinement.status is {binary_refinement:?} (required FULL_EXECUTABLE_IS_BUILT_FROM)"
        ));
    }

    let heap_oom_excluded = facets
        .and_then(|f| f.get("binary_refinement"))
        .and_then(|b| b.get("stack_and_heap_abort_caveat"))
        .and_then(|c| c.get("heap_oom_excluded_by_main_limit"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    if !heap_oom_excluded {
        reasons.push("heap_oom_excluded_by_main_limit is not true".to_owned());
    }

    let executable_sha256 = facets
        .and_then(|f| f.get("binary_refinement"))
        .and_then(|b| b.get("executable_sha256"))
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    match &executable_sha256 {
        Some(hex) => match Sha256Digest::parse_hex(hex) {
            Ok(d) if d == receipt.executable_sha256 => {}
            Ok(d) => reasons.push(format!(
                "TCB report executable_sha256 ({d}) != receipt executable_sha256 ({})",
                receipt.executable_sha256
            )),
            Err(e) => reasons.push(format!("invalid TCB report executable_sha256: {e}")),
        },
        None => reasons.push("TCB report missing binary_refinement.executable_sha256".to_owned()),
    }

    let ax_facet = facets.and_then(|f| f.get("axiom_and_ffi_surface"));
    let ax_status = ax_facet
        .and_then(|a| a.get("status"))
        .and_then(JsonValue::as_str)
        .unwrap_or("MISSING");
    let logic_count = ax_facet
        .and_then(|a| a.get("logic_axioms"))
        .and_then(JsonValue::as_array)
        .map(|a| a.len())
        .unwrap_or(0);
    let foreign_count = ax_facet
        .and_then(|a| a.get("foreign_axioms"))
        .and_then(JsonValue::as_array)
        .map(|a| a.len())
        .unwrap_or(0);
    let axiom_count = logic_count + foreign_count;
    if ax_status != "ZERO_AXIOMS" || axiom_count != 0 {
        reasons.push(format!(
            "axiom_and_ffi_surface status={ax_status:?}, axiom_count={axiom_count} (required ZERO_AXIOMS / 0)"
        ));
    }

    CodeAndProofLayer {
        passed: reasons.is_empty(),
        tcb_report_sha256,
        executable_sha256,
        binary_refinement,
        checker_independence,
        axiom_count,
        guarantee_pinned_by_refl,
        heap_oom_excluded,
        failure_reasons: reasons,
    }
}

fn evaluate_auth_and_binding(
    pubkey_text: &str,
    envelope_raw: &[u8],
    state_in: crate::wire::PolicyState,
    receipt: &ExecutionReceipt,
    decoded_response: Option<&PolicyResponseFrame>,
) -> AuthAndBindingLayer {
    let envelope_sha256 = Sha256Digest::of(envelope_raw);
    let mut reasons = Vec::new();

    let root_pubkey = match parse_pubkey_text(pubkey_text) {
        Ok(pk) => pk,
        Err(e) => {
            reasons.push(format!("invalid root pubkey: {e}"));
            return AuthAndBindingLayer {
                passed: false,
                root_pubkey_sha256: None,
                signatures_verified: 0,
                envelope_sha256,
                recomputed_stdin_sha256: None,
                stdin_binding_matches: false,
                response_digest_prefix_matches: false,
                failure_reasons: reasons,
            };
        }
    };
    let root_pubkey_sha256 = Some(Sha256Digest::of(&root_pubkey));

    let verified = match ApprovalEnvelope::parse_and_verify(envelope_raw, &root_pubkey) {
        Ok(v) => v,
        Err(e) => {
            reasons.push(format!("envelope verification failed: {e}"));
            return AuthAndBindingLayer {
                passed: false,
                root_pubkey_sha256,
                signatures_verified: 0,
                envelope_sha256,
                recomputed_stdin_sha256: None,
                stdin_binding_matches: false,
                response_digest_prefix_matches: false,
                failure_reasons: reasons,
            };
        }
    };

    let recomputed_stdin_sha256 = match verified.to_request_frame(state_in) {
        Ok((_, _, d)) => Some(d),
        Err(e) => {
            reasons.push(format!("failed recomputing canonical 256B frame: {e}"));
            None
        }
    };

    let stdin_binding_matches = recomputed_stdin_sha256
        .as_ref()
        .map(|d| d == &receipt.stdin_sha256)
        .unwrap_or(false);
    if !stdin_binding_matches {
        reasons.push(format!(
            "recomputed canonical stdin_sha256 ({:?}) != receipt.stdin_sha256 ({})",
            recomputed_stdin_sha256.as_ref().map(Sha256Digest::to_hex),
            receipt.stdin_sha256
        ));
    }

    let response_digest_prefix_matches = decoded_response
        .map(|resp| resp.envelope_digest_prefix == verified.envelope_sha256.as_bytes()[..24])
        .unwrap_or(false);
    if !response_digest_prefix_matches {
        reasons.push(
            "response envelope_digest_prefix does not match SHA-256(envelope)[0..24]".to_owned(),
        );
    }

    AuthAndBindingLayer {
        passed: reasons.is_empty(),
        root_pubkey_sha256,
        signatures_verified: verified.signatures_verified,
        envelope_sha256: verified.envelope_sha256,
        recomputed_stdin_sha256,
        stdin_binding_matches,
        response_digest_prefix_matches,
        failure_reasons: reasons,
    }
}

fn evaluate_runtime_containment(
    receipt: &ExecutionReceipt,
    response_frame_valid: bool,
) -> RuntimeContainmentLayer {
    let mut reasons = Vec::new();
    let c = &receipt.containment;

    if receipt.core_exit_code != 0 {
        reasons.push(format!("core_exit_code is {} (required 0)", receipt.core_exit_code));
    }
    if !c.seccomp_enforced {
        reasons.push("containment.seccomp_enforced is false".to_owned());
    }
    if !c.landlock_enforced {
        reasons.push("containment.landlock_enforced is false".to_owned());
    }
    if !c.fds_0_1_2_open {
        reasons.push("containment.fds_0_1_2_open is false".to_owned());
    }
    if !c.tracer_pid_zero {
        reasons.push("containment.tracer_pid_zero is false".to_owned());
    }
    if !c.rlimits_within_headroom {
        reasons.push("containment.rlimits_within_headroom is false".to_owned());
    }
    if receipt.stdout_bytes.len() != RESPONSE_FRAME_BYTES {
        reasons.push(format!(
            "stdout_bytes length is {} (required {RESPONSE_FRAME_BYTES})",
            receipt.stdout_bytes.len()
        ));
    }
    let actual_stdout_sha = Sha256Digest::of(&receipt.stdout_bytes);
    if actual_stdout_sha != receipt.stdout_sha256 {
        reasons.push(format!(
            "stdout_sha256 mismatch: receipt claims {}, actual SHA-256(stdout_bytes) is {actual_stdout_sha}",
            receipt.stdout_sha256
        ));
    }
    if !response_frame_valid {
        reasons.push("stdout_bytes is not a valid 64B PolicyResponseFrame".to_owned());
    }

    RuntimeContainmentLayer {
        passed: reasons.is_empty(),
        seccomp_enforced: c.seccomp_enforced,
        landlock_enforced: c.landlock_enforced,
        fds_0_1_2_open: c.fds_0_1_2_open,
        tracer_pid_zero: c.tracer_pid_zero,
        rlimits_within_headroom: c.rlimits_within_headroom,
        core_exit_code: receipt.core_exit_code,
        failure_reasons: reasons,
    }
}

/// Checks if a Linux `uname -r` string falls within Rattle's modeled kernel window
/// `6.18.63`..=`6.18.66` (`x86-user/docs/CLAIM.md`).
pub fn kernel_matches_rattle_6_18_claim(release: &str) -> bool {
    let mut parts = release.split('.');
    let Some(maj) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(min) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(patch_raw) = parts.next() else {
        return false;
    };
    let patch_digits: String = patch_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let Ok(patch) = patch_digits.parse::<u32>() else {
        return false;
    };
    maj == 6 && min == 18 && (63..=66).contains(&patch)
}

impl UnifiedVerdict {
    pub fn to_json_value(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "schema_version".to_owned(),
            JsonValue::String(VERDICT_SCHEMA_VERSION.to_owned()),
        );
        root.insert(
            "verdict".to_owned(),
            JsonValue::String(
                if self.exit_code == VerifierExitCode::VerifiedAccept {
                    "VERIFIED_ACCEPT"
                } else {
                    "REJECT"
                }
                .to_owned(),
            ),
        );
        root.insert("exit_code".to_owned(), JsonValue::Int(self.exit_code as i64));

        let core_decision = match &self.core_decision {
            None => JsonValue::Null,
            Some(resp) => {
                let mut m = BTreeMap::new();
                m.insert(
                    "decision".to_owned(),
                    JsonValue::String(resp.decision.as_str().to_owned()),
                );
                m.insert(
                    "reason_code".to_owned(),
                    JsonValue::String(resp.reason_code.as_str().to_owned()),
                );
                m.insert(
                    "effective_cap_mask".to_owned(),
                    JsonValue::String(format!("0x{:016x}", resp.effective_cap_mask)),
                );
                m.insert("next_seq".to_owned(), u64_json(resp.next_seq));
                m.insert("next_revoked".to_owned(), JsonValue::Bool(resp.next_revoked));
                m.insert(
                    "next_last_action_id".to_owned(),
                    u64_json(resp.next_last_action_id),
                );
                JsonValue::Object(m)
            }
        };
        root.insert("core_decision".to_owned(), core_decision);

        let mut layers = BTreeMap::new();

        // Layer 1
        let mut l1 = BTreeMap::new();
        l1.insert(
            "status".to_owned(),
            JsonValue::String(pass_fail(self.code_and_proof.passed).to_owned()),
        );
        l1.insert(
            "tcb_report_sha256".to_owned(),
            JsonValue::String(self.code_and_proof.tcb_report_sha256.to_hex()),
        );
        l1.insert(
            "executable_sha256".to_owned(),
            match &self.code_and_proof.executable_sha256 {
                Some(s) => JsonValue::String(s.clone()),
                None => JsonValue::Null,
            },
        );
        l1.insert(
            "binary_refinement".to_owned(),
            JsonValue::String(self.code_and_proof.binary_refinement.clone()),
        );
        l1.insert(
            "checker_independence".to_owned(),
            JsonValue::String(self.code_and_proof.checker_independence.clone()),
        );
        l1.insert(
            "axiom_count".to_owned(),
            JsonValue::Int(self.code_and_proof.axiom_count as i64),
        );
        l1.insert(
            "guarantee_pinned_by_refl".to_owned(),
            JsonValue::Bool(self.code_and_proof.guarantee_pinned_by_refl),
        );
        l1.insert(
            "heap_oom_excluded".to_owned(),
            JsonValue::Bool(self.code_and_proof.heap_oom_excluded),
        );
        l1.insert(
            "failure_reasons".to_owned(),
            str_vec(&self.code_and_proof.failure_reasons),
        );
        layers.insert("code_and_proof".to_owned(), JsonValue::Object(l1));

        // Layer 2
        let mut l2 = BTreeMap::new();
        l2.insert(
            "status".to_owned(),
            JsonValue::String(pass_fail(self.authorization_and_binding.passed).to_owned()),
        );
        l2.insert(
            "root_pubkey_sha256".to_owned(),
            match &self.authorization_and_binding.root_pubkey_sha256 {
                Some(d) => JsonValue::String(d.to_hex()),
                None => JsonValue::Null,
            },
        );
        l2.insert(
            "signatures_verified".to_owned(),
            JsonValue::Int(self.authorization_and_binding.signatures_verified as i64),
        );
        l2.insert(
            "envelope_sha256".to_owned(),
            JsonValue::String(self.authorization_and_binding.envelope_sha256.to_hex()),
        );
        l2.insert(
            "recomputed_stdin_sha256".to_owned(),
            match &self.authorization_and_binding.recomputed_stdin_sha256 {
                Some(d) => JsonValue::String(d.to_hex()),
                None => JsonValue::Null,
            },
        );
        l2.insert(
            "stdin_binding_matches".to_owned(),
            JsonValue::Bool(self.authorization_and_binding.stdin_binding_matches),
        );
        l2.insert(
            "response_digest_prefix_matches".to_owned(),
            JsonValue::Bool(self.authorization_and_binding.response_digest_prefix_matches),
        );
        l2.insert(
            "failure_reasons".to_owned(),
            str_vec(&self.authorization_and_binding.failure_reasons),
        );
        layers.insert("authorization_and_binding".to_owned(), JsonValue::Object(l2));

        // Layer 3
        let mut l3 = BTreeMap::new();
        l3.insert(
            "status".to_owned(),
            JsonValue::String(pass_fail(self.runtime_containment.passed).to_owned()),
        );
        l3.insert(
            "seccomp_enforced".to_owned(),
            JsonValue::Bool(self.runtime_containment.seccomp_enforced),
        );
        l3.insert(
            "landlock_enforced".to_owned(),
            JsonValue::Bool(self.runtime_containment.landlock_enforced),
        );
        l3.insert(
            "fds_0_1_2_open".to_owned(),
            JsonValue::Bool(self.runtime_containment.fds_0_1_2_open),
        );
        l3.insert(
            "tracer_pid_zero".to_owned(),
            JsonValue::Bool(self.runtime_containment.tracer_pid_zero),
        );
        l3.insert(
            "rlimits_within_headroom".to_owned(),
            JsonValue::Bool(self.runtime_containment.rlimits_within_headroom),
        );
        l3.insert(
            "core_exit_code".to_owned(),
            JsonValue::Int(self.runtime_containment.core_exit_code as i64),
        );
        l3.insert(
            "failure_reasons".to_owned(),
            str_vec(&self.runtime_containment.failure_reasons),
        );
        layers.insert("runtime_containment".to_owned(), JsonValue::Object(l3));

        // Layer 4
        let mut l4 = BTreeMap::new();
        l4.insert(
            "status".to_owned(),
            JsonValue::String(
                if self.machine_claim_alignment.matches_claim {
                    "MATCHES_6_18_X86_V3"
                } else {
                    "DRIFT_RECORDED"
                }
                .to_owned(),
            ),
        );
        l4.insert(
            "host_kernel".to_owned(),
            JsonValue::String(self.machine_claim_alignment.host_kernel.clone()),
        );
        l4.insert(
            "host_cpu_v3_ready".to_owned(),
            JsonValue::Bool(self.machine_claim_alignment.host_cpu_v3_ready),
        );
        l4.insert(
            "strict_mode".to_owned(),
            JsonValue::Bool(self.machine_claim_alignment.strict_mode),
        );
        layers.insert("machine_claim_alignment".to_owned(), JsonValue::Object(l4));

        root.insert("layers".to_owned(), JsonValue::Object(layers));
        root.insert(
            "not_proved_or_out_of_scope".to_owned(),
            str_vec(&self.not_proved_or_out_of_scope),
        );

        JsonValue::Object(root)
    }

    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_pretty_string()
    }
}

fn default_not_proved_disclosures() -> Vec<String> {
    vec![
        "Correctness of policy-boundary gateway beyond independently re-checked transcript/signature bindings (host OS root can forge execution-receipt.json without hardware TEE attestation)".to_owned(),
        "Ed25519 library implementation and root key custody".to_owned(),
        "Rattle frontend (source -> MIR), AnTT elaborator, and Linux kernel / seccomp / Landlock implementation correctness".to_owned(),
        "Stack-overflow abort freedom (allowed by Rattle backend theorem; mitigated empirically via fixed stack budget test)".to_owned(),
        "Side channels, timing, and external persistence of state_in across invocations".to_owned(),
    ]
}

fn pass_fail(ok: bool) -> &'static str {
    if ok {
        "PASS"
    } else {
        "FAIL"
    }
}

fn str_vec(items: &[String]) -> JsonValue {
    JsonValue::Array(items.iter().cloned().map(JsonValue::String).collect())
}

fn u64_json(v: u64) -> JsonValue {
    if v <= i64::MAX as u64 {
        JsonValue::Int(v as i64)
    } else {
        JsonValue::String(format!("0x{v:016x}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_claim_window_matches_only_6_18_63_through_66() {
        assert!(kernel_matches_rattle_6_18_claim("6.18.63"));
        assert!(kernel_matches_rattle_6_18_claim("6.18.66-generic"));
        assert!(!kernel_matches_rattle_6_18_claim("6.18.62"));
        assert!(!kernel_matches_rattle_6_18_claim("6.18.67"));
        assert!(!kernel_matches_rattle_6_18_claim("6.12.10"));
        assert!(!kernel_matches_rattle_6_18_claim("24.3.0"));
    }
}
