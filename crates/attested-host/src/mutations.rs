//! Automated proof & policy mutation catalog for `core/attested_policy/` (Spec 4 Stress #3).
//!
//! Each mutation plants a single subtle bug in `main.rt`, `specs/Lib.antt`,
//! `proofs/Guarantee.antt`, or `BUILD.bazel`. Every static/policy mutation MUST be
//! killed by Spec 1 (`rattle-tcb-audit scan-tree`) or Spec 4 (`rattle-verify-bundle`),
//! and every functional proof mutation MUST fail `bazel build --define checked=off`.

use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedKiller {
    /// Caught statically by Spec 1 `rattle-tcb-audit scan-tree` (blocking finding or missing pin/limit).
    Spec1StaticAudit,
    /// Caught by live Rattle/AnTT verification (`bazel build --define checked=off`).
    LiveRattleProofCheck,
}

#[derive(Debug, Clone)]
pub struct MutationSpec {
    pub id: &'static str,
    pub description: &'static str,
    pub rel_file: &'static str,
    pub target: &'static str,
    pub replacement: &'static str,
    pub expected_killer: ExpectedKiller,
}

/// Returns the 8 canonical Spec 4 mutations (6 static/policy + 2 live-proof functional bugs).
pub fn spec4_mutation_catalog() -> Vec<MutationSpec> {
    vec![
        MutationSpec {
            id: "M1_drop_attenuation_hop",
            description: "Drop bitwise intersection in attenuate_caps loop (violates P1)",
            rel_file: "src/main.rt",
            target: "eff = eff & hop_masks[i];",
            replacement: "eff = eff | hop_masks[i];",
            expected_killer: ExpectedKiller::LiveRattleProofCheck,
        },
        MutationSpec {
            id: "M2_mutate_seq_on_deny",
            description: "Increment next_seq on CAP_INSUFFICIENT denial (violates P3)",
            rel_file: "src/main.rt",
            target: "reason: REASON_CAP_INSUFFICIENT,\n                next_state: state,",
            replacement: "reason: REASON_CAP_INSUFFICIENT,\n                next_state: PolicyState { next_seq: state.next_seq + 1, revoked: state.revoked, last_action_id: state.last_action_id },",
            expected_killer: ExpectedKiller::LiveRattleProofCheck,
        },
        MutationSpec {
            id: "M3_drop_heap_oom_limit",
            description: "Remove limited_to (all_but runs_out_of_heap) clause on main (reopens OOM-abort loophole)",
            rel_file: "src/main.rt",
            target: "    spec { λ run. limited_to (λ _. all_but runs_out_of_heap) this-clauses run }\n",
            replacement: "",
            expected_killer: ExpectedKiller::Spec1StaticAudit,
        },
        MutationSpec {
            id: "M4_weaken_guarantee_pin",
            description: "Replace refl pin in proofs/Guarantee.antt with a hole",
            rel_file: "proofs/Guarantee.antt",
            target: "its_claim = refl",
            replacement: "its_claim = ?admit_hole",
            expected_killer: ExpectedKiller::Spec1StaticAudit,
        },
        MutationSpec {
            id: "M5_inject_proved_false",
            description: "Set proved = False in BUILD.bazel",
            rel_file: "BUILD.bazel",
            target: "    deps = [",
            replacement: "    proved = False,\n    deps = [",
            expected_killer: ExpectedKiller::Spec1StaticAudit,
        },
        MutationSpec {
            id: "M6_inject_rattle_join",
            description: "Switch rattle_binary to rattle_join in BUILD.bazel",
            rel_file: "BUILD.bazel",
            target: "rattle_binary(",
            replacement: "rattle_join(",
            expected_killer: ExpectedKiller::Spec1StaticAudit,
        },
        MutationSpec {
            id: "M7_new_in_precondition",
            description: "Leak .new prophecy reference inside a requires precondition",
            rel_file: "src/main.rt",
            target: "requires { hop_count ≤ 8 }",
            replacement: "requires { hop_count ≤ 8 × hop_masks.new ≡ hop_masks.now }",
            expected_killer: ExpectedKiller::Spec1StaticAudit,
        },
        MutationSpec {
            id: "M8_spec_imports_proofs",
            description: "Import proofs module inside specs/Lib.antt",
            rel_file: "specs/Lib.antt",
            target: "from Prim.Native.Nat use",
            replacement: "from core.proofs.Lib use refl\nfrom Prim.Native.Nat use",
            expected_killer: ExpectedKiller::Spec1StaticAudit,
        },
    ]
}

/// Copies `src_dir` to `dst_dir` and applies `mutation`, returning `Err` if the target
/// snippet did not match cleanly (preventing silent no-op mutations).
pub fn apply_mutation_to_copy(
    src_dir: &Path,
    dst_dir: &Path,
    mutation: &MutationSpec,
) -> Result<(), String> {
    let _ = fs::remove_dir_all(dst_dir);
    copy_dir_recursive(src_dir, dst_dir)?;
    let target_file = dst_dir.join(mutation.rel_file);
    let content = fs::read_to_string(&target_file)
        .map_err(|e| format!("failed reading {}: {e}", target_file.display()))?;
    if !content.contains(mutation.target) {
        return Err(format!(
            "mutation {} target snippet not found in {}",
            mutation.id,
            target_file.display()
        ));
    }
    let mutated = content.replacen(mutation.target, mutation.replacement, 1);
    fs::write(&target_file, mutated)
        .map_err(|e| format!("failed writing {}: {e}", target_file.display()))
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
    for entry in fs::read_dir(src).map_err(|e| format!("read_dir {}: {e}", src.display()))? {
        let entry = entry.map_err(|e| format!("entry error: {e}"))?;
        let name = entry.file_name();
        // Skip golden_offline/scripts during core mutation staging
        if name == "golden_offline" || name == "scripts" || name == "seccomp" {
            continue;
        }
        let from = entry.path();
        let to = dst.join(&name);
        if from.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if from.is_file() {
            fs::copy(&from, &to)
                .map_err(|e| format!("copy {} -> {}: {e}", from.display(), to.display()))?;
        }
    }
    Ok(())
}
