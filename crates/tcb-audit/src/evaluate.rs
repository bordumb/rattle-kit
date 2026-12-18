//! Pure Factored Trust Report builder and fail-closed Policy Gate evaluator.
//!
//! Zero filesystem, subprocess, or clock IO. Consumes `RawAuditInputs` + `PolicyConfig`
//! and derives a deterministic `FactoredTrustReport` with exact exit-code priority
//! (`10 < 11 < 12 < 13`).

use crate::policy::PolicyConfig;
use crate::sha256::Sha256Digest;
use crate::types::*;
use std::collections::{BTreeMap, BTreeSet};

pub fn evaluate_audit(inputs: &RawAuditInputs, policy: &PolicyConfig) -> FactoredTrustReport {
    let mut failed_gates: Vec<FailedGate> = Vec::new();
    let mut hazards: Vec<HazardFinding> = inputs.static_hazards.clone();

    // Control-char check on paths and identifiers (mitigates THREAT_MODEL_DETAILS.md#L85).
    check_control_char_spoofing(inputs, &mut hazards);

    // 1. Axiom & FFI surface assembly
    let (logic_axioms, foreign_axioms) = collect_and_review_axioms(inputs, policy);
    let has_any_axioms = !logic_axioms.is_empty() || !foreign_axioms.is_empty();
    let has_unreviewed_axioms = logic_axioms.iter().any(|a| !a.reviewed)
        || foreign_axioms.iter().any(|a| !a.reviewed);
    let axiom_status = if !has_any_axioms {
        AxiomSurfaceStatus::ZeroAxioms
    } else if has_unreviewed_axioms {
        AxiomSurfaceStatus::UnreviewedAxiomsPresent
    } else {
        AxiomSurfaceStatus::ReviewedOnly
    };

    // Flag stale .verdict.axioms if file exists while Bazel neither declares axioms nor foreign code.
    if let Some(va) = &inputs.verdict_axioms {
        if !inputs.bazel.expects_verdict_axioms_file
            && inputs.bazel.declared_logic_axioms.is_empty()
            && inputs.bazel.declared_foreign_axioms.is_empty()
            && inputs.bazel.foreign_crates.is_empty()
        {
            hazards.push(HazardFinding {
                id: HazardKind::StaleAxiomsFile,
                severity: HazardSeverity::Blocking,
                file: va.file_path.clone(),
                line: 1,
                evidence: "verdict.axioms file present but Bazel target declares no axioms or foreign code".to_owned(),
                threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L281".to_owned(),
            });
        }
    }

    // Check heap-OOM loophole if policy forbids it.
    if policy.forbid_heap_oom_loophole && !inputs.source_posture.main_excludes_heap_oom {
        hazards.push(HazardFinding {
            id: HazardKind::HeapOomLoophole,
            severity: HazardSeverity::Blocking,
            file: inputs.target.clone(),
            line: 0,
            evidence: "main lacks `limited_to (... runs_out_of_heap)` limit; trivial OOM abort satisfies any ensures".to_owned(),
            threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L27".to_owned(),
        });
    }

    // Surface tactics/instances inside custom axioms from verdict.axioms.
    if policy.forbid_tactic_in_axioms {
        for la in &logic_axioms {
            for h in &la.custom_axiom_hazards {
                hazards.push(HazardFinding {
                    id: HazardKind::TacticInAxiom,
                    severity: HazardSeverity::Blocking,
                    file: inputs
                        .verdict_axioms
                        .as_ref()
                        .map(|v| v.file_path.clone())
                        .unwrap_or_else(|| la.name.clone()),
                    line: 1,
                    evidence: format!("axiom '{}' contains {h}", la.name),
                    threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L54".to_owned(),
                });
            }
        }
    }

    hazards.sort();
    hazards.dedup();

    // 2. Proof Acceptance Facet
    let antt_verdict = inputs.antt_report.as_ref().map(|r| r.verdict.clone());
    let antt_trust_clean = inputs.antt_report.as_ref().map(|r| r.trust_clean);
    let kernel_items_on_trust = inputs
        .antt_report
        .as_ref()
        .map(|r| r.kernel_items_on_trust)
        .unwrap_or(0);
    let modules_loaded_from_cache: Vec<String> = inputs
        .antt_report
        .as_ref()
        .map(|r| r.modules_loaded_from_cache.iter().cloned().collect())
        .unwrap_or_default();
    let modules_in_part: Vec<String> = inputs
        .antt_report
        .as_ref()
        .map(|r| r.modules_in_part.iter().cloned().collect())
        .unwrap_or_default();

    let oantt_has_refusal = inputs.oantt_headers.iter().any(|h| h.refused.is_some());
    let oantt_has_over_parts = inputs.oantt_headers.iter().any(|h| h.over_parts);
    let oantt_foreign_build = inputs
        .oantt_headers
        .iter()
        .any(|h| !h.written_by_this_build);

    let proof_status = if inputs.bazel.used_rattle_join || inputs.bazel.bazel_proved_attr == Some(false) {
        ProofAcceptanceStatus::Unproved
    } else if !inputs.bazel.unproved_modules.is_empty() {
        ProofAcceptanceStatus::PartialUnproved
    } else if inputs.bazel.used_checked_take {
        ProofAcceptanceStatus::PrecheckedTake
    } else if oantt_has_refusal
        || inputs
            .antt_report
            .as_ref()
            .map(|r| !r.verdict.starts_with("accepted") || r.exit_status != 0)
            .unwrap_or(false)
    {
        ProofAcceptanceStatus::Refused
    } else if antt_trust_clean == Some(false)
        || kernel_items_on_trust > 0
        || !modules_loaded_from_cache.is_empty()
        || !modules_in_part.is_empty()
        || oantt_has_over_parts
        || oantt_foreign_build
    {
        ProofAcceptanceStatus::AcceptedCachedOnTrust
    } else if has_any_axioms {
        ProofAcceptanceStatus::AcceptedWithAxioms
    } else if inputs.bazel.bazel_proved_attr == Some(true)
        || inputs
            .antt_report
            .as_ref()
            .map(|r| r.verdict == "accepted" && r.trust_clean)
            .unwrap_or(false)
    {
        ProofAcceptanceStatus::AcceptedClean
    } else {
        ProofAcceptanceStatus::Unknown
    };

    let guarantee_pin = inputs.guarantee_pin.clone().unwrap_or(GuaranteePin {
        present: false,
        file: None,
        checked_by_refl: false,
        main_guarantee_sha256: None,
    });

    // 3. Checker Independence Facet
    let checker_status = match &inputs.antt_core {
        Some(core) if core.passed && core.exit_code == 0 => {
            let has_new = core.kernels_executed.iter().any(|k| k == "new");
            let has_proved = core.kernels_executed.iter().any(|k| k == "proved");
            if has_new && has_proved {
                CheckerIndependenceStatus::AnttCoreBoth
            } else if has_proved {
                CheckerIndependenceStatus::AnttCoreProved
            } else if has_new {
                CheckerIndependenceStatus::AnttCoreNew
            } else {
                CheckerIndependenceStatus::NotRechecked
            }
        }
        Some(_) => CheckerIndependenceStatus::NotRechecked,
        None => {
            if inputs.antt_report.is_some() {
                CheckerIndependenceStatus::MainKernelOnly
            } else {
                CheckerIndependenceStatus::NotRechecked
            }
        }
    };

    // 4. Binary Refinement Facet
    let has_foreign_linkage = !inputs.bazel.foreign_crates.is_empty()
        || !foreign_axioms.is_empty()
        || inputs
            .verdict_axioms
            .as_ref()
            .map(|v| v.has_foreign_section)
            .unwrap_or(false)
        || inputs
            .elf_audit
            .as_ref()
            .map(|e| !e.is_static_self_contained || e.musl_or_libc_linked)
            .unwrap_or(false);

    let binary_status = if !inputs.bazel.is_binary {
        BinaryRefinementStatus::LibraryNoVerdict
    } else if inputs.bazel.used_rattle_join || inputs.bazel.bazel_proved_attr == Some(false) {
        BinaryRefinementStatus::UnprovedBinary
    } else if has_foreign_linkage {
        BinaryRefinementStatus::MirOnlyForeign
    } else {
        BinaryRefinementStatus::FullExecutableIsBuiltFrom
    };

    let mut elf_audit = inputs.elf_audit.clone();
    if let Some(ref mut ea) = elf_audit {
        ea.foreign_shims_linked = inputs.bazel.foreign_crates.iter().cloned().collect();
    }

    // 5. Static Hazards Facet
    let hazard_status = if hazards.iter().any(|h| h.severity == HazardSeverity::Blocking) {
        HazardStatus::BlockingHazards
    } else if !hazards.is_empty() {
        HazardStatus::WarningsOnly
    } else {
        HazardStatus::Clean
    };

    // 6. Policy Gate Evaluation (fail-closed, priority 10 < 11 < 12 < 13)
    if policy.require_proved_verdict {
        if inputs.bazel.used_rattle_join {
            failed_gates.push(FailedGate {
                gate: "require_proved_verdict".to_owned(),
                exit_code: ExitCode::PolicyFailProofOrCache,
                reason: "target uses `rattle_join`, which checks no proof and produces no verdict".to_owned(),
            });
        }
        if inputs.bazel.bazel_proved_attr == Some(false) {
            failed_gates.push(FailedGate {
                gate: "require_proved_verdict".to_owned(),
                exit_code: ExitCode::PolicyFailProofOrCache,
                reason: "target built with `proved = False` (no memory safety or contract guarantees)".to_owned(),
            });
        }
        if !inputs.bazel.unproved_modules.is_empty() {
            let mods: Vec<String> = inputs.bazel.unproved_modules.iter().cloned().collect();
            failed_gates.push(FailedGate {
                gate: "require_proved_verdict".to_owned(),
                exit_code: ExitCode::PolicyFailProofOrCache,
                reason: format!("target has unproved modules: {}", mods.join(", ")),
            });
        }
        if matches!(
            proof_status,
            ProofAcceptanceStatus::Refused | ProofAcceptanceStatus::Unknown
        ) {
            failed_gates.push(FailedGate {
                gate: "require_proved_verdict".to_owned(),
                exit_code: ExitCode::PolicyFailProofOrCache,
                reason: format!("proof acceptance is {}", proof_status.as_str()),
            });
        }
    }

    if policy.forbid_prechecked_take && inputs.bazel.used_checked_take {
        failed_gates.push(FailedGate {
            gate: "forbid_prechecked_take".to_owned(),
            exit_code: ExitCode::PolicyFailProofOrCache,
            reason: "build used `--define checked=take` (`RattleTake`), trusting prechecked artifacts".to_owned(),
        });
    }

    if policy.require_clean_antt_cache {
        match &inputs.antt_report {
            None => {
                failed_gates.push(FailedGate {
                    gate: "require_clean_antt_cache".to_owned(),
                    exit_code: ExitCode::PolicyFailProofOrCache,
                    reason: "missing `antt report` evidence required to verify `trust.clean == true`".to_owned(),
                });
            }
            Some(r) => {
                if !r.trust_clean || r.kernel_items_on_trust > 0 {
                    failed_gates.push(FailedGate {
                        gate: "require_clean_antt_cache".to_owned(),
                        exit_code: ExitCode::PolicyFailProofOrCache,
                        reason: format!(
                            "AnTT cache not clean (trust.clean={}, kernel_items_on_trust={})",
                            r.trust_clean, r.kernel_items_on_trust
                        ),
                    });
                }
                if !r.modules_in_part.is_empty() {
                    failed_gates.push(FailedGate {
                        gate: "require_clean_antt_cache".to_owned(),
                        exit_code: ExitCode::PolicyFailProofOrCache,
                        reason: format!(
                            "modules checked in part or over partial files: {}",
                            r.modules_in_part.iter().cloned().collect::<Vec<_>>().join(", ")
                        ),
                    });
                }
            }
        }
        if oantt_has_refusal || oantt_has_over_parts || oantt_foreign_build {
            failed_gates.push(FailedGate {
                gate: "require_clean_antt_cache".to_owned(),
                exit_code: ExitCode::PolicyFailProofOrCache,
                reason: "one or more .oantt/.iantt headers were refused, built over parts, or written by another AnTT build".to_owned(),
            });
        }
    }

    let kernel_ok = match policy.require_antt_core_kernel {
        RequiredKernel::None => true,
        RequiredKernel::New => matches!(
            checker_status,
            CheckerIndependenceStatus::AnttCoreNew | CheckerIndependenceStatus::AnttCoreBoth
        ),
        RequiredKernel::Proved => matches!(
            checker_status,
            CheckerIndependenceStatus::AnttCoreProved | CheckerIndependenceStatus::AnttCoreBoth
        ),
        RequiredKernel::Both => matches!(checker_status, CheckerIndependenceStatus::AnttCoreBoth),
    };
    if !kernel_ok {
        failed_gates.push(FailedGate {
            gate: "require_antt_core_kernel".to_owned(),
            exit_code: ExitCode::PolicyFailProofOrCache,
            reason: format!(
                "required antt-core kernel '{}', observed '{}'",
                policy.require_antt_core_kernel.as_str(),
                checker_status.as_str()
            ),
        });
    }

    if policy.require_guarantee_pin && !(guarantee_pin.present && guarantee_pin.checked_by_refl) {
        failed_gates.push(FailedGate {
            gate: "require_guarantee_pin".to_owned(),
            exit_code: ExitCode::PolicyFailProofOrCache,
            reason: "required `proofs/Guarantee.antt` pinning `main-guarantee` by `refl` is missing or unchecked".to_owned(),
        });
    }

    // Exit 11: Axiom allowlist gates
    for la in &logic_axioms {
        if !la.reviewed {
            failed_gates.push(FailedGate {
                gate: "allowed_axioms.logic".to_owned(),
                exit_code: ExitCode::PolicyFailNewAxiom,
                reason: format!(
                    "unreviewed or hash-mismatched logic axiom '{}' (sha256={})",
                    la.name, la.statement_sha256
                ),
            });
        }
    }
    for fa in &foreign_axioms {
        if !fa.reviewed {
            failed_gates.push(FailedGate {
                gate: "allowed_axioms.foreign".to_owned(),
                exit_code: ExitCode::PolicyFailNewAxiom,
                reason: format!(
                    "unreviewed or hash-mismatched foreign axiom '{}' in crate '{}' (sha256={})",
                    fa.symbol, fa.crate_name, fa.verdict_block_sha256
                ),
            });
        }
    }

    // Exit 12: Boundary / refinement / ELF / ISA gates
    if policy.require_full_executable_refinement
        && binary_status != BinaryRefinementStatus::FullExecutableIsBuiltFrom
    {
        failed_gates.push(FailedGate {
            gate: "require_full_executable_refinement".to_owned(),
            exit_code: ExitCode::PolicyFailBoundaryChange,
            reason: format!(
                "binary refinement is '{}' (expected FULL_EXECUTABLE_IS_BUILT_FROM)",
                binary_status.as_str()
            ),
        });
    }

    if inputs.bazel.processor_target > policy.max_processor_level {
        failed_gates.push(FailedGate {
            gate: "max_processor_level".to_owned(),
            exit_code: ExitCode::PolicyFailBoundaryChange,
            reason: format!(
                "target processor '{}' exceeds policy max '{}'",
                inputs.bazel.processor_target.as_str(),
                policy.max_processor_level.as_str()
            ),
        });
    }

    for fc in &inputs.bazel.foreign_crates {
        if !policy.allowed_foreign_crates.contains(fc) {
            failed_gates.push(FailedGate {
                gate: "allowed_foreign_crates".to_owned(),
                exit_code: ExitCode::PolicyFailBoundaryChange,
                reason: format!("unapproved foreign crate '{fc}' linked into target"),
            });
        }
    }

    if let Some(ea) = &elf_audit {
        if !policy.allow_dynamic_elf && !ea.is_static_self_contained {
            failed_gates.push(FailedGate {
                gate: "allow_dynamic_elf".to_owned(),
                exit_code: ExitCode::PolicyFailBoundaryChange,
                reason: format!(
                    "ELF binary is dynamically linked (PT_INTERP={:?}, DT_NEEDED={:?})",
                    ea.pt_interp, ea.dt_needed
                ),
            });
        }
        for lib in &ea.dt_needed {
            if !policy.allowed_dt_needed.contains(lib) {
                failed_gates.push(FailedGate {
                    gate: "allowed_dt_needed".to_owned(),
                    exit_code: ExitCode::PolicyFailBoundaryChange,
                    reason: format!("unapproved ELF DT_NEEDED library '{lib}'"),
                });
            }
        }
    }

    // Exit 13: Static & contract hazard gates (only Blocking findings trigger policy failure; Warnings are advisory)
    for h in &hazards {
        if h.severity != HazardSeverity::Blocking {
            continue;
        }
        let triggers = match h.id {
            HazardKind::SpecImportsLemmas => policy.forbid_spec_lemma_imports,
            HazardKind::TacticInAxiom => policy.forbid_tactic_in_axioms,
            HazardKind::HeapOomLoophole => policy.forbid_heap_oom_loophole,
            other => policy.fail_on_contract_hazards.contains(&other),
        };
        if triggers {
            failed_gates.push(FailedGate {
                gate: format!("hazard.{}", h.id.policy_key()),
                exit_code: ExitCode::PolicyFailStaticHazard,
                reason: format!("{}:{} [{}] {}", h.file, h.line, h.id.as_str(), h.evidence),
            });
        }
    }

    // Deterministic exit code: lowest policy failure code wins (10 < 11 < 12 < 13).
    let exit_code = failed_gates
        .iter()
        .map(|g| g.exit_code)
        .min()
        .unwrap_or(ExitCode::Pass);
    let passed = failed_gates.is_empty();

    let native_extensions: Vec<String> = inputs
        .antt_report
        .as_ref()
        .map(|r| r.native_extensions.iter().cloned().collect())
        .unwrap_or_default();

    let isa_assumption = match inputs.bazel.processor_target {
        ProcessorLevel::X86_64V3 => {
            "x86-64-v3 (Intel Haswell/Gracemont+ or AMD Zen+, no newer CPUID feature leaves, no SEV/TDX)".to_owned()
        }
        ProcessorLevel::X86_64V4Avx512 => {
            "x86-64-v4+vbmi2+vnni+vpopcntdq (AVX-512 + VBMI2 + VNNI + VPOPCNTDQ enabled by Linux; Intel NaN choice N28/N30)".to_owned()
        }
    };

    FactoredTrustReport {
        schema_version: SCHEMA_VERSION.to_owned(),
        metadata: ReportMetadata {
            tool_version: TOOL_VERSION.to_owned(),
            mode: inputs.mode.unwrap_or(AuditMode::Offline),
            generated_at: inputs.generated_at.clone(),
            workspace_commit: inputs.workspace_commit.clone(),
            workspace_dirty: inputs.workspace_dirty,
            target: inputs.target.clone(),
            rattle_binary_sha256: inputs.rattle_binary_sha256.clone(),
            rattle_bootstrap_status: if inputs.rattle_bootstrap_status.is_empty() {
                "UNVERIFIED_LINKS_ANTT_MUSL".to_owned()
            } else {
                inputs.rattle_bootstrap_status.clone()
            },
            antt_version: inputs.antt_report.as_ref().map(|r| r.antt_version.clone()),
            antt_kernel_build: inputs
                .antt_report
                .as_ref()
                .map(|r| r.antt_kernel_build.clone()),
        },
        proof_acceptance: ProofAcceptanceFacet {
            status: proof_status,
            bazel_proved_attr: inputs.bazel.bazel_proved_attr,
            unproved_modules: inputs.bazel.unproved_modules.iter().cloned().collect(),
            used_rattle_join: inputs.bazel.used_rattle_join,
            used_checked_take: inputs.bazel.used_checked_take,
            antt_verdict,
            antt_trust_clean,
            kernel_items_on_trust,
            modules_loaded_from_cache,
            modules_in_part,
            guarantee_pin,
        },
        checker_independence: CheckerIndependenceFacet {
            status: checker_status,
            antt_core_exit_code: inputs.antt_core.as_ref().map(|c| c.exit_code),
            kernels_executed: inputs
                .antt_core
                .as_ref()
                .map(|c| c.kernels_executed.clone())
                .unwrap_or_default(),
            shown_theorem: inputs
                .antt_core
                .as_ref()
                .and_then(|c| c.shown_theorem.clone()),
            content_hashes_sha256: inputs
                .antt_core
                .as_ref()
                .and_then(|c| c.content_hashes_sha256.clone()),
            elaborator_unverified_assumption: true,
            known_open_soundness_rows_in_scope: {
                let mut rows = inputs.open_soundness_rows.clone();
                rows.sort();
                rows.dedup();
                rows
            },
        },
        binary_refinement: BinaryRefinementFacet {
            status: binary_status,
            executable_path: inputs.executable_path.clone(),
            executable_sha256: inputs.executable_sha256.clone(),
            optimization_profile: inputs.bazel.optimization_profile,
            max_type_depth: inputs.bazel.max_type_depth.clone(),
            processor_target: inputs.bazel.processor_target,
            elf_audit,
            stack_overflow_allowed_by_theorem: true,
            heap_oom_excluded_by_main_limit: inputs.source_posture.main_excludes_heap_oom,
            type_depth_abort_possible: true,
        },
        axiom_and_ffi_surface: AxiomAndFfiFacet {
            status: axiom_status,
            logic_axioms,
            foreign_axioms,
            native_extensions,
            custom_rattle_logic_libraries: inputs
                .bazel
                .custom_rattle_logic_libraries
                .iter()
                .cloned()
                .collect(),
        },
        static_and_contract_hazards: StaticHazardsFacet {
            status: hazard_status,
            findings: hazards,
        },
        environment_assumptions: EnvironmentAssumptionsFacet {
            status: "OPEN_UNCHECKED_AT_RUNTIME",
            isa_assumption,
            kernel_assumption: "Linux 6.18.63-6.18.66 intended semantics (x86-model/x86-user/docs/CLAIM.md L1-L21, U1-U13)".to_owned(),
            unchecked_runtime_preconditions: vec![
                "fds 0, 1, 2 open at execve startup".to_owned(),
                "no debugger/tracer attached (U7)".to_owned(),
                "no writes to /proc/self/mem or special files (U1, U2)".to_owned(),
                "seccomp does not block runtime syscalls (mremap, madvise, sched_yield, pwritev2)".to_owned(),
                "only covered signals delivered (SIGKILL or subscribed signals)".to_owned(),
                "vDSO stack <= 4088 bytes and matches syscall semantics (L11)".to_owned(),
                "Lean x86-model assumed equivalent to AnTT x86-model copy".to_owned(),
            ],
            io_and_termination_posture: inputs.source_posture.clone(),
        },
        policy_evaluation: PolicyEvaluation {
            policy_file_sha256: policy.raw_sha256.clone(),
            passed,
            exit_code,
            failed_gates,
        },
        not_proved_or_out_of_scope: vec![
            "Rattle source-to-MIR frontend correctness (no formal surface semantics)".to_owned(),
            "AnTT elaborator faithfulness (source text -> core term; mitigated only by inspecting antt print / Guarantee.antt)".to_owned(),
            "rattle compiler binary bootstrap equivalence (links AnTT + musl unless rechecked via bootstrap/recheck/recheck.sh)".to_owned(),
            "Hardware/CPU errata (x86-model/x86/docs/ERRATA.md) and real Linux kernel conformance to Linux.kernel model".to_owned(),
            "Liveness/progress against stack or resource exhaustion, timing/memory bounds, and side channels".to_owned(),
            "Hostile build machine, compromised Bazel modules, or SHA-256 collisions".to_owned(),
        ],
    }
}

fn collect_and_review_axioms(
    inputs: &RawAuditInputs,
    policy: &PolicyConfig,
) -> (Vec<LogicAxiomRecord>, Vec<ForeignAxiomRecord>) {
    // Merge logic axioms across verdict.axioms (authoritative statement text), antt report, antt-core, and bazel attrs.
    let mut logic_map: BTreeMap<String, LogicAxiomRecord> = BTreeMap::new();

    if let Some(va) = &inputs.verdict_axioms {
        for la in &va.logic_axioms {
            let reviewed = policy
                .allowed_logic_axioms
                .get(&la.name)
                .map(|allow| allow.statement_sha256 == la.block_sha256)
                .unwrap_or(false);
            logic_map.insert(
                la.name.clone(),
                LogicAxiomRecord {
                    name: la.name.clone(),
                    source: "verdict_axioms".to_owned(),
                    statement_sha256: la.block_sha256.clone(),
                    reviewed,
                    custom_axiom_hazards: la.hazards.clone(),
                },
            );
        }
    }

    if let Some(ar) = &inputs.antt_report {
        let mut all_antt: BTreeSet<&String> = BTreeSet::new();
        all_antt.extend(&ar.axioms);
        all_antt.extend(&ar.axioms_reached);
        all_antt.extend(&ar.axioms_not_accepted);
        all_antt.extend(&ar.axioms_only_in_dependencies);
        for name in all_antt {
            logic_map.entry(name.clone()).or_insert_with(|| {
                let digest = Sha256Digest::of(name.as_bytes());
                let reviewed = policy
                    .allowed_logic_axioms
                    .get(name)
                    .map(|allow| allow.statement_sha256 == digest)
                    .unwrap_or(false);
                LogicAxiomRecord {
                    name: name.clone(),
                    source: "antt_report".to_owned(),
                    statement_sha256: digest,
                    reviewed,
                    custom_axiom_hazards: Vec::new(),
                }
            });
        }
    }

    if let Some(core) = &inputs.antt_core {
        for name in &core.reported_axioms {
            logic_map.entry(name.clone()).or_insert_with(|| {
                let digest = Sha256Digest::of(name.as_bytes());
                let reviewed = policy
                    .allowed_logic_axioms
                    .get(name)
                    .map(|allow| allow.statement_sha256 == digest)
                    .unwrap_or(false);
                LogicAxiomRecord {
                    name: name.clone(),
                    source: "antt_core".to_owned(),
                    statement_sha256: digest,
                    reviewed,
                    custom_axiom_hazards: Vec::new(),
                }
            });
        }
    }

    for name in &inputs.bazel.declared_logic_axioms {
        logic_map.entry(name.clone()).or_insert_with(|| {
            let digest = Sha256Digest::of(name.as_bytes());
            let reviewed = policy
                .allowed_logic_axioms
                .get(name)
                .map(|allow| allow.statement_sha256 == digest)
                .unwrap_or(false);
            LogicAxiomRecord {
                name: name.clone(),
                source: "bazel_attr".to_owned(),
                statement_sha256: digest,
                reviewed,
                custom_axiom_hazards: Vec::new(),
            }
        });
    }

    let mut foreign_map: BTreeMap<String, ForeignAxiomRecord> = BTreeMap::new();
    if let Some(va) = &inputs.verdict_axioms {
        for fa in &va.foreign_axioms {
            let reviewed = policy
                .allowed_foreign_axioms
                .get(&fa.rust_path)
                .map(|allow| {
                    allow.crate_name == fa.crate_name
                        && allow.verdict_block_sha256 == fa.block_sha256
                })
                .unwrap_or(false);
            foreign_map.insert(
                fa.rust_path.clone(),
                ForeignAxiomRecord {
                    symbol: fa.rust_path.clone(),
                    crate_name: fa.crate_name.clone(),
                    verdict_block_sha256: fa.block_sha256.clone(),
                    raw_pointer_without_starred_clause: fa.raw_pointer_without_starred_clause,
                    reviewed,
                },
            );
        }
    }

    for decl in &inputs.bazel.declared_foreign_axioms {
        let crate_name = decl.split("::").next().unwrap_or(decl).to_owned();
        foreign_map.entry(decl.clone()).or_insert_with(|| {
            let digest = Sha256Digest::of(decl.as_bytes());
            let reviewed = policy
                .allowed_foreign_axioms
                .get(decl)
                .map(|allow| {
                    allow.crate_name == crate_name && allow.verdict_block_sha256 == digest
                })
                .unwrap_or(false);
            ForeignAxiomRecord {
                symbol: decl.clone(),
                crate_name,
                verdict_block_sha256: digest,
                raw_pointer_without_starred_clause: false,
                reviewed,
            }
        });
    }

    (
        logic_map.into_values().collect(),
        foreign_map.into_values().collect(),
    )
}

fn check_control_char_spoofing(inputs: &RawAuditInputs, hazards: &mut Vec<HazardFinding>) {
    let mut candidates: Vec<(&str, &str)> = Vec::new();
    candidates.push(("target", &inputs.target));
    if let Some(p) = &inputs.executable_path {
        candidates.push(("executable_path", p));
    }
    if let Some(va) = &inputs.verdict_axioms {
        for la in &va.logic_axioms {
            candidates.push(("logic_axiom", &la.name));
        }
        for fa in &va.foreign_axioms {
            candidates.push(("foreign_axiom", &fa.rust_path));
        }
    }
    if let Some(ar) = &inputs.antt_report {
        for ax in &ar.axioms {
            candidates.push(("antt_axiom", ax));
        }
    }
    for (label, value) in candidates {
        if has_control_chars(value) {
            hazards.push(HazardFinding {
                id: HazardKind::ConfusableIdent,
                severity: HazardSeverity::Blocking,
                file: label.to_owned(),
                line: 1,
                evidence: format!("control character detected in {label} (log-spoofing hazard)"),
                threat_model_ref: "rattle/docs/THREAT_MODEL_DETAILS.md#L85".to_owned(),
            });
        }
    }
}
