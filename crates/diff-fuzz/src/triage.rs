//! Normative 5-rule `CLAIM.md` / `DETAILS.md` / `ERRATA.md` triage decision engine.
//!
//! Pure decision logic over `OracleBackend` observations. Encodes:
//! - Exact 18 `refusedCalls` from `x86-model/x86-run/X86Run/Run/Main.lean:425-439`
//! - Documented `x86-run/docs/DETAILS.md#L38-L57` runner exclusions
//! - `x86-model/x86/docs/ERRATA.md` & `THREAT_MODEL_DETAILS.md#L40` hardware/NaN caveats
//! - `x86-model/x86-user/docs/CLAIM.md` one-sided simulation via multi-seed sweeps

use crate::oracle::OracleBackend;
use crate::types::{
    ComparisonOutcome, FuzzCase, FuzzError, HostFingerprint, KernelProfile, OracleMode,
    TerminationKind, TriageClass, TriageDecision,
};

/// Exact 18 optional syscalls refused with `ENOSYS` by `x86-run` (`X86Run/Run/Main.lean:425-431`).
pub const X86_RUN_REFUSED_CALLS: &[(u32, &str)] = &[
    (29, "shmget"),
    (30, "shmat"),
    (31, "shmctl"),
    (64, "semget"),
    (67, "shmdt"),
    (68, "msgget"),
    (206, "io_setup"),
    (240, "mq_open"),
    (248, "add_key"),
    (249, "request_key"),
    (250, "keyctl"),
    (298, "perf_event_open"),
    (300, "fanotify_init"),
    (321, "bpf"),
    (323, "userfaultfd"),
    (330, "pkey_alloc"),
    (425, "io_uring_setup"),
    (447, "memfd_secret"),
];

/// Additional syscalls documented as failing/diverging in `x86-run/docs/DETAILS.md#L38-L57`.
pub const DETAILS_MD_EXCLUDED_CALLS: &[(u32, &str)] = &[
    (103, "syslog"),
    (165, "mount"),
    (272, "unshare"),
    (282, "signalfd"),
    (289, "signalfd4"),
    (308, "setns"),
    (310, "process_vm_readv"),
    (311, "process_vm_writev"),
    (438, "pidfd_getfd"),
    (457, "statmount"),
    (458, "listmount"),
];

/// Checks whether a syscall number is in `x86-run`'s documented exclusion tables.
pub fn details_md_excluded_syscall(nr: u32) -> Option<(&'static str, &'static str)> {
    for &(n, name) in X86_RUN_REFUSED_CALLS {
        if n == nr {
            return Some((name, "X86Run/Run/Main.lean#refusedCalls"));
        }
    }
    for &(n, name) in DETAILS_MD_EXCLUDED_CALLS {
        if n == nr {
            return Some((name, "x86-run/docs/DETAILS.md#L38-L57"));
        }
    }
    None
}

#[derive(Debug, Clone, Copy)]
pub struct TriageConfig {
    pub oracle_mode: OracleMode,
    pub x86_run_seeds: u32,
    pub base_seed: u64,
}

impl Default for TriageConfig {
    fn default() -> Self {
        Self {
            oracle_mode: OracleMode::ModelVsLinux,
            x86_run_seeds: 4,
            base_seed: 1,
        }
    }
}

/// Runs a fuzz case through `oracle` and classifies any divergence via Spec 3's 5-rule decision tree.
pub fn evaluate_case(
    oracle: &dyn OracleBackend,
    case: &FuzzCase,
    cfg: TriageConfig,
) -> Result<ComparisonOutcome, FuzzError> {
    let host = oracle.host_fingerprint();
    let oes_native = oracle.run_native(case)?;
    let oes_model = oracle.run_model(case, cfg.base_seed)?;

    let (oes_mir, oes_o3) = if cfg.oracle_mode == OracleMode::ThreeWay {
        (oracle.run_mir(case)?, oracle.run_o3(case)?)
    } else {
        (None, None)
    };

    // Fast path: 3-way compiler divergence check (even when native & x86-run agree on the compiled ELF!)
    if let Some(ref mir) = oes_mir {
        if !mir.matches(&oes_native) {
            return Ok(ComparisonOutcome {
                matched: false,
                oes_native,
                oes_model,
                oes_mir: Some(mir.clone()),
                oes_o3,
                triage: Some(TriageDecision {
                    class: TriageClass::CompilerOrAbiDivergence,
                    rule_cited: "Rule4:3WayMirVsNative".to_owned(),
                    reason: "Rattle MIR interpreter disagreed with compiled native ELF on a Defined program".to_owned(),
                    reproducible_runs: "1/1".to_owned(),
                }),
            });
        }
    }
    if let Some(ref o3) = oes_o3 {
        if !o3.matches(&oes_native) {
            return Ok(ComparisonOutcome {
                matched: false,
                oes_native,
                oes_model,
                oes_mir,
                oes_o3: Some(o3.clone()),
                triage: Some(TriageDecision {
                    class: TriageClass::CompilerOrAbiDivergence,
                    rule_cited: "Rule4:3WayO3VsBaseline".to_owned(),
                    reason: "O3 compiled ELF disagreed with baseline/dev native ELF".to_owned(),
                    reproducible_runs: "1/1".to_owned(),
                }),
            });
        }
    }

    if oes_native.matches(&oes_model) {
        return Ok(ComparisonOutcome {
            matched: true,
            oes_native,
            oes_model,
            oes_mir,
            oes_o3,
            triage: None,
        });
    }

    // Mismatch observed -> apply strict priority decision tree (Rules 1 -> 5).

    // RULE 1: HARNESS_NOISE (timeouts, unnormalized ASLR/clock, or < 3/3 native repeatability)
    if oes_native.termination == TerminationKind::TimedOut
        || oes_model.termination == TerminationKind::TimedOut
    {
        return Ok(ComparisonOutcome {
            matched: false,
            oes_native,
            oes_model,
            oes_mir,
            oes_o3,
            triage: Some(TriageDecision {
                class: TriageClass::HarnessNoise,
                rule_cited: "Rule1:Timeout".to_owned(),
                reason: "native or x86-run execution exceeded timeout_ms".to_owned(),
                reproducible_runs: "timeout".to_owned(),
            }),
        });
    }

    if case.launch.uses_clock_or_aslr || !case.launch.addr_no_randomize {
        // Confirm whether native itself is nondeterministic across 2 more runs
        let n2 = oracle.run_native(case)?;
        let n3 = oracle.run_native(case)?;
        if !oes_native.matches(&n2) || !oes_native.matches(&n3) {
            return Ok(ComparisonOutcome {
                matched: false,
                oes_native,
                oes_model,
                oes_mir,
                oes_o3,
                triage: Some(TriageDecision {
                    class: TriageClass::HarnessNoise,
                    rule_cited: "Rule1:NativeNondeterminismOrASLR".to_owned(),
                    reason: "native output varied across 3 consecutive runs (ASLR/clock/schedule noise)".to_owned(),
                    reproducible_runs: "1/3".to_owned(),
                }),
            });
        }
    } else {
        // Always require 3/3 native repeatability before blaming model
        let n2 = oracle.run_native(case)?;
        let n3 = oracle.run_native(case)?;
        if !oes_native.matches(&n2) || !oes_native.matches(&n3) {
            return Ok(ComparisonOutcome {
                matched: false,
                oes_native,
                oes_model,
                oes_mir,
                oes_o3,
                triage: Some(TriageDecision {
                    class: TriageClass::HarnessNoise,
                    rule_cited: "Rule1:NativeUnrepeatable".to_owned(),
                    reason: "native Linux execution failed 3/3 repeatability check".to_owned(),
                    reproducible_runs: "<3/3".to_owned(),
                }),
            });
        }
    }

    // RULE 2: RUNNER_CHOICE_OR_LIMITATION
    if oes_model.termination == TerminationKind::RunnerStopped125 {
        return Ok(ComparisonOutcome {
            matched: false,
            oes_native,
            oes_model,
            oes_mir,
            oes_o3,
            triage: Some(TriageDecision {
                class: TriageClass::RunnerChoiceOrLimitation,
                rule_cited: "Rule2:X86RunExit125".to_owned(),
                reason: "x86-run stopped with exit status 125 (unmodeled instruction, syscall, or bad pointer per x86-run/README.md#L9)".to_owned(),
                reproducible_runs: "3/3".to_owned(),
            }),
        });
    }

    for &sysno in &case.launch.declared_syscalls {
        if let Some((name, cite)) = details_md_excluded_syscall(sysno) {
            return Ok(ComparisonOutcome {
                matched: false,
                oes_native,
                oes_model,
                oes_mir,
                oes_o3,
                triage: Some(TriageDecision {
                    class: TriageClass::RunnerChoiceOrLimitation,
                    rule_cited: format!("Rule2:{cite}:{name}"),
                    reason: format!(
                        "test exercises syscall `{name}` (#{sysno}), explicitly excluded/refused by x86-run ({cite})"
                    ),
                    reproducible_runs: "3/3".to_owned(),
                }),
            });
        }
    }

    // Check single-transfer > 8 MiB exclusion (`DETAILS.md#L38`)
    if case.stdin.len() > 8 * 1024 * 1024 {
        return Ok(ComparisonOutcome {
            matched: false,
            oes_native,
            oes_model,
            oes_mir,
            oes_o3,
            triage: Some(TriageDecision {
                class: TriageClass::RunnerChoiceOrLimitation,
                rule_cited: "Rule2:DETAILS.md#L38:Max8MiBTransfer".to_owned(),
                reason: "input exceeds x86-run 8 MiB single-transfer cap".to_owned(),
                reproducible_runs: "3/3".to_owned(),
            }),
        });
    }

    // One-sided simulation check (`CLAIM.md#L3`): sweep additional x86-run seeds.
    // If ANY seed produces a Run matching OES_real, one-sided simulation holds!
    let extra_seeds = cfg.x86_run_seeds.saturating_sub(1);
    for k in 1..=extra_seeds {
        let alt_seed = cfg.base_seed.wrapping_add(k as u64);
        let alt = oracle.run_model(case, alt_seed)?;
        if oes_native.matches(&alt) {
            return Ok(ComparisonOutcome {
                matched: false,
                oes_native,
                oes_model,
                oes_mir,
                oes_o3,
                triage: Some(TriageDecision {
                    class: TriageClass::RunnerChoiceOrLimitation,
                    rule_cited: "Rule2:CLAIM.md#OneSidedSimulationSeedMatch".to_owned(),
                    reason: format!(
                        "x86-run seed {alt_seed} matched native OES (one-sided simulation holds; divergence was runner Pick choice)"
                    ),
                    reproducible_runs: "3/3".to_owned(),
                }),
            });
        }
    }

    // RULE 3: ASSUMPTION_VIOLATION_OR_KERNEL_DRIFT
    if let Some(ref u_act) = case.launch.triggers_undefined_act {
        return Ok(ComparisonOutcome {
            matched: false,
            oes_native,
            oes_model,
            oes_mir,
            oes_o3,
            triage: Some(TriageDecision {
                class: TriageClass::AssumptionViolationOrKernelDrift,
                rule_cited: format!("Rule3:CLAIM.md#{u_act}"),
                reason: format!("test intentionally triggered undefined act / broken assumption `{u_act}`"),
                reproducible_runs: "3/3".to_owned(),
            }),
        });
    }

    if let Some(errata_reason) = check_host_errata_or_nan_drift(&host, case) {
        return Ok(ComparisonOutcome {
            matched: false,
            oes_native,
            oes_model,
            oes_mir,
            oes_o3,
            triage: Some(TriageDecision {
                class: TriageClass::AssumptionViolationOrKernelDrift,
                rule_cited: "Rule3:x86/ERRATA.md".to_owned(),
                reason: errata_reason,
                reproducible_runs: "3/3".to_owned(),
            }),
        });
    }

    if case.launch.kernel_version_sensitive
        && !host.is_linux_6_18_model_window()
        && host.kernel_profile == KernelProfile::HostBestEffort
    {
        return Ok(ComparisonOutcome {
            matched: false,
            oes_native,
            oes_model,
            oes_mir,
            oes_o3,
            triage: Some(TriageDecision {
                class: TriageClass::AssumptionViolationOrKernelDrift,
                rule_cited: "Rule3:CLAIM.md#Linux6.18Drift".to_owned(),
                reason: format!(
                    "kernel-version-sensitive divergence on host kernel '{}' outside modeled Linux 6.18.63-6.18.66 window",
                    host.uname_release
                ),
                reproducible_runs: "3/3".to_owned(),
            }),
        });
    }

    // RULE 5: TRUE_MODEL_DIVERGENCE (verify 5/5 total determinism before promotion!)
    let n4 = oracle.run_native(case)?;
    let n5 = oracle.run_native(case)?;
    if !oes_native.matches(&n4) || !oes_native.matches(&n5) {
        return Ok(ComparisonOutcome {
            matched: false,
            oes_native,
            oes_model,
            oes_mir,
            oes_o3,
            triage: Some(TriageDecision {
                class: TriageClass::HarnessNoise,
                rule_cited: "Rule1:Failed5of5PromotionCheck".to_owned(),
                reason: "native execution diverged on runs 4-5 during 5/5 promotion check".to_owned(),
                reproducible_runs: "<5/5".to_owned(),
            }),
        });
    }

    Ok(ComparisonOutcome {
        matched: false,
        oes_native,
        oes_model,
        oes_mir,
        oes_o3,
        triage: Some(TriageDecision {
            class: TriageClass::TrueModelDivergence,
            rule_cited: "Rule5:TrueModelDivergence".to_owned(),
            reason: format!(
                "Deterministic single/multi-run ELF diverged between native Linux ('{}') and x86-run across {} seed(s) with all L1-L21/U1-U13 preconditions satisfied",
                host.uname_release,
                cfg.x86_run_seeds.max(1)
            ),
            reproducible_runs: "5/5".to_owned(),
        }),
    })
}

fn check_host_errata_or_nan_drift(host: &HostFingerprint, case: &FuzzCase) -> Option<String> {
    if host.cpu_vendor == "AuthenticAMD" && case.launch.uses_amd_fma_or_avx512_nan {
        return Some(
            "AMD processor executing FMA/AVX-512 NaN payload test (model assumes Intel N28/N30 choice per THREAT_MODEL_DETAILS.md#L40)".to_owned(),
        );
    }
    if host.cpu_vendor == "AuthenticAMD" {
        let m = host.cpu_model_name.to_ascii_lowercase();
        if m.contains("zen 1") || m.contains("ryzen 1") {
            return Some(
                "AMD Zen 1 host has unmitigated errata (1021/1033/1049/1091/1095 per x86/docs/ERRATA.md#L75)".to_owned(),
            );
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::Sha256Digest;
    use crate::types::{LaunchManifest, ObservedExecutionSummary, SandboxMode, TargetClass};
    use std::cell::Cell;
    use std::collections::BTreeMap;

    struct ScriptedOracle {
        host: HostFingerprint,
        native_seq: Vec<ObservedExecutionSummary>,
        model_by_seed: Vec<(u64, ObservedExecutionSummary)>,
        mir: Option<ObservedExecutionSummary>,
        calls: Cell<usize>,
    }

    impl ScriptedOracle {
        fn oes(code: i32, out: &[u8]) -> ObservedExecutionSummary {
            ObservedExecutionSummary::from_raw(
                TerminationKind::Exited(code),
                out.to_vec(),
                Vec::new(),
                Sha256Digest::of(b""),
                Some(100),
            )
        }
    }

    impl OracleBackend for ScriptedOracle {
        fn host_fingerprint(&self) -> HostFingerprint {
            self.host.clone()
        }
        fn run_native(&self, _case: &FuzzCase) -> Result<ObservedExecutionSummary, FuzzError> {
            let i = self.calls.get();
            self.calls.set(i + 1);
            Ok(self.native_seq[i.min(self.native_seq.len() - 1)].clone())
        }
        fn run_model(&self, _case: &FuzzCase, seed: u64) -> Result<ObservedExecutionSummary, FuzzError> {
            for (s, o) in &self.model_by_seed {
                if *s == seed {
                    return Ok(o.clone());
                }
            }
            Ok(self.model_by_seed[0].1.clone())
        }
        fn run_mir(&self, _case: &FuzzCase) -> Result<Option<ObservedExecutionSummary>, FuzzError> {
            Ok(self.mir.clone())
        }
    }

    fn linux_618_host() -> HostFingerprint {
        HostFingerprint {
            uname_release: "6.18.66".to_owned(),
            arch: "x86_64".to_owned(),
            cpu_vendor: "GenuineIntel".to_owned(),
            cpu_model_name: "Intel Xeon".to_owned(),
            cpu_flags_subset: vec!["avx2".to_owned(), "fma".to_owned()],
            microcode_rev: "0x1".to_owned(),
            kernel_profile: KernelProfile::Linux6_18_66,
            sandbox_mode: SandboxMode::Vm,
        }
    }

    fn dummy_case(launch: LaunchManifest) -> FuzzCase {
        FuzzCase {
            id: "canary".to_owned(),
            target_class: TargetClass::T1SyscallsAndErrors,
            elf_bytes: vec![0x7f, b'E', b'L', b'F'],
            launch,
            stdin: b"hi".to_vec(),
            box_init: BTreeMap::new(),
            claim_refs: vec!["x86-user/CLAIM.md#Calls".to_owned()],
            source_note: None,
        }
    }

    #[test]
    fn canary_1_true_model_divergence_reproduces_5_of_5() {
        let oracle = ScriptedOracle {
            host: linux_618_host(),
            native_seq: vec![ScriptedOracle::oes(0, b"real-linux-ok")],
            model_by_seed: vec![(1, ScriptedOracle::oes(1, b"model-err"))],
            mir: None,
            calls: Cell::new(0),
        };
        let out = evaluate_case(&oracle, &dummy_case(LaunchManifest::default()), TriageConfig::default())
            .expect("eval");
        assert!(!out.matched);
        assert_eq!(
            out.triage.expect("triage").class,
            TriageClass::TrueModelDivergence
        );
    }

    #[test]
    fn canary_2_runner_exit_125_and_refused_calls_classified_as_runner_limitation() {
        let model_125 = ObservedExecutionSummary::from_raw(
            TerminationKind::RunnerStopped125,
            Vec::new(),
            b"system call io_uring_setup cannot be passed to the host".to_vec(),
            Sha256Digest::of(b""),
            None,
        );
        let oracle = ScriptedOracle {
            host: linux_618_host(),
            native_seq: vec![ScriptedOracle::oes(0, b"ok")],
            model_by_seed: vec![(1, model_125)],
            mir: None,
            calls: Cell::new(0),
        };
        let out = evaluate_case(&oracle, &dummy_case(LaunchManifest::default()), TriageConfig::default())
            .expect("eval");
        assert_eq!(
            out.triage.expect("triage").class,
            TriageClass::RunnerChoiceOrLimitation
        );

        // Also test signalfd (#282) without exit 125
        let mut launch = LaunchManifest::default();
        launch.declared_syscalls.insert(282);
        let oracle2 = ScriptedOracle {
            host: linux_618_host(),
            native_seq: vec![ScriptedOracle::oes(0, b"ok")],
            model_by_seed: vec![(1, ScriptedOracle::oes(1, b"ENOSYS"))],
            mir: None,
            calls: Cell::new(0),
        };
        let out2 = evaluate_case(&oracle2, &dummy_case(launch), TriageConfig::default()).expect("eval");
        assert_eq!(
            out2.triage.expect("triage").class,
            TriageClass::RunnerChoiceOrLimitation
        );
    }

    #[test]
    fn canary_3_aslr_nondeterminism_classified_as_harness_noise() {
        let launch = LaunchManifest {
            addr_no_randomize: false,
            ..LaunchManifest::default()
        };
        let oracle = ScriptedOracle {
            host: linux_618_host(),
            native_seq: vec![
                ScriptedOracle::oes(0, b"0x7ffd11110000"),
                ScriptedOracle::oes(0, b"0x7ffd22220000"),
                ScriptedOracle::oes(0, b"0x7ffd33330000"),
            ],
            model_by_seed: vec![(1, ScriptedOracle::oes(0, b"0x7fff00000000"))],
            mir: None,
            calls: Cell::new(0),
        };
        let out = evaluate_case(&oracle, &dummy_case(launch), TriageConfig::default()).expect("eval");
        assert_eq!(out.triage.expect("triage").class, TriageClass::HarnessNoise);
    }

    #[test]
    fn canary_4_non_6_18_kernel_drift_classified_correctly() {
        let mut host = linux_618_host();
        host.uname_release = "6.8.0-45-generic".to_owned();
        host.kernel_profile = KernelProfile::HostBestEffort;
        let launch = LaunchManifest {
            kernel_version_sensitive: true,
            ..LaunchManifest::default()
        };

        let oracle = ScriptedOracle {
            host,
            native_seq: vec![ScriptedOracle::oes(0, b"6.8-behavior")],
            model_by_seed: vec![(1, ScriptedOracle::oes(0, b"6.18-behavior"))],
            mir: None,
            calls: Cell::new(0),
        };
        let out = evaluate_case(&oracle, &dummy_case(launch), TriageConfig::default()).expect("eval");
        assert_eq!(
            out.triage.expect("triage").class,
            TriageClass::AssumptionViolationOrKernelDrift
        );
    }

    #[test]
    fn one_sided_simulation_multi_seed_match_avoids_false_positive() {
        let oracle = ScriptedOracle {
            host: linux_618_host(),
            native_seq: vec![ScriptedOracle::oes(0, b"branch-B")],
            model_by_seed: vec![
                (1, ScriptedOracle::oes(0, b"branch-A")),
                (2, ScriptedOracle::oes(0, b"branch-B")),
            ],
            mir: None,
            calls: Cell::new(0),
        };
        let out = evaluate_case(&oracle, &dummy_case(LaunchManifest::default()), TriageConfig::default())
            .expect("eval");
        assert_eq!(
            out.triage.expect("triage").class,
            TriageClass::RunnerChoiceOrLimitation
        );
    }

    #[test]
    fn three_way_mir_divergence_classified_as_compiler_bug() {
        let oracle = ScriptedOracle {
            host: linux_618_host(),
            native_seq: vec![ScriptedOracle::oes(0, b"wrong-compiled")],
            model_by_seed: vec![(1, ScriptedOracle::oes(0, b"wrong-compiled"))],
            mir: Some(ScriptedOracle::oes(0, b"right-mir")),
            calls: Cell::new(0),
        };
        let cfg = TriageConfig {
            oracle_mode: OracleMode::ThreeWay,
            ..Default::default()
        };
        let out = evaluate_case(&oracle, &dummy_case(LaunchManifest::default()), cfg).expect("eval");
        assert_eq!(
            out.triage.expect("triage").class,
            TriageClass::CompilerOrAbiDivergence
        );
    }
}
