//! End-to-end Spec 3 integration suite:
//! - 4-canary campaign verification (exit codes 0, 10, 11)
//! - Triage-preserving delta minimizer shrink & safety tests
//! - Self-contained reproducer bundle (`repro.json`, `launch.json`, `diff.json`, `replay.sh`) round-trip
//! - CLI validation & fail-closed sandbox enforcement

use rattle_diff_fuzz::campaign::{run_campaign, CampaignConfig};
use rattle_diff_fuzz::json::{parse_json, JsonValue};
use rattle_diff_fuzz::oracle::OracleBackend;
use rattle_diff_fuzz::repro::{load_repro_bundle, minimize_case, write_repro_bundle};
use rattle_diff_fuzz::sha256::Sha256Digest;
use rattle_diff_fuzz::triage::{evaluate_case, TriageConfig};
use rattle_diff_fuzz::types::*;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

struct SubstringTriggerOracle {
    host: HostFingerprint,
    /// Triggers `TRUE_MODEL_DIVERGENCE` whenever `stdin` contains `needle`.
    needle: Vec<u8>,
    /// Optional secondary trigger causing exit 125 (to verify minimizer refuses triage drift!).
    exit125_if_empty: bool,
    mir_override: Option<Vec<u8>>,
    flaky_native: bool,
    calls: Cell<usize>,
}

impl SubstringTriggerOracle {
    fn oes(term: TerminationKind, out: &[u8]) -> ObservedExecutionSummary {
        ObservedExecutionSummary::from_raw(
            term,
            out.to_vec(),
            Vec::new(),
            Sha256Digest::of(b""),
            Some(250),
        )
    }
}

impl OracleBackend for SubstringTriggerOracle {
    fn host_fingerprint(&self) -> HostFingerprint {
        self.host.clone()
    }

    fn run_native(&self, _case: &FuzzCase) -> Result<ObservedExecutionSummary, FuzzError> {
        let i = self.calls.get();
        self.calls.set(i + 1);
        if self.flaky_native {
            let msg = format!("aslr=0x{:x}", 0x7ffd_0000 + i * 0x1000);
            return Ok(Self::oes(TerminationKind::Exited(0), msg.as_bytes()));
        }
        Ok(Self::oes(TerminationKind::Exited(0), b"native-ok"))
    }

    fn run_model(&self, case: &FuzzCase, _seed: u64) -> Result<ObservedExecutionSummary, FuzzError> {
        if self.exit125_if_empty && case.stdin.is_empty() {
            return Ok(Self::oes(TerminationKind::RunnerStopped125, b"stopped"));
        }
        let hits_needle = !self.needle.is_empty()
            && case
                .stdin
                .windows(self.needle.len())
                .any(|w| w == self.needle.as_slice());
        if hits_needle {
            Ok(Self::oes(TerminationKind::Exited(1), b"model-diverged"))
        } else {
            Ok(Self::oes(TerminationKind::Exited(0), b"native-ok"))
        }
    }

    fn run_mir(&self, _case: &FuzzCase) -> Result<Option<ObservedExecutionSummary>, FuzzError> {
        Ok(self
            .mir_override
            .as_ref()
            .map(|b| Self::oes(TerminationKind::Exited(0), b)))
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
        sandbox_mode: SandboxMode::Container,
    }
}

#[test]
fn delta_minimizer_shrinks_2048b_input_to_4b_trigger_without_triage_drift() {
    let oracle = SubstringTriggerOracle {
        host: linux_618_host(),
        needle: b"BUG!".to_vec(),
        exit125_if_empty: true, // Empty stdin produces RunnerChoiceOrLimitation (125) -> MUST be rejected!
        mir_override: None,
        flaky_native: false,
        calls: Cell::new(0),
    };

    let mut big_stdin = vec![b'A'; 1000];
    big_stdin.extend_from_slice(b"BUG!");
    big_stdin.extend_from_slice(&vec![b'Z'; 1044]);

    let mut box_init = BTreeMap::new();
    box_init.insert("junk1.txt".to_owned(), b"unused1".to_vec());
    box_init.insert("junk2.txt".to_owned(), b"unused2".to_vec());

    let launch = LaunchManifest {
        argv: vec!["--unused-1".to_owned(), "--unused-2".to_owned()],
        ..LaunchManifest::default()
    };

    let case = FuzzCase {
        id: "t1-big".to_owned(),
        target_class: TargetClass::T1SyscallsAndErrors,
        elf_bytes: vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0],
        launch,
        stdin: big_stdin,
        box_init,
        claim_refs: TargetClass::T1SyscallsAndErrors.default_claim_refs(),
        source_note: None,
    };

    let cfg = TriageConfig::default();
    let initial = evaluate_case(&oracle, &case, cfg).expect("initial eval");
    assert_eq!(
        initial.triage.as_ref().expect("triage").class,
        TriageClass::TrueModelDivergence
    );

    let min = minimize_case(&oracle, &case, &initial, cfg).expect("minimize");
    assert_eq!(min.case.stdin, b"BUG!");
    assert!(min.case.box_init.is_empty());
    assert!(min.case.launch.argv.is_empty());
    assert_eq!(min.minimized_size_bytes, 4);
    assert!(min.minimized_size_bytes < min.original_size_bytes);
    assert_eq!(
        min.outcome.triage.as_ref().expect("triage").class,
        TriageClass::TrueModelDivergence
    );

    // Emit reproducer bundle and verify full round-trip via load_repro_bundle
    let tmp = std::env::temp_dir().join("rattle_diff_fuzz_min_repro");
    write_repro_bundle(
        &tmp,
        "div-t1-canary-0001",
        &min,
        &oracle,
        &Sha256Digest::of(b"x86-run").to_hex(),
        "3237c1496bb7566637d2bacf51c67d8c984d4e56",
    )
    .expect("write bundle");

    for fname in [
        "repro.json",
        "launch.json",
        "stdin.bin",
        "program.elf",
        "diff.json",
        "replay.sh",
    ] {
        assert!(tmp.join(fname).is_file(), "missing {fname}");
    }

    let repro_doc = parse_json(&fs::read_to_string(tmp.join("repro.json")).expect("read"))
        .expect("parse repro.json");
    assert_eq!(
        repro_doc.get("schema_version").and_then(JsonValue::as_str),
        Some(REPRO_SCHEMA_VERSION)
    );
    assert_eq!(
        repro_doc.get("triage_class").and_then(JsonValue::as_str),
        Some("TRUE_MODEL_DIVERGENCE")
    );

    let loaded = load_repro_bundle(&tmp).expect("load_repro_bundle");
    assert_eq!(loaded.recorded_triage, TriageClass::TrueModelDivergence);
    assert_eq!(loaded.case.stdin, b"BUG!");
    let replayed = evaluate_case(&oracle, &loaded.case, cfg).expect("replay eval");
    assert_eq!(
        replayed.triage.expect("triage").class,
        loaded.recorded_triage
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn campaign_end_to_end_exits_10_on_canary_1_and_0_on_noise_and_11_on_3way_mir() {
    let tmp = std::env::temp_dir().join("rattle_diff_fuzz_campaign_test");
    let _ = fs::remove_dir_all(&tmp);

    let mut launch = LaunchManifest::default();
    launch.declared_syscalls.insert(25); // mremap

    let seed = FuzzCase {
        id: "t1-mremap".to_owned(),
        target_class: TargetClass::T1SyscallsAndErrors,
        elf_bytes: vec![0x7f, b'E', b'L', b'F'],
        launch,
        stdin: b"prefix-BUG!-suffix".to_vec(),
        box_init: BTreeMap::new(),
        claim_refs: TargetClass::T1SyscallsAndErrors.default_claim_refs(),
        source_note: None,
    };

    // 1. Canary 1: TRUE_MODEL_DIVERGENCE -> exit 10 + reproducer emitted
    let oracle_div = SubstringTriggerOracle {
        host: linux_618_host(),
        needle: b"BUG!".to_vec(),
        exit125_if_empty: false,
        mir_override: None,
        flaky_native: false,
        calls: Cell::new(0),
    };
    let cfg = CampaignConfig {
        master_seed: 20261218,
        max_runs: 3,
        max_seconds: None,
        triage: TriageConfig::default(),
        x86_run_sha256: Sha256Digest::of(b"x86-run").to_hex(),
        rattle_commit: "3237c1496bb7566637d2bacf51c67d8c984d4e56".to_owned(),
    };
    let (sum1, exit1) =
        run_campaign(&oracle_div, std::slice::from_ref(&seed), &cfg, &tmp.join("c1")).expect("c1");
    assert_eq!(exit1, ExitCode::TrueModelDivergence);
    assert!(!sum1.reproducers_written.is_empty());
    assert!(tmp.join("c1/triage_summary.json").is_file());

    // 2. Canary 3: HARNESS_NOISE (flaky ASLR native output) -> exit 0
    let oracle_noise = SubstringTriggerOracle {
        host: linux_618_host(),
        needle: b"BUG!".to_vec(),
        exit125_if_empty: false,
        mir_override: None,
        flaky_native: true,
        calls: Cell::new(0),
    };
    let (sum2, exit2) =
        run_campaign(&oracle_noise, std::slice::from_ref(&seed), &cfg, &tmp.join("c2")).expect("c2");
    assert_eq!(exit2, ExitCode::Clean);
    assert!(sum2.reproducers_written.is_empty());
    assert!(sum2.by_triage.contains_key("HARNESS_NOISE"));

    // 3. 3-way MIR mismatch -> exit 11 (COMPILER_OR_ABI_DIVERGENCE)
    let oracle_mir = SubstringTriggerOracle {
        host: linux_618_host(),
        needle: b"NEVER_MATCH".to_vec(),
        exit125_if_empty: false,
        mir_override: Some(b"mir-expected-output".to_vec()),
        flaky_native: false,
        calls: Cell::new(0),
    };
    let mut cfg3 = cfg.clone();
    cfg3.triage.oracle_mode = OracleMode::ThreeWay;
    cfg3.max_runs = 1;
    let (sum3, exit3) = run_campaign(&oracle_mir, &[seed], &cfg3, &tmp.join("c3")).expect("c3");
    assert_eq!(exit3, ExitCode::CompilerOrAbiDivergence);
    assert_eq!(sum3.reproducers_written.len(), 1);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_refuses_missing_sandbox_and_prints_version() {
    let bin = env!("CARGO_BIN_EXE_rattle-diff-fuzz");
    let v = Command::new(bin).arg("--version").output().expect("version");
    assert_eq!(v.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&v.stdout).contains(REPRO_SCHEMA_VERSION));

    // Must fail closed with exit 2 when --sandbox is omitted
    let missing_sb = Command::new(bin)
        .args([
            "run",
            "--x86-run",
            "/nonexistent",
            "--corpus-dir",
            "/nonexistent",
            "--out-dir",
            "/tmp/nope",
        ])
        .output()
        .expect("run");
    assert_eq!(missing_sb.status.code(), Some(2));
}
