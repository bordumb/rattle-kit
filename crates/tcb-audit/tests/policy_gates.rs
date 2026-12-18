//! Complete 12-fixture negative/positive policy-gate test suite (Spec 1 §5),
//! CLI end-to-end determinism/diff tests, and upstream `../rattle` sanity checks.

use rattle_tcb_audit::antt::{parse_antt_core_output, parse_antt_report_json, parse_soundness_record_open_rows};
use rattle_tcb_audit::bazel::{parse_aquery_json, parse_verdict_axioms};
use rattle_tcb_audit::elf::{build_synthetic_elf64, inspect_elf64};
use rattle_tcb_audit::evaluate::evaluate_audit;
use rattle_tcb_audit::hazards::{parse_guarantee_antt, scan_rattle_rt, scan_spec_antt};
use rattle_tcb_audit::io::{load_offline_inputs, scan_source_tree, OfflineOptions};
use rattle_tcb_audit::policy::PolicyConfig;
use rattle_tcb_audit::render::{diff_report_json, render_json, render_markdown};
use rattle_tcb_audit::sha256::Sha256Digest;
use rattle_tcb_audit::types::*;
use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture_dir(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(rel)
}

fn clean_baseline_inputs() -> RawAuditInputs {
    let opts = OfflineOptions {
        target: "//tests/programs/allowing/frugal:frugal".to_owned(),
        bundle_dir: Some(fixture_dir("clean_frugal")),
        binary: None,
        verdict_axioms: None,
        antt_report: None,
        aquery_json: None,
        guarantee_file: None,
        deterministic: true,
    };
    load_offline_inputs(&opts).expect("clean_frugal fixture must load cleanly")
}

fn strict_policy() -> PolicyConfig {
    let text = std::fs::read_to_string(fixture_dir("strict_zero.toml")).expect("strict_zero.toml");
    PolicyConfig::parse_toml_str(&text).expect("valid strict_zero.toml")
}

#[test]
fn fixture_01_proved_false_fails_exit_10() {
    let mut inputs = clean_baseline_inputs();
    inputs.bazel = parse_aquery_json(
        r#"{"actions":[{"mnemonic":"RattleLink","arguments":["link","--unproved","--crate-name","app"]}]}"#,
        "//app:app",
    )
    .expect("aquery");

    let report = evaluate_audit(&inputs, &strict_policy());
    assert_eq!(report.proof_acceptance.status, ProofAcceptanceStatus::Unproved);
    assert_eq!(report.policy_evaluation.exit_code, ExitCode::PolicyFailProofOrCache);
    assert!(!report.policy_evaluation.passed);
}

#[test]
fn fixture_02_unproved_module_fails_exit_10() {
    let mut inputs = clean_baseline_inputs();
    inputs.bazel.unproved_modules.insert("mod_a".to_owned());

    let report = evaluate_audit(&inputs, &strict_policy());
    assert_eq!(report.proof_acceptance.status, ProofAcceptanceStatus::PartialUnproved);
    assert_eq!(report.policy_evaluation.exit_code, ExitCode::PolicyFailProofOrCache);
}

#[test]
fn fixture_03_checked_take_fails_exit_10() {
    let mut inputs = clean_baseline_inputs();
    inputs.bazel = parse_aquery_json(
        r#"{"actions":[
            {"mnemonic":"RattleTake","arguments":["--crate-name","core"]},
            {"mnemonic":"RattleVerdict","arguments":["verdict","--crate-name","frugal","-O3"]}
        ]}"#,
        "//tests/programs/allowing/frugal:frugal",
    )
    .expect("aquery");

    let report = evaluate_audit(&inputs, &strict_policy());
    assert!(report.proof_acceptance.used_checked_take);
    assert_eq!(report.proof_acceptance.status, ProofAcceptanceStatus::PrecheckedTake);
    assert_eq!(report.policy_evaluation.exit_code, ExitCode::PolicyFailProofOrCache);
}

#[test]
fn fixture_04_dirty_antt_cache_fails_exit_10() {
    let mut inputs = clean_baseline_inputs();
    inputs.antt_report = Some(
        parse_antt_report_json(
            r#"{
                "antt":{"version":"0.1","kernel_build":"abc"},
                "verdict":"accepted",
                "exit_status":0,
                "trust":{"clean":false,"on_trust_by_module":[{"module":"std.Nat","items":1}]}
            }"#,
        )
        .expect("antt report"),
    );

    let report = evaluate_audit(&inputs, &strict_policy());
    assert_eq!(
        report.proof_acceptance.status,
        ProofAcceptanceStatus::AcceptedCachedOnTrust
    );
    assert_eq!(report.proof_acceptance.kernel_items_on_trust, 1);
    assert_eq!(report.policy_evaluation.exit_code, ExitCode::PolicyFailProofOrCache);
}

#[test]
fn fixture_05_rattle_join_fails_exit_10() {
    let mut inputs = clean_baseline_inputs();
    inputs.bazel = parse_aquery_json(
        r#"{"targets":[{"label":"//app:joined","ruleClass":"rattle_join"}],
            "actions":[{"mnemonic":"RattleLink","arguments":["link","--unproved","--image","app_image"]}]}"#,
        "//app:joined",
    )
    .expect("aquery");

    let report = evaluate_audit(&inputs, &strict_policy());
    assert!(report.proof_acceptance.used_rattle_join);
    assert_eq!(report.policy_evaluation.exit_code, ExitCode::PolicyFailProofOrCache);
}

#[test]
fn fixture_06_unreviewed_logic_axiom_fails_exit_11() {
    let mut inputs = clean_baseline_inputs();
    inputs.bazel.declared_logic_axioms.insert("Prim.Axiom.lem".to_owned());

    let report = evaluate_audit(&inputs, &strict_policy());
    assert_eq!(
        report.axiom_and_ffi_surface.status,
        AxiomSurfaceStatus::UnreviewedAxiomsPresent
    );
    assert_eq!(report.policy_evaluation.exit_code, ExitCode::PolicyFailNewAxiom);
}

#[test]
fn fixture_07_mutated_reviewed_axiom_hash_fails_exit_11() {
    let mut inputs = clean_baseline_inputs();
    let axioms_txt = "this verdict is conditional: its proofs may use these axioms\n\nPrim.Axiom.lem : (A : Type 0) -> A + (A -> Empty) -- mutated\n";
    inputs.bazel.declared_logic_axioms.insert("Prim.Axiom.lem".to_owned());
    inputs.bazel.expects_verdict_axioms_file = true;
    inputs.verdict_axioms = Some(parse_verdict_axioms("verdict.axioms", axioms_txt).expect("parse"));

    // Allowlist pins hash of the ORIGINAL statement, not the mutated one
    let orig_hash = Sha256Digest::of(b"Prim.Axiom.lem : (A : Type 0) -> A + (A -> Empty)").to_hex();
    let policy_toml = format!(
        r#"
schema_version = 1
[gates]
require_guarantee_pin = true
forbid_heap_oom_loophole = true
[allowed_axioms]
logic = [
  {{ name = "Prim.Axiom.lem", statement_sha256 = "{orig_hash}", reviewer = "alice" }},
]
"#
    );
    let policy = PolicyConfig::parse_toml_str(&policy_toml).expect("policy");
    let report = evaluate_audit(&inputs, &policy);
    assert_eq!(report.policy_evaluation.exit_code, ExitCode::PolicyFailNewAxiom);
    assert!(!report.axiom_and_ffi_surface.logic_axioms[0].reviewed);
}

#[test]
fn fixture_08_foreign_cc_deps_and_verdict_axioms_downgrades_to_mir_only() {
    let mut inputs = clean_baseline_inputs();
    let va_text = "\
this verdict is conditional: the program's MIR keeps `main`'s contract if these axioms hold

axiom app::ffi::foo, of the symbol `foo`
    unsafe extern \"C\" fn foo(x: u32) -> u32

Each also says that what it gives is valid at its type, and that it doesn't exit unless it is unconfined.
No theorem covers the executable. It also trusts the backend, the link, libc and all other code in the image.
";
    inputs.bazel.foreign_crates.insert("app".to_owned());
    inputs.bazel.declared_foreign_axioms.insert("app::ffi::foo".to_owned());
    inputs.bazel.expects_verdict_axioms_file = true;
    let parsed_va = parse_verdict_axioms("app.verdict.axioms", va_text).expect("va");
    let block_hash = parsed_va.foreign_axioms[0].block_sha256.to_hex();
    inputs.verdict_axioms = Some(parsed_va);

    // Under strict zero policy -> fails exit 11 (unreviewed axiom wins over exit 12)
    let strict_report = evaluate_audit(&inputs, &strict_policy());
    assert_eq!(
        strict_report.binary_refinement.status,
        BinaryRefinementStatus::MirOnlyForeign
    );
    assert_eq!(
        strict_report.policy_evaluation.exit_code,
        ExitCode::PolicyFailNewAxiom
    );

    // Even when the foreign axiom IS reviewed, require_full_executable_refinement triggers exit 12
    let policy_reviewed_toml = format!(
        r#"
schema_version = 1
[gates]
require_full_executable_refinement = true
require_guarantee_pin = true
[allowed_axioms]
foreign = [
  {{ symbol = "app::ffi::foo", crate = "app", verdict_block_sha256 = "{block_hash}" }},
]
[allowed_foreign_linkage]
allowed_foreign_crates = ["app"]
"#
    );
    let reviewed_policy = PolicyConfig::parse_toml_str(&policy_reviewed_toml).expect("policy");
    let report2 = evaluate_audit(&inputs, &reviewed_policy);
    assert_eq!(
        report2.binary_refinement.status,
        BinaryRefinementStatus::MirOnlyForeign
    );
    assert_eq!(
        report2.policy_evaluation.exit_code,
        ExitCode::PolicyFailBoundaryChange
    );
}

#[test]
fn fixture_09_dynamic_elf_libc_fails_exit_12() {
    let mut inputs = clean_baseline_inputs();
    let dyn_elf = build_synthetic_elf64(&["libc.so.6"], Some("/lib64/ld-linux-x86-64.so.2"));
    inputs.executable_sha256 = Some(Sha256Digest::of(&dyn_elf));
    inputs.elf_audit = Some(inspect_elf64(&dyn_elf).expect("dyn elf"));

    let report = evaluate_audit(&inputs, &strict_policy());
    assert!(
        !report
            .binary_refinement
            .elf_audit
            .as_ref()
            .expect("elf")
            .is_static_self_contained
    );
    assert_eq!(
        report.policy_evaluation.exit_code,
        ExitCode::PolicyFailBoundaryChange
    );
}

#[test]
fn fixture_10_spec_importing_lemmas_fails_exit_13() {
    let mut inputs = clean_baseline_inputs();
    inputs.static_hazards.extend(scan_spec_antt(
        "specs/Lib.antt",
        "from Rattle.foo.specs.Lemmas.Auto use auto\n",
    ));

    let report = evaluate_audit(&inputs, &strict_policy());
    assert_eq!(
        report.static_and_contract_hazards.status,
        HazardStatus::BlockingHazards
    );
    assert_eq!(
        report.policy_evaluation.exit_code,
        ExitCode::PolicyFailStaticHazard
    );
    assert!(report
        .static_and_contract_hazards
        .findings
        .iter()
        .any(|f| f.id == HazardKind::SpecImportsLemmas));
}

#[test]
fn fixture_11_pattern_binding_const_fails_exit_13() {
    let mut inputs = clean_baseline_inputs();
    let (hazards, _) = scan_rattle_rt(
        "src/lib.rt",
        "fn f(x: Option<u8>) -> bool\n    ensures { elim x [ Some LIMIT ↦ true | None ↦ false ] }\n{ true }\n",
    );
    inputs.static_hazards.extend(hazards);

    let report = evaluate_audit(&inputs, &strict_policy());
    assert_eq!(
        report.policy_evaluation.exit_code,
        ExitCode::PolicyFailStaticHazard
    );
    assert!(report
        .static_and_contract_hazards
        .findings
        .iter()
        .any(|f| f.id == HazardKind::PatternBindingConst));
}

#[test]
fn fixture_12_clean_frugal_passes_exit_0_and_is_byte_deterministic() {
    let bin = env!("CARGO_BIN_EXE_rattle-tcb-audit");
    let tmp = std::env::temp_dir().join("rattle_tcb_audit_fixture_12");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    let r1 = tmp.join("r1.json");
    let r2 = tmp.join("r2.json");
    let md1 = tmp.join("r1.md");
    let md2 = tmp.join("r2.md");

    for (j, m) in [(&r1, &md1), (&r2, &md2)] {
        let out = Command::new(bin)
            .args([
                "audit",
                "--mode",
                "offline",
                "--deterministic",
                "--bundle-dir",
                fixture_dir("clean_frugal").to_str().expect("utf8"),
                "--policy",
                fixture_dir("strict_zero.toml").to_str().expect("utf8"),
                "--out-json",
                j.to_str().expect("utf8"),
                "--out-md",
                m.to_str().expect("utf8"),
            ])
            .output()
            .expect("run rattle-tcb-audit");
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let j1 = std::fs::read_to_string(&r1).expect("r1");
    let j2 = std::fs::read_to_string(&r2).expect("r2");
    assert_eq!(j1, j2, "deterministic JSON must be byte-identical");

    let m1 = std::fs::read_to_string(&md1).expect("md1");
    let m2 = std::fs::read_to_string(&md2).expect("md2");
    assert_eq!(m1, m2, "deterministic Markdown must be byte-identical");
    assert!(m1.contains("## 6. Not Proved / Out of Scope"));

    // Clean diff against itself exits 0
    let diff_out = Command::new(bin)
        .args([
            "diff",
            "--baseline",
            r1.to_str().expect("utf8"),
            "--current",
            r2.to_str().expect("utf8"),
        ])
        .output()
        .expect("run diff");
    assert_eq!(diff_out.status.code(), Some(0));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_validate_policy_and_diff_detect_regressions() {
    let bin = env!("CARGO_BIN_EXE_rattle-tcb-audit");
    let ok = Command::new(bin)
        .args([
            "validate-policy",
            fixture_dir("strict_zero.toml").to_str().expect("utf8"),
        ])
        .output()
        .expect("validate-policy");
    assert_eq!(ok.status.code(), Some(0));

    // Diff clean vs unreviewed-axiom report detects added logic axiom
    let clean = evaluate_audit(&clean_baseline_inputs(), &strict_policy());
    let mut regressed_inputs = clean_baseline_inputs();
    regressed_inputs
        .bazel
        .declared_logic_axioms
        .insert("Prim.Axiom.ac".to_owned());
    let regressed = evaluate_audit(&regressed_inputs, &strict_policy());

    let diff = diff_report_json(&render_json(&clean), &render_json(&regressed)).expect("diff");
    assert!(diff.has_regressions);
    assert_eq!(diff.added_logic_axioms, vec!["Prim.Axiom.ac"]);
    let md = diff.to_markdown();
    assert!(md.contains("Prim.Axiom.ac"));
    assert!(render_markdown(&regressed).contains("Prim.Axiom.ac"));
}

#[test]
fn multi_gate_failure_uses_lowest_exit_code_priority() {
    let mut inputs = clean_baseline_inputs();
    inputs.bazel.declared_logic_axioms.insert("Prim.Axiom.lem".to_owned()); // 11
    inputs.static_hazards.extend(scan_spec_antt(
        "specs/Lib.antt",
        "from Rattle.foo.specs.Lemmas.Auto use auto\n",
    )); // 13
    inputs.antt_core = Some(parse_antt_core_output(1, "refused\n", Some("both"), None)); // 10

    let report = evaluate_audit(&inputs, &strict_policy());
    assert!(report.policy_evaluation.failed_gates.len() >= 3);
    assert_eq!(
        report.policy_evaluation.exit_code,
        ExitCode::PolicyFailProofOrCache
    );
}

#[test]
fn upstream_sibling_rattle_smoke_checks_when_present() {
    let sibling = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../rattle");
    if !sibling.is_dir() {
        return;
    }

    // 1. Parse real upstream antt/docs/soundness-record.md open rows
    let sr_path = sibling.join("antt/docs/soundness-record.md");
    if sr_path.is_file() {
        let md = std::fs::read_to_string(&sr_path).expect("read soundness-record.md");
        let rows = parse_soundness_record_open_rows(&md);
        assert_eq!(
            rows,
            vec!["C104", "C116", "C117", "C125", "C93", "E273", "E280", "E291"]
        );
    }

    // 2. Scan real upstream frugal and cat crates for zero false positives
    for rel in ["rattle/tests/programs/allowing/frugal", "rattle/tests/programs/cat"] {
        let crate_dir = sibling.join(rel);
        if crate_dir.is_dir() {
            let mut inputs = RawAuditInputs::default();
            scan_source_tree(&crate_dir, &crate_dir, &mut inputs).expect("scan upstream crate");
            assert!(
                inputs.static_hazards.is_empty(),
                "unexpected false positive on upstream {rel}: {:?}",
                inputs.static_hazards
            );
            if rel.ends_with("frugal") {
                assert!(inputs.source_posture.main_excludes_heap_oom);
                let g = inputs.guarantee_pin.expect("frugal Guarantee.antt");
                assert!(g.present && g.checked_by_refl);
            }
            if rel.ends_with("cat") {
                assert!(inputs.source_posture.main_never_panics);
                assert!(inputs.source_posture.main_has_io_contract);
            }
        }
    }

    // 3. Direct parse check on frugal Guarantee.antt
    let g_path = sibling.join("rattle/tests/programs/allowing/frugal/proofs/Guarantee.antt");
    if g_path.is_file() {
        let g = parse_guarantee_antt(
            "proofs/Guarantee.antt",
            &std::fs::read_to_string(&g_path).expect("read Guarantee.antt"),
        );
        assert!(g.checked_by_refl);
    }

    // 4. `scan-tree` CLI smoke check on upstream library/std (UTF-8 panic-free + zero blocking NEW_IN_PRECONDITION false positives)
    let std_dir = sibling.join("rattle/library/std");
    if std_dir.is_dir() {
        let bin = env!("CARGO_BIN_EXE_rattle-tcb-audit");
        let out = Command::new(bin)
            .args(["scan-tree", "--dir", std_dir.to_str().expect("utf8")])
            .output()
            .expect("run scan-tree");
        assert_eq!(out.status.code(), Some(0));
        let stdout = String::from_utf8(out.stdout).expect("utf8");
        assert!(!stdout.contains("\"NEW_IN_PRECONDITION\""));
        assert!(!stdout.contains("\"PATTERN_BINDING_CONST\""));
    }
}
