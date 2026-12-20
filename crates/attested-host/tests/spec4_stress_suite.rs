//! Integration tests for all 6 Spec 4 breakage-hunting & stress additions:
//! 1. 4-way & 1-byte chunked-pipe differential oracle (`diff_harness`)
//! 2. Composed-guarantee (`limited_to` x `always io` x `Guarantee.antt`) baseline audit
//! 3. Automated 8-mutation kill-rate matrix (`mutations` + `rattle-tcb-audit`)
//! 4. Adversarial runtime-precondition harness (`runtime_stress`)
//! 5. Side-by-side pure vs. FFI contrast audit (`core/attested_policy` vs `core/attested_policy_ffi`)
//! 6. Host kernel/CPU portability probe CLI (`portability` / `probe-host`)

use rattle_attested_host::diff_harness::{generate_adversarial_corpus, run_policy_diff_matrix};
use rattle_attested_host::json::parse_json;
use rattle_attested_host::mutations::{
    apply_mutation_to_copy, spec4_mutation_catalog, ExpectedKiller,
};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn workspace_bin(name: &str) -> PathBuf {
    let exe_dir = std::env::current_exe()
        .expect("current_exe")
        .parent()
        .expect("deps/")
        .parent()
        .expect("profile/")
        .to_path_buf();
    let candidate = exe_dir.join(name);
    if candidate.is_file() {
        return candidate;
    }
    let status = Command::new(env!("CARGO"))
        .args(["build", "--release", "--bin", name])
        .current_dir(workspace_root())
        .status()
        .expect("build bin");
    assert!(status.success());
    workspace_root().join("target/release").join(name)
}

fn reference_core_bin() -> PathBuf {
    let exe_dir = std::env::current_exe()
        .expect("current_exe")
        .parent()
        .expect("deps/")
        .parent()
        .expect("profile/")
        .to_path_buf();
    let ex = exe_dir.join("examples/reference_core");
    if ex.is_file() {
        return ex;
    }
    let status = Command::new(env!("CARGO"))
        .args([
            "build",
            "--release",
            "-p",
            "rattle-attested-host",
            "--example",
            "reference_core",
        ])
        .current_dir(workspace_root())
        .status()
        .expect("build example");
    assert!(status.success());
    workspace_root().join("target/release/examples/reference_core")
}

#[test]
fn stress_1_differential_and_chunked_1b_pipe_oracle_passes_and_catches_bad_binary() {
    let core_bin = reference_core_bin();
    let cases = generate_adversarial_corpus(20261220, 32);
    assert!(cases.len() >= 55);

    let report = run_policy_diff_matrix(&core_bin, Some(&core_bin), None, &cases)
        .expect("run diff matrix");
    assert!(report.passed(), "mismatches: {:?}", report.mismatches);
    assert_eq!(report.matched_cases, report.total_cases);
    assert!(report.chunked_pipe_cases >= 5);

    // CLI invocation of `policy-boundary diff-check`
    let gw = workspace_bin("policy-boundary");
    let out = Command::new(&gw)
        .args([
            "diff-check",
            "--core-bin",
            core_bin.to_str().expect("utf8"),
            "--alt-core-bin",
            core_bin.to_str().expect("utf8"),
            "--seed",
            "20261220",
            "--mutated",
            "16",
        ])
        .output()
        .expect("diff-check cli");
    assert_eq!(out.status.code(), Some(0));
    let parsed = parse_json(&String::from_utf8_lossy(&out.stdout)).expect("parse json");
    assert_eq!(
        parsed.get("schema_version").and_then(|v| v.as_str()),
        Some("policy-diff-report/v1")
    );
    assert_eq!(parsed.get("passed").and_then(|v| v.as_bool()), Some(true));

    // Negative check: running against a binary that prints nothing (`/usr/bin/true`) MUST fail
    let true_bin = PathBuf::from("/usr/bin/true");
    if true_bin.is_file() {
        let bad_cases = generate_adversarial_corpus(1, 0);
        let bad = run_policy_diff_matrix(&true_bin, None, None, &bad_cases[..2])
            .expect("bad binary diff");
        assert!(!bad.passed());
        assert_eq!(bad.mismatches.len(), 2);
    }
}

#[test]
fn stress_2_and_3_all_8_mutations_apply_and_100_percent_static_mutations_killed() {
    let root = workspace_root();
    let src_crate = root.join("core/attested_policy");
    let tcb_audit = workspace_bin("rattle-tcb-audit");
    let tmp_root = std::env::temp_dir().join(format!("rattle-muts-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_root);
    fs::create_dir_all(&tmp_root).expect("mkdir tmp_root");

    let catalog = spec4_mutation_catalog();
    assert_eq!(catalog.len(), 8);

    let mut static_total = 0usize;
    let mut static_killed = 0usize;

    for m in &catalog {
        let dst = tmp_root.join(m.id);
        apply_mutation_to_copy(&src_crate, &dst, m)
            .unwrap_or_else(|e| panic!("mutation {} failed to apply cleanly: {e}", m.id));

        if m.expected_killer == ExpectedKiller::Spec1StaticAudit {
            static_total += 1;
            let out = Command::new(&tcb_audit)
                .args([
                    "scan-tree",
                    "--dir",
                    dst.to_str().expect("utf8"),
                    "--fail-on-blocking",
                ])
                .output()
                .expect("run scan-tree on mutation");
            let json = parse_json(&String::from_utf8_lossy(&out.stdout))
                .expect("parse scan-tree JSON");
            let blocking = json
                .get("blocking_findings")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let crate_obj = json
                .get("crates")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .expect("crate entry");
            let gpin = crate_obj
                .get("guarantee_pinned_by_refl")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let oom_excl = crate_obj
                .get("main_excludes_heap_oom")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let target_obj = crate_obj
                .get("targets")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first());
            let proved_false = target_obj
                .and_then(|t| t.get("proved_false"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let used_join = target_obj
                .and_then(|t| t.get("used_rattle_join"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            let killed = out.status.code() != Some(0)
                || blocking > 0
                || !gpin
                || !oom_excl
                || proved_false
                || used_join;
            assert!(
                killed,
                "static/policy mutation {} SURVIVED Spec 1 scan-tree! stdout={}",
                m.id,
                String::from_utf8_lossy(&out.stdout)
            );
            static_killed += 1;
        }
    }

    assert_eq!(static_total, 6);
    assert_eq!(static_killed, 6, "100% of static/policy mutations must be killed");

    let _ = fs::remove_dir_all(&tmp_root);
}

#[test]
fn stress_4_runtime_precondition_probes_all_clean_on_reference_core() {
    let gw = workspace_bin("policy-boundary");
    let core_bin = reference_core_bin();

    let out = Command::new(&gw)
        .args(["stress-runtime", "--core-bin", core_bin.to_str().expect("utf8")])
        .output()
        .expect("run stress-runtime");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = parse_json(&String::from_utf8_lossy(&out.stdout)).expect("parse stress json");
    assert_eq!(
        json.get("schema_version").and_then(|v| v.as_str()),
        Some("runtime-precondition-stress/v1")
    );
    assert_eq!(json.get("all_clean").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        json.get("outcomes")
            .and_then(|v| v.as_array())
            .map(|a| a.len()),
        Some(4)
    );
}

#[test]
fn stress_5_side_by_side_pure_vs_ffi_contrast_detects_tcb_cliff() {
    let root = workspace_root();
    let tcb_audit = workspace_bin("rattle-tcb-audit");

    let pure_out = Command::new(&tcb_audit)
        .args([
            "scan-tree",
            "--dir",
            root.join("core/attested_policy").to_str().expect("utf8"),
            "--fail-on-blocking",
        ])
        .output()
        .expect("scan pure");
    assert_eq!(pure_out.status.code(), Some(0));
    let pure_json = parse_json(&String::from_utf8_lossy(&pure_out.stdout)).expect("pure json");
    let pure_target = pure_json
        .get("crates")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("targets"))
        .and_then(|t| t.as_array())
        .and_then(|a| a.first())
        .expect("pure target");
    assert_eq!(
        pure_target.get("has_foreign_deps").and_then(|v| v.as_bool()),
        Some(false)
    );

    let ffi_out = Command::new(&tcb_audit)
        .args([
            "scan-tree",
            "--dir",
            root.join("core/attested_policy_ffi")
                .to_str()
                .expect("utf8"),
        ])
        .output()
        .expect("scan ffi");
    let ffi_json = parse_json(&String::from_utf8_lossy(&ffi_out.stdout)).expect("ffi json");
    let ffi_crate = ffi_json
        .get("crates")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .expect("ffi crate");
    let ffi_target = ffi_crate
        .get("targets")
        .and_then(|t| t.as_array())
        .and_then(|a| a.first())
        .expect("ffi target");
    assert_eq!(
        ffi_target.get("name").and_then(|v| v.as_str()),
        Some("policy_core_ffi")
    );
    assert_eq!(
        ffi_target.get("has_foreign_deps").and_then(|v| v.as_bool()),
        Some(true),
        "Spec 1 scan-tree MUST flag rust_deps on policy_core_ffi"
    );
    assert_eq!(
        ffi_crate
            .get("guarantee_pinned_by_refl")
            .and_then(|v| v.as_bool()),
        Some(false)
    );
}

#[test]
fn stress_6_probe_host_cli_emits_valid_portability_json() {
    let gw = workspace_bin("policy-boundary");
    let out = Command::new(&gw)
        .arg("probe-host")
        .output()
        .expect("run probe-host");
    assert_eq!(out.status.code(), Some(0));
    let json = parse_json(&String::from_utf8_lossy(&out.stdout)).expect("parse portability json");
    assert_eq!(
        json.get("schema_version").and_then(|v| v.as_str()),
        Some("rattle-portability-probe/v1")
    );
    assert!(json.get("kernel_window").and_then(|v| v.as_str()).is_some());
    assert!(json.get("os").and_then(|v| v.as_str()).is_some());
}
