//! End-to-end Spec 4 §5 verification matrix (Vectors V1–V8), strict machine claim
//! checks, gateway fail-closed CLI gates, and cross-crate Spec 1 -> Spec 4 integration.

use rattle_attested_host::ed25519;
use rattle_attested_host::envelope::{
    sign_envelope, state_to_json_string, ApprovalEnvelope,
};
use rattle_attested_host::json::parse_json;
use rattle_attested_host::receipt::{
    ContainmentFacts, ExecutionReceipt, HostFacts, RECEIPT_SCHEMA_VERSION,
};
use rattle_attested_host::sha256::{hex_encode, Sha256Digest};
use rattle_attested_host::verifier::{verify_bundle, VerifyInputs};
use rattle_attested_host::wire::{
    eval_frame_reference, Decision, Op, PolicyResponseFrame, PolicyState, ReasonCode,
};
use rattle_attested_host::VerifierExitCode;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rattle-spec4-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir temp");
    dir
}

/// Generates a real Spec 1 `rattle-tcb-report/v1` JSON using `rattle-tcb-audit` CLI
/// against `clean_frugal` + `core/attested_policy/tcb-policy.toml`.
fn build_real_spec1_tcb_report(work_dir: &Path) -> (PathBuf, Vec<u8>, Sha256Digest) {
    let root = workspace_root();
    let tcb_audit_bin = target_release_or_debug_bin("rattle-tcb-audit");
    let fixture_dir = root.join("crates/tcb-audit/fixtures/clean_frugal");
    let elf_bytes = fs::read(fixture_dir.join("binary.elf")).expect("read fixture elf");
    let elf_sha = Sha256Digest::of(&elf_bytes);

    let out_json = work_dir.join("tcb-report.json");
    let status = Command::new(&tcb_audit_bin)
        .args([
            "audit",
            "--mode",
            "offline",
            "--deterministic",
            "--target",
            "//core/attested_policy:policy_core",
            "--bundle-dir",
            fixture_dir.to_str().expect("utf8"),
            "--policy",
            root.join("core/attested_policy/tcb-policy.toml")
                .to_str()
                .expect("utf8"),
            "--guarantee-file",
            root.join("core/attested_policy/proofs/Guarantee.antt")
                .to_str()
                .expect("utf8"),
            "--out-json",
            out_json.to_str().expect("utf8"),
        ])
        .status()
        .expect("run rattle-tcb-audit");
    assert_eq!(
        status.code(),
        Some(0),
        "Spec 1 rattle-tcb-audit must exit 0 on clean fixture"
    );
    let raw = fs::read(&out_json).expect("read tcb-report.json");
    (out_json, raw, elf_sha)
}

fn target_release_or_debug_bin(name: &str) -> PathBuf {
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
    // Build missing workspace binary on demand if invoked via `-p rattle-attested-host` alone
    let status = Command::new(env!("CARGO"))
        .args(["build", "--release", "--bin", name])
        .current_dir(workspace_root())
        .status()
        .expect("cargo build bin");
    assert!(status.success(), "failed building {name}");
    workspace_root().join("target/release").join(name)
}

fn reference_core_example_bin() -> PathBuf {
    let exe_dir = std::env::current_exe()
        .expect("current_exe")
        .parent()
        .expect("deps/")
        .parent()
        .expect("profile/")
        .to_path_buf();
    let ex = exe_dir.join("examples").join("reference_core");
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
        .expect("cargo build example");
    assert!(status.success(), "failed building reference_core example");
    workspace_root().join("target/release/examples/reference_core")
}

fn make_contained_receipt(
    executable_sha256: Sha256Digest,
    envelope_raw: &[u8],
    root_pubkey: &[u8; 32],
    state_in: PolicyState,
    kernel_release: &str,
    cpu_v3_ready: bool,
) -> (ExecutionReceipt, PolicyResponseFrame) {
    let verified = ApprovalEnvelope::parse_and_verify(envelope_raw, root_pubkey)
        .expect("verified envelope");
    let (_frame, frame_bytes, stdin_sha256) = verified
        .to_request_frame(state_in)
        .expect("canonical 256B frame");
    let stdout_arr = eval_frame_reference(&frame_bytes);
    let resp = PolicyResponseFrame::decode(&stdout_arr).expect("valid 64B response");
    let stdout_sha256 = Sha256Digest::of(&stdout_arr);
    let receipt = ExecutionReceipt {
        schema_version: RECEIPT_SCHEMA_VERSION.to_owned(),
        executable_sha256,
        stdin_sha256,
        stdout_sha256,
        stdout_bytes: stdout_arr.to_vec(),
        core_exit_code: 0,
        containment: ContainmentFacts {
            seccomp_enforced: true,
            landlock_enforced: true,
            fds_0_1_2_open: true,
            tracer_pid_zero: true,
            rlimits_within_headroom: true,
        },
        host: HostFacts {
            uname_release: kernel_release.to_owned(),
            arch: "x86_64".to_owned(),
            cpu_v3_ready,
        },
    };
    (receipt, resp)
}

#[test]
fn vector_v1_valid_two_hop_allow_and_cross_crate_spec1_to_spec4_cli() {
    let dir = temp_dir("v1");
    let (tcb_path, _tcb_raw, elf_sha) = build_real_spec1_tcb_report(&dir);

    let root_seed = [0x10u8; 32];
    let hop1_seed = [0x20u8; 32];
    let hop2_seed = [0x30u8; 32];
    let root_pk = ed25519::public_key_from_seed(&root_seed);

    let state = PolicyState {
        next_seq: 41,
        revoked: false,
        last_action_id: 7,
    };
    let env = sign_envelope(
        &root_seed,
        Op::EvalAction,
        0x0f,
        &[(0x07, hop1_seed), (0x03, hop2_seed)],
        0x03,
        41,
        1001,
        1_700_000_000,
        1_700_003_600,
    )
    .expect("sign v1");
    let env_json = env.to_json_string();
    let (receipt, resp) = make_contained_receipt(
        elf_sha,
        env_json.as_bytes(),
        &root_pk,
        state,
        "6.18.66",
        true,
    );

    assert_eq!(resp.decision, Decision::Allow);
    assert_eq!(resp.reason_code, ReasonCode::Ok);
    assert_eq!(resp.next_seq, 42);
    assert!(!resp.next_revoked);
    assert_eq!(resp.next_last_action_id, 1001);
    assert_eq!(resp.effective_cap_mask, 0x03);

    let env_path = dir.join("envelope.json");
    let pub_path = dir.join("root.pub");
    let state_path = dir.join("state_in.json");
    let receipt_path = dir.join("receipt.json");
    let out1 = dir.join("verdict1.json");
    let out2 = dir.join("verdict2.json");

    fs::write(&env_path, &env_json).expect("write env");
    fs::write(&pub_path, format!("{}\n", hex_encode(&root_pk))).expect("write pub");
    fs::write(&state_path, state_to_json_string(&state)).expect("write state");
    fs::write(&receipt_path, receipt.to_json_string()).expect("write receipt");

    let verifier_bin = target_release_or_debug_bin("rattle-verify-bundle");
    for out in [&out1, &out2] {
        let status = Command::new(&verifier_bin)
            .args([
                "verify",
                "--tcb-report",
                tcb_path.to_str().expect("utf8"),
                "--envelope",
                env_path.to_str().expect("utf8"),
                "--pubkey",
                pub_path.to_str().expect("utf8"),
                "--state-in",
                state_path.to_str().expect("utf8"),
                "--execution-receipt",
                receipt_path.to_str().expect("utf8"),
                "--strict-machine-claim",
                "--out-json",
                out.to_str().expect("utf8"),
            ])
            .status()
            .expect("run rattle-verify-bundle");
        assert_eq!(status.code(), Some(0));
    }

    let v1_text = fs::read_to_string(&out1).expect("read verdict1");
    let v2_text = fs::read_to_string(&out2).expect("read verdict2");
    assert_eq!(v1_text, v2_text, "verdict JSON must be byte-deterministic");

    let parsed = parse_json(&v1_text).expect("parse verdict JSON");
    assert_eq!(
        parsed.get("schema_version").and_then(|v| v.as_str()),
        Some("rattle-unified-verdict/v1")
    );
    assert_eq!(
        parsed.get("verdict").and_then(|v| v.as_str()),
        Some("VERIFIED_ACCEPT")
    );
    assert_eq!(
        parsed
            .get("core_decision")
            .and_then(|c| c.get("decision"))
            .and_then(|v| v.as_str()),
        Some("ALLOW")
    );
    assert_eq!(
        parsed
            .get("core_decision")
            .and_then(|c| c.get("effective_cap_mask"))
            .and_then(|v| v.as_str()),
        Some("0x0000000000000003")
    );
    assert_eq!(
        parsed
            .get("layers")
            .and_then(|l| l.get("machine_claim_alignment"))
            .and_then(|m| m.get("status"))
            .and_then(|v| v.as_str()),
        Some("MATCHES_6_18_X86_V3")
    );
    let disclosures = parsed
        .get("not_proved_or_out_of_scope")
        .and_then(|v| v.as_array())
        .expect("disclosures array");
    assert_eq!(disclosures.len(), 5);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn vectors_v2_v3_v4_cap_stripped_expired_and_irreversible_revocation() {
    let dir = temp_dir("v2_v3_v4");
    let (_tcb_path, tcb_raw, elf_sha) = build_real_spec1_tcb_report(&dir);

    let root_seed = [0x41u8; 32];
    let hop1_seed = [0x42u8; 32];
    let hop2_seed = [0x43u8; 32];
    let root_pk = ed25519::public_key_from_seed(&root_seed);
    let pub_text = hex_encode(&root_pk);

    let state = PolicyState {
        next_seq: 10,
        revoked: false,
        last_action_id: 50,
    };

    // V2: Hop 2 strips bit 1 (0x01), requesting 0x03 -> DENY(CAP_INSUFFICIENT), state unchanged
    let env_v2 = sign_envelope(
        &root_seed,
        Op::EvalAction,
        0x0f,
        &[(0x07, hop1_seed), (0x01, hop2_seed)],
        0x03,
        10,
        51,
        1_700_000_000,
        1_700_003_600,
    )
    .expect("sign v2");
    let env_v2_json = env_v2.to_json_string();
    let (receipt_v2, resp_v2) = make_contained_receipt(
        elf_sha.clone(),
        env_v2_json.as_bytes(),
        &root_pk,
        state,
        "6.18.66",
        true,
    );
    assert_eq!(resp_v2.decision, Decision::Deny);
    assert_eq!(resp_v2.reason_code, ReasonCode::CapInsufficient);
    assert_eq!(resp_v2.next_seq, 10);
    assert!(!resp_v2.next_revoked);
    assert_eq!(resp_v2.next_last_action_id, 50);
    assert_eq!(resp_v2.effective_cap_mask, 0x01);

    let verdict_v2 = verify_bundle(VerifyInputs {
        tcb_report_raw: &tcb_raw,
        envelope_raw: env_v2_json.as_bytes(),
        pubkey_text: &pub_text,
        state_in_text: &state_to_json_string(&state),
        receipt_raw: receipt_v2.to_json_string().as_bytes(),
        strict_machine_claim: true,
    })
    .expect("verify v2");
    assert_eq!(verdict_v2.exit_code, VerifierExitCode::VerifiedAccept);

    // V3: now_epoch > expiry_epoch -> DENY(EXPIRED), state unchanged
    let env_v3 = sign_envelope(
        &root_seed,
        Op::EvalAction,
        0x0f,
        &[(0x07, hop1_seed)],
        0x03,
        10,
        52,
        1_700_005_000,
        1_700_003_600,
    )
    .expect("sign v3");
    let env_v3_json = env_v3.to_json_string();
    let (receipt_v3, resp_v3) = make_contained_receipt(
        elf_sha.clone(),
        env_v3_json.as_bytes(),
        &root_pk,
        state,
        "6.18.66",
        true,
    );
    assert_eq!(resp_v3.decision, Decision::Deny);
    assert_eq!(resp_v3.reason_code, ReasonCode::Expired);
    assert_eq!(resp_v3.next_seq, 10);
    assert_eq!(resp_v3.next_last_action_id, 50);
    let verdict_v3 = verify_bundle(VerifyInputs {
        tcb_report_raw: &tcb_raw,
        envelope_raw: env_v3_json.as_bytes(),
        pubkey_text: &pub_text,
        state_in_text: &state_to_json_string(&state),
        receipt_raw: receipt_v3.to_json_string().as_bytes(),
        strict_machine_claim: true,
    })
    .expect("verify v3");
    assert_eq!(verdict_v3.exit_code, VerifierExitCode::VerifiedAccept);

    // V4 Step A: REVOKE -> ALLOW(OK), next_revoked=true, next_seq=11, last_action_id unchanged
    let env_v4_revoke = sign_envelope(
        &root_seed,
        Op::Revoke,
        0x0f,
        &[],
        0x00,
        10,
        0,
        1_700_000_000,
        1_700_003_600,
    )
    .expect("sign v4 revoke");
    let env_v4_revoke_json = env_v4_revoke.to_json_string();
    let (receipt_v4a, resp_v4a) = make_contained_receipt(
        elf_sha.clone(),
        env_v4_revoke_json.as_bytes(),
        &root_pk,
        state,
        "6.18.66",
        true,
    );
    assert_eq!(resp_v4a.decision, Decision::Allow);
    assert_eq!(resp_v4a.reason_code, ReasonCode::Ok);
    assert_eq!(resp_v4a.next_seq, 11);
    assert!(resp_v4a.next_revoked);
    assert_eq!(resp_v4a.next_last_action_id, 50);
    let verdict_v4a = verify_bundle(VerifyInputs {
        tcb_report_raw: &tcb_raw,
        envelope_raw: env_v4_revoke_json.as_bytes(),
        pubkey_text: &pub_text,
        state_in_text: &state_to_json_string(&state),
        receipt_raw: receipt_v4a.to_json_string().as_bytes(),
        strict_machine_claim: true,
    })
    .expect("verify v4a");
    assert_eq!(verdict_v4a.exit_code, VerifierExitCode::VerifiedAccept);

    // V4 Step B: Subsequent EVAL_ACTION against revoked state -> DENY(REVOKED), irreversible
    let revoked_state = PolicyState {
        next_seq: resp_v4a.next_seq,
        revoked: resp_v4a.next_revoked,
        last_action_id: resp_v4a.next_last_action_id,
    };
    let env_v4_after = sign_envelope(
        &root_seed,
        Op::EvalAction,
        0x0f,
        &[],
        0x01,
        11,
        53,
        1_700_000_001,
        1_700_003_600,
    )
    .expect("sign v4 after");
    let env_v4_after_json = env_v4_after.to_json_string();
    let (receipt_v4b, resp_v4b) = make_contained_receipt(
        elf_sha,
        env_v4_after_json.as_bytes(),
        &root_pk,
        revoked_state,
        "6.18.66",
        true,
    );
    assert_eq!(resp_v4b.decision, Decision::Deny);
    assert_eq!(resp_v4b.reason_code, ReasonCode::Revoked);
    assert_eq!(resp_v4b.next_seq, 11);
    assert!(resp_v4b.next_revoked);
    let verdict_v4b = verify_bundle(VerifyInputs {
        tcb_report_raw: &tcb_raw,
        envelope_raw: env_v4_after_json.as_bytes(),
        pubkey_text: &pub_text,
        state_in_text: &state_to_json_string(&revoked_state),
        receipt_raw: receipt_v4b.to_json_string().as_bytes(),
        strict_machine_claim: true,
    })
    .expect("verify v4b");
    assert_eq!(verdict_v4b.exit_code, VerifierExitCode::VerifiedAccept);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn vector_v5_truncated_and_smuggled_257b_frames_return_malformed_zero_panic() {
    let core_bin = reference_core_example_bin();
    for payload in [vec![0xaa; 100], vec![0xbb; 257]] {
        let mut child = Command::new(&core_bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn reference_core");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(&payload)
            .expect("write");
        let out = child.wait_with_output().expect("wait");
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(out.stdout.len(), 64);
        let resp = PolicyResponseFrame::decode(&out.stdout).expect("decode 64B resp");
        assert_eq!(resp.decision, Decision::Deny);
        assert_eq!(resp.reason_code, ReasonCode::Malformed);
        assert_eq!(resp.next_seq, 0);
        assert_eq!(resp.envelope_digest_prefix, [0u8; 24]);
    }
}

#[test]
fn vectors_v6_v7_v8_and_strict_machine_claim_fail_closed_with_exact_exit_codes() {
    let dir = temp_dir("v6_v7_v8");
    let (_tcb_path, tcb_raw, elf_sha) = build_real_spec1_tcb_report(&dir);

    let root_seed = [0x71u8; 32];
    let hop1_seed = [0x72u8; 32];
    let root_pk = ed25519::public_key_from_seed(&root_seed);
    let pub_text = hex_encode(&root_pk);
    let state = PolicyState {
        next_seq: 1,
        revoked: false,
        last_action_id: 0,
    };
    let state_text = state_to_json_string(&state);

    let env = sign_envelope(
        &root_seed,
        Op::EvalAction,
        0x0f,
        &[(0x03, hop1_seed)],
        0x01,
        1,
        777,
        1_700_000_000,
        1_700_003_600,
    )
    .expect("sign");
    let env_json = env.to_json_string();
    let (receipt, _resp) = make_contained_receipt(
        elf_sha,
        env_json.as_bytes(),
        &root_pk,
        state,
        "6.18.66",
        true,
    );
    let receipt_json = receipt.to_json_string();

    // --- V6: Tampered Ed25519 signature -> gateway exit 11, verifier exit 21 ---
    let mut bad_env = env.clone();
    bad_env.action_signature[0] ^= 0xff;
    let bad_env_json = bad_env.to_json_string();
    let v6 = verify_bundle(VerifyInputs {
        tcb_report_raw: &tcb_raw,
        envelope_raw: bad_env_json.as_bytes(),
        pubkey_text: &pub_text,
        state_in_text: &state_text,
        receipt_raw: receipt_json.as_bytes(),
        strict_machine_claim: false,
    })
    .expect("v6");
    assert_eq!(v6.exit_code, VerifierExitCode::RejectAuthOrBindingLayer);
    assert_eq!(v6.exit_code as i32, 21);

    // Also verify stdin_sha256 binding tamper -> exit 21
    let mut bad_stdin_receipt = receipt.clone();
    bad_stdin_receipt.stdin_sha256 = Sha256Digest::of(b"forged-frame");
    let v6_stdin = verify_bundle(VerifyInputs {
        tcb_report_raw: &tcb_raw,
        envelope_raw: env_json.as_bytes(),
        pubkey_text: &pub_text,
        state_in_text: &state_text,
        receipt_raw: bad_stdin_receipt.to_json_string().as_bytes(),
        strict_machine_claim: false,
    })
    .expect("v6 stdin");
    assert_eq!(
        v6_stdin.exit_code,
        VerifierExitCode::RejectAuthOrBindingLayer
    );

    // Gateway CLI tests (V6 exit 11, V7 exit 10, V8 exit 12, and happy-path subprocess exit 0)
    let core_bin = reference_core_example_bin();
    let core_sha = Sha256Digest::of(&fs::read(&core_bin).expect("read core_bin"));
    let gateway_bin = target_release_or_debug_bin("policy-boundary");

    let pub_file = dir.join("root.pub");
    let state_file = dir.join("state.json");
    let good_env_file = dir.join("good_env.json");
    let bad_env_file = dir.join("bad_env.json");
    let out_receipt = dir.join("gw_receipt.json");
    let out_frame = dir.join("gw_frame.bin");
    fs::write(&pub_file, format!("{pub_text}\n")).expect("write pub");
    fs::write(&state_file, &state_text).expect("write state");
    fs::write(&good_env_file, &env_json).expect("write good env");
    fs::write(&bad_env_file, &bad_env_json).expect("write bad env");

    // V7 gateway: ELF digest mismatch -> exit 10
    let wrong_sha = Sha256Digest::of(b"wrong-elf").to_hex();
    let st_v7_gw = Command::new(&gateway_bin)
        .args([
            "run",
            "--core-bin",
            core_bin.to_str().expect("utf8"),
            "--expected-core-sha256",
            &wrong_sha,
            "--envelope",
            good_env_file.to_str().expect("utf8"),
            "--pubkey",
            pub_file.to_str().expect("utf8"),
            "--state-in",
            state_file.to_str().expect("utf8"),
            "--out-receipt",
            out_receipt.to_str().expect("utf8"),
            "--seccomp-mode",
            "audit-only",
            "--landlock-mode",
            "disabled",
        ])
        .status()
        .expect("run gateway v7");
    assert_eq!(st_v7_gw.code(), Some(10));

    // V6 gateway: tampered Ed25519 sig -> exit 11
    let st_v6_gw = Command::new(&gateway_bin)
        .args([
            "run",
            "--core-bin",
            core_bin.to_str().expect("utf8"),
            "--expected-core-sha256",
            &core_sha.to_hex(),
            "--envelope",
            bad_env_file.to_str().expect("utf8"),
            "--pubkey",
            pub_file.to_str().expect("utf8"),
            "--state-in",
            state_file.to_str().expect("utf8"),
            "--out-receipt",
            out_receipt.to_str().expect("utf8"),
            "--seccomp-mode",
            "audit-only",
            "--landlock-mode",
            "disabled",
        ])
        .status()
        .expect("run gateway v6");
    assert_eq!(st_v6_gw.code(), Some(11));

    // V8 gateway: default `--seccomp-mode enforce` fails closed with exit 12 when seccomp not active
    let st_v8_gw = Command::new(&gateway_bin)
        .args([
            "run",
            "--core-bin",
            core_bin.to_str().expect("utf8"),
            "--expected-core-sha256",
            &core_sha.to_hex(),
            "--envelope",
            good_env_file.to_str().expect("utf8"),
            "--pubkey",
            pub_file.to_str().expect("utf8"),
            "--state-in",
            state_file.to_str().expect("utf8"),
            "--out-receipt",
            out_receipt.to_str().expect("utf8"),
        ])
        .status()
        .expect("run gateway v8 enforce");
    assert_eq!(st_v8_gw.code(), Some(12));

    // Happy-path gateway subprocess execution in audit-only/disabled mode -> exit 0 + 64B frame
    let st_ok_gw = Command::new(&gateway_bin)
        .args([
            "run",
            "--core-bin",
            core_bin.to_str().expect("utf8"),
            "--expected-core-sha256",
            &core_sha.to_hex(),
            "--envelope",
            good_env_file.to_str().expect("utf8"),
            "--pubkey",
            pub_file.to_str().expect("utf8"),
            "--state-in",
            state_file.to_str().expect("utf8"),
            "--out-receipt",
            out_receipt.to_str().expect("utf8"),
            "--out-frame",
            out_frame.to_str().expect("utf8"),
            "--seccomp-mode",
            "audit-only",
            "--landlock-mode",
            "disabled",
        ])
        .status()
        .expect("run gateway ok");
    assert_eq!(st_ok_gw.code(), Some(0));
    let frame_raw = fs::read(&out_frame).expect("read out_frame");
    let gw_resp = PolicyResponseFrame::decode(&frame_raw).expect("decode gw_resp");
    assert_eq!(gw_resp.decision, Decision::Allow);
    assert_eq!(gw_resp.next_seq, 2);

    // --- V7 verifier: tampered TCB report (policy_evaluation.passed = false) -> exit 20 ---
    let bad_tcb = String::from_utf8(tcb_raw.clone())
        .expect("utf8")
        .replace("\"passed\": true", "\"passed\": false");
    let v7 = verify_bundle(VerifyInputs {
        tcb_report_raw: bad_tcb.as_bytes(),
        envelope_raw: env_json.as_bytes(),
        pubkey_text: &pub_text,
        state_in_text: &state_text,
        receipt_raw: receipt_json.as_bytes(),
        strict_machine_claim: false,
    })
    .expect("v7");
    assert_eq!(v7.exit_code, VerifierExitCode::RejectCodeOrProofLayer);
    assert_eq!(v7.exit_code as i32, 20);

    // --- V8 verifier: uncontained receipt (seccomp_enforced = false) -> exit 22 ---
    let mut uncontained = receipt.clone();
    uncontained.containment.seccomp_enforced = false;
    let v8 = verify_bundle(VerifyInputs {
        tcb_report_raw: &tcb_raw,
        envelope_raw: env_json.as_bytes(),
        pubkey_text: &pub_text,
        state_in_text: &state_text,
        receipt_raw: uncontained.to_json_string().as_bytes(),
        strict_machine_claim: false,
    })
    .expect("v8");
    assert_eq!(
        v8.exit_code,
        VerifierExitCode::RejectContainmentOrExecutionLayer
    );
    assert_eq!(v8.exit_code as i32, 22);

    // --- Machine claim drift: non-6.18 kernel -> 0 in default mode, 23 in strict mode ---
    let mut drift_receipt = receipt.clone();
    drift_receipt.host.uname_release = "6.12.122-fly".to_owned();
    let v_drift_default = verify_bundle(VerifyInputs {
        tcb_report_raw: &tcb_raw,
        envelope_raw: env_json.as_bytes(),
        pubkey_text: &pub_text,
        state_in_text: &state_text,
        receipt_raw: drift_receipt.to_json_string().as_bytes(),
        strict_machine_claim: false,
    })
    .expect("drift default");
    assert_eq!(v_drift_default.exit_code, VerifierExitCode::VerifiedAccept);
    assert!(!v_drift_default.machine_claim_alignment.matches_claim);

    let v_drift_strict = verify_bundle(VerifyInputs {
        tcb_report_raw: &tcb_raw,
        envelope_raw: env_json.as_bytes(),
        pubkey_text: &pub_text,
        state_in_text: &state_text,
        receipt_raw: drift_receipt.to_json_string().as_bytes(),
        strict_machine_claim: true,
    })
    .expect("drift strict");
    assert_eq!(
        v_drift_strict.exit_code,
        VerifierExitCode::RejectMachineClaimDrift
    );
    assert_eq!(v_drift_strict.exit_code as i32, 23);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn checked_in_golden_offline_bundle_verifies_byte_identically() {
    let root = workspace_root();
    let golden = root.join("core/attested_policy/golden_offline");
    let tcb_raw = fs::read(golden.join("tcb-report.json")).expect("golden tcb");
    let env_raw = fs::read(golden.join("v1_allow_envelope.json")).expect("golden env");
    let pub_text = fs::read_to_string(golden.join("root.pub")).expect("golden pub");
    let state_text = fs::read_to_string(golden.join("state_in.json")).expect("golden state");
    let receipt_raw = fs::read(golden.join("execution-receipt.json")).expect("golden receipt");
    let expected = fs::read_to_string(golden.join("expected_verdict.json")).expect("expected");

    let verdict = verify_bundle(VerifyInputs {
        tcb_report_raw: &tcb_raw,
        envelope_raw: &env_raw,
        pubkey_text: &pub_text,
        state_in_text: &state_text,
        receipt_raw: &receipt_raw,
        strict_machine_claim: true,
    })
    .expect("golden verify");
    assert_eq!(verdict.exit_code, VerifierExitCode::VerifiedAccept);
    assert_eq!(verdict.to_json_string(), expected);
}
