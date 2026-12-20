//! Deterministically generates the Spec 4 M4 golden offline replay bundle in
//! `core/attested_policy/golden_offline/` using real Spec 1 `rattle-tcb-audit` output
//! and RFC 8032 Ed25519 signatures.

use rattle_attested_host::ed25519;
use rattle_attested_host::envelope::{sign_envelope, state_to_json_string, ApprovalEnvelope};
use rattle_attested_host::receipt::{
    ContainmentFacts, ExecutionReceipt, HostFacts, RECEIPT_SCHEMA_VERSION,
};
use rattle_attested_host::sha256::{hex_encode, Sha256Digest};
use rattle_attested_host::verifier::{verify_bundle, VerifyInputs};
use rattle_attested_host::wire::{eval_frame_reference, Op, PolicyState};
use rattle_attested_host::VerifierExitCode;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("workspace root")
        .to_path_buf();
    let out_dir = root.join("core/attested_policy/golden_offline");
    fs::create_dir_all(&out_dir).expect("mkdir golden_offline");

    let fixture_dir = root.join("crates/tcb-audit/fixtures/clean_frugal");
    let elf_sha = Sha256Digest::of(&fs::read(fixture_dir.join("binary.elf")).expect("elf"));
    let tcb_path = out_dir.join("tcb-report.json");

    let tcb_audit = root.join("target/release/rattle-tcb-audit");
    let status = Command::new(&tcb_audit)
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
            tcb_path.to_str().expect("utf8"),
        ])
        .status()
        .expect("run rattle-tcb-audit");
    assert_eq!(status.code(), Some(0));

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
    .expect("sign");

    let env_json = env.to_json_string();
    let pub_text = format!(
        "# Deterministic demo Ed25519 root public key (Spec 4 golden offline bundle)\n{}\n",
        hex_encode(&root_pk)
    );
    let state_json = state_to_json_string(&state);

    let verified = ApprovalEnvelope::parse_and_verify(env_json.as_bytes(), &root_pk).expect("ok");
    let (_frame, frame_bytes, stdin_sha256) = verified.to_request_frame(state).expect("frame");
    let stdout_arr = eval_frame_reference(&frame_bytes);

    let receipt = ExecutionReceipt {
        schema_version: RECEIPT_SCHEMA_VERSION.to_owned(),
        executable_sha256: elf_sha,
        stdin_sha256,
        stdout_sha256: Sha256Digest::of(&stdout_arr),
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
            uname_release: "6.18.66".to_owned(),
            arch: "x86_64".to_owned(),
            cpu_v3_ready: true,
        },
    };
    let receipt_json = receipt.to_json_string();

    fs::write(out_dir.join("root.pub"), &pub_text).expect("root.pub");
    fs::write(out_dir.join("state_in.json"), &state_json).expect("state_in.json");
    fs::write(out_dir.join("v1_allow_envelope.json"), &env_json).expect("envelope");
    fs::write(out_dir.join("execution-receipt.json"), &receipt_json).expect("receipt");

    let tcb_raw = fs::read(&tcb_path).expect("tcb raw");
    let verdict = verify_bundle(VerifyInputs {
        tcb_report_raw: &tcb_raw,
        envelope_raw: env_json.as_bytes(),
        pubkey_text: &pub_text,
        state_in_text: &state_json,
        receipt_raw: receipt_json.as_bytes(),
        strict_machine_claim: true,
    })
    .expect("verify golden bundle");
    assert_eq!(verdict.exit_code, VerifierExitCode::VerifiedAccept);

    fs::write(
        out_dir.join("expected_verdict.json"),
        verdict.to_json_string(),
    )
    .expect("expected_verdict.json");

    println!("Generated golden offline bundle in {}", out_dir.display());
}
