//! `policy-boundary` — Unverified Rust/Linux gateway launcher for `policy_core` (Spec 4).
//!
//! Responsibilities (TCB-accounted in Spec 4 §4):
//! 1. Verify `--core-bin` SHA-256 matches `--expected-core-sha256` (exit 10 on mismatch)
//! 2. Verify Ed25519 delegation & action signature chain against `--pubkey` (exit 11 on failure)
//! 3. Check/enforce OS containment + Rattle unchecked runtime assumptions (exit 12 fail-closed)
//! 4. Spawn `--core-bin` with clean environment over stdin(0)/stdout(1) pipes, sending exact 256B
//!    `PolicyRequestFrame` and reading exact 64B `PolicyResponseFrame` (exit 13 on core failure)
//! 5. Emit facts-only `execution-receipt/v1` JSON (never emits a verdict)

use rattle_attested_host::diff_harness::{generate_adversarial_corpus, run_policy_diff_matrix};
use rattle_attested_host::envelope::{parse_pubkey_text, parse_state_json, ApprovalEnvelope};
use rattle_attested_host::portability::probe_current_host_portability;
use rattle_attested_host::receipt::{
    probe_containment_baseline, probe_host_facts, ExecutionReceipt, RECEIPT_SCHEMA_VERSION,
};
use rattle_attested_host::runtime_stress::run_runtime_precondition_probes;
use rattle_attested_host::sha256::Sha256Digest;
use rattle_attested_host::wire::PolicyResponseFrame;
use rattle_attested_host::{GatewayExitCode, REQUEST_FRAME_BYTES, RESPONSE_FRAME_BYTES};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{self, Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeccompMode {
    Enforce,
    AuditOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LandlockMode {
    Enforce,
    Disabled,
}

struct RunArgs {
    core_bin: PathBuf,
    expected_core_sha256: Sha256Digest,
    envelope_path: PathBuf,
    pubkey_path: PathBuf,
    state_in_path: PathBuf,
    out_receipt: PathBuf,
    out_frame: Option<PathBuf>,
    seccomp_mode: SeccompMode,
    landlock_mode: LandlockMode,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!(
            "policy-boundary {} (frame {}B -> {}B)",
            env!("CARGO_PKG_VERSION"),
            REQUEST_FRAME_BYTES,
            RESPONSE_FRAME_BYTES
        );
        process::exit(GatewayExitCode::Success as i32);
    }
    if args.len() < 2 || args[1] == "--help" || args[1] == "-h" {
        print_usage();
        process::exit(if args.len() >= 2 { 0 } else { 2 });
    }
    match args[1].as_str() {
        "run" => {
            let parsed = match parse_run_args(&args[2..]) {
                Ok(a) => a,
                Err(msg) => {
                    eprintln!("policy-boundary: {msg}");
                    process::exit(GatewayExitCode::InputError as i32);
                }
            };
            process::exit(run_gateway(parsed) as i32);
        }
        "probe-host" => {
            let report = probe_current_host_portability();
            let rendered = report.to_json_string();
            if args.len() >= 4 && args[2] == "--out-json" {
                if let Err(e) = fs::write(&args[3], &rendered) {
                    eprintln!("policy-boundary: failed writing {}: {e}", args[3]);
                    process::exit(GatewayExitCode::InputError as i32);
                }
            } else {
                print!("{rendered}");
            }
            process::exit(GatewayExitCode::Success as i32);
        }
        "diff-check" => {
            process::exit(run_diff_check_cli(&args[2..]));
        }
        "stress-runtime" => {
            process::exit(run_stress_runtime_cli(&args[2..]));
        }
        other => {
            eprintln!("policy-boundary: unknown subcommand {other:?}");
            print_usage();
            process::exit(GatewayExitCode::InputError as i32);
        }
    }
}

fn run_diff_check_cli(args: &[String]) -> i32 {
    let mut core_bin: Option<PathBuf> = None;
    let mut alt_bin: Option<PathBuf> = None;
    let mut x86_run: Option<PathBuf> = None;
    let mut seed: u64 = 20261220;
    let mut mutated: usize = 32;
    let mut out_json: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let Some(val) = args.get(i + 1) else {
            eprintln!("policy-boundary diff-check: missing value for {flag}");
            return GatewayExitCode::InputError as i32;
        };
        match flag {
            "--core-bin" => core_bin = Some(PathBuf::from(val)),
            "--alt-core-bin" => alt_bin = Some(PathBuf::from(val)),
            "--x86-run" => x86_run = Some(PathBuf::from(val)),
            "--seed" => match val.parse::<u64>() {
                Ok(n) => seed = n,
                Err(_) => {
                    eprintln!("policy-boundary diff-check: invalid --seed {val:?}");
                    return GatewayExitCode::InputError as i32;
                }
            },
            "--mutated" => match val.parse::<usize>() {
                Ok(n) => mutated = n,
                Err(_) => {
                    eprintln!("policy-boundary diff-check: invalid --mutated {val:?}");
                    return GatewayExitCode::InputError as i32;
                }
            },
            "--out-json" => out_json = Some(PathBuf::from(val)),
            other => {
                eprintln!("policy-boundary diff-check: unknown flag {other:?}");
                return GatewayExitCode::InputError as i32;
            }
        }
        i += 2;
    }

    let Some(core_bin) = core_bin else {
        eprintln!("policy-boundary diff-check: missing required --core-bin");
        return GatewayExitCode::InputError as i32;
    };
    let cases = generate_adversarial_corpus(seed, mutated);
    match run_policy_diff_matrix(&core_bin, alt_bin.as_deref(), x86_run.as_deref(), &cases) {
        Ok(report) => {
            let rendered = report.to_json_string();
            if let Some(p) = out_json {
                if let Err(e) = fs::write(&p, &rendered) {
                    eprintln!("policy-boundary diff-check: write error: {e}");
                    return GatewayExitCode::InputError as i32;
                }
            } else {
                print!("{rendered}");
            }
            if report.passed() {
                0
            } else {
                GatewayExitCode::CoreExecutionFailed as i32
            }
        }
        Err(e) => {
            eprintln!("policy-boundary diff-check: {e}");
            GatewayExitCode::CoreExecutionFailed as i32
        }
    }
}

fn run_stress_runtime_cli(args: &[String]) -> i32 {
    if args.len() < 2 || args[0] != "--core-bin" {
        eprintln!("Usage: policy-boundary stress-runtime --core-bin <PATH> [--out-json <FILE>]");
        return GatewayExitCode::InputError as i32;
    }
    let core_bin = PathBuf::from(&args[1]);
    let out_json = if args.len() >= 4 && args[2] == "--out-json" {
        Some(PathBuf::from(&args[3]))
    } else {
        None
    };
    match run_runtime_precondition_probes(&core_bin) {
        Ok(report) => {
            let rendered = report.to_json_string();
            if let Some(p) = out_json {
                if let Err(e) = fs::write(&p, &rendered) {
                    eprintln!("policy-boundary stress-runtime: write error: {e}");
                    return GatewayExitCode::InputError as i32;
                }
            } else {
                print!("{rendered}");
            }
            if report.all_clean() {
                0
            } else {
                GatewayExitCode::CoreExecutionFailed as i32
            }
        }
        Err(e) => {
            eprintln!("policy-boundary stress-runtime: {e}");
            GatewayExitCode::CoreExecutionFailed as i32
        }
    }
}

fn run_gateway(args: RunArgs) -> GatewayExitCode {
    // Step 1: Verify core binary SHA-256 before executing anything (exit 10 on mismatch)
    let core_bytes = match fs::read(&args.core_bin) {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "policy-boundary: failed to read --core-bin {}: {e}",
                args.core_bin.display()
            );
            return GatewayExitCode::InputError;
        }
    };
    let actual_core_sha256 = Sha256Digest::of(&core_bytes);
    if actual_core_sha256 != args.expected_core_sha256 {
        eprintln!(
            "policy-boundary: ELF digest mismatch: expected {}, got {}",
            args.expected_core_sha256, actual_core_sha256
        );
        return GatewayExitCode::ElfDigestMismatch;
    }

    // Step 2: Load root pubkey, state-in, and verify Ed25519 signature chain (exit 11 on failure)
    let pubkey_text = match fs::read_to_string(&args.pubkey_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "policy-boundary: failed to read --pubkey {}: {e}",
                args.pubkey_path.display()
            );
            return GatewayExitCode::InputError;
        }
    };
    let root_pubkey = match parse_pubkey_text(&pubkey_text) {
        Ok(pk) => pk,
        Err(e) => {
            eprintln!("policy-boundary: invalid --pubkey: {e}");
            return GatewayExitCode::InvalidSignatureOrEnvelope;
        }
    };

    let state_text = match fs::read_to_string(&args.state_in_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "policy-boundary: failed to read --state-in {}: {e}",
                args.state_in_path.display()
            );
            return GatewayExitCode::InputError;
        }
    };
    let state = match parse_state_json(&state_text) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("policy-boundary: invalid --state-in: {e}");
            return GatewayExitCode::InputError;
        }
    };

    let envelope_bytes = match fs::read(&args.envelope_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "policy-boundary: failed to read --envelope {}: {e}",
                args.envelope_path.display()
            );
            return GatewayExitCode::InputError;
        }
    };
    let verified = match ApprovalEnvelope::parse_and_verify(&envelope_bytes, &root_pubkey) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("policy-boundary: authorization envelope rejected: {e}");
            return GatewayExitCode::InvalidSignatureOrEnvelope;
        }
    };

    let (_frame, frame_bytes, stdin_sha256) = match verified.to_request_frame(state) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("policy-boundary: canonical framing error: {e}");
            return GatewayExitCode::InvalidSignatureOrEnvelope;
        }
    };

    // Step 3: Probe & fail-closed enforce OS containment (exit 12 if enforce mode not satisfied)
    let containment = probe_containment_baseline();
    let host = probe_host_facts();

    if args.seccomp_mode == SeccompMode::Enforce && !containment.seccomp_enforced {
        eprintln!(
            "policy-boundary: fail-closed containment rejection: --seccomp-mode enforce requires active Linux seccomp-bpf filter (Seccomp: 2 in /proc/self/status; see Spec 4 [VERIFY] #1)"
        );
        return GatewayExitCode::ContainmentFailed;
    }
    if args.landlock_mode == LandlockMode::Enforce && !containment.landlock_enforced {
        eprintln!(
            "policy-boundary: fail-closed containment rejection: --landlock-mode enforce requires Linux Landlock ruleset enforcement (pass --landlock-mode disabled for audit/non-Linux testing)"
        );
        return GatewayExitCode::ContainmentFailed;
    }
    if !containment.fds_0_1_2_open {
        eprintln!("policy-boundary: fail-closed containment rejection: fds 0/1/2 must be open");
        return GatewayExitCode::ContainmentFailed;
    }

    // Step 4: Spawn core binary with clean environment over stdin(0)/stdout(1) pipes
    let mut child = match Command::new(&args.core_bin)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "policy-boundary: failed to exec {}: {e}",
                args.core_bin.display()
            );
            return GatewayExitCode::CoreExecutionFailed;
        }
    };

    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(&frame_bytes) {
            eprintln!("policy-boundary: failed writing 256B frame to core stdin: {e}");
            return GatewayExitCode::CoreExecutionFailed;
        }
        // drop closes stdin pipe so core receives EOF after byte 256
    } else {
        eprintln!("policy-boundary: child stdin handle unavailable");
        return GatewayExitCode::CoreExecutionFailed;
    }

    let output = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("policy-boundary: failed waiting for core binary: {e}");
            return GatewayExitCode::CoreExecutionFailed;
        }
    };

    let core_exit_code = output.status.code().unwrap_or(-1);
    let stdout_sha256 = Sha256Digest::of(&output.stdout);

    if core_exit_code != 0
        || output.stdout.len() != RESPONSE_FRAME_BYTES
        || PolicyResponseFrame::decode(&output.stdout).is_err()
    {
        eprintln!(
            "policy-boundary: core execution failed (exit_code={core_exit_code}, stdout_len={})",
            output.stdout.len()
        );
        return GatewayExitCode::CoreExecutionFailed;
    }

    // Step 5: Write facts-only execution-receipt.json and optional raw 64B frame
    let receipt = ExecutionReceipt {
        schema_version: RECEIPT_SCHEMA_VERSION.to_owned(),
        executable_sha256: actual_core_sha256,
        stdin_sha256,
        stdout_sha256,
        stdout_bytes: output.stdout.clone(),
        core_exit_code,
        containment,
        host,
    };

    if let Err(e) = fs::write(&args.out_receipt, receipt.to_json_string()) {
        eprintln!(
            "policy-boundary: failed writing --out-receipt {}: {e}",
            args.out_receipt.display()
        );
        return GatewayExitCode::InputError;
    }

    if let Some(out_frame) = &args.out_frame {
        if let Err(e) = fs::write(out_frame, &output.stdout) {
            eprintln!(
                "policy-boundary: failed writing --out-frame {}: {e}",
                out_frame.display()
            );
            return GatewayExitCode::InputError;
        }
    }

    GatewayExitCode::Success
}

fn parse_run_args(args: &[String]) -> Result<RunArgs, String> {
    let mut core_bin: Option<PathBuf> = None;
    let mut expected_core_sha256: Option<Sha256Digest> = None;
    let mut envelope_path: Option<PathBuf> = None;
    let mut pubkey_path: Option<PathBuf> = None;
    let mut state_in_path: Option<PathBuf> = None;
    let mut out_receipt: Option<PathBuf> = None;
    let mut out_frame: Option<PathBuf> = None;
    let mut seccomp_mode = SeccompMode::Enforce;
    let mut landlock_mode = LandlockMode::Enforce;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = |idx: usize| -> Result<&str, String> {
            args.get(idx + 1)
                .map(String::as_str)
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match flag {
            "--core-bin" => {
                core_bin = Some(PathBuf::from(next(i)?));
                i += 2;
            }
            "--expected-core-sha256" => {
                expected_core_sha256 = Some(
                    Sha256Digest::parse_hex(next(i)?)
                        .map_err(|e| format!("invalid --expected-core-sha256: {e}"))?,
                );
                i += 2;
            }
            "--envelope" => {
                envelope_path = Some(PathBuf::from(next(i)?));
                i += 2;
            }
            "--pubkey" => {
                pubkey_path = Some(PathBuf::from(next(i)?));
                i += 2;
            }
            "--state-in" => {
                state_in_path = Some(PathBuf::from(next(i)?));
                i += 2;
            }
            "--out-receipt" => {
                out_receipt = Some(PathBuf::from(next(i)?));
                i += 2;
            }
            "--out-frame" => {
                out_frame = Some(PathBuf::from(next(i)?));
                i += 2;
            }
            "--seccomp-mode" => {
                seccomp_mode = match next(i)? {
                    "enforce" => SeccompMode::Enforce,
                    "audit-only" => SeccompMode::AuditOnly,
                    other => {
                        return Err(format!(
                            "invalid --seccomp-mode {other:?}; expected enforce or audit-only"
                        ));
                    }
                };
                i += 2;
            }
            "--landlock-mode" => {
                landlock_mode = match next(i)? {
                    "enforce" => LandlockMode::Enforce,
                    "disabled" => LandlockMode::Disabled,
                    other => {
                        return Err(format!(
                            "invalid --landlock-mode {other:?}; expected enforce or disabled"
                        ));
                    }
                };
                i += 2;
            }
            other => return Err(format!("unknown flag {other:?}")),
        }
    }

    Ok(RunArgs {
        core_bin: core_bin.ok_or("missing required --core-bin")?,
        expected_core_sha256: expected_core_sha256
            .ok_or("missing required --expected-core-sha256")?,
        envelope_path: envelope_path.ok_or("missing required --envelope")?,
        pubkey_path: pubkey_path.ok_or("missing required --pubkey")?,
        state_in_path: state_in_path.ok_or("missing required --state-in")?,
        out_receipt: out_receipt.ok_or("missing required --out-receipt")?,
        out_frame,
        seccomp_mode,
        landlock_mode,
    })
}

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         policy-boundary run --core-bin <PATH> --expected-core-sha256 <HEX> --envelope <FILE.json> --pubkey <FILE.pub> --state-in <FILE.json> --out-receipt <FILE.json> [--out-frame <FILE.bin>] [--seccomp-mode <enforce|audit-only>] [--landlock-mode <enforce|disabled>]\n  \
         policy-boundary diff-check --core-bin <PATH> [--alt-core-bin <PATH>] [--x86-run <PATH>] [--seed <N>] [--mutated <N>] [--out-json <FILE>]\n  \
         policy-boundary stress-runtime --core-bin <PATH> [--out-json <FILE>]\n  \
         policy-boundary probe-host [--out-json <FILE>]"
    );
}
