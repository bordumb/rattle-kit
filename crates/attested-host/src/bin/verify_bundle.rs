//! `rattle-verify-bundle` — Independent Unified Verifier for Spec 4.
//!
//! Consumes:
//! - `--tcb-report <FILE.json>` (Spec 1 `rattle-tcb-report/v1`)
//! - `--envelope <FILE.json>` (signed `approval-envelope/v1`)
//! - `--pubkey <FILE.pub>` (root Ed25519 public key)
//! - `--state-in <FILE.json>` (input policy state)
//! - `--execution-receipt <FILE.json>` (facts-only `execution-receipt/v1` from `policy-boundary`)
//!
//! Emits canonical `rattle-unified-verdict/v1` JSON and exits with:
//! `0` (VERIFIED_ACCEPT), `20` (code/proof), `21` (auth/binding),
//! `22` (containment/execution), `23` (machine claim drift under `--strict-machine-claim`),
//! or `2` (usage / malformed input JSON).

use rattle_attested_host::verifier::{verify_bundle, VerifyInputs};
use rattle_attested_host::{VerifierExitCode, VERDICT_SCHEMA_VERSION};
use std::fs;
use std::path::PathBuf;
use std::process;

struct VerifyArgs {
    tcb_report: PathBuf,
    envelope: PathBuf,
    pubkey: PathBuf,
    state_in: PathBuf,
    execution_receipt: PathBuf,
    strict_machine_claim: bool,
    out_json: Option<PathBuf>,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!(
            "rattle-verify-bundle {} ({})",
            env!("CARGO_PKG_VERSION"),
            VERDICT_SCHEMA_VERSION
        );
        process::exit(VerifierExitCode::VerifiedAccept as i32);
    }
    if args.len() < 2 || args[1] == "--help" || args[1] == "-h" {
        print_usage();
        process::exit(if args.len() >= 2 { 0 } else { 2 });
    }
    if args[1] != "verify" {
        eprintln!("rattle-verify-bundle: unknown subcommand {:?}", args[1]);
        print_usage();
        process::exit(VerifierExitCode::InputError as i32);
    }

    let parsed = match parse_verify_args(&args[2..]) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("rattle-verify-bundle: {msg}");
            process::exit(VerifierExitCode::InputError as i32);
        }
    };

    let tcb_report_raw = read_bytes_or_exit(&parsed.tcb_report, "--tcb-report");
    let envelope_raw = read_bytes_or_exit(&parsed.envelope, "--envelope");
    let pubkey_text = read_string_or_exit(&parsed.pubkey, "--pubkey");
    let state_in_text = read_string_or_exit(&parsed.state_in, "--state-in");
    let receipt_raw = read_bytes_or_exit(&parsed.execution_receipt, "--execution-receipt");

    let verdict = match verify_bundle(VerifyInputs {
        tcb_report_raw: &tcb_report_raw,
        envelope_raw: &envelope_raw,
        pubkey_text: &pubkey_text,
        state_in_text: &state_in_text,
        receipt_raw: &receipt_raw,
        strict_machine_claim: parsed.strict_machine_claim,
    }) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("rattle-verify-bundle: input error: {e}");
            process::exit(VerifierExitCode::InputError as i32);
        }
    };

    let rendered = verdict.to_json_string();
    if let Some(out_path) = &parsed.out_json {
        if let Err(e) = fs::write(out_path, &rendered) {
            eprintln!(
                "rattle-verify-bundle: failed writing --out-json {}: {e}",
                out_path.display()
            );
            process::exit(VerifierExitCode::InputError as i32);
        }
    } else {
        print!("{rendered}");
    }

    process::exit(verdict.exit_code as i32);
}

fn read_bytes_or_exit(path: &PathBuf, flag: &str) -> Vec<u8> {
    match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "rattle-verify-bundle: failed reading {flag} {}: {e}",
                path.display()
            );
            process::exit(VerifierExitCode::InputError as i32);
        }
    }
}

fn read_string_or_exit(path: &PathBuf, flag: &str) -> String {
    match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "rattle-verify-bundle: failed reading {flag} {}: {e}",
                path.display()
            );
            process::exit(VerifierExitCode::InputError as i32);
        }
    }
}

fn parse_verify_args(args: &[String]) -> Result<VerifyArgs, String> {
    let mut tcb_report: Option<PathBuf> = None;
    let mut envelope: Option<PathBuf> = None;
    let mut pubkey: Option<PathBuf> = None;
    let mut state_in: Option<PathBuf> = None;
    let mut execution_receipt: Option<PathBuf> = None;
    let mut strict_machine_claim = false;
    let mut out_json: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = |idx: usize| -> Result<&str, String> {
            args.get(idx + 1)
                .map(String::as_str)
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match flag {
            "--tcb-report" => {
                tcb_report = Some(PathBuf::from(next(i)?));
                i += 2;
            }
            "--envelope" => {
                envelope = Some(PathBuf::from(next(i)?));
                i += 2;
            }
            "--pubkey" => {
                pubkey = Some(PathBuf::from(next(i)?));
                i += 2;
            }
            "--state-in" => {
                state_in = Some(PathBuf::from(next(i)?));
                i += 2;
            }
            "--execution-receipt" => {
                execution_receipt = Some(PathBuf::from(next(i)?));
                i += 2;
            }
            "--strict-machine-claim" => {
                strict_machine_claim = true;
                i += 1;
            }
            "--out-json" => {
                out_json = Some(PathBuf::from(next(i)?));
                i += 2;
            }
            other => return Err(format!("unknown flag {other:?}")),
        }
    }

    Ok(VerifyArgs {
        tcb_report: tcb_report.ok_or("missing required --tcb-report")?,
        envelope: envelope.ok_or("missing required --envelope")?,
        pubkey: pubkey.ok_or("missing required --pubkey")?,
        state_in: state_in.ok_or("missing required --state-in")?,
        execution_receipt: execution_receipt.ok_or("missing required --execution-receipt")?,
        strict_machine_claim,
        out_json,
    })
}

fn print_usage() {
    eprintln!(
        "Usage: rattle-verify-bundle verify \\\n  \
         --tcb-report <FILE.json> \\\n  \
         --envelope <FILE.json> \\\n  \
         --pubkey <FILE.pub> \\\n  \
         --state-in <FILE.json> \\\n  \
         --execution-receipt <FILE.json> \\\n  \
         [--strict-machine-claim] \\\n  \
         [--out-json <FILE.json>]"
    );
}
