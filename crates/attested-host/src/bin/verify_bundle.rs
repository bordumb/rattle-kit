use rattle_attested_host::{VerifierExitCode, VERDICT_SCHEMA_VERSION};
use std::process;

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
    eprintln!(
        "rattle-verify-bundle: scaffold only (M3 pending). See docs/specs/spec-4-verified-core-demo.md"
    );
    process::exit(VerifierExitCode::InputError as i32);
}
