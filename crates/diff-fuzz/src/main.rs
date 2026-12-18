use rattle_diff_fuzz::{ExitCode, REPRO_SCHEMA_VERSION};
use std::process;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!(
            "rattle-diff-fuzz {} ({})",
            env!("CARGO_PKG_VERSION"),
            REPRO_SCHEMA_VERSION
        );
        process::exit(ExitCode::Clean as i32);
    }
    eprintln!(
        "rattle-diff-fuzz: scaffold only (M1 pending). See docs/specs/spec-3-differential-fuzzer.md"
    );
    process::exit(ExitCode::InputOrEnvError as i32);
}
