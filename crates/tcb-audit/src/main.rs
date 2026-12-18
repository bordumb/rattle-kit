use rattle_tcb_audit::{ExitCode, SCHEMA_VERSION};
use std::process;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("rattle-tcb-audit {} ({})", env!("CARGO_PKG_VERSION"), SCHEMA_VERSION);
        process::exit(ExitCode::Pass as i32);
    }
    eprintln!(
        "rattle-tcb-audit: scaffold only (M1 pending). See docs/specs/spec-1-tcb-axiom-auditor.md"
    );
    process::exit(ExitCode::InputOrUsageError as i32);
}
