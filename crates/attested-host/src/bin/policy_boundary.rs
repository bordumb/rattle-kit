use rattle_attested_host::{REQUEST_FRAME_BYTES, RESPONSE_FRAME_BYTES};
use std::process;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!(
            "policy-boundary {} (frame {}B -> {}B)",
            env!("CARGO_PKG_VERSION"),
            REQUEST_FRAME_BYTES,
            RESPONSE_FRAME_BYTES
        );
        process::exit(0);
    }
    eprintln!(
        "policy-boundary: scaffold only (M2 pending). See docs/specs/spec-4-verified-core-demo.md"
    );
    process::exit(2);
}
