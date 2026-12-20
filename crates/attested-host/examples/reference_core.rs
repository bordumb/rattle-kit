//! Pure-Rust stdin->stdout reference core mirroring `core/attested_policy/src/main.rt`.
//!
//! Used by integration tests and `--offline-demo` so macOS and non-Bazel reviewers
//! can exercise the real `policy-boundary` subprocess SHA-256 + pipe framing path.

use rattle_attested_host::wire::eval_frame_reference;
use rattle_attested_host::REQUEST_FRAME_BYTES;
use std::io::{self, Read, Write};
use std::process;

fn main() {
    // Read up to 257 bytes to mirror `main.rt`'s 257th-byte smuggling probe.
    let mut buf = Vec::with_capacity(REQUEST_FRAME_BYTES + 1);
    let mut handle = io::stdin().take((REQUEST_FRAME_BYTES + 1) as u64);
    if handle.read_to_end(&mut buf).is_err() {
        process::exit(1);
    }

    let resp = eval_frame_reference(&buf);
    let mut out = io::stdout().lock();
    if out.write_all(&resp).is_err() || out.flush().is_err() {
        process::exit(1);
    }
}
