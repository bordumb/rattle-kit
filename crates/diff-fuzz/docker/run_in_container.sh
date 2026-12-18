#!/bin/sh
# Runs Spec 3's 10-minute reproducible check inside an isolated x86-64 Linux container.
# Expected mounts:
#   /workspace/rattle-kit  (read-only or rw)
#   /workspace/rattle      (read-only, with x86-model/x86-run/.lake/build/bin/x86-run built)
#   /tmp/out               (tmpfs output dir)
set -eu

X86_RUN="${X86_RUN:-/workspace/rattle/x86-model/x86-run/.lake/build/bin/x86-run}"
OUT_DIR="${OUT_DIR:-/tmp/diff-fuzz-out}"
SEEDS_DIR="/tmp/diff-fuzz-seeds"

echo "=== Host Kernel & Arch ==="
uname -a

echo "=== 1. Building rattle-diff-fuzz & running 4-canary suite ==="
cargo build --release -p rattle-diff-fuzz
cargo test --release -p rattle-diff-fuzz

echo "=== 2. Building T1-T4 static x86-64 ELF seeds ==="
sh crates/diff-fuzz/seeds/build_seeds.sh "$SEEDS_DIR"

if [ ! -x "$X86_RUN" ]; then
  echo "ERROR: x86-run binary not found at $X86_RUN" >&2
  echo "Build it first on x86-64 Linux with: (cd ../rattle/x86-model/x86-run && lake build)" >&2
  exit 2
fi

echo "=== 3. Running deterministic fuzz campaign (100 runs, seed=20261218) ==="
./target/release/rattle-diff-fuzz run \
  --x86-run "$X86_RUN" \
  --corpus-dir "$SEEDS_DIR" \
  --out-dir "$OUT_DIR" \
  --targets T1,T2,T3,T4 \
  --kernel-profile host-best-effort \
  --seed 20261218 \
  --max-runs 100 \
  --sandbox container

echo "=== 4. Triage Summary ==="
cat "$OUT_DIR/triage_summary.json"
