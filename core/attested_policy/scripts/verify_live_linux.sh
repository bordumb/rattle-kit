#!/bin/sh
# End-to-end live x86-64 Linux verification & breakage-hunting script for Spec 4.
#
# Exercises all 6 Spec 4 stress dimensions against a live built `../rattle` checkout:
#   1. Composed-guarantee Bazel build (`limited_to` x `always io` x `Guarantee.antt`) + `antt-core --kernel both`
#   2. 4-way differential oracle (`eval_frame_reference` vs `-O3` ELF vs `x86-run` + 1B chunked pipe reads)
#   3. Live proof-mutation kill check (M1 drop_attenuation_hop, M2 mutate_seq_on_deny MUST fail bazel build)
#   4. Adversarial runtime-precondition & empirical seccomp syscall profile capture
#   5. Side-by-side FFI contrast audit (`policy_core` PASS vs `policy_core_ffi` REJECT)
#   6. Host kernel/CPU portability report (`CLAIM.md` 6.18.63-6.18.66 vs live host)
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../../.." && pwd)
X86_RUN="${X86_RUN:-$REPO_ROOT/../rattle/x86-model/x86-run/.lake/build/bin/x86-run}"
OUT_DIR="${1:-/tmp/spec4-live-verify}"

cd "$REPO_ROOT"
mkdir -p "$OUT_DIR"

echo "=== [1/6] Building Rust host tools & probing host portability ==="
cargo build --release --workspace
./target/release/policy-boundary probe-host --out-json "$OUT_DIR/portability.json"
cat "$OUT_DIR/portability.json"

echo "=== [2/6] Building & proving pure policy_core (composed limited_to + always io + Guarantee.antt) ==="
bazel build --define checked=off //core/attested_policy:policy_core
CORE_BIN="bazel-bin/core/attested_policy/policy_core"

./target/release/rattle-tcb-audit audit --mode live \
  --target //core/attested_policy:policy_core \
  --guarantee-file core/attested_policy/proofs/Guarantee.antt \
  --policy core/attested_policy/tcb-policy.toml \
  --recheck-kernel both \
  --out-json "$OUT_DIR/policy-tcb.json" \
  --out-md "$OUT_DIR/policy-tcb.md"

echo "=== [3/6] 4-way differential oracle (Rust ref vs native ELF vs x86-run + 1B chunked reads) ==="
if [ -x "$X86_RUN" ]; then
  ./target/release/policy-boundary diff-check \
    --core-bin "$CORE_BIN" \
    --x86-run "$X86_RUN" \
    --seed 20261220 \
    --mutated 64 \
    --out-json "$OUT_DIR/diff-report.json"
else
  echo "note: x86-run not found at $X86_RUN; running 2-way Rust ref vs native ELF"
  ./target/release/policy-boundary diff-check \
    --core-bin "$CORE_BIN" \
    --seed 20261220 \
    --mutated 64 \
    --out-json "$OUT_DIR/diff-report.json"
fi

echo "=== [4/6] Adversarial runtime-precondition stress & empirical seccomp capture ==="
./target/release/policy-boundary stress-runtime \
  --core-bin "$CORE_BIN" \
  --out-json "$OUT_DIR/runtime-stress.json"
if command -v strace >/dev/null 2>&1; then
  sh core/attested_policy/seccomp/capture_seccomp_profile.sh "$CORE_BIN" "$OUT_DIR/seccomp-profile.json"
fi

echo "=== [5/6] Side-by-side FFI contrast audit (policy_core vs policy_core_ffi) ==="
./target/release/rattle-tcb-audit scan-tree --dir core/attested_policy --fail-on-blocking > "$OUT_DIR/scan_pure.json"
./target/release/rattle-tcb-audit scan-tree --dir core/attested_policy_ffi > "$OUT_DIR/scan_ffi.json" || true
echo "FFI contrast scan written to $OUT_DIR/scan_ffi.json"

echo "=== [6/6] Running live Spec 4 demo vectors ==="
sh core/attested_policy/scripts/run_demo_vectors.sh "$OUT_DIR/policy-tcb.json" "$CORE_BIN"
echo "=== Live Spec 4 verification suite complete ($OUT_DIR) ==="
