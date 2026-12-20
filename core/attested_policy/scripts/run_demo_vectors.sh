#!/bin/sh
# Single-command reproducible demo for Spec 4 ("Verified Core + Attested Boundary").
#
# Usage:
#   ./core/attested_policy/scripts/run_demo_vectors.sh --offline-demo
#   ./core/attested_policy/scripts/run_demo_vectors.sh <tcb-report.json> [policy_core_bin]
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../../.." && pwd)
CARGO_BIN="${CARGO:-cargo}"

cd "$REPO_ROOT"

if [ "${1:-}" = "--offline-demo" ] || [ $# -eq 0 ]; then
  echo "=== [1/4] Building rattle-tcb-audit & rattle-attested-host ==="
  "$CARGO_BIN" build --release -p rattle-tcb-audit -p rattle-attested-host

  echo "=== [2/4] Spec 1 static audit of core/attested_policy ==="
  ./target/release/rattle-tcb-audit validate-policy core/attested_policy/tcb-policy.toml
  ./target/release/rattle-tcb-audit scan-tree --dir core/attested_policy --fail-on-blocking

  echo "=== [3/4] Spec 4 Unified Verifier replay against golden offline bundle ==="
  OUT_VERDICT=$(mktemp)
  trap 'rm -f "$OUT_VERDICT"' EXIT
  ./target/release/rattle-verify-bundle verify \
    --tcb-report core/attested_policy/golden_offline/tcb-report.json \
    --envelope core/attested_policy/golden_offline/v1_allow_envelope.json \
    --pubkey core/attested_policy/golden_offline/root.pub \
    --state-in core/attested_policy/golden_offline/state_in.json \
    --execution-receipt core/attested_policy/golden_offline/execution-receipt.json \
    --strict-machine-claim \
    --out-json "$OUT_VERDICT"
  diff -u core/attested_policy/golden_offline/expected_verdict.json "$OUT_VERDICT"
  echo "Golden offline bundle: VERIFIED_ACCEPT (byte-identical to expected_verdict.json)"

  echo "=== [4/4] Running full Vectors V1-V8 + cross-crate Spec 1->4 test suite ==="
  "$CARGO_BIN" test --release -p rattle-attested-host
  echo "=== Spec 4 offline demo complete (all gates green) ==="
  exit 0
fi

TCB_REPORT="$1"
CORE_BIN="${2:-bazel-bin/core/attested_policy/policy_core}"
GOLDEN="core/attested_policy/golden_offline"

if [ ! -f "$TCB_REPORT" ]; then
  echo "error: TCB report not found: $TCB_REPORT" >&2
  exit 2
fi
if [ ! -x "$CORE_BIN" ]; then
  echo "error: compiled policy_core ELF not found/executable: $CORE_BIN" >&2
  exit 2
fi

"$CARGO_BIN" build --release -p rattle-attested-host
CORE_SHA=$(sha256sum "$CORE_BIN" | awk '{print $1}')
TMP_OUT=$(mktemp -d)
trap 'rm -rf "$TMP_OUT"' EXIT

echo "=== Running policy-boundary against live ELF ($CORE_SHA) ==="
./target/release/policy-boundary run \
  --core-bin "$CORE_BIN" \
  --expected-core-sha256 "$CORE_SHA" \
  --envelope "$GOLDEN/v1_allow_envelope.json" \
  --pubkey "$GOLDEN/root.pub" \
  --state-in "$GOLDEN/state_in.json" \
  --out-receipt "$TMP_OUT/execution-receipt.json" \
  --out-frame "$TMP_OUT/response.bin" \
  --seccomp-mode audit-only \
  --landlock-mode disabled

echo "=== Running rattle-verify-bundle against live TCB report + execution receipt ==="
./target/release/rattle-verify-bundle verify \
  --tcb-report "$TCB_REPORT" \
  --envelope "$GOLDEN/v1_allow_envelope.json" \
  --pubkey "$GOLDEN/root.pub" \
  --state-in "$GOLDEN/state_in.json" \
  --execution-receipt "$TMP_OUT/execution-receipt.json" \
  --out-json "$TMP_OUT/verdict.json"
cat "$TMP_OUT/verdict.json"
