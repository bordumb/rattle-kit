#!/bin/sh
# Turn-key Fly.io x86-64 Firecracker launcher for Spec 3 (`rattle-diff-fuzz`) + live Rattle checks.
#
# Prerequisites (run from your local terminal, NOT inside an offline sandbox):
#   - `fly` CLI logged in (`fly auth whoami`)
#   - `rattle` repo URL or local tarball upload
#
# Usage:
#   ./scripts/fly_fuzz.sh [APP_NAME]
set -eu

APP="${1:-rattle-fuzz-box-$(date +%Y%m%d)}"
REGION="${FLY_REGION:-iad}"
MEMORY_MB="${FLY_MEMORY_MB:-16384}"
CPUS="${FLY_CPUS:-8}"

echo "=== Creating ephemeral x86-64 Fly app: $APP (cpus=$CPUS, mem=${MEMORY_MB}MiB, region=$REGION) ==="
fly apps create "$APP"

cat <<'EOF'
=== Next: Launch the x86-64 performance microVM ===
Run:
  fly machine run debian:bookworm-slim \
    --app "$APP" \
    --region "$REGION" \
    --vm-cpu-kind performance --vm-cpus "$CPUS" --vm-memory "$MEMORY_MB" \
    --shell /bin/bash -- sleep infinity

Then SSH in:
  fly ssh console --app "$APP"

Inside the Fly VM, run:
  uname -a && grep -oE 'avx2|fma' /proc/cpuinfo | sort -u
  sysctl -w kernel.shmmax=8589934592 kernel.shmall=2097152
  apt-get update && apt-get install -y git curl build-essential procps util-linux
  curl -sSf https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh | sh -s -- -y
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
  export PATH="$HOME/.elan/bin:$HOME/.cargo/bin:$PATH"

  git clone https://github.com/anthropics/rattle.git /root/rattle
  (cd /root/rattle/x86-model/x86-run && lake build && sh check.sh)

  # Upload rattle-kit via `fly ssh sftp put` or `git clone`, then run:
  export RATTLE_DIFF_FUZZ_SANDBOX_VM=1
  sh /root/rattle-kit/crates/diff-fuzz/seeds/build_seeds.sh /tmp/seeds
  (cd /root/rattle-kit && cargo build --release -p rattle-diff-fuzz && \
    ./target/release/rattle-diff-fuzz run \
      --x86-run /root/rattle/x86-model/x86-run/.lake/build/bin/x86-run \
      --corpus-dir /tmp/seeds \
      --out-dir /tmp/diff-fuzz-out \
      --targets T1,T2,T3,T4 \
      --kernel-profile host-best-effort \
      --seed 20261218 \
      --max-runs 500 \
      --sandbox vm)

  cat /tmp/diff-fuzz-out/triage_summary.json

When finished, destroy the app to stop billing:
  fly apps destroy "$APP"
EOF
