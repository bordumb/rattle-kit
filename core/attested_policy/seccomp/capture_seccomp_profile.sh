#!/bin/sh
# Captures the exact empirical Linux syscall allowlist for a compiled `policy_core` ELF
# across Vectors V1-V5 via `strace`, resolving Spec 4 [VERIFY] #1 before locking seccomp-bpf.
#
# Usage (on x86-64 Linux):
#   ./core/attested_policy/seccomp/capture_seccomp_profile.sh <policy_core_bin> [out.json]
set -eu

CORE_BIN="${1:-bazel-bin/core/attested_policy/policy_core}"
OUT_JSON="${2:-/tmp/policy_core_seccomp_profile.json}"

if [ "$(uname -s)" != "Linux" ]; then
  echo "error: capture_seccomp_profile.sh requires Linux with strace" >&2
  exit 2
fi
if [ ! -x "$CORE_BIN" ]; then
  echo "error: executable not found: $CORE_BIN" >&2
  exit 2
fi
if ! command -v strace >/dev/null 2>&1; then
  echo "error: strace not installed" >&2
  exit 2
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# Generate 0B, 100B, 256B, and 257B test frames
: > "$TMP/in_0.bin"
dd if=/dev/zero bs=100 count=1 of="$TMP/in_100.bin" 2>/dev/null
dd if=/dev/zero bs=256 count=1 of="$TMP/in_256.bin" 2>/dev/null
dd if=/dev/zero bs=257 count=1 of="$TMP/in_257.bin" 2>/dev/null

: > "$TMP/raw_syscalls.txt"
for f in "$TMP"/in_*.bin; do
  strace -f -e trace=all -o "$TMP/trace.log" "$CORE_BIN" < "$f" >/dev/null 2>&1 || true
  sed -n 's/^\([0-9]* *\)\?\([a-zA-Z0-9_]*\)(.*/\2/p' "$TMP/trace.log" >> "$TMP/raw_syscalls.txt"
done

SORTED=$(sort -u "$TMP/raw_syscalls.txt" | grep -v '^$')
KERNEL=$(uname -r)

{
  printf '{\n'
  printf '  "schema_version": "rattle-seccomp-allowlist/v1",\n'
  printf '  "target": "//core/attested_policy:policy_core",\n'
  printf '  "captured_on_kernel": "%s",\n' "$KERNEL"
  printf '  "default_action": "SCMP_ACT_ERRNO_EPERM",\n'
  printf '  "note": "Always retain Rattle runtime syscalls (mremap, madvise, sched_yield, pwritev2) per THREAT_MODEL_DETAILS.md#L242",\n'
  printf '  "observed_syscalls": [\n'
  FIRST=1
  for sc in $SORTED; do
    if [ "$FIRST" -eq 0 ]; then printf ',\n'; fi
    printf '    "%s"' "$sc"
    FIRST=0
  done
  printf '\n  ]\n}\n'
} > "$OUT_JSON"

echo "Captured empirical syscall allowlist -> $OUT_JSON"
cat "$OUT_JSON"
