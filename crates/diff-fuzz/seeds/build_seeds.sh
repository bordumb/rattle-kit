#!/bin/sh
# Builds deterministic static x86-64 ELF seed cases for Spec 3 (run on x86-64 Linux / Docker).
set -eu
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
OUT="${1:-$DIR/built}"
CC="${CC:-gcc}"

mkdir -p "$OUT"

build_seed() {
  name="$1"
  src="$2"
  tc="$3"
  syscalls="$4"
  stdin_hex="$5"
  dst="$OUT/$name"
  mkdir -p "$dst/box_init"
  "$CC" -O2 -march=x86-64-v3 -Wall -Wextra -static -o "$dst/program.elf" "$DIR/src/$src" -lm
  printf '%s' "$stdin_hex" > "$dst/stdin.bin"
  cat > "$dst/meta.json" <<EOF
{
  "target_class": "$tc"
}
EOF
  cat > "$dst/launch.json" <<EOF
{
  "addr_no_randomize": true,
  "stack_mib": 8,
  "threads": 1,
  "cpus": 1,
  "use_chip": true,
  "declared_syscalls": [$syscalls]
}
EOF
}

build_seed "t1_syscalls" "t1_syscalls.c" "T1" "0, 9, 11, 25, 28, 257" "A"
build_seed "t2_stack_align" "t2_stack_align.c" "T2" "0, 9, 11" "B"
build_seed "t3_signals" "t3_signals.c" "T3" "1, 13, 14, 22, 62" ""
build_seed "t4_fma_nan_vdso" "t4_fma_nan_vdso.c" "T4" "0, 1" "12345678"

echo "Built 4 x86-64 seed cases in $OUT"
