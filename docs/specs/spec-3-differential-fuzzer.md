# Spec 3 — Differential Semantics & Boundary Fuzzer (Model vs. Reality)

- **Status**: Implemented (v0.1 — M1–M4 complete; live Linux `x86-run` campaign packaged via `crates/diff-fuzz/docker/`)
- **Upstream Target**: `anthropics/rattle` (`../rattle/rattle` + `../rattle/x86-model`, pinned baseline commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`)
- **Tool Name & Path**: `rattle-diff-fuzz` (`crates/diff-fuzz/` in `rattle-kit`)
- **Primary Audience**: `x86-model` and Rattle backend/runtime maintainers

---

## 1. Problem & Non-Goals

### Problem

Rattle's end-to-end verification theorem (`IsBuiltFrom`) terminates at the formal model of x86-64 and Linux (`x86-model/x86` and `x86-model/x86-user`). As both `README.md` and `x86-model/x86-user/docs/CLAIM.md` state explicitly, **matching real hardware and real Linux kernels is tested, not proved**:

- `x86-model/x86-user/docs/CLAIM.md` models Linux 6.18.63–6.18.66 and explicitly records known gaps: previous validation compared 50,000+ single calls and 90–350 multi-step cases (often on emulated CPUs), skipped ~50% of threaded cases as too large or not `Defined`, and left "a few refused traces with no known cause."
- Real deployment targets frequently run kernels *other* than 6.18.66 (older LTS kernels, newer kernels, containerized seccomp profiles, AMD vs. Intel microarchitectures with differing FMA/AVX-512 NaN payloads or `x86-model/x86/docs/ERRATA.md` workarounds).
- Only the **Lean** twin of `x86-model` is executable via `x86-run`; the AnTT twin consumed by Rattle's backend proofs is assumed equivalent.
- Rattle programs that link foreign code (`cc_deps`/`rust_deps`, `rattle_join`), cross stack/OOM limits, receive signals, or execute with non-standard startup states (e.g., closed fds 0/1/2, tight `RLIMIT_STACK`, strict seccomp) operate right at the edge of `CLAIM.md` L1–L21 and U1–U13—where silent semantic divergence between model assumptions and real Linux behavior invalidates verified guarantees.

Today, `x86-model/x86-run/check.sh` only boots a tiny kernel and compares a handful of native runs. There is no automated, coverage-guided **differential boundary fuzzer** that systematically probes the model-vs.-reality seam, respects `CLAIM.md`'s one-sided simulation semantics, minimizes divergences into self-contained reproducers, and triages true model bugs apart from documented `x86-run` runner choices or host noise.

### Non-Goals

- **Not a proof of `x86-model` soundness**: Fuzzing can falsify `CLAIM.md` and find real divergences; it can never prove the absence of model bugs.
- **Not a general-purpose Linux kernel fuzzer (like syzkaller)**: We specifically fuzz the **user-space instruction + syscall + signal + ABI surface** that Rattle executables and `x86-user/docs/CLAIM.md` cover.
- **Not a security sandbox for hostile untrusted inputs**: `x86-run/README.md` warns that `x86-run` forwards host syscalls through a stand-in process (`host.c`/`confine.c`) with best-effort Landlock confinement. The fuzzer must execute inside an externally isolated VM/container.
- **Not testing gVisor or 32-bit binaries**: `CLAIM.md#L329` explicitly states gVisor does not match, and `x86-run/docs/DETAILS.md#L57` refuses 32-bit ELF binaries.

---

## 2. Assumed Repo Facts vs. Open Questions

### Verified Facts (from commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`)

| Area | Verified Fact | Source in Upstream Checkout |
|---|---|---|
| Formal simulation claim | `CLAIM.md` is **one-sided**: for a `Defined` program under assumptions L1–L21 and no undefined acts U1–U13, *some* `Run` of `Linux.kernel A scope` follows each real run. The model may allow extra runs Linux never takes. | `x86-model/x86-user/docs/CLAIM.md#L1-L29` |
| Executable model runner | `x86-run/.lake/build/bin/x86-run` runs Linux x86-64 ELFs on the Lean `x86-user` semantics (~250k insns/sec on Sapphire Rapids). Requires x86-64 Linux ≥ 6.7, Haswell/Gracemont/Zen+, ≥ 1 GB RAM, 9–14 GiB virtual address space (5.1 GiB SysV shm). | `x86-model/x86-run/README.md` |
| `x86-run` determinism & flags | Supports `--box DIR`, `--threads`, `--cpus`, `--stack`, `--chip`, `--amx`, `--net`, and seed control. Exit code `125` indicates runner stopped (unmodeled instruction/call/bad pointer). | `x86-model/x86-run/README.md`, `x86-model/x86-run/docs/DETAILS.md` |
| Known `x86-run` vs. native diffs | Documented in `x86-run/docs/DETAILS.md#L36-L57`: 8 MiB transfer cap, `signalfd`/`MAP_HUGETLB`/`process_vm_*`/namespaces/RT policies fail, signal frames hold only x87+SSE state, unmapped memory not reclaimed, 18 optional syscalls return `ENOSYS` (`refusedCalls`), `RDTSC` counts steps, `RDRAND` never fails, `RLIMIT_AS`/`RLIMIT_DATA` only noted, mapped-file sync only at syscalls. | `x86-model/x86-run/docs/DETAILS.md` |
| Hardware errata & NaN assumptions | `x86/docs/ERRATA.md` lists Intel/AMD errata left out of the model (noting Linux does not set workarounds for AMD 1021, 1033, 1049, 1091, 1095, 1514). For FMA and AVX-512 NaN payloads on AMD, the model assumes Intel's choice (notes N28 and N30). | `x86-model/x86/docs/ERRATA.md`, `rattle/docs/THREAT_MODEL_DETAILS.md#L40` |
| Rattle runtime syscall dependencies | Runtime relies on syscalls not visible in source (`mremap`, `madvise`, `sched_yield`, `pwritev2` on panic); assumes fds 0/1/2 open, vDSO stack ≤ 4088 B, `SIGPIPE` unblocked at start, `RDTSC` enabled if clock read. | `rattle/docs/THREAT_MODEL_DETAILS.md#L236-L249` |
| Backend fuzz precedent | Rattle builds binaries under `--baseline`, dev (`--fuel`), and `-O3` (`--whole-program`) and has a MIR interpreter used in prior backend testing. | `rattle/bazel/rules.bzl`, `rattle/docs/THREAT_MODEL_DETAILS.md#L381` |

### Open Questions & Unverified Details (`[VERIFY]`)

1. **Verified (`X86Run/Run/Main.lean:26-36,425-439`)**: Exact `x86-run` CLI flags verified directly from Lean source: `--box DIR`, `--seed N`, `--stack MiB`, `--threads N`, `--cpus N`, `--chip` (boolean), `--amx`, `--count` (never `--net`), plus all 18 `refusedCalls` syscalls encoded verbatim in `crates/diff-fuzz/src/triage.rs`.
2. **`[VERIFY]` Trace-checker mode vs. single-path `x86-run`**: Confirm whether a Lean nondeterministic trace-replay validator exists inside `../rattle/x86-model/x86-user/` (resolving one-sided simulation checks directly).
3. **`[VERIFY]` Rattle MIR interpreter CLI**: Confirm exact `rattle` subcommand and flags to execute `.rtm` MIR files on the MIR interpreter for optional 3-way differential checks.
4. **`[VERIFY]` Target Linux 6.18.66 test host availability**: Confirm whether CI runs on stock Ubuntu (`linux 6.8`/`6.11`, exercising `host-best-effort` kernel-drift rules) or a dedicated KVM VM booting Linux `6.18.66`.
5. **`[VERIFY]` Lean vs. AnTT `x86-model` drift check**: Confirm whether an automated structural diff script between `x86-model/x86*/lean` and `x86-model/x86*/antt` exists.

---

## 3. Interfaces, Schemas & CLI Contracts

### Oracle & Comparison Model

The fuzzer compares executions of the **same x86-64 Linux ELF binary** (and optionally its Rattle `.rt` / `.rtm` source across optimization tiers) under a unified **Observed Execution Summary (OES)**:

```text
                       ┌──────────────────────────┐
                       │   Seed / Mutated Input   │
                       │ (ELF + Launch Manifest)  │
                       └────┬────────────────┬────┘
                            │                │
         ┌──────────────────▼───┐        ┌───▼──────────────────┐
         │  Oracle A: Model     │        │  Oracle B: Reality   │
         │  x86-run (Lean       │        │  Real x86-64 Linux   │
         │  x86-user semantics) │        │  (6.18.66 VM or      │
         │  [--seed, --chip]    │        │   target container)  │
         └──────────┬───────────┘        └───────────┬──────────┘
                    │ OES_model                      │ OES_real
                    └──────────────┬─────────────────┘
                                   ▼
                     ┌──────────────────────────┐
                     │  One-Sided Comparator &  │
                     │  CLAIM.md Triage Engine  │
                     └─────────────┬────────────┘
                                   ▼ (on divergence)
                     ┌──────────────────────────┐
                     │ Delta Minimizer -> Repro │
                     │ Bundle + repro.json      │
                     └──────────────────────────┘
```

- **Primary 2-Way Oracle (`model-vs-linux`)**: Executes ELF `E` under identical `LaunchManifest` (`argv`, `envp`, `stdin`, `rlimits`, `fds`, `box` contents, `ADDR_NO_RANDOMIZE`) on `x86-run` and real x86-64 Linux (without `ptrace`/`strace` on the oracle run so `CLAIM.md` U7 stays satisfied; diagnostic `strace` runs only on a secondary pass after divergence).
- **Optional 3-Way Oracle (`mir-vs-o3-vs-model-vs-linux`)**: Compares Rattle MIR interpreter `[VERIFY]` vs. `--baseline` vs. `-O3` vs. `x86-run` vs. real Linux.
- **One-Sided Simulation Handling (`CLAIM.md`)**: Deterministic, single-threaded `Defined` programs MUST match on `(termination_kind, exit_code_or_signal, stdout_bytes, stderr_bytes, box_tree_hash)`. Nondeterministic cases run a multi-seed sweep (`--x86-run-seeds N`, default `4`–`8`) and optional Lean trace validator `[VERIFY]` plus the `DETAILS.md` filter before promoting to `TRUE_MODEL_DIVERGENCE`.

### Corpus Generation, Mutation & Boundary Coverage Targets

| Target Class | Mutation / Probe Surfaces | Specific `CLAIM.md` / `THREAT_MODEL` Boundary Tested |
|---|---|---|
| **T1 — Syscalls & Error Paths** | Boundary args to `read`/`write`/`pread64`/`pwritev2`, `openat` (`ENOENT`/`EACCES`/`ELOOP`), `mmap`/`munmap`/`mprotect`/`mremap`, `madvise` (`MADV_DONTNEED`, `MADV_FREE`, `MADV_GUARD_INSTALL`), `brk`, `futex`, `clock_gettime`, post-6.18 `ENOSYS`, closed fds 0/1/2 at `execve`. | `CLAIM.md` Calls table, `THREAT_MODEL_DETAILS.md#L242,L248`, `DETAILS.md` `refusedCalls`. |
| **T2 — Alignment, Stack & OOM** | Stack frames near `RLIMIT_STACK` (dev vs. O3 frame growth), 1–5 MiB local arrays, `mmap` hints near `vm.mmap_min_addr` (4096) and 42–59 TiB, unaligned SIMD loads/stores, empty slice non-null aligned pointers, `RLIMIT_AS` / `RLIMIT_NOFILE` exhaustion. | `THREAT_MODEL_DETAILS.md#L21-L27,L71,L258`, `CLAIM.md` L13, L17, L18. |
| **T3 — Signals & Interruptions** | `SIGPIPE` on closed pipe write, `rt_sigprocmask` + `rt_sigaction` + `SA_RESTART` vs. `EINTR`/`ERESTARTSYS`, `sigaltstack` near minimal frame sizes (`DETAILS.md` x87+SSE-only frame), `SIGALRM`/`SIGUSR1` during blocking calls, `SIGTERM`/`SIGQUIT` before/after thread spawn. | `CLAIM.md` Signals table, `THREAT_MODEL_DETAILS.md#L238`, `DETAILS.md#L11,L52`. |
| **T4 — ISA, Floats & vDSO** | AVX2/FMA and `--processor x86-64-v4+vbmi2+vnni+vpopcntdq` NaN propagation (AMD vs. Intel N28/N30), denormals/rounding modes (`MXCSR`), `REP MOVSB`/`SCASB` edge lengths, `clock_gettime` via vDSO under tight stack (≤ 4088 B check). | `THREAT_MODEL_DETAILS.md#L40,L240,L244`, `CLAIM.md` L1, L11, `ERRATA.md`. |
| **T5 — Linking & FFI/ABI Seams** | `rattle_binary` with `cc_deps`/`rust_deps` and `rattle_join`: struct layout across C/Rust/Rattle, empty slice across FFI, `foreign_stack` frame > 1 MiB guard-page probe, `Option<&T>`/`repr(transparent)` fn-ptr ABI check, C `exit()` vs. multi-thread teardown. | `THREAT_MODEL_DETAILS.md#L71-L78,L258,L296`, `rattle/bazel/foreign.bzl`. |

### CLI Contract (`rattle-diff-fuzz`)

```text
rattle-diff-fuzz run [OPTIONS]
  --x86-run <PATH>                    # Path to ../rattle/x86-model/x86-run/.lake/build/bin/x86-run
  --corpus-dir <DIR>                  # Seed corpus directory (ELF + manifest or .rt crates)
  --out-dir <DIR>                     # Output directory for crashes, divergences, and coverage stats
  --targets <T1,T2,T3,T4,T5>          # Comma-separated target classes (default: T1,T2,T3,T4)
  --oracle <model-vs-linux|3way>      # Comparison mode (default: model-vs-linux)
  --kernel-profile <linux-6.18.66|host-best-effort>
  --max-runs <N>                      # Execution budget (or --max-seconds <S>)
  --seed <U64>                        # Master PRNG seed for deterministic campaign replay
  --timeout-ms <MS>                   # Per-case wall-clock timeout (default: 5000 model, 1000 native)
  --x86-run-seeds <N>                 # Multi-seed sweep on mismatch (default: 4)
  --sandbox <vm|container|unconfined-i-understand-risk>

rattle-diff-fuzz minimize --repro <REPRO_DIR> --out <MIN_REPRO_DIR>
rattle-diff-fuzz replay --repro <REPRO_DIR> [--verify-triage]
```

### Exit Codes

| Exit Code | Meaning |
|---:|---|
| `0` | Campaign completed with zero `TRUE_MODEL_DIVERGENCE` and zero `COMPILER_OR_ABI_DIVERGENCE` findings. |
| `10` | One or more `TRUE_MODEL_DIVERGENCE` reproducers found and minimized. |
| `11` | One or more `COMPILER_OR_ABI_DIVERGENCE` reproducers found (MIR vs. binary or O3 vs. baseline). |
| `2` | Invalid arguments, missing `x86-run` binary, non-Linux host, or unsupported sandbox mode. |
| `3` | Infrastructure/environment failure (SysV shm exhausted, container/VM runtime unavailable). |

### Minimized Reproducer Format (`findings/<repro_id>/`)

```text
<repro_id>/
├── repro.json              # Machine-readable metadata, triage verdict, hashes, host fingerprint
├── launch.json             # Exact argv, envp, rlimits, open_fds, personality (ADDR_NO_RANDOMIZE), timeout
├── stdin.bin               # Minimized stdin bytes
├── box_init/               # Initial files placed inside --box
├── program.elf             # Exact x86-64 ELF binary (plus optional source.rt / source.c + BUILD.bazel)
├── diff.json               # Normalized OES_model vs OES_real (and optional OES_mir) comparison
└── replay.sh               # Self-contained POSIX shell script reproducing native vs x86-run side-by-side
```

`repro.json` schema (`rattle-diff-repro/v1`):

```json
{
  "schema_version": "rattle-diff-repro/v1",
  "repro_id": "div-20261218-t1-mremap-0042",
  "triage_class": "TRUE_MODEL_DIVERGENCE | COMPILER_OR_ABI_DIVERGENCE | RUNNER_CHOICE_OR_LIMITATION | ASSUMPTION_VIOLATION_OR_KERNEL_DRIFT | HARNESS_NOISE",
  "triage_reason": "Deterministic single-threaded ELF exited 0 on Linux 6.18.66 but exited 1 on x86-run across 4 seeds; all L1-L21/U1-U13 preconditions satisfied.",
  "target_class": "T1",
  "claim_refs": ["x86-user/CLAIM.md#Calls", "THREAT_MODEL_DETAILS.md#L242"],
  "host_fingerprint": {
    "uname_release": "6.18.66",
    "arch": "x86_64",
    "cpu_vendor": "GenuineIntel",
    "cpu_model_name": "...",
    "cpu_flags_subset": ["avx2", "fma"],
    "microcode_rev": "0x...",
    "kernel_profile": "linux-6.18.66",
    "in_vm_or_container": "kvm-vm"
  },
  "artifacts": {
    "elf_sha256": "<sha256>",
    "stdin_sha256": "<sha256>",
    "rattle_commit": "3237c1496bb7566637d2bacf51c67d8c984d4e56",
    "x86_run_sha256": "<sha256>"
  },
  "minimized": {
    "original_size_bytes": 16384,
    "minimized_size_bytes": 412,
    "reproduces_consistently": "5/5"
  }
}
```

### Normative Triage Rules (Priority Decision Tree)

1. **Rule 1 → `HARNESS_NOISE`**: Fails to reproduce `3/3` on native Linux, timed out, or diverged only on unnormalized wall-clock/ASLR values.
2. **Rule 2 → `RUNNER_CHOICE_OR_LIMITATION`**: `x86-run` exited `125`, hit a documented `DETAILS.md#L38-L57` exclusion (`signalfd`, `MAP_HUGETLB`, `process_vm_*`, > 8 MiB transfer, x87+SSE signal frame, etc.), or matched `OES_real` under another `--x86-run-seeds` seed.
3. **Rule 3 → `ASSUMPTION_VIOLATION_OR_KERNEL_DRIFT`**: Kernel outside `6.18.63..=6.18.66` on a kernel-version-sensitive path, CPU matches an unmitigated `ERRATA.md` row or AMD FMA/AVX-512 NaN payload vs. Intel N28/N30, or triggered U1–U13 / violated L1–L21.
4. **Rule 4 → `COMPILER_OR_ABI_DIVERGENCE`**: In `3way` mode, MIR interpreter, `--baseline`, and `-O3` disagree on a proved `Defined` program.
5. **Rule 5 → `TRUE_MODEL_DIVERGENCE`**: Reproduces `5/5` deterministically under valid L1–L21/U1–U13, outside `DETAILS.md` exclusions, rejected across all seeds. **Exit `10`.**

---

## 4. Threat Model & TCB Accounting

### Execution Safety & Sandboxing Requirements

Because `x86-run/README.md#L35` explicitly states its Landlock confinement is best-effort only:
1. `rattle-diff-fuzz` refuses to run unless `--sandbox vm` (KVM microVM) or `--sandbox container` (rootless user-ns, `--network=none`, read-only rootfs, fresh tmpfs `--box`, cgroup v2 `memory.max`/`pids.max`/`cpu.max`) is active, or explicit `--sandbox unconfined-i-understand-risk`.
2. Never pass `--net` to `x86-run`.
3. Native oracle runs without `ptrace`/`strace` (preserving U7) under identical `rlimits`, clean `envp`, `ADDR_NO_RANDOMIZE`, and fresh tmpfs working dir.
4. Worker runs in a fresh IPC namespace or cleans SysV shm (`ipcs -m`) so crashed `x86-run` runs never leak 5.1 GiB segments.

### Fuzzer & Oracle TCB Accounting

| Component | Trusted For | Failure Mode | Mitigation |
|---|---|---|---|
| `x86-run` + Lean runtime + `host.c`/`confine.c` | Faithful execution of `x86-user` semantics | Shim bug hides or fabricates divergence | Rule 2 separates documented shim limits; `replay.sh` enables manual audit against Lean definitions. |
| Comparator & triage rules | Not dropping real divergences as noise | Over-broad Rule 2/3 filter | All discards counted & sampled in `triage_summary.json`; every Rule 2/3 filter cites an exact `DETAILS.md`/`CLAIM.md` clause. |
| Delta minimizer | Preserving exact `triage_class` while shrinking | Shrinking turns bug into exit-125/OOM | Minimizer re-runs full triage engine on every shrink step and rejects class drift. |
| Host Linux kernel & CPU | Reality ground truth | Host kernel bug / CPU erratum | `repro.json` records `uname -r`, CPU vendor/family/model, flags, microcode; checked against `ERRATA.md`. |

---

## 5. Verification & Acceptance Criteria

### Quantitative Acceptance Criteria

1. **4-canary triage suite**:
   - Canary 1 (injected true divergence) → `TRUE_MODEL_DIVERGENCE` (exit `10`).
   - Canary 2 (`x86-run` exit `125` / `signalfd`) → `RUNNER_CHOICE_OR_LIMITATION` (exit `0`).
   - Canary 3 (unnormalized ASLR pointer) → `HARNESS_NOISE` (exit `0`).
   - Canary 4 (non-6.18 kernel-version diff) → `ASSUMPTION_VIOLATION_OR_KERNEL_DRIFT` (exit `0`).
2. **Reproducer fidelity**: `replay.sh` reproduces `diff.json` `5/5` times in a clean container/VM.
3. **Resource hygiene**: Zero leaked SysV shm segments or orphan processes after 100 runs.
4. **Coverage reporting**: Campaign emits `(syscall_nr, return_class)` matrix and `T1–T5` counts.

### 10-Minute Reproducible Check

Requires **x86-64 Linux (≥ 6.7)** container/VM with `../rattle/x86-model/x86-run` built (`lake build`):

```sh
# 1. Verify upstream x86-run smoke test (~30s)
(cd ../rattle/x86-model/x86-run && sh check.sh)

# 2. Build & test rattle-diff-fuzz + 4-canary triage suite (~2 min)
cargo build --release -p rattle-diff-fuzz
cargo test --release -p rattle-diff-fuzz

# 3. Run deterministic 5-minute seed campaign over T1-T4 in container sandbox (~5 min)
./target/release/rattle-diff-fuzz run \
  --x86-run ../rattle/x86-model/x86-run/.lake/build/bin/x86-run \
  --corpus-dir crates/diff-fuzz/seeds \
  --out-dir /tmp/diff-fuzz-smoke \
  --targets T1,T2,T3,T4 \
  --kernel-profile host-best-effort \
  --seed 20261218 \
  --max-runs 100 \
  --sandbox container

cat /tmp/diff-fuzz-smoke/triage_summary.json
```

---

## 6. Milestones / Sequencing

| Milestone | Scope | Exit Artifact | Est. Effort |
|---|---|---|---|
| **M1 — Dual Oracle Runner & Sandbox** | Isolated native + `x86-run` executor (`LaunchManifest`, `OES` capture, fresh tmpfs `--box`, IPC cleanup, `ADDR_NO_RANDOMIZE`, `repro.json` writer). | Deterministic side-by-side runs on `x86-demo` & `rattle/tests/programs/cat` ELFs. | 4–5 days |
| **M2 — Triage Engine & Canary Suite** | `DETAILS.md` exclusion table, `CLAIM.md` L1–L21/U1–U13 & `ERRATA.md` checks, multi-seed sweep, and 4-canary test suite. | Canaries 1–4 passing deterministically in container CI. | 3–4 days |
| **M3 — Generators (T1–T4) & Delta Minimizer** | Structured mutators for syscalls/error paths, stack/alignment/OOM, signals, and FMA/AVX/vDSO + triage-preserving minimizer + `replay.sh`. | First 10,000-run fuzz campaign on x86-64 Linux 6.18.66 VM with coverage report & triaged findings in `findings/`. | 5–7 days |
| **M4 — 3-Way Compiler & FFI Seam (T5)** | Optional MIR interpreter / baseline / O3 differential mode and `cc_deps`/`rattle_join` ABI boundary probes (T5). | End-to-end MIR ↔ native ↔ `x86-run` differential suite green. | 4–5 days |
