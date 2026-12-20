# Spec 4 — "Verified Core + Attested Boundary" Reference Demo

- **Status**: Implemented (v0.1 — M1–M4 complete; live Bazel `policy_core` proof-check & Linux seccomp capture await x86-64 Linux with `rattle/build/rattle`)
- **Upstream Target**: `anthropics/rattle` (pinned baseline commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`, consumed via `MODULE.bazel` `local_path_override -> ../rattle/rattle`)
- **Workspace Paths in `rattle-kit`**:
  1. `core/attested_policy/` — `policy_core`, pure zero-axiom end-to-end verified Rattle binary (`rattle_binary`)
  2. `crates/attested-host/` — `policy-boundary` (unverified Rust/Linux attested containment & cryptographic receipt gateway) + `rattle-verify-bundle` (independent Unified Verifier)
- **Conceptual Alignment**: Self-contained inside `rattle-kit`; draws conceptually on compile-time/formal capability attenuation, proof-carrying authorization receipts, and kernel-enforced execution boundaries without external repository dependencies.

---

## 1. Problem & Non-Goals

### Problem

A formally verified Rattle executable (`IsBuiltFrom`) gives unusually strong guarantees *inside* a single Linux user-space process—memory safety, functional correctness, panic freedom, termination, and syscall trace bounds down to the ELF bytes. Yet real high-assurance systems fail at the **seams around the verified core**:

1. **Foreign-code TCB cliff**: Linking cryptographic libraries or OS containment logic directly into a Rattle binary via `cc_deps`/`rust_deps` or `rattle_join` downgrades Rattle's theorem from end-to-end executable (`IsBuiltFrom`) to **MIR-only** and adds Rust/C shims, the system linker, libc, and dynamic loader to the TCB (`rattle/docs/THREAT_MODEL_DETAILS.md#with-foreign-code`).
2. **Unchecked runtime assumptions**: Rattle's threat model lists critical startup and environment preconditions that **nothing checks at run time** (`THREAT_MODEL.md#the-machine`, `THREAT_MODEL_DETAILS.md#L236-L249`): fds 0/1/2 open, no tracer attached, no `/proc/self/mem` access, seccomp not blocking runtime syscalls, stack/resource headroom, and x86-64-v3 + Linux 6.18.63–6.18.66 compatibility.
3. **Trivial-abort & contract-meaning pitfalls**: Without `limited_to (λ _. all_but runs_out_of_heap)` and a `Guarantee.antt` `refl` pin, a verified Rattle program could satisfy any `ensures` by aborting on heap OOM or having a misleading `.rt` clause.
4. **Disconnected verification artifacts**: Code verification (Spec 1 report), authorization verification (signed capability-attenuated approval), and runtime execution evidence (exact ELF digest, containment posture, input/output transcript) are normally verified separately.

This demo builds **one tiny, inspectable, end-to-end reference system** solving all four seams cleanly: a pure verified Rattle policy state-transition kernel (`policy_core`) isolated behind a framed stdin/stdout IPC boundary (`policy-boundary`) that enforces cryptographic authorization and Rattle's unchecked runtime preconditions, audited by a single fail-closed **Unified Verifier** (`rattle-verify-bundle`).

### Non-Goals

- **Not a production authorization server or container runtime**: Handles one fixed-format 256-byte state-transition request per invocation.
- **Not verified cryptography in Rattle**: Ed25519 signature verification lives in unverified Rust (`policy-boundary` and `rattle-verify-bundle`) and is explicitly accounted for in the TCB.
- **Not an in-process FFI showcase**: Using `rattle_join` / `extern` is explicitly rejected for the primary demo because it sacrifices `IsBuiltFrom` (see Boundary Trade-Off table in §3).
- **Not proving Linux kernel, seccomp, Landlock, or CPU correctness**: Recorded as explicit TCB assumptions.

---

## 2. Assumed Repo Facts vs. Open Questions

### Verified Facts (from commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`)

| Area | Verified Fact | Source in Upstream Checkout |
|---|---|---|
| Pure Rattle binary theorem | A `rattle_binary` with `cc_deps = None`, `rust_deps = None`, `proved = True`, and `axioms = []` produces a standalone static Linux x86-64 ELF covered by `IsBuiltFrom` down to its bytes. | `rattle/bazel/rules.bzl#L463-L481`, `rattle/docs/THREAT_MODEL_DETAILS.md#L48` |
| External Bazel module | External modules depend on `@rattle` via `local_path_override` in `MODULE.bazel` and `load("@rattle//bazel:rules.bzl", "rattle_binary")`. | `rattle/tests/outside/MODULE.bazel`, `rattle/tests/outside/BUILD.bazel` |
| Foreign-code downgrade | Adding `cc_deps`/`rust_deps` routes `rattle_binary` through `_conditional_binary` (MIR-only verdict + `link_image` + libc); `rattle_join` checks no proof at all. | `rattle/bazel/rules.bzl#L284-L292,L483-L517` |
| Verified stdin/stdout pattern | `rattle/tests/programs/cat/src/main.rt` demonstrates `#[never_panics]`, `std::io::{self, Errno}`, `io::read(0, ...)`, `io::write(1, ...)`, `always io { specs.Own ... io.log }`, and `ensures io { ... }`. | `rattle/tests/programs/cat/src/main.rt` |
| Closing heap-OOM loophole | `spec { λ run. limited_to (λ _. all_but runs_out_of_heap) this-clauses run }` proves a program never aborts from heap exhaustion. | `rattle/tests/programs/allowing/frugal/src/main.rt` |
| Pinning `main`'s exact claim | `proofs/Guarantee.antt` proves `main-guarantee {𝓁} ≡ λ _. apart_from_reports (record { ... })` by `refl`, eliminating `.rt` clause misreading. | `rattle/tests/programs/allowing/frugal/proofs/Guarantee.antt` |
| Unchecked runtime assumptions | Rattle assumes without runtime checks: fds 0/1/2 open, no debugger, no `/proc/self/mem`, seccomp permits runtime syscalls (`mremap`, `madvise`, `sched_yield`, `pwritev2`), vDSO stack ≤ 4088 B, `SIGPIPE` unblocked. | `rattle/docs/THREAT_MODEL_DETAILS.md#L236-L249` |
| Spec 1 integration | Spec 1 (`rattle-tcb-audit`) produces `rattle-tcb-report/v1` with factored trust facets and `executable_sha256`. | `docs/specs/spec-1-tcb-axiom-auditor.md` |

### Open Questions & Unverified Details (`[VERIFY]`)

1. **`[VERIFY]` Exact runtime syscall allowlist for `policy_core` under seccomp**: Must be captured empirically via `strace` on the compiled `policy_core` binary on Linux 6.18 before locking the BPF filter so seccomp never violates `THREAT_MODEL_DETAILS.md#L242`.
2. **`[VERIFY]` Composing `limited_to (all_but runs_out_of_heap)` with `always io` / `ensures io`**: Verify exact composition in `RattleGuarantees.Guarantee` and `Guarantee.antt` on a live Rattle build.
3. **`[VERIFY]` `Guarantee.antt` recheck with `rattle/bootstrap/recheck/recheck.sh`**: Confirm whether `policy_core`'s I/O claim sits at `Claim {0, 0}` (`recheck/README.md#L56`).

---

## 3. Interfaces, Schemas & CLI Contracts

### Architecture & Boundary Choice

```text
  External Signed Approval Envelope (JSON + Ed25519 sigs)
                         │
                         ▼
┌────────────────────────────────────────────────────────┐
│  policy-boundary (UNVERIFIED Rust/Linux Gateway)       │
│  1. Verify policy_core ELF SHA-256 == pinned digest    │
│  2. Verify Ed25519 receipt sigs & serialize 256B frame │
│  3. Enforce Linux containment + Rattle CLAIM.md checks │
│     (no_new_privs, Landlock=empty, seccomp-bpf,        │
│      fds 0/1/2 bound, TracerPid==0, rlimits, clean env)│
│  4. Spawn policy_core over stdin(0)/stdout(1) pipes    │
│  5. Emit execution-receipt.json (facts only, no verdict)│
└───────────┬───────────────────────────────▲────────────┘
            │ 256-byte PolicyRequestFrame   │ 64-byte PolicyResponseFrame
            │ (stdin fd 0, canonical LE)    │ (stdout fd 1, canonical LE)
            ▼                               │
┌────────────────────────────────────────────────────────┐
│  policy_core (VERIFIED PURE RATTLE BINARY)             │
│  • Zero cc_deps/rust_deps, zero axioms -> IsBuiltFrom  │
│  • #[never_panics], #[total] eval_step, no heap alloc  │
│  • always io: ONLY read(0) + write(1)                  │
│  • Guarantee.antt pins main-guarantee by refl          │
└────────────────────────────────────────────────────────┘
                         │
   [tcb-report.json (Spec 1)] + [approval-envelope.json] + [execution-receipt.json]
                         ▼
┌────────────────────────────────────────────────────────┐
│  rattle-verify-bundle (INDEPENDENT UNIFIED VERIFIER)   │
│  Checks all 3 layers independently -> Unified Verdict  │
└────────────────────────────────────────────────────────┘
```

#### Why Framed IPC over In-Process C-ABI/FFI (`rattle_join` / `extern`)

| Dimension | Chosen: Framed Process IPC (`policy_core` pure `rattle_binary`) | Rejected Alternative: In-Process FFI (`extern` / `rattle_join`) |
|---|---|---|
| Rattle theorem strength | **Full end-to-end executable (`IsBuiltFrom`)** down to x86-64 ELF bytes | Downgraded to **MIR-only** (`_conditional_binary`) or **no verdict** (`rattle_join`) |
| Foreign axioms | **0** | ≥ 1 (`NAME.verdict.axioms`); any false clause voids memory safety |
| Linker / libc / shims in core TCB | **None** (static self-contained Rattle ELF) | Adds Rust shims, system linker, libc, dynamic loader, `foreign_stack` guard risk |
| Runtime OS isolation | Kernel-enforced address-space, seccomp, Landlock, fd boundary | Shared address space; unverified Rust/C memory bug corrupts verified core |
| Per-call latency | ~0.5–2 ms process spawn | ~ns function call |

### Wire Protocol (Canonical Little-Endian Fixed Frames)

#### Input Frame: `PolicyRequestFrame` (256 bytes exact, `stdin` fd `0`)

| Offset | Size | Field | Semantics / Validation in `policy_core` |
|---:|---:|---|---|
| `0` | 4 | `magic` | Must equal `b"RTP1"` (`0x31505452`). Else `Deny(MALFORMED)`. |
| `4` | 2 | `version` | Must equal `1`. Else `Deny(UNSUPPORTED_VERSION)`. |
| `6` | 1 | `op` | `1 = EVAL_ACTION`, `2 = REVOKE`. Any other value → `Deny(MALFORMED)`. |
| `7` | 1 | `hop_count` | Must be `<= 8`. Else `Deny(MALFORMED)`. |
| `8` | 8 | `state_next_seq` | Current expected sequence number (`u64`). |
| `16` | 1 | `state_revoked` | `0` (active) or `1` (revoked). Other value → `Deny(MALFORMED)`. |
| `17` | 7 | `state_reserved` | Must be all `0`. Else `Deny(MALFORMED)`. |
| `24` | 8 | `state_last_action_id` | Previous allowed action ID (`u64`). |
| `32` | 8 | `root_cap_mask` | Root capability bitmask (`u64`). |
| `40` | 64 | `hop_masks[8]` | 8 × `u64` attenuation masks; hops `0..hop_count` intersected via `&`. Unused slots `hop_count..8` MUST be `0`. |
| `104` | 8 | `req_cap_mask` | Required capability bits (`u64`). Must be non-zero for `EVAL_ACTION`. |
| `112` | 8 | `req_seq` | Sequence number carried by request (`u64`). |
| `120` | 8 | `req_action_id` | Action identifier (`u64`). |
| `128` | 8 | `now_epoch` | Current epoch timestamp supplied by gateway (`u64`). |
| `136` | 8 | `expiry_epoch` | Approval expiry epoch (`u64`). |
| `144` | 32 | `envelope_digest` | SHA-256 of external signed authorization envelope. |
| `176` | 80 | `reserved_zero` | Must be all `0`. Else `Deny(MALFORMED)`. |

EOF with `< 256` bytes or presence of a `257th` byte deterministically returns `Deny(MALFORMED)` with state unchanged.

#### Output Frame: `PolicyResponseFrame` (64 bytes exact, `stdout` fd `1`)

| Offset | Size | Field | Semantics |
|---:|---:|---|---|
| `0` | 4 | `magic` | Always `b"RTR1"`. |
| `4` | 2 | `version` | Always `1`. |
| `6` | 1 | `decision` | `1 = ALLOW`, `0 = DENY`. |
| `7` | 1 | `reason_code` | `0 = OK`, `1 = MALFORMED`, `2 = UNSUPPORTED_VERSION`, `3 = REVOKED`, `4 = SEQ_MISMATCH`, `5 = EXPIRED`, `6 = CAP_INSUFFICIENT`, `7 = SEQ_OVERFLOW`. |
| `8` | 8 | `next_seq` | `state_next_seq + 1` on `ALLOW`, unchanged on `DENY`. |
| `16` | 1 | `next_revoked` | `1` if previously revoked or `ALLOW` on `REVOKE`; else `0`. |
| `17` | 7 | `reserved_zero` | Always `0`. |
| `24` | 8 | `next_last_action_id` | `req_action_id` on `ALLOW(EVAL_ACTION)`, unchanged on `DENY` or `REVOKE`. |
| `32` | 8 | `effective_cap_mask` | Computed `root_cap_mask & hop_0 & ... & hop_{k-1}` (or `0` on `MALFORMED`). |
| `40` | 24 | `envelope_digest_prefix` | First 24 bytes of input `envelope_digest` (or zeros on `< 256` bytes read). |

### Verified AnTT Specification Properties (Inside `policy_core`)

1. **P1 — Attenuation Monotonicity** (`#[total]`): For every `i < hop_count`, `bit_and effective (hop_masks[i]) ≡ effective` and `bit_and effective root_cap_mask ≡ effective`.
2. **P2 — Authorization Soundness**: `decision ≡ ALLOW` for `EVAL_ACTION` implies `state_revoked ≡ 0`, `req_seq ≡ state_next_seq`, `state_next_seq < 2^64 - 1`, `now_epoch ≤ expiry_epoch`, `req_cap_mask ≢ 0`, and `bit_and req_cap_mask effective ≡ req_cap_mask`.
3. **P3 — Denial Non-Mutation**: `decision ≡ DENY` implies `(next_seq, next_revoked, next_last_action_id) ≡ (state_next_seq, state_revoked, state_last_action_id)`.
4. **P4 — Revocation Irreversibility**: `state_revoked ≡ 1` implies `decision ≡ DENY` and `next_revoked ≡ 1`.
5. **P5 — End-to-End I/O & Panic/Heap Freedom**: `main` satisfies `#[never_panics]`, `limited_to (λ _. all_but runs_out_of_heap)`, and `always io` / `ensures io` proving fd `1` output bytes equal `specs.eval_frame(fd_0_bytes)` with no other IO.
6. **P6 — Pinned Claim (`proofs/Guarantee.antt`)**: `main-guarantee {𝓁} ≡ λ _. apart_from_reports (record { ... })` proved by `refl`.

### CLI Contracts & Schemas

#### 1. `policy-boundary` (Gateway Launcher)

```text
policy-boundary run [OPTIONS]
  --core-bin <PATH>                   # Path to verified policy_core ELF
  --expected-core-sha256 <HEX>        # Refuses to exec if binary digest mismatches
  --envelope <FILE.json>              # Signed authorization & delegation envelope
  --pubkey <FILE.pub>                 # Trusted Ed25519 root public key
  --state-in <FILE.json>              # Current policy state (next_seq, revoked, last_action_id)
  --out-receipt <FILE.json>           # Output execution-receipt.json (facts only)
  --out-frame <FILE.bin>              # Optional raw 64-byte response frame
  --seccomp-mode <enforce|audit-only> # Default: enforce
  --landlock-mode <enforce|disabled>  # Default: enforce
```

Exit codes: `0` = ran & emitted 64B response + receipt, `10` = ELF digest mismatch, `11` = invalid signature/envelope, `12` = containment setup failed (fail-closed), `13` = `policy_core` non-zero exit or truncated stdout.

#### 2. `rattle-verify-bundle` (Single Unified Verifier)

```text
rattle-verify-bundle verify [OPTIONS]
  --tcb-report <FILE.json>            # Spec 1 Factored Trust Report (rattle-tcb-report/v1)
  --envelope <FILE.json>              # External signed authorization/delegation envelope
  --pubkey <FILE.pub>                 # Trusted Ed25519 root public key
  --state-in <FILE.json>              # Input state JSON
  --execution-receipt <FILE.json>     # Output of policy-boundary (execution-receipt/v1)
  --strict-machine-claim              # Fail (23) if host kernel != 6.18.63-6.18.66 or CPU != x86-64-v3
  --out-json <FILE>                   # Unified Verification Verdict JSON
```

| Exit Code | Meaning |
|---:|---|
| `0` | `VERIFIED_ACCEPT` (all 3 layers valid) |
| `20` | `REJECT_CODE_OR_PROOF_LAYER` (Spec 1 report failed, foreign code/axioms, missing `antt-core` `both` or `Guarantee.antt`, or binary SHA-256 mismatch) |
| `21` | `REJECT_AUTH_OR_BINDING_LAYER` (invalid Ed25519 signature, broken delegation chain, or canonical `stdin_sha256` / `envelope_digest_prefix` mismatch) |
| `22` | `REJECT_CONTAINMENT_OR_EXECUTION_LAYER` (`exit_code != 0`, seccomp/Landlock/fds/tracer check failed, or `stdout_sha256` mismatch) |
| `23` | `REJECT_MACHINE_CLAIM_DRIFT` (`--strict-machine-claim` violated) |
| `2` | Invalid arguments or malformed JSON |

#### Unified Verification Verdict Schema (`rattle-unified-verdict/v1`)

```json
{
  "schema_version": "rattle-unified-verdict/v1",
  "verdict": "VERIFIED_ACCEPT | REJECT",
  "exit_code": 0,
  "core_decision": {
    "decision": "ALLOW | DENY",
    "reason_code": "OK",
    "effective_cap_mask": "0x0000000000000003",
    "next_seq": 42,
    "next_revoked": false
  },
  "layers": {
    "code_and_proof": {
      "status": "PASS | FAIL",
      "tcb_report_sha256": "<sha256>",
      "executable_sha256": "<sha256>",
      "binary_refinement": "FULL_EXECUTABLE_IS_BUILT_FROM",
      "checker_independence": "ANTT_CORE_BOTH",
      "axiom_count": 0,
      "guarantee_pinned_by_refl": true,
      "heap_oom_excluded": true
    },
    "authorization_and_binding": {
      "status": "PASS | FAIL",
      "root_pubkey_sha256": "<sha256>",
      "signatures_verified": 2,
      "envelope_sha256": "<sha256>",
      "recomputed_stdin_sha256": "<sha256>",
      "stdin_binding_matches": true,
      "response_digest_prefix_matches": true
    },
    "runtime_containment": {
      "status": "PASS | FAIL",
      "seccomp_enforced": true,
      "landlock_enforced": true,
      "fds_0_1_2_open": true,
      "tracer_pid_zero": true,
      "rlimits_within_headroom": true,
      "core_exit_code": 0
    },
    "machine_claim_alignment": {
      "status": "MATCHES_6_18_X86_V3 | DRIFT_RECORDED",
      "host_kernel": "6.18.66",
      "host_cpu_v3_ready": true,
      "strict_mode": false
    }
  },
  "not_proved_or_out_of_scope": [
    "Correctness of policy-boundary gateway beyond independently re-checked transcript/signature bindings (host OS root can forge execution-receipt.json without hardware TEE attestation)",
    "Ed25519 library implementation and root key custody",
    "Rattle frontend (source -> MIR), AnTT elaborator, and Linux kernel / seccomp / Landlock implementation correctness",
    "Stack-overflow abort freedom (allowed by Rattle backend theorem; mitigated empirically via fixed stack budget test)",
    "Side channels, timing, and external persistence of state_in across invocations"
  ]
}
```

---

## 4. Threat Model & TCB Accounting

### Adversary Model

- **In scope**: Forged/replayed/expired/escalated envelopes; malformed/truncated/oversized wire frames; stale/unproved/substituted `policy_core` ELF; accidental Rattle runtime assumption violations (closed fds 0/1/2, stray fds, dirty `envp`, missing `no_new_privs`); gateway mis-framing `stdin` or skipping signature verification.
- **Out of scope**: Compromised Linux kernel, root attacker on execution host forging `execution-receipt.json` without executing `policy_core` (hardware TEE/TPM quote signing is a future extension), compromised Ed25519 private key, or compromised build host.

### Complete Glue-Code & TCB Accounting

| Component | Language / Artifacts | Verified? | Exact Trust Role |
|---|---|---|---|
| `policy_core` (`core/attested_policy/`) | Rattle `.rt` + AnTT `specs/`/`proofs/` + `Guarantee.antt` | **Verified end-to-end** (`IsBuiltFrom`, `antt-core --kernel both`) | Memory safety, panic freedom, heap-OOM freedom, capability attenuation, non-mutation on deny, I/O confinement (`read(0)`/`write(1)` only). |
| Rattle frontend + AnTT elaborator + `x86-model` | Upstream toolchain | **Trusted (audited by Spec 1)** | Source → MIR faithfulness, clause elaboration, x86/Linux model accuracy. |
| `policy-boundary` (`crates/attested-host/`) | Rust (~400–600 LOC) + Ed25519 + seccomp/Landlock | **Unverified TCB** | Actually executing pinned `policy_core` ELF under OS containment and faithfully recording `stdout_bytes` + host probe. |
| `rattle-verify-bundle` (`crates/attested-host/`) | Rust (~400–500 LOC) + Ed25519 + SHA-256 + JSON | **Unverified Trust Anchor** | Independently checking Spec 1 report, Ed25519 sigs, canonical frame digest binding, and containment receipt. |
| Linux kernel (seccomp, Landlock, pipes, `execve`) | Host OS | **Unverified TCB** | Enforcing isolation, syscall/filesystem filters, and matching `x86-user/docs/CLAIM.md`. |
| Root Ed25519 public key | External trust anchor | **Trust Anchor** | Root of authority for signed authorization envelopes. |

---

## 5. Verification & Acceptance Criteria

### Quantitative Acceptance Criteria

1. **Zero-axiom, full-executable Rattle verdict**: `bazel build --define checked=off //core/attested_policy:policy_core` exits `0`, and Spec 1 `rattle-tcb-audit` with `--recheck-kernel both` and `--guarantee-file core/attested_policy/proofs/Guarantee.antt` exits `0`.
2. **Negative proof-mutation test**: Planting a 1-line bug in `policy_core` (dropping a bitwise `&` hop or mutating `next_seq` on `DENY`) causes `bazel build` to fail verification.
3. **8-vector end-to-end fail-closed matrix**:
   - V1 (valid 2-hop allow), V2 (cap stripped → `DENY`), V3 (expired → `DENY`), V4 (`REVOKE` irreversible → `DENY`), V5 (100B/257B malformed frame → `DENY`, no panic), V6 (bad Ed25519 sig → gateway `11`, verifier `21`), V7 (bad ELF/TCB → gateway `10`, verifier `20`), V8 (uncontained receipt → verifier `22`).
4. **Model-vs-native parity**: Running `policy_core` on `../rattle/x86-model/x86-run` with Vectors 1–5 yields byte-identical 64B stdout frames as native Linux.

### 10-Minute Reproducible Check

```sh
# 1. Build & prove policy_core (on x86-64 Linux with ../rattle built) (~1-2 min once std cached)
bazel build --define checked=off //core/attested_policy:policy_core

# 2. Audit policy_core with Spec 1 auditor + antt-core --kernel both (~1-2 min)
cargo run --release -p rattle-tcb-audit -- audit --mode live \
  --target //core/attested_policy:policy_core \
  --guarantee-file core/attested_policy/proofs/Guarantee.antt \
  --policy core/attested_policy/tcb-policy.toml \
  --recheck-kernel both \
  --out-json /tmp/policy-tcb.json --out-md /tmp/policy-tcb.md

# 3. Build host gateway & unified verifier (~1 min)
cargo build --release -p rattle-attested-host

# 4. Run Vectors 1-8 end-to-end (~30s)
./core/attested_policy/scripts/run_demo_vectors.sh /tmp/policy-tcb.json

# 5. Optional: verify identical 64B output on Lean x86-run model (~15s)
../rattle/x86-model/x86-run/.lake/build/bin/x86-run \
  bazel-bin/core/attested_policy/policy_core \
  < core/attested_policy/vectors/v1_allow.bin \
  | sha256sum
```

---

## 6. Milestones / Sequencing

| Milestone | Scope | Exit Artifact | Est. Effort |
|---|---|---|---|
| **M1 — Pure Verified Core (`policy_core`)** | Implement `core/attested_policy/` (`src/main.rt`, `specs/Lib.antt`, `proofs/{Invariants,Lib,Guarantee}.antt`) proving P1–P6. | `bazel build //core/attested_policy:policy_core` exits `0`; planted-bug mutation fails verification. | 5–7 days |
| **M2 — Attested Boundary Gateway (`policy-boundary`)** | Capture empirical `policy_core` syscalls `[VERIFY]`, implement Ed25519 verification, canonical 256B framing, Linux seccomp/Landlock/rlimit/fd-hygiene/tracer checks, and `execution-receipt.json`. | Vectors 1–7 green on x86-64 Linux; `x86-run` parity confirmed on V1–V5. | 4–5 days |
| **M3 — Unified Verifier (`rattle-verify-bundle`)** | Implement independent 3-layer verifier consuming Spec 1 `rattle-tcb-report/v1`, Ed25519 envelope, and `execution-receipt/v1`. | All 8 vectors + tamper tests green. | 3–4 days |
| **M4 — End-to-End Polish & Reproducible Demo** | Add single-command 10-minute demo script, golden offline replay bundle (so macOS reviewers can run Spec 1 + `rattle-verify-bundle` in 60s), and glue TCB audit note. | Self-contained showcase ready for maintainer review. | 2 days |

---

## 7. Breakage-Hunting & Stress Extensions (Implemented)

To turn Spec 4 from a happy-path showcase into an active regression and breakage hunter across Rattle's unverified seams, six concrete stress extensions are implemented in `crates/attested-host/` and `core/`:

| # | Extension | Implementation | Seam Targeted |
|---:|---|---|---|
| 1 | **4-Way & Chunked-Pipe Differential Oracle** | `policy-boundary diff-check` (`crates/attested-host/src/diff_harness.rs`) | Compares Rust reference, `-O3` ELF, optional `-O0`/MIR binary, and Lean `x86-run` across boundary frames + 1B/7B chunked `io::read` pipe writes. |
| 2 | **Composed-Guarantee & Recheck Script** | `core/attested_policy/scripts/verify_live_linux.sh` | Exercises `limited_to (all_but runs_out_of_heap)` × `always io`/`ensures io` × `Guarantee.antt` `refl` × `antt-core --kernel both` on live x86-64 Linux. |
| 3 | **Automated 8-Mutation Kill Suite** | `crates/attested-host/src/mutations.rs`, `tests/spec4_stress_suite.rs` | Plants 8 mutations (M1–M2 live proof, M3–M8 static/policy); asserts 100% static/policy kill rate via `rattle-tcb-audit scan-tree`. |
| 4 | **Adversarial Runtime-Precondition & Seccomp Capture** | `policy-boundary stress-runtime` (`runtime_stress.rs`), `core/attested_policy/seccomp/capture_seccomp_profile.sh` | Probes immediate EOF, broken stdout pipe (`EPIPE`/`SIGPIPE`), `env_clear`, 512 KiB stack limit, and `strace` minimal seccomp allowlist capture. |
| 5 | **Side-by-Side FFI TCB-Cliff Contrast** | `core/attested_policy_ffi/` (`rust_deps = [":ffi_helper"]`) | Contrasts pure `policy_core` (`IsBuiltFrom`) vs. `policy_core_ffi` (`_conditional_binary`, `has_foreign_deps = true`) under Spec 1 auditing. |
| 6 | **Host Kernel & CPU Portability Matrix** | `policy-boundary probe-host` (`portability.rs`) | Classifies Linux `6.18.63–6.18.66` vs. drift (`>= 6.7`) vs. unsupported, x86-64-v3 flags, `MADV_GUARD_INSTALL` (`>= 6.13`), and SysV shm headroom. |
