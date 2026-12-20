# rattle-kit

Assurance, differential testing, and attested runtime boundary tooling for [`anthropics/rattle`](https://github.com/anthropics/rattle) (pinned baseline: `3237c1496bb7566637d2bacf51c67d8c984d4e56`).

`rattle-kit` is an independent, zero-third-party-dependency companion workspace consuming a sibling checkout of `rattle` (`../rattle/rattle`) via Bazel `local_path_override`. It targets the concrete TCB, machine-model validation, and unchecked runtime-precondition seams documented in `rattle/docs/THREAT_MODEL_DETAILS.md`, `antt/docs/what-accepted-says.md`, and `x86-model/x86-user/docs/CLAIM.md`.

## Upstream Findings Surfaced by `rattle-kit`

Running `rattle-diff-fuzz`, adversarial x86-64/Linux probes, and `x86-run` C-bridge audits against `anthropics/rattle` surfaced four upstream PRs (full verification notes in [`findings/README.md`](findings/README.md)):

| Upstream PR | Area | Finding |
|---|---|---|
| [`anthropics/rattle#346`](https://github.com/anthropics/rattle/pull/346) | `x86-user` (Lean + AnTT + backend lemma) | Guard `Param.buffer` by `pairs ≤ᵇ UIO_MAXIOV` to match `importIovec` (fixes `writev`/`readv`/`pwritev2`/`sendmsg` `-EFAULT` vs. Linux `-EINVAL` on `iov == NULL` with count `> 1024`). |
| [`anthropics/rattle#353`](https://github.com/anthropics/rattle/pull/353) | `x86-run` (`Outside.lean`) | Honor `.checked`-parameter `EINVAL` (`call.refusals`) before forcing `EFAULT` on non-required faulted outputs (`epoll_wait`, `epoll_pwait2`, `getrandom`, `nanosleep`). |
| [`anthropics/rattle#363`](https://github.com/anthropics/rattle/pull/363) | `x86-run` (`host.c`) | Treat `pidfd_open` failure (`-1`) as ended in `ended()` / `await_lines()` / `fork_child()` / `forget()` (matching `watch()`), and check/close the temporary `/dev/null` FD leaked by `host_yield()`. |
| [`anthropics/rattle#364`](https://github.com/anthropics/rattle/pull/364) | `x86-run` (`confine.c`) | Replace libc `CMSG_FIRSTHDR`/`CMSG_NXTHDR` in `stays()` with direct `memcpy` + overflow-checked bounds matching kernel `CMSG_OK` (defensive hardening for glibc `<= 2.35` / musl; glibc `>= 2.36` already patched BZ #28860). |

## Components

| Spec | Component | Path | Purpose |
|---|---|---|---|
| [Spec 1](docs/specs/spec-1-tcb-axiom-auditor.md) | `rattle-tcb-audit` | [`crates/tcb-audit/`](crates/tcb-audit/) | Deterministic **Factored Trust Report** (`JSON` + Markdown) and fail-closed CI policy gates over Bazel proof flags, AnTT cache provenance (`antt report`), dual-kernel `antt-core` rechecks, logic/foreign axioms, static contract hazards, ELF linkage, and open environment assumptions. |
| [Spec 3](docs/specs/spec-3-differential-fuzzer.md) | `rattle-diff-fuzz` | [`crates/diff-fuzz/`](crates/diff-fuzz/) | Sandboxed differential fuzzer comparing Lean `x86-run` (`x86-user`/`Linux.kernel`) against real x86-64 Linux (plus optional 3-way MIR/O3 checks), with one-sided `CLAIM.md` triage rules and delta-minimized reproducers. |
| [Spec 4](docs/specs/spec-4-verified-core-demo.md) | `policy_core` + `policy-boundary` + `rattle-verify-bundle` | [`core/attested_policy/`](core/attested_policy/), [`crates/attested-host/`](crates/attested-host/) | Pure, zero-axiom, end-to-end verified Rattle capability-attenuated policy kernel (`IsBuiltFrom` preserved via framed stdin/stdout IPC) + Linux containment/receipt gateway + single Unified Verifier consuming Spec 1 output, plus a 6-part breakage-hunting stress suite (4-way differential harness, 8-mutation proof-breakage suite, runtime/seccomp probes, FFI TCB-cliff contrast target, and Linux portability checker). |

## Repository Layout

```text
rattle-kit/
├── Cargo.toml                  # Rust workspace (tcb-audit, diff-fuzz, attested-host)
├── MODULE.bazel                # External Bazel module -> ../rattle/rattle
├── .bazelrc / .bazelversion    # Matches rattle/tests/outside (Bazel 9.3.1)
├── .github/workflows/ci.yml    # CI: clippy (-D warnings), cargo test, offline Spec 1+4 demo
├── docs/specs/                 # Normative engineering specs (Spec 1, Spec 3, Spec 4)
├── crates/
│   ├── tcb-audit/              # Spec 1: rattle-tcb-audit CLI + fixture suite
│   ├── diff-fuzz/              # Spec 3: rattle-diff-fuzz CLI + triage engine + Docker harness
│   └── attested-host/          # Spec 4: policy-boundary + rattle-verify-bundle CLIs + stress suite
├── core/
│   ├── attested_policy/        # Spec 4: pure verified Rattle binary (policy_core), golden bundle, seccomp/Linux scripts
│   └── attested_policy_ffi/    # Spec 4: contrasting foreign-code target (policy_core_ffi) for TCB-cliff auditing
├── scripts/                    # Ephemeral Fly.io x86-64 Linux launcher for live Spec 3 campaigns
└── findings/                   # Catalog of verified upstream Rattle / x86-model findings & PRs
```

## Quick Start (Zero Third-Party Crates, 100% Offline-Testable)

The entire Rust workspace (`rattle-tcb-audit`, `rattle-diff-fuzz`, `policy-boundary`, `rattle-verify-bundle`) uses pure Rust `std` with **zero third-party Cargo dependencies** and builds offline on macOS and Linux in a few seconds:

```sh
cargo clippy --workspace --all-targets -- -D warnings
cargo test --release --workspace
```

### 60-Second End-to-End Spec 1 + Spec 4 Demo (macOS or Linux)

```sh
./core/attested_policy/scripts/run_demo_vectors.sh --offline-demo
```

This runs Spec 1 static auditing over `core/attested_policy/`, replays the checked-in `core/attested_policy/golden_offline/` bundle through `rattle-verify-bundle --strict-machine-claim`, and executes the 8-vector fail-closed matrix (V1–V8) + cross-crate Spec 1 → Spec 4 pipeline tests.

### Live x86-64 Linux Verification (`rattle` + `x86-run`)

With a sibling `../rattle` checkout built on x86-64 Linux per `../rattle/rattle/README.md` and `../rattle/x86-model/README.md`:

```sh
# Build pure verified policy_core + contrasting FFI target
bazel build --define checked=off //core/attested_policy:policy_core

# End-to-end live Linux verification (Spec 1 + Bazel + x86-run + seccomp capture)
./core/attested_policy/scripts/verify_live_linux.sh
```

## License

[Apache-2.0](LICENSE) (matching `anthropics/rattle`).
