# rattle-kit

Assurance, differential testing, and attested runtime boundary tooling for [`anthropics/rattle`](https://github.com/anthropics/rattle) (pinned baseline: `3237c1496bb7566637d2bacf51c67d8c984d4e56`).

`rattle-kit` is an independent companion workspace consuming a sibling checkout of `rattle` (`../rattle/rattle`) via Bazel `local_path_override`. It directly addresses concrete TCB, machine-model validation, and unchecked runtime-precondition seams documented in `rattle/docs/THREAT_MODEL_DETAILS.md`, `antt/docs/what-accepted-says.md`, and `x86-model/x86-user/docs/CLAIM.md`.

## Components

| Spec | Component | Path | Purpose |
|---|---|---|---|
| [Spec 1](docs/specs/spec-1-tcb-axiom-auditor.md) | `rattle-tcb-audit` | [`crates/tcb-audit/`](crates/tcb-audit/) | Deterministic **Factored Trust Report** (`JSON` + Markdown) and fail-closed CI policy gates over Bazel proof flags, AnTT cache provenance (`antt report`), dual-kernel `antt-core` rechecks, logic/foreign axioms, static contract hazards, ELF linkage, and open environment assumptions. |
| [Spec 3](docs/specs/spec-3-differential-fuzzer.md) | `rattle-diff-fuzz` | [`crates/diff-fuzz/`](crates/diff-fuzz/) | Sandboxed differential fuzzer comparing Lean `x86-run` (`x86-user`/`Linux.kernel`) against real x86-64 Linux (plus optional 3-way MIR/O3 checks), with one-sided `CLAIM.md` triage rules and delta-minimized reproducers. |
| [Spec 4](docs/specs/spec-4-verified-core-demo.md) | `policy_core` + `policy-boundary` + `rattle-verify-bundle` | [`core/attested_policy/`](core/attested_policy/), [`crates/attested-host/`](crates/attested-host/) | Pure, zero-axiom, end-to-end verified Rattle capability-attenuated policy kernel (`IsBuiltFrom` preserved via framed stdin/stdout IPC) + Linux containment/receipt gateway + single Unified Verifier consuming Spec 1 output. |

## Repository Layout

```text
rattle-kit/
├── Cargo.toml                  # Rust workspace (tcb-audit, diff-fuzz, attested-host)
├── MODULE.bazel                # External Bazel module -> ../rattle/rattle
├── .bazelrc / .bazelversion    # Matches rattle/tests/outside (Bazel 9.3.1)
├── docs/specs/                 # Normative engineering specs (Spec 1, Spec 3, Spec 4)
├── crates/
│   ├── tcb-audit/              # Spec 1: rattle-tcb-audit CLI + fixture suite
│   ├── diff-fuzz/              # Spec 3: rattle-diff-fuzz CLI + triage engine
│   └── attested-host/          # Spec 4: policy-boundary + rattle-verify-bundle CLIs
├── core/
│   ├── attested_policy/        # Spec 4: pure verified Rattle binary (policy_core) + golden offline bundle + scripts
│   └── attested_policy_ffi/    # Spec 4: contrasting foreign-code target (policy_core_ffi) for TCB-cliff auditing
└── findings/                   # Minimized upstream Rattle / x86-model findings & reproducers
```

## Quick Start (Zero Third-Party Crates, 100% Offline-Testable)

The entire Rust workspace (`rattle-tcb-audit`, `rattle-diff-fuzz`, `policy-boundary`, `rattle-verify-bundle`) uses pure Rust `std` with **zero third-party Cargo dependencies** and builds offline on macOS and Linux in under 3 seconds:

```sh
cargo test --release --workspace
```

### 60-Second End-to-End Spec 1 + Spec 4 Demo (macOS or Linux)

```sh
./core/attested_policy/scripts/run_demo_vectors.sh --offline-demo
```

This runs Spec 1 static auditing over `core/attested_policy/`, replays the checked-in `core/attested_policy/golden_offline/` bundle through `rattle-verify-bundle --strict-machine-claim`, and executes the full 8-vector fail-closed matrix (V1–V8) + cross-crate Spec 1 → Spec 4 pipeline tests.

### Live x86-64 Linux Fuzzing (`rattle-diff-fuzz`) & Upstream Finding

Running `rattle-diff-fuzz` and adversarial x86-64/Linux probes live against `anthropics/rattle`'s `x86-run` on an ephemeral Fly.io AMD EPYC x86-64 VM (`scripts/fly_fuzz.sh`) surfaced a concrete vectored-I/O `Param.buffer`/`importIovec` `UIO_MAXIOV` divergence (`writev`/`readv`/`pwritev2` returning `-EFAULT` instead of Linux `-EINVAL`), submitted upstream as [`anthropics/rattle#346`](https://github.com/anthropics/rattle/pull/346).

For live Rattle builds and `x86-run` fuzzing on x86-64 Linux with a sibling `../rattle` checkout built per `../rattle/rattle/README.md` and `../rattle/x86-model/README.md`:

```sh
bazel build --define checked=off //core/attested_policy:policy_core
```

## License

Apache-2.0 (matching `anthropics/rattle`).
