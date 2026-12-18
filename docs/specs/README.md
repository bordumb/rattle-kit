# rattle-kit Engineering Specs Index

Engineering specifications for `rattle-kit`, a standalone companion toolkit targeting `anthropics/rattle` (pinned baseline commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`, consumed as a sibling checkout `../rattle`).

## Specifications

| Spec | File | Implementation Path | Purpose |
|---|---|---|---|
| **Spec 1** | [spec-1-tcb-axiom-auditor.md](spec-1-tcb-axiom-auditor.md) | `crates/tcb-audit/` | **Automated TCB & Axiom Auditor (`rattle-tcb-audit`)**: Deterministic Factored Trust Report (`JSON` + `Markdown`) and CI policy gates covering Bazel proof flags, AnTT cache cleanliness, `antt-core` dual-kernel rechecks, logic/foreign axioms, static contract hazards, ELF linkage, and open environment assumptions. |
| **Spec 3** | [spec-3-differential-fuzzer.md](spec-3-differential-fuzzer.md) | `crates/diff-fuzz/` | **Differential Semantics & Boundary Fuzzer (`rattle-diff-fuzz`)**: Sandboxed differential fuzzer comparing Lean `x86-run` (`x86-user`/`Linux.kernel`) against real x86-64 Linux (and optional 3-way MIR/O3 checks) with one-sided simulation triage rules and delta-minimized reproducer bundles. |
| **Spec 4** | [spec-4-verified-core-demo.md](spec-4-verified-core-demo.md) | `core/attested_policy/` + `crates/attested-host/` | **"Verified Core + Attested Boundary" Reference Demo**: Pure zero-axiom Rattle capability-attenuated policy state-transition binary (`IsBuiltFrom` preserved via framed stdin/stdout IPC) + Linux containment/receipt gateway + independent Unified Verifier consuming Spec 1 output. |

## Composition Across Specs

```text
  Spec 1 (rattle-tcb-audit) ──► rattle-tcb-report/v1 ──┐
                                                       ▼
  Spec 4 (policy_core + policy-boundary) ──► rattle-verify-bundle ──► rattle-unified-verdict/v1
           │
           ▼
  Spec 3 (rattle-diff-fuzz) ──► validates x86-model / Linux 6.18 / ABI boundary assumptions
```

All unverified upstream or live-build details (since `../rattle/rattle/build/rattle` is not yet built on macOS) are explicitly tagged `[VERIFY]` inside each spec.
