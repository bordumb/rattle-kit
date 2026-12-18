# Working with `rattle-kit`

`rattle-kit` is an assurance, differential-testing, and attested-boundary toolkit for [`anthropics/rattle`](https://github.com/anthropics/rattle) (sibling checkout at `../rattle`, pinned baseline `3237c1496bb7566637d2bacf51c67d8c984d4e56`).

## Read Before Writing Code

| Area | Read First |
|---|---|
| Spec 1 (`crates/tcb-audit/`) | [docs/specs/spec-1-tcb-axiom-auditor.md](docs/specs/spec-1-tcb-axiom-auditor.md) |
| Spec 3 (`crates/diff-fuzz/`) | [docs/specs/spec-3-differential-fuzzer.md](docs/specs/spec-3-differential-fuzzer.md) |
| Spec 4 (`core/attested_policy/`, `crates/attested-host/`) | [docs/specs/spec-4-verified-core-demo.md](docs/specs/spec-4-verified-core-demo.md) |
| Any `.rt` / `specs/` / `proofs/` file | `../rattle/skills/rattle/SKILL.md`, then `../rattle/skills/antt/SKILL.md` |
| Any `.antt` file | `../rattle/skills/antt/SKILL.md` |

Never invent upstream Rattle, AnTT, or `x86-model` paths, flags, or semantics. Verify against `../rattle` or tag unconfirmed assumptions `[VERIFY]`. Never edit `../rattle` to make `rattle-kit` pass.

---

## Architectural Rules

### 1. Type-Driven Design ("Parse, Don't Validate")
- **Parse once at the boundary**: Convert raw inputs (TOML policies, JSON reports, ELF bytes, 256B/64B IPC frames, Ed25519 signatures, file paths) into validated domain types immediately on ingress. Downstream logic must consume strong types (`PinnedSha256`, `ElfAudit`, `ControlFreePath`, `AttenuatedCapMask`), never raw strings or byte slices re-checked across call sites.
- **Make illegal states unrepresentable**: Model trust states, refinement tiers, and triage classes as closed sum types (`enum`), never `Option<bool>`, stringly-typed statuses, or numeric scores.
- **Separate facts from verdicts at the type level**: Producers (e.g., `policy-boundary`, artifact collectors) emit *fact* structs (`ExecutionReceipt`, `RawAuditInputs`). Only independent evaluators/verifiers construct *verdict* types (`PolicyEvaluation`, `UnifiedVerdict`). A producer must never be able to self-certify validity.

### 2. Deep Modules over Shallow Wrappers
- **Prefer deep modules with narrow interfaces**: Encapsulate real complexity (ELF64 parsing, AnTT JSON ingestion, Linux seccomp/Landlock setup, delta minimization, canonical frame codec) behind small, cohesive modules with minimal public surface area.
- **Reject shallow boilerplate**: Avoid pass-through `Manager`/`Service`/`Handler` layers, single-implementation traits, and speculative generics. Reach for `dyn Trait` only when runtime polymorphism is genuinely needed; otherwise prefer concrete structs and pure functions.

### 3. Pure Core, Imperative Shell
- **Keep decision logic 100% pure**: Policy gate evaluation, triage decision trees, static `.rt`/`.antt` hazard scanners, wire-frame codecs, and deterministic JSON/Markdown renderers must perform zero filesystem, clock, env, or subprocess IO.
- **Push side effects to thin edges**: Isolate `std::fs`, `std::process::Command`, Linux containment syscalls, and wall-clock reads inside dedicated edge modules (`io`, `cli`, `sandbox`).
- **Offline testability by default**: All core logic must build and pass `cargo test --workspace` offline on both macOS and Linux without requiring `../rattle/rattle/build/rattle` or Bazel.

### 4. Fail-Closed & Total Error Accounting
- **No panics on untrusted or external input**: Forbid `.unwrap()`, `.expect()`, and unchecked indexing in production paths parsing files, subprocess stdout, ELF headers, or wire frames.
- **No permissive defaults**: Missing or truncated `antt report` stdout, unreadable ELF sections, unknown keys in `tcb-policy.toml` (`deny_unknown_fields`), or missing containment fields must fail closed with an explicit documented exit code—never default to "clean" or "zero axioms."
- **Structured parsing over log scraping**: Read `antt report` JSON and `antt print --json` stdout; never scrape human-formatted terminal lines that control characters in file paths could spoof.

### 5. Determinism by Construction
- **Ordered collections for anything serialized or hashed**: Use `BTreeMap` / `BTreeSet` (or explicit canonical sorting) instead of `HashMap` / `HashSet` anywhere outputs enter JSON, Markdown, or SHA-256 digests.
- **Explicit nondeterminism injection**: Wall-clock timestamps and PRNG seeds must be explicit inputs (`--deterministic` omits timestamps; `--seed` pins fuzzing) so repeated runs over identical inputs are byte-for-byte identical.
- **Canonical wire formats**: Use fixed-width little-endian binary frames across the verified-core IPC boundary; keep complex parsing (JSON/TOML/crypto) strictly outside the verified Rattle core.

### 6. Factored Evidence, Never Collapsed Scores
- **Preserve independent trust facets**: Never collapse proof acceptance, checker independence (`antt-core`), binary refinement (`IsBuiltFrom` vs. MIR-only), axiom/FFI surface, containment, and machine assumptions into one score or single boolean.
- **Mandatory non-claims**: Every human and machine verdict must carry an explicit `not_proved_or_out_of_scope` section naming residual TCB components (frontend, elaborator, glue code, kernel, hardware).

### 7. Minimal, Auditable TCB & Boundary Discipline
- **Guard the dependency graph**: `rattle-kit` tools sit in or beside the TCB. Prefer Rust `std` or small, widely audited crates (`serde`, `serde_json`, `toml`, `sha2`, `ed25519-dalek`) over heavy frameworks. Justify every new `Cargo.toml` dependency.
- **Protect `IsBuiltFrom` in `core/`**: Keep `core/attested_policy/` 100% pure Rattle (`cc_deps = None`, `rust_deps = None`, `axioms = []`, `proved = True`). Do not introduce FFI/`rattle_join` into the verified core—cross boundaries via isolated framed IPC instead.
- **Explicit glue-code accounting**: Keep `policy-boundary` and `rattle-verify-bundle` small enough for line-by-line human review.

### 8. Falsifiable, Negative-First Verification
- **Every gate needs a planted-failure test**: Every Spec 1 policy gate, Spec 3 triage rule, and Spec 4 verifier check must have a negative fixture proving it rejects tampered/weakened inputs with the exact spec exit code.
- **Never weaken proofs to pass CI**: Never weaken an `ensures`, strengthen a `requires`, or add `proved = False`, `unproved`, or `axioms` to get a green build. Test contract strength by planting a 1-line bug and verifying the prover rejects it.

---

## Quick Verification Commands

```sh
cargo test --workspace
```
