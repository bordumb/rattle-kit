# Spec 1 — Automated TCB & Axiom Auditor for Rattle/AnTT

- **Status**: Draft (Spec-Writing Phase)
- **Upstream Target**: `anthropics/rattle` (pinned baseline commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`, sibling checkout `../rattle`)
- **Tool Name & Path**: `rattle-tcb-audit` (`crates/tcb-audit/` in `rattle-kit`)
- **Primary Audience**: Rattle/AnTT maintainers, formal-methods engineers, CI release reviewers

---

## 1. Problem & Non-Goals

### Problem

A green `bazel build` in Rattle proves *something*, but the strength of that verdict varies drastically depending on build flags, Bazel attributes, cache hygiene, axiom declarations, foreign-code linkage, and whether an independent kernel checked the emitted artifacts. Today, extracting the true trust posture of a Rattle target requires manually cross-referencing at least eight disconnected surfaces documented across `rattle/docs/THREAT_MODEL_DETAILS.md`, `antt/docs/what-accepted-says.md`, `antt/docs/core-checker.md`, and `rattle/bazel/*.bzl`:

1. **Build & rule weakening**: `proved = False`, `unproved = [...]`, `rattle_join`, `--output_groups=code`, `--define checked=take` (`RattleTake` copying prechecked `build/checked` artifacts), or `rattle build --unproved`.
2. **Cache and checker provenance**: `antt check` trusts `.oantt` module artifacts and record packs in `$ANTT_CACHE_DIR`; `antt report`'s `trust.clean` may be `false`, `kernel_items_on_trust > 0`, or only the main kernel (`kernels/judge`) ran without `antt-core --kernel both` (`kernels/proved`).
3. **Axiom & FFI surface**: Logic axioms (`Prim.Axiom.lem`, `Prim.Axiom.ac`, custom `rattle_logic` axioms) and foreign function contracts (`cc_deps` / `rust_deps` → `NAME.verdict.axioms`), where a single false axiom voids all guarantees including memory safety, and *any* foreign code downgrades Rattle's theorem from end-to-end executable (`IsBuiltFrom`) to **MIR-only** while adding shims, the system linker, libc, and the dynamic loader to the TCB.
4. **Silent contract-meaning hazards**: Unwarned Rattle/AnTT pitfalls (`Some LIMIT` / `Some 1u8` binding fresh pattern variables, custom axioms using tactics/instances/`unfold … in` whose meaning varies by library order, `specs/` importing `lemmas/` or `Proofs/`, `specs/Allows.antt` mismatches, `proofs/Invariants.antt` describing statics, missing `main-guarantee ≡ … by refl` pinning as in `Guarantee.antt`, missing `runs_out_of_heap` limits permitting trivial OOM satisfaction).
5. **Binary & static-linking seams**: Distinguishing pure self-contained Rattle ELFs from hosted/linked images (`rattle_join`, `link_image`, `musl`/glibc/Rust shims), verifying binary digest binding to the verdict output, and noting compiler binary provenance (`build/rattle` links AnTT + musl and is built without a verdict unless rechecked via `rattle/bootstrap/recheck/recheck.sh`).
6. **Open environment assumptions**: Unchecked hardware/kernel assumptions (`x86-64-v3` or `x86-64-v4+vbmi2+vnni+vpopcntdq`, Linux 6.18 model `CLAIM.md` L1–L21 & U1–U13, fds 0/1/2 open, no debugger, no `/proc/self/mem`, stack/heap abort freedom not proved).

Existing checks in upstream Rattle are piecemeal (`rattle/bazel/trusted.bzl`'s `trusted_test` shell regex for `Proofs/`, `//compiler:lemmas_test`, manual reading of `NAME.verdict.axioms`, standalone `bootstrap/recheck/recheck.sh`). There is no single deterministic, machine-readable, fail-closed **Factored Trust Report** that audits a Rattle target and enforces CI policy gates without collapsing distinct trust dimensions into a misleading single score.

### Non-Goals

- **Not a proof checker or alternative elaborator**: `rattle-tcb-audit` does not re-implement AnTT type checking or Rattle MIR semantics; it orchestrates and parses authoritative outputs from Bazel, `rattle`, `antt report`, `antt print --json`, and `antt-core`.
- **Not a defense against a compromised build host or hostile Bazel module**: Consistent with `rattle/docs/THREAT_MODEL_DETAILS.md#the-adversary`, hostile `BUILD.bazel`/Starlark macros or an attacker with write access to the build machine can forge inputs. The auditor detects accidental misconfiguration, stale caches, unreviewed axioms, and boundary drift—not rootkit-level build compromise.
- **Not a full semantic equivalence checker between `.rt` source and MIR**: The Rattle frontend has no formal source semantics; the auditor accounts for the frontend as a named TCB component rather than verifying it.
- **Not a single numeric "trust score"**: Collapsing `proved = False`, `trust.clean = false`, `Prim.Axiom.ac`, and `cc_deps` into a percentage hides catastrophic soundness breaks. Every trust facet is reported separately and gated explicitly.

---

## 2. Assumed Repo Facts vs. Open Questions

### Verified Facts (from commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`)

| Area | Verified Fact | Source in Upstream Checkout |
|---|---|---|
| Bazel rules | `rattle_library`, `rattle_binary`, `rattle_exports`, `rattle_join`, `rattle_test` live in `rattle/bazel/rules.bzl`; `rattle_logic` and `checked_logic` live in `rattle/bazel/proofs.bzl`. | `rattle/bazel/rules.bzl`, `rattle/bazel/proofs.bzl` |
| Proof-skipping switches | `proved = False`, `unproved = [...]`, `unproved_tests = [...]`, `rattle_join` (never gets a verdict), `--output_groups=code`, and `--define checked=take` (`RattleTake` copying from `build/checked`). | `rattle/bazel/rules.bzl`, `rattle/bazel/proofs.bzl`, `rattle/bazel/checked.bzl` |
| Axiom artifacts | Proved binaries with logic axioms (`"." in it`) or foreign axioms (`cc_deps`/`rust_deps`) declare `NAME.verdict.axioms`. `rattle_binary` fails at analysis time if foreign code exists without either foreign `axioms` or `proved = False`. | `rattle/bazel/rules.bzl#L244-L292`, `#L472-L505` |
| Foreign linkage | `rattle/bazel/foreign.bzl` generates Rust shims (`compile_shims`), links via `rust_binary` (`link_image`) or `cc_library` with `-lc` (`image_library`), downgrading verdicts to MIR-only (`_conditional_binary`). | `rattle/bazel/foreign.bzl`, `rattle/docs/THREAT_MODEL_DETAILS.md#with-foreign-code` |
| AnTT report JSON | `antt report DIR` outputs one JSON document on stdout containing `antt.{version,kernel_build}`, `verdict`, `exit_status`, `sums`, `axioms`, `axioms_reached`, `axioms_not_accepted`, `axioms_only_in_dependencies`, `libraries[]`, `modules[].{came,kernel_checked,counts,checked_file,in_part,over_a_file_in_part}`, and `trust.{clean,assumed,on_trust_by_module,elaboration_from_cache,interfaces,native_extensions,cached_with_natives}`. | `antt/docs/tooling.md#L324-L361` |
| AnTT artifact headers | `antt print --json FILE.oantt\|FILE.iantt\|DIR` emits one JSON object per line with `format`, `kind`, `kernel`, `written_by_this_build`, `module`, `library`, `source`, `part`, `over_parts`, `made_under`, `natives`, etc. Exit 0 ok, 2 refused/usage, 3 memory limit. | `antt/docs/tooling.md#L362-L410` |
| Independent kernel | `antt-core` checks `.oantt` folders, GNU `ar` archives (`.a`), or `.core.antt` files with `--kernel proved\|new\|both`, `--show NAME`, `--allow-axioms NAME,...`, `--hashes`. Exit 0 = `passed`, 1 = refused, 2 = usage/IO, 3 = limit. `proved` runs on Linux only. | `antt/docs/core-checker.md` |
| Guarantee pinning | A program can pin its exact top-level claim by proving `main-guarantee {𝓁} ≡ ...` via `refl` in AnTT (e.g. `proofs/Guarantee.antt`). | `rattle/tests/programs/allowing/frugal/proofs/Guarantee.antt`, `rattle/docs/THREAT_MODEL_DETAILS.md#L107` |
| Trusted-library check | `trusted_test` in `rattle/bazel/trusted.bzl` ensures trusted AnTT logic libraries do not depend on lemma libraries or import `Proofs/`. | `rattle/bazel/trusted.bzl` |
| Build limits & CPU target | `rattle/bazel/limits.bzl` defines 16 build-setting flags including `--//bazel:max_type_depth`; `processor` attribute takes `""`, `"x86-64-v3"`, or `"x86-64-v4+vbmi2+vnni+vpopcntdq"`. | `rattle/bazel/limits.bzl`, `rattle/bazel/proofs.bzl#L299` |
| Known soundness ledger | AnTT tracks open/closed soundness issues by row ID (e.g. `C93`, `C104`, `E291`, `E297`) in `antt/docs/soundness-record.md` and `antt/docs/soundness-ledger.md`. | `antt/docs/what-accepted-says.md` |

### Open Questions & Unverified Details (`[VERIFY]`)

1. **`[VERIFY]` Exact format of `NAME.verdict.axioms`**: Confirmed declared in `rules.bzl` and printed with resolved types/definitions per `THREAT_MODEL_DETAILS.md#L73,L85`; exact line grammar (delimiters between logic vs. foreign axioms, multi-line definition blocks, control-character escaping) must be verified against `rattle/compiler/cli/rattle/` and a live verdict output.
2. **`[VERIFY]` Exact Bazel `aquery` / `cquery` action structure**: Whether `bazel aquery` exposes all `--axiom`, `--unproved-module`, `--processor`, `--image`, `--max-type-depth`, and `RattleTake` mnemonics deterministically across external Bazel modules (`rattle-kit`) as well as inside `../rattle/rattle`.
3. **`[VERIFY]` Extracting `.oantt` / `.a` caches from a Bazel verdict for `antt-core`**: `rattle/bootstrap/recheck/caches.sh` locates caches for `recheck.sh`; confirm exact paths of `<name>.theorem.cache`, `<name>.verdict.cache`, and `<name>.contracts` in `bazel-bin/` and whether `antt-core` accepts them directly without extra staging.
4. **`[VERIFY]` `rattle` executable provenance stamp**: Confirm whether `rattle/build/rattle` embeds a git commit/build ID or whether `rattle/bootstrapped` (`//:bootstrapped` in `checked.bzl`) records the exact bootstrap digest.
5. **`[VERIFY]` Lean model parity**: `x86-model` has both Lean (`x86`, `x86-user`) and AnTT copies; confirm whether any automated equivalence manifest or hash links the Lean files tested by `x86-run` to the AnTT copy consumed by `//bazel:checked_linux_logic`.

---

## 3. Interfaces, Schemas & CLI Contracts

### CLI Contract (`rattle-tcb-audit`)

The auditor supports two explicit modes so it runs both **live in Linux CI** and **offline on macOS/Linux** over archived build/verdict bundles:

```text
rattle-tcb-audit audit [OPTIONS]
  --mode <live|offline>               # Required. live invokes bazel/antt/antt-core; offline reads archived inputs only.
  --target <BAZEL_LABEL>              # Target under audit (e.g. //core/attested_policy:policy_core)
  --workspace <DIR>                   # Path to Bazel workspace root (default: cwd)
  --policy <FILE.toml>                # Policy gate & reviewed-axiom baseline file (optional; defaults to strict-zero)
  --out-json <FILE>                   # Write deterministic Factored Trust Report JSON (or '-' for stdout)
  --out-md <FILE>                     # Write deterministic Markdown summary (optional)
  --deterministic                     # Omit generated_at wall-clock timestamp for byte-identical diffs

  # Live-mode options:
  --bazel-bin <PATH>                  # Path to bazel/bazelisk (default: bazel)
  --antt-bin <PATH>                   # Path to antt binary (optional; auto-detected via ANTT_HOME)
  --antt-core-bin <PATH>              # Path to antt-core binary (optional)
  --recheck-kernel <none|new|proved|both> # Invoke antt-core over collected .oantt/.a caches
  --guarantee-file <PATH>             # Optional proofs/Guarantee.antt pinning main-guarantee by refl
  --bazel-flags <STRING>              # Extra bazel flags (inspected for --define checked=take!)

  # Offline-mode artifact inputs:
  --bundle-dir <DIR>                  # Directory with archived inputs: aquery.json, verdict.axioms, antt-report.json, oantt-headers.jsonl, antt-core.log, binary.elf, sources/
  --binary <PATH>                     # Built ELF binary to inspect and hash (optional if in bundle)
  --verdict-axioms <PATH>             # Captured NAME.verdict.axioms (optional if in bundle)
  --antt-report <PATH>                # Captured `antt report` JSON (optional if in bundle)
  --aquery-json <PATH>                # Captured `bazel aquery --output=jsonproto` (optional if in bundle)

rattle-tcb-audit diff --baseline <REPORT.json> --current <REPORT.json> [--out-md <FILE>]
  # Deterministic diff highlighting newly introduced axioms, TCB expansions, or facet regressions.

rattle-tcb-audit validate-policy <FILE.toml>
  # Validates policy TOML schema and baseline hashes without running an audit.
```

### Exit Codes (Normative)

| Exit Code | Meaning | Trigger Condition |
|---:|---|---|
| `0` | `PASS` | Report generated cleanly and all configured policy gates passed. |
| `10` | `POLICY_FAIL_PROOF_OR_CACHE` | Unproved target (`proved = False`, `unproved`, `rattle_join`), `--define checked=take`, `trust.clean == false`, `kernel_items_on_trust > 0`, `antt-core` failed or skipped when required, or `Guarantee.antt` missing/mismatch when required. |
| `11` | `POLICY_FAIL_NEW_AXIOM` | Any logic axiom (`Prim.Axiom.*`, custom logic axiom) or foreign axiom (`NAME.verdict.axioms`) not present with matching content/statement SHA-256 in the reviewed `--policy` allowlist. |
| `12` | `POLICY_FAIL_BOUNDARY_CHANGE` | Change in binary refinement tier (e.g., `FULL_EXECUTABLE_IS_BUILT_FROM` → `MIR_ONLY_FOREIGN`), new foreign crate/shim/`cc_deps`/`rust_deps`, new ELF `DT_NEEDED`/`PT_INTERP`, new `processor` ISA requirement, or change in `specs/`/`lemmas/`/`Allows.antt` trust surface beyond policy. |
| `13` | `POLICY_FAIL_STATIC_HAZARD` | High-severity contract/spec hazard detected (e.g., `specs/` importing `lemmas/` or `Proofs/`, custom axiom containing tactic/instance/`unfold … in`, pattern-binding trap in clause/axiom, unreviewed `proofs/Invariants.antt` static model, non-ASCII confusable identifier in clause/axiom). |
| `2` | `INPUT_OR_USAGE_ERROR` | Invalid CLI args, invalid policy TOML, missing required artifact in offline mode, or malformed JSON input (`antt report`, `aquery`, ELF header). |
| `3` | `UPSTREAM_TOOL_LIMIT_OR_FAIL` | Underlying `bazel`, `antt`, or `antt-core` exited with non-zero (e.g., AnTT exit 3 resource limit) before producing valid artifacts. |

When multiple policy failures occur simultaneously, the JSON report lists **all** failed gates and the CLI exits with the lowest policy failure code (`10 < 11 < 12 < 13`, highest severity first).

### Policy Gate Configuration (`tcb-policy.toml`)

```toml
schema_version = 1

[gates]
require_proved_verdict = true               # Fail (10) on proved=False, unproved=[...], rattle_join
forbid_prechecked_take = true               # Fail (10) on --define checked=take / RattleTake mnemonic
require_clean_antt_cache = true             # Fail (10) if antt report trust.clean != true or kernel_items_on_trust > 0
require_antt_core_kernel = "both"           # "none" | "new" | "proved" | "both"
require_full_executable_refinement = true   # Fail (12) if foreign code downgrades IsBuiltFrom to MIR-only
require_guarantee_pin = false               # Fail (10) if proofs/Guarantee.antt absent or unchecked
forbid_heap_oom_loophole = false            # Fail (13) if main lacks runs_out_of_heap limit
max_processor_level = "x86-64-v3"           # "x86-64-v3" | "x86-64-v4+vbmi2+vnni+vpopcntdq"
forbid_spec_lemma_imports = true            # Fail (13) if specs/ imports lemmas/ or Proofs/
forbid_tactic_in_axioms = true              # Fail (13) on tactic/instance/unfold-in inside custom axioms
fail_on_contract_hazards = ["pattern_binding_const", "confusable_ident", "unpinned_static_invariant"]

[allowed_axioms]
logic = []
foreign = []

[allowed_foreign_linkage]
allow_dynamic_elf = false
allowed_dt_needed = []
allowed_foreign_crates = []
```

### Factored Trust Report Schema (JSON v1)

All arrays MUST be sorted deterministically (lexicographically by primary key) and timestamps MUST be isolated in `metadata.generated_at` (omitted when `--deterministic` is passed).

```json
{
  "schema_version": "rattle-tcb-report/v1",
  "metadata": {
    "tool_version": "0.1.0",
    "mode": "live",
    "workspace_commit": "3237c1496bb7566637d2bacf51c67d8c984d4e56",
    "workspace_dirty": false,
    "target": "//core/attested_policy:policy_core",
    "rattle_binary_sha256": "<sha256-or-null>",
    "rattle_bootstrap_status": "UNVERIFIED_LINKS_ANTT_MUSL",
    "antt_version": "<from antt report>",
    "antt_kernel_build": "<from antt report>"
  },
  "facets": {
    "proof_acceptance": {
      "status": "ACCEPTED_CLEAN | ACCEPTED_WITH_AXIOMS | ACCEPTED_CACHED_ON_TRUST | PRECHECKED_TAKE | PARTIAL_UNPROVED | UNPROVED | REFUSED | UNKNOWN",
      "bazel_proved_attr": true,
      "unproved_modules": [],
      "used_rattle_join": false,
      "used_checked_take": false,
      "antt_verdict": "accepted",
      "antt_trust_clean": true,
      "kernel_items_on_trust": 0,
      "modules_loaded_from_cache": [],
      "modules_in_part": [],
      "guarantee_pin": {
        "present": true,
        "file": "proofs/Guarantee.antt",
        "checked_by_refl": true,
        "main_guarantee_sha256": "<sha256>"
      }
    },
    "checker_independence": {
      "status": "ANTT_CORE_BOTH | ANTT_CORE_PROVED | ANTT_CORE_NEW | MAIN_KERNEL_ONLY | NOT_RECHECKED",
      "antt_core_exit_code": 0,
      "kernels_executed": ["new", "proved"],
      "shown_theorem": "<kernel-name>",
      "content_hashes_sha256": "<sha256 of --hashes stdout>",
      "elaborator_unverified_assumption": true,
      "known_open_soundness_rows_in_scope": ["[VERIFY: parsed from antt/docs/soundness-record.md]"]
    },
    "binary_refinement": {
      "status": "FULL_EXECUTABLE_IS_BUILT_FROM | MIR_ONLY_FOREIGN | UNPROVED_BINARY | LIBRARY_NO_VERDICT",
      "executable_path": "bazel-bin/core/attested_policy/policy_core",
      "executable_sha256": "<sha256>",
      "optimization_profile": "o3 | dev | baseline",
      "max_type_depth": "default",
      "processor_target": "x86-64-v3",
      "elf_audit": {
        "is_static_self_contained": true,
        "pt_interp": null,
        "dt_needed": [],
        "has_relro": false,
        "has_nx_stack": true,
        "foreign_shims_linked": [],
        "musl_or_libc_linked": false
      },
      "stack_and_heap_abort_caveat": {
        "stack_overflow_allowed_by_theorem": true,
        "heap_oom_excluded_by_main_limit": true,
        "type_depth_abort_possible": true
      }
    },
    "axiom_and_ffi_surface": {
      "status": "ZERO_AXIOMS | REVIEWED_ONLY | UNREVIEWED_AXIOMS_PRESENT",
      "logic_axioms": [],
      "foreign_axioms": [],
      "native_extensions": ["nat"],
      "custom_rattle_logic_libraries": []
    },
    "static_and_contract_hazards": {
      "status": "CLEAN | WARNINGS_ONLY | BLOCKING_HAZARDS",
      "findings": []
    },
    "environment_assumptions": {
      "status": "OPEN_UNCHECKED_AT_RUNTIME",
      "isa_assumption": "x86-64-v3 (Intel Haswell/Gracemont+ or AMD Zen+, no newer CPUID feature leaves, no SEV/TDX)",
      "kernel_assumption": "Linux 6.18.63-6.18.66 intended semantics (x86-model/x86-user/docs/CLAIM.md L1-L21, U1-U13)",
      "unchecked_runtime_preconditions": [
        "fds 0, 1, 2 open at execve startup",
        "no debugger/tracer attached (U7)",
        "no writes to /proc/self/mem or special files (U1, U2)",
        "seccomp does not block runtime syscalls (mremap, madvise, sched_yield, pwritev2)",
        "only covered signals delivered (SIGKILL or subscribed signals)",
        "vDSO stack <= 4088 bytes and matches syscall semantics (L11)",
        "Lean x86-model assumed equivalent to AnTT x86-model copy"
      ],
      "io_and_termination_posture": {
        "main_total": false,
        "main_never_panics": true,
        "main_has_io_contract": true,
        "allows_file_present": false
      }
    }
  },
  "policy_evaluation": {
    "policy_file_sha256": "<sha256>",
    "passed": true,
    "exit_code": 0,
    "failed_gates": []
  },
  "not_proved_or_out_of_scope": [
    "Rattle source-to-MIR frontend correctness (no formal surface semantics)",
    "AnTT elaborator faithfulness (source text -> core term; mitigated only by inspecting antt print / Guarantee.antt)",
    "rattle compiler binary bootstrap equivalence (links AnTT + musl unless rechecked via bootstrap/recheck/recheck.sh)",
    "Hardware/CPU errata (x86-model/x86/docs/ERRATA.md) and real Linux kernel conformance to Linux.kernel model",
    "Liveness/progress against stack or resource exhaustion, timing/memory bounds, and side channels",
    "Hostile build machine, compromised Bazel modules, or SHA-256 collisions"
  ]
}
```

### Markdown Summary Contract (`--out-md`)

Deterministic 6-section summary: (1) Verdict Banner Table (per facet), (2) Axiom & FFI Inventory, (3) ELF & Linkage Audit, (4) Blocking & Warning Hazards, (5) Open Environment Assumptions, (6) Not Proved / Out of Scope (mandatory).

---

## 4. Threat Model & TCB Accounting

### Adversary Model

- **In scope**: Careless or hurried authors introducing `proved = False`, `unproved`, `Prim.Axiom.ac`, `cc_deps`, or misleading contract patterns (`Some LIMIT`); stale CI caches (`$ANTT_CACHE_DIR`, `--define checked=take`, stale `.verdict.axioms`); accidental boundary creep in PRs; control-character log spoofing (`what-accepted-says.md#L19`, `THREAT_MODEL_DETAILS.md#L85`).
- **Out of scope**: Malicious Bazel `MODULE.bazel` / Starlark rule tampering, kernel/build-host root compromise, or SHA-256 collisions.

### TCB Accounting of `rattle-tcb-audit` Itself

| Component | Role | Trusted For | Failure Mode if Buggy | Mitigation |
|---|---|---|---|---|
| `rattle-tcb-audit` CLI & Rust stdlib | Collects artifacts, evaluates gates, writes report | Gate enforcement & accurate reporting | False PASS (missed axiom/flag) | Fail-closed defaults; 12-fixture negative test suite; strict schema deserialization. |
| Policy file parser (`toml`) | Parses `tcb-policy.toml` | Allowlist & gate thresholds | Permissive fallback on parse error | Strict parse failure → exit `2`; unknown gate keys rejected. |
| Static hazard scanners (`.rt`/`.antt`) | Regex/AST scans for `THREAT_MODEL_DETAILS.md` traps | Best-effort lint/blocking heuristics | False negative on novel macro/syntax trick | Documented as defense-in-depth; authoritative check remains `Guarantee.antt` (`refl`) + `antt-core --show`. |
| ELF parser | Reads `PT_INTERP`, `PT_DYNAMIC`, `DT_NEEDED`, `PT_GNU_RELRO`, `PT_GNU_STACK` | Detecting dynamic linkage / libc / foreign seams | Misclassifying dynamic binary as static | Fail-closed: non-ELF64/x86-64 or unreadable section → exit `2`. |
| Subprocess outputs (`bazel aquery`, `antt report`, `antt-core`) | Authoritative upstream evidence | Underlying proof/cache/kernel facts | Stale/truncated stdout | Capture exact exit codes; refuse empty stdout; parse JSON only. |

### Serialization & Parsing Failure Modes

- **Control characters in paths/names**: JSON escapes all control chars; raw strings containing `\n`, `\r`, `\x1b`, or NUL trigger a `blocking` `CONFUSABLE_IDENT` / path-spoofing finding.
- **Stale `.verdict.axioms`**: Cross-checked against Bazel `aquery` action outputs and executable metadata.
- **Truncated / partial `antt report`**: Empty stdout or invalid JSON immediately returns exit `3`.

---

## 5. Verification & Acceptance Criteria

### Quantitative Acceptance Criteria

1. **Zero false passes across 12 synthetic fixtures**:
   - Fixtures 1–5 (`proved = False`, `unproved`, `--define checked=take`, `trust.clean == false`, `rattle_join`) → exit `10`.
   - Fixtures 6–7 (unreviewed `Prim.Axiom.lem`, mutated `statement_sha256`) → exit `11`.
   - Fixtures 8–9 (foreign `cc_deps` / `NAME.verdict.axioms`, dynamic ELF `PT_INTERP`/`DT_NEEDED`) → exit `11`/`12`.
   - Fixtures 10–11 (`specs/` importing `lemmas/`/`Proofs/`, `.rt` `Some LIMIT`/`Some 1u8` trap) → exit `13`.
   - Fixture 12 (clean pure-Rattle fixture: zero axioms, static ELF, `trust.clean == true`, `antt-core --kernel both` exit `0`, `Guarantee.antt` present) → exit `0`.
2. **Determinism**: Two consecutive `--deterministic` runs produce byte-identical `report.json` and `report.md`.
3. **Offline portability**: Offline mode runs on macOS and Linux with zero dependency on `rattle/build/rattle` or Bazel.

### 10-Minute Reproducible Check

```sh
# 1. Build the auditor (~1-2 min)
cargo build --release -p rattle-tcb-audit

# 2. Run the 12-fixture negative/positive policy-gate test suite (~10s)
cargo test --release -p rattle-tcb-audit

# 3. Offline determinism smoke test (~5s)
./target/release/rattle-tcb-audit audit \
  --mode offline --deterministic \
  --bundle-dir crates/tcb-audit/fixtures/clean_frugal \
  --policy crates/tcb-audit/fixtures/strict_zero.toml \
  --out-json /tmp/r1.json --out-md /tmp/r1.md
./target/release/rattle-tcb-audit audit \
  --mode offline --deterministic \
  --bundle-dir crates/tcb-audit/fixtures/clean_frugal \
  --policy crates/tcb-audit/fixtures/strict_zero.toml \
  --out-json /tmp/r2.json
cmp /tmp/r1.json /tmp/r2.json && echo "DETERMINISTIC PASS"

# 4. Live-Linux check (on x86-64 Linux with ../rattle built, ~3-5 min) [VERIFY]
# ./target/release/rattle-tcb-audit audit \
#   --mode live --workspace ../rattle/rattle --target //tests/programs/allowing/frugal:frugal \
#   --guarantee-file ../rattle/rattle/tests/programs/allowing/frugal/proofs/Guarantee.antt \
#   --recheck-kernel both --out-json /tmp/frugal-tcb.json --out-md /tmp/frugal-tcb.md
```

---

## 6. Milestones / Sequencing

| Milestone | Scope | Exit Artifact | Est. Effort |
|---|---|---|---|
| **M1 — Schema & Offline Core** | Lock `rattle-tcb-report/v1` JSON schema, `tcb-policy.toml` parser, deterministic Markdown renderer, ELF64 static/dynamic auditor, and exit-code engine. | `rattle-tcb-audit` passing offline fixtures (1–9, 12). | 3–4 days |
| **M2 — AnTT & Static Hazard Collectors** | Integrate `antt report` JSON parser, `antt print --json` header scanner, `antt-core` runner/parser, `soundness-record.md` row indexer `[VERIFY]`, and `.rt`/`.antt` hazard detectors (fixtures 10–11). | Full 12-fixture negative test suite green on macOS & Linux. | 3–4 days |
| **M3 — Live Bazel & Verdict Integration** | Implement `bazel aquery` graph walker, `NAME.verdict.axioms` parser `[VERIFY]`, `Guarantee.antt` verification, and `rattle-tcb-audit diff` for CI PR regression gating. | Live audit passing on `//tests/programs/allowing/frugal`, `//tests/programs/cat`, and `//core/attested_policy:policy_core`. | 4–5 days |
| **M4 — CI Gate & Spec 4 Handoff** | Package report digest hooks consumed by Spec 4's Unified Verifier (`rattle-verify-bundle`) and document CI integration workflow. | Spec 1 JSON consumed directly by Spec 4 verifier. | 2 days |
