# `policy_core_ffi` — Side-by-Side Foreign-Code TCB Contrast Target

This crate is intentionally paired with [`core/attested_policy/`](../attested_policy/)
to measure and exercise Rattle's foreign-code boundary (`rattle/docs/THREAT_MODEL_DETAILS.md#with-foreign-code`):

| Property | `//core/attested_policy:policy_core` | `//core/attested_policy_ffi:policy_core_ffi` |
|---|---|---|
| `rust_deps` / `cc_deps` | None | `:ffi_helper` (`extern "C"`) |
| Rattle theorem | Full executable `IsBuiltFrom` | Downgraded to MIR-only (`_conditional_binary`) |
| Foreign axioms | `0` | `>= 1` (`NAME.verdict.axioms`) |
| `rattle-tcb-audit` under `strict_zero` | **PASS (exit 0)** | **REJECT (`has_foreign_deps = true`)** |

On live x86-64 Linux with `../rattle` built, building both targets side-by-side tests
`.verdict.axioms` emission, `link_image`, `foreign_stack` guard pages, and Spec 1's
`FOREIGN_AXIOM_OR_LINKAGE` gate (`exit 12`).
