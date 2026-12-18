# Findings & Minimized Reproducers

This directory stores minimized, independently reproducible findings discovered against `anthropics/rattle` (`3237c1496bb7566637d2bacf51c67d8c984d4e56`) by:

- **`rattle-tcb-audit`** (Spec 1): contract/axiom/cache/TCB hazards.
- **`rattle-diff-fuzz`** (Spec 3): `TRUE_MODEL_DIVERGENCE` and `COMPILER_OR_ABI_DIVERGENCE` reproducer bundles (`repro.json`, `launch.json`, `diff.json`, `replay.sh`).

Each entry lives in its own dated subdirectory with a deterministic replay script and explicit `CLAIM.md` / `THREAT_MODEL_DETAILS.md` references.
