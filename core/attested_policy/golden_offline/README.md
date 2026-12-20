# Spec 4 Golden Offline Replay Bundle

This directory contains a deterministic, self-contained offline replay bundle for
`rattle-verify-bundle` (Spec 4 M4) so reviewers on macOS or Linux can run the
full Spec 1 -> Spec 4 verification flow in under 10 seconds without building Rattle
from source.

## Contents

- `tcb-report.json`: Real deterministic `rattle-tcb-report/v1` produced by
  `rattle-tcb-audit` against `core/attested_policy/tcb-policy.toml` and
  `core/attested_policy/proofs/Guarantee.antt`.
- `root.pub`: Deterministic demo Ed25519 root public key (32 bytes hex).
- `state_in.json`: Input policy state (`next_seq: 41`, `revoked: false`, `last_action_id: 7`).
- `v1_allow_envelope.json`: 2-hop Ed25519-signed capability-attenuated approval
  (`root=0x0f -> hop0=0x07 -> hop1=0x03`, `req=0x03`).
- `execution-receipt.json`: Facts-only `execution-receipt/v1` binding the pinned
  ELF SHA-256, canonical 256-byte `stdin_sha256`, 64-byte `PolicyResponseFrame`
  stdout (`ALLOW`, `next_seq: 42`, `effective_cap_mask: 0x03`), Linux containment
  posture, and `6.18.66` x86-64-v3 host claim.
- `expected_verdict.json`: Expected canonical `rattle-unified-verdict/v1` output.

## Replay Command (< 5 seconds)

```sh
cargo run --release -p rattle-attested-host --bin rattle-verify-bundle -- verify \
  --tcb-report core/attested_policy/golden_offline/tcb-report.json \
  --envelope core/attested_policy/golden_offline/v1_allow_envelope.json \
  --pubkey core/attested_policy/golden_offline/root.pub \
  --state-in core/attested_policy/golden_offline/state_in.json \
  --execution-receipt core/attested_policy/golden_offline/execution-receipt.json \
  --strict-machine-claim
```
