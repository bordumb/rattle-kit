# Upstream Findings & PRs

Findings discovered against [`anthropics/rattle`](https://github.com/anthropics/rattle) (baseline commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`) using `rattle-kit` (`rattle-diff-fuzz`, adversarial x86-64/Linux differential probes, and manual C host-bridge auditing), with live verification performed on ephemeral x86-64 Linux VMs.

## Upstream Pull Requests

| PR | Subsystem | Summary | Empirical Verification & Scope Notes |
|---|---|---|---|
| [`anthropics/rattle#346`](https://github.com/anthropics/rattle/pull/346) | `x86-user` (Lean + AnTT + backend refinement lemma) | Guard `Param.buffer` for `.inIovec` / `.outIovec` / `.outIovecPartial` / `.iovcnt` by `pairs ≤ᵇ UIO_MAXIOV` (`1024`) to match `importIovec`. Fixes `writev`, `readv`, `pwritev2`, and `sendmsg` (`msg_iovlen > 1024`) returning `-EFAULT` on `x86-run` instead of Linux `-EINVAL` when `iov == NULL`. | Verified on x86-64 Linux: `lake build --wfail`, `sh check.sh` (1,052 jobs `ok`), `antt check x86-user/antt/X86User` (117 modules, 3,135 decls, 0 holes), `antt fmt --check`, and exact native vs. `x86-run` parity. Does not affect `CLAIM.md`'s one-sided simulation claim (`Signature.perform` permits `EFAULT`). |
| [`anthropics/rattle#353`](https://github.com/anthropics/rattle/pull/353) | `x86-run` (`Outside.lean`) | Honor `call.refusals words given` (`EINVAL` from `.checked` scalar params) before forcing `EFAULT` on non-required faulted output buffers (`outCounted` / `outPartial`). Fixes `epoll_wait`, `epoll_pwait2`, `getrandom`, and `nanosleep` returning `-EFAULT` instead of `-EINVAL`. | Verified on x86-64 Linux: `sh check.sh` (`ok`) and 10/10 exact parity across `epoll_wait`, `epoll_pwait2`, `getrandom`, and `nanosleep` (preserving `-EFAULT` when scalar inputs are valid or required inputs fault). |
| [`anthropics/rattle#363`](https://github.com/anthropics/rattle/pull/363) | `x86-run` (`host.c`) | Handle `SYS_pidfd_open` failure (`-1`) in `ended()` / `await_lines()` / `fork_child()` / `forget()` (consistent with `watch()` at `host.c:117`), preventing infinite hangs and PID-reuse `tgkill` when a child dies and is immediately reaped (`SIGCHLD` = `SIG_IGN`); check `open("/dev/null")` and close the temporary descriptor in `host_yield()`. | Verified on x86-64 Linux (Ubuntu 24.04): `lake build --wfail`, `sh check.sh` (`ok`), rapid `fork()`/`_exit()` harness (`8/8`), and `/proc/<pid>/fd` confirmed leaked FD `13 -> /dev/null` eliminated (14 -> 13 open FDs). |
| [`anthropics/rattle#364`](https://github.com/anthropics/rattle/pull/364) | `x86-run` (`confine.c`) | Replace `CMSG_FIRSTHDR` / `CMSG_NXTHDR` traversal in `stays()` with direct `memcpy` + overflow-checked bounds matching kernel `CMSG_OK`. | Defensive hardening for **glibc <= 2.35** (Ubuntu 22.04 LTS, RHEL 9) and **musl** (where `CMSG_ALIGN` wraparound / trailing-alignment divergence exist; glibc >= 2.36 patched `__cmsg_nxthdr` in BZ #28860, so those do not trigger on Ubuntu 24.04 / glibc 2.39). Verified with `sh check.sh` (`ok`), malformed `cmsg_len`, unaligned `IPPROTO_IP` (`-EACCES`), and valid `SCM_RIGHTS` FD passing. |

## Additional Low-Priority Observations (Not Opened as PRs)

Recorded from a 34-case live x86-64 Linux differential sweep (`rattle-diff-fuzz` + silicon/syscall corner probes on AMD EPYC x86-64-v3):

- **Silicon & x86-64 ISA corners**: 5/6 matched byte-for-byte (`non-canonical SI_KERNEL`, `IDIV` overflow `#DE`, 15-byte vs. 16-byte instruction `#GP`, `LOCK NOP` `#UD`, `BSF`/`BSR` on 0, 16-bit `SHLD` count=17).
- **`readlink("/proc/self/exe", NULL, -1)`**: Returns `-EFAULT` on `x86-run` vs. `-EINVAL` on native Linux (`Rows.lean:273-274` models `bufsiz` as `int` rather than `checked`).
- **Negative counts with valid mapped output buffers (`epoll_wait`, `poll`, `readlink`, `getsockopt`)**: Passing a valid mapped pointer with `count = -1` causes `x86-run` to attempt pinning a multi-gigabyte unsigned slice and exit with status `125` (runner abort, allowed by `CLAIM.md` / resource exhaustion).
- **Static `rattle-tcb-audit` scan over upstream `rattle/examples/`**: Clean — 0 logic axioms, 0 foreign axioms, 0 static contract hazards across upstream examples.
