# mcp-windowed-isolation

> **Private Research Working Repository** — Do **not** flip this working repository directly to Public during double-blind peer review; export a sanitized, history-free anonymous artifact package before submission.

## Overview

Unprivileged Linux runtime research for **call-windowed capability activation and cross-window resource control on unmodified, stateful black-box MCP servers**.

Core technical focus:
1. **Operation-level (per-request) windowed FUSE file I/O gating + Landlock ABI 8 static ceiling**: enforces `DENY` / `RO` / `RW` per path and per operation (including `O_RDWR` read-only enforcement for SQLite `read_query`, same-file `RW -> RO` revocation, strict `getattr`/`readdir` metadata gating, and close-window `in_flight` drain barrier) without breaking live process/sub-runtime state.
2. **Cross-window control for persistent TCP/TLS connections**: silent keep-alive, suspend-window outbound payload circuit-breaking, and lazy reconnect evaluation with explicit pre-/post-revocation byte accounting.
3. **Noise-separated Observed Resource Footprint**: automated separation of `attributed` vs. `unattributed-background` vs. `unobserved` events to generate candidate per-tool policies for non-code-execution tools.

## Repository Layout

- `研究大纲与查重分析.md` — Living research outline, threat model, related-work matrix (incl. `Meta MCPGuard-Dynamic`, `NCryptfs`, `Sandlock`, `CompGuard`, `Germline`, `MAP`, `LotAGuard`), and Go/No-Go roadmap (currently v1.0).
- `竞品精读/` — First-hand verification of related 2026 works and hands-on `sandlock==0.9.2` boundary experiments (`Stage 0.1` & `Stage 0.1b`).
- `stage_p/` — Unprivileged Linux 7.0 kernel primitive pre-checks (`P.1` Landlock + 5-syscall `seccomp_unotify` + `PR_SET_DUMPABLE` defense; `P.2` FUSE live-fd suspend/resume & SQLite WAL; `P.3` TCP epoch barrier & reconnect state machine).
- `stage_0_2_sampling/` — Pre-registered 10-server stratified feasibility sampling (`Stage 0.2`, automated attribution, `dbhub` Run C live `RST` test, Gate #1: `3/9` non-demo GO).
- `stage_0_3_e2e/` — Upgraded per-path/per-op FUSE broker (`s03_windowed_fuse.c`), Landlock ABI 8 launcher (`s03_landlock_exec.c`), and 5-way head-to-head E2E evaluation (`Native`, `Static_Union_Landlock`, `Per_Call_Restart`, `Sandlock_0_9_2_PolicyFn`, `Ours`) on unmodified `mcp-server-sqlite==2025.4.25` and `@wonderwhy-er/desktop-commander@0.3.5`.
- `stage_1a_hardened/` — TCB isolation (anonymous `socketpair` `--ctrl-fd`, `LANDLOCK_SCOPE_SIGNAL | LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`), server-profile policy derivation (`gateway_policy.py`), `Static_Exact_Union`, SQLite `journal_mode=OFF` direct-write revocation, and concurrent drain barrier stress test.
- `stage_1b_integrated/` — Unified 3-layer runtime (`s1b_net_supervisor.c` + `s1b_windowed_proxy.py` + `gateway_coordinator.py`) verified on unmodified S8 & S3 (`@bytebase/dbhub` + PostgreSQL 18.7) plus fault injection.
- `stage_1c_hardened/` — Final Stage 1 kernel/state-machine closure: explicit BPF `io_uring` block, pure-register `SYS_socket` BPF eliminating `sendmsg` `CONTINUE` TOCTOU (`cnt_sendmsg_unotify=0`), FUSE `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`, monotonic epoch guards, cross-`setsid()` full process-tree quarantine, `EVENT_WRITE` proxy backpressure, `Protocol Arg Filter + Static_Exact_Union` combined baseline, and fair identical-workload latency benchmarks.

## Current Verification Milestones (Linux 7.0.0-44, `uid=1000`, `CapEff=0`)

- [x] **Stage P (`P.1` / `P.2` / `P.3`)**: Primitives verified and re-audited (including 5-syscall UDP/TFO trap and `PR_SET_DUMPABLE` defense).
- [x] **Stage 0.1b (`Sandlock 0.9.2`)**: Hands-on verification of reversible `deny_path`/`allow_path` and 3 proven structural gaps.
- [x] **Stage 0.2 (Pre-registered 10-server sampling)**: `3/9` non-demo GO; optional taint module pruned (`M6 < 25%`).
- [x] **Stage 0.3 (File-side 5-way E2E on S4 & S8)**: Only system preserving live `memo://insights` and interactive Python REPL while blocking 100% of unauthorized writes, metadata leaks, and host-path bypasses.
- [x] **Stage 1A / 1B / 1C (Hardened Unified 3-Layer Runtime Closure)**: All P0 & red-team audit items cleared (`ALL_PASSED=True`, exit code `0`): `io_uring` blocked (`EPERM`), zero-`CONTINUE` `SYS_socket` BPF (`23,990` kernel `msg_name` race rejections, `0B` leaked, `cnt_sendmsg_unotify=0`), `openat2` symlink escapes blocked (`ELOOP`), monotonic epoch + mid/last partial rollback + cross-`setsid()` process-tree quarantine, 4 MiB `EVENT_WRITE` backpressure verified, combined `Protocol Arg Filter + Static_Exact_Union` baseline evaluated, and fair identical-workload `p50`/`p95` latencies measured on S8, S4, and S3 (`dbhub` + PostgreSQL 18.7).
- [ ] **Stage 2**: 20–30+ server expansion, benign code-execution usability evaluation, cross-privilege persistent TCP reuse study, and general Observed Resource Footprint evaluation.
