# mcp-windowed-isolation

> **Private Research Working Repository** — Do **not** flip this working repository directly to Public during double-blind peer review; export a sanitized, history-free anonymous artifact package before submission.

## Overview

Unprivileged Linux runtime research for **call-windowed capability activation and cross-window resource control on unmodified, stateful black-box MCP servers**.

Core technical focus:
1. **Operation-level (per-request) windowed FUSE file I/O gating + Landlock ABI 8 static ceiling**: enforces `DENY` / `RO` / `RW` per path and per operation (including `O_RDWR` read-only enforcement for SQLite `read_query`, same-file `RW -> RO` revocation, strict `getattr`/`readdir` metadata gating, and close-window `in_flight` drain barrier) without breaking live process/sub-runtime state.
2. **Cross-window control for persistent TCP/TLS connections**: silent keep-alive, suspend-window outbound payload circuit-breaking, and lazy reconnect evaluation with explicit pre-/post-revocation byte accounting.
3. **Noise-separated Observed Resource Footprint**: automated separation of `attributed` vs. `unattributed-background` vs. `unobserved` events to generate candidate per-tool policies for non-code-execution tools.

## Repository Layout

- `研究大纲与查重分析.md` — Living research outline, threat model, related-work matrix, and Go/No-Go roadmap (currently v0.7).
- `竞品精读/` — First-hand verification of related 2026 works and hands-on `sandlock==0.9.2` boundary experiments (`Stage 0.1` & `Stage 0.1b`).
- `stage_p/` — Unprivileged Linux 7.0 kernel primitive pre-checks (`P.1` Landlock + 5-syscall `seccomp_unotify` + `PR_SET_DUMPABLE` defense; `P.2` FUSE live-fd suspend/resume & SQLite WAL; `P.3` TCP epoch barrier & reconnect state machine).
- `stage_0_2_sampling/` — Pre-registered 10-server stratified feasibility sampling (`Stage 0.2`, automated attribution, `dbhub` Run C live `RST` test, Gate #1: `3/9` non-demo GO).
- `stage_0_3_e2e/` — Upgraded per-path/per-op FUSE broker (`s03_windowed_fuse.c`), Landlock ABI 8 launcher (`s03_landlock_exec.c`), and 5-way head-to-head E2E evaluation (`Native`, `Static_Union_Landlock`, `Per_Call_Restart`, `Sandlock_0_9_2_PolicyFn`, `Ours`) on unmodified `mcp-server-sqlite==2025.4.25` and `@wonderwhy-er/desktop-commander@0.3.5`.

## Current Verification Milestones (Linux 7.0.0-44, `uid=1000`, `CapEff=0`)

- [x] **Stage P (`P.1` / `P.2` / `P.3`)**: Primitives verified and re-audited (including 5-syscall UDP/TFO trap and `PR_SET_DUMPABLE` defense).
- [x] **Stage 0.1b (`Sandlock 0.9.2`)**: Hands-on verification of reversible `deny_path`/`allow_path` and 3 proven structural gaps.
- [x] **Stage 0.2 (Pre-registered 10-server sampling)**: `3/9` non-demo GO; optional taint module pruned (`M6 < 25%`).
- [x] **Stage 0.3 (File-side 5-way E2E on S4 & S8)**: Only system preserving live `memo://insights` and interactive Python REPL while blocking 100% of unauthorized writes, metadata leaks, and host-path bypasses (`bench_20` overhead `+2.63 ~ +3.64 ms` over Native, faster than `Sandlock 0.9.2`).
- [ ] **Stage 1**: Integrated FUSE + 5-syscall `unotify` + controlled network/DNS proxy prototype + 20–30+ server expansion.
