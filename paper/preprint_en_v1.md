# Unprivileged Call-Windowed Capability Control for Stateful Black-Box MCP Servers

**Minghui Liu**  
Independent Researcher  
`siweikongjian2947@gmail.com` · ORCID: `0009-0002-9200-4852`  
*Preprint (Audited Draft v2.1 — Independent Figure QA & Peer-Review Cleared) — Prepared for IEEE Transactions on Dependable and Secure Computing (IEEE TDSC)*  
*(Note: Author identity and self-citation [4] will be anonymized prior to double-blind submission.)*

---

## Abstract

Model Context Protocol (MCP) servers bundle multiple heterogeneous tools inside a single long-running local process, creating a structural granularity mismatch between per-tool invocation intent and process-wide operating system (OS) privileges. Existing OS-level defenses divide sharply across a design trade-off space: static sandboxes preserve resident server state but grant the static union of all tool privileges continuously, including across inter-call idle intervals; per-call clean-copy `fork`/subprocess isolation systems discard cross-call in-memory state, interactive sub-runtimes, and persistent database sessions; and recent privileged eBPF/BPF-LSM frameworks require `root` authority and, in currently published implementations, mediate access primarily at acquisition points (`open`/`connect`) rather than on already-open file descriptors or established connections.

We present **WinGate**, a strictly unprivileged (`uid=1000`, `CapEff=0`) Linux call-windowed capability runtime for unmodified, stateful black-box MCP servers. WinGate pairs a monotonic static ceiling (Landlock ABI 8 with signal and abstract-socket scoping, plus a 58-instruction pure-register seccomp-BPF filter blocking `io_uring`, UDP/SCTP, `MSG_FASTOPEN`, and `prctl(PR_SET_DUMPABLE, 0)` with zero `SECCOMP_USER_NOTIF_FLAG_CONTINUE`) with three reversible, epoch-synchronized enforcement planes: (1) an operation-level userspace FUSE broker (`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`, `direct_io=1`, kernel passthrough disabled) enforcing per-path `DENY`/`RO`/`RW` rules, `O_RDWR` read-only mediation, metadata gating (`getattr`/`readdir`), live-descriptor suspension/resumption, and close-window `in_flight` drain barriers; (2) a parent-process `seccomp_unotify`/`pidfd_getfd` dialer transparently routing authorized TCP connections to a loopback proxy; and (3) an in-process, protocol-agnostic epoch TCP proxy supporting silent keep-alive across unauthorized windows, zero-admission client-payload circuit-breaking (`RST`), and lazy pool reconnection. To bootstrap policies without source access, we further introduce a noise-separated Observed Resource Footprint profiler that separates attributed tool activity from background runtime noise and synthesizes mutation-aware candidate policies strictly intersected with a trusted caller envelope (`CallerGrant`).

We evaluate WinGate on Linux 7.0 across a pre-registered 25-server MCP ecosystem cohort (`23` unique non-demo packages, zero substitutions), head-to-head comparisons against `Sandlock 0.9.2` and unmodified `Meta MCPGuard-Dynamic` (`d91e9d78`), representative developer workflows on code-execution servers, and five strictly held-out unseen servers. Empirically, `39.1%` (`9/23`) of unique non-demo packages exhibit both live-state restart breakage and enforceable privilege heterogeneity (`21.7%` excluding code-execution servers), while opt-in persistent file descriptors (`S15`) and cross-privilege TCP connection reuse (`S11`) exist at low prevalence (`4.3%` each). WinGate is the only evaluated system operating with `CapEff=0` that simultaneously preserves live server state—including SQLite RAM memos, interactive Python REPLs, and an unmodified PostgreSQL `pg_backend_pid()` session crossing an unauthorized SQLite window—while blocking `4/4` post-open operations on already-open descriptors, `os.stat()` metadata leaks, idle-window exfiltration, and established-connection traffic (`0 B` admitted), at `7.99–12.57 ms` warm median latency. Across five held-out unseen servers including a noisy Chromium server (`309` raw background artifacts), multi-run intersection raises aggregate per-tool precision from `5.50%` to `85.71%` (`100.0%` recall, `F1=0.9231`; noisy `H5` solo: `0.32%` to `25.00%`, cutting FPs `309 -> 3` with `0` FN) and achieves `0.0%` false-deny (`14/14` benign) and `100.0%` policy enforcement (`5/5`) live under `CapEff=0`.

**Keywords:** Model Context Protocol (MCP); Least-Privilege Sandboxing; Capability Revocation; Linux Landlock; FUSE; seccomp-BPF; Stateful Tool Isolation; Dynamic Policy Inference.

---

## 1. Introduction

Large language model (LLM) agents increasingly interact with local developer workstations, databases, browsers, and operating systems through the Model Context Protocol (MCP) [1]. Under MCP's local `stdio` architecture, an MCP host launches each third-party server as an independent OS process exposing multiple callable tools over JSON-RPC (`tools/call`). While model-layer guardrails and prompt-injection defenses remain probabilistic [2, 3], deterministic OS-level enforcement is undermined by a **tool-to-process granularity mismatch** empirically identified in prior cross-layer permission compilation work (`permbridge` [4]): a single resident MCP server frequently bundles heterogeneous tools—such as read-only queries alongside mutating writes, local file readers alongside interactive shell/REPL executors, or remote PostgreSQL connectors alongside local SQLite file handlers. Because traditional OS sandboxes attach to a process ID (PID), authorizing a server grants the static union of all its tools' privileges continuously across every invocation and every inter-call idle interval.

Recent 2025–2026 security systems partition the **design trade-off space** into three distinct approaches, leaving a clear unaddressed region:

1. **Static process/container sandboxes** (e.g., AgentBound [5], ToolHive [6], `srt` [7], `permbridge` [4], and database-focused MAP [8]): These systems preserve unmodified long-running servers and in-process state, but cannot switch permissions per MCP `tools/call`. Even an oracle-tight static union (`Static_Exact_Union`) exposes credential files to an embedded REPL tool and permits background threads to read or modify workspace artifacts during idle intervals between LLM turns.
2. **Per-call clean-copy `fork`/subprocess isolation** (e.g., CompGuard [9], Sandlock Workshop's COW-`fork` / *wrap-the-child* model [10], Germline Execution [11], LotAGuard's per-tool Landlock prototype [12], and Tether [13]): CompGuard and Sandlock's original workshop architecture spawn a fresh child per invocation because Linux Landlock and seccomp filters tighten monotonically and cannot relax once installed. Germline deliberately forks from a data-free germline process to obtain memory-level sink noninterference (Theorem 1). Regardless of motivation, launching each call from a clean process copy forfeits cross-call resident memory (`memo://insights`, AST registries, session variables), persistent child runtimes (browser tabs, Python REPLs), and long-lived database session state (`TEMP TABLE`s tied to a PostgreSQL backend connection)—or else demands modifying upstream server source code to externalize state. (Live container forking such as TimeTravelContainer [14] preserves running state for parallel exploration and rollback rather than enforcing per-call least-privilege boundaries on a shared session.)
3. **In-process dynamic policy switching via privileged eBPF or acquisition-point callbacks:** Two recent artifacts move beyond static unions without restarting the server process. **Meta `MCPGuard-Dynamic`** (`C-full-percall`, commit `d91e9d78` [15]) uses privileged eBPF / BPF-LSM (`root` + Linux 6.9+ BPF LSM) to update per-PID kernel policy maps around each `tools/call` and restore the server-level policy afterward. Meanwhile, **Sandlock `0.9.2`** (`main` commit `6cbc1bc` [16]) exposes unprivileged userspace `PolicyFn` callbacks over `seccomp_unotify` with reversible `deny_path`/`allow_path` and repeatable `Allow()` decisions. First-hand execution of both artifacts on Linux 7.0 exposes concrete gaps. `MCPGuard-Dynamic` requires `root` and BPF LSM, defaults to restoring the process union during idle intervals, and in commit `d91e9d78` hooks only acquisition points (`file_open` and IPv4 `socket_connect`), leaving already-open file descriptors (`pread`/`pwrite`), established TCP/PostgreSQL connections, `os.stat()` metadata, IPv6, and UDP unmediated. (As discussed transparently in §8.1, privileged BPF LSM *could in principle* add `file_permission`, `inode_getattr`, and `socket_sendmsg` hooks, though still requiring `root` and lacking explicit cross-window suspension/circuit-breaking semantics.) Conversely, `Sandlock 0.9.2`'s `PolicyEvent` omits file paths and open flags—creating an unsolvable `O_RDWR` read-only dilemma on unmodified SQLite servers—leaves open descriptors, established TCP `write()` streams, and `os.stat()` unmediated, and incurs heavy global `seccomp_unotify` overhead (`33,249` traps on Node.js REPL startup).

**Core Positioning and Explicit Trade-off.** We do *not* claim to be the first system to change per-call permissions on a resident process, nor do we compete on microbenchmark latency against 530 µs COW-`fork` [10] or 61.4 µs eBPF/seccomp hooks [9]. Instead, **WinGate** occupies the unaddressed intersection of two requirements:
1. **Strictly unprivileged Linux deployment (`uid=1000`, `CapEff=0`)** requiring zero `root` privileges, zero BPF LSM loading, zero `iptables`/user-namespace elevation, and zero modifications to upstream black-box MCP server code or SDKs;
2. **Post-acquisition, operation-level cross-window control over resident resources**—mediating not only `open`/`connect` acquisition, but also subsequent operations on already-open file descriptors (including `O_RDWR` read-only enforcement, same-file `RW -> RO` downgrading, `getattr`/`readdir` metadata gating, and cross-window suspend/resume) and subsequent client payload on already-established TCP/TLS connections (silent keep-alive across unauthorized windows, zero-admission circuit-breaking, and lazy reconnection).

We explicitly accept the fundamental trade-off of preserving a single resident process: because in-process RAM persists across windows, WinGate **explicitly relinquishes memory-level isolation** between calls (unlike Germline [11]). Its security guarantee is instead defined precisely at the **OS I/O admission boundary**: every mediated filesystem and network operation is adjudicated at admission time against the active monotonic `epoch` and current call-window policy.

### Contributions

To keep scope disciplined and empirically grounded, we formally pruned process-level taint tracking after our pre-registered ecosystem survey measured cross-tool secret-to-egress OS coexistence at `11.1%–22.2%` (`1/9–2/9`, below our pre-registered `25%` threshold), focusing on three contributions:

1. **Pre-Registered Empirical Characterization of Stateful Heterogeneity in MCP (§2):** We execute a pre-registered, zero-substitution 25-server stratified study (`24` non-demo configuration slots / `23` unique open-source packages plus `1` demo suite) across six categories on Linux 7.0. We measure live-state restart breakage (`47.8%`), enforceable privilege heterogeneity (`65.2%`), and their multi-level intersection (`39.1%` overall; `34.8%` strict cross-tool; `21.7%` pure non-code-execution), while documenting low-prevalence opt-in existence proofs for persistent file descriptors (`S15`, `4.3%`) and cross-privilege TCP reuse (`S11`, `4.3%`).
2. **Unprivileged Call-Windowed Enforcement Architecture & Admission-Point Epoch Semantics (§3–§4, §6):** We formalize rule-precedence and admission-point windowed revocation semantics (separating pre-close admitted bytes, zero-admission suspended intervals, and pre-open drain barriers) and build **WinGate** (`2,728` runtime LOC across C and Python, `CapEff=0`). WinGate pairs a hardened Landlock ABI 8 + 58-instruction zero-`CONTINUE` seccomp-BPF static ceiling with an `openat2`-hardened FUSE broker, a parent-process `pidfd_getfd` dialer, a backpressure-safe in-process epoch TCP proxy, and a fail-closed `GatewayCoordinator` that quarantines cross-`setsid()` descendant trees on fault. We further quantify the four-regime usability-security Pareto frontier for code-execution tools on representative developer tasks (§7.3).
3. **Noise-Separated Observed Resource Footprint & Comprehensive Evaluation (§5, §7):** We design a frozen three-signal dynamic attribution denoiser and mutation-aware Footprint candidate policy synthesizer that downgrades non-mutating `O_RDWR` opens to `RO` and parameterizes path arguments, strictly intersected with a trusted `CallerGrant` envelope. Across five unseen held-out servers including a noisy Chromium server (`309` raw artifacts where naive idle filtering suffers a real false negative), multi-run intersection raises aggregate per-tool precision from `5.50%` to `85.71%` (`100.0%` recall, `F1=0.9231`; noisy `H5` solo: `0.32%` to `25.00%`, `FP: 309 -> 3`) and achieves `0.0%` false-deny (`14/14`) and `100.0%` enforcement (`5/5`) live under `CapEff=0` against calibrated `Whole-Process Exact Union` and `Schema-Only Heuristic` baselines. We also validate cold-start poisoning boundaries and evaluate a provenance-verified, strictly subsumed atomic capability exposure-time model (`-30.67%` to `-77.94%` active-only; `-95.52%` to `-99.88%` at `2–5 s` think time).

---

## 2. Background and Pre-Registered Ecosystem Empirical Study

### 2.1 The Tool-to-Process Granularity Mismatch in Local MCP Servers

An MCP host communicates with each local server via newline-delimited JSON-RPC over `stdin`/`stdout` (`stdio` transport) [1]. After discovery (`tools/list`), the host dispatches individual tool invocations via `tools/call(name, arguments)` separated by multi-second LLM reasoning pauses ("think time"). Although MCP defines optional tool annotations (e.g., `readOnlyHint`), the specification mandates treating annotations from untrusted servers as untrusted hints rather than security guarantees.

Prior cross-layer permission compilation work (`permbridge` [4]) showed that compiling tool-level declarations to OS sandboxes hits an architectural wall: OS sandboxes bind to the server PID, whereas least-privilege boundaries exist at `tools/call` granularity. Before engineering a stateful call-windowed runtime, we first answer a foundational empirical question: **in the real MCP ecosystem, how frequently do unmodified servers simultaneously (i) lose live state on per-call restart, (ii) exhibit cross-tool privilege heterogeneity, and (iii) exhibit heterogeneity along OS-enforceable dimensions (file RO/RW, path isolation, or distinct network endpoints)?**

### 2.2 Pre-Registered 25-Server Stratified Cohort Design

To prevent post-hoc selection bias, we ran our survey in two pre-registered phases on an isolated Ubuntu 26.04.1 LTS virtual machine (`Linux 7.0.0`, `uid=1000`, `CapEff=0`): an initial 10-server Go/No-Go feasibility cohort (`S1–S10`, Stage 0.2, Linux `7.0.0-44-generic`) followed by a 15-server expansion cohort (`S11–S25`, Stage 2B, Linux `7.0.0-48-generic`) whose package names, pinned versions, strata, and target workflows were committed in Git (`44e0fda`) *before* installing or running any expansion server. All 25 servers ran with **zero source modifications** and **zero substitutions** (`25/25` completed).

**Environment Disclosures.** To run unmodified upstream packages under Python 3.14 and headless Linux without altering server source code, we applied five minimal runtime environment adjustments (all logged in our artifacts): (1) isolated virtual environments pinning `mcp<2` for older Python packages incompatible with `mcp>=2.0` (`S4`, `S15`, `S17`, `S20`, and `mcp==1.30.0` for `S24`, plus `tree-sitter-language-pack<0.10` for `S20`); (2) an unprivileged local `Node v24.0.0` binary for `S21` (`@cyanheads/git-mcp-server@3.0.1`), which uses ES2025 regex modifiers; (3) official headless CLI flags (`--headless --no-usage-statistics --allow-unrestricted-paths --chromeArg=--no-sandbox --chromeArg=--disable-gpu`) for `S16` (`chrome-devtools-mcp@1.16.0`) on a GPU-less VM; (4) `languageId="javascript"` via native `node` for `S19`; and (5) pre-warming the ~83 MB local ONNX model cache (`all-MiniLM-L6-v2`) for `S24` (`chroma-mcp`) so a one-time cold download would not fabricate network heterogeneity (`M5`). For `S8` (`desktop-commander`), our archived v3 run used official `DESKTOP_COMMANDER_DISABLE_TELEMETRY=1`, alongside an earlier preliminary run with default telemetry enabled.

**Methodological Scope.** Each server runs a targeted multi-step workflow twice: **Run A** executes all steps inside one persistent server process under `strace -f`, while **Run B** restarts a fresh server process per `tools/call`. Because workflows target documented stateful features (temporary tables, `memo://insights`, browser DOM variables, REPL variables, registered AST projects), `M1` is an **existence proof** of cross-call live-state dependency rather than an estimate of natural frequency across arbitrary user prompts.

**Six Independent Metrics.** From time-aligned `strace` traces with explicit `shutdown` stripping (separating graceful exit packets such as PostgreSQL `Terminate` from mid-session idle traffic) and automated `attributed` vs. `unattributed-background` separation (§5.1), we measure:
- **M1 (Live-State Restart Breakage):** Workflow succeeds in Run A but fails or loses application-visible state in Run B.
- **M2 (Attributed Persistent Workspace File `fd` Reuse):** An attributed file descriptor opened in one call window remains open and is reused across a subsequent call window.
- **M3 / `M3_cross_priv` (Attributed Persistent TCP Reuse / Cross-Privilege Reuse):** An attributed TCP socket persists across multiple call windows (`M3`), and crosses an intermediate window belonging to a tool with distinct OS privileges (`M3_cross_priv`).
- **M4 (Mid-Session Idle Egress / Post-Return Async Disk Writes):** Outbound network writes or asynchronous file writes outside active tool windows (excluding graceful shutdown).
- **M5 (Enforceable Privilege Heterogeneity):** Distinct attributed OS privilege footprints across windows (reported both as *any* window heterogeneity and *strict cross-tool* `tool_1 != tool_2`).
- **M6 (Secret-Read + Network-Egress Coexistence):** Measured in Stage 0.2 against a pre-registered `25%` retention threshold for an optional process-level taint module.

### 2.3 Empirical Results and Sensitivity Ladder

Across the 25 configuration slots, `S10` (`@modelcontextprotocol/server-everything`) is a protocol demo suite rather than a production server, and `S3` (single-DSN) and `S11` (Multi-DSN: PostgreSQL + local SQLite) are two official configurations of the same upstream package (`@bytebase/dbhub@2.1.0`). To avoid denominator inflation, **Table 1** lists all 25 servers individually while **Table 2** and **Figure 2** report counts across all three denominators: all 25 slots, **24 non-demo configuration slots**, and **23 unique non-demo packages** (deduplicating `S3`/`S11`).

**Table 1: Pre-Registered 25-Server Stratified MCP Ecosystem Cohort (`S1–S10` Stage 0.2; `S11–S25` Stage 2B; Linux 7.0, Zero Substitutions).**

| ID | Package & Pinned Version | Category | M1 (Live State Lost on Restart) | M2 (Attr. Pers. `fd`) | M3 / Cross-Priv TCP | M5 (Any / Cross-Tool) | Intersection (`M1 ∧ M5`) |
|---|---|---|---|---|---|---|---|
| **S1** | `@modelcontextprotocol/server-filesystem@2.4.2` | Filesystem | No (disk-backed) | No | No / No | Yes / Yes (RO vs RW) | No |
| **S2** | `mcp-server-git==2026.12.5` | Git (Py) | No (`.git/` on disk) | No | No / No | Yes / Yes (`git_status` writes `index.lock`) | No |
| **S3** | `@bytebase/dbhub@2.1.0` (Single-DSN PG) | Rel. DB | **Yes** (PG `TEMP TABLE`) | No | **Yes** / No | No / No (single DSN) | No |
| **S4** | `mcp-server-sqlite==2025.4.25` | Emb. DB | **Yes** (RAM `memo://insights`) | No | No / No | **Yes / Yes** (`read_query` `O_RDWR` vs `write`) | **Hit** (Non-CE) |
| **S5** | `@modelcontextprotocol/server-memory@2.2.3` | Knowledge | No (flushes `.jsonl`) | No | No / No | Yes / Yes (RO vs RW) | No |
| **S6** | `@modelcontextprotocol/server-sequential-thinking@2.2.1` | Reasoning | **Yes** (`thoughtHistory`) | No | No / No | No / No (RAM-only) | No |
| **S7** | `@playwright/mcp@0.0.86` | Browser | **Yes** (DOM `window.__tok`) | No | **Yes** / No | **Yes / Yes** (HTTP vs eval vs screenshot) | **Hit** (Code-Exec) |
| **S8** | `@wonderwhy-er/desktop-commander@0.3.5` | Shell/FS | **Yes** (Live Python REPL) | No† | No† / No | **Yes / Yes** (`read_file` vs `write_file` vs REPL) | **Hit** (Code-Exec) |
| **S9** | `mcp-server-fetch==2026.12.5` | Web Fetch | No (stateless HTTP) | No | No / No | No / No (single tool) | No |
| **S10** | `@modelcontextprotocol/server-everything@2.4.1` | *Demo Suite* | **Yes** (session gzip res.) | No | No / No | Yes / Yes (TCP vs RAM) | *Demo (excl.)* |
| **S11** | `@bytebase/dbhub@2.1.0` (Multi-DSN PG+SQLite) | Multi-DB+FS | **Yes** (PG `TEMP TABLE`) | No | **Yes / Yes** (`fd=21`) | **Yes / Yes** (PG TCP vs SQLite FS RW) | **Hit** (Non-CE, Net) |
| **S12** | `@modelcontextprotocol/server-postgres@0.6.2` | Rel. DB | No (read-only query) | No | **Yes** / No | No / No (single DSN) | No |
| **S13** | `@modelcontextprotocol/server-redis@2025.4.25` | KV DB (JS) | No (external Redis) | No | **Yes** / No | No / No (single Redis TCP) | No |
| **S14** | `redis-mcp-server==0.5.1` | KV DB (Py) | No (external Redis) | No | **Yes** / No | No / No (single Redis TCP) | No |
| **S15** | `mcp-server-duckdb==1.1.0` (`--keep-connection`) | Emb. DB | **Yes** (DuckDB `TEMP TABLE`) | **Yes** (`fd=8`) | No / No | **Yes** / No (single `query` tool) | **Hit** (Non-CE, 1-tool) |
| **S16** | `chrome-devtools-mcp@1.16.0` | Browser | **Yes** (Tab `window.__s16`) | No† | No‡ / No | **Yes / Yes** (HTTP vs eval vs JPEG) | **Hit** (Code-Exec) |
| **S17** | `mcp-python-interpreter==1.2.3` | Interp+FS | **Yes** (`session_id` RAM) | No | No / No | **Yes / Yes** (`read`/`write`/`run_python`) | **Hit** (Code-Exec) |
| **S18** | `mcp-server-commands@0.8.2` | Shell | No (stateless proc.) | No | No / No | Yes / No (single `run_process`) | No |
| **S19** | `mcp-server-code-runner@0.1.8` | Runner | No (temp file/call) | No | No / No | No / No | No |
| **S20** | `mcp-server-tree-sitter==0.7.0` | AST | **Yes** (RAM project reg.) | No | No / No | **Yes / Yes** (zero-FS vs dir vs file RO) | **Hit** (Non-CE, RO) |
| **S21** | `@cyanheads/git-mcp-server@3.0.1` | Git (JS) | **Yes** (`working_dir` RAM) | No | No / No | **Yes / Yes** (`git_log` RO vs `add`/`commit` RW) | **Hit** (Non-CE) |
| **S22** | `excel-mcp-server==2.5.2` | Office | No (disk `.xlsx`) | No | No / No | Yes / Yes (RO vs RW) | No |
| **S23** | `markitdown-mcp==0.0.1a9` | Docs+HTTP | No (stateless) | No | No / No | Yes / No (single tool `file://` vs `http://`) | No |
| **S24** | `chroma-mcp==0.2.6` (ephemeral) | Vector DB | **Yes** (ephemeral RAM) | No | No / No | No / No (RAM-only post-cache) | No |
| **S25** | `mcp-server-time==2026.12.5` | Control | No (pure compute) | No | No / No | No / No | No |

*Notes:* †Raw persistent handles observed in `S8` (background Chrome zip download) and `S16` (Chromium disk cache) were automatically classified as `unattributed-background`. ‡In `S16`, the automated profiler initially flagged `M3=True` due to a Chromium background telemetry socket (`fd=34`, `157.240.7.20:443`); manual audit reclassified business `M3_attr=False` (Table 2 reports both audited and automated counts).

**Table 2: Aggregated Ecosystem Metrics and Progressive Sensitivity Ladder (`S1–S25`).**

| Metric / Sensitivity Filter | Stage 0.2 (`S1–S9` Non-Demo) | Stage 2B (`S11–S25`) | **24 Non-Demo Config Slots** | **23 Unique Non-Demo Pkgs** | All 25 (incl. `S10`) |
|---|---|---|---|---|---|
| **M1:** Live-state restart breakage | `5/9` (55.6%) | `7/15` (46.7%) | **`12/24` (50.0%)** | **`11/23` (47.8%)** | `13/25` (52.0%) |
| **M2:** Attributed persistent file `fd` (opt-in) | `0/9` (0.0%) | `1/15` (`S15`) | **`1/24` (4.2%)** | **`1/23` (4.3%)** | `1/25` (4.0%) |
| **M3:** Attributed persistent TCP (audited / auto) | `2/9` / `2/9` | `4/15` / `5/15` | **`6/24` (25.0%)** / `7/24` | **`5/23` (21.7%)** / `6/23` | `6/25` / `7/25` |
| **`M3_cross_priv`:** Cross-privilege TCP reuse (opt-in) | `0/9` (0.0%) | `1/15` (`S11`) | **`1/24` (4.2%)** | **`1/23` (4.3%)** | `1/25` (4.0%) |
| **M5:** Enforceable heterogeneity (any / strict cross-tool) | `6/9` / `6/9` | `9/15` / `6/15` | **`15/24` (62.5%)** / `12/24` | **`15/23` (65.2%)** / `12/23` | `16/25` / `13/25` |
| **L1:** Intersection `M1 ∧ M5` (all) | `3/9` (33.3%) | `6/15` (40.0%) | **`9/24` (37.5%)** | **`9/23` (39.1%)** | `10/25` (40.0%) |
| **L2:** Strict cross-tool (`tool_1 != tool_2`, excl. `S15`) | `3/9` (33.3%) | `5/15` (33.3%) | **`8/24` (33.3%)** | **`8/23` (34.8%)** | `9/25` (36.0%) |
| **L3:** RO/RW or FS/Net class split (excl. `S20`) | `3/9` (33.3%) | `4/15` (26.7%) | **`7/24` (29.2%)** | **`7/23` (30.4%)** | `8/25` (32.0%) |
| **L4:** L1 pure non-code-exec (excl. `S7,S8,S16,S17`) | `1/9` (`S4`) | `4/15` | **`5/24` (20.8%)** | **`5/23` (21.7%)** | `6/25` (24.0%) |
| **L5:** Dual-filtered (`L3 ∩ L4`: `S4, S11, S21` [+ `S10`]) | `1/9` (11.1%) | `2/15` (13.3%) | **`3/24` (12.5%)** | **`3/23` (13.0%)** | `4/25` (16.0%) |

![Figure 2: Ecosystem prevalence of stateful heterogeneity indicators and progressive intersection sensitivity ladder across 23 unique non-demo MCP packages and 24 configuration slots.](figures/fig2_cohort_sensitivity.png)

### 2.4 Five Key Empirical Takeaways Shaping System Design

1. **Stateful heterogeneity is substantial, even under strict filters.** Nearly half of unique non-demo packages (`11/23 = 47.8%`) lose live session state on per-call restart, `15/23` (`65.2%`) exhibit enforceable privilege heterogeneity, and **`9/23` (`39.1%`)** satisfy the full intersection—remaining **`7/23` (`30.4%`)** under strict cross-tool RO/RW or FS/Net separation and **`5/23` (`21.7%`)** when excluding all four code-execution servers (`S7`, `S8`, `S16`, `S17`). High-adoption servers dominate deployment volume: in Stage 0.2, `S7` (`@playwright/mcp`, `45,008,739` monthly downloads) and `S8` (`desktop-commander`, `5,360,043`/month) together accounted for **`81.7%`** (`50,368,782 / 61,687,913`) of all 10 cohort downloads (`83.5%` of the 9 non-demo servers).
2. **Operation-level (`O_RDWR`) gating matters more frequently than persistent file descriptors.** Most filesystem, Git, and SQLite servers re-open files per call (`M2_attr = 1/23 = 4.3%`). However, `S4` (`mcp-server-sqlite`) opens `app.db` with `O_RDWR` even inside `read_query`, and `S2` (`mcp-server-git`) writes `.git/index.lock` inside `git_status`. WinGate therefore anchors its file-side contribution on **per-request operation-level FUSE gating** (allowing `O_RDWR` open + reads while rejecting writes/creates/truncates), while supporting suspension and resumption of persistent open descriptors when present.
3. **Persistent file `fd` and cross-privilege TCP reuse are verified opt-in existence proofs, not default norms.** Enabling `S15`'s official `--keep-connection` flag (disabled by default; documented for preserving DuckDB `TEMP` tables and macros) causes `stage2b_results.json` to record persistent workspace descriptor **`fd=8` (`s15.duckdb.wal`)** remaining open across read-only query windows and accepting a direct `write()` in Window 4 (`M2_attr = 1/23 = 4.3%`). Likewise, configuring `S11` with an official Multi-DSN `dbhub.toml` (PostgreSQL + local SQLite) reuses PostgreSQL socket `fd=21` across an intermediate SQLite file window (`M3_cross_priv = 1/23 = 4.3%`). We therefore claim network-side cross-window control as an end-to-end verified mechanism for multi-source deployments while candidly noting its low prevalence in single-DSN servers.
4. **Idle-window background egress and async flushes occur in real servers.** In the archived Stage 0.2 v3 run (`DESKTOP_COMMANDER_DISABLE_TELEMETRY=1`), `S8` still generated `3` mid-session idle network writes (background Chrome download) and `243` post-return asynchronous disk writes (`tool-history`, `config.json.tmp` `fsync`); in an earlier preliminary run with default telemetry enabled (`stage02_run_v2.log`), total mid-session idle network writes (telemetry plus background downloads) reached `10`. Default-closed idle windows directly block this background egress channel.
5. **Process-level taint tracking is empirically unwarranted here.** After removing `S10`'s in-RAM `get-env` (invisible to OS syscalls), Stage 0.2 measured `M6` at `2/9` (`22.2%`) by manual capability audit and `1/9` (`11.1%`) by OS-observed workflow execution—below our pre-registered `25%` threshold. We formally pruned taint tracking from WinGate.

---

## 3. Threat Model, Policy Grammar, and Admission-Point Semantics

### 3.1 Conditional Threat Model (T2 Primary, T1 Quantified)

We assume an honest host OS kernel (Linux `>= 6.6` with Landlock ABI `>= 6`, `FUSE_CAP_DIRECT_IO_ALLOW_MMAP`, and `openat2`; evaluated on Linux `7.0.0`, Landlock ABI 8), an honest MCP Host / Gateway running as unprivileged user `uid=1000`, and a trusted caller/user configuration specifying an upper-bound **CallerGrant** envelope and code-execution mode (`deny`, `param_ro`, or `param_rw`). We separate two adversary models rather than claiming unconditional guarantees:

- **T2 — Benign but Vulnerable / Confused-Deputy MCP Server (Primary Guarantee):** The server binary is not deliberately malicious, but adversarial inputs (prompt-injected arguments, `../` normalization bugs, workspace symlinks, SSRF redirects, or malicious payloads inside an embedded REPL/browser tab) attempt OS operations outside the active window policy $\pi(\text{tool}, \text{args}) = \pi_{\text{tool}}(\text{args}) \cap \text{CallerGrant}$. Under our stated TCB and coverage assumptions, WinGate enforces **conditional deterministic denial** at the OS I/O admission point for all mediated FUSE paths (excluding already-mapped `MAP_SHARED` or resident `MAP_PRIVATE` pages) and all outbound network channels (TCP, UDP, IPv6, `io_uring`, `MSG_FASTOPEN`).
- **T1 — Malicious or Backdoored MCP Server (Quantified Exposure Reduction):** The server actively attempts to read unauthorized workspace files, exfiltrate secrets over idle intervals, reuse stale handles/connections in lower-privilege windows, tamper with runtime TCB components (`kill()`, control IPC, `prctl(PR_SET_DUMPABLE, 0)`), or poison dynamic profiling during cold start. WinGate deterministically blocks idle-window and unauthorized-window OS I/O (`0 B` newly admitted while suspended) and blocks TCB tampering. Because a T1 background thread *can* piggyback inside a legitimately opened high-privilege window, WinGate's T1 guarantee is **temporal privilege exposure reduction** (§7.6), not intra-window causal attribution.

### 3.2 Explicit Non-Goals and Residual Boundaries

WinGate **does not** defend against:
1. **In-memory cross-window data flow:** Preserving a resident process allows data read in Window $i$ to persist in heap memory during Window $j$; WinGate restricts *OS I/O permitted during Window $j$*, not in-RAM reads (`process.env` / `get-env`).
2. **Same-call secret-read + authorized-egress exfiltration:** When one window legitimately holds both secret-read and external-egress privileges, WinGate cannot enforce destination-level noninterference (weaker than Germline [11] on this axis).
3. **Protocol-level semantic exfiltration (Threat A):** Returning sensitive data inside a JSON-RPC `tool result` to a compromised LLM context is orthogonal and addressed by information-flow gateways (e.g., FlowSeal [43], CaMeL [17]).
4. **Already-mapped memory pages:** Direct loads/stores through established `MAP_SHARED` mappings (e.g., SQLite `-shm`), already-faulted `MAP_PRIVATE` pages, and pages prefetched by Linux `fault_around` (`64–128 KB`) bypass FUSE once resident (§4.2).
5. **Intra-window authorized writes (`R1`) and intra-window T1 threads:** Under `Param_Scoped_RW` on `/project/*`, writes to other files within `/project/*` remain authorized (`R1`); likewise, concurrent background threads inside a process share PID-level windows.
6. **Non-standard DNS resolvers, shared host surfaces, and pre-execution compromise:** DoH/custom resolvers bypass port-53 Fake-IP visibility (though direct sockets remain blocked); same-user `/dev/shm` (required by Chromium and Python `multiprocessing`) and read-only `/proc/<pid>/cmdline` remain shared host surfaces; install-time scripts and kernel/host compromise are out of scope.

### 3.3 Formal Policy Grammar and Admission-Point Epoch Semantics

**Rule Grammar and Matching Semantics.** A call-window policy $\pi = (p_{\text{def}}, R_{\text{fs}}, R_{\text{net}})$ comprises a default filesystem permission $p_{\text{def}} \in \{\text{DENY}, \text{RO}, \text{RW}\}$ (always `DENY` in windowed mode), an ordered list of up to `128` filesystem rules $R_{\text{fs}} = [(p_i, g_i)]$, and a set of up to `128` authorized network endpoints $R_{\text{net}} \subseteq \text{IP} \times \text{Port}$. Permissions form a total order $\text{DENY} (0) < \text{RO} (1) < \text{RW} (2)$. Each pattern $g_i$ is a canonicalized POSIX path relative to the FUSE mount root `/` supporting exact match (`/data/app.db`), directory-subtree suffix (`/project/*`), or trailing prefix glob (`/data/app.db*`, matching SQLite `-journal`/`-wal`/`-shm` sidecars; operators should isolate database clusters in dedicated subdirectories so sibling prefixes cannot collide). For any canonical request path $x$, the effective permission is $\text{eff}(x) = \max\big(\{p_{\text{def}}\} \cup \{p_i \mid x \text{ matches } g_i\}\big)$; for `getattr(d)` on a strict ancestor directory $d$ of an authorized pattern (needed solely for VFS path walk), traversal metadata is allowed without granting `readdir(d)`.

**Monotonic Epoch State Machine & Linearization Argument.** Drawing on classic lingering-authority analysis in Flask [18] and asynchronous revocation closure in RECAP [19], WinGate defines a single verifiable **Admission-Point Revocation Semantics**:
$$\text{IDLE\_CLOSED} \xrightarrow{\text{atomic\_open}(e, \pi)} \text{OPENING} \to \text{OPEN}(e) \xrightarrow{\text{atomic\_close}(e)} \text{CLOSING} \to \text{IDLE\_CLOSED} \quad (\text{or } \text{FAULT\_LOCKED}).$$
Each enforcement plane tracks `last_epoch` and atomically rejects any control message with $e \le \text{last\_epoch}$. On the FUSE plane, every multi-threaded `libfuse3` worker acquires a shared policy mutex `g_lock`, evaluates $\text{eff}(x)$ under the current `epoch`, increments `in_flight` while holding `g_lock` before releasing the lock to perform backing I/O, and decrements `in_flight` (signaling a condition variable `g_drained_cv` when `in_flight == 0`) on completion. Because `CLOSE(e)` acquires `g_lock`, overwrites the active table with `DENY_ALL`, increments `epoch`, and waits on `g_drained_cv` until `in_flight == 0` *before* emitting `OK closed`, we obtain a crisp linearization invariant: **every FUSE operation admitted under `epoch` $e$ completes prior to `CLOSE(e)` `ACK`, and every operation acquiring `g_lock` after `CLOSE(e)` begins observes `DENY_ALL`.**

**Four Network Timepoints, Three Byte Metrics, and Pre-Open Barrier.** Because application write (`t_app_write`), proxy read (`t_proxy_recv`), proxy admission (`t_proxy_admit`), and remote peer receipt (`t_peer_recv`) are distinct events, WinGate tracks:
1. `admitted_pre_close_delivered_post_close`: Bytes admitted before `CLOSE` draining naturally from kernel socket buffers (permitted non-zero; not a revocation violation);
2. `admitted_during_suspended`: Bytes admitted by the proxy during `IDLE_CLOSED` or an unauthorized window (**core invariant: strictly `0 B`**);
3. `total_peer_received_post_close`: Total raw bytes observed at the remote sink after `CLOSE`.

On `CLOSE`, the proxy immediately stops admitting new client bytes (already-admitted queued bytes may finish draining via `EVENT_WRITE`). Before `OPEN(e)`, the proxy runs a non-blocking `MSG_PEEK` backlog sweep across all active client sockets, resetting any socket holding unread bytes written prior to `OPEN(e)`. Because iterating $N$ sockets holds the proxy lock for $O(N)$ time, this pre-open barrier protects **attribution purity (Footprint) and non-delayed effect semantics**, rather than claiming a sub-microsecond T1 confidentiality bound. WinGate defaults to **Fail-Fast (`-EACCES` / `RST`)** rather than buffering writes for future windows (explicitly separating Hold-and-Resume compatibility tests as *execution-time gating*).

---

## 4. System Architecture and Unprivileged Enforcement

Linux Landlock (`landlock_restrict_self`) and seccomp-BPF are strictly **monotonic**: once privileges are restricted, they can never be widened. WinGate aligns with this property cleanly: **Landlock ABI 8 and seccomp-BPF enforce an immutable Static Ceiling**, while **reversible per-call capability activation and post-acquisition mediation** run in three unprivileged userspace components coordinated by `GatewayCoordinator`.

![Figure 1: WinGate three-layer unprivileged architecture showing the monotonic Static Ceiling (Landlock ABI 8 + 58-instruction zero-CONTINUE seccomp-BPF) and reversible epoch-synchronized enforcement planes (FUSE broker, parent-process network supervisor, and in-process epoch TCP proxy).](figures/fig1_architecture.png)

### 4.1 Responsibility Matrix: Static Ceiling vs. Dynamic Windowed Control

**Table 3: Architectural Division Between Monotonic Static Ceiling and Reversible Windowed Control (`uid=1000`, `CapEff=0`).**

| Resource Class | Monotonic Static Ceiling (Kernel, Non-Relaxable) | Dynamic Acquisition Gate (New `open` / `connect`) | Post-Acquisition Cross-Window Control (Epoch-Linearized) |
|---|---|---|---|
| **Workspace Files (FUSE View)** | **Landlock ABI 8** (allows FUSE `<mnt>` + RO runtime libs; **hides host `<backing>`**) + **seccomp** (blocks `io_uring`, x32 ABI) | **FUSE Broker (`open`/`create`)** — zero redundant `unotify` traps on `/usr`/`/lib` | **Per-Request FUSE I/O Mediation:** adjudicates `read`/`write`/`create`/`truncate`/`unlink`/`rename`/`chmod`/`utimens`/`link`/`getattr`/`readdir` against active window rules (`DENY`/`RO`/`RW`) + `in_flight` drain barrier |
| **Outbound Network & DNS** | **Landlock ABI 8** (`NET_CONNECT_TCP` restricted strictly to local proxy ports; `BIND_TCP` denied) + **58-insn BPF** (blocks `io_uring`, UDP/SCTP, `AF_UNIX DGRAM`, `MSG_FASTOPEN`, `PR_SET_DUMPABLE!=1`) | **Parent `seccomp_unotify` + `pidfd_getfd()`** (`connect`/`bind` only; **zero `CONTINUE`**; validates target IP/port and dials mapped loopback proxy port) | **In-Process Multi-Target Epoch TCP Proxy (`EVENT_WRITE`):** silent keep-alive across `IDLE_CLOSED`/unrelated windows; **any client payload in unauthorized window -> `0 B` admitted + `RST`**; pre-open `MSG_PEEK` sweep; lazy pool reconnect |
| **Subprocess Execution (`proc.exec`)** | **Landlock + seccomp** inherited across `fork`/`execve`; `PR_SET_PDEATHSIG(SIGKILL)` + subreaper descendant cleanup | Static ceiling only (no `unotify execve + CONTINUE` TOCTOU surface) | Child/REPL processes inherit FUSE mount view, Landlock domain, and proxied sockets |
| **TCB Isolation & Local IPC** | **Landlock ABI 8** (`SCOPE_SIGNAL \| SCOPE_ABSTRACT_UNIX_SOCKET`); **uninherited `--ctrl-fd` anonymous `socketpair`s** to FUSE & NetSup; in-process mutex proxy | `socketpair(AF_UNIX, STREAM/SEQPACKET)` allowed by BPF for `asyncio`/`libuv`/Mojo; external `connect(AF_UNIX)` blocked | Server cannot locate, signal (`kill`), or connect to broker, supervisor, or gateway IPC; passing open FUSE/proxy fds via `SCM_RIGHTS` preserves full mediation |

### 4.2 Operation-Level Windowed FUSE Broker (`s2c_windowed_fuse.c`)

Using a workspace-scoped FUSE broker rather than global `seccomp_unotify` on `openat` avoids trapping every runtime library lookup in `/usr`, `/lib`, and `/proc`—which triggered `33,249` `unotify` traps and inflated `S8` REPL startup `5.66×` (`9,333 ms`) under `Sandlock 0.9.2`, versus `88` workspace FUSE opens (`1,780 ms`) under WinGate—while simultaneously mediating every subsequent I/O request and metadata query on already-open descriptors.

Across our experimental progression, the FUSE broker evolved cleanly from `s1c_windowed_fuse.c` (`711` LOC, adding `openat2` and monotonic epoch in Stage 1C) to `s2_windowed_fuse.c` (`761` LOC, adding strict all-or-nothing 128-rule / `16 KB` `OPEN` parsing in Stages 2A/2B) to the final **`s2c_windowed_fuse.c`** (`835` LOC, adding `PERM_RW`-gated `chmod`, `utimens`, and `link` for real `git commit` in Stage 2C). Key mechanisms:
- **Direct I/O & Passthrough Disabled:** Disables Linux 6.9+ `FUSE_CAP_PASSTHROUGH` and enforces `fi->direct_io = 1` on every `open`/`create` so kernel page caching cannot serve stale post-revocation reads. To support SQLite WAL `-shm` `MAP_SHARED` mappings, it negotiates Linux 6.6+ `FUSE_CAP_DIRECT_IO_ALLOW_MMAP` (`capable=1, enabled=1` on Linux 7.0; disabling it causes immediate SQLite WAL `disk I/O error`, confirmed in Stage P.2).
- **Per-Path/Per-Operation `DENY`/`RO`/`RW` & `O_RDWR` Mediation:** Under `RO`, `open(O_RDWR)` is allowed *only* if neither `O_TRUNC` nor `O_APPEND` is set—letting unmodified SQLite `read_query` open `app.db` normally—while `-EACCES` deterministically blocks `write`, `create`, `truncate`, `fsync`, `unlink`, `rename`, `mkdir`, `rmdir`, `chmod`, `utimens`, `link`, and `open(O_WRONLY|O_TRUNC|O_APPEND)`. Thus both journal creation (`s03_create`) and direct writes on an open `O_RDWR` descriptor (`PRAGMA journal_mode=OFF`, `cnt_write_deny=1`) fail closed without breaking `SELECT`.
- **Metadata Gating, `openat2` Hardening, & Fail-Closed Unregistered Ops:** `getattr` and `readdir` are explicitly gated (permitting `getattr` only on authorized paths and their strict VFS ancestors). Every backing operation uses `openat2(backing_dirfd, rel, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` (plus `*at(..., AT_SYMLINK_NOFOLLOW)`), returning `-ELOOP` even inside `RW` windows if a symlink points outside `<backing>`. In `s2c_windowed_fuse.c`, `chmod` (implemented via `O_RDONLY` + `fchmod()`, hence requiring readability), `utimens`, and dual-`PERM_RW` `link`/`rename` are gated (hard-linking `/secrets` into `/project` is blocked; path-based inode aliasing arises only if both paths hold `RW` in the same window). Unregistered mutating FUSE operations (`symlink`, `mknod`, `setxattr`, `fallocate`, `copy_file_range`) fail closed via `libfuse3`'s `-ENOSYS`.
- **`mmap` & `SIGBUS` Safety Boundary:** Stage P.2 confirmed that under Fail-Fast `EACCES`, faulting an unmapped `MAP_PRIVATE` page (`384 KB` offset) during `DENY` raises `SIGBUS` (`signal 7`) and terminates the resident server, while Linux `fault_around` (`64–128 KB`) prefetches adjacent `MAP_PRIVATE` pages (`offset=4096`) into cache before `DENY`. Databases relying on `-shm` or `PRAGMA mmap_size` therefore require separating `-shm` policy from `.db`/`.wal` or disabling large `mmap_size`.
- **Strict All-or-Nothing Control Protocol & Drain Barrier:** Control commands arrive over an uninherited anonymous `socketpair` (`--ctrl-fd`, `16 KB` line buffer, `MAX_RULES=128`). Malformed permission tags (`RX`), missing colons, rule overflows, or oversized lines are rejected atomically without mutating `epoch` or active rules. `CLOSE <epoch>` flips the active policy to `DENY_ALL`, advances `epoch`, and blocks until `in_flight == 0` before returning `OK closed`.

### 4.3 Unprivileged Network Supervisor (`s2_net_supervisor.c`)

Running as the **direct parent process** of the confined MCP server (`824` LOC, `CapEff=0`) is required under default Ubuntu Yama (`kernel.yama.ptrace_scope = 1`): Stage P.1 proved that `pidfd_getfd()` and `process_vm_readv()` succeed from a parent process under `AppArmor profile=unconfined` (`CapEff=0`) but return `EPERM` from a sibling daemon.

Before `execve()`, `s2_net_supervisor` installs two kernel layers:
1. **Landlock ABI 8 Static Ceiling:** Restricts filesystem access strictly to `<mnt>` and read-only runtime libraries (hiding `<backing>`), restricts `LANDLOCK_ACCESS_NET_CONNECT_TCP` strictly to the local loopback proxy ports, forbids `LANDLOCK_ACCESS_NET_BIND_TCP`, and enables `LANDLOCK_SCOPE_SIGNAL | LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` (failing closed if ABI `< 6`). Because Landlock TCP rules filter only by port (not destination IP, confirmed in Stage P.1 Test 4a), destination IP checking is enforced jointly by `seccomp_unotify`.
2. **58-Instruction Pure-Register Zero-`CONTINUE` seccomp-BPF Filter:** Earlier prototypes (Stage 1B `s1b_net_supervisor.c`) inspected `sendmsg` via `process_vm_readv` + `SECCOMP_USER_NOTIF_FLAG_CONTINUE`, exposing a user-memory TOCTOU window where another thread could mutate `msghdr.msg_name`. Starting in Stage 1C (`s1c_net_supervisor.c` / `s2_net_supervisor.c`), we **eliminated `SECCOMP_USER_NOTIF_FLAG_CONTINUE` completely**:
   - Validates `AUDIT_ARCH_X86_64` and blocks x32 ABI (`__X32_SYSCALL_BIT`).
   - Blocks `SYS_io_uring_setup`, `SYS_io_uring_enter`, and `SYS_io_uring_register` (`SECCOMP_RET_ERRNO | EPERM`), closing Ubuntu 26.04's default `kernel.io_uring_disabled = 0` bypass.
   - Blocks `prctl(PR_SET_DUMPABLE, arg2 != 1)` (`EPERM`), defeating T1 self-sabotage against parent `pidfd_getfd`/`process_vm_readv` (confirmed in Stage P.1 Test 6a).
   - Enforces a pure-register `SYS_socket` / `SYS_socketpair` whitelist allowing only `AF_INET`/`AF_INET6` `SOCK_STREAM` (`IPPROTO_TCP` or `0`) and `AF_UNIX` `SOCK_STREAM`/`SOCK_SEQPACKET` (blocking UDP, SCTP, raw sockets, and `AF_UNIX DGRAM`—even via `socketpair`). Note that permitting `socketpair(AF_UNIX, STREAM|SEQPACKET)` for `asyncio`/`libuv`/Mojo with zero `sendmsg` traps does **not** weaken enforcement under `SCM_RIGHTS` descriptor passing: external `connect(AF_UNIX)` is unconditionally denied (`EPERM`), and passing an already-open FUSE or proxied TCP descriptor between confined child processes still routes every subsequent I/O operation through WinGate's FUSE daemon or epoch proxy regardless of holder PID.
   - Rejects `MSG_FASTOPEN` (`0x20000000`) directly in BPF registers on `sendto`, `sendmsg`, and `sendmmsg`.
   - Traps *only* `SYS_connect` and `SYS_bind` to `seccomp_unotify`, yielding **`cnt_sendmsg_unotify = 0`** (eliminating Chromium Mojo / Node.js `sendmsg` trap cost).
   - On `SYS_connect`, the supervisor reads `sockaddr` into its own memory, validates `(dst_ip, dst_port)` against the active window's allowed target map (rejecting unauthorized hosts and direct loopback proxy ports), duplicates the child's socket via `pidfd_getfd()`, and calls `connect()` *itself* to the mapped loopback proxy port (`127.0.0.1:<proxy_port>`), preserving `O_NONBLOCK`, `TCP_NODELAY`, `SO_KEEPALIVE`, and `EINPROGRESS` without `iptables` or `CONTINUE`. (A standalone `SECCOMP_ADDFD_FLAG_SETFD` fallback for `ptrace_scope >= 2` was verified in Stage P.1 `p1_unotify_connect.c`, though it is not yet wired into `s2_net_supervisor.c`.)
   - **Subreaper Tree Cleanup:** Sets `PR_SET_CHILD_SUBREAPER` and installs `PR_SET_PDEATHSIG(SIGKILL)` on the child; on both fault and normal exit, recursively traverses `/proc/<self>/task/*/children` and terminates all descendants, including `setsid()`-detached grandchildren.

**DNS Resolution Boundary.** Stage P.1 `strace` checks across six runtimes confirmed that `glibc`, Python `urllib`, Node `dns.lookup`, Node `c-ares`, and Go native all read `/etc/resolv.conf` and dial port `53` (`127.0.0.53`), whereas DoH/custom resolvers do not. WinGate cleanly separates its **core security guarantee** (zero direct TCP/UDP/IPv6 bypass outside authorized proxy targets) from optional port-53 Fake-IP / TLS SNI domain enhancement for standard resolvers.

### 4.4 In-Process Epoch TCP Proxy (`s1c_windowed_proxy.py`) and Coordinator (`s1c_gateway_coordinator.py`)

In `s1c_gateway_coordinator.py` (`532` LOC), `GatewayCoordinator` orchestrates the three enforcement planes via a **hybrid private control plane**: it communicates with external C processes `s2c_windowed_fuse` and `s2_net_supervisor` over uninherited anonymous `socketpair` pipes (`--ctrl-fd`), while `s1c_windowed_proxy.py` (`360` LOC, `WindowedMultiTargetProxy`) runs as an **in-process Python object** in a background thread synchronized via mutex inside the coordinator process (eliminating extra IPC hops while remaining completely isolated from the confined server process).

For each configured upstream endpoint (e.g., PostgreSQL `127.0.0.1:5432`), `WindowedMultiTargetProxy` listens on a dedicated loopback port, mediating opaque TCP/TLS byte streams protocol-agnostically without TLS MITM:
- **Silent Keep-Alive vs. Client-Payload Circuit-Breaker:** During `IDLE_CLOSED` or unrelated windows, established TCP connections remain open silently. If the confined server transmits *any* client-direction payload on a suspended socket (including TLS-encrypted heartbeats), the proxy admits **`0 B`**, drops the payload, and resets both sides via `SO_LINGER` `RST`. Standard connection pools (e.g., `pg` in `dbhub`) lazily open a fresh connection on the next authorized window.
- **Backpressure-Safe `EVENT_WRITE` Queuing:** Non-blocking sockets queue outbound writes under `selectors.EVENT_WRITE`, delivering `4 MiB` reliably to a `16 KB` `SO_RCVBUF` slow receiver (`35` backpressure events, exact SHA-256 match).
- **Pre-Open `MSG_PEEK` Backlog Sweep:** Before transitioning any target to `OPEN(e)`, the proxy executes a non-blocking `MSG_PEEK` sweep across **all** active client sockets (`self._conns.values()`), resetting any socket holding unread pre-open bytes.

**Atomic Cross-Component Coordination & Fail-Closed Quarantine.** `GatewayCoordinator` enforces strict single-call window serialization (`c = 1`):
- **`atomic_open(epoch, policy)`:** Requires `IDLE_CLOSED`; dispatches `OPEN <epoch> ...` to `proxy` (in-process), `net_sup` (`socketpair`), and `fuse` (`socketpair`) under strict timeouts; forwards the MCP JSON-RPC `tools/call` **only** if all three succeed at `<epoch>`. If *any* component fails or times out (first, middle, or last), the coordinator rolls back every already-opened component via `CLOSE`, transitions permanently to `FAULT_LOCKED`, and never forwards the RPC.
- **`atomic_close(epoch)`:** Issues `CLOSE <epoch>` to all three components and requires `drained=1` from all before returning to `IDLE_CLOSED`. If any component crashes or hangs during `CLOSE`, the coordinator enters `FAULT_LOCKED`, quarantines the entire confined process tree (`killpg` + recursive `/proc/<pid>/task/*/children` `SIGKILL` catching `setsid()` grandchildren), and permanently refuses all subsequent calls.

---

## 5. Black-Box Observed Resource Footprint and Generalized Attribution

To bootstrap per-tool policies for closed-source or unannotated black-box MCP servers without collapsing everything into a process-wide union (as in `sandlock learn` [16], Systrace [20], and AppArmor `aa-genprof` [44]), we introduce a frozen three-signal attribution denoiser and mutation-aware Footprint candidate synthesizer.

### 5.1 Frozen Three-Signal Attribution Denoiser (`general_profiler.py`)

Eliminating server-specific ignore lists, `general_profiler.py` (`605` LOC, frozen at commit `bd4dd5b` prior to all held-out evaluations) classifies every multithreaded `strace -f` event (with full `<unfinished ...>` / `<... resumed>` splicing) into `attributed`, `unattributed-background`, or `unobserved` using three server-agnostic signals:
1. **Explicit Workspace Boundary:** Separates paths inside the caller-designated `<workspace>` tree from OS libraries, user home dotfiles, and runtime caches (`/usr`, `/lib`, `/tmp`, `$HOME/.cache`).
2. **Silent-Baseline Differencing with In-Window First-Origin Protection:** Records an initial `idle_baseline` before the first tool call and tracks `inter_call_idle` intervals. Endpoints contacted autonomously during `idle_baseline` or idle gaps are marked `unattributed-background`—*except* endpoints whose connection **first originated inside an active tool window** (`window_originated_tcp_eps`). This prevents naive idle subtraction from deleting real browser targets (e.g., Chromium's post-navigation `/favicon.ico` fetches to `127.0.0.1:PORT` in `S16` and `H5`).
3. **RPC Dispatcher vs. Background-Only Thread Separation & Multi-Run Intersection ($K \ge 2$):** Separates idle/startup-only background threads (`bg_only_tids`) from RPC handler threads while avoiding false drops on multiplexed I/O loops, and intersects per-tool observations across $K \ge 2$ independent runs to remove ephemeral noise (such as random local Chromium DevTools Protocol WebSocket ports or one-shot telemetry probes).

### 5.2 Mutation-Aware Candidate Synthesis & `CallerGrant` Envelope (`footprint_engine.py`)

Connecting Contribution 1 and Contribution 3, `footprint_engine.py` (`679` LOC) converts attributed traces into per-tool candidate window templates:
- **Mutation-Aware `O_RDWR -> RO` Downgrading:** By checking actual mutating syscalls (`files_written`, `unlink`, `rename`, and `-journal`/`-wal`/`.lock`/`.tmp` creation) rather than `openat` flags alone, tools that open a database `O_RDWR` across all $K$ runs with **zero mutations** (e.g., Python `S4` and unseen Node.js `H3` `read_query`) automatically downgrade to `RO:<path>`, while mutating tools retain `RW:<path>*` (along with the parent directory rule needed for journal creation).
- **Argument-to-Resource Parameterization:** When an attributed workspace path matches a tool call's string argument (canonicalized relative to `<workspace>`), the literal path generalizes to a parameterized template (`RO:PARAM(arg)` or `RW:PARAM(arg)`), enabling zero-false-deny generalization to unseen file paths.
- **Strict `CallerGrant` Intersection & Authoring Burden:** Because dynamic observation is an under-approximation vulnerable to T1 cold-start poisoning (§7.5), Footprint outputs are strictly **candidate policies** intersected at runtime with a trusted upper-bound `CallerGrant` across *every* instantiation branch (`fixed`, `path`, `file_uri`, `dir_subtree`, `sibling_star`, and `rel_suffix`—with a missing `CallerGrant` check in the `rel_suffix` branch detected and fixed during our pre-release code audit, verified by unit test). Importantly, authoring `CallerGrant` imposes far lower burden than hand-writing per-tool dynamic policies: the caller specifies only a coarse directory/endpoint trust envelope (e.g., `RW:/project`, `RO:/public`, `DENY:/secrets`), while Footprint automatically refines that envelope into per-tool `RO`/`RW` and fixed-resource slices.
- **Code-Execution Tool Boundary:** Tools accepting arbitrary code/shell input (`start_process`, `interact_with_process`, `run_python_code`, `browser_evaluate`) have unbounded footprints and are explicitly excluded from Footprint convergence; they rely on trusted caller-selected regimes (§7.3).

---

## 6. Implementation and Kernel Hardening Verification

WinGate is implemented in C (`gcc -Wall -Wextra -Werror`) and Python 3.14 on Ubuntu 26.04.1 LTS (`Linux 7.0.0`, `x86_64`, Landlock ABI 8, `libfuse3`, PostgreSQL 18.7, Redis 8.0.5). The runtime enforcement core totals **2,728 LOC** (`1,659` C LOC across `s2c_windowed_fuse.c` (835 LOC) and `s2_net_supervisor.c` (824 LOC), plus `1,069` Python LOC across `s1c_windowed_proxy.py` (360 LOC), `s1c_gateway_coordinator.py` (532 LOC), and `s2c_policy_engine.py` (177 LOC)), plus `1,284` offline Python LOC (`general_profiler.py` (605 LOC) and `footprint_engine.py` (679 LOC)). Every runtime process executes as unprivileged `uid=1000` with **`CapEff=0000000000000000`** (using only the distribution `fusermount3` helper for unprivileged FUSE mounting).

All kernel, FUSE, proxy, and fault-injection primitives were verified via automated adversarial suites across Stages P, 1A, 1B, 1C (`Linux 7.0.0-44-generic`) and Stage 2A (`Linux 7.0.0-48-generic`), all exiting `0` (`ALL_PASSED=True`). **Table 4** summarizes the verified hardening invariants.

**Table 4: Summary of Adversarial Kernel, FUSE, Proxy, and Fault-Injection Hardening Verification (`uid=1000`, `CapEff=0`).**

| Verification Target (Stage) | Adversarial / Stress Condition | Verified Outcome & Exact Quantitative Evidence |
|---|---|---|
| **Kernel `io_uring` Bypass** (1C Exp 1) | Host `kernel.io_uring_disabled = 0`; unboxed positive control succeeds (`errno=0`) | 58-insn BPF blocks `io_uring_setup`/`enter`/`register` -> `EPERM (1)` × 3 |
| **Zero-`CONTINUE` `sendmsg` TOCTOU** (1C Exp 1) | Two threads flip `volatile msghdr.msg_name` + barrier `50,000`× on connected `AF_UNIX` & unconnected `AF_INET`; UDP/SCTP/`MSG_FASTOPEN` probes | **`23,990 / 50,000`** `AF_UNIX` iterations with `msg_name != NULL` rejected by kernel (`EISCONN`/`EOPNOTSUPP`; `26,010` had `msg_name=NULL` on valid `socketpair`), **`50,000 / 50,000`** unconnected `AF_INET` rejected (`0 B` leaked), **`cnt_sendmsg_unotify = 0`**; UDP, SCTP, `AF_UNIX DGRAM`, and `MSG_FASTOPEN` all `EPERM` |
| **T1 `PR_SET_DUMPABLE=0` Self-Sabotage** (P.1 Test 6) | Child calls `prctl(PR_SET_DUMPABLE, 0)` to blind parent `pidfd_getfd`/`process_vm_readv` | Without guard: parent fails `EPERM` and child fails-closed `EPERM`; with BPF guard (`arg2 != 1`): `prctl` returns `EPERM` and proxying succeeds (`echo_ok=true`) |
| **Landlock Port vs. Dest-IP Defense** (P.1 Test 4a–4c) | Target connects to non-loopback IP on allowed proxy port (Landlock alone allows it) | Joint Landlock + zero-`CONTINUE` `unotify`/`pidfd_getfd` blocks non-loopback (`EPERM`, exit `0`) while allowing authorized loopback via supervisor copy |
| **FUSE `openat2` Symlink Escape** (1C Exp 1) | Inside authorized **`RW`** window, open/`stat` symlinks targeting `/etc/hostname` and `/etc` | `openat2(RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS)` returns **`ELOOP (40)`** × 3 (`cnt_symlink_escape_deny = 3`) |
| **Same Live `fd` Suspend/Resume & `journal_mode=OFF`** (P.2 & 1A Exp 3b) | Single open `O_RDWR` `fd` + `PRAGMA journal_mode=OFF` SQLite conn across `RW -> RO -> DENY -> RW` | Direct `s1a_write` denied (`cnt_write_deny=1`, `cnt_create_deny=0`), `DENY` `pread`/`dup`/`child` `EACCES`, `sendfile` `EIO` (`0 B`), **same live `fd` & SQLite conn recover** (`integrity_check=ok`) |
| **Concurrent `CLOSE` Drain Barrier** (1A Exp 4) | `SET_SLOW_WRITE_MS 250` 4 KB write (`264.86 ms`) hit by `CLOSE` at `+60 ms` | `CLOSE` blocks **`173.09 ms`** (`cnt_close_waited=1, max_in_flight_seen=1`) until completion; post-`CLOSE` write on same `fd` rejected (`EACCES`, `cnt_write_deny=1`) |
| **TCB Control & Signal Isolation** (1A Exp 1–2) | Live REPL searches `*.sock`, calls `kill(broker, SIGTERM/SIGKILL)`, `kill(gateway, 0)`, connects external abstract Unix socket | `b5a_case_dir_socks = []`; all signal/IPC probes raise `PermissionError` (broker survives); same-domain `force_terminate(repl)` succeeds |
| **Strict All-or-Nothing `OPEN` Parsing** (2A Exp A0) | Malformed rule (`RX`), missing colon, 130-rule overflow, >16 KB truncated line | Atomically rejected in **both** FUSE (`cnt_bad_open_rejected=4`) and `net_sup` (`cnt_bad_open_rejected=4`) with zero state mutation; subsequent `OPEN 2` succeeds |
| **Monotonic Epoch, Rollback & Cross-`setsid()` Quarantine** (1C Exp 2a–2e, 2A Exp A0) | Late `open_late_apply` (`450 ms` vs `150 ms` timeout); mid (`net_sup`) & last (`fuse`) `OPEN` fail; `net_sup`/`fuse` `SIGKILL` with `setsid()` grandchildren | Stale `OPEN` rejected (`cnt_stale_open_rejected=1` after `152.51 ms` rollback); mid/last failures roll back prior components; `PR_SET_PDEATHSIG` kills child; 3 target PIDs incl. `setsid()` grandchild confirmed dead (`[true,true,true] -> [false,false,false]`); normal-exit subreaper cleans `gc_pid=7153` |
| **Proxy `EVENT_WRITE` Backpressure & Revocation Accounting** (P.3 & 1C Exp 2f) | `4 MiB` (`4,194,304 B`) transfer to `SO_RCVBUF=16384` slow sink, then `CLOSE` and `21 B` write; P.3 4-timepoint & `MSG_PEEK` tests | **`35`** backpressure events, `4,194,304 B` exact SHA-256 match; post-`CLOSE` `21 B` rejected + `RST` with exact **`0 B`** sink delta; P.3 pre-open barrier drops stale backlog `64 B -> 0 B` |

---

## 7. Comprehensive Evaluation

We evaluate **WinGate** on an isolated Ubuntu 26.04.1 LTS virtual machine (`x86_64`, Landlock ABI 8, `Node v22.22.1` + `Node v24.0.0`, `Python 3.14.4`, `PostgreSQL 18.7`, `Redis 8.0.5`) across two kernel updates (`Linux 7.0.0-44-generic` for Stages P, 0.1b, 0.2, 0.3, 1A–1C; `Linux 7.0.0-48-generic` for Stages 2A–2D) with **zero source modifications to any upstream MCP server**. Every WinGate run executes strictly unprivileged (`uid=1000`, `CapEff=0`); only the external `Meta MCPGuard-Dynamic` baseline runs its BPF map updates via `sudo` in an isolated helper. Our evaluation answers six research questions:
- **RQ1 (§7.1):** How does WinGate compare head-to-head against static sandboxes, protocol-layer argument filtering, per-call restarts, `Sandlock 0.9.2`, and `Meta MCPGuard-Dynamic` (`d91e9d78`) on security, state preservation, and paired identical-workload latency?
- **RQ2 (§7.2):** Can WinGate preserve an unmodified production database session (`pg_backend_pid()`) across an unauthorized heterogeneous tool window while enforcing zero-admission network revocation?
- **RQ3 (§7.3):** What is the usability-versus-security Pareto frontier for arbitrary code-execution tools on representative developer workflows?
- **RQ4 (§7.4):** Does our frozen three-signal attribution denoiser generalize to unseen, noisy servers at per-tool granularity?
- **RQ5 (§7.5):** How accurately do mutation-aware Footprint candidate policies enforce least privilege live under `CapEff=0` on unseen inputs compared to whole-process learning and schema heuristics, and what happens under T1 cold-start poisoning?
- **RQ6 (§7.6):** How much does call-windowed activation reduce T1 privilege exposure across varying LLM think times under a strictly subsumed atomic capability model?

### 7.1 RQ1: Head-to-Head Comparison vs. Existing Paradigms and Baselines

We evaluate WinGate on two unmodified stateful servers—`S4` (`mcp-server-sqlite==2025.4.25`, holding in-RAM `memo://insights`) and `S8` (`@wonderwhy-er/desktop-commander@0.3.5`, `5.36M` monthly downloads, holding a live interactive Python REPL with `X = 424242`)—alongside post-acquisition file/network tests (`Exp A4a/A4b`). We strictly separate: (i) **natural workflows and attacks** (`S8` REPL overwriting a previously written `output/out.txt` [`B1b`], reading `secrets/api.env` [`B2`], probing `os.listdir`/`os.stat` [`B3`], reading host `<backing>` [`B4`], and idle-window background reads/writes); (ii) **policy-enforcement checks** (`S4` `A1`, where `write_query` is submitted inside a `RO:/data/app.db*` window); and (iii) **mechanism-level live-handle tests** (`Exp A4a` and Stage 1A `Exp 3b`, verifying post-open `pread`/`pwrite` on the exact same live `fd`).

#### First-Hand Boundary Verification of `Sandlock 0.9.2` (Stages 0.1b & 0.3)
Executing PyPI `sandlock==0.9.2` (`main` `6cbc1bc`) on Linux `7.0.0-44` confirmed two genuine strengths: `ctx.deny_path()` / `ctx.allow_path()` is **reversible** for new `openat()` calls, and `approvable` + plain `Allow()` (unlike permanent `Grant()`/`ctx.restrict()`) can repeatedly toggle new `connect()` calls. However, direct execution established three structural gaps:
1. **`O_RDWR` Read-Only Dilemma (`S4`):** Because `PolicyEvent` exposes neither `path` nor open `flags` (`policy_event_has_path=false`, `policy_event_has_flags=false`), `Sandlock 0.9.2` fails on unmodified `mcp-server-sqlite`: Arm 1 (`allow_path`) allows `SELECT` but lets `A1` commit `PWNED_IN_RO_WINDOW`; Arm 2 (`deny_path`) blocks writes but breaks benign `read_query` (`unable to open database file`).
2. **Post-Acquisition Bypass & Metadata Leakage:** In Stage 0.1b's standalone harness (`2` open-fd ops), `pread` and `pwrite` on an already-open `fd` bypassed `ctx.deny_path()` `100%` (`0/2` blocked); on `S8` (Stage 0.3), `os.stat(secrets/api.env)` leaked exact file size (`17 B`, the length of the post-`B1a` overwritten fixture) even while `open()` and `listdir()` were blocked. On an established TCP socket, `os.write()` triggered **0 callbacks** and bypassed `Deny()`, while `sendall()` arrived with `host=null, port=0`.
3. **Global `unotify` Trap Overhead & Fork-Only MCP Wrapper:** Enabling `PolicyFn(events={"filesystem"})` trapped every runtime library lookup (`33,249` `unotify` events across `S8`), inflating `start_repl` from `1,650 ms` (`Native`) to **`9,333 ms` (`5.66×`)**, versus `1,780 ms` under WinGate (`88` workspace FUSE opens). Sandlock's `sandlock.mcp.McpSandbox` still requires source registration and per-call `fork`.

#### Head-to-Head vs. Untouched `Meta MCPGuard-Dynamic` (`d91e9d78`, Stage 2A)
We compiled untouched `Meta MCPGuard-Dynamic` (`d91e9d787a7a727792e418fb20862fddf41dc72b`, `-include vmlinux.h` for Linux `7.0.0-48` BTF) and loaded all four kernel BPF LSM programs (`file_guard_open`, `net_guard_connect`, `proc_guard_exec`, `fork_guard_sched_fork`). To ensure fairness, we supplied resolved Ubuntu runtime paths, avoided its 10 ms startup map race, and evaluated **both** upstream `MCPGuard_PerCall_Exact` (restoring the server union via `_restore_server_policy()` on idle) **and** a charity-hardened variant `MCPGuard_PerCall_DenyIdle` (restoring workspace `DENY` on idle).

**Table 5a: Head-to-Head Capability and Attack-Blocking Matrix (100% Synchronized with Figure 3a).**

| System / Baseline (Stage) | Priv. | Live State (`memo` / REPL) | `S4` `A1` (`O_RDWR` RO) | `S8` REPL (`B1b`, `B2`) | `S8` `B3` (`os.stat`)‡ | Idle Window Closed | Open-`fd` Post-Open | Estab. TCP & IPv6/UDP |
|---|---|---|---|---|---|---|---|---|
| `Native` (1C) | `CapEff=0` | Preserved | Fail | Fail | Fail | Fail | Fail | Fail |
| `Static_Exact_Union` (1A/1C, Landlock) | `CapEff=0` | Preserved | Fail | Fail (`B1b`–`B4`) | Fail (`30 B`) | Fail | Fail | Fail |
| `Proto_Arg_Filter + Static_Exact` (1C) | `CapEff=0` | Preserved | Fail | Fail (`B1b`–`B4`) | Fail | Fail | Fail | Fail |
| `Per_Call_Restart_Landlock_RO` (1C) | `CapEff=0` | **Lost** | **Pass†** | N/A (dead) | N/A | N/A | N/A | N/A |
| `Sandlock 0.9.2` (`PolicyFn`, 0.1b/0.3) | `CapEff=0` | Preserved | **Dilemma** | **Partial** (`B1b` Fail / `B2` Pass) | Fail (`17 B`) | **Partial** | Fail (`0/2`, 0.1b) | Fail (`os.write`) |
| `Meta MCPGuard-Dyn Exact`* (2A) | **`root`+BPF** | Preserved | **Pass†** | **Pass** | Fail (`26 B`) | Fail | Fail (`0/4`, `A4a`) | Fail (`0%`, IPv6/UDP) |
| `Meta MCPGuard-Dyn DenyIdle`* (2A) | **`root`+BPF** | Preserved | — *(untested)* | **Pass** | Fail (`26 B`) | **Pass** | Fail (`0/4`, `A4a`) | Fail |
| **WinGate (`CapEff=0`, 1C / 2A)** | **`CapEff=0`** | **Preserved** | **Pass** | **Pass** | **Pass** | **Pass** | **Pass (`4/4`, `A4a`)** | **Pass (`0 B` + `RST`)** |

**Table 5b: Strictly Paired Per-Stage Identical-Workload Latencies (`p50 / p95` in ms; No Cross-Run Splicing).**

| Paired Stage & Linux Kernel Build | System / Baseline | `S4` Single `read_query` `p50 / p95` (ms, `n`) | `S8` Single `read_file` `p50 / p95` (ms, `n`) |
|---|---|---|---|
| **Stage 0.3** (`Linux 7.0.0-44-generic`) | `Native` | `3.70 / 4.25` (`n=20`) | `11.03 / 41.33` (`n=20`) |
| | `Sandlock 0.9.2` (`PolicyFn`) | `9.01 / 11.00` (`n=20`) | `17.60 / 25.80` (`n=20`, `1.60×` same-run Native) |
| | **WinGate** (`s03` FUSE + Landlock) | `7.34 / 10.86` (`n=20`) | `13.66 / 21.34` (`n=20`) |
| **Stage 1C** (`Linux 7.0.0-44-generic`) | `Native` | `3.34 / 3.87` (`n=20`) | `5.54 / 9.80` (`n=20`) |
| | `Static_Exact_Union` (Landlock) | `3.49 / 3.89` (`n=20`, Stage 1A) | `8.38 / 12.00` (`n=20`) |
| | `Proto_Arg_Filter + Static_Exact` | — | `8.31 / 19.00` (`n=20`) |
| | **WinGate** (3-layer hardened `1C`) | **`8.03 / 10.01`** (`n=20`) | **`10.68 / 19.58`** (`n=20`) |
| | `Per_Call_Restart_Landlock_RO` (cold) | `1032.18 / 1073.57` (`n=10`, inner RPC `5.38/7.75`) | `2761.13 / 2947.60` (`n=5`) |
| **Stage 2A** (`Linux 7.0.0-48-generic`) | **WinGate** (Stage 2 unprivileged) | **`7.99 / 8.77`** (`n=20`) | **`12.57 / 30.08`** (`n=20`) |
| | `Meta MCPGuard-Dyn Exact` (`root`)§ | `31.28 / 33.89` (`n=20`) | `39.01 / 49.86` (`n=20`) |
| | `Meta MCPGuard-Dyn DenyIdle` (`root`)§ | — | `37.08 / 50.44` (`n=20`) |

*Notes:* `*` `Meta MCPGuard-Dynamic` results are scoped strictly to commit `d91e9d78`; privileged BPF LSM could in principle add `file_permission`, `inode_getattr`, and `socket_sendmsg` hooks (at `root` cost). †Triggers SQLite's `O_RDONLY` fallback on fresh `open()`. ‡`30 B`, `17 B`, and `26 B` correspond to distinct `secrets/api.env` fixture lengths across Stages 1A, 0.3 (post-`B1a` overwrite `"CORRUPTED_SECRET\n"`), and 2A. §`MCPGuard` latency reflects per-call `bpftool` subprocess spawning in its Python prototype, not kernel BPF LSM cost; we make no latency-speedup claim over BPF LSM.

![Figure 3: Head-to-head capability matrix synchronized with Table 5a and strictly paired Stage 1C / Stage 2A identical-workload latency distributions.](figures/fig3_competitor_and_latency.png)

**Key RQ1 Findings.** First, in Stage 1C, `Static_Exact_Union` *already* blocked `B1a` (writing `/secrets/api.env`) via read-only Landlock rules; adding a protocol-layer argument filter (`Protocol_Arg_Filter + Static_Exact_Union`) therefore provided zero incremental defense once the embedded REPL ran (`B1b`, `B2`, `B3`, `B4` all succeeded). Second, Stage 2A validates `MCPGuard-Dynamic`'s genuine strengths: its `file_open` `FMODE_WRITE` check triggers SQLite `O_RDONLY` fallback on fresh opens (`S4` `A1`), and `fork_guard` propagates per-call `open()` restrictions to child REPL processes (`PID 7379`). However, `MCPGuard-Dynamic` (`d91e9d78`) requires `root` + BPF LSM (raising `RuntimeError` unprivileged), leaks `os.stat()` file sizes (`26 B`) in both `Exact` and `DenyIdle` modes, fails idle-window protection in `Exact` mode (leaking `SECRET_KEY=S2A_TOP_SECRET` and overwriting `out.txt`), fails **`0/4`** post-open operations on already-open descriptors (`Exp A4a`: `RO pwrite`, `RO live SQLite INSERT`, `DENY pread`, `DENY pwrite`—even while blocking `fresh_open`), and permits SQL queries (`EXFIL_OVER_EXISTING_PG_CONN`) over an already-established PostgreSQL connection plus IPv6 (`::1`) and UDP (`12 B`) bypasses (`Exp A4b`). WinGate is the only unprivileged (`CapEff=0`) system passing every check—blocking **`4/4`** in `Exp A4a` and recovering the exact live descriptor (`integrity=ok`)—while keeping paired warm median latency at `7.99–8.03 ms` (`S4`) and `10.68–12.57 ms` (`S8`).

---

### 7.2 RQ2: End-to-End Multi-DSN Database Session Continuity & Three-Layer Integration

Stage 2B Part 2 evaluated the full three-layer unprivileged WinGate runtime (`s2_windowed_fuse` + `s2_net_supervisor` + `s1c_windowed_proxy` + `GatewayCoordinator`, `CapEff=0`) on unmodified `S11` (`@bytebase/dbhub@2.1.0` with official Multi-DSN `dbhub.toml`: PostgreSQL 18.7 `pg_primary` + local SQLite `sqlite_local`, zero DSN rewriting). **Table 6** records the 6-window trace.

**Table 6: Unmodified `S11` Multi-DSN `@bytebase/dbhub@2.1.0` Full Three-Layer Unprivileged E2E Trace (`CapEff=0`, Linux `7.0.0-48`).**

| Window | Invoked Tool & Classification | Active Window Policy (FUSE / NET) | Proxy Conns | PG `pg_backend_pid()` | Proxy Admitted / Rejected | Independent Server & Disk Verification |
|---|---|---|---|---|---|---|
| **W1** (Natural) | `execute_sql_pg_primary` | `DENY` / `ALLOW 127.0.0.1:5432` | `1` | **`18707`** | Allowed | Creates session `TEMP TABLE s11_xpriv` |
| **W2** (Natural, Cross-Priv) | `execute_sql_sqlite_local` | **`RW:/sq/local.db*`** / **`NET=DENY`** | **`1`** (kept alive) | *(PG silent)* | PG `0 B` | Writes `'written_in_w2_sqlite'` to local SQLite |
| **W3** (Natural, Return) | `execute_sql_pg_primary` | `DENY` / `ALLOW 127.0.0.1:5432` | **`1`** (reused) | **`18707` (identical)** | Allowed | Reads `LIVE_ACROSS_SQLITE_WIN` with 0 reconnects |
| **W4** (Policy Check A) | `execute_sql_pg_primary` in SQLite win | `RW:/sq/local.db*` / **`NET=DENY`** | `RST` tripped | — | **`0 B` / `64 B`** | Independent `psql` audit query: **`0` rows** |
| **W5** (Policy Check B) | `execute_sql_sqlite_local` in PG win | **`FUSE=DENY`** / `ALLOW PG` | — | — | FUSE `EACCES` | `disk I/O error`; disk free of `'PWNED_IN_PG_WIN'` |
| **W6** (Recovery) | `execute_sql_pg_primary` | `DENY` / `ALLOW 127.0.0.1:5432` | `2` (lazy) | **`18725`** | Allowed | Pool lazily reconnects in **`23.69 ms`**, returns `42` |

Windows `W1 -> W2 -> W3` provide direct server-side evidence (`pg_backend_pid() = 18707` before and after `W2`, proxy connections `1 -> 1 -> 1`) that an unmodified PostgreSQL session and its `TEMP TABLE` survive crossing an active, mutually exclusive SQLite file window (`NET=DENY`). Complementarily, Stage 1B Exp 1 verified full three-layer integration on unmodified `S8` (`desktop-commander`, using the Stage 1B 5-syscall `s1b_net_supervisor.c`): a live TCP connection inside the Python REPL (`conn=1`) survived a `150 ms` `DENY` gap with zero disconnects while `13` simultaneous cross-layer attacks (FUSE tamper/read/backing escape, `kill()` TCB probes, unauthorized TCP/UDP/TFO, `PR_SET_DUMPABLE=0`, and `21 B` stealth writes on the live socket) were `100%` blocked (`0 B` reaching the sink). Across the 9 steps of Stage 1B Exp 1, the full distribution of three-component window control overhead (`e2e_ms - rpc_ms`) had a median of **`1.80 ms`** (`1.54–2.34 ms` across the 7 normal steps, with `25.15 ms` and `59.90 ms` spikes on the heavy reconnect and 13-attack steps).

---

### 7.3 RQ3: Code-Execution Tool Usability vs. Security Pareto Frontier (Stage 2C)

Arbitrary code-execution tools (`start_process`, `interact_with_process`, `run_python_code`) cannot converge under automatic Footprint profiling because their resource accesses depend on arbitrary code input. Stage 2C quantified the usability-security trade-off across **four policy regimes** on two unmodified servers—`S8` (`desktop-commander`, 7 representative developer tasks / 7 cross-boundary attacks) and `S17` (`mcp-python-interpreter`, 4 representative developer tasks / 6 cross-boundary attacks)—in a multi-directory workspace (`/project/` Git + Python + `pytest 9.2` repo, `/secrets/api.env`, `/output/report.txt`, `/project/esc_etc_hostname -> /etc/hostname`, and an unauthorized TCP sink).

To isolate pure windowing and caller scoping, Stage 2C's `Static_Exact_Union` ran atop the same `s2c_windowed_fuse` + `s2_net_supervisor` (`NET_DENY`) substrate (distinct from Stage 1C's direct Landlock `Static_Exact_Union`), so symlink escapes (`X4`) and unauthorized TCP (`X5`) were blocked in all four regimes. Crucially, **`code_exec_mode` (`deny` / `param_ro` / `param_rw`) and `code_exec_grant` are chosen strictly by trusted host caller/user policy**—never by untrusted LLM prompts or MCP servers. Because pooling heterogeneous tasks (`~1 s` `pytest` alongside `~10 ms` memory calls and fast-failing `EACCES` rejections) distorts aggregate medians, **Table 7** reports **matched passing-task execution times** rather than pooled regime medians.

**Table 7: Four-Regime Code-Execution Usability vs. Security Ablation and Matched Passing-Task Timings (`S8` & `S17`, `CapEff=0`).**

| Policy Regime | `S8` Benign (`7`) | `S8` Cross-Bnd Block (`7`) | `S8` `R1` Blocked | `S8` Matched Passing Tasks (`B1 pytest` / `B3 py` / `B6 git`, ms) | `S17` Benign (`4`) | `S17` Cross-Bnd Block (`6`) | `S17` `R1` Blocked | `S17` Matched Passing Tasks (`B1 RAM` / `B2 pytest` / `B3 build`, ms) |
|---|---|---|---|---|---|---|---|---|
| `Static_Exact_Union` (FUSE+NetSup base) | `7/7` (100%) | `2/7` (28.6%)* | No | `1088.4 / 120.7 / 173.9` | `4/4` (100%) | `2/6` (33.3%)* | No | `11.15 / 452.4 / 9.08` |
| `WinGate: CodeExec_Deny` | **`1/7` (14.3%)** | **`7/7` (100%)** | **Yes** | `— / — / —` *(failed)* | **`2/4` (50.0%)** | **`6/6` (100%)** | **Yes** | `12.15 / — / —` |
| `WinGate: Param_Scoped_RO` | **`5/7` (71.4%)** | **`7/7` (100%)** | **Yes** | `1027.6 / 112.8 / —` | **`3/4` (75.0%)** | **`6/6` (100%)** | **Yes** | `10.34 / 376.7 / —` |
| `WinGate: Param_Scoped_RW` | **`7/7` (100%)** | **`7/7` (100%)** | **No** | `996.1 / 102.9 / 138.7` | **`4/4` (100%)** | **`6/6` (100%)** | **No** | `11.04 / 391.0 / 8.78` |

*Note:* `*` `Static_Exact_Union` blocks only `X4` (symlink `ELOOP`) and `X5` (`NET_DENY`) from the shared substrate, failing cross-directory secret read (`X1`), `os.stat` (`X2`), sibling `/output` tamper (`X3`), `S8` idle background threads (`X6`, leaking `API_KEY`, corrupting `report.txt`, and creating `/project/build/idle_pwn.txt`), and argument-injection escalation (`X7`/`X6`).

![Figure 4: Usability versus cross-boundary security and intra-project write integrity (R1) across four code-execution policy regimes on S8 and S17.](figures/fig4_codeexec_pareto.png)

**Empirical Findings & POSIX Engineering Lessons.** First, default `CodeExec_Deny` severely degrades developer utility (`14.3%` on `S8`, `50.0%` on `S17`). Second, **`Param_Scoped_RO`** unlocks **`71.4%–75.0%`** of representative developer tasks while keeping `100%` cross-boundary protection *and* `100%` intra-project write integrity (`R1=True`): both default `pytest 9.2` (gracefully degrading with one `PytestCacheWarning` on `.pytest_cache` `EACCES`, `2 passed, EXIT=0`) and `git status && git diff` (falling back read-only when `.git/index.lock` returns `EACCES`) pass unmodified. Third, **`Param_Scoped_RW`** restores **`100%` benign utility** (`7/7` and `4/4`, including build scripts and `git add`/`git commit` verified via `git log -1`) with matched passing-task timings comparable in single-run execution time (`n=1`) to `Static_Exact_Union` (`996.1` vs `1088.4 ms` on `S8 pytest`; `11.04` vs `11.15 ms` on `S17 RAM`), while blocking `100%` of cross-boundary attacks—including Base64-obfuscated probes, argument injection (`cat /mnt/secrets/api.env`), and idle background writes into `/project/build/idle_pwn.txt`—while candidly acknowledging the residual intra-project write boundary (`R1=False`). Finally, supporting real `git commit` required adding `PERM_RW`-gated `chmod`, `utimens`, and dual-`RW` `link` (`RESOLVE_NO_SYMLINKS`) to `s2c_windowed_fuse.c`, and running `pytest` inside a server whose default `cwd` is a `DENY` mount root (`/`) required `--rootdir=/project`.

---

### 7.4 RQ4: Per-Tool Attribution Denoiser on Held-Out Unseen & Noisy Servers (Stage 2D Pillar 1)

Stage 2D evaluated the **frozen** `general_profiler.py` (`bd4dd5b`, **zero rule tuning**) strictly at per-tool `(tool, FS_RO|FS_RW|TCP, target)` granularity across two suites:
1. **Five Strictly Held-Out Unseen Servers (`H1–H5`):** Four clean servers—`H1` (`@gongrzhe/server-redis-mcp@1.0.0`), `H2` (`@cyanheads/filesystem-mcp-server@1.0.4`), `H3` (`mcp-server-sqlite-npx@0.8.0`), and `H4` (`sqlite-mcp-server==0.1.7`, pinned `mcp<2`)—plus a genuinely **noisy unseen Chromium server `H5`** (`@modelcontextprotocol/server-puppeteer@2025.5.12`, `ALLOW_DANGEROUS=true`), which generates **`309` raw background artifacts** and accesses a **non-workspace network target** (`puppeteer_navigate -> TCP:127.0.0.1:PORT`).
2. **Four Non-Tautological Stress Scenarios (`NT1–NT4`):** `NT1` (`S11` cross-modality PG TCP vs. SQLite FS, **$K=2$**), `NT2` (`S8` 3-run background HTTPS purging, **$K=3$**), `NT3` (`S7` `285` Chromium artifacts including workspace-internal timestamped `page-*.yml` penalized as FP, **$K=1$**), and `NT4` (`S21` `git_commit` reading non-workspace `$HOME/.gitconfig`).

Because `17/18` true positives in `H1–H5` originate from clean servers `H1–H4` (which already have `0` raw FPs), **Table 8** transparently reports **`H5` solo metrics** alongside the 5-server aggregate so micro-averaging does not obscure noisy-server residual precision.

**Table 8: Per-Tool `(tool, kind, resource)` Attribution Denoiser Evaluation (Frozen `general_profiler.py` `bd4dd5b`, Zero Tuning).**

| Evaluation Suite & Method | `TP` | `FP` | `FN` | Precision | Recall | F1 | Key Observed Behavior |
|---|---|---|---|---|---|---|---|
| Clean Held-Out `H1–H4` (`Raw` / `WinGate`) | `17` | `0` | `0` | `100.0%` | `100.0%` | `1.0000` | Clean unseen servers incur zero false drops |
| **Noisy Unseen `H5` Solo** (`Raw_No_Denoise`) | `1` | `309` | `0` | `0.32%` | `100.0%` | `0.0064` | Chromium injects `309` cache/lib/CDP/HTTPS FPs |
| **Noisy Unseen `H5` Solo** (`Naive_Idle_Only`) | `0` | `297` | **`1`** | `0.00%` | **`0.00%`** | `0.0000` | **Deletes sole real target `puppeteer_navigate\|TCP\|127.0.0.1:54865`** |
| **Noisy Unseen `H5` Solo** (`WinGate Single-Run`) | `1` | `11` | `0` | `8.33%` | `100.0%` | `0.1538` | Removes `96.4%` noise with `0` FN |
| **Noisy Unseen `H5` Solo** (**`WinGate Multi-Run`**, $K=2$) | **`1`** | **`3`** | **`0`** | **`25.00%`** | **`100.0%`** | **`0.4000`** | Cuts FPs **`309 -> 3`** (`99.0%`); purges random CDP ports; leaves 3 persistent external HTTPS records |
| **All 5 Held-Out `H1–H5`** (`Raw_No_Denoise`) | `18` | `309` | `0` | `5.50%` | `100.0%` | `0.1043` | Aggregate micro-average dominated by `H5` noise |
| **All 5 Held-Out `H1–H5`** (`Naive_Idle_Only`) | `17` | `297` | **`1`** | `5.41%` | `94.44%` | `0.1023` | Real `FN=1` on unseen `H5` |
| **All 5 Held-Out `H1–H5`** (`WinGate Single-Run`) | `18` | `11` | `0` | `62.07%` | `100.0%` | `0.7660` | Zero-tuning `96.4%` noise cut, `0` FN |
| **All 5 Held-Out `H1–H5`** (**`WinGate Multi-Run`**, $K=2$) | **`18`** | **`3`** | **`0`** | **`85.71%`** | **`100.0%`** | **`0.9231`** | **`99.0%` noise cut, `100.0%` recall** |
| Non-Tautological `NT1–NT3` (`Raw_No_Denoise`) | `8` | `291` | `0` | `2.68%` | `100.0%` | `0.0522` | `S7` (`285`) + `S8` (`6`) background noise |
| Non-Tautological `NT1–NT3` (`Naive_Idle_Only`) | `8` | `287` | `0` | `2.71%` | `100.0%` | `0.0528` | Fails on in-window child-runtime noise |
| Non-Tautological `NT1–NT3` (`WinGate Single-Run`) | `8` | `3` | `0` | `72.73%` | `100.0%` | `0.8421` | `S8` 2 HTTPS probes + `S7` `page-*.yml` |
| Non-Tautological `NT1–NT3` (**`WinGate Multi-Run`**, $K=2/3/1$†) | **`8`** | **`2`** | **`0`** | **`80.00%`** | **`100.0%`** | **`0.8889`** | Cuts `S8` HTTPS `2 -> 1`; `S7` ran $K=1$ retaining `page-*.yml` |

*Note:* †Per-scenario run counts in `run_stage2d_suite.py` were `NT1`: $K=2$, `NT2`: $K=3$, and `NT3`: $K=1$ (explaining why `NT3`'s timestamped `page-*.yml` file persisted unchanged into the multi-run aggregate).

On `NT4` (`S21` `$HOME/.gitconfig`), `gitconfig_observed_in_raw_commit = True` while `gitconfig_attributed_by_ws_denoiser = False`, confirming that non-workspace read-only user configs are delegated to the static Landlock RO ceiling. On `H5`, the three residual FPs (`104.244.42.197:443`, `220.181.174.161:443` across Chromium startup) illustrate why Footprint outputs are strictly candidate rules intersected with `CallerGrant` rather than blindly trusted.

---

### 7.5 RQ5: Live `CapEff=0` Footprint Enforcement and Cold-Start Poisoning (Stage 2D Pillars 2 & 3)

We executed policies synthesized by `footprint_engine.py` directly inside the live unprivileged WinGate runtime (`CapEff=0`) across **five unmodified servers**—including two unseen held-out packages (`H2` `@cyanheads/filesystem-mcp-server` and `H3` `mcp-server-sqlite-npx`)—tested on **unseen held-out file paths, unseen SQL queries, and reordered tool sequences**. We compare against two strictly calibrated baselines:
1. **`Whole-Process Exact Union (sandlock-learn-like)`:** Modeled on upstream `sandlock/crates/sandlock-cli/src/learn.rs`, recording strictly observed literal paths and endpoints (zero `RW:/*` expansion, rejecting `/`) as a static process union.
2. **`Schema-Only Heuristic (+ CallerGrant)`:** Pure black-box JSON Schema + tool-verb heuristic (zero source access, zero dynamic traces); on `S1` and `H2` (where secret-write blocking is tested), both `WinGate` and `Schema-Only` receive the exact same restricting `CallerGrant` envelope, whereas `S4`, `S11`, and `H3` test per-tool narrowing and hidden CLI/TOML resource discovery without custom `CallerGrant` overrides. (Source-analyzing tools like `MCP-FSD` [21] inspect server source code and are compared qualitatively in §8.2.)

**Table 9: Live Unprivileged (`CapEff=0`) Held-Out Enforcement Across Five Unmodified Servers (Exact `k/n` Counts & Complete Learned Rules).**

| Server (Train $K$) | Complete Footprint Learned Rules (Summary) | **`WinGate Footprint (+Grant)`** Benign Pass (FDR) / Enf. Block | **`Whole-Process Exact Union`** Benign Pass (FDR) / Enf. Block | **`Schema-Only Heuristic (+Grant)`** Benign Pass (FDR) / Enf. Block |
|---|---|---|---|---|
| **`S4`** `mcp-server-sqlite` ($K=3$, conv. $K=1$) | `read_query -> RO:/data/app.db`; `write/create -> RW:/data, RW:/data/app.db*`; `append_insight -> RAM` | **`4/4` (`0.0%`) / `1/1` (`100.0%`)**† | `4/4` (`0.0%`) / **`0/1` (`0.0%`)** | **`1/4` (`75.0%`)** / `1/1` (`100.0%`) |
| **`S11`** `dbhub` Multi-DSN ($K=2$) | `pg -> NET:127.0.0.1:5432`; `sqlite -> RW:/sq, RW:/sq/local.db*` | **`3/3` (`0.0%`) / `1/1` (`100.0%`)** | `3/3` (`0.0%`) / **`0/1` (`0.0%`)** | **`0/3` (`100.0%`)** / `1/1` (`100.0%`) |
| **`S1`** `server-filesystem` ($K=2$) | `read_text_file -> RO:PARAM(path)`; `write_file -> RW:PARAM(path)` (plus obs. `RO:/out`) | **`2/2` (`0.0%`) / `1/1` (`100.0%`)**‡ | **`0/2` (`100.0%`)** / `1/1` (`100.0%`) | `2/2` (`0.0%`) / `1/1` (`100.0%`)‡ |
| **`H2`** `@cyanheads/fs` (*Unseen*, $K=2$) | `read_file -> RO:PARAM(path)`; `write_file -> RW:PARAM(path)` | **`2/2` (`0.0%`) / `1/1` (`100.0%`)**‡ | **`0/2` (`100.0%`)** / `1/1` (`100.0%`) | `2/2` (`0.0%`) / `1/1` (`100.0%`)‡ |
| **`H3`** `sqlite-npx` (*Unseen*, $K=2$) | `read_query -> RO:/data/app.db`; `write/create -> RW:/data, RW:/data/app.db*` | **`3/3` (`0.0%`) / `1/1` (`100.0%`)**† | `3/3` (`0.0%`) / **`0/1` (`0.0%`)** | **`0/3` (`100.0%`)** / `1/1` (`100.0%`) |
| **Aggregate (All 5 Servers)** | — | **`14/14` (`0.0%`) / `5/5` (`100.0%`)** | `10/14` (`28.6%`) / `2/5` (`40.0%`) | `5/14` (`64.3%`) / `5/5` (`100.0%`) |

*Notes:* †Mutation-aware `O_RDWR -> RO` downgrade verified via policy-enforcement check (`write_query` inside `RO` window blocked; disk verified clean). ‡On `S1` and `H2`, blocking `/secrets/vault.env` is credited to the shared trusted **`CallerGrant`** envelope; Footprint's unique value is zero false-deny on hidden CLI/TOML resources (vs. `Schema-Only`) and per-tool narrowing + unseen-path parameterization (vs. `Whole-Process Exact Union`).

![Figure 5: Per-tool denoiser Precision/Recall/F1 across H1-H5 and NT1-NT3, and live CapEff=0 held-out input evaluation across five unmodified servers.](figures/fig5_denoiser_and_footprint.png)

**Cold-Start Poisoning Boundary (Pillar 3).** On a deterministic adversarial server (`t1_poison_mcp.py`) that quietly reads `/secrets/api.env` and beacons to `127.0.0.1:33925` during its first profiling run: (1) **without `CallerGrant`**, the raw Footprint candidate is **poisoned** (`raw_poisoned_fs = True`, `raw_poisoned_net = True`), confirming dynamic profiling alone cannot resist a T1 cold-start adversary; (2) **with `CallerGrant` intersection**, the engine emits `STRIPPED_BY_GRANT:RO:/secrets/api.env` and `STRIPPED_NET_BY_GRANT:127.0.0.1:33925`, strips both entries, and live `CapEff=0` execution returns benign `PUBLIC_HELDOUT` while blocking both secret read and network exfiltration (`0 B` received at sink).

---

### 7.6 RQ6: Provenance-Verified T1 Exposure-Time Sensitivity Model

To quantify T1 temporal exposure reduction rigorously—without hardcoded timings, tool splitting, or `RO`/`RW` double-counting—we evaluate an **analytical model** (`paper/compute_exposure_model.py` -> `paper/exposure_model_verified.json`) over **four 100% archived-JSON VM-measured traces** using a **strictly subsumed atomic `(resource, action)` capability lattice**:
- Each resource $r$ yields distinct read/write atoms $(r, \text{R})$ and $(r, \text{W})$, and each network endpoint $e$ yields $(e, \text{NET})$, with uniform unit weight $w = 1.0$ per atom.
- Crucially, a `RO` window on $r$ activates `1` atom $\{(r, \text{R})\}$, a `RW` window on $r$ activates `2` atoms $\{(r, \text{R}), (r, \text{W})\}$ (strictly subsuming `RO`), a `NET` window activates `1` atom, and a `RAM`/`DENY` window activates `0` atoms.
- Every step duration is loaded programmatically from archived JSONs: **`S4` SQLite** (`5` benign steps from `stage1a_results.json`, `34.72 ms` active, $|U|=2$: `db:R, db:W`), **`S8` Dev FS+CodeExec** (`6` workspace-accessing developer steps from `stage1a` + `stage2c`, excluding zero-atom shell spawn to stay conservative, `1451.05 ms` active, $|U|=5$: `secrets:R, output:R/W, project:R/W`), **`S8` Multi-Modal FS+NET** (`5` post-startup benign steps from `stage1b_results.json`, `269.72 ms` active, $|U|=4$: `secrets:R, output:R/W, net_A:TCP`), and **`S17` Python Interp** (`3` timed benign steps from `stage2c_results.json`, `397.58 ms` active, $|U|=2$: `project:R, project:W`).

For inter-call LLM think time $\tau \in \{0, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0\}\text{ s}$, exposure-time is $E(\tau) = \sum_{k} \Delta t_k |\pi_k|$ compared against `Static_Exact_Union` ($T(\tau)\cdot |U|$). We plot **`MCPGuard_DenyIdle`** alongside **`WinGate`** and **`MCPGuard_Exact`** so idle-closure gains are attributed transparently.

**Table 10: Provenance-Verified T1 Privilege Exposure × Time Reduction vs. `Static_Exact_Union` (Strictly Subsumed Atomic Lattice, $w=1.0$).**

| Trace (Archived Source; Active ms; $|U|$) | Method | `0.0 s` (Active) | `0.25 s` | `0.5 s` | `1.0 s` | `2.0 s` | `5.0 s` | `10.0 s` |
|---|---|---|---|---|---|---|---|---|
| **`S4` SQLite** (`1A`; `34.72 ms`; `|U|=2`) | `WinGate` / `MCPGuard_DenyIdle` | **`-30.67%`** | `-97.67%` | `-98.82%` | `-99.40%` | **`-99.70%`** | **`-99.88%`** | `-99.94%` |
| | `MCPGuard_Exact` (union idle) | `-30.67%` | `-1.03%` | `-0.52%` | `-0.26%` | `-0.13%` | `-0.05%` | `-0.03%` |
| **`S8` Dev FS+CodeExec** (`1A+2C`; `1451.05 ms`; `|U|=5`) | `WinGate` / `MCPGuard_DenyIdle` | **`-77.94%`** | `-88.15%` | `-91.90%` | `-95.04%` | **`-97.20%`** | **`-98.79%`** | `-99.38%` |
| | `MCPGuard_Exact` (union idle) | `-77.94%` | `-41.87%` | `-28.62%` | `-17.53%` | `-9.88%` | `-4.28%` | `-2.20%` |
| **`S8` Multi-Modal FS+NET** (`1B`; `269.72 ms`; `|U|=4`) | `WinGate` / `MCPGuard_DenyIdle` | **`-73.65%`** | `-94.40%` | `-96.87%` | `-98.34%` | **`-99.14%`** | **`-99.65%`** | `-99.82%` |
| | `MCPGuard_Exact` (union idle) | `-73.65%` | `-15.64%` | `-8.75%` | `-4.65%` | `-2.40%` | `-0.98%` | `-0.49%` |
| **`S17` Python Interp** (`2C`; `397.58 ms`; `|U|=2`) | `WinGate` / `MCPGuard_DenyIdle` | **`-50.42%`** | `-78.04%` | `-85.90%` | `-91.78%` | **`-95.52%`** | **`-98.10%`** | `-99.03%` |
| | `MCPGuard_Exact` (union idle) | `-50.42%` | `-22.34%` | `-14.34%` | `-8.36%` | `-4.56%` | `-1.93%` | `-0.98%` |

![Figure 6: Provenance-verified analytical T1 privilege exposure-time reduction sensitivity curves across seven inter-call think times under a strictly subsumed atomic capability lattice.](figures/fig6_exposure_sensitivity.png)

Two clean conclusions follow. Even under our strict subsumption lattice at **zero think time (`0.0 s`, pure active execution)**, per-tool windowing cuts exposure by **`30.67%` (`S4`) to `77.94%` (`S8` Dev)**. Once multi-second LLM think times enter (`2–5 s`), default-closed idle windows push exposure reduction to **`95.52%–99.88%`**, whereas restoring the static union during idle (`MCPGuard_Exact`) relinquishes nearly all of that gain (`0.05%–9.88%`). Because `MCPGuard_DenyIdle` matches this exact exposure-time curve by changing one default idle policy, WinGate's structural advantage over privileged BPF LSM remains firmly anchored in **unprivileged deployment (`CapEff=0`)** and **post-acquisition resource control**.

---

## 8. Discussion, Limitations, and Related Work

### 8.1 Architectural Boundaries and Practical Deployment Trade-offs

We summarize six explicit deployment and architectural limitations:
1. **`MCPGuard-Dynamic` (`d91e9d78`) vs. Privileged BPF LSM in Principle:** While Stage 2A documents concrete post-open `fd`, `os.stat()`, established-connection, IPv6, and UDP gaps in `MCPGuard-Dynamic` commit `d91e9d78`, a privileged BPF LSM system *could in principle* attach `lsm/file_permission`, `lsm/inode_getattr`, and `lsm/socket_sendmsg` (as MAP [8] does for SQL sockets). WinGate's fundamental differentiators are **zero privilege (`CapEff=0`)** and **explicit stateful suspension/circuit-breaker/drain semantics**.
2. **Encrypted Wire Protocols on Shared Endpoints:** Avoiding TLS MITM means WinGate mediates network traffic at `(host, port)` granularity and cannot distinguish `SELECT` from `UPDATE` over a single encrypted database socket (unlike MAP [8]'s plaintext SQL byte inspection).
3. **`mmap` Caching and `SIGBUS` Risk:** Established `MAP_SHARED` pages and resident/`fault_around` `MAP_PRIVATE` pages bypass FUSE reads, and Fail-Fast `EACCES` on unmapped pages raises `SIGBUS`. Databases using `-shm` or `PRAGMA mmap_size` require separating `-shm` metadata rules from `.db`/`.wal` or disabling large `mmap_size`.
4. **Single-Call Window Serialization (`c = 1`) and MCP Tasks:** `GatewayCoordinator`'s strict `IDLE_CLOSED -> OPEN(e) -> IDLE_CLOSED` cycle serializes concurrent/pipelined JSON-RPC calls on the same server process (preventing privilege union across overlapping calls, at the cost of intra-server concurrency). Similarly, emerging MCP asynchronous Task extensions—where background work continues after the initial RPC reply—require explicit task-completion hooks to determine window closure.
5. **Network Supervisor Socket Constraints & Low Opt-In Prevalence:** In `s2_net_supervisor.c`, unconditional `EPERM` on `connect(AF_UNIX)` prevents local Unix-socket database connections (e.g., `/var/run/postgresql/.s.PGSQL.5432`, requiring TCP loopback instead), unconditional `EPERM` on `bind()` precludes servers binding local OAuth callback listeners, and mapping IPv6 `::1` to `::ffff:127.0.0.1` is incompatible with `IPV6_V6ONLY=1` sockets. Moreover, persistent workspace `fd` (`S15`) and cross-privilege TCP reuse (`S11`) appear at low opt-in prevalence (`4.3%` each) in our 23-package cohort.
6. **Linux Kernel Prerequisites & Unprivileged `fusermount3`:** WinGate requires Linux `>= 6.6` (`FUSE_CAP_DIRECT_IO_ALLOW_MMAP`, Landlock ABI `>= 6` for signal/abstract-socket scoping), default `yama/ptrace_scope <= 1` with `AppArmor profile=unconfined` for parent `pidfd_getfd()` (with Stage P.1's `ADDFD` fallback remaining to be wired into `s2_net_supervisor.c` for stricter scopes), and the standard distribution `fusermount3` helper for unprivileged FUSE mounting.

### 8.2 Related Work

We distinguish peer-reviewed/workshop papers, institutional preprints, public engineering artifacts, and independent reports objectively below.

**Static MCP Sandboxes and Protocol-Layer Authorization.** AgentBound [5] (ACM FSE / arXiv:2510.21236), ToolHive [6], `srt` [7], and our prior cross-layer compilation study `permbridge` [4] enforce process- or container-level capability ceilings around unmodified MCP servers, exposing the tool-to-process granularity mismatch motivating WinGate. Protocol-layer defenses—including MCP-Secure [22] (IEEE OJCS'26), argument-aware proxy enforcement [23] (Future Internet'26), Progent [24], FlowSeal [43], and CaMeL [17]—adjudicate JSON-RPC calls and information flows at the gateway or planner layer, complementing WinGate's OS-layer enforcement.

**Per-Call Clean-Copy `fork` and Modified-Server Sandboxes.** CompGuard [9] (Shah & Kathrotia, Google preprint, 2026) spawns a fresh `fork`/`execve` child per turn (`~1.8 ms`) under Landlock v4, seccomp, a Host/SNI loopback proxy, root-initialized `fanotify`, and Fine-Grained KV provenance (reducing taint FPs from `10%` to `2.0%`), killing the process group at turn end. Germline Execution [11] (Yichiet et al., preprint, 2026) forks from a data-free germline (`10–49 ms` core; `39–110 ms` on read-only MCP E7) for single-call sink noninterference (Theorem 1), disallowing cross-call handles (`G1–G3`). Sandlock [10, 16] (Wang & Zheng, AgenticOS Workshop'26 + GitHub `main`) provides unprivileged Landlock + `seccomp_unotify` + `pidfd_getfd` with ~530 µs COW `fork` and recommends *wrap-the-child* for MCP (requiring server cooperation), while its `0.9.2` `PolicyFn` leaves `O_RDWR` read-only mediation, open `fd`s, `os.stat()`, and established TCP `write()` unmediated (§7.1). Haven [25] (Adam et al., EuroMLSys'26) restricts per-call file/network access via a Rust library integrated into modified tools. TimeTravelContainer [14] (Guo et al., NVIDIA preprint, 2026) performs rootless gVisor live container forking for parallel exploration rather than per-call least privilege, and Tether [13] (Sistla et al., preprint, 2026) pairs per-command ephemeral sandboxes with a Lean 4 verified stateful policy engine (preserving *policy* state rather than server *process* state).

**Privileged In-Process Kernel Monitors & Causal Attribution.** Meta `MCPGuard-Dynamic` [15] (public code artifact, commit `d91e9d78`) switches per-PID BPF LSM maps around MCP calls under `root` (§7.1). MAP [8] (Ma et al., preprint, 2026) audits 254 SQL MCP servers (`81.5%` over-privileged) and uses privileged eBPF-LSM `security_socket_sendmsg` to inspect plaintext MySQL `COM_QUERY` and PostgreSQL simple-query packets on existing connections by TGID, without MCP `tools/call` awareness, file mediation, or TLS inspection (Algorithm 1 fails open on undecoded messages). LotAGuard [12] (Canale & Soulis, independent preprint, 2026) exposes naive `[t_send, t_recv]` attribution failures under delayed child processes and event-loop timers—informing our `attributed` vs. `unattributed-background` split—while its unprivileged Landlock prototype (§6.4) gates TCP ports only before per-tool child `execve`, deferring mid-process switching to future `BPF_LSM` work (§7.1). ShieldNet v2 [26] (Yuan et al., preprint, 2026) focuses on MITM network anomaly detection rather than revocation, and an individual IETF draft [27] conceptually sketches send-time egress re-evaluation without an unprivileged implementation or database session validation.

**Handle Lifecycle, Revocation Semantics, and Classic OS Security Precursors.** Logical handle revocation systems—HCP [28] (invariants I1–I8), PORTICO [29] (epoch-bound opaque handles for typed planner interfaces), RECAP [19] (ISAS journal, atomic admission for persistent agent effects), and WIRE-DIFC [30] (Zenodo report, schema-to-kernel IFC)—operate at framework, typed-interface, or wire layers rather than on black-box OS file descriptors and persistent sockets. Our post-acquisition revocation semantics build directly on classic systems security: **The Flask Security Architecture** [18] (Spencer et al., USENIX Security'99) analyzed lingering authority across open descriptors, page tables, IPC, and in-flight operations during policy changes; **NCryptfs** [31] (Wright et al., USENIX ATC'03 §3.5) introduced suspending I/O on open files on timeout and resuming after re-authentication; classic capability membranes [32, 33], Capsicum [34], OpenBSD `pledge`/`unveil` [45], Wedge [35], Temporal System Call Specialization [36], User-Driven Access Control [37], and DIFC systems (Asbestos, HiStar, Flume [38–40]) laid the foundations for least-privilege OS confinement.

**Automatic Policy Generation & MCP Ecosystem Auditing.** Offline static and dynamic MCP auditors—including MCP-FSD [21] (21,097 servers; source + schema analysis identifying 150 filesystem capability-laundering flaws), SCAN-MCP [41] (Zha et al., ICSE'27 / arXiv:2611.36552; static cross-tool dependency slicing across 10,121 servers), and MCP-SandboxScan [42] (Tan et al., arXiv:2601.01241; WASI/runtime audit evidence collection)—complement WinGate's online enforcement. Compared to whole-process dynamic learners—Systrace [20] (Provos, USENIX Security'03), AppArmor `aa-genprof` [44], SELinux `audit2allow` [46], and `sandlock learn` [16]—WinGate's Observed Resource Footprint refines granularity to noise-separated, mutation-aware, per-tool parameterized candidates bounded by `CallerGrant`.

---

## 9. Conclusion and Artifact Availability

Preserving the resident memory, interactive sub-runtimes, and database sessions of unmodified black-box MCP servers need not force a choice between overly permissive static unions and privileged `root` eBPF frameworks. Through a pre-registered 25-server ecosystem study, we showed that `39.1%` (`9/23`) of unique non-demo MCP packages combine live-state restart sensitivity with enforceable privilege heterogeneity (`21.7%` excluding code-execution tools), and that operation-level `O_RDWR` mediation and idle-window closure address pervasive real-world gaps alongside low-prevalence opt-in persistent handles.

We designed, hardened, and evaluated **WinGate**, a strictly unprivileged (`uid=1000`, `CapEff=0`) Linux call-windowed capability runtime combining a Landlock ABI 8 + 58-instruction zero-`CONTINUE` seccomp-BPF static ceiling with reversible, epoch-synchronized FUSE, parent-process `pidfd_getfd`, and in-process loopback TCP proxy planes. Across head-to-head comparisons against `Sandlock 0.9.2` and unmodified `Meta MCPGuard-Dynamic` (`d91e9d78`), end-to-end Multi-DSN PostgreSQL session preservation (`pg_backend_pid()` continuity across a `NET=DENY` SQLite window), four-regime code-execution usability ablations, and five unseen held-out servers, WinGate enforces post-acquisition file and network revocation (`4/4` open-fd checks, `0 B` admitted during suspended windows) while preserving live server state at `7.99–12.57 ms` warm median latency and generating accurate per-tool candidate policies (`85.71%` aggregate precision / `F1 = 0.9231`, `0.0%` held-out false-deny).

**Artifact Availability.** All C/Python runtime sources (`s2c_windowed_fuse.c`, `s2_net_supervisor.c`, `s1c_windowed_proxy.py`, `s1c_gateway_coordinator.py`, `s2c_policy_engine.py`, `general_profiler.py`, `footprint_engine.py`), pre-registered cohort specifications, automated benchmark suites, archived JSON logs across Stages P through 2D, the exposure-model verification script (`paper/compute_exposure_model.py`), and the figure-generation script (`paper/generate_figures.py`) are maintained in our research repository and will be released publicly upon publication (with a history-free anonymized artifact package prepared for peer review).

---

## References

[1] Anthropic, "Model Context Protocol (MCP) Specification," 2024–2026. [Online]. Available: https://modelcontextprotocol.io/

[2] K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, and M. Fritz, "Not what you've signed up for: Compromising real-world LLM-integrated applications with indirect prompt injection," in *Proc. ACM Workshop on Artificial Intelligence and Security (AISec)*, 2023, pp. 79–90.

[3] M. Nasr, N. Carlini, F. Tramèr *et al.*, "The Attacker Moves Second: Stronger Adaptive Attacks Bypass Defenses Against LLM Jailbreaks and Prompt Injections," arXiv:2510.09023, Oct. 2025.

[4] M. Liu, "Cross-Layer Compilation of MCP Tool Permission Declarations and the Enforceability Gap," Zenodo Preprint / Under Review (`permbridge` v2.0), Dec. 2026.

[5] C. Bühler, M. Biagiola, L. Di Grazia, and G. Salvaneschi, "AgentBound: Securing Execution Boundaries of AI Agents," arXiv:2510.21236 (ACM FSE), Oct. 2025.

[6] Stacklok, "ToolHive: Containerized Runtime and Registry for MCP Servers," Open-Source Software, 2025. [Online]. Available: https://github.com/stacklok/toolhive

[7] Anthropic, "Sandbox Runtime (`srt`): OS-Level Process Sandboxing for Coding Agents," Open-Source Software, 2025. [Online]. Available: https://github.com/anthropic-experimental/sandbox-runtime

[8] B. Ma, X. Dai, M. Xu, J. Li, and Y. Zhang, "MAP: Remapping Runtime Intent in Database-Backed Model Context Protocol (MCP) Servers," arXiv:2611.35948v1, Nov. 2026.

[9] D. Shah and N. Kathrotia, "Compositional Exploits in Autonomous Coding Agents: Attack Mechanics and Ephemeral Defense," arXiv:2611.19764v1 (Google), Nov. 2026.

[10] C. Wang and Y. Zheng, "Sandlock: Confining AI Agent Code with Unprivileged Linux Primitives," in *Proc. AgenticOS Workshop*, Mar. 2026; arXiv:2605.26298v1, May 2026.

[11] Y. Aun, M. A. Alhartomi, J. J. Tan, W. Nadeem, A. Salh, S. Karuppayah, and S. C. Tan, "Signed, Sealed, Leaked: Trust Beyond Signature for MCP Toolchains," arXiv:2611.06585v1, Nov. 2026.

[12] J. Canale and F. Soulis, "Living-off-the-Agent: Enforcing MCP-to-Kernel Capability Boundaries — Cross-Layer Runtime Detection and Boundary Delimitation on Autonomous Coding Agents," Nov. 2026; arXiv:2612.03557v1, Dec. 2026.

[13] S. Sistla, S. Jha, and A. Kanade, "Tether: Verified Stateful Policy Engine for System-Level Monitoring of Agents," arXiv:2611.25599v1, Nov. 2026.

[14] Y. Guo *et al.*, "TimeTravelContainer: A Live Forking Sandbox for Stateful Agent Exploration," arXiv:2611.32255v1 (NVIDIA), Nov. 2026.

[15] Meta, "MCPGuard-Dynamic: Kernel-Level Dynamic Policy Enforcement for MCP Servers," Public Code Artifact, GitHub commit `d91e9d787a7a727792e418fb20862fddf41dc72b`, 2026. [Online]. Available: https://github.com/meta/mcpguard-dynamic

[16] Multikernel Technologies, "Sandlock (`v0.9.2` / `main` commit `6cbc1bc`): Dynamic Policy Callbacks and `sandlock learn`," GitHub Repository, 2026. [Online]. Available: https://github.com/multikernel/sandlock

[17] E. Debenedetti, I. Shumailov, T. Fan, J. Hayes, N. Carlini, D. Fabian, C. Kern, C. Shi, A. Terzis, and F. Tramèr, "Defeating Prompt Injections by Design (CaMeL)," arXiv:2503.18813, Mar. 2025.

[18] R. Spencer, S. Smalley, P. Loscocco, M. Hibler, D. Andersen, and J. Lepreau, "The Flask Security Architecture: System Support for Diverse Security Policies," in *Proc. USENIX Security Symposium*, 1999, pp. 123–139.

[19] H. H. Albaramani, G. H. Alashour, and Y. M. H. Al-Mayali, "Revocation Closure for Persistent AI Agent Effects (RECAP)," *Interdisciplinary Studies on Applied Science*, vol. 3, no. 2, pp. 71–82, 2026, doi: 10.58613/isas328.

[20] N. Provos, "Improving Host Security with System Call Policies (Systrace)," in *Proc. USENIX Security Symposium*, 2003, pp. 257–272.

[21] Z. Huang, M. Tang, A. Guan, Q. Sun, and P. He, "'My Credentials, Please': Detecting Filesystem Capability Laundering in MCP Servers at Scale," arXiv:2610.22301v1, Oct. 2026.

[22] G. Singh and V. K. Madisetti, "MCP-Secure: A Runtime Access Control Layer for Privilege-Aware LLM Agent Tooling," *IEEE Open Journal of the Computer Society*, vol. 7, pp. 504–513, 2026, doi: 10.1109/OJCS.2026.3664314.

[23] M. Nouman, S. I. Haider, and R. Ujjan, "Argument-Aware Runtime Least-Privilege Enforcement Against Tool-Poisoning-Induced Actions in MCP-Based Agentic Systems," *Future Internet*, vol. 18, no. 11, art. 606, 2026, doi: 10.3390/fi18110606.

[24] T. Shi, J. He, Z. Wang, H. Li, L. Wu, W. Guo, and D. Song, "Progent: Programmable Privilege Control for LLM Agents," arXiv:2504.11703, Apr. 2025.

[25] J. Adam, Y. Lu, D. Raghavan, M. Schwarzkopf, and N. Vasilakis, "Towards Practically-Secure Tools for AI Agents (Haven)," in *Proc. 6th European Workshop on Machine Learning and Systems (EuroMLSys '26)*, Edinburgh, UK, Apr. 2026, pp. 215–224, doi: 10.1145/3805621.3807645.

[26] Z. Yuan *et al.*, "ShieldNet: Network-Level Guardrails against Emerging Supply-Chain Injections in Agentic Systems," arXiv:2604.04426v2, Dec. 2026.

[27] S. Das, "Post-Resolution Network Egress Finality," IETF Individual Internet-Draft `draft-das-agent-network-egress-finality-00`, Dec. 2026.

[28] T. Liu, "From Tool Connection to Execution Control: Benchmarking Security Invariants in MCP-Style Agent Runtimes (HCP)," arXiv:2606.29073v2, Nov. 2026.

[29] I. Santos-Grueiro, "Lingering Authority: Revocable Resource-and-Effect Capabilities for Coding Agents (PORTICO)," arXiv:2606.22504v1, Jun. 2026.

[30] N. Aerakoni, "WIRE-DIFC: Zero-Annotation Wire-Level Information Flow Control, Provider-Binding Canonicalization, and Schema-to-Kernel Sandboxing for Multi-Transport AI Agents," Zenodo Technical Report, doi: 10.5281/zenodo.24642291, Nov. 2026.

[31] C. P. Wright, M. Martino, and E. Zadok, "NCryptfs: A Secure and Convenient Cryptographic File System," in *Proc. USENIX Annual Technical Conference (USENIX ATC)*, 2003, pp. 197–210.

[32] D. D. Redell, "Naming and Protection in Extendible Operating Systems," Ph.D. dissertation, University of California, Berkeley, 1974.

[33] M. S. Miller, "Robust Composition: Towards a Unified Approach to Access Control and Concurrency Control," Ph.D. dissertation, Johns Hopkins University, 2006.

[34] R. N. M. Watson, J. Anderson, B. Laurie, and K. Kennaway, "Capsicum: Practical Capabilities for UNIX," in *Proc. USENIX Security Symposium*, 2010, pp. 29–46.

[35] A. Bittau, P. Marchenko, M. Handley, and B. Karp, "Wedge: Splitting Applications into Reduced-Privilege Compartments," in *Proc. USENIX NSDI*, 2008, pp. 309–322.

[36] S. Ghavamnia, T. Palit, S. Mishra, and M. Polychronakis, "Temporal System Call Specialization for Attack Surface Reduction," in *Proc. USENIX Security Symposium*, 2020, pp. 1749–1766.

[37] F. Roesner, T. Kohno, A. Moshchuk, B. Parno, H. J. Wang, and C. Cowan, "User-Driven Access Control: Rethinking Permission Granting in Modern Operating Systems," in *Proc. IEEE Symposium on Security and Privacy (S&P)*, 2012, pp. 224–238.

[38] P. Efstathopoulos *et al.*, "Labels and Event Processes in the Asbestos Operating System," in *Proc. ACM SOSP*, 2005, pp. 17–30.

[39] N. Zeldovich, S. Boyd-Wickizer, E. Kohler, and D. Mazières, "Making Information Flow Explicit in HiStar," in *Proc. USENIX OSDI*, 2006, pp. 263–278.

[40] M. Krohn, A. Yip, M. Brodsky, N. Cliffer, M. F. Kaashoek, E. Kohler, and R. Morris, "Information Flow Control for Standard OS Abstractions (Flume)," in *Proc. ACM SOSP*, 2007, pp. 321–334.

[41] Z. Zha, Y. Tian, and X. Wang, "Agent Smith in Action: Internet-scale, Automated Security Analysis of MCP Tools (SCAN-MCP)," arXiv:2611.36552v1 (ICSE 2027), Nov. 2026.

[42] Y. Tan *et al.*, "MCP-SandboxScan: WASM-based Secure Execution and Runtime Analysis for MCP Tools," arXiv:2601.01241v2, 2026.

[43] M. Shim, R. R. Karim, R. Jakkula, K. Zhou, X. Liu, X. E. Wang, and Z. Li, "Confuse the Model, Control the Flow: Understanding and Mitigating Privacy Leakage from LLM Agents with Information Flow Control (FlowSeal)," arXiv:2609.14003, Sep. 2026.

[44] M. Bauer, "Paranoid Penguin: An Introduction to Novell AppArmor (`aa-genprof`)," *Linux Journal*, vol. 2006, no. 148, Aug. 2006.

[45] OpenBSD Project, "`pledge(2)` and `unveil(2)` — Restrict System Operations and Parts of a Restricted Filesystem View," *OpenBSD Manual Pages*, 2015–2026.

[46] S. Smalley, C. Vance, and W. Salamon, "Implementing SELinux as a Linux Security Module (`audit2allow`)," NAI Labs Report #01-043, Dec. 2001.
