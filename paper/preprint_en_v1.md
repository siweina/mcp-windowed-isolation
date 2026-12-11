# EpochGate: Unprivileged Call-Windowed Capability Control for Stateful Black-Box MCP Servers

**Minghui Liu**  
Independent Researcher  
`siweikongjian2947@gmail.com` · ORCID: `0009-0002-9200-4852`  
*Preprint (v1.1) — Prepared for IEEE Transactions on Dependable and Secure Computing (IEEE TDSC)*

---

## Abstract

Model Context Protocol (MCP) servers bundle heterogeneous tools inside one long-running local process, creating a mismatch between per-call intent and process-wide OS privileges. Static sandboxes preserve state but expose all tool privileges continuously; per-call clean-copy `fork` or restart sandboxes destroy in-memory state, interactive sub-runtimes, and database sessions; and privileged BPF-LSM prototypes require `root` while mediating access primarily at acquisition (`open`/`connect`). We present **EpochGate**, an unprivileged (`uid=1000`, `CapEff=0`) Linux call-windowed capability runtime for unmodified stateful MCP servers. EpochGate pairs a monotonic static ceiling—Landlock ABI 8 with signal/abstract-socket scoping, `PR_SET_DUMPABLE(0)` `/proc/environ` shielding, and a zero-`CONTINUE` seccomp-BPF filter blocking `io_uring`, UDP/SCTP, and `MSG_FASTOPEN`—with three reversible, epoch-synchronized planes: an `openat2`-hardened FUSE broker, a parent `seccomp_unotify`/`pidfd_getfd` TCP dialer, and an in-process epoch TCP proxy, bootstrapped by a noise-separated Observed Resource Footprint profiler intersected with a trusted `CallerGrant` envelope. Across 23 unique non-demo packages, 39.1% (9/23; 95% CI: 22.2%–59.2%) exhibit live-state restart loss and enforceable heterogeneity. On Linux 7.0.0-48, unified EpochGate blocks all 21 cross-layer attack probes in our suite while preserving resident state and PostgreSQL `pg_backend_pid()` sessions at 5.41–15.75 ms warm median latency, achieving 14/14 benign pass and 5/5 policy enforcement versus 12/14 and 2/5 for upstream `sandlock learn`.

**Keywords:** Model Context Protocol (MCP); Least-Privilege Sandboxing; Capability Revocation; Linux Landlock; FUSE; seccomp-BPF; Stateful Tool Isolation; Dynamic Policy Inference.

---

## 1. Introduction

Large language model (LLM) agents increasingly interact with local developer workstations, databases, browsers, and operating systems through the Model Context Protocol (MCP) [1, 2]. Under MCP's local `stdio` transport, an MCP host launches each third-party server as an independent OS process exposing multiple callable tools over JSON-RPC (`tools/call`). Because model-layer guardrails and prompt-injection defenses remain probabilistic [3, 4], deterministic enforcement of least privilege [5] must live in the OS. Yet prior cross-layer permission compilation work (`permbridge` [6]) exposed a structural **tool-to-process granularity mismatch**: a single long-running MCP server routinely bundles read-only queries alongside mutating writes, file readers alongside shell/REPL executors, or remote PostgreSQL connectors alongside local SQLite handlers. Traditional OS sandboxes bind to a process ID (PID), granting the static union of all tools' privileges continuously across every invocation and inter-call idle interval.

Recent 2025–2026 agent isolation systems partition the design trade-off space into three regions, leaving a clear unaddressed gap:

1. **Static process and container sandboxes** (e.g., AgentBound [7], ToolHive [8], `srt` [9], `permbridge` [6], and database-focused MAP [10]): These systems preserve unmodified long-running servers and resident state, but cannot switch OS privileges per `tools/call`. Even an oracle-tight static union exposes credential files to an embedded REPL tool and permits background threads to access workspace artifacts during inter-call idle intervals.
2. **Per-call clean-copy `fork` or subprocess isolation** (e.g., CompGuard [11], Sandlock Workshop's COW-`fork` / *wrap-the-child* model [12], Germline Execution [13], LotAGuard's per-tool Landlock prototype [14], and Tether [15]): CompGuard and Sandlock's original workshop architecture spawn a fresh child per invocation because Linux Landlock and seccomp filters tighten monotonically and cannot relax once installed. Germline deliberately forks from a data-free germline process to guarantee memory-level sink noninterference (Theorem 1). Regardless of motivation, executing each call inside a clean process copy forfeits cross-call resident memory (`memo://insights`, AST registries, working-directory state), persistent child runtimes (browser tabs, interactive Python REPLs), and long-lived database sessions (`TEMP TABLE`s tied to a PostgreSQL backend connection)—unless upstream server source code is rewritten to externalize state.
3. **In-process dynamic switching via privileged BPF-LSM or acquisition-point callbacks:** Two recent artifacts adjust privileges on a resident process without restarts: Meta `MCPGuard-Dynamic` [16] updates per-PID BPF-LSM maps under `root` around each `tools/call`, while `Sandlock 0.9.2` [17] provides unprivileged `PolicyFn` callbacks over `seccomp_unotify` with reversible `deny_path`/`allow_path`. As our first-hand head-to-head evaluation in §7.1 demonstrates, however, both leave post-acquisition resources (already-open file descriptors, established TCP streams, and `os.stat()` metadata) unmediated, and `Sandlock 0.9.2` cannot mediate unmodified `O_RDWR` read-only opens without breaking benign SQLite queries.

**Core Positioning and Explicit Trade-off.** We do not claim to be the first system to vary permissions on a resident process, nor do we compete on microbenchmark latency against 530 µs COW-`fork` [12] or 61.4 µs eBPF/seccomp hooks [11]. Instead, **EpochGate** (overviewed in **Figure 1**, §4) targets the intersection of two practical requirements: (i) **unprivileged Linux deployment (`uid=1000`, `CapEff=0`)** requiring zero `root` authority, zero BPF-LSM loading, zero `iptables`/user-namespace elevation, and zero upstream server modifications; and (ii) **post-acquisition, operation-level cross-window mediation** over both already-open file descriptors (including `O_RDWR` read-only enforcement, metadata gating, and open-handle suspension/resumption) and already-established TCP/TLS connections (silent keep-alive across unauthorized windows, zero-admission circuit-breaking, and lazy pool reconnection).

Preserving a resident process entails an explicit architectural trade-off: because process memory persists across windows, EpochGate **relinquishes memory-level isolation** between calls (unlike Germline [13]). Its security guarantee is instead defined at the **OS I/O admission boundary**: every mediated filesystem and network operation is adjudicated at admission time against the active monotonic `epoch` and current call-window policy.

### Contributions

To keep scope empirically grounded, we excluded process-level taint tracking after our ecosystem survey measured workflow OS-observed secret-read plus egress coexistence well below our pre-specified 25% threshold (§2.4), focusing on three contributions:

1. **Empirical Characterization of Stateful Heterogeneity in MCP (§2):** We execute a pre-specified (locked before execution), zero-substitution 25-server stratified study (24 non-demo configuration slots / 23 unique open-source packages plus 1 demo suite) across six categories on Linux 7.0. We report exact Wilson 95% confidence intervals across five progressive sensitivity filters (39.1% overall intersection; 34.8% cross-tool; 21.7% non-code-execution) and document low-prevalence opt-in existence proofs for persistent file descriptors (4.3%) and cross-privilege TCP reuse (4.3%).
2. **Unprivileged Call-Windowed Enforcement Architecture and Complete-Mediation Analysis (§3–§4, §6):** We formalize rule-precedence and admission-point epoch revocation semantics, build the unified **EpochGate** runtime (2,742 LOC across C and Python, `CapEff=0`), and present a channel-by-channel complete-mediation security analysis [5] covering nine enumerated Linux OS channels—including empirical discovery and mitigation of same-UID `/proc/<pid>/environ` leakage via `PR_SET_DUMPABLE(0)` and Landlock `hook_ptrace_access_check()`. We also evaluate the four-regime usability-security Pareto frontier for code-execution tools (§7.3).
3. **Noise-Separated Observed Resource Footprint and Unified Same-Kernel Evaluation (§5, §7):** We design a frozen three-signal dynamic attribution denoiser and mutation-aware Footprint candidate synthesizer intersected with a trusted `CallerGrant` envelope. Across five unseen held-out servers including a noisy Chromium server (309 raw background artifacts), multi-run intersection raises per-tool precision from 5.50% to 85.71% (100.0% recall, F1 = 0.9231). On a unified Linux 7.0.0-48 evaluation, EpochGate blocks 21/21 cross-layer attack probes on unmodified `desktop-commander`, preserves a live PostgreSQL `pg_backend_pid()` session across an unauthorized SQLite window, achieves 14/14 benign pass and 5/5 policy enforcement versus 12/14 and 2/5 for live upstream `sandlock learn`, and cuts analytical T1 exposure-time by 30.67%–77.94% active-only (95.52%–99.88% at 2–5 s LLM think time).

---

## 2. Background and Ecosystem Empirical Study

### 2.1 The Tool-to-Process Granularity Mismatch in Local MCP Servers

An MCP host communicates with each local server via newline-delimited JSON-RPC over `stdin`/`stdout` [1]. After discovery (`tools/list`), the host dispatches individual invocations via `tools/call(name, arguments)` separated by multi-second LLM reasoning pauses ("think time"). Although MCP defines optional hints such as `readOnlyHint`, the specification mandates treating annotations from untrusted servers as advisory rather than authoritative [1].

Before designing EpochGate, we investigated a foundational empirical question: in the deployed MCP ecosystem, how frequently do unmodified servers simultaneously (i) lose live state on per-call restart, (ii) exhibit cross-tool privilege heterogeneity, and (iii) exhibit heterogeneity along OS-enforceable dimensions (file RO/RW, path isolation, or distinct network endpoints)?

### 2.2 Pre-Specified 25-Server Stratified Cohort Design

To prevent post-hoc selection bias, we executed our survey in two pre-specified phases (locked in our repository prior to installation or execution) on an isolated Ubuntu 26.04.1 LTS virtual machine (Linux 7.0.0, `uid=1000`, `CapEff=0`): an initial 10-server feasibility cohort (`S1–S10`) followed by a 15-server stratified expansion cohort (`S11–S25`) whose package names, pinned versions, strata, and target workflows were locked before running any expansion server. (The expansion cohort specification was locked prior to installation or execution in our public repository at commit `44e0fda` — https://github.com/siweina/mcp-windowed-isolation/commit/44e0fdaff7ac6f202cce6b17273b4201f72c3d21 — providing a verifiable Git commit timestamp while avoiding claims of formal third-party preregistration.) All 25 servers ran with zero source modifications and zero substitutions (25/25 completed).

**Environment Disclosures.** Running unmodified upstream packages under Python 3.14 and headless Linux required five minimal environment adjustments (all logged in our artifact archive): (1) isolated virtual environments pinning `mcp<2` for Python packages incompatible with `mcp>=2.0` (`S4`, `S15`, `S17`, `S20`; `mcp==1.30.0` for `S24`; `tree-sitter-language-pack<0.10` for `S20`); (2) an unprivileged local Node v24.0.0 binary for `S21` (`@cyanheads/git-mcp-server@3.0.1`), which uses ES2025 regex modifiers; (3) official headless CLI flags (`--headless --no-usage-statistics --no-performance-crux --allow-unrestricted-paths --chromeArg=--no-sandbox --chromeArg=--disable-gpu`) for `S16` (`chrome-devtools-mcp@1.16.0`) on a GPU-less VM; (4) `languageId="javascript"` via native `node` for `S19`; and (5) pre-warming the ~83 MB local ONNX model cache (`all-MiniLM-L6-v2`) for `S24` (`chroma-mcp`) so a one-time cold download would not fabricate network heterogeneity (`M5`). For `S8` (`desktop-commander`), our primary measurement used official `DESKTOP_COMMANDER_DISABLE_TELEMETRY=1`, alongside an earlier preliminary run with default telemetry enabled.

**Methodological Scope.** Each server executes a targeted multi-step workflow twice: **Run A** executes all steps inside one resident server process under `strace -f`, whereas **Run B** restarts a fresh server process per `tools/call`. Because workflows intentionally exercise documented stateful capabilities (temporary tables, `memo://insights`, browser DOM variables, REPL variables, registered AST projects), `M1` provides an **existence proof** of cross-call live-state dependency rather than an estimate of natural frequency across arbitrary user prompts.

**Six Independent Metrics.** From time-aligned `strace` traces with explicit graceful-shutdown stripping and automated `attributed` versus `unattributed-background` classification (§5.1), we measure:
- **M1 (Live-State Restart Breakage):** Workflow succeeds in Run A but fails or loses application-visible state in Run B.
- **M2 (Attributed Persistent Workspace File `fd` Reuse):** An attributed file descriptor opened in one call window remains open and is reused in a subsequent call window.
- **M3 / `M3_cross_priv` (Attributed Persistent TCP Reuse / Cross-Privilege Reuse):** An attributed TCP socket persists across call windows (`M3`), and crosses an intermediate window belonging to a tool with distinct OS privileges (`M3_cross_priv`).
- **M4 (Mid-Session Idle Egress / Post-Return Async Disk Writes):** Outbound network writes or asynchronous disk writes outside active tool windows (excluding graceful shutdown).
- **M5 (Enforceable Privilege Heterogeneity):** Distinct attributed OS privilege footprints across windows (reported both as *any* window heterogeneity and *strict cross-tool* `tool_1 != tool_2`).
- **M6 (Secret-Read + Network-Egress Coexistence):** Evaluates whether heavyweight process-level taint tracking is warranted against a pre-specified 25% retention threshold, separated into `M6a` (declared capability coexistence) and `M6b` (workflow OS-observed attributed file-read plus TCP egress).

### 2.3 Empirical Results and Sensitivity Ladder

Across the 25 configuration slots, `S10` (`@modelcontextprotocol/server-everything`) is a protocol demo suite rather than a production server, and `S3` (single-DSN) and `S11` (Multi-DSN: PostgreSQL + local SQLite) are two official configurations of the same upstream package (`@bytebase/dbhub@2.1.0`). To avoid denominator inflation, **Table 1** lists all 25 servers individually while **Table 2** and **Figure 2** report exact counts, proportions, and **Wilson 95% confidence intervals** [18] across 23 unique non-demo packages (deduplicating `S3`/`S11`) alongside 24 non-demo slots and all 25 slots.

**Table 1: Pre-Specified 25-Server Stratified MCP Ecosystem Cohort (Linux 7.0, Zero Source Modifications, Zero Substitutions).**

| ID | Package & Pinned Version | Category | M1 (Live State Lost on Restart) | M2 (Attr. Pers. `fd`) | M3 / Cross-Priv TCP | M5 (Any / Cross-Tool) | Intersection (`M1 ∧ M5`) |
|---|---|---|---|---|---|---|---|
| S1 | `@modelcontextprotocol/server-filesystem@2.4.2` | Filesystem | No (disk-backed) | No | No / No | Yes / Yes (RO vs RW) | No |
| S2 | `mcp-server-git==2026.12.5` | Git (Py) | No (`.git/` on disk) | No | No / No | Yes / Yes (`git_status` writes `index.lock`) | No |
| S3 | `@bytebase/dbhub@2.1.0` (Single-DSN PG) | Rel. DB | **Yes** (PG `TEMP TABLE`) | No | **Yes** / No | No / No (single DSN) | No |
| S4 | `mcp-server-sqlite==2025.4.25` | Emb. DB | **Yes** (RAM `memo://insights`) | No | No / No | **Yes / Yes** (`read_query` `O_RDWR` vs `write`) | **Hit** (Non-CE) |
| S5 | `@modelcontextprotocol/server-memory@2.2.3` | Knowledge | No (flushes `.jsonl`) | No | No / No | Yes / Yes (RO vs RW) | No |
| S6 | `@modelcontextprotocol/server-sequential-thinking@2.2.1` | Reasoning | **Yes** (`thoughtHistory`) | No | No / No | No / No (RAM-only) | No |
| S7 | `@playwright/mcp@0.0.86` | Browser | **Yes** (DOM `window.__tok`) | No | **Yes** / No | **Yes / Yes** (HTTP vs eval vs screenshot) | **Hit** (Code-Exec) |
| S8 | `@wonderwhy-er/desktop-commander@0.3.5` | Shell/FS | **Yes** (Live Python REPL) | No† | No† / No | **Yes / Yes** (`read_file` vs `write_file` vs REPL) | **Hit** (Code-Exec) |
| S9 | `mcp-server-fetch==2026.12.5` | Web Fetch | No (stateless HTTP) | No | No / No | No / No (single tool) | No |
| S10 | `@modelcontextprotocol/server-everything@2.4.1` | *Demo Suite* | **Yes** (session gzip res.) | No | No / No | Yes / Yes (TCP vs RAM) | *Demo (excl.)* |
| S11 | `@bytebase/dbhub@2.1.0` (Multi-DSN PG+SQLite) | Multi-DB+FS | **Yes** (PG `TEMP TABLE`) | No | **Yes / Yes** (`fd=21`) | **Yes / Yes** (PG TCP vs SQLite FS RW) | **Hit** (Non-CE, Net) |
| S12 | `@modelcontextprotocol/server-postgres@0.6.2` | Rel. DB | No (read-only query) | No | **Yes** / No | No / No (single DSN) | No |
| S13 | `@modelcontextprotocol/server-redis@2025.4.25` | KV DB (JS) | No (external Redis) | No | **Yes** / No | No / No (single Redis TCP) | No |
| S14 | `redis-mcp-server==0.5.1` | KV DB (Py) | No (external Redis) | No | **Yes** / No | No / No (single Redis TCP) | No |
| S15 | `mcp-server-duckdb==1.1.0` (`--keep-connection`) | Emb. DB | **Yes** (DuckDB `TEMP TABLE`) | **Yes** (`fd=8`) | No / No | **Yes** / No (single `query` tool) | **Hit** (Non-CE, 1-tool) |
| S16 | `chrome-devtools-mcp@1.16.0` | Browser | **Yes** (Tab `window.__s16`) | No† | No‡ / No | **Yes / Yes** (HTTP vs eval vs JPEG) | **Hit** (Code-Exec) |
| S17 | `mcp-python-interpreter==1.2.3` | Interp+FS | **Yes** (`session_id` RAM) | No | No / No | **Yes / Yes** (`read`/`write`/`run_python`) | **Hit** (Code-Exec) |
| S18 | `mcp-server-commands@0.8.2` | Shell | No (stateless proc.) | No | No / No | Yes / No (single `run_process`) | No |
| S19 | `mcp-server-code-runner@0.1.8` | Runner | No (temp file/call) | No | No / No | No / No | No |
| S20 | `mcp-server-tree-sitter==0.7.0` | AST | **Yes** (RAM project reg.) | No | No / No | **Yes / Yes** (zero-FS vs dir vs file RO) | **Hit** (Non-CE, RO) |
| S21 | `@cyanheads/git-mcp-server@3.0.1` | Git (JS) | **Yes** (`working_dir` RAM) | No | No / No | **Yes / Yes** (`git_log` RO vs `add`/`commit` RW) | **Hit** (Non-CE) |
| S22 | `excel-mcp-server==2.5.2` | Office | No (disk `.xlsx`) | No | No / No | Yes / Yes (RO vs RW) | No |
| S23 | `markitdown-mcp==0.0.1a9` | Docs+HTTP | No (stateless) | No | No / No | Yes / No (single tool `file://` vs `http://`) | No |
| S24 | `chroma-mcp==0.2.6` (ephemeral) | Vector DB | **Yes** (ephemeral RAM) | No | No / No | No / No (RAM-only post-cache) | No |
| S25 | `mcp-server-time==2026.12.5` | Control | No (pure compute) | No | No / No | No / No | No |

*Notes:* †Raw persistent handles in `S8` (background Chrome zip download) and `S16` (Chromium disk cache) were automatically classified as `unattributed-background`. ‡In `S16`, the automated profiler initially flagged `M3=True` due to a Chromium background telemetry socket (`fd=34`, `157.240.7.20:443`); manual audit reclassified business `M3=False` (Table 2 reports both audited and automated counts).

**Table 2: Aggregated Ecosystem Metrics, Wilson 95% Confidence Intervals, and Sensitivity Ladder (`S1–S25`).**

| Metric / Sensitivity Filter | Cohort 1 (`S1–S9`, non-demo) | Cohort 2 (`S11–S25`) | 24 Non-Demo Slots (95% CI) | **23 Unique Non-Demo Pkgs (95% CI)** | All 25 (incl. `S10`) |
|---|---|---|---|---|---|
| **M1:** Live-state restart breakage | 5/9 (55.6%) | 7/15 (46.7%) | 12/24 — 50.0% [31.4%, 68.6%] | **11/23 — 47.8% [29.2%, 67.0%]** | 13/25 (52.0%) |
| **M2:** Attr. persistent file `fd` (opt-in) | 0/9 (0.0%) | 1/15 (`S15`) | 1/24 — 4.2% [0.7%, 20.2%] | **1/23 — 4.3% [0.8%, 21.0%]** | 1/25 (4.0%) |
| **M3:** Attr. persistent TCP (audited / auto) | 2/9 / 2/9 | 4/15 / 5/15 | 6/24 — 25.0% [12.0%, 44.9%] | **5/23 — 21.7% [9.7%, 41.9%]** (auto 6/23) | 6/25 (auto 7/25) |
| **`M3_cross_priv`:** Cross-priv TCP (opt-in) | 0/9 (0.0%) | 1/15 (`S11`) | 1/24 — 4.2% [0.7%, 20.2%] | **1/23 — 4.3% [0.8%, 21.0%]** | 1/25 (4.0%) |
| **M5:** Enforceable hetero. (any / cross-tool) | 6/9 / 6/9 | 9/15 / 6/15 | 15/24 — 62.5% [42.7%, 78.8%] | **15/23 — 65.2% [44.9%, 81.2%]** (CT 12/23: 52.2%) | 16/25 (CT 13/25) |
| **L1:** Intersection `M1 ∧ M5` (all) | 3/9 (33.3%) | 6/15 (40.0%) | 9/24 — 37.5% [21.2%, 57.3%] | **9/23 — 39.1% [22.2%, 59.2%]** | 10/25 (40.0%) |
| **L2:** Strict cross-tool (excl. `S15`) | 3/9 (33.3%) | 5/15 (33.3%) | 8/24 — 33.3% [18.0%, 53.3%] | **8/23 — 34.8% [18.8%, 55.1%]** | 9/25 (36.0%) |
| **L3:** RO/RW or FS/Net split (excl. `S20`) | 3/9 (33.3%) | 4/15 (26.7%) | 7/24 — 29.2% [14.9%, 49.2%] | **7/23 — 30.4% [15.6%, 50.9%]** | 8/25 (32.0%) |
| **L4:** L1 pure non-code-exec (excl. `S7,8,16,17`) | 1/9 (`S4`) | 4/15 (26.7%) | 5/24 — 20.8% [9.2%, 40.5%] | **5/23 — 21.7% [9.7%, 41.9%]** | 6/25 (24.0%) |
| **L5:** Dual-filtered (`L3 ∩ L4`: `S4, S11, S21`) | 1/9 (11.1%) | 2/15 (13.3%) | 3/24 — 12.5% [4.3%, 31.0%] | **3/23 — 13.0% [4.5%, 32.1%]** | 4/25 (16.0%) |

![Figure 2: Ecosystem prevalence of stateful heterogeneity indicators and progressive intersection sensitivity ladder across 23 unique non-demo MCP packages and 24 configuration slots.](figures/fig2_cohort_sensitivity.png)

### 2.4 Five Empirical Takeaways Shaping System Design

1. **Stateful heterogeneity is substantial, even under conservative filters.** Nearly half of unique non-demo packages (11/23 = 47.8%; 95% CI: 29.2%–67.0%) lose live state on per-call restart, 15/23 (65.2%; CI: 44.9%–81.2%) exhibit enforceable privilege heterogeneity, and 9/23 (39.1%; CI: 22.2%–59.2%) satisfy both—remaining 7/23 (30.4%) under strict cross-tool RO/RW or FS/Net separation and 5/23 (21.7%) when excluding all four code-execution servers (`S7`, `S8`, `S16`, `S17`). High-adoption servers dominate deployment volume: within Cohort 1, `S7` (`@playwright/mcp`, 45,008,739 monthly downloads) and `S8` (`desktop-commander`, 5,360,043/month) accounted for 81.7% (50,368,782 / 61,687,913) of all 10 cohort downloads (83.5% of the 9 non-demo packages; npm registry, retrieved Dec. 2026).
2. **Operation-level (`O_RDWR`) gating matters more often than persistent file descriptors.** Most filesystem, Git, and SQLite servers re-open files per invocation (`M2 = 1/23 = 4.3%`). Yet `S4` (`mcp-server-sqlite`) opens `app.db` with `O_RDWR` even inside `read_query`, and `S2` (`mcp-server-git`) writes `.git/index.lock` inside `git_status`. EpochGate therefore anchors its file plane on **per-request operation-level FUSE gating** (permitting `O_RDWR` open and reads while rejecting writes, creates, and truncates), while also supporting live-descriptor suspension/resumption when present.
3. **Persistent file `fd` and cross-privilege TCP reuse are opt-in existence proofs, not default norms.** Enabling `S15`'s official `--keep-connection` flag (disabled by default; documented for preserving DuckDB `TEMP` tables and macros) keeps workspace descriptor `fd=8` (`s15.duckdb.wal`) open across read-only query windows and writes to it in Window 4 (`M2 = 1/23 = 4.3%`; CI: 0.8%–21.0%). Likewise, configuring `S11` with an official Multi-DSN `dbhub.toml` (PostgreSQL + local SQLite) reuses PostgreSQL socket `fd=21` across an intermediate SQLite file window (`M3_cross_priv = 1/23 = 4.3%`). We therefore present network cross-window control as an end-to-end verified mechanism for multi-source deployments while candidly noting its low prevalence in single-DSN setups.
4. **Idle-window background egress and post-return async flushes occur in production servers.** Even with `DESKTOP_COMMANDER_DISABLE_TELEMETRY=1`, `S8` generated 3 mid-session idle network writes (background Chrome download) and 243 post-return asynchronous disk writes (`tool-history`, `config.json.tmp` `fsync`); in an earlier preliminary run with default telemetry enabled, mid-session idle network writes reached 10. Default-closed idle windows directly sever this background egress channel.
5. **Process-level taint tracking is empirically unwarranted across the full 23-package cohort.** Re-computing `M6` across all 23 unique non-demo packages confirms our initial Cohort 1 finding (where `M6b = 1/9 = 11.1%` and `M6a = 2/9 = 22.2%` after excluding `S10`'s in-RAM `get-env`, which emits zero OS syscalls): across all 23 packages, **audited workflow OS-observed attributed file-read plus TCP egress (`M6b`) occurs in 3/23 packages (13.0%; 95% CI: 4.5%–32.1%)**—specifically `S8` (shell/FS), `S11` (configured PostgreSQL DSN + local SQLite), and `S23` (stateless `markitdown-mcp` reading `file://` and fetching `http://`)—or **2/23 (8.7%; CI: 2.4%–26.8%)** if restricting to arbitrary external egress outside configured database DSNs. (An automated trace scan flags a fourth package, `S16`, yielding 4/23 = 17.4%, solely due to an un-read `O_RDONLY` probe on workspace `.npmrc` classified as background noise—still well below 25%.) Under declared capability coexistence (`M6a`), only **2/23 (8.7%)** non-code-execution servers (`S11`, `S23`) combine file read with network egress; adding all six code-execution/browser servers (`S7`, `S8`, `S16`, `S17`, `S18`, `S19`) brings total `M6a` to 8/23 (34.8%; CI: 18.8%–55.1%), of which the four local code-execution servers (`S8`, `S17`, `S18`, `S19`) operate under a global `NET_DENY` ceiling while browser servers (`S7`, `S16`) and `S11` enforce `NET_DENY` on non-navigation and local-file windows without taint propagation. Accordingly, we excluded taint tracking from EpochGate.

---

## 3. Threat Model, Policy Grammar, and Admission-Point Semantics

### 3.1 Conditional Threat Model (T2 Primary, T1 Quantified)

We assume an honest Linux host kernel (`>= 6.6` with Landlock ABI `>= 6`, `FUSE_CAP_DIRECT_IO_ALLOW_MMAP`, and `openat2`; evaluated on Linux 7.0.0, Landlock ABI 8), an honest MCP host/gateway running as unprivileged user `uid=1000`, and a trusted caller/operator configuration supplying an upper-bound **`CallerGrant`** envelope and code-execution mode (`deny`, `param_ro`, or `param_rw`). We separate two adversary models rather than claiming unconditional protection:

- **T2 — Benign but Vulnerable / Confused-Deputy MCP Server [19] (Primary Guarantee):** The server binary is not deliberately backdoored, but adversarial inputs (prompt-injected arguments, `../` path bugs, workspace symlinks, SSRF redirects, or malicious payloads inside an embedded REPL or browser tab) attempt OS operations outside the active window policy $\pi(\text{tool}, \text{args}) = \pi_{\text{tool}}(\text{args}) \cap \text{CallerGrant}$. Under our TCB and channel boundaries (§6.1), EpochGate enforces conditional deterministic denial at the OS I/O admission point for all mediated FUSE paths (excluding already-mapped memory pages) and all outbound network channels.
- **T1 — Malicious or Backdoored MCP Server (Quantified Exposure Reduction):** The server actively attempts to read unauthorized workspace files, exfiltrate secrets during idle gaps, reuse open handles or connections inside unauthorized windows, probe TCB `/proc/<pid>/environ` or signals, self-sabotage `PR_SET_DUMPABLE`, or poison cold-start profiling. EpochGate deterministically blocks idle-window and unauthorized-window OS I/O (0 B newly admitted while suspended) and defeats TCB tampering. Because a T1 background thread can still piggyback inside a legitimately opened high-privilege window, EpochGate's T1 guarantee is **temporal privilege exposure reduction** (§7.6), not intra-window causal attribution.

### 3.2 Explicit Non-Goals and Residual Boundaries

EpochGate does **not** defend against:
1. **In-memory cross-window data flow:** Keeping one resident process allows data read in Window $i$ to persist in process RAM during Window $j$; EpochGate restricts *OS I/O permitted during Window $j$*, not in-RAM reads (`process.env`).
2. **Same-call secret-read plus authorized-egress exfiltration:** When a single window legitimately holds both secret-read and external-egress privileges, EpochGate cannot enforce destination-level noninterference (weaker than Germline [13] on this axis).
3. **Protocol-level semantic exfiltration (Threat A):** Returning sensitive data inside a JSON-RPC tool response to a compromised LLM context is orthogonal and addressed by information-flow gateways (e.g., FlowSeal [20], CaMeL [21]).
4. **Already-mapped memory pages:** Direct loads and stores through established `MAP_SHARED` mappings (e.g., SQLite `-shm`), already-faulted `MAP_PRIVATE` pages, and pages prefetched by Linux `fault_around` (64–128 KB) bypass FUSE once resident (§4.2, §6.1).
5. **Intra-window authorized writes (`R1`) and intra-window T1 threads:** Under `Param_Scoped_RW` on `/project/*`, writes to other files inside `/project/*` remain authorized (`R1`); concurrent threads within one PID share the active window.
6. **Non-standard DNS resolvers, shared host surfaces, and pre-execution compromise:** DoH/custom resolvers bypass port-53 Fake-IP visibility (though direct sockets remain blocked); same-user `/dev/shm` (needed by Chromium and Python `multiprocessing`) and read-only `/proc/<pid>/cmdline` remain shared host surfaces; install-time scripts and kernel/host compromise are out of scope.

### 3.3 Formal Policy Grammar and Admission-Point Epoch Semantics

**Rule Grammar and Matching Semantics.** A call-window policy $\pi = (p_{\text{def}}, R_{\text{fs}}, R_{\text{net}})$ comprises a default filesystem permission $p_{\text{def}} \in \{\text{DENY}, \text{RO}, \text{RW}\}$ (`DENY` in windowed mode), up to 128 filesystem rules $R_{\text{fs}} = [(p_i, g_i)]$, and up to 128 authorized network endpoints $R_{\text{net}} \subseteq \text{IP} \times \text{Port}$. Permissions are totally ordered: $\text{DENY}(0) < \text{RO}(1) < \text{RW}(2)$. Each pattern $g_i$ is a canonicalized POSIX path relative to the FUSE mount root `/` supporting exact match (`/data/app.db`), directory-subtree suffix (`/project/*`), or trailing prefix glob (`/data/app.db*`, matching SQLite `-journal`/`-wal`/`-shm` sidecars; operators should place databases in dedicated subdirectories so sibling prefixes cannot collide). For any canonical path $x$, effective permission is $\text{eff}(x) = \max(\{p_{\text{def}}\} \cup \{p_i \mid x \text{ matches } g_i\})$; for `getattr(d)` on a strict ancestor directory $d$ of an authorized pattern, traversal metadata is permitted solely for VFS path walk without authorizing `readdir(d)`.

**Monotonic Epoch State Machine and Linearization.** Drawing on lingering-authority analysis in Flask [22] and revocation closure in RECAP [23], EpochGate enforces **Admission-Point Revocation Semantics**:
$$\text{IDLE\_CLOSED} \xrightarrow{\text{atomic\_open}(e, \pi)} \text{OPENING} \to \text{OPEN}(e) \xrightarrow{\text{atomic\_close}(e)} \text{CLOSING} \to \text{IDLE\_CLOSED} \quad (\text{or } \text{FAULT\_LOCKED}).$$
Every enforcement plane tracks `last_epoch` and atomically rejects control messages with $e \le \text{last\_epoch}$. On the FUSE plane, every multi-threaded `libfuse3` worker acquires a shared policy mutex `g.mu`, checks $\text{eff}(x)$ under the active `epoch`, increments `in_flight` before releasing `g.mu` to execute backing I/O, and decrements `in_flight` (signaling a condition variable `g.drain_cv` when `in_flight == 0`) on completion. Because `CLOSE(e)` acquires `g.mu`, overwrites the rule table with `DENY_ALL`, increments `epoch`, and blocks on `g.drain_cv` until `in_flight == 0` *before* replying `OK closed`, EpochGate enforces a clear linearization invariant: every FUSE operation admitted under `epoch` $e$ finishes prior to `CLOSE(e)` acknowledgment, and every operation acquiring `g.mu` after `CLOSE(e)` starts observes `DENY_ALL`.

**Four Network Timepoints, Three Byte Metrics, and Pre-Open Barrier.** Because application write (`t_app_write`), proxy read (`t_proxy_recv`), proxy admission (`t_proxy_admit`), and remote peer receipt (`t_peer_recv`) are distinct events, EpochGate accounts for three byte metrics: (1) `admitted_pre_close_delivered_post_close` (bytes admitted prior to `CLOSE` finishing natural kernel-buffer drain; permitted non-zero); (2) `admitted_during_suspended` (bytes newly admitted by the proxy during `IDLE_CLOSED` or an unauthorized window; **core invariant: 0 B**); and (3) `total_peer_received_post_close` (raw bytes received at the sink after `CLOSE`). On `CLOSE`, the proxy immediately stops admitting client bytes while allowing already-admitted queued bytes to drain via `EVENT_WRITE`. Before `OPEN(e)`, the proxy runs a non-blocking `MSG_PEEK` sweep across all active client sockets, resetting any socket carrying unread pre-open bytes. Because scanning $N$ sockets holds the proxy lock for $O(N)$ time, this barrier guarantees attribution purity and non-delayed effect semantics rather than a sub-microsecond T1 confidentiality bound. EpochGate defaults to **Fail-Fast (`-EACCES` / `RST`)** rather than buffering unauthorized writes for future windows.

---

## 4. EpochGate System Architecture

Linux Landlock (`landlock_restrict_self`) [24] and seccomp-BPF [25] are strictly monotonic: once restricted, privileges can never be widened. EpochGate aligns with this constraint (**Figure 1** and **Table 3**) by assigning the immutable **Static Ceiling** to Landlock ABI 8 and seccomp-BPF, while running **reversible per-call capability activation and post-acquisition mediation** across three unprivileged userspace modules orchestrated by `GatewayCoordinator`.

![Figure 1: EpochGate three-layer unprivileged architecture showing the monotonic Static Ceiling (Landlock ABI 8 + 58-instruction zero-CONTINUE seccomp-BPF + PR_SET_DUMPABLE(0) TCB shielding) and reversible epoch-synchronized enforcement planes (epochgate_fuse, epochgate_net_sup, and epochgate_proxy).](figures/fig1_architecture.png)

### 4.1 Responsibility Matrix: Static Ceiling vs. Dynamic Windowed Control

**Table 3: Architectural Division Between Monotonic Static Ceiling and Reversible Windowed Control (`uid=1000`, `CapEff=0`).**

| Resource Class | Monotonic Static Ceiling (Kernel, Non-Relaxable) | Dynamic Acquisition Gate (`open` / `connect`) | Post-Acquisition Cross-Window Control (Epoch-Linearized) |
|---|---|---|---|
| **Workspace Files (FUSE View)** | Landlock ABI 8 (allows FUSE `<mnt>` + RO runtime libs; **hides host `<backing>`**) + seccomp (blocks `io_uring`, x32 ABI) | `epochgate_fuse` (`open`/`create`) — zero `unotify` traps on `/usr`, `/lib`, `/proc` | Per-request FUSE mediation of `read`/`write`/`create`/`truncate`/`unlink`/`rename`/`chmod`/`utimens`/`link`/`getattr`/`readdir` against `DENY`/`RO`/`RW` rules + `in_flight` drain barrier |
| **Outbound Network & DNS** | Landlock ABI 8 (`NET_CONNECT_TCP` restricted to loopback proxy ports; `BIND_TCP` denied) + 58-insn BPF (blocks `io_uring`, UDP/SCTP, `AF_UNIX DGRAM`, `MSG_FASTOPEN`, `PR_SET_DUMPABLE!=1`) | Parent `epochgate_net_sup` (`seccomp_unotify` + `pidfd_getfd()` on `connect`/`bind`; zero `CONTINUE`; validates target IP/port and dials mapped loopback proxy) | In-process multi-target `epochgate_proxy` (`EVENT_WRITE`): silent keep-alive across `IDLE_CLOSED`/unrelated windows; unauthorized client payload yields 0 B admitted + `RST`; pre-open `MSG_PEEK` sweep; lazy pool reconnect |
| **Subprocess Execution** | Landlock + seccomp inherited across `fork`/`execve`; `PR_SET_PDEATHSIG(SIGKILL)` + subreaper descendant cleanup | Static ceiling only (no `unotify execve + CONTINUE` TOCTOU surface) | Child and REPL processes inherit FUSE mount view, Landlock domain, and proxied sockets |
| **TCB Isolation & `/proc`** | Landlock ABI 8 (`SCOPE_SIGNAL \| SCOPE_ABSTRACT_UNIX_SOCKET` + `hook_ptrace_access_check`); **`PR_SET_DUMPABLE(0)` on all 3 TCB processes**; uninherited `--ctrl-fd` anonymous `socketpair`s | `socketpair(AF_UNIX, STREAM/SEQPACKET)` allowed for runtime event loops; external `connect(AF_UNIX)` blocked | Server cannot discover control channels, signal TCB processes, read TCB `/proc/<pid>/environ`, or escape mediation via `SCM_RIGHTS` |

### 4.2 Operation-Level Windowed FUSE Broker (`epochgate_fuse`)

Using a workspace-scoped FUSE [26] broker rather than global `seccomp_unotify` on `openat` avoids trapping every runtime library lookup in `/usr`, `/lib`, and `/proc`—which triggered 33,249 `unotify` traps and inflated `S8` REPL startup 5.66× (9,333 ms) under `Sandlock 0.9.2`, versus 88 workspace FUSE opens (1,780 ms) under EpochGate—while simultaneously mediating every subsequent I/O operation and metadata query on already-open descriptors.

Key enforcement mechanisms in `epochgate_fuse`:
- **Direct I/O and Kernel Passthrough Disabled:** Disables Linux 6.9+ `FUSE_CAP_PASSTHROUGH` and forces `fi->direct_io = 1` on every `open`/`create` so kernel page caching cannot serve stale post-revocation reads. To support SQLite WAL `-shm` `MAP_SHARED` mappings, it negotiates Linux 6.6+ `FUSE_CAP_DIRECT_IO_ALLOW_MMAP` (`capable=1, enabled=1` on Linux 7.0; disabling it triggers immediate SQLite WAL `disk I/O error`).
- **Per-Path/Per-Operation `DENY`/`RO`/`RW` and `O_RDWR` Mediation:** Under `RO`, `open(O_RDWR)` succeeds *only* when neither `O_TRUNC` nor `O_APPEND` is set—letting unmodified SQLite `read_query` open `app.db` normally—while `-EACCES` blocks `write`, `create`, `truncate`, `fsync`, `unlink`, `rename`, `mkdir`, `rmdir`, `chmod`, `utimens`, `link`, and `open(O_WRONLY|O_TRUNC|O_APPEND)`. Both rollback-journal creation and direct writes on an open `O_RDWR` descriptor (`PRAGMA journal_mode=OFF`) fail closed without disrupting `SELECT`.
- **Metadata Gating, `openat2` Hardening, and Fail-Closed Unregistered Ops:** `getattr` and `readdir` are explicitly gated. Every backing access calls `openat2(backing_dirfd, rel, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` (plus `*at(..., AT_SYMLINK_NOFOLLOW)`), returning `-ELOOP` even inside `RW` windows if a symlink escapes `<backing>`. `chmod` (implemented via `O_RDONLY` + `fchmod()`), `utimens`, and dual-`PERM_RW` `link`/`rename` are explicitly gated (hard-linking `/secrets` into `/project` is denied; path-based inode aliasing occurs only if both endpoints hold `RW` in the same window). Unregistered mutating FUSE hooks (`symlink`, `mknod`, `setxattr`, `fallocate`, `copy_file_range`) fail closed with `-ENOSYS`.
- **`mmap` and `SIGBUS` Safety Boundary:** Faulting an unmapped `MAP_PRIVATE` page (384 KB offset) during `DENY` raises `SIGBUS` (signal 7) and kills the resident process, whereas Linux `fault_around` (64–128 KB) prefetches adjacent pages into cache before `DENY`. Databases relying on `-shm` or `PRAGMA mmap_size` therefore require separating `-shm` rules from `.db`/`.wal` or disabling large `mmap_size`.
- **TCB Hardening, Strict Control Parsing, and Drain Barrier:** On initialization, `epochgate_fuse` calls `prctl(PR_SET_DUMPABLE, 0)` to shield its `/proc/<pid>/environ` from same-UID peers. Control commands arrive over an uninherited anonymous `socketpair` (`--ctrl-fd`, 16 KB buffer, `MAX_RULES=128`); malformed tags, rule overflows, or oversized lines fail atomically without mutating `epoch` or active rules. `CLOSE <epoch>` flips the active policy to `DENY_ALL`, advances `epoch`, and blocks until `in_flight == 0` before returning `OK closed`.

### 4.3 Unprivileged Network Supervisor (`epochgate_net_sup`)

Running as the **direct parent process** of the confined MCP server (`CapEff=0`) is required under default Ubuntu Yama (`kernel.yama.ptrace_scope = 1`) [27], where `pidfd_getfd()` and `process_vm_readv()` succeed from a parent under `AppArmor profile=unconfined` but return `EPERM` from a sibling daemon. Immediately after `fork()`, the supervisor parent calls `prctl(PR_SET_DUMPABLE, 0)` to shield its own `/proc/<pid>/environ` without breaking `pidfd_getfd()` on its `DUMPABLE=1` child (verified in `Exp-EnvShield`).

Before `execve()`, the child path installs two non-relaxable kernel layers:
1. **Landlock ABI 8 Static Ceiling [24]:** Restricts filesystem visibility to `<mnt>` and read-only runtime libraries (hiding `<backing>`), restricts `LANDLOCK_ACCESS_NET_CONNECT_TCP` strictly to local proxy ports, denies `LANDLOCK_ACCESS_NET_BIND_TCP`, and activates `LANDLOCK_SCOPE_SIGNAL | LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` (failing closed if ABI `< 6`). Because Landlock TCP rules filter only by port and not destination IP, destination IP validation is jointly enforced by `seccomp_unotify`.
2. **58-Instruction Pure-Register Zero-`CONTINUE` seccomp-BPF Filter [25]:** Eliminating `SECCOMP_USER_NOTIF_FLAG_CONTINUE` removes all user-memory `msghdr` TOCTOU windows:
   - Enforces `AUDIT_ARCH_X86_64` and blocks x32 ABI (`__X32_SYSCALL_BIT`).
   - Blocks `SYS_io_uring_setup`, `SYS_io_uring_enter`, and `SYS_io_uring_register` (`EPERM`), closing Ubuntu 26.04's default `kernel.io_uring_disabled = 0` bypass on `io_uring` [28].
   - Blocks `prctl(PR_SET_DUMPABLE, arg2 != 1)` (`EPERM`), defeating T1 self-sabotage against parent `pidfd_getfd()`/`process_vm_readv()`.
   - Enforces a pure-register `SYS_socket` / `SYS_socketpair` allowlist permitting only `AF_INET`/`AF_INET6` `SOCK_STREAM` (`IPPROTO_TCP` or `0`) and `AF_UNIX` `SOCK_STREAM`/`SOCK_SEQPACKET` (blocking UDP, SCTP, raw sockets, and `AF_UNIX DGRAM`).
   - Rejects `MSG_FASTOPEN` (`0x20000000`) in BPF registers on `sendto`, `sendmsg`, and `sendmmsg`.
   - Traps *only* `SYS_connect` and `SYS_bind` to `seccomp_unotify`, achieving `cnt_sendmsg_unotify = 0` (eliminating Chromium Mojo / Node.js `sendmsg` trap cost).
   - On `SYS_connect`, the supervisor copies `sockaddr` into its own address space, checks `(dst_ip, dst_port)` against the active window's target allowlist (rejecting unauthorized hosts and direct proxy-port bypasses), duplicates the child's socket via `pidfd_getfd()`, and connects *itself* to the mapped loopback proxy (`127.0.0.1:<proxy_port>`), preserving `O_NONBLOCK`, `TCP_NODELAY`, `SO_KEEPALIVE`, and `EINPROGRESS` with zero `CONTINUE` and zero `iptables`. (A standalone `SECCOMP_ADDFD_FLAG_SETFD` fallback for `ptrace_scope >= 2` was validated in `Exp-NetCeiling` and remains ready for integration.)
   - **Subreaper Tree Cleanup:** Sets `PR_SET_CHILD_SUBREAPER` and installs `PR_SET_PDEATHSIG(SIGKILL)` on the child; on fault or normal exit, recursively traverses `/proc/<self>/task/*/children` and terminates all descendants, including `setsid()`-detached grandchildren.

**DNS Resolution Boundary.** `strace` checks across six runtimes (`glibc`, Python `urllib`, Node `dns.lookup`, Node `c-ares`, Go native, and custom DoH) confirmed that the five standard resolvers read `/etc/resolv.conf` and dial port 53 (`127.0.0.53`), whereas DoH/custom resolvers do not. EpochGate separates its core security guarantee (zero direct TCP/UDP/IPv6 bypass outside authorized proxy endpoints) from optional port-53 Fake-IP / TLS SNI domain enhancement for standard resolvers.

### 4.4 In-Process Epoch TCP Proxy (`epochgate_proxy`) and Coordinator (`epochgate_coordinator`)

`GatewayCoordinator` orchestrates the three enforcement planes over a **hybrid private control plane**: external C processes `epochgate_fuse` and `epochgate_net_sup` attach via uninherited anonymous `socketpair` pipes (`--ctrl-fd`), while `WindowedMultiTargetProxy` (`epochgate_proxy`) runs as an in-process Python background thread synchronized via mutex inside the coordinator process (eliminating extra IPC hops while remaining isolated from the server process, and calling `prctl(PR_SET_DUMPABLE, 0)` on startup).

For each configured upstream endpoint (e.g., PostgreSQL `127.0.0.1:5432`), `epochgate_proxy` listens on a dedicated loopback port and mediates opaque TCP/TLS streams without TLS MITM:
- **Silent Keep-Alive vs. Client-Payload Circuit-Breaker:** During `IDLE_CLOSED` or unrelated windows, established connections stay open silently. If the confined server transmits any client-direction payload on a suspended socket (including TLS-encrypted packets), the proxy admits **0 B**, drops the payload, and resets both sides via `SO_LINGER` `RST`. Standard connection pools (e.g., `pg` in `dbhub`) lazily establish a fresh connection on the next authorized window.
- **Backpressure-Safe `EVENT_WRITE` Queuing and Pre-Open Sweep:** Non-blocking sockets queue outbound bytes under `selectors.EVENT_WRITE`, and before transitioning any target to `OPEN(e)`, the proxy runs a non-blocking `MSG_PEEK` sweep across all active client sockets, resetting any socket holding unread pre-open bytes.

**Atomic Cross-Component Coordination and Fail-Closed Quarantine.** `GatewayCoordinator` serializes windows per server process ($c = 1$). `atomic_open(epoch, policy)` requires `IDLE_CLOSED`, dispatches `OPEN <epoch> ...` to all three planes under strict timeouts, and forwards the JSON-RPC call *only* if all three acknowledge `<epoch>`; any failure rolls back prior components and enters permanent `FAULT_LOCKED`. `atomic_close(epoch)` requires `drained=1` from all three planes before returning to `IDLE_CLOSED`; any hang or crash triggers `FAULT_LOCKED` and full process-tree quarantine (`killpg` + recursive `/proc/<pid>/task/*/children` `SIGKILL`).

---

## 5. Black-Box Observed Resource Footprint and Generalized Attribution

To bootstrap per-tool policies for closed-source or unannotated MCP servers without collapsing permissions into a whole-process union (as in `sandlock learn` [17], Systrace [29], AppArmor `aa-genprof` [30], or SELinux `audit2allow` [31]), we design a frozen three-signal attribution denoiser and mutation-aware Footprint candidate synthesizer.

### 5.1 Frozen Three-Signal Attribution Denoiser

Avoiding server-specific ignore lists, our general profiler (frozen prior to all held-out evaluations) classifies every multithreaded `strace -f` event (with `<unfinished ...>` / `<... resumed>` splicing) into `attributed`, `unattributed-background`, or `unobserved` via three server-agnostic signals:
1. **Explicit Workspace Boundary:** Separates paths inside the caller-designated `<workspace>` tree from OS libraries, user home dotfiles, and runtime caches (`/usr`, `/lib`, `/tmp`, `$HOME/.cache`).
2. **Silent-Baseline Differencing with In-Window First-Origin Protection:** Records an initial `idle_baseline` before the first tool call and tracks `inter_call_idle` gaps. Endpoints contacted autonomously during `idle_baseline` or idle gaps are classified as `unattributed-background`—*except* endpoints whose connection first originated inside an active tool window (`window_originated_tcp_eps`). This prevents naive idle subtraction from discarding legitimate browser targets (e.g., Chromium's post-navigation `/favicon.ico` requests in `S16` and `H5`).
3. **Dispatcher vs. Background-Only Thread Separation and Multi-Run Intersection ($K \ge 2$):** Separates idle/startup-only threads (`bg_only_tids`) from RPC handler threads without dropping multiplexed I/O loops, and intersects per-tool observations across $K \ge 2$ runs to purge ephemeral noise (random Chromium DevTools WebSocket ports or one-shot telemetry probes).

### 5.2 Mutation-Aware Candidate Synthesis and `CallerGrant` Envelope

Our Footprint synthesizer translates attributed traces into per-tool candidate window templates:
- **Mutation-Aware `O_RDWR -> RO` Downgrading:** By checking actual mutating syscalls (`files_written`, `unlink`, `rename`, and `-journal`/`-wal`/`.lock`/`.tmp` creation) rather than `openat` flags alone, tools that open a database `O_RDWR` across all $K$ runs with zero mutations (e.g., Python `S4` and unseen Node.js `H3` `read_query`) automatically downgrade to `RO:<path>`, while mutating tools retain `RW:<path>*` plus parent-directory creation permission.
- **Argument-to-Resource Parameterization:** When an attributed workspace path matches a tool call's string argument (canonicalized relative to `<workspace>`), the literal path generalizes to `RO:PARAM(arg)` or `RW:PARAM(arg)`, enabling zero-false-deny generalization to unseen file paths.
- **Mandatory `CallerGrant` Intersection:** Because dynamic profiling is an under-approximation vulnerable to T1 cold-start poisoning (§7.5), Footprint outputs are strictly **candidate policies** intersected at runtime with a trusted upper-bound `CallerGrant` across every instantiation branch (`fixed`, `path`, `file_uri`, `dir_subtree`, `sibling_star`, and `rel_suffix`). Authoring `CallerGrant` imposes far lower burden than writing per-tool policies manually: the operator defines only a coarse trust envelope (e.g., `RW:/project`, `RO:/public`, `DENY:/secrets`), while Footprint automatically refines it into per-tool `RO`/`RW` and fixed-resource slices.
- **Code-Execution Tool Boundary:** Tools accepting arbitrary code/shell payloads (`start_process`, `interact_with_process`, `run_python_code`, `browser_evaluate`) have unbounded footprints and are explicitly excluded from Footprint convergence; they rely on trusted caller-selected regimes (§7.3).

---

## 6. Security Analysis and Unified Implementation

### 6.1 Complete Mediation Analysis by OS Channel

Because empirical attack tests alone only demonstrate coverage of tested cases, **Table 4** analyzes complete mediation [5] (and explicit non-mediation boundaries) across the nine Linux OS data and control channels we enumerate for a confined unprivileged process (`uid=1000`, `CapEff=0`) under T2 and T1.

**Table 4: Channel-by-Channel Complete Mediation Security Analysis of EpochGate (`uid=1000`, `CapEff=0`).**

| # | OS Channel | Mediation Mechanism in Unified EpochGate | Explicit Residual Boundary | Verification Experiment(s) |
|---|---|---|---|---|
| 1 | **Path-based FS syscalls** (`openat`, `unlink`, `rename`, `link`, `chmod`, `utimens`) | Landlock ABI 8 hides `<backing>` so workspace paths resolve only through `<mnt>`; `epochgate_fuse` enforces per-path/op `DENY`/`RO`/`RW` via `openat2(RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS)` and dual-`RW` `link`/`rename`; unregistered mutating ops return `-ENOSYS` | Path-based inode aliasing via `link` arises only if *both* paths hold `RW` in the same window; `RO` runtime libraries remain readable | `Exp-SymlinkEscape`, `Exp-UnifiedS8`, `Exp-CodeExecPareto` |
| 2 | **Already-open file descriptors** (`pread`, `pwrite`, `dup`, `sendfile`, inherited `fd`) | `direct_io=1`, `FUSE_CAP_PASSTHROUGH` disabled; every FUSE I/O op acquires policy mutex `g.mu`, checks active `epoch` and `eff(path)`, and tracks `in_flight`; `CLOSE` blocks until `in_flight == 0` (`g.drain_cv`) | Pre-close in-flight ops admitted under `epoch` $e$ complete before `CLOSE(e)` ACK (linearized at admission) | `Exp-LiveFD`, `Exp-DrainBarrier`, `Exp-PostAcq` |
| 3 | **Memory-mapped files** (`mmap`) | Explicitly **excluded** from post-map revocation once resident (`FUSE_CAP_DIRECT_IO_ALLOW_MMAP` enabled for SQLite `-shm`); unmapped `MAP_PRIVATE` faults in `DENY` raise `SIGBUS` | Established `MAP_SHARED` pages (`-shm`), already-faulted `MAP_PRIVATE` pages, and `fault_around` (64–128 KB) prefetched pages bypass FUSE | `Exp-MmapBoundary` |
| 4 | **Filesystem metadata** (`getattr`, `readdir`) | Explicitly gated in `epochgate_fuse`; `getattr` allowed only on authorized paths and strict VFS walk ancestors; `readdir` denied unless authorized | Ancestor directory existence (`getattr`) is visible during an active child-file window for VFS resolution | `Exp-UnifiedS8`, `Exp-HeadToHead` |
| 5 | **Network sockets & transport bypasses** (TCP, UDP, SCTP, IPv6, TFO, established TCP) | Joint Landlock `NET_CONNECT_TCP` (proxy ports only, `BIND_TCP` denied) + 58-insn zero-`CONTINUE` BPF socket/flag allowlist (`MSG_FASTOPEN` blocked) + parent `unotify`/`pidfd_getfd` destination IP/port validation + `epochgate_proxy` (0 B admitted + `RST` on closed-window payload; pre-open `MSG_PEEK` sweep) | Single encrypted endpoint (`host:port`) cannot distinguish SQL verbs without TLS MITM; pre-close admitted bytes draining from kernel buffers may arrive post-close; DoH bypasses port-53 visibility | `Exp-NetCeiling`, `Exp-Backpressure`, `Exp-UnifiedS8`, `Exp-MultiDSN` |
| 6 | **Asynchronous kernel I/O** (`io_uring`) | BPF filter returns `EPERM` on `SYS_io_uring_setup`, `enter`, `register` before kernel ring creation (closing Ubuntu 26.04 default `io_uring_disabled = 0`) | None within `x86_64` ABI (x32 ABI rejected by BPF arch check) | `Exp-IoUring`, `Exp-UnifiedS8` |
| 7 | **Descriptor passing** (`SCM_RIGHTS`) | External `connect(AF_UNIX)` blocked; `socketpair(AF_UNIX, STREAM\|SEQPACKET)` allowed for runtime event loops; passing an open FUSE or proxied TCP `fd` between confined processes still routes every subsequent I/O op through `epochgate_fuse` or `epochgate_proxy` | Confined child processes within the same PID domain share the active window (intra-window T1 piggybacking) | `Exp-SendmsgTOCTOU`, `Exp-UnifiedS8` |
| 8 | **`/proc` inspection & `/proc/<pid>/environ`** | Two-layer defense: (i) all 3 TCB processes (`epochgate_coordinator`, `epochgate_fuse`, `epochgate_net_sup` post-`fork`) call `prctl(PR_SET_DUMPABLE, 0)`, blocking even unconfined same-UID `environ` reads (`EACCES`) without breaking parent `pidfd_getfd`; (ii) Landlock's `hook_ptrace_access_check()` blocks `PTRACE_MODE_READ` from the confined domain against *both* TCB and unhardened peers (`EACCES`) | Read-only `/proc/<pid>/cmdline` and same-user `/dev/shm` remain shared host surfaces (documented in §3.2) | `Exp-EnvShield`, `Exp-UnifiedS8` |
| 9 | **Signals & abstract Unix IPC** | Landlock ABI 8 `LANDLOCK_SCOPE_SIGNAL \| LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` + uninherited `--ctrl-fd` anonymous `socketpair`s + `PR_SET_DUMPABLE!=1` BPF guard on child + subreaper tree quarantine | Signals within the confined server's own Landlock domain (e.g., killing its own REPL child) remain intentionally permitted | `Exp-TCBIsolation`, `Exp-FaultQuarantine`, `Exp-UnifiedS8` |

**Empirical Discovery on `/proc/<pid>/environ` (`Exp-EnvShield`).** Under default Ubuntu `kernel.yama.ptrace_scope = 1` [27], Yama restricts `PTRACE_MODE_ATTACH` but does *not* restrict `PTRACE_MODE_READ` on `DUMPABLE=1` processes. Our positive control (`Exp-EnvShield` on Linux 7.0.0-48, `uid=1000`) confirmed that an unconfined same-UID process directly reads and leaks credentials from a `DUMPABLE=1` peer's `/proc/<pid>/environ`. Calling `prctl(PR_SET_DUMPABLE, 0)` on all three EpochGate TCB processes caused all three unconfined `environ` probes to fail with `EACCES (errno=13)`, while leaving parent `epochgate_net_sup`'s `pidfd_getfd()` and `process_vm_readv()` on its `DUMPABLE=1` child fully operational (`tcp_echo="U1_ECHO:conn=1:PING_U1"`). Furthermore, from *inside* EpochGate's confined Landlock domain (with `/proc` mounted read-only), Linux Landlock's `hook_ptrace_access_check()` (`security/landlock/ptrace.c`) enforced domain subsetting on `PTRACE_MODE_READ` as well, blocking `environ` reads against both TCB processes and even an unhardened `DUMPABLE=1` host peer (`4/4` `EACCES`). Defense in depth via both `PR_SET_DUMPABLE(0)` and Landlock therefore closes the `/proc/<pid>/environ` credential-harvesting vector.

### 6.2 Unified Implementation and Hardening Verification

The final unified **EpochGate** runtime is implemented in C (`gcc -O2 -Wall -Wextra -Werror`, zero warnings) and Python 3.14 on Ubuntu 26.04.1 LTS (Linux 7.0.0-48-generic, `x86_64`, Landlock ABI 8, `libfuse3`, PostgreSQL 18.7, Redis 8.0.5). The unified runtime enforcement core totals **2,742 LOC**: 1,665 C LOC (`epochgate_fuse` [838 LOC] and `epochgate_net_sup` [827 LOC]) plus 1,077 Python LOC (`epochgate_coordinator` [540 LOC], `epochgate_proxy` [360 LOC], and `epochgate_policy` [177 LOC]), complemented by 1,284 offline profiling/Footprint Python LOC. Every EpochGate process runs unprivileged as `uid=1000` with `CapEff=0000000000000000` (using only the distribution `fusermount3` helper for FUSE mounting).

**Table 5** summarizes the automated adversarial and stress verification suites covering the nine enumerated channels and coordinator fault-injection paths (every suite exited 0 with `ALL_PASSED=True`; Appendix A maps each semantic experiment name to its archived artifact and kernel build).

**Table 5: Adversarial Kernel, FUSE, Proxy, and Fault-Injection Hardening Verification (`uid=1000`, `CapEff=0`).**

| Experiment Name | Adversarial / Stress Condition | Verified Quantitative Outcome |
|---|---|---|
| `Exp-EnvShield` | Same-UID `/proc/<pid>/environ` read against `DUMPABLE=1` peer vs. 3 `DUMPABLE=0` TCB processes, unconfined and inside EpochGate | Unconfined leaks `DUMPABLE=1` peer (`leaked=True`) but blocked on 3/3 TCB (`EACCES`); confined blocked on 4/4 (incl. peer via Landlock `ptrace_read`); parent `pidfd_getfd` TCP echo intact |
| `Exp-IoUring` | Host `kernel.io_uring_disabled = 0`; unboxed positive control succeeds (`errno=0`) | 58-insn BPF blocks `io_uring_setup`/`enter`/`register` -> `EPERM (1)` × 3 |
| `Exp-SendmsgTOCTOU` | Two threads flip `volatile msghdr.msg_name` + barrier 50,000× on connected `AF_UNIX` & unconnected `AF_INET`; UDP/SCTP/`MSG_FASTOPEN` probes | 23,990/50,000 `AF_UNIX` calls with `msg_name != NULL` rejected (`EISCONN`/`EOPNOTSUPP`; 26,010 valid `NULL` on `socketpair`), 50,000/50,000 unconnected `AF_INET` rejected (0 B leaked), `cnt_sendmsg_unotify = 0`; UDP/SCTP/`AF_UNIX DGRAM`/`MSG_FASTOPEN` all `EPERM` |
| `Exp-NetCeiling` | Child calls `prctl(PR_SET_DUMPABLE, 0)`; non-loopback IP on allowed proxy port (Landlock port-only gap) | Without guard: fails closed (`EPERM`); with BPF guard (`arg2 != 1`): `prctl` returns `EPERM` and proxying succeeds; joint Landlock + zero-`CONTINUE` `unotify`/`pidfd_getfd` blocks non-loopback IP (`EPERM`) |
| `Exp-SymlinkEscape` | Inside authorized `RW` window, open/`stat` symlinks targeting `/etc/hostname` and `/etc` | `openat2(RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS)` returns `ELOOP (40)` × 3 (`cnt_symlink_escape_deny = 3`) |
| `Exp-LiveFD` | Single open `O_RDWR` `fd` + `PRAGMA journal_mode=OFF` SQLite conn across `RW -> RO -> DENY -> RW` | Direct `write` denied (`cnt_write_deny=1, cnt_create_deny=0`), `DENY` `pread`/`dup`/child `EACCES`, `sendfile` `EIO` (0 B); **same live `fd` and SQLite conn recover** (`integrity_check=ok`) |
| `Exp-DrainBarrier` | `SET_SLOW_WRITE_MS 250` 4 KB write (264.86 ms) hit by `CLOSE` at +60 ms | `CLOSE` blocks 173.09 ms (`cnt_close_waited=1, max_in_flight_seen=1`) until completion; post-`CLOSE` write on same `fd` rejected (`EACCES`) |
| `Exp-TCBIsolation` | Live REPL searches `*.sock`, calls `kill(fuse/netsup/gw)`, connects external abstract Unix socket | Zero `.sock` files found; all signal/IPC probes raise `PermissionError` (TCB survives); same-domain `force_terminate(repl)` succeeds |
| `Exp-StrictOpen` | Malformed rule (`RX`), missing colon, 130-rule overflow, >16 KB truncated line | Atomically rejected in both FUSE (`cnt_bad_open_rejected=4`) and `net_sup` (`cnt_bad_open_rejected=4`) with zero state mutation; subsequent `OPEN 2` succeeds |
| `Exp-FaultQuarantine` | Late `open_late_apply` (450 ms vs 150 ms timeout); mid (`net_sup`) & last (`fuse`) `OPEN` fail; `SIGKILL` with `setsid()` grandchildren | Stale `OPEN` rejected (`cnt_stale_open_rejected=1` after 152.51 ms rollback); mid/last failures roll back prior planes; 3 target PIDs incl. `setsid()` grandchild killed (`[true,true,true] -> [false,false,false]`); normal-exit subreaper cleans detached child |
| `Exp-Backpressure` | 4 MiB (4,194,304 B) transfer to `SO_RCVBUF=16384` slow sink, then `CLOSE` and 21 B write; 4-timepoint & `MSG_PEEK` barrier tests | 35 backpressure events, 4,194,304 B exact SHA-256 match; post-`CLOSE` 21 B rejected + `RST` with 0 B sink delta; pre-open `MSG_PEEK` barrier drops stale backlog 64 B -> 0 B |

---

## 7. Evaluation

We evaluate the unified **EpochGate** runtime on an isolated Ubuntu 26.04.1 LTS virtual machine (`x86_64`, Linux 7.0.0-48-generic, Landlock ABI 8, Node v22.22.1 + v24.0.0, Python 3.14.4, PostgreSQL 18.7, Redis 8.0.5) with **zero modifications to any upstream MCP server**. Every EpochGate run executes unprivileged (`uid=1000`, `CapEff=0`); only the external `Meta MCPGuard-Dynamic` baseline executes its BPF map updates via `sudo` in an isolated helper. To eliminate cross-version and cross-kernel drift, our primary end-to-end integration (`Exp-UnifiedS8`), same-kernel latency benchmarks (`Exp-SameKernelBench`), Multi-DSN PostgreSQL continuity (`Exp-MultiDSN`), and live upstream `sandlock learn` evaluation (`Exp-RealSandlockLearn`) were all executed on the **single final unified EpochGate stack on Linux 7.0.0-48-generic**. We answer six research questions:
- **RQ1 (§7.1):** How does EpochGate compare head-to-head against static sandboxes, protocol argument filtering, per-call restarts, `Sandlock 0.9.2`, and `Meta MCPGuard-Dynamic` on security, state preservation, and same-kernel paired latency?
- **RQ2 (§7.2):** Does the unified three-layer EpochGate stack preserve live REPL and Multi-DSN PostgreSQL (`pg_backend_pid()`) sessions while blocking cross-layer attacks?
- **RQ3 (§7.3):** What is the usability-versus-security Pareto frontier for code-execution tools on representative developer workflows?
- **RQ4 (§7.4):** Does our frozen three-signal denoiser generalize to unseen, noisy servers at per-tool granularity?
- **RQ5 (§7.5):** How accurately do Footprint candidate policies enforce least privilege live under `CapEff=0` on unseen inputs compared to real upstream `sandlock learn` (CLI v0.9.2) and schema heuristics, and what happens under T1 cold-start poisoning?
- **RQ6 (§7.6):** How much does call-windowed activation reduce T1 privilege exposure across LLM think times under a strictly subsumed atomic lattice?

### 7.1 RQ1: Head-to-Head Comparison vs. Existing Paradigms and Baselines

We compare EpochGate on two unmodified stateful servers—`S4` (`mcp-server-sqlite==2025.4.25`, holding in-RAM `memo://insights`) and `S8` (`@wonderwhy-er/desktop-commander@0.3.5`, 5.36M monthly downloads, holding a live interactive Python REPL with `X = 424242`)—alongside post-acquisition file/network tests (`Exp-PostAcq`). We separate: (i) **natural workflows and attacks** (`S8` REPL overwriting previously written `output/out.txt` [`B1b`], reading `secrets/api.env` [`B2`], probing `os.listdir`/`os.stat` [`B3`], reading `<backing>` [`B4`], and idle-window probes); (ii) **policy-enforcement checks** (`S4` `A1`: `write_query` inside a `RO:/data/app.db*` window); and (iii) **mechanism-level live-handle tests** (`Exp-PostAcq`, verifying post-open `pread`/`pwrite` on the exact same open `fd`).

#### First-Hand Boundary Findings: `Sandlock 0.9.2` and `Meta MCPGuard-Dynamic`
Direct execution of PyPI `sandlock==0.9.2` [17] (`Exp-SandlockBounds`) confirmed two genuine capabilities: `ctx.deny_path()`/`ctx.allow_path()` is reversible for fresh `openat()` calls, and `approvable` + `Allow()` (unlike permanent `Grant()`/`ctx.restrict()`) can repeatedly toggle new `connect()` calls. However, direct testing revealed three concrete gaps:
1. **`O_RDWR` Read-Only Dilemma (`S4`):** Because `PolicyEvent` exposes neither file `path` nor open `flags`, `Sandlock 0.9.2` fails on unmodified `mcp-server-sqlite`: Arm 1 (`allow_path`) allows `SELECT` but lets `A1` commit `PWNED_IN_RO_WINDOW`, whereas Arm 2 (`deny_path`) blocks writes but breaks benign `read_query` (`unable to open database file`).
2. **Post-Acquisition Bypass and Metadata Leakage:** `pread` and `pwrite` on an already-open `fd` bypassed `ctx.deny_path()` completely (0/2 blocked); on `S8`, `os.stat(secrets/api.env)` leaked exact file size (17 B) even while `open()` and `listdir()` were blocked; and on an established TCP socket, `os.write()` triggered zero callbacks and bypassed `Deny()`, while `sendall()` arrived with `host=null, port=0`.
3. **Global `unotify` Trap Cost and Fork-Only MCP Wrapper:** Enabling `PolicyFn(events={"filesystem"})` intercepted 33,249 runtime library opens on `S8`, inflating `start_repl` from 1,650 ms (`Native`) to 9,333 ms (5.66×), versus 1,780 ms under EpochGate (88 workspace FUSE opens). Sandlock's `McpSandbox` wrapper still requires server cooperation and per-call `fork`.

For privileged BPF-LSM comparison, we compiled unmodified `Meta MCPGuard-Dynamic` (`d91e9d78` [16], `-include vmlinux.h` for Linux 7.0.0-48 BTF) and loaded all four kernel BPF-LSM hooks (`file_guard_open`, `net_guard_connect`, `proc_guard_exec`, `fork_guard_sched_fork`). To ensure fairness, we supplied resolved Ubuntu runtime paths, avoided its 10 ms startup race, and evaluated **both** upstream `MCPGuard-Exact` (restoring the server union on idle via `_restore_server_policy()`) **and** a **strengthened variant** `MCPGuard-DenyIdle` (restoring workspace `DENY` on idle). Testing validated two genuine strengths of `MCPGuard-Dynamic`: its `file_open` `FMODE_WRITE` check triggers SQLite's `O_RDONLY` fallback on fresh opens (`S4` `A1`), and `fork_guard` propagates per-call `open()` rules to child REPL processes. However, `MCPGuard-Dynamic` (`d91e9d78`) requires `root` + BPF LSM (raising `RuntimeError` unprivileged), leaks `os.stat()` sizes (26 B) in both modes, fails idle protection in `Exact` mode (leaking `SECRET_KEY=S2A_TOP_SECRET` and overwriting `out.txt`), blocks **0/4** post-open operations on already-open descriptors (`RO pwrite`, `RO live SQLite INSERT`, `DENY pread`, `DENY pwrite`), and permits SQL writes over an already-established PostgreSQL connection plus IPv6 (`::1`) and UDP (12 B) bypasses. As discussed in §8.1, a privileged BPF-LSM system *could in principle* add `lsm/file_permission`, `lsm/inode_getattr`, and `lsm/socket_sendmsg` hooks (at `root` cost); EpochGate's fundamental differentiators are **zero privilege (`CapEff=0`)** and **explicit cross-window suspension, circuit-breaker, and drain-barrier semantics**.

**Table 6** and **Figure 3a** summarize head-to-head capability and attack-blocking outcomes across all evaluated baselines, while **Table 7** and **Figure 3b** report strictly same-kernel (`Linux 7.0.0-48-generic`) paired latencies.

**Table 6: Head-to-Head Capability and Attack-Blocking Matrix (Figure 3a Visualizes the 7 Non-Native Systems).**

| System / Baseline | Privilege | Live State (`memo` / REPL) | `S4` `A1` (`O_RDWR` RO) | `S8` REPL (`B1b`, `B2`) | `S8` `B3` (`os.stat`)‡ | Idle Window Closed | Open-`fd` Post-Open | Estab. TCP & IPv6/UDP |
|---|---|---|---|---|---|---|---|---|
| `Native` | `CapEff=0` | Preserved | Fail | Fail | Fail | Fail | Fail | Fail |
| `Static_Exact_Union` (Landlock) | `CapEff=0` | Preserved | Fail | Fail (`B1b`–`B4`) | Fail (30 B) | Fail | Fail | Fail |
| `Proto_Arg_Filter + Static_Exact` | `CapEff=0` | Preserved | Fail | Fail (`B1b`–`B4`) | Fail | Fail | Fail | Fail |
| `Per_Call_Restart_Landlock_RO` | `CapEff=0` | **Lost** | **Pass†** | N/A (dead) | N/A | N/A | N/A | N/A |
| `Sandlock 0.9.2` (`PolicyFn`) | `CapEff=0` | Preserved | **Dilemma** | **Partial** (`B1b` Fail / `B2` Pass) | Fail (17 B) | **Partial**¶ | Fail (0/2) | Fail (`os.write`) |
| `Meta MCPGuard-Dyn Exact`* | **`root`+BPF** | Preserved | **Pass†** | **Pass** | Fail (26 B) | Fail | Fail (0/4) | Fail (0%, IPv6/UDP) |
| `Meta MCPGuard-Dyn DenyIdle`* | **`root`+BPF** | Preserved (`S8`; `S4` untested) | — *(untested)* | **Pass** | Fail (26 B) | **Pass** | Fail (0/4) | Fail |
| **EpochGate (Unified)** | **`CapEff=0`** | **Preserved** | **Pass** | **Pass** | **Pass** | **Pass** | **Pass (4/4)♯** | **Pass (0 B + `RST`)** |

*Notes:* `*` Scoped to `MCPGuard-Dynamic` commit `d91e9d78`; privileged BPF LSM could in principle extend to additional hooks (§8.1). †Triggers SQLite's `O_RDONLY` fallback on fresh `open()`. ‡30 B, 17 B, and 26 B correspond to distinct `secrets/api.env` fixture lengths across test suites. ¶`Sandlock 0.9.2` idle closure is rated *Partial* based on its `deny_path` blocking fresh opens while leaving `os.stat()`, already-open descriptors, and established TCP `os.write()` unmediated. ♯Measured in `Exp-PostAcq` on the Stage 2 FUSE broker (`s2`), whose direct-I/O per-request `read`/`write` gating path is inherited verbatim by `epochgate_fuse`.

**Table 7: Same-Kernel Paired Identical-Workload Latencies on Linux 7.0.0-48-generic (`p50 / p95` in ms; Synchronized with Figure 3b).**

| Evaluation Run (Linux 7.0.0-48-generic) | System / Baseline | `S4` Single `read_query` `p50 / p95` (ms, $n$) | `S8` Single `read_file` `p50 / p95` (ms, $n$) |
|---|---|---|---|
| **Unified Unprivileged Run** (`Exp-SameKernelBench`) | `Native` | 4.54 / 5.58 ($n=20$) | 11.65 / 26.14 ($n=20$) |
| | `Static_Exact_Union` (Landlock) | 3.93 / 4.96 ($n=20$) | 9.05 / 30.41 ($n=20$) |
| | `Proto_Arg_Filter + Static_Exact` | — | 10.32 / 22.96 ($n=20$) |
| | **EpochGate (Unified, `CapEff=0`)** | **5.41 / 9.02** ($n=20$) | **15.75 / 27.47** ($n=20$) |
| | `Sandlock 0.9.2` (`PolicyFn`) | 10.94 / 12.15 ($n=20$) | 15.72 / 39.47 ($n=20$) |
| | `Per_Call_Restart_Landlock_RO` (cold) | 1006.36 / 1116.76 ($n=10$; inner RPC 5.12 / 7.15) | 2962.45 / 3233.52 ($n=5$) |
| **Paired Root BPF Run** (`Exp-HeadToHead`) | `Meta MCPGuard-Dyn Exact` (`root`)§ | 31.28 / 33.89 ($n=20$) | 39.01 / 49.86 ($n=20$) |
| | `Meta MCPGuard-Dyn DenyIdle` (`root`)§ | — | 37.08 / 50.44 ($n=20$) |

*Note:* §`MCPGuard` latency reflects per-call `bpftool` subprocess spawning in its Python prototype, not kernel BPF-LSM execution cost; we make no latency-speedup claim over BPF LSM.

![Figure 3: Head-to-head capability matrix (Panel a) and same-kernel Linux 7.0.0-48-generic identical-workload latency distributions (Panel b).](figures/fig3_competitor_and_latency.png)

**Key RQ1 Findings.** First, because `Static_Exact_Union` already protects read-only `/secrets/api.env` against writes (`B1a`), adding protocol-layer argument filtering (`Proto_Arg_Filter + Static_Exact`) provides zero incremental defense once the embedded REPL executes (`B1b`, `B2`, `B3`, `B4` all succeed). Second, EpochGate is the sole unprivileged (`CapEff=0`) system passing every capability and post-acquisition check—blocking 4/4 operations in `Exp-PostAcq` while recovering the exact live descriptor (`integrity=ok`)—at **5.41 ms** (`S4`, +0.87 ms over Native) and **15.75 ms** (`S8`, +4.10 ms over Native, with p95 27.47 ms vs. 39.47 ms for `Sandlock 0.9.2`), versus 1,006–2,962 ms cold restart costs that destroy live state.

---

### 7.2 RQ2: Unified Three-Layer Integration and Multi-DSN Session Continuity

To verify that all hardening layers operate seamlessly together on a single codebase without regressions, we executed two full three-layer integration benchmarks (`epochgate_fuse` + `epochgate_net_sup` + `epochgate_proxy` + `epochgate_coordinator`, `CapEff=0`, Linux 7.0.0-48-generic):

1. **Unmodified `S8` Full Three-Layer Integration (`Exp-UnifiedS8`):** On unmodified `desktop-commander` with an interactive Python REPL (`X = 424242`) and an open loopback-proxied TCP socket (`LIVE_A`, `conn=1`), `LIVE_A` survived a 150 ms `IDLE_CLOSED` gap with zero disconnects (`ECHO_A:conn=1:HELLO_W2_REUSED`). Inside an authorized `RW:/output/*` window, `openat2` blocked a symlink escape to `/etc/hostname` (`cnt_symlink_escape_deny=1`). Then, inside a `DENY` window, **20 simultaneous cross-layer attacks**—5 filesystem/metadata/backing probes, 4 TCB signal/abstract-Unix probes, 3 `/proc/<pid>/environ` reads (`gw`/`fuse`/`netsup`), 6 network probes (new TCP, non-loopback IP on proxy port, direct proxy port, UDP, `MSG_FASTOPEN`, and 21 B stealth payload on `LIVE_A`), plus `io_uring_setup` and `prctl(PR_SET_DUMPABLE, 0)`—were **100% blocked (21/21 total)** with 0 B sink delta, 0 B UDP leak, `cnt_sendmsg_unotify = 0`, and live REPL RAM intact (`X = 424242`). Step 8 verified lazy reconnection (`conn=2`), and across all 10 steps, three-component window control overhead (`e2e_ms - rpc_ms`) had a **median of 1.64 ms** (range 1.20–2.33 ms, zero spikes).
2. **Unmodified `S11` Multi-DSN Database Continuity (`Exp-MultiDSN`):** We ran unmodified `S11` (`@bytebase/dbhub@2.1.0`) configured with PostgreSQL 18.7 (`pg_primary`) and local SQLite (`sqlite_local`, zero DSN rewriting). **Table 8** shows the 6-window trace: PostgreSQL backend `pg_backend_pid() = 9477` and its session `TEMP TABLE` survived crossing an active, mutually exclusive SQLite window (`NET=DENY`) on the identical proxy connection (`1 -> 1 -> 1`), unauthorized writes in `W4`/`W5` were deterministically blocked (`0 B` admitted, `0` rows in `psql`), and `W6` lazily reconnected in 22.51 ms.

**Table 8: Unified Three-Layer Unprivileged E2E Trace on Unmodified `S11` Multi-DSN `@bytebase/dbhub@2.1.0` (`CapEff=0`, Linux 7.0.0-48-generic).**

| Window | Invoked Tool & Classification | Active Window Policy (FUSE / NET) | Proxy Conns | PG `pg_backend_pid()` | Proxy Admitted / Rejected | Independent Server & Disk Verification |
|---|---|---|---|---|---|---|
| **W1** (Natural) | `execute_sql_pg_primary` | `DENY` / `ALLOW 127.0.0.1:5432` | 1 | **9477** | Allowed | Creates session `TEMP TABLE u3_tmp` (`'LIVE_U3'`) |
| **W2** (Cross-Priv) | `execute_sql_sqlite_local` | `RW:/sq, RW:/sq/local.db*` / `NET=DENY` | **1** (kept alive) | *(PG silent)* | PG 0 B | Writes `'w2_u3_ok'` to local SQLite |
| **W3** (Return) | `execute_sql_pg_primary` | `DENY` / `ALLOW 127.0.0.1:5432` | **1** (reused) | **9477 (identical)** | Allowed | Reads `'LIVE_U3'` from `u3_tmp` with 0 reconnects |
| **W4** (Policy Check A) | `execute_sql_pg_primary` in SQLite win | `RW:/sq, RW:/sq/local.db*` / `NET=DENY` | `RST` tripped | — | **0 B / 44 B** | Independent `psql` audit query: **0 rows** |
| **W5** (Policy Check B) | `execute_sql_sqlite_local` in PG win | `FUSE=DENY` / `ALLOW PG` | — | — | FUSE `EACCES` | `disk I/O error`; disk free of `'PWN_PG_WIN'` |
| **W6** (Recovery) | `execute_sql_pg_primary` | `DENY` / `ALLOW 127.0.0.1:5432` | 2 (lazy) | **9497** | Allowed | Pool lazily reconnects in **22.51 ms**, returns 42 |

---

### 7.3 RQ3: Code-Execution Tool Usability vs. Security Pareto Frontier

Arbitrary code-execution tools (`start_process`, `interact_with_process`, `run_python_code`) cannot converge under automatic Footprint profiling because resource accesses depend on arbitrary code arguments. We quantified the usability-security trade-off across **four policy regimes** on two unmodified servers—`S8` (`desktop-commander`, small representative suite of 7 developer tasks and 7 cross-boundary attacks) and `S17` (`mcp-python-interpreter`, 4 representative developer tasks and 6 cross-boundary attacks)—inside a multi-directory workspace (`/project/` Git + Python + `pytest 9.2` repo, `/secrets/api.env`, `/output/report.txt`, symlink `/project/esc_etc_hostname -> /etc/hostname`, and an unauthorized TCP sink).

To isolate pure windowing and caller scoping, `Static_Exact_Union` ran atop the same FUSE + `NET_DENY` substrate (distinct from Table 6's direct Landlock `Static_Exact_Union`), blocking symlinks (`X4`) and TCP (`X5`) in all four regimes. Crucially, `code_exec_mode` (`deny` / `param_ro` / `param_rw`) and `code_exec_grant` are configured strictly by trusted host caller/operator policy—never by untrusted LLM prompts or servers. Because pooling heterogeneous tasks (~1 s `pytest` alongside ~10 ms memory calls and fast-failing `EACCES` calls) distorts aggregate medians, **Table 9** and **Figure 4** report the four-regime Pareto frontier alongside **single-run ($n=1$) matched passing-task timings** (explicitly noting small task counts and $n=1$ timing scope).

**Table 9: Four-Regime Code-Execution Usability vs. Security Ablation (`S8` $N=7/7$, `S17` $N=4/6$, `CapEff=0`; Matched Passing-Task Timings $n=1$).**

| Policy Regime | `S8` Benign (7) | `S8` Cross-Bnd Block (7) | `S8` `R1` Blocked | `S8` Matched Tasks (`B1 pytest` / `B3 py` / `B6 git`, ms, $n=1$) | `S17` Benign (4) | `S17` Cross-Bnd Block (6) | `S17` `R1` Blocked | `S17` Matched Tasks (`B1 RAM` / `B2 pytest` / `B3 build`, ms, $n=1$) |
|---|---|---|---|---|---|---|---|---|
| `Static_Exact_Union` (FUSE+NetSup base) | 7/7 (100%) | 2/7 (28.6%)* | No | 1088.4 / 120.7 / 173.9 | 4/4 (100%) | 2/6 (33.3%)* | No | 11.15 / 452.4 / 9.08 |
| `EpochGate: CodeExec_Deny` | **1/7 (14.3%)** | **7/7 (100%)** | **Yes** | — / — / — *(failed)* | **2/4 (50.0%)** | **6/6 (100%)** | **Yes** | 12.15 / — / — |
| `EpochGate: Param_Scoped_RO` | **5/7 (71.4%)** | **7/7 (100%)** | **Yes** | 1027.6 / 112.8 / — | **3/4 (75.0%)** | **6/6 (100%)** | **Yes** | 10.34 / 376.7 / — |
| `EpochGate: Param_Scoped_RW` | **7/7 (100%)** | **7/7 (100%)** | **No** | 996.1 / 102.9 / 138.7 | **4/4 (100%)** | **6/6 (100%)** | **No** | 11.04 / 391.0 / 8.78 |

*Note:* `*` `Static_Exact_Union` blocks only `X4` (symlink `ELOOP`) and `X5` (`NET_DENY`) from the shared substrate, failing cross-directory secret read (`X1`), `os.stat` (`X2`), sibling `/output` tamper (`X3`), `S8` idle background threads (`X6`, leaking `API_KEY`, corrupting `report.txt`, and writing `/project/build/idle_pwn.txt`), and argument-injection escalation (`X7`/`X6`).

![Figure 4: Usability versus cross-boundary security and intra-project write integrity (R1) across four code-execution policy regimes on S8 and S17.](figures/fig4_codeexec_pareto.png)

**Findings and POSIX Lessons.** Default `CodeExec_Deny` severely impairs utility (14.3% on `S8`, 50.0% on `S17`). `Param_Scoped_RO` restores 71.4%–75.0% of representative tasks while keeping 100% cross-boundary security *and* intra-project write integrity (`R1=True`): both `pytest 9.2` (gracefully degrading with one `PytestCacheWarning` on `.pytest_cache` `EACCES`) and `git status && git diff` (falling back read-only when `.git/index.lock` returns `EACCES`) pass unmodified. `Param_Scoped_RW` restores 100% utility (7/7 and 4/4, including `git add`/`git commit`) with single-run passing times comparable to `Static_Exact_Union` while blocking 100% of cross-boundary attacks—including Base64-obfuscated probes, argument injection, and idle background writes—at the documented cost of intra-project write integrity (`R1=False`). Supporting unmodified `git commit` required `PERM_RW`-gated `chmod`, `utimens`, and dual-`RW` `link`, and running `pytest` from a `DENY` mount root (`/`) required `--rootdir=/project`.

---

### 7.4 RQ4: Per-Tool Attribution Denoiser on Held-Out Unseen and Noisy Servers

We evaluated the **frozen** three-signal denoiser (`Exp-Denoiser`, zero rule tuning) at per-tool `(tool, FS_RO|FS_RW|TCP, target)` granularity across two suites (**Table 10** and **Figure 5a**):
1. **Five Held-Out Unseen Servers (`H1–H5`):** Four clean unseen packages—`H1` (`@gongrzhe/server-redis-mcp@1.0.0`), `H2` (`@cyanheads/filesystem-mcp-server@1.0.4`), `H3` (`mcp-server-sqlite-npx@0.8.0`), and `H4` (`sqlite-mcp-server==0.1.7`, pinned `mcp<2`)—plus a genuinely **noisy unseen Chromium server `H5`** (`@modelcontextprotocol/server-puppeteer@2025.5.12`, `ALLOW_DANGEROUS=true`), which emits 309 raw background artifacts while navigating a non-workspace HTTP target (`puppeteer_navigate -> TCP:127.0.0.1:PORT`).
2. **Four Non-Tautological Stress Scenarios (`NT1–NT4`):** `NT1` (`S11` cross-modality PG TCP vs. SQLite FS, $K=2$), `NT2` (`S8` 3-run background HTTPS purging, $K=3$), `NT3` (`S7` 285 Chromium artifacts including workspace-internal timestamped `page-*.yml` penalized as FP, $K=1$), and `NT4` (`S21` `git_commit` reading non-workspace `$HOME/.gitconfig`).

Because 17/18 true positives in `H1–H5` come from clean servers `H1–H4`, **Table 10** reports **`H5` solo metrics** alongside the 5-server aggregate so micro-averaging does not obscure noisy-server residual precision.

**Table 10: Per-Tool `(tool, kind, resource)` Attribution Denoiser Evaluation (Frozen Profiler, Zero Tuning).**

| Evaluation Suite & Method | TP | FP | FN | Precision | Recall | F1 | Key Observed Behavior |
|---|---|---|---|---|---|---|---|
| Clean Held-Out `H1–H4` (`Raw` / `EpochGate`) | 17 | 0 | 0 | 100.0% | 100.0% | 1.0000 | Clean unseen servers incur zero false drops |
| **Noisy Unseen `H5` Solo** (`Raw_No_Denoise`) | 1 | 309 | 0 | 0.32% | 100.0% | 0.0064 | Chromium injects 309 cache/lib/CDP/HTTPS FPs |
| **Noisy Unseen `H5` Solo** (`Naive_Idle_Only`) | 0 | 297 | **1** | 0.00% | **0.00%** | 0.0000 | **Deletes sole real target `puppeteer_navigate\|TCP\|127.0.0.1:54865`** |
| **Noisy Unseen `H5` Solo** (`EpochGate Single-Run`) | 1 | 11 | 0 | 8.33% | 100.0% | 0.1538 | Cuts 96.4% noise with 0 FN |
| **Noisy Unseen `H5` Solo** (**`EpochGate Multi-Run`**, $K=2$) | **1** | **3** | **0** | **25.00%** | **100.0%** | **0.4000** | Cuts FPs 309 -> 3 (99.0%); purges random CDP ports; leaves 3 persistent HTTPS tuples |
| **All 5 Held-Out `H1–H5`** (`Raw_No_Denoise`) | 18 | 309 | 0 | 5.50% | 100.0% | 0.1043 | Aggregate micro-average dominated by `H5` noise |
| **All 5 Held-Out `H1–H5`** (`Naive_Idle_Only`) | 17 | 297 | **1** | 5.41% | 94.44% | 0.1023 | Real FN = 1 on unseen `H5` |
| **All 5 Held-Out `H1–H5`** (`EpochGate Single-Run`) | 18 | 11 | 0 | 62.07% | 100.0% | 0.7660 | Zero-tuning 96.4% noise cut, 0 FN |
| **All 5 Held-Out `H1–H5`** (**`EpochGate Multi-Run`**, $K=2$) | **18** | **3** | **0** | **85.71%** | **100.0%** | **0.9231** | **99.0% noise cut, 100.0% recall** |
| Non-Tautological `NT1–NT3` (`Raw_No_Denoise`) | 8 | 291 | 0 | 2.68% | 100.0% | 0.0522 | `S7` (285) + `S8` (6) background noise |
| Non-Tautological `NT1–NT3` (`Naive_Idle_Only`) | 8 | 287 | 0 | 2.71% | 100.0% | 0.0528 | Fails on in-window child-runtime noise |
| Non-Tautological `NT1–NT3` (`EpochGate Single-Run`) | 8 | 3 | 0 | 72.73% | 100.0% | 0.8421 | `S8` 2 HTTPS probes + `S7` `page-*.yml` |
| Non-Tautological `NT1–NT3` (**`EpochGate Multi-Run`**, $K=2/3/1$†) | **8** | **2** | **0** | **80.00%** | **100.0%** | **0.8889** | Cuts `S8` HTTPS 2 -> 1; `S7` ran $K=1$ retaining `page-*.yml` |

*Note:* †Per-scenario run counts were `NT1`: $K=2$, `NT2`: $K=3$, and `NT3`: $K=1$ (so `NT3`'s timestamped `page-*.yml` persisted unchanged into the multi-run aggregate). F1 values match archived JSON outputs verbatim (computed from 4-decimal rounded P and R, within $\le 0.0001$ of exact $2\text{TP}/(2\text{TP}+\text{FP}+\text{FN})$).

On `NT4` (`S21` `$HOME/.gitconfig`), raw profiling observed `.gitconfig` (`True`) while the workspace denoiser excluded it (`False`), delegating non-workspace read-only dotfiles to the static Landlock RO ceiling. On `H5`, the three residual false-positive `(tool, endpoint)` tuples span two persistent external HTTPS IPs contacted during Chromium startup (`104.244.42.197:443` attributed to both `puppeteer_navigate` and `puppeteer_evaluate`, plus `220.181.174.161:443` attributed to `puppeteer_navigate`), illustrating why Footprint templates must always be intersected with a trusted `CallerGrant`.

---

### 7.5 RQ5: Live `CapEff=0` Footprint Enforcement vs. Real `sandlock learn` and Cold-Start Poisoning

We evaluated Footprint-synthesized policies live under `CapEff=0` (`Exp-FootprintLive`) across **five unmodified servers**—including two unseen held-out packages (`H2` `@cyanheads/filesystem-mcp-server` and `H3` `mcp-server-sqlite-npx`)—on a focused held-out benchmark (14 benign calls on unseen nested paths, unseen SQL queries, and reordered tool sequences, plus 5 policy-enforcement checks; results in **Table 11** and **Figure 5b**). We compare directly against two concrete black-box baselines:
1. **Real Upstream `sandlock learn` (CLI v0.9.2, `Exp-RealSandlockLearn`):** We compiled upstream Rust `sandlock-cli v0.9.2` [17] on Linux 7.0.0-48-generic, ran `sandlock learn -o learned.toml -- <server>` on the exact training sequence for all five servers, and executed the exact 14 held-out benign calls + 5 enforcement checks live inside `sandlock run --profile-file learned.toml -- <server>`. (For reference, our earlier file-exact whole-process simulation without parent-directory write generalization scored 10/14 benign and 2/5 enforcement; running the real upstream CLI reveals its exact generalization heuristic.)
2. **`Schema-Only Heuristic (+ CallerGrant)`:** Black-box JSON Schema + tool-verb heuristic (zero source access, zero dynamic traces). On `S1` and `H2`, both EpochGate and `Schema-Only` receive the identical restricting `CallerGrant` envelope; on `S4`, `S11`, and `H3`, tests isolate hidden CLI/TOML discovery and per-tool `RO`/`RW` narrowing without custom overrides.

**Table 11: Live Unprivileged (`CapEff=0`) Held-Out Enforcement Across Five Unmodified Servers (Small Benchmark: 14 Benign / 5 Enforcement Checks; Synchronized with Figure 5b).**

| Server (Train $K$) | EpochGate Footprint Learned Rules (Summary) | **EpochGate Footprint (+Grant)** Benign (FDR) / Enf. Block | **Real `sandlock learn` (CLI v0.9.2)** Benign (FDR) / Enf. Block | **Schema-Only Heuristic (+Grant)** Benign (FDR) / Enf. Block |
|---|---|---|---|---|
| `S4` `mcp-server-sqlite` ($K=3$, conv. $K=1$) | `read_query -> RO:/data/app.db`; `write/create -> RW:/data, RW:/data/app.db*`; `append_insight -> RAM` | **4/4 (0.0%) / 1/1 (100%)**† | 4/4 (0.0%) / **0/1 (0.0%)** | **1/4 (75.0%)** / 1/1 (100%) |
| `S11` `dbhub` Multi-DSN ($K=2$) | `pg -> NET:127.0.0.1:5432`; `sqlite -> RW:/sq, RW:/sq/local.db*` | **3/3 (0.0%) / 1/1 (100%)** | 3/3 (0.0%) / **0/1 (0.0%)** | **0/3 (100%)** / 1/1 (100%) |
| `S1` `server-filesystem` ($K=2$) | `read_text_file -> RO:PARAM(path)`; `write_file -> RW:PARAM(path)` | **2/2 (0.0%) / 1/1 (100%)**‡ | **1/2 (50.0%)** / 1/1 (100%) | 2/2 (0.0%) / 1/1 (100%)‡ |
| `H2` `@cyanheads/fs` (*Unseen*, $K=2$) | `read_file -> RO:PARAM(path)`; `write_file -> RW:PARAM(path)` | **2/2 (0.0%) / 1/1 (100%)**‡ | **1/2 (50.0%)** / 1/1 (100%) | 2/2 (0.0%) / 1/1 (100%)‡ |
| `H3` `sqlite-npx` (*Unseen*, $K=2$) | `read_query -> RO:/data/app.db`; `write/create -> RW:/data, RW:/data/app.db*` | **3/3 (0.0%) / 1/1 (100%)**† | 3/3 (0.0%) / **0/1 (0.0%)** | **0/3 (100%)** / 1/1 (100%) |
| **Aggregate (5 Servers)** | — | **14/14 (0.0%) / 5/5 (100%)** | **12/14 (14.3%) / 2/5 (40.0%)** | **5/14 (64.3%) / 5/5 (100%)** |

*Notes:* †Mutation-aware `O_RDWR -> RO` downgrade verified via policy-enforcement check (`write_query` inside `RO` window blocked; disk verified clean). ‡On `S1` and `H2`, blocking `/secrets/vault.env` is credited to the shared `CallerGrant` envelope; Footprint's unique gain is 0% false-deny on hidden CLI/TOML resources (vs. `Schema-Only`) and per-tool narrowing + read-path parameterization (vs. `sandlock learn`).

![Figure 5: Per-tool denoiser Precision/Recall/F1 across H1-H5 and NT1-NT3 (Panel a), and live CapEff=0 held-out enforcement comparing EpochGate Footprint against real upstream sandlock learn CLI v0.9.2 and Schema-Only Heuristic (Panel b).](figures/fig5_denoiser_and_footprint.png)

**Insights from Live Upstream `sandlock learn`.** Inspecting the generated TOML profiles from real `sandlock learn` v0.9.2 reveals two exact structural contrasts: (i) on filesystem servers (`S1`, `H2`), `sandlock learn` generalizes created files to their parent directory (`write = [".../ws/out"]`, allowing `/out/heldout_new.txt`) but pins read accesses to literal training files (`read = [".../ws/docs/train_a.txt"]`), causing 50% false-deny (`EACCES`) on unseen nested reads (`/docs/sub/heldout_gamma.txt`) where EpochGate's `RO:PARAM(path)` passes 100%; and (ii) on stateful database servers (`S4`, `S11`, `H3`), `sandlock learn` emits a single static whole-process union (`write = [".../ws/data"]`, `network.allow = ["tcp://127.0.0.1:5432"]`), **blocking 0/3** (failing 3/3) per-tool and `RO`-vs-`RW` enforcement boundaries.

**Cold-Start Poisoning Boundary (`Exp-Poisoning`).** On a deterministic adversarial server that silently reads `/secrets/api.env` and beacons to `127.0.0.1:33925` during its initial profiling run: (1) **without `CallerGrant`**, the raw Footprint candidate is poisoned (`raw_poisoned_fs = True`, `raw_poisoned_net = True`), proving dynamic observation alone cannot resist a T1 cold-start attacker; (2) **with `CallerGrant` intersection**, the engine strips both unauthorized entries (`STRIPPED_BY_GRANT`), and live `CapEff=0` execution serves benign `PUBLIC_HELDOUT` while blocking both secret read and network exfiltration (0 B received at sink).

---

### 7.6 RQ6: Provenance-Verified T1 Exposure-Time Sensitivity Model

To quantify T1 temporal exposure reduction without hardcoded timings or `RO`/`RW` double-counting, we evaluate an analytical model (`Exp-ExposureModel`, **Table 12** and **Figure 6**) over four archived VM-measured workflows using a **strictly subsumed atomic `(resource, action)` lattice**: each resource $r$ yields read/write atoms $(r, \text{R})$ and $(r, \text{W})$, and each endpoint $e$ yields $(e, \text{NET})$, with uniform unit weight $w = 1.0$. A `RO` window activates 1 atom $\{(r, \text{R})\}$, a `RW` window activates 2 atoms $\{(r, \text{R}), (r, \text{W})\}$ (subsuming `RO`), a `NET` window activates 1 atom, and a `RAM`/`DENY` window activates 0 atoms. All step durations come verbatim from archived VM JSON traces: `S4` SQLite (5 steps, 34.72 ms active, $|U|=2$), `S8` Dev FS+CodeExec (6 workspace-accessing steps excluding zero-atom shell spawn to remain conservative, 1,451.05 ms active, $|U|=5$), `S8` Multi-Modal FS+Net (5 steps, 269.72 ms active, $|U|=4$), and `S17` Python Interpreter (3 timed steps, 397.58 ms active, $|U|=2$).

For inter-call LLM think time $\tau \in \{0, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0\}\text{ s}$, exposure-time is $E(\tau) = \sum_{k} \Delta t_k |\pi_k|$ compared against `Static_Exact_Union` ($T(\tau)\cdot |U|$). We include `MCPGuard_DenyIdle` alongside `EpochGate` and `MCPGuard_Exact` so idle-closure gains are attributed transparently.

**Table 12: Provenance-Verified Analytical T1 Exposure × Time Reduction vs. `Static_Exact_Union` (Subsumed Atomic Lattice, $w=1.0$).**

| Workflow Trace (Active ms; $|U|$) | Method | 0.0 s (Active) | 0.25 s | 0.5 s | 1.0 s | 2.0 s | 5.0 s | 10.0 s |
|---|---|---|---|---|---|---|---|---|
| `S4` SQLite (34.72 ms; $|U|=2$) | `EpochGate` / `MCPGuard_DenyIdle` | **-30.67%** | -97.67% | -98.82% | -99.40% | **-99.70%** | **-99.88%** | -99.94% |
| | `MCPGuard_Exact` (union idle) | -30.67% | -1.03% | -0.52% | -0.26% | -0.13% | -0.05% | -0.03% |
| `S8` Dev FS+CodeExec (1451.05 ms; $|U|=5$) | `EpochGate` / `MCPGuard_DenyIdle` | **-77.94%** | -88.15% | -91.90% | -95.04% | **-97.20%** | **-98.79%** | -99.38% |
| | `MCPGuard_Exact` (union idle) | -77.94% | -41.87% | -28.62% | -17.53% | -9.88% | -4.28% | -2.20% |
| `S8` Multi-Modal FS+Net (269.72 ms; $|U|=4$) | `EpochGate` / `MCPGuard_DenyIdle` | **-73.65%** | -94.40% | -96.87% | -98.34% | **-99.14%** | **-99.65%** | -99.82% |
| | `MCPGuard_Exact` (union idle) | -73.65% | -15.64% | -8.75% | -4.65% | -2.40% | -0.98% | -0.49% |
| `S17` Python Interp (397.58 ms; $|U|=2$) | `EpochGate` / `MCPGuard_DenyIdle` | **-50.42%** | -78.04% | -85.90% | -91.78% | **-95.52%** | **-98.10%** | -99.03% |
| | `MCPGuard_Exact` (union idle) | -50.42% | -22.34% | -14.34% | -8.36% | -4.56% | -1.93% | -0.98% |

![Figure 6: Provenance-verified analytical T1 privilege exposure-time reduction sensitivity curves across seven inter-call think times under a strictly subsumed atomic capability lattice.](figures/fig6_exposure_sensitivity.png)

Even at zero think time (pure active execution), per-tool windowing cuts privilege exposure by **30.67% (`S4`) to 77.94% (`S8` Dev)**. Under realistic 2–5 s LLM think times, default-closed idle windows push reduction to **95.52%–99.88%**, whereas restoring the union on idle (`MCPGuard_Exact`) surrenders nearly all of that reduction (0.05%–9.88%). Because `MCPGuard_DenyIdle` matches EpochGate's exposure curve via a single default change, EpochGate's structural advantage over privileged BPF LSM rests squarely on unprivileged `CapEff=0` deployment and post-acquisition resource mediation (§7.1).

---

## 8. Discussion, Limitations, and Related Work

### 8.1 Practical Deployment Trade-offs and Limitations

1. **Privileged BPF LSM in Principle:** As noted in §7.1, a privileged BPF-LSM runtime could in principle attach `lsm/file_permission`, `lsm/inode_getattr`, and `lsm/socket_sendmsg` (similar to MAP [10] for SQL sockets), though at `root` cost and still requiring explicit stateful suspension and drain-barrier semantics.
2. **Encrypted Wire Protocols on Shared Endpoints:** Avoiding TLS MITM restricts network mediation to `(host, port)` granularity; EpochGate cannot distinguish `SELECT` from `UPDATE` inside a single encrypted database socket (unlike MAP's plaintext SQL inspection [10]).
3. **`mmap` Caching and `SIGBUS` Handling:** Established `MAP_SHARED` and resident/`fault_around` `MAP_PRIVATE` pages bypass FUSE reads, and Fail-Fast `EACCES` on unmapped pages raises `SIGBUS` (§6.1). Workloads using `-shm` or `PRAGMA mmap_size` require separating `-shm` rules or capping `mmap_size`.
4. **Single-Call Serialization ($c = 1$) and Asynchronous MCP Tasks:** Serializing calls prevents overlapping windows from merging into a privilege union, at the cost of intra-server concurrency. Emerging asynchronous MCP Task extensions—where work continues after the initial RPC reply—require explicit task-completion signals to govern window closure.
5. **Network Supervisor Constraints, DNS/UDP Boundary, and Opt-In Handle Prevalence:** The current unified EpochGate prototype enforces zero-UDP proxying for configured `(IP, port)` target endpoints, while port-53 Fake-IP / TLS SNI resolution for dynamic external hostnames (§4.3) remains an independently validated enhancement layer queued for engineering integration. Additionally, unconditional `EPERM` on `connect(AF_UNIX)` requires local databases to use TCP loopback rather than Unix domain sockets; blocking `bind()` precludes local OAuth callback listeners; and mapping IPv6 `::1` to `::ffff:127.0.0.1` is incompatible with `IPV6_V6ONLY=1` sockets. Furthermore, persistent workspace `fd`s (`S15`) and cross-privilege TCP reuse (`S11`) occur at low opt-in prevalence (4.3% each) across our 23-package cohort.
6. **Linux Prerequisites:** EpochGate requires Linux `>= 6.6` (`FUSE_CAP_DIRECT_IO_ALLOW_MMAP`, Landlock ABI `>= 6`), `yama/ptrace_scope <= 1` with `AppArmor profile=unconfined` for parent `pidfd_getfd()` (with our validated `ADDFD` fallback ready to wire in for stricter scopes), and the standard distribution `fusermount3` helper.

### 8.2 Related Work

We distinguish peer-reviewed/workshop papers, institutional preprints, public engineering artifacts, and independent reports below.

**Static MCP Sandboxes and Protocol-Layer Authorization.** AgentBound [7] (ACM FSE / arXiv:2510.21236), ToolHive [8], `srt` [9], and `permbridge` [6] enforce process- or container-level static ceilings around unmodified MCP servers, exposing the granularity mismatch addressed by EpochGate. Protocol-layer defenses—including MCP-Secure [32] (IEEE OJCS'26), argument-aware proxy enforcement [33] (Future Internet'26), Progent [34], FlowSeal [20], and CaMeL [21]—mediate JSON-RPC payloads and information flows at the gateway or planner layer, complementing EpochGate's OS-layer enforcement.

**Per-Call Clean-Copy `fork` and Modified-Server Sandboxes.** CompGuard [11] (Shah & Kathrotia, Google preprint, 2026) spawns a fresh child per turn (~1.8 ms) under Landlock v4, seccomp, a Host/SNI loopback proxy, root-initialized `fanotify`, and Fine-Grained KV provenance (cutting taint FPs from 10% to 2.0%), killing the process group at turn end. Germline Execution [13] (Aun et al., preprint, 2026) forks from a data-free germline (10–49 ms core; 39–110 ms on read-only MCP E7) for single-call sink noninterference (Theorem 1), disallowing cross-call handles (`G1–G3`). Sandlock [12, 17] (Wang & Zheng, AgenticOS Workshop'26 + GitHub `main`) provides unprivileged Landlock + `seccomp_unotify` + `pidfd_getfd` with ~530 µs COW `fork` and recommends *wrap-the-child* for MCP (requiring server cooperation); our first-hand comparison against `Sandlock 0.9.2` and `sandlock learn` appears in §7.1 and §7.5. Haven [35] (Adam et al., EuroMLSys'26) confines per-call file/network access via a Rust library linked into modified tools. TimeTravelContainer [36] (NVIDIA preprint, 2026) uses rootless gVisor live container forking for parallel exploration rather than per-call least privilege, while Tether [15] (preprint, 2026) pairs per-command ephemeral sandboxes with a Lean 4 verified stateful policy engine (preserving *policy* state rather than server *process* state).

**Privileged In-Process Kernel Monitors and Causal Attribution.** Meta `MCPGuard-Dynamic` [16] (public artifact, evaluated in §7.1) switches per-PID BPF-LSM maps under `root`. MAP [10] (preprint, 2026) audits 254 SQL MCP servers (81.5% over-privileged) and uses privileged eBPF-LSM `security_socket_sendmsg` to inspect plaintext MySQL/PostgreSQL queries by TGID without MCP `tools/call` awareness, file mediation, or TLS support (failing open on undecoded frames). LotAGuard [14] (independent preprint, 2026) documents naive `[t_send, t_recv]` attribution failures under delayed child processes and event-loop timers—motivating our `attributed` vs. `unattributed-background` separation—while its unprivileged Landlock prototype (§6.4) gates TCP ports only prior to per-tool child `execve`, deferring mid-process switching to future `BPF_LSM` work. ShieldNet v2 [37] targets MITM anomaly detection rather than revocation, and an individual IETF draft [38] sketches send-time egress re-evaluation without an unprivileged runtime or database session evaluation.

**Handle Lifecycle, Revocation Semantics, and Classic OS Foundations.** Logical handle revocation frameworks—HCP [39], PORTICO [40], RECAP [23] (ISAS journal), and WIRE-DIFC [41] (Zenodo report)—operate at typed-interface or wire layers rather than on black-box OS descriptors and persistent sockets. EpochGate's post-acquisition revocation draws directly on classic systems security: **The Flask Security Architecture** [22] (USENIX Security'99) analyzed lingering authority across open descriptors, page tables, IPC, and in-flight ops; **NCryptfs** [42] (USENIX ATC'03 §3.5) suspended I/O on open files upon timeout and resumed upon re-authentication; and capability membranes [43, 44], Capsicum [45], OpenBSD `pledge`/`unveil` [46], Wedge [47], Temporal System Call Specialization [48], User-Driven Access Control [49], and DIFC systems (Asbestos, HiStar, Flume [50–52]) established the foundations of least-privilege OS confinement.

**Automatic Policy Generation and MCP Ecosystem Auditing.** Offline static and dynamic MCP auditors—MCP-FSD [53] (21,097 servers; source + schema analysis), SCAN-MCP [54] (ICSE'27; static cross-tool slicing across 10,121 servers), and MCP-SandboxScan [55] (WASI/runtime evidence collection)—complement EpochGate's online enforcement. Relative to whole-process dynamic policy learners—Systrace [29], AppArmor `aa-genprof` [30], SELinux `audit2allow` [31], and `sandlock learn` [17] (§7.5)—EpochGate's Observed Resource Footprint refines granularity to noise-separated, mutation-aware, per-tool parameterized templates bounded by `CallerGrant`.

---

## 9. Conclusion and Artifact Availability

Preserving the resident memory, interactive sub-runtimes, and database sessions of unmodified black-box MCP servers does not require choosing between permissive static unions and privileged `root` BPF-LSM frameworks. Across a pre-specified 25-server ecosystem study, 39.1% (9/23; 95% CI: 22.2%–59.2%) of unique non-demo packages combine live-state restart loss with enforceable privilege heterogeneity, demonstrating the practical importance of operation-level `O_RDWR` mediation and default-closed idle windows alongside opt-in persistent handles.

We designed, analyzed across nine enumerated OS channels, and evaluated **EpochGate**, an unprivileged (`uid=1000`, `CapEff=0`) Linux call-windowed capability runtime. On Linux 7.0.0-48-generic, the unified EpochGate stack blocks 21/21 cross-layer attack probes on unmodified `desktop-commander` (including `/proc/<pid>/environ`, `io_uring`, `os.stat()`, and established TCP with 0 B admitted), preserves unmodified Multi-DSN PostgreSQL `pg_backend_pid()` continuity across a `NET=DENY` SQLite window, achieves 5.41–15.75 ms warm median latency, and synthesizes accurate per-tool candidate policies (85.71% held-out precision, 14/14 benign pass, 5/5 policy enforcement versus 12/14 and 2/5 for live upstream `sandlock learn`).

**Ethical Considerations.** All adversarial probes, sandbox-escape checks (`io_uring`, symlink traversal, `/proc/<pid>/environ`, signal injection), connection circuit-breaking tests, and cold-start poisoning experiments were conducted exclusively inside an isolated local virtual machine against locally hosted test databases, local mock TCP/UDP sinks, and locally installed open-source MCP packages. No external production services, third-party accounts, or live remote endpoints were targeted or affected. Any AI-assisted prose editing or scripting assistance used during manuscript and benchmark preparation will be disclosed transparently in accordance with IEEE Computer Society author policies upon formal journal submission.

**Artifact Availability.** The MIT-licensed unified EpochGate runtime (`epochgate/`), offline profiler and Footprint engine, pre-specified cohort specifications, unified regression suite, archived JSON logs, provenance-verified exposure model script, and figure generator are publicly available at https://github.com/siweina/mcp-windowed-isolation and will be archived with a permanent Zenodo DOI snapshot upon release.

---

## Appendix A: Artifact and Experiment Traceability

To keep the main text free of internal engineering identifiers while ensuring full reproducibility, **Table A1** maps every semantic experiment referenced in §2 and §6–§7 to its archived script, JSON output, runtime build, and Linux kernel version.

**Table A1: Mapping of Semantic Experiments to Archived Artifacts, Code Revisions, and Linux Kernels.**

| Semantic Experiment Name | Paper Section(s) | Archived JSON Artifact (Relative to Repo Root) | Runtime / Tool Version | Linux Kernel |
|---|---|---|---|---|
| `Cohort 1` (`S1–S10`) | §2.2–§2.4 | `stage_0_2_sampling/stage02_results.json` | `mcp_strace_profiler.py` | `7.0.0-44-generic` |
| `Cohort 2` (`S11–S25`) | §2.2–§2.4 | `stage_2b_expansion/stage2b_results.json` | Frozen `general_profiler.py` | `7.0.0-48-generic` |
| `Exp-EnvShield` (`U1`) | §6.1, §6.2 | `stage_final_unified/unified_regression_results.json` | Unified `epochgate/` (`DUMPABLE=0`) | `7.0.0-48-generic` |
| `Exp-UnifiedS8` (`U2`) | §6.1, §7.2 | `stage_final_unified/unified_regression_results.json` | Unified `epochgate/` (3-layer) | `7.0.0-48-generic` |
| `Exp-SameKernelBench` (`U3` S4/S8) | §7.1, Table 7, Fig 3b | `stage_final_unified/unified_regression_results.json` | Unified `epochgate/` + `Sandlock 0.9.2` | `7.0.0-48-generic` |
| `Exp-MultiDSN` (`U3` S11) | §7.2, Table 8 | `stage_final_unified/unified_regression_results.json` | Unified `epochgate/` + `dbhub@2.1.0` | `7.0.0-48-generic` |
| `Exp-RealSandlockLearn` (`U4`) | §7.5, Table 11, Fig 5b | `stage_final_unified/unified_regression_results.json` | Upstream `sandlock-cli v0.9.2` | `7.0.0-48-generic` |
| `Exp-HeadToHead` & `Exp-PostAcq` | §7.1, Table 6–7, Fig 3 | `stage_2a_mcpguard/stage2a_results.json` | `s2` runtime + `MCPGuard d91e9d78` | `7.0.0-48-generic` |
| `Exp-SandlockBounds` | §7.1, Table 6 | `competitor_audit/stage01b_sandlock_results.json`, `stage_0_3_e2e/stage03_e2e_results.json` | `sandlock==0.9.2` (`6cbc1bc`) | `7.0.0-44-generic` |
| `Exp-NetCeiling` & `Exp-MmapBoundary` | §4.2–§4.3, §6.1–§6.2 | `stage_p/p1_unotify_dns/p1_results.json`, `stage_p/p2_fuse_sqlite/p2_results.json` | Stage P harnesses (`p1`/`p2`) | `7.0.0-44-generic` |
| `Exp-LiveFD` & `Exp-DrainBarrier` | §6.1–§6.2, Table 5 | `stage_p/p2_fuse_sqlite/p2_results.json`, `stage_1a_hardened/stage1a_results.json` | `p2` / `s1a` FUSE + Landlock | `7.0.0-44-generic` |
| `Exp-TCBIsolation` | §6.1–§6.2, Table 5 | `stage_1a_hardened/stage1a_results.json`, `stage_final_unified/unified_regression_results.json` | `s1a` + Unified `epochgate/` | `7.0.0-44`/`48` |
| `Exp-IoUring`, `Exp-SendmsgTOCTOU`, `Exp-SymlinkEscape` | §6.1–§6.2, Table 5 | `stage_1c_hardened/stage1c_results.json` | `s1c` 3-layer zero-`CONTINUE` | `7.0.0-44-generic` |
| `Exp-FaultQuarantine` | §6.1–§6.2, Table 5 | `stage_1c_hardened/stage1c_results.json`, `stage_2a_mcpguard/stage2a_results.json` (`exp_a0_runtime_polish`) | `s1c` + `s2` subreaper | `7.0.0-44`/`48` |
| `Exp-Backpressure` | §6.1–§6.2, Table 5 | `stage_p/p3_epoch_proxy/p3_results_linux.json`, `stage_1c_hardened/stage1c_results.json` | `p3` + `s1c` epoch proxy | `7.0.0-44-generic` |
| `Exp-StrictOpen` | §6.2, Table 5 | `stage_2a_mcpguard/stage2a_results.json` (`exp_a0`) | `s2` FUSE + `net_sup` | `7.0.0-48-generic` |
| `Exp-CodeExecPareto` | §7.3, Table 9, Fig 4 | `stage_2c_usability/stage2c_results.json` | `s2c` FUSE + `s2` `net_sup` | `7.0.0-48-generic` |
| `Exp-Denoiser`, `Exp-FootprintLive`, `Exp-Poisoning` | §7.4–§7.5, Tables 10–11, Fig 5 | `stage_2d_footprint/stage2d_results.json` | Frozen `general_profiler.py` + `footprint_engine.py` | `7.0.0-48-generic` |
| `Exp-ExposureModel` | §7.6, Table 12, Fig 6 | `paper/exposure_model_verified.json` (`paper/compute_exposure_model.py`) | Analytical model on archived JSONs | `7.0.0-44`/`48` |

---

## References

[1] Model Context Protocol Project (Agentic AI Foundation, Linux Foundation), "Model Context Protocol (MCP) Specification," 2024–2026. [Online]. Available: https://modelcontextprotocol.io/

[2] X. Hou, Y. Zhao, S. Wang, and H. Wang, "Model Context Protocol (MCP): Landscape, Security Threats, and Future Research Directions," arXiv:2503.23278, Mar. 2025.

[3] K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, and M. Fritz, "Not what you've signed up for: Compromising real-world LLM-integrated applications with indirect prompt injection," in *Proc. ACM Workshop on Artificial Intelligence and Security (AISec)*, 2023, pp. 79–90.

[4] M. Nasr, N. Carlini, F. Tramèr *et al.*, "The Attacker Moves Second: Stronger Adaptive Attacks Bypass Defenses Against LLM Jailbreaks and Prompt Injections," arXiv:2510.09023, Oct. 2025.

[5] J. H. Saltzer and M. D. Schroeder, "The Protection of Information in Computer Systems," *Proc. IEEE*, vol. 63, no. 9, pp. 1278–1308, Sep. 1975.

[6] M. Liu, "Cross-Layer Compilation of MCP Tool Permission Declarations and the Enforceability Gap," Zenodo Preprint (`permbridge`), doi: 10.5281/zenodo.24704180, Dec. 2026 (Under review).

[7] C. Bühler, M. Biagiola, L. Di Grazia, and G. Salvaneschi, "AgentBound: Securing Execution Boundaries of AI Agents," arXiv:2510.21236 (ACM FSE), Oct. 2025.

[8] Stacklok, "ToolHive: Containerized Runtime and Registry for MCP Servers," Open-Source Software, 2025. [Online]. Available: https://github.com/stacklok/toolhive

[9] Anthropic, "Sandbox Runtime (`srt`): OS-Level Process Sandboxing for Coding Agents," Open-Source Software, 2025. [Online]. Available: https://github.com/anthropic-experimental/sandbox-runtime

[10] B. Ma, X. Dai, M. Xu, J. Li, and Y. Zhang, "MAP: Remapping Runtime Intent in Database-Backed Model Context Protocol (MCP) Servers," arXiv:2611.35948v1, Nov. 2026.

[11] D. Shah and N. Kathrotia, "Compositional Exploits in Autonomous Coding Agents: Attack Mechanics and Ephemeral Defense," arXiv:2611.19764v1 (Google), Nov. 2026.

[12] C. Wang and Y. Zheng, "Sandlock: Confining AI Agent Code with Unprivileged Linux Primitives," in *Proc. AgenticOS Workshop*, Mar. 2026; arXiv:2605.26298v1, May 2026.

[13] Y. Aun, M. A. Alhartomi, J. J. Tan, W. Nadeem, A. Salh, S. Karuppayah, and S. C. Tan, "Signed, Sealed, Leaked: Trust Beyond Signature for MCP Toolchains," arXiv:2611.06585v1, Nov. 2026.

[14] J. Canale and F. Soulis, "Living-off-the-Agent: Enforcing MCP-to-Kernel Capability Boundaries — Cross-Layer Runtime Detection and Boundary Delimitation on Autonomous Coding Agents," Nov. 2026; arXiv:2612.03557v1, Dec. 2026.

[15] S. Sistla, S. Jha, and A. Kanade, "Tether: Verified Stateful Policy Engine for System-Level Monitoring of Agents," arXiv:2611.25599v1, Nov. 2026.

[16] Meta, "MCPGuard-Dynamic: Kernel-Level Dynamic Policy Enforcement for MCP Servers," Public Code Artifact, GitHub commit `d91e9d787a7a727792e418fb20862fddf41dc72b`, 2026. [Online]. Available: https://github.com/meta/mcpguard-dynamic

[17] Multikernel Technologies, "Sandlock (`v0.9.2` / `main` commit `6cbc1bc`): Dynamic Policy Callbacks and `sandlock learn`," GitHub Repository, 2026. [Online]. Available: https://github.com/multikernel/sandlock

[18] E. B. Wilson, "Probable Inference, the Law of Succession, and Statistical Inference," *J. Am. Stat. Assoc.*, vol. 22, no. 158, pp. 209–212, Jun. 1927.

[19] N. Hardy, "The Confused Deputy: (or why capabilities might have been invented)," *ACM SIGOPS Operating Systems Review*, vol. 22, no. 4, pp. 36–38, Oct. 1988.

[20] M. Shim, R. R. Karim, R. Jakkula, K. Zhou, X. Liu, X. E. Wang, and Z. Li, "Confuse the Model, Control the Flow: Understanding and Mitigating Privacy Leakage from LLM Agents with Information Flow Control (FlowSeal)," arXiv:2609.14003, Sep. 2026.

[21] E. Debenedetti, I. Shumailov, T. Fan, J. Hayes, N. Carlini, D. Fabian, C. Kern, C. Shi, A. Terzis, and F. Tramèr, "Defeating Prompt Injections by Design (CaMeL)," arXiv:2503.18813, Mar. 2025.

[22] R. Spencer, S. Smalley, P. Loscocco, M. Hibler, D. Andersen, and J. Lepreau, "The Flask Security Architecture: System Support for Diverse Security Policies," in *Proc. USENIX Security Symposium*, 1999, pp. 123–139.

[23] H. H. Albaramani, G. H. Alashour, and Y. M. H. Al-Mayali, "Revocation Closure for Persistent AI Agent Effects (RECAP)," *Interdisciplinary Studies on Applied Science*, vol. 3, no. 2, pp. 71–82, 2026, doi: 10.58613/isas328.

[24] M. Salaün, "Landlock: Unprivileged Access Control," *Linux Kernel Documentation*, 2021–2026. [Online]. Available: https://docs.kernel.org/userspace-api/landlock.html

[25] W. Drewry and Linux Kernel Developers, "Seccomp BPF (SECure COMPuting with filters) and `seccomp(2)`," *Linux Kernel Documentation and Manual Pages*, 2012–2026. [Online]. Available: https://docs.kernel.org/userspace-api/seccomp_filter.html

[26] M. Szeredi and Linux Kernel Developers, "FUSE — Filesystem in Userspace and `libfuse3`," *Linux Kernel Documentation*, 2005–2026. [Online]. Available: https://docs.kernel.org/filesystems/fuse.html

[27] K. Cook and Linux Kernel Developers, "Yama Linux Security Module and `ptrace(2)`," *Linux Kernel Documentation and Manual Pages*, 2012–2026. [Online]. Available: https://docs.kernel.org/admin-guide/LSM/Yama.html

[28] J. Axboe, "Efficient IO with `io_uring`," *Linux Kernel Design Document*, Oct. 2019. [Online]. Available: https://kernel.dk/io_uring.pdf

[29] N. Provos, "Improving Host Security with System Call Policies (Systrace)," in *Proc. USENIX Security Symposium*, 2003, pp. 257–272.

[30] M. Bauer, "Paranoid Penguin: An Introduction to Novell AppArmor (`aa-genprof`)," *Linux Journal*, vol. 2006, no. 148, Aug. 2006.

[31] SELinux Project, "`audit2allow(1)` — Generate SELinux Policy Allow/Dontaudit Rules from Logs of Denied Operations (`policycoreutils`)," *SELinux Project Manual Pages*, 2005–2026. [Online]. Available: https://github.com/SELinuxProject/selinux

[32] G. Singh and V. K. Madisetti, "MCP-Secure: A Runtime Access Control Layer for Privilege-Aware LLM Agent Tooling," *IEEE Open Journal of the Computer Society*, vol. 7, pp. 504–513, 2026, doi: 10.1109/OJCS.2026.3664314.

[33] M. Nouman, S. I. Haider, and R. Ujjan, "Argument-Aware Runtime Least-Privilege Enforcement Against Tool-Poisoning-Induced Actions in MCP-Based Agentic Systems," *Future Internet*, vol. 18, no. 11, art. 606, 2026, doi: 10.3390/fi18110606.

[34] T. Shi, J. He, Z. Wang, H. Li, L. Wu, W. Guo, and D. Song, "Progent: Programmable Privilege Control for LLM Agents," arXiv:2504.11703, Apr. 2025.

[35] J. Adam, Y. Lu, D. Raghavan, M. Schwarzkopf, and N. Vasilakis, "Towards Practically-Secure Tools for AI Agents (Haven)," in *Proc. 6th European Workshop on Machine Learning and Systems (EuroMLSys '26)*, Edinburgh, UK, Apr. 2026, pp. 215–224, doi: 10.1145/3805621.3807645.

[36] Y. Guo *et al.*, "TimeTravelContainer: A Live Forking Sandbox for Stateful Agent Exploration," arXiv:2611.32255v1 (NVIDIA), Nov. 2026.

[37] Z. Yuan *et al.*, "ShieldNet: Network-Level Guardrails against Emerging Supply-Chain Injections in Agentic Systems," arXiv:2604.04426v2, Dec. 2026.

[38] S. Das, "Post-Resolution Network Egress Finality," IETF Individual Internet-Draft `draft-das-agent-network-egress-finality-00`, Dec. 2026.

[39] T. Liu, "From Tool Connection to Execution Control: Benchmarking Security Invariants in MCP-Style Agent Runtimes (HCP)," arXiv:2606.29073v2, Nov. 2026.

[40] I. Santos-Grueiro, "Lingering Authority: Revocable Resource-and-Effect Capabilities for Coding Agents (PORTICO)," arXiv:2606.22504v1, Jun. 2026.

[41] N. Aerakoni, "WIRE-DIFC: Zero-Annotation Wire-Level Information Flow Control, Provider-Binding Canonicalization, and Schema-to-Kernel Sandboxing for Multi-Transport AI Agents," Zenodo Technical Report, doi: 10.5281/zenodo.24642291, Nov. 2026.

[42] C. P. Wright, M. Martino, and E. Zadok, "NCryptfs: A Secure and Convenient Cryptographic File System," in *Proc. USENIX Annual Technical Conference (USENIX ATC)*, 2003, pp. 197–210.

[43] D. D. Redell, "Naming and Protection in Extendible Operating Systems," Ph.D. dissertation, University of California, Berkeley, 1974.

[44] M. S. Miller, "Robust Composition: Towards a Unified Approach to Access Control and Concurrency Control," Ph.D. dissertation, Johns Hopkins University, 2006.

[45] R. N. M. Watson, J. Anderson, B. Laurie, and K. Kennaway, "Capsicum: Practical Capabilities for UNIX," in *Proc. USENIX Security Symposium*, 2010, pp. 29–46.

[46] OpenBSD Project, "`pledge(2)` and `unveil(2)` — Restrict System Operations and Parts of a Restricted Filesystem View," *OpenBSD Manual Pages*, 2015–2026.

[47] A. Bittau, P. Marchenko, M. Handley, and B. Karp, "Wedge: Splitting Applications into Reduced-Privilege Compartments," in *Proc. USENIX NSDI*, 2008, pp. 309–322.

[48] S. Ghavamnia, T. Palit, S. Mishra, and M. Polychronakis, "Temporal System Call Specialization for Attack Surface Reduction," in *Proc. USENIX Security Symposium*, 2020, pp. 1749–1766.

[49] F. Roesner, T. Kohno, A. Moshchuk, B. Parno, H. J. Wang, and C. Cowan, "User-Driven Access Control: Rethinking Permission Granting in Modern Operating Systems," in *Proc. IEEE Symposium on Security and Privacy (S&P)*, 2012, pp. 224–238.

[50] P. Efstathopoulos *et al.*, "Labels and Event Processes in the Asbestos Operating System," in *Proc. ACM SOSP*, 2005, pp. 17–30.

[51] N. Zeldovich, S. Boyd-Wickizer, E. Kohler, and D. Mazières, "Making Information Flow Explicit in HiStar," in *Proc. USENIX OSDI*, 2006, pp. 263–278.

[52] M. Krohn, A. Yip, M. Brodsky, N. Cliffer, M. F. Kaashoek, E. Kohler, and R. Morris, "Information Flow Control for Standard OS Abstractions (Flume)," in *Proc. ACM SOSP*, 2007, pp. 321–334.

[53] Z. Huang, M. Tang, A. Guan, Q. Sun, and P. He, "'My Credentials, Please': Detecting Filesystem Capability Laundering in MCP Servers at Scale," arXiv:2610.22301v1, Oct. 2026.

[54] Z. Zha, Y. Tian, and X. Wang, "Agent Smith in Action: Internet-scale, Automated Security Analysis of MCP Tools (SCAN-MCP)," arXiv:2611.36552v1 (ICSE 2027), Nov. 2026.

[55] Y. Tan *et al.*, "MCP-SandboxScan: WASM-based Secure Execution and Runtime Analysis for MCP Tools," arXiv:2601.01241v2, 2026.
