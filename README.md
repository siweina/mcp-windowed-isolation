# EpochGate (`mcp-windowed-isolation`)

**Unprivileged Call-Windowed Capability Control for Stateful Black-Box MCP Servers**

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25095992.svg)](https://doi.org/10.5281/zenodo.25095992)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Author:** Minghui Liu (Independent Researcher, ORCID: [`0009-0002-9200-4852`](https://orcid.org/0009-0002-9200-4852))  
**Preprint:** [Zenodo (`10.5281/zenodo.25095992`)](https://doi.org/10.5281/zenodo.25095992) · [v1.1 Record (`10.5281/zenodo.25095993`)](https://doi.org/10.5281/zenodo.25095993) · [`paper/EpochGate_Preprint_v1.1.pdf`](paper/EpochGate_Preprint_v1.1.pdf) · [`paper/preprint_en_v1.md`](paper/preprint_en_v1.md) (Preprint v1.1, prepared for *IEEE Transactions on Dependable and Secure Computing*)

---

## Overview

**EpochGate** is a strictly unprivileged (`uid=1000`, `CapEff=0`) Linux call-windowed capability runtime for unmodified, stateful Model Context Protocol (MCP) servers. It resolves the tool-to-process granularity mismatch without requiring `root` privileges, BPF-LSM loading, or upstream server modifications:

1. **Monotonic Kernel Static Ceiling (`epochgate_net_sup`):** Combines Linux Landlock ABI 8 (hiding host `<backing>`, restricting TCP connect to local proxy ports, enabling `LANDLOCK_SCOPE_SIGNAL | LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` and `ptrace_read` domain protection), `prctl(PR_SET_DUMPABLE, 0)` across all three TCB processes (`/proc/<pid>/environ` shielding), and a 58-instruction zero-`CONTINUE` seccomp-BPF filter blocking `io_uring`, UDP/SCTP, `AF_UNIX DGRAM`, `MSG_FASTOPEN`, and child `PR_SET_DUMPABLE != 1`.
2. **Reversible Epoch-Synchronized Enforcement Planes:**
   - **`epochgate_fuse.c`** (838 LOC): `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` userspace FUSE broker (`direct_io=1`, `FUSE_CAP_DIRECT_IO_ALLOW_MMAP`, kernel passthrough disabled) enforcing per-path/per-operation `DENY`/`RO`/`RW`, `O_RDWR` read-only mediation, `getattr`/`readdir` gating, live-descriptor suspension/resumption, and `in_flight` close drain barriers.
   - **`epochgate_net_sup.c`** (827 LOC): Parent-process `seccomp_unotify` + `pidfd_getfd()` dialer validating `(dst_ip, dst_port)` with zero `CONTINUE` and transparently routing authorized TCP connections to mapped loopback proxy ports, with subreaper process-tree cleanup.
   - **`epochgate_proxy.py`** (360 LOC) & **`epochgate_coordinator.py`** (540 LOC): Protocol-agnostic in-process multi-target epoch TCP proxy (silent keep-alive across unauthorized windows, 0 B client-payload admission + `RST` circuit-breaking, `EVENT_WRITE` backpressure queuing, pre-open `MSG_PEEK` sweep, lazy pool reconnection) coordinated via monotonic-epoch atomic transitions and cross-`setsid()` fail-closed quarantine.
3. **Black-Box Observed Resource Footprint (`stage_2b_expansion/general_profiler.py` & `stage_2d_footprint/footprint_engine.py`):** Frozen three-signal attribution denoiser and mutation-aware candidate policy synthesizer (`O_RDWR -> RO` downgrade + argument parameterization) strictly intersected with a trusted `CallerGrant` envelope.

---

## Key Verified Results (Linux `7.0.0-48-generic`, `uid=1000`, `CapEff=0`)

- **Pre-Specified 25-Server Ecosystem Study** (Cohort 2 locked prior to execution at commit [`44e0fda`](https://github.com/siweina/mcp-windowed-isolation/commit/44e0fdaff7ac6f202cce6b17273b4201f72c3d21), 0 source edits, 0 substitutions): **39.1%** (`9/23`, 95% Wilson CI: `22.2%–59.2%`) of unique non-demo packages combine live-state restart loss (`M1`) with enforceable privilege heterogeneity (`M5`).
- **Unified Three-Layer Integration (`stage_final_unified/unified_regression_results.json`):**
  - **`Exp-EnvShield` (`U1`):** Verifies same-UID `/proc/<pid>/environ` leakage on `DUMPABLE=1` peers under `yama/ptrace_scope=1` and proves 3/3 TCB `PR_SET_DUMPABLE(0)` + 4/4 Landlock `PTRACE_MODE_READ` blocking without breaking parent `pidfd_getfd()`.
  - **`Exp-UnifiedS8` (`U2`):** Blocks **21/21** cross-layer attack probes on unmodified `@wonderwhy-er/desktop-commander@0.3.5` (0 B sink delta, `cnt_sendmsg_unotify=0`, 1.64 ms median control overhead) while preserving live Python REPL state (`X=424242`) and TCP `conn=1` across an `IDLE_CLOSED` gap.
  - **`Exp-SameKernelBench` & `Exp-MultiDSN` (`U3`):** Same-kernel `Linux 7.0.0-48-generic` warm median latency **5.41 ms** (`S4` SQLite, vs. Native 4.54 ms / Sandlock 10.94 ms / Cold Restart 1,006.36 ms) and **15.75 ms** (`S8`, vs. Native 11.65 ms / Sandlock 15.72 ms p95 39.47 ms vs. EpochGate p95 27.47 ms); preserves PostgreSQL 18.7 `pg_backend_pid() = 9477` across an unauthorized `NET=DENY` SQLite window (`1 -> 1 -> 1` proxy connections, `W4` 0 B admitted / 0 rows).
  - **`Exp-RealSandlockLearn` (`U4`):** On identical 5-server held-out tests (14 benign / 5 enforcement), **EpochGate Footprint (+Grant)** achieves **14/14 (0.0% FDR)** and **5/5 (100%)** vs. **12/14 (14.3% FDR)** and **2/5 (40.0%)** for live upstream `sandlock learn` (CLI v0.9.2).

---

## Repository Structure

| Path | Description |
|---|---|
| [`epochgate/`](epochgate/) | **Final unified EpochGate runtime** (`epochgate_fuse.c`, `epochgate_net_sup.c`, `epochgate_coordinator.py`, `epochgate_proxy.py`, `epochgate_policy.py` — 2,742 LOC) |
| [`stage_final_unified/`](stage_final_unified/) | Unified Linux `7.0.0-48-generic` regression suite (`U1–U4`) and archived `unified_regression_results.json` |
| [`paper/`](paper/) | Preprint Markdown (`preprint_en_v1.md`), PDF (`EpochGate_Preprint_v1.1.pdf`), PDF builder (`build_preprint_pdf.py`), figure generator (`generate_figures.py`), 6 publication figures (`figures/`), and provenance-verified exposure model (`compute_exposure_model.py`, `exposure_model_verified.json`) |
| [`competitor_audit/`](competitor_audit/) | ASCII-normalized `Sandlock 0.9.2` boundary audit JSON (`stage01b_sandlock_results.json`) |
| [`stage_p/`](stage_p/) | Kernel primitive verification harnesses (`P.1` unotify/Landlock/DNS, `P.2` FUSE live-fd/mmap/WAL, `P.3` TCP epoch barrier) |
| [`stage_0_2_sampling/`](stage_0_2_sampling/) | Cohort 1 (`S1–S10`) sampling scripts and `stage02_results.json` |
| [`stage_0_3_e2e/`](stage_0_3_e2e/) | Initial 5-way file-side E2E evaluation (`stage03_e2e_results.json`) |
| [`stage_1a_hardened/`](stage_1a_hardened/) – [`stage_1c_hardened/`](stage_1c_hardened/) | TCB isolation, drain barriers, `io_uring`, zero-`CONTINUE` `sendmsg` TOCTOU, `openat2`, fault quarantine, and backpressure verification logs |
| [`stage_2a_mcpguard/`](stage_2a_mcpguard/) | Head-to-head evaluation against untouched `Meta MCPGuard-Dynamic` (`d91e9d78`) and post-acquisition `Exp-PostAcq` (`stage2a_results.json`) |
| [`stage_2b_expansion/`](stage_2b_expansion/) | Frozen three-signal denoiser (`general_profiler.py`) and pre-specified Cohort 2 (`S11–S25`) expansion (`stage2b_results.json`) |
| [`stage_2c_usability/`](stage_2c_usability/) | Four-regime code-execution usability vs. security Pareto ablation on `S8` and `S17` (`stage2c_results.json`) |
| [`stage_2d_footprint/`](stage_2d_footprint/) | Footprint candidate synthesizer (`footprint_engine.py`), held-out `H1–H5`/`NT1–NT4` denoiser tests, live `CapEff=0` tests, and cold-start poisoning (`stage2d_results.json`) |

---

## Building & Reproducing Locally

### 1. Compile Unified EpochGate C Binaries (Linux `>= 6.6`, `libfuse3-dev`)
```bash
gcc -O2 -Wall -Wextra -Werror epochgate/epochgate_fuse.c -o epochgate/epochgate_fuse $(pkg-config --cflags --libs fuse3) -lpthread
gcc -O2 -Wall -Wextra -Werror epochgate/epochgate_net_sup.c -o epochgate/epochgate_net_sup -lpthread
```

### 2. Regenerate Exposure Model, Figures, and Preprint PDF (from archived JSONs)
```bash
python3 paper/compute_exposure_model.py
python3 paper/generate_figures.py
python3 paper/build_preprint_pdf.py
```

### 3. Run Unified Final Regression Suite (Linux `7.0+`, `uid=1000`, `CapEff=0`)
```bash
export EPOCHGATE_PG_DSN="postgres://stagep:stagep_pass@127.0.0.1:5432/stage02_db"
python3 stage_final_unified/run_unified_regression.py
```

---

## Citation

If you use EpochGate or its ecosystem survey/regression artifacts, please cite the Zenodo Concept DOI (`10.5281/zenodo.25095992`, always resolving to the latest version) or v1.1 DOI (`10.5281/zenodo.25095993`):

```bibtex
@misc{liu2026epochgate,
  author       = {Liu, Minghui},
  title        = {{EpochGate}: Unprivileged Call-Windowed Capability Control for Stateful Black-Box {MCP} Servers},
  year         = {2026},
  month        = dec,
  publisher    = {Zenodo},
  version      = {v1.1},
  doi          = {10.5281/zenodo.25095992},
  url          = {https://doi.org/10.5281/zenodo.25095992}
}
```

---

## License

Released under the [MIT License](LICENSE). Dynamically links system `libfuse3` (LGPL-2.1) at runtime.
