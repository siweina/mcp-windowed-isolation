# IEEE TDSC Submission Guide & Cover Letter (`EpochGate`)

This folder contains the **IEEE Transactions on Dependable and Secure Computing (IEEE TDSC)** Regular Paper submission bundle, compiled with TeX Live 2026 (`pdflatex` + `bibtex`, official `\documentclass[10pt,journal,compsoc]{IEEEtran}`) and verified through two rounds of independent 17-page visual and compliance QA.

## 1. Submission Files Checklist

| File | Role in IEEE Author Portal / ScholarOne | Size / Pages | Notes |
|---|---|---|---|
| `EpochGate_TDSC_Main.pdf` | **Main Manuscript** (Regular Paper) | **12 pages** (exact free limit) | 0 warnings, 0 overfull boxes, 100% embedded fonts, single-blind (TDSC standard), 6 vector figures (`Fig. 1`–`Fig. 6` strictly sequential), 8 tables (`TABLE 1`–`TABLE 8`), 55 IEEE references, author bio |
| `EpochGate_TDSC_Supplemental.pdf` | **Supplemental Material** (separate upload) | **5 pages** | `TABLE S1`–`TABLE S7` (experiment traceability + exact kernels, full 25-server cohort + env disclosures, 11 hardening suites, T1 exposure lookup, 13-row denoiser breakdown, matched $n=1$ code-exec timings, reproduction steps) |
| `main.tex`, `references.bib`, `main.bbl`, `supplement.tex`, `../figures/fig1`–`fig6.pdf` | **LaTeX Source** (for final camera-ready / production or optional source upload) | Source files | Reproducible with `pdflatex` + `bibtex`; zero custom `.cls` edits |

> **Page Charge Check (MOPC):** IEEE TDSC Regular Papers have a **12-page base limit** (including abstract, figures, references, and author biography). `EpochGate_TDSC_Main.pdf` is **exactly 12 pages**, incurring **$0 Mandatory Overlength Page Charges**. Appendices are cleanly separated into `EpochGate_TDSC_Supplemental.pdf` per IEEE Computer Society rules.

---

## 2. Ready-to-Copy ScholarOne Metadata

- **Manuscript Type:** Regular Paper
- **Review Model:** Single-Anonymous (Single-Blind — IEEE TDSC default; double-anonymous is not offered by TDSC)
- **Title:**
  `EpochGate: Unprivileged Call-Windowed Capability Control for Stateful Black-Box MCP Servers`
- **Abstract (194 words, 1 paragraph, 0 math, 0 citations):**
  > Model Context Protocol (MCP) servers bundle heterogeneous tools inside one long-running local process, creating a mismatch between per-call intent and process-wide OS privileges. Static sandboxes preserve state but expose all tool privileges continuously; per-call clean-copy fork or restart sandboxes destroy in-memory state, interactive sub-runtimes, and database sessions; and privileged BPF-LSM prototypes require root while mediating access primarily at acquisition (open/connect). We present EpochGate, an unprivileged (uid=1000, CapEff=0) Linux call-windowed capability runtime for unmodified stateful MCP servers. EpochGate pairs a monotonic static ceiling—Landlock ABI 8 with signal/abstract-socket scoping, PR_SET_DUMPABLE(0) /proc/environ shielding, and a zero-CONTINUE seccomp-BPF filter blocking io_uring, UDP/SCTP, and MSG_FASTOPEN—with three reversible, epoch-synchronized planes: an openat2-hardened FUSE broker, a parent seccomp_unotify/pidfd_getfd TCP dialer, and an in-process epoch TCP proxy, bootstrapped by a noise-separated Observed Resource Footprint profiler intersected with a trusted CallerGrant envelope. Across 23 unique non-demo packages, 39.1% (9/23; 95% CI: 22.2%–59.2%) exhibit live-state restart loss and enforceable heterogeneity. On Linux 7.0.0-48-generic, unified EpochGate blocks all 21 cross-layer attack probes in our suite while preserving resident state and PostgreSQL pg_backend_pid() sessions at 5.41–15.75 ms warm median latency, achieving 14/14 benign pass and 5/5 policy enforcement versus 12/14 and 2/5 for upstream sandlock learn.
- **Keywords / Index Terms:**
  `Model Context Protocol (MCP)`, `least-privilege sandboxing`, `capability revocation`, `Linux Landlock`, `FUSE`, `seccomp-BPF`, `stateful tool isolation`, `dynamic policy inference`
- **Author:**
  Minghui Liu · Independent Researcher · `siweikongjian2947@gmail.com` · ORCID `0009-0002-9200-4852`

---

## 3. Ready-to-Copy Cover Letter (Paste into ScholarOne)

```text
Dear Editor-in-Chief and Editorial Board of IEEE Transactions on Dependable and Secure Computing,

Please consider our original Regular Paper, "EpochGate: Unprivileged Call-Windowed Capability Control for Stateful Black-Box MCP Servers," for publication in IEEE Transactions on Dependable and Secure Computing (IEEE TDSC).

Summary and Fit with IEEE TDSC:
Local Model Context Protocol (MCP) servers bundle heterogeneous tools inside one long-running OS process, forcing practitioners to choose between permissive process-wide static sandboxes, state-destroying per-call fork/restart sandboxes, or root-privileged BPF-LSM monitors. This manuscript presents (1) a pre-specified, zero-substitution 25-server Linux ecosystem study quantifying stateful heterogeneity across 23 unique non-demo MCP packages; (2) EpochGate, a strictly unprivileged (uid=1000, CapEff=0) Linux call-windowed capability runtime combining a monotonic Landlock ABI 8 + 58-instruction zero-CONTINUE seccomp-BPF + PR_SET_DUMPABLE(0) static ceiling with three reversible, epoch-linearized enforcement planes (FUSE broker, parent seccomp_unotify/pidfd_getfd TCP dialer, and in-process epoch TCP proxy), accompanied by a nine-channel complete-mediation analysis; and (3) a noise-separated Observed Resource Footprint policy synthesizer bounded by a trusted CallerGrant envelope, evaluated head-to-head on Linux 7.0.0-48-generic against static sandboxes, Sandlock 0.9.2 / sandlock learn, and Meta MCPGuard-Dynamic.

Originality, Preprint, Artifact, and Compliance Disclosures:
1. Originality: This manuscript is original work and is not currently under consideration by any other journal or conference. (A distinct, earlier study by the author examining static cross-layer permission compilation—permbridge, Zenodo DOI: 10.5281/zenodo.24704180—is currently under review elsewhere and is explicitly cited as Reference [6]; EpochGate addresses the orthogonal problem of unprivileged dynamic per-call enforcement and post-acquisition handle revocation on stateful servers.)
2. Preprint Notice: In accordance with IEEE Computer Society preprint policies, an earlier single-column preprint version of this manuscript is archived on Zenodo (Concept DOI: 10.5281/zenodo.25095992; v1.1 DOI: 10.5281/zenodo.25095993).
3. Open-Source Artifact & Supplemental Material: All source code, pre-specified cohort traces, unified Linux 7.0.0-48-generic regression logs, exposure model scripts, and figure generators are publicly archived under the MIT License at https://github.com/siweina/mcp-windowed-isolation (Release v1.1). Supporting tables (Tables S1–S7) and reproduction instructions are uploaded separately as Supplemental Material so that the main manuscript strictly adheres to the 12-page regular paper limit.
4. AI-Assistance Disclosure: Consistent with IEEE Computer Society author guidelines, large language model assistants were used to assist with benchmark harness scripting, editorial prose polishing, and LaTeX formatting. All research design, security analysis, experimental execution, quantitative verification, and final manuscript content were directed and verified by the author, who takes full responsibility for the work.

Thank you for your time and consideration.

Sincerely,
Minghui Liu
Independent Researcher
ORCID: 0009-0002-9200-4852
E-mail: siweikongjian2947@gmail.com
```

---

## 4. Step-by-Step Submission Workflow When Ready

1. **Verify Author Info & Sign In to IEEE TDSC Submission Portal (Research Exchange)**:
   - Official TDSC Homepage: `https://www.computer.org/csdl/journal/tq`
   - Official TDSC Author Information (verified live): `https://www.computer.org/csdl/journal/tq/write-for-us/15068` (confirms Regular Paper = **12 double-column pages** incl. references & biographies before MOPC, up to 18 pages with MOPC; Supplemental Material must be uploaded as a separate file with no page limit).
   - Official Overlength Policy: `https://www.computer.org/csdl/journal/tq/write-for-us/201973`
   - Direct Submission Portal (**Submit a Manuscript**): `https://ieee.atyponrex.com/journal/tdsc-cs` (redirects to IEEE Research Exchange `https://ieee.submission.researchexchange.com/submission/dashboard?siteName=tdsc-cs`).
2. **Upload Files**:
   - Upload `EpochGate_TDSC_Main.pdf` as **Main Document** (12 pages).
   - Upload `EpochGate_TDSC_Supplemental.pdf` as **Supplemental Material** (5 pages — never merge into Main PDF).
3. **Fill Metadata & Disclosures**:
   - Paste Title, 194-word Abstract, Keywords, and Cover Letter from Sections 2–3 above.
   - Link your ORCID (`0009-0002-9200-4852`).
   - Answer the IEEE AI-generated content / editing disclosure question transparently matching the Cover Letter & Section 9 of the paper.
   - Choose **No** for Open Access unless you intend to pay an APC (traditional subscription publication has **$0 fee** when within 12 pages!).
4. **Verify System-Compiled Proof PDF & Submit**:
   - Download the ScholarOne/Author Portal proof PDF, glance at Page 1 and Page 12, and click **Submit**.
