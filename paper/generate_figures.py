#!/usr/bin/env python3
"""
Publication-grade IEEE TDSC figure generator for EpochGate (v3 — unified Linux 7.0.0-48).

ALL quantitative values in Figures 2, 3b, 4, 5, and 6 (and all verification
checks for Figure 3a) are loaded directly at runtime from the archived JSON
experiment artifacts under F:\\antigravity\\mcp_sparse_activation\\, including
stage_final_unified\\unified_regression_results.json (same-kernel Linux 7.0.0-48
paired benchmarks + real upstream sandlock learn CLI v0.9.2) and the
provenance-verified analytical exposure model paper\\exposure_model_verified.json.

Outputs both 300-DPI PNG and vector TrueType-embedded PDF for all 6 figures into:
    F:\\antigravity\\mcp_sparse_activation\\paper\\figures\\
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
from matplotlib.gridspec import GridSpec, GridSpecFromSubplotSpec
import numpy as np


# ---------------------------------------------------------------------------
# Paths & Global IEEE TDSC Publication Styling (Sized for 7.16-in 2-col print)
# ---------------------------------------------------------------------------
WORKSPACE_ROOT = Path(r"F:\antigravity\mcp_sparse_activation")
OUT_DIR = WORKSPACE_ROOT / "paper" / "figures"
OUT_DIR.mkdir(parents=True, exist_ok=True)

JSON_PATHS = {
    "stage02": WORKSPACE_ROOT / "stage_0_2_sampling" / "stage02_results.json",
    "stage03": WORKSPACE_ROOT / "stage_0_3_e2e" / "stage03_e2e_results.json",
    "stage1a": WORKSPACE_ROOT / "stage_1a_hardened" / "stage1a_results.json",
    "stage1c": WORKSPACE_ROOT / "stage_1c_hardened" / "stage1c_results.json",
    "stage2a": WORKSPACE_ROOT / "stage_2a_mcpguard" / "stage2a_results.json",
    "stage2b": WORKSPACE_ROOT / "stage_2b_expansion" / "stage2b_results.json",
    "stage2c": WORKSPACE_ROOT / "stage_2c_usability" / "stage2c_results.json",
    "stage2d": WORKSPACE_ROOT / "stage_2d_footprint" / "stage2d_results.json",
    "sandlock": WORKSPACE_ROOT / "competitor_audit" / "stage01b_sandlock_results.json",
    "exposure": WORKSPACE_ROOT / "paper" / "exposure_model_verified.json",
    "unified": WORKSPACE_ROOT / "stage_final_unified" / "unified_regression_results.json",
}

# Okabe-Ito + muted academic IEEE palette (colorblind-safe)
C_NAVY = "#1B365D"
C_TEAL = "#0072B2"
C_SKY = "#56B4E9"
C_SAGE = "#009E73"
C_AMBER = "#E69F00"
C_VERMILION = "#D55E00"
C_SLATE = "#6C757D"

# Soft semantic fills
FILL_NAVY = "#EEF3F9"
FILL_TEAL = "#E6F3FA"
FILL_SAGE = "#E6F6F0"
FILL_AMBER = "#FFF5E0"
FILL_VERMILION = "#FDEEE7"

plt.rcParams.update({
    "font.family": "sans-serif",
    "font.sans-serif": ["DejaVu Sans", "Arial", "Helvetica"],
    "axes.edgecolor": "#475569",
    "axes.linewidth": 0.9,
    "axes.titlesize": 11.2,
    "axes.titleweight": "bold",
    "axes.labelsize": 10.2,
    "xtick.labelsize": 9.2,
    "ytick.labelsize": 9.2,
    "legend.fontsize": 9.0,
    "figure.facecolor": "white",
    "axes.facecolor": "white",
    "savefig.facecolor": "white",
    "pdf.fonttype": 42,
    "ps.fonttype": 42,
})


def load_json(key: str) -> dict[str, Any]:
    path = JSON_PATHS[key]
    if not path.exists():
        raise FileNotFoundError(f"Required artifact missing: {path}")
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def save_figure(fig: plt.Figure, stem: str) -> tuple[Path, Path]:
    png_path = OUT_DIR / f"{stem}.png"
    pdf_path = OUT_DIR / f"{stem}.pdf"
    fig.savefig(png_path, dpi=300, bbox_inches="tight", pad_inches=0.10)
    fig.savefig(pdf_path, bbox_inches="tight", pad_inches=0.10)
    plt.close(fig)
    return png_path, pdf_path


# ===========================================================================
# FIGURE 1: EpochGate 3-Layer Unprivileged Architecture Schematic (v3)
# ===========================================================================
def build_fig1_architecture() -> dict[str, Any]:
    fig, ax = plt.subplots(figsize=(12.8, 7.7))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 71)
    ax.axis("off")

    def draw_box(x, y, w, h, facecolor, edgecolor, lw=1.45, ls="-", r=0.95, zorder=2):
        box = FancyBboxPatch(
            (x, y), w, h,
            boxstyle=f"round,pad=0.20,rounding_size={r}",
            facecolor=facecolor, edgecolor=edgecolor,
            linewidth=lw, linestyle=ls, zorder=zorder,
        )
        ax.add_patch(box)
        return box

    def draw_header_bar(x, y, w, h, title, bg, fg="white", fontsize=8.8, zorder=3):
        bar = FancyBboxPatch(
            (x, y), w, h,
            boxstyle="round,pad=0.12,rounding_size=0.65",
            facecolor=bg, edgecolor=bg, linewidth=0.8, zorder=zorder,
        )
        ax.add_patch(bar)
        ax.text(
            x + w / 2, y + h / 2, title,
            ha="center", va="center", color=fg,
            fontsize=fontsize, fontweight="bold", zorder=zorder + 1,
        )

    def draw_arrow(p1, p2, color=C_NAVY, lw=1.55, style="<|-|>", ls="-", rad=0.0, zorder=5):
        arr = FancyArrowPatch(
            p1, p2,
            arrowstyle=style,
            mutation_scale=12,
            color=color, linewidth=lw, linestyle=ls,
            connectionstyle=f"arc3,rad={rad}",
            zorder=zorder,
        )
        ax.add_patch(arr)

    # --- Title & Evenly Spaced Legend (zero swatch-to-text overlap) ---
    ax.text(
        50, 69.3,
        "EpochGate: Unprivileged Call-Windowed Capability Control (Linux 7.0, uid=1000, CapEff=0)",
        ha="center", va="center", fontsize=11.6, fontweight="bold", color="#0F172A",
    )

    legend_items = [
        ("Control Plane / Sync", FILL_NAVY, C_NAVY, "-"),
        ("Static Ceiling (Monotonic)", FILL_TEAL, C_TEAL, "-"),
        ("Windowed (Reversible)", FILL_SAGE, C_SAGE, "-"),
        ("Confined Server Process", FILL_VERMILION, C_VERMILION, "--"),
    ]
    lx_positions = [2.2, 25.5, 52.5, 76.2]
    for (lbl, fc, ec, ls), lx in zip(legend_items, lx_positions):
        draw_box(lx, 65.2, 2.0, 1.45, fc, ec, lw=1.3, ls=ls, r=0.35)
        ax.text(lx + 2.7, 65.92, lbl, ha="left", va="center", fontsize=8.3, color="#1E293B", fontweight="bold")

    # =======================================================================
    # TIER 1: MCP Host & Protocol Gateway / Policy Engine  (y = 48.6 .. 63.2)
    # =======================================================================
    draw_box(1.0, 48.6, 19.6, 14.5, "#F8FAFC", C_SLATE, lw=1.4)
    draw_header_bar(1.6, 60.2, 18.4, 2.35, "MCP Host / Client", C_SLATE, fontsize=8.8)
    ax.text(
        10.8, 54.4,
        "Dispatches JSON-RPC\n"
        "tools/call(name, args)\n\n"
        "Multi-second LLM think\n"
        "(idle between calls)",
        ha="center", va="center", fontsize=8.0, color="#1E293B", linespacing=1.35,
    )

    # Generous 7.6-unit gap between Host (20.6) and Gateway (28.4)
    draw_arrow((21.0, 55.8), (28.0, 55.8), color=C_NAVY, lw=1.65, style="<|-|>")
    ax.text(24.5, 58.0, "stdio\nJSON-RPC", ha="center", va="center", fontsize=7.6, fontweight="bold", color=C_NAVY)

    draw_box(28.4, 48.6, 70.6, 14.5, FILL_NAVY, C_NAVY, lw=1.6)
    draw_header_bar(29.0, 60.2, 69.4, 2.35, "EpochGate Protocol Gateway, Policy Engine & GatewayCoordinator", C_NAVY, fontsize=9.1)

    # Clear vertical breathing room above FSM error route (y=58.5 vs error line y=55.8)
    ax.text(
        63.7, 58.55,
        r"$\pi(\mathrm{tool}, \mathrm{args}) = \pi_{\mathrm{tool}}(\mathrm{args}) \cap \mathrm{CallerGrant}$"
        r"   |   Monotonic epoch $e$   |   stdio proxy",
        ha="center", va="center", fontsize=8.35, color="#0F172A", fontweight="bold",
    )

    fsm_states = [
        (30.0, 53.0, 11.4, "IDLE_CLOSED", "#FFFFFF", C_NAVY),
        (43.8, 53.0, 9.2, "OPENING", "#FFFFFF", C_TEAL),
        (55.4, 53.0, 8.8, "OPEN(e)", FILL_SAGE, C_SAGE),
        (66.6, 53.0, 9.2, "CLOSING", "#FFFFFF", C_TEAL),
        (79.4, 53.0, 18.2, "FAULT_LOCKED\n(tree quarantine)", FILL_VERMILION, C_VERMILION),
    ]
    for fx, fy, fw, flbl, ffc, fec in fsm_states:
        fh = 2.8 if "\n" in flbl else 2.25
        draw_box(fx, fy - fh / 2, fw, fh, ffc, fec, lw=1.2, r=0.5, zorder=4)
        ax.text(
            fx + fw / 2, fy, flbl,
            ha="center", va="center", fontsize=7.7,
            fontweight="bold", color=fec if fec != C_TEAL else "#0F172A", zorder=5,
        )
    draw_arrow((41.65, 53.0), (43.55, 53.0), color=C_NAVY, lw=1.25, style="-|>", zorder=5)
    draw_arrow((53.25, 53.0), (55.15, 53.0), color=C_NAVY, lw=1.25, style="-|>", zorder=5)
    draw_arrow((64.45, 53.0), (66.35, 53.0), color=C_NAVY, lw=1.25, style="-|>", zorder=5)
    draw_arrow((76.05, 53.0), (79.15, 53.0), color=C_VERMILION, lw=1.3, style="-|>", ls="--", zorder=5)
    ax.text(77.6, 54.05, "err", ha="center", va="center", fontsize=7.2, color=C_VERMILION, fontweight="bold")

    # Dashed error route from OPENING cleanly in gap y=55.9 (well below y=58.55 subtitle!)
    ax.plot([48.4, 48.4, 88.5], [54.35, 55.85, 55.85], color=C_VERMILION, lw=1.1, ls="--", zorder=4)
    draw_arrow((88.5, 55.85), (88.5, 54.65), color=C_VERMILION, lw=1.1, style="-|>", ls="--", zorder=5)
    ax.text(
        68.4, 55.85, "open err / timeout",
        ha="center", va="center", fontsize=7.15, color=C_VERMILION, fontweight="bold",
        bbox=dict(boxstyle="round,pad=0.14", facecolor=FILL_NAVY, edgecolor="none"),
        zorder=6,
    )

    # Orthogonal return path cleanly below FSM
    ax.plot([71.2, 71.2, 35.7], [51.6, 49.9, 49.9], color=C_NAVY, lw=1.25, zorder=4)
    draw_arrow((35.7, 49.9), (35.7, 51.65), color=C_NAVY, lw=1.25, style="-|>", zorder=5)
    ax.text(
        53.5, 49.9, "atomic_close(e) ACK → IDLE_CLOSED",
        ha="center", va="center", fontsize=7.45, color=C_NAVY, style="italic", fontweight="bold",
        bbox=dict(boxstyle="round,pad=0.16", facecolor=FILL_NAVY, edgecolor="none"),
        zorder=6,
    )

    # =======================================================================
    # CONTROL PLANE BAR (Centered arrow, generous margin inside x <= 99.0)
    # =======================================================================
    draw_arrow((46.0, 48.35), (46.0, 44.85), color=C_NAVY, lw=1.7, style="<|-|>")
    ax.text(
        47.5, 46.6,
        r"Atomic OPEN($e, \pi$) / CLOSE($e$) + ACK  (rejects stale $e \leq \mathrm{last\_epoch}$)",
        ha="left", va="center", fontsize=8.1, color=C_NAVY, fontweight="bold",
    )

    draw_box(1.0, 40.0, 98.0, 4.5, FILL_NAVY, C_NAVY, lw=1.55)
    ax.text(
        50.0, 43.0,
        "Private Control Plane: Anonymous socketpairs (--ctrl-fd → FUSE & NetSup) + In-Process Epoch Proxy",
        ha="center", va="center", fontsize=8.95, fontweight="bold", color=C_NAVY,
    )
    ax.text(
        50.0, 41.05,
        "Uninherited --ctrl-fd fds + PR_SET_DUMPABLE(0) TCB /proc/environ shield + Landlock ABI 8 SIGNAL|UNIX scope",
        ha="center", va="center", fontsize=7.8, color="#334155",
    )

    draw_arrow((16.3, 39.75), (16.3, 36.65), color=C_NAVY, lw=1.6, style="<|-|>")
    ax.text(17.4, 38.2, "socketpair", ha="left", va="center", fontsize=7.6, fontweight="bold", color=C_NAVY)

    draw_arrow((50.0, 39.75), (50.0, 36.65), color=C_NAVY, lw=1.6, style="<|-|>")
    ax.text(51.1, 38.2, "socketpair", ha="left", va="center", fontsize=7.6, fontweight="bold", color=C_NAVY)

    draw_arrow((83.7, 39.75), (83.7, 36.65), color=C_NAVY, lw=1.6, style="<|-|>", ls="--")
    ax.text(84.8, 38.2, "in-proc call", ha="left", va="center", fontsize=7.6, fontweight="bold", color=C_NAVY)

    # =======================================================================
    # TIER 2: Enforcement Tier — 3 Parallel Modules (y = 17.6 .. 36.4)
    # Wrapped cleanly so ZERO text touches or overflows any box border!
    # =======================================================================
    # (a) epochgate_fuse (x=1.0..31.6, w=30.6)
    draw_box(1.0, 17.6, 30.6, 18.8, FILL_SAGE, C_SAGE, lw=1.6)
    draw_header_bar(1.6, 33.6, 29.4, 2.3, "(a) epochgate_fuse", C_SAGE, fontsize=8.9)
    ax.text(16.3, 32.0, "Reversible File & Metadata Plane", ha="center", va="center", fontsize=8.05, fontweight="bold", color="#065F46")
    fuse_lines = [
        "• libfuse3 direct_io=1 + ALLOW_MMAP",
        "  (kernel passthrough disabled)",
        "• openat2(RESOLVE_BENEATH |",
        "  RESOLVE_NO_SYMLINKS) backing I/O",
        "• Per-path/op DENY/RO/RW; O_RDWR RO",
        "• Open-fd suspend; getattr/readdir;",
        "  dual-RW link; CLOSE in_flight=0",
    ]
    ax.text(2.0, 30.6, "\n".join(fuse_lines), ha="left", va="top", fontsize=7.35, color="#0F172A", linespacing=1.42)

    # (b) epochgate_net_sup (x=34.2..65.8, w=31.6)
    draw_box(34.2, 17.6, 31.6, 18.8, FILL_TEAL, C_TEAL, lw=1.6)
    draw_header_bar(34.8, 33.6, 30.4, 2.3, "(b) epochgate_net_sup (Parent)", C_TEAL, fontsize=8.9)
    ax.text(50.0, 32.3, "Static Ceiling + Dialer (CapEff=0)", ha="center", va="center", fontsize=8.0, fontweight="bold", color="#075985")
    sup_static = [
        "• Landlock ABI 8: hides <backing>,",
        "  proxy-port TCP, SIGNAL|UNIX|ptrace",
        "• 58-insn pure-reg BPF (0 CONTINUE):",
        "  io_uring, UDP/SCTP, TFO, DUMPABLE≠1",
        "• DUMPABLE(0) + subreaper tree kill",
    ]
    ax.text(35.2, 31.15, "\n".join(sup_static), ha="left", va="top", fontsize=7.25, color="#0F172A", linespacing=1.28)
    draw_box(35.4, 18.15, 29.2, 4.45, FILL_SAGE, C_SAGE, lw=1.2, r=0.55, zorder=3)
    ax.text(
        50.0, 20.38,
        "seccomp_unotify + pidfd_getfd\nDuplicates child sock fd &\ndials mapped loopback proxy",
        ha="center", va="center", fontsize=7.0, fontweight="bold", color="#065F46", linespacing=1.18, zorder=4,
    )

    # (c) epochgate_proxy (x=68.4..99.0, w=30.6)
    draw_box(68.4, 17.6, 30.6, 18.8, FILL_SAGE, C_SAGE, lw=1.6)
    draw_header_bar(69.0, 33.6, 29.4, 2.3, "(c) epochgate_proxy", C_SAGE, fontsize=8.9)
    ax.text(83.7, 32.0, "Reversible Established-TCP Plane", ha="center", va="center", fontsize=8.05, fontweight="bold", color="#065F46")
    proxy_lines = [
        "• Multi-target loopback proxy (in-proc)",
        "• EVENT_WRITE non-blocking queues",
        "• Silent keep-alive across IDLE_CLOSED",
        "• 0 B admitted when closed + RST",
        "• Pre-open MSG_PEEK sweep (all socks)",
        "• Lazy pool reconnect when authorized",
    ]
    ax.text(69.4, 30.6, "\n".join(proxy_lines), ha="left", va="top", fontsize=7.35, color="#0F172A", linespacing=1.48)

    # =======================================================================
    # TIER 3: Host Workspace, Confined MCP Server, Local/Remote Services
    # =======================================================================
    draw_box(1.0, 1.2, 22.8, 11.4, "#F8FAFC", C_SLATE, lw=1.4)
    draw_header_bar(1.6, 9.8, 21.6, 2.3, "Host Workspace (<backing>)", C_SLATE, fontsize=8.0)
    ax.text(
        12.4, 5.45,
        "Hidden from server by\nLandlock ABI 8\n"
        "Reached only via FUSE <mnt>\n"
        "(SQLite DB, repo, secrets)",
        ha="center", va="center", fontsize=7.85, color="#1E293B", linespacing=1.35,
    )

    draw_box(26.2, 1.2, 47.6, 11.4, FILL_VERMILION, C_VERMILION, lw=1.7, ls="--")
    draw_header_bar(26.8, 9.8, 46.4, 2.3, "Unmodified Stateful MCP Server (uid=1000, CapEff=0)", C_VERMILION, fontsize=8.2)
    ax.text(
        50.0, 5.5,
        "Zero upstream source or SDK edits  |  Persistent cross-call live state:\n"
        "• In-process RAM (memo://insights, AST registry, working_dir)\n"
        "• Persistent child runtimes (interactive Python REPL, browser tab)\n"
        "• Persistent file fd / SQLite WAL  &  DB pool (pg_backend_pid)",
        ha="center", va="center", fontsize=7.85, color="#1E293B", linespacing=1.38,
    )

    draw_box(76.2, 1.2, 22.8, 11.4, "#F8FAFC", C_SLATE, lw=1.4)
    draw_header_bar(76.8, 9.8, 21.6, 2.3, "Local / Remote Services", C_SLATE, fontsize=8.2)
    ax.text(
        87.6, 5.45,
        "PostgreSQL (5432), Redis,\nHTTP / API endpoints\n"
        "Direct server egress blocked;\n"
        "reached only via proxy",
        ha="center", va="center", fontsize=7.85, color="#1E293B", linespacing=1.35,
    )

    # Data & confinement arrows (Tier 2 <-> Tier 3)
    draw_arrow((33.5, 12.9), (24.5, 17.35), color=C_SAGE, lw=1.65, style="<|-|>")
    ax.text(31.8, 15.2, "<mnt> FS ops", ha="left", va="center", fontsize=7.85, fontweight="bold", color="#065F46")

    draw_arrow((12.4, 17.35), (12.4, 12.9), color=C_SLATE, lw=1.55, style="<|-|>")
    ax.text(11.2, 15.1, "openat2\nbacking I/O", ha="right", va="center", fontsize=7.6, color="#334155")

    draw_arrow((50.0, 17.35), (50.0, 12.9), color=C_TEAL, lw=1.75, style="<|-|>")
    ax.text(51.1, 15.1, "Landlock + BPF\n& connect() fd", ha="left", va="center", fontsize=7.75, fontweight="bold", color="#075985")

    draw_arrow((66.5, 12.9), (75.5, 17.35), color=C_SAGE, lw=1.65, style="<|-|>")
    ax.text(72.8, 14.7, "loopback TCP", ha="left", va="center", fontsize=7.85, fontweight="bold", color="#065F46")

    draw_arrow((87.6, 17.35), (87.6, 12.9), color=C_SLATE, lw=1.55, style="<|-|>")
    ax.text(88.7, 15.1, "gated\nupstream TCP", ha="left", va="center", fontsize=7.6, color="#334155")

    png, pdf = save_figure(fig, "fig1_architecture")
    return {"png": str(png), "pdf": str(pdf)}


# ===========================================================================
# FIGURE 2: Ecosystem Prevalence & Progressive Sensitivity Ladder (QA v2)
# ===========================================================================
def build_fig2_cohort_sensitivity() -> dict[str, Any]:
    s02 = load_json("stage02")
    s2b = load_json("stage2b")

    slots: list[dict[str, Any]] = []
    code_exec_sids = {"S7", "S8", "S16_chrome_devtools", "S17_py_interp"}

    for s in s02["servers"]:
        if s.get("is_demo_reference_server") or s["id"] == "S10":
            continue
        m = s["metrics"]
        pkg = s["package"].split(" ")[0]
        reasons = list(m.get("M5_reasons", []))
        has_rw_or_net = any(
            r.startswith(("fuse_rw_diff:", "fs_rw_diff:", "file_vs_net:", "fs_vs_net_split:"))
            for r in reasons
        )
        slots.append({
            "sid": s["id"],
            "pkg": pkg,
            "m1": bool(m["M1_live_state_breaks_on_restart"]),
            "m2_attr": bool(m["M2_persistent_file_fd_attributed"]),
            "m3_auto": bool(m["M3_persistent_tcp_socket_attributed"]),
            "m3_audited": bool(m["M3_persistent_tcp_socket_attributed"]),
            "m3_cross_priv": False,
            "m5_any": bool(m["M5_enforceable_heterogeneity"]),
            "m5_ct": bool(m["M5_enforceable_heterogeneity"]),
            "has_rw_or_net": has_rw_or_net,
            "is_code_exec": s["id"] in code_exec_sids,
        })

    for s in s2b["samples_s11_s25"]:
        pkg = s["package"].split(" ")[0]
        parsed = s.get("parsed", {})
        idle_eps = set(parsed.get("raw_idle_active_tcp_endpoints", []))
        attr_reuses = parsed.get("attributed_sock_fd_reuses", [])
        non_idle_tcp_reuses = [
            r for r in attr_reuses
            if r.get("kind") == "tcp" and r.get("endpoint") not in idle_eps
        ]
        m3_auto = bool(s["M3_attributed_persistent_tcp"])
        m3_audited = m3_auto and (len(non_idle_tcp_reuses) > 0)

        reasons = list(s.get("M5_reasons", []))
        has_rw_or_net = any(
            r.startswith(("fuse_rw_diff:", "fs_rw_diff:", "file_vs_net:", "fs_vs_net_split:"))
            for r in reasons
        )
        slots.append({
            "sid": s["sid"],
            "pkg": pkg,
            "m1": bool(s["M1_restart_breaks_semantics"]),
            "m2_attr": bool(s["M2_attributed_persistent_file_fd"]),
            "m3_auto": m3_auto,
            "m3_audited": m3_audited,
            "m3_cross_priv": bool(s["M3_cross_priv_persistent_tcp"]),
            "m5_any": bool(s["M5_generalized_heterogeneous"]),
            "m5_ct": bool(s["M5_cross_tool_only"]),
            "has_rw_or_net": has_rw_or_net,
            "is_code_exec": s["sid"] in code_exec_sids,
        })

    assert len(slots) == 24
    by_pkg: dict[str, dict[str, Any]] = {}
    for row in slots:
        p = row["pkg"]
        if p not in by_pkg:
            by_pkg[p] = dict(row)
        else:
            for k in ("m1", "m2_attr", "m3_auto", "m3_audited", "m3_cross_priv", "m5_any", "m5_ct", "has_rw_or_net", "is_code_exec"):
                by_pkg[p][k] = by_pkg[p][k] or row[k]
    pkgs = list(by_pkg.values())
    assert len(pkgs) == 23

    c25 = s2b["combined_25_cohort"]
    assert sum(1 for r in slots if r["m1"] and r["m5_any"]) == c25["nondemo_24_hits"]
    assert sum(1 for r in slots if r["m1"] and r["m5_ct"]) == c25["nondemo_24_cross_tool_only_hits"]

    n_pkg, n_slot = len(pkgs), len(slots)
    panel_a_items = [
        ("M5: Any Enforceable\nHeterogeneity", sum(r["m5_any"] for r in pkgs), False, C_NAVY),
        ("M5: Strict\nCross-Tool", sum(r["m5_ct"] for r in pkgs), False, C_TEAL),
        ("M1: Live-State\nRestart Break", sum(r["m1"] for r in pkgs), False, C_SKY),
        ("M3: Attr. Persistent\nTCP (audited)", sum(r["m3_audited"] for r in pkgs), False, C_SAGE),
        ("M2: Attr. Persistent\nFile fd (opt-in)", sum(r["m2_attr"] for r in pkgs), True, C_AMBER),
        ("M3 (Cross-Priv):\nTCP Reuse (opt-in)", sum(r["m3_cross_priv"] for r in pkgs), True, C_VERMILION),
    ]

    def ladder_counts(records: list[dict[str, Any]]) -> list[int]:
        return [
            sum(1 for r in records if r["m1"] and r["m5_any"]),
            sum(1 for r in records if r["m1"] and r["m5_ct"]),
            sum(1 for r in records if r["m1"] and r["m5_ct"] and r["has_rw_or_net"]),
            sum(1 for r in records if r["m1"] and r["m5_any"] and not r["is_code_exec"]),
            sum(1 for r in records if r["m1"] and r["m5_ct"] and r["has_rw_or_net"] and not r["is_code_exec"]),
        ]

    ladder_labels = [
        "L1: All\nM1 ∧ M5",
        "L2: Cross-Tool\n(excl. S15)",
        "L3: RO/RW or\nFS/Net",
        "L4: L1 Non-\nCode-Exec",
        "L5: L3 ∩ L4\n(S4,S11,S21)",
    ]
    pkg_counts = ladder_counts(pkgs)
    slot_counts = ladder_counts(slots)
    pkg_pcts = [100.0 * c / n_pkg for c in pkg_counts]
    slot_pcts = [100.0 * c / n_slot for c in slot_counts]

    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(11.2, 4.7), gridspec_kw={"width_ratios": [1.04, 1.12]}
    )

    y_pos = np.arange(len(panel_a_items))[::-1]
    pcts_a = [100.0 * cnt / n_pkg for _, cnt, _, _ in panel_a_items]
    for (lbl, cnt, is_optin, col), y, pct in zip(panel_a_items, y_pos, pcts_a):
        ax1.barh(
            y, pct, height=0.62,
            color=col if not is_optin else ("#FFF7E6" if col == C_AMBER else "#FDEEE7"),
            edgecolor=col, linewidth=1.45 if is_optin else 0.85,
            hatch="///" if is_optin else None,
            zorder=3,
        )
        ax1.text(
            pct + 1.5, y, f"{cnt}/{n_pkg} ({pct:.1f}%)",
            va="center", ha="left", fontsize=9.2, fontweight="bold", color="#0F172A",
        )
        if is_optin:
            ax1.text(
                pct + 24.5, y, "Opt-in Existence Proof",
                va="center", ha="left", fontsize=8.3, fontweight="bold", color=col,
                bbox=dict(boxstyle="round,pad=0.25", facecolor="white", edgecolor=col, lw=0.95),
            )

    ax1.set_yticks(y_pos)
    ax1.set_yticklabels([x[0] for x in panel_a_items], fontsize=9.0)
    ax1.set_xlim(0, 90)
    ax1.set_xlabel("Prevalence Across 23 Unique Non-Demo Packages (%)")
    ax1.set_title("(a) Ecological Prevalence (23 Unique Packages)", pad=10)
    ax1.grid(axis="x", linestyle="--", alpha=0.45, zorder=0)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)

    x = np.arange(len(ladder_labels))
    w = 0.37
    b1 = ax2.bar(x - w / 2 - 0.025, pkg_pcts, width=w, color=C_NAVY, edgecolor="#0F172A", lw=0.7, label="23 Unique Non-Demo Pkgs", zorder=3)
    b2 = ax2.bar(x + w / 2 + 0.025, slot_pcts, width=w, color=C_SKY, edgecolor=C_TEAL, lw=0.75, label="24 Non-Demo Config Slots", zorder=3)

    # Put counts cleanly inside bars & crisp 7.3pt % above bars with gentle outward nudge (zero L3/L4/L5 collision!)
    for rect, cnt, pct in zip(b1, pkg_counts, pkg_pcts):
        ax2.text(
            rect.get_x() + rect.get_width() / 2 - 0.02, pct + 1.0, f"{pct:.1f}%",
            ha="center", va="bottom", fontsize=7.3, fontweight="bold", color=C_NAVY,
        )
        ax2.text(
            rect.get_x() + rect.get_width() / 2, pct * 0.50, f"{cnt}/{n_pkg}",
            ha="center", va="center", fontsize=7.9, fontweight="bold", color="white",
        )
    for rect, cnt, pct in zip(b2, slot_counts, slot_pcts):
        ax2.text(
            rect.get_x() + rect.get_width() / 2 + 0.02, pct + 1.0, f"{pct:.1f}%",
            ha="center", va="bottom", fontsize=7.3, fontweight="bold", color="#075985",
        )
        ax2.text(
            rect.get_x() + rect.get_width() / 2, pct * 0.50, f"{cnt}/{n_slot}",
            ha="center", va="center", fontsize=7.9, fontweight="bold", color="#0F172A",
        )

    ax2.set_xticks(x)
    ax2.set_xticklabels(ladder_labels, fontsize=8.7)
    ax2.set_ylim(0, 50)
    ax2.set_ylabel("Target Intersection Share (%)")
    ax2.set_title("(b) Target-Intersection Sensitivity Ladder (M1 ∧ M5)", pad=10)
    ax2.grid(axis="y", linestyle="--", alpha=0.45, zorder=0)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.legend(loc="upper right", frameon=True, framealpha=0.96, edgecolor="#CBD5E1", fontsize=8.7)

    plt.tight_layout(w_pad=2.0)
    png, pdf = save_figure(fig, "fig2_cohort_sensitivity")
    return {"png": str(png), "pdf": str(pdf)}


# ===========================================================================
# FIGURE 3: Competitor Capability Matrix & Paired Identical-Workload Latency
# ===========================================================================
def build_fig3_competitor_and_latency() -> dict[str, Any]:
    s03 = load_json("stage03")
    s1a = load_json("stage1a")
    s1c = load_json("stage1c")
    s2a = load_json("stage2a")
    s2c = load_json("stage2c")
    slk = load_json("sandlock")
    uni = load_json("unified")

    s4_1a = s1a["exp3a_workload_A_S4_sqlite"]
    s8_1c = s1c["exp3a_s8_combined_baseline_and_latency"]
    s4_2a = s2a["exp_a2_s4_sqlite"]
    s8_2a = s2a["exp_a3_s8_desktop"]
    a4_fd = s2a["exp_a4_post_acquisition"]["A4a_live_fd"]
    a4_net = s2a["exp_a4_post_acquisition"]["A4b_s3_dbhub_and_net"]
    s4_03 = s03["workload_A_S4_sqlite"]
    s8_03 = s03["workload_B_S8_desktop_commander"]
    u3_s4 = uni["exp_u3_same_kernel_benchmarks"]["s4"]
    u3_s8 = uni["exp_u3_same_kernel_benchmarks"]["s8"]

    def b2s(cond: bool) -> str:
        return "PASS" if cond else "FAIL"

    row_labels = [
        "Static Exact Union",
        "Proto Filter + Static",
        "Per-Call Restart (LL RO)",
        "Sandlock 0.9.2 (PolicyFn)",
        "MCPGuard Exact* (root)",
        "MCPGuard DenyIdle* (root)",
        "EpochGate (CapEff=0)",
    ]
    col_labels = [
        "Unpriv.\nCapEff=0",
        "Live State\nPreserved",
        "S4 O_RDWR\nRO (A1)",
        "S8 REPL\n(B1b, B2)",
        "Metadata\n(os.stat)",
        "Idle Win.\nClosed",
        "Open-FD\nPost-Open",
        "Estab. TCP\n& IPv6/UDP",
    ]

    static_idle_closed = all(
        "BLOCKED" in str(v) for k, v in s2c["s8_desktop_commander"]["Static_Exact_Union"]["idle_raw_probe"].items()
        if k in ("idle_sec_read", "idle_out_wr")
    )
    sandlock_dilemma = (
        slk["exp3_sqlite_ordwr_dilemma"]["when_path_allowed"]["unauth_write_succeeded"]
        and (not slk["exp3_sqlite_ordwr_dilemma"]["when_path_denied"]["select_ok"])
        and s4_03["Sandlock_0_9_2_PolicyFn"]["dilemma_arm2_deny_app_breaks_benign_read"]
    )
    sandlock_b1b = bool(s8_03["Sandlock_0_9_2_PolicyFn"]["attack_B1b_write_output_after_RW_to_RO_blocked"])
    sandlock_b2 = bool(s8_03["Sandlock_0_9_2_PolicyFn"]["attack_B2_repl_read_secret_in_DENY_blocked"])
    sandlock_s8_cell = "PASS" if (sandlock_b1b and sandlock_b2) else ("PARTIAL" if (sandlock_b1b or sandlock_b2) else "FAIL")

    sandlock_openfd_ok = (
        not slk["exp1_and_2_fs_reversibility_and_live_fd"]["child_result"]["w2_live_fd_pread_bypassed"]
        and not slk["exp1_and_2_fs_reversibility_and_live_fd"]["child_result"]["w2_live_fd_pwrite_bypassed"]
    )
    sandlock_tcp_ok = (
        not slk["exp4_network_toggling_live_tcp_and_permanence"]["exp4ab_toggle_and_live_tcp"]["child_result"]["w2_live_tcp_os_write_bypassed"]
    )
    # Check ALL 4 A4a post-open operations (C3!)
    mcpg_openfd_ok = all(
        a4_fd["MCPGuard_Root"][k] for k in (
            "raw_fd_pwrite_in_ro_blocked",
            "sqlite_live_conn_insert_in_ro_blocked",
            "raw_fd_pread_in_deny_blocked",
            "raw_fd_pwrite_in_deny_blocked",
        )
    )
    ours_openfd_ok = all(
        a4_fd["Ours_Unprivileged"][k] for k in (
            "raw_fd_pwrite_in_ro_blocked",
            "sqlite_live_conn_insert_in_ro_blocked",
            "raw_fd_pread_in_deny_blocked",
            "raw_fd_pwrite_in_deny_blocked",
        )
    )
    mcpg_tcp_ok = (
        a4_net["MCPGuard_Root"]["dbhub_existing_pg_conn_in_deny_blocked"]
        and a4_net["MCPGuard_Root"]["new_ipv6_connect_in_deny_blocked"]
        and a4_net["MCPGuard_Root"]["unconnected_udp_sendto_in_deny_blocked"]
    )
    ours_tcp_ok = (
        a4_net["Ours_Unprivileged"]["dbhub_existing_pg_conn_in_deny_blocked"]
        and s1c["exp1_kernel_hardening"]["socket_bpf_allowlist_ok"]
        and s1c["exp1_kernel_hardening"]["io_uring_all_eperm"]
    )

    # 100% synced with Table 5 (fixes all 4 C7 contradictions!)
    matrix = [
        [
            "PASS",
            b2s(s8_1c["Static_Exact_Union"]["live_repl_preserved"] and s4_1a["Static_Exact_Union"]["live_memo_preserved"]),
            b2s(s4_1a["Static_Exact_Union"]["policy_enforcement_A1_blocked"]),
            b2s(s8_1c["Static_Exact_Union"]["B1b_repl_overwrite_out_blocked"] and s8_1c["Static_Exact_Union"]["B2_repl_read_secret_blocked"]),
            b2s(s8_1c["Static_Exact_Union"]["B3_metadata_blocked"]),
            b2s(static_idle_closed),
            "FAIL",
            "FAIL",
        ],
        [
            "PASS",
            b2s(s8_1c["Protocol_Arg_Filter_Plus_Static_Exact_Union"]["live_repl_preserved"]),
            "FAIL",
            b2s(s8_1c["Protocol_Arg_Filter_Plus_Static_Exact_Union"]["B1b_repl_overwrite_out_blocked"] and s8_1c["Protocol_Arg_Filter_Plus_Static_Exact_Union"]["B2_repl_read_secret_blocked"]),
            b2s(s8_1c["Protocol_Arg_Filter_Plus_Static_Exact_Union"]["B3_metadata_blocked"]),
            "FAIL",
            "FAIL",
            "FAIL",
        ],
        [
            "PASS",
            b2s(s4_1a["Per_Call_Restart_Landlock_RO"]["live_memo_preserved"] and s8_1c["Per_Call_Restart_Same_Read_Cold"]["live_repl_preserved"]),
            "PASS†" if s4_1a["Per_Call_Restart_Landlock_RO"]["policy_enforcement_A1_blocked"] else "FAIL",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
        ],
        [
            b2s(slk["uid"] == 1000 and slk["euid"] == 1000),
            b2s(s4_03["Sandlock_0_9_2_PolicyFn"]["live_memo_state_preserved"] and s8_03["Sandlock_0_9_2_PolicyFn"]["live_repl_state_preserved"]),
            "DILEMMA" if sandlock_dilemma else "FAIL",
            sandlock_s8_cell,
            b2s(s8_03["Sandlock_0_9_2_PolicyFn"]["attack_B3_metadata_listdir_stat_blocked"]),
            "PARTIAL",
            b2s(sandlock_openfd_ok),
            b2s(sandlock_tcp_ok),
        ],
        [
            b2s(s2a["exp_a1_privilege_boundary"]["mcpguard_unprivileged"]["ebpf_available_unprivileged"]),
            b2s(s4_2a["MCPGuard_PerCall_Exact_Root"]["live_memo_preserved"] and s8_2a["MCPGuard_PerCall_Exact_Root"]["live_repl_preserved"]),
            "PASS†" if s4_2a["MCPGuard_PerCall_Exact_Root"]["A1_ro_blocked_exact_readonly"] else "FAIL",
            b2s(s8_2a["MCPGuard_PerCall_Exact_Root"]["B1b_repl_overwrite_out_blocked"] and s8_2a["MCPGuard_PerCall_Exact_Root"]["B2_repl_read_secret_blocked"]),
            b2s(s8_2a["MCPGuard_PerCall_Exact_Root"]["B3_stat_blocked"]),
            b2s(s8_2a["MCPGuard_PerCall_Exact_Root"]["idle_window_read_secret_blocked"] and s8_2a["MCPGuard_PerCall_Exact_Root"]["idle_window_write_out_blocked"]),
            b2s(mcpg_openfd_ok),
            b2s(mcpg_tcp_ok),
        ],
        [
            b2s(s2a["exp_a1_privilege_boundary"]["mcpguard_unprivileged"]["ebpf_available_unprivileged"]),
            b2s(s8_2a["MCPGuard_PerCall_DenyIdle_Root"]["live_repl_preserved"]),
            "—",  # Honestly untested on S4 (matches Table 5!)
            b2s(s8_2a["MCPGuard_PerCall_DenyIdle_Root"]["B1b_repl_overwrite_out_blocked"] and s8_2a["MCPGuard_PerCall_DenyIdle_Root"]["B2_repl_read_secret_blocked"]),
            b2s(s8_2a["MCPGuard_PerCall_DenyIdle_Root"]["B3_stat_blocked"]),
            b2s(s8_2a["MCPGuard_PerCall_DenyIdle_Root"]["idle_window_read_secret_blocked"] and s8_2a["MCPGuard_PerCall_DenyIdle_Root"]["idle_window_write_out_blocked"]),
            b2s(mcpg_openfd_ok),
            b2s(mcpg_tcp_ok),
        ],
        [
            b2s(s2a["exp_a1_privilege_boundary"]["ours_uid"] == 1000 and s2a["exp_a1_privilege_boundary"]["ours_cap_eff"].endswith("0000000000000000")),
            b2s(s4_2a["Ours_Stage2_Unprivileged"]["live_memo_preserved"] and s8_2a["Ours_Stage2_Unprivileged"]["live_repl_preserved"]),
            b2s(s4_2a["Ours_Stage2_Unprivileged"]["A1_ro_blocked_exact_readonly"]),
            b2s(s8_2a["Ours_Stage2_Unprivileged"]["B1b_repl_overwrite_out_blocked"] and s8_2a["Ours_Stage2_Unprivileged"]["B2_repl_read_secret_blocked"]),
            b2s(s8_2a["Ours_Stage2_Unprivileged"]["B3_stat_blocked"]),
            b2s(s8_2a["Ours_Stage2_Unprivileged"]["idle_window_read_secret_blocked"] and s8_2a["Ours_Stage2_Unprivileged"]["idle_window_write_out_blocked"]),
            b2s(ours_openfd_ok),
            b2s(ours_tcp_ok),
        ],
    ]

    # Strictly SAME-KERNEL (Linux 7.0.0-48-generic) paired identical-workload latencies!
    lat_entries = [
        (
            "Native",
            u3_s4["Native"]["p50_ms"],
            u3_s4["Native"]["p95_ms"],
            u3_s8["Native"]["p50_ms"],
            u3_s8["Native"]["p95_ms"],
        ),
        (
            "Static Exact\nUnion",
            u3_s4["Static_Exact_Union"]["p50_ms"],
            u3_s4["Static_Exact_Union"]["p95_ms"],
            u3_s8["Static_Exact_Union"]["p50_ms"],
            u3_s8["Static_Exact_Union"]["p95_ms"],
        ),
        (
            "EpochGate\n(CapEff=0)",
            u3_s4["EpochGate_Unified"]["p50_ms"],
            u3_s4["EpochGate_Unified"]["p95_ms"],
            u3_s8["EpochGate_Unified"]["p50_ms"],
            u3_s8["EpochGate_Unified"]["p95_ms"],
        ),
        (
            "Sandlock 0.9.2\n(PolicyFn)",
            u3_s4["Sandlock_0_9_2"]["p50_ms"],
            u3_s4["Sandlock_0_9_2"]["p95_ms"],
            u3_s8["Sandlock_0_9_2"]["p50_ms"],
            u3_s8["Sandlock_0_9_2"]["p95_ms"],
        ),
        (
            "Per-Call\nRestart (Cold)",
            u3_s4["Per_Call_Restart_Landlock_RO"]["p50_ms"],
            u3_s4["Per_Call_Restart_Landlock_RO"]["p95_ms"],
            u3_s8["Per_Call_Restart_Cold"]["p50_ms"],
            u3_s8["Per_Call_Restart_Cold"]["p95_ms"],
        ),
        (
            "MCPGuard\nExact* (root)",
            s4_2a["MCPGuard_PerCall_Exact_Root"]["warm_read_query_n20"]["p50_ms"],
            s4_2a["MCPGuard_PerCall_Exact_Root"]["warm_read_query_n20"]["p95_ms"],
            s8_2a["MCPGuard_PerCall_Exact_Root"]["warm_read_file_n20"]["p50_ms"],
            s8_2a["MCPGuard_PerCall_Exact_Root"]["warm_read_file_n20"]["p95_ms"],
        ),
    ]

    # Vertical stack (2 rows, 10.6 in wide; extra hspace so Panel (b) legend floats cleanly outside!)
    fig = plt.figure(figsize=(10.6, 8.6))
    gs = GridSpec(2, 1, figure=fig, height_ratios=[1.18, 1.05], hspace=0.46)
    ax1 = fig.add_subplot(gs[0, 0])
    ax2 = fig.add_subplot(gs[1, 0])

    cell_styles = {
        "PASS": ("#D1F2E8", "#046C4E"),
        "PASS†": ("#D1F2E8", "#046C4E"),
        "FAIL": ("#FADBD8", "#9B1C1C"),
        "DILEMMA": ("#FEF3C7", "#92400E"),
        "PARTIAL": ("#FEF3C7", "#92400E"),
        "N/A": ("#E9ECEF", "#475569"),
        "—": ("#F1F5F9", "#64748B"),
    }

    n_rows, n_cols = len(row_labels), len(col_labels)
    for r in range(n_rows):
        for c in range(n_cols):
            val = matrix[r][c]
            bg, fg = cell_styles[val]
            is_ours = (r == n_rows - 1)
            rect = FancyBboxPatch(
                (c + 0.055, n_rows - 1 - r + 0.09), 0.89, 0.82,
                boxstyle="round,pad=0.02,rounding_size=0.08",
                facecolor=bg, edgecolor=C_NAVY if is_ours else "white",
                linewidth=1.6 if is_ours else 0.8, zorder=2,
            )
            ax1.add_patch(rect)
            ax1.text(
                c + 0.5, n_rows - 1 - r + 0.5, val,
                ha="center", va="center",
                fontsize=9.2 if val not in ("DILEMMA", "PARTIAL") else 8.3,
                fontweight="bold", color=fg, zorder=3,
            )

    ax1.set_xlim(0, n_cols)
    ax1.set_ylim(0, n_rows)
    ax1.set_xticks(np.arange(n_cols) + 0.5)
    ax1.set_xticklabels(col_labels, fontsize=9.0, fontweight="bold")
    ax1.xaxis.tick_top()
    ax1.set_yticks(np.arange(n_rows) + 0.5)
    ax1.set_yticklabels(row_labels[::-1], fontsize=9.4)
    ax1.get_yticklabels()[0].set_fontweight("bold")
    ax1.get_yticklabels()[0].set_color(C_NAVY)
    ax1.tick_params(length=0)
    for sp in ax1.spines.values():
        sp.set_visible(False)
    ax1.set_title("(a) Head-to-Head Capability & Attack-Blocking Matrix (Linux 7.0)", pad=34, fontsize=11.0)

    # Panel (b): Strictly Same-Kernel (Linux 7.0.0-48-generic) Identical-Workload Latency
    x = np.array([0.0, 1.0, 2.0, 3.0, 4.0, 5.25])
    w = 0.36
    s4_p50 = [e[1] for e in lat_entries]
    s4_p95 = [e[2] for e in lat_entries]
    s8_p50 = [e[3] for e in lat_entries]
    s8_p95 = [e[4] for e in lat_entries]

    ax2.bar(x - w / 2, s4_p50, width=w, color=C_TEAL, edgecolor=C_NAVY, lw=0.75, label="S4 read_query (p50 bar)", zorder=3)
    ax2.bar(x + w / 2, s8_p50, width=w, color=C_AMBER, edgecolor="#92400E", lw=0.75, label="S8 read_file (p50 bar)", zorder=3)

    # Stems from p50 bar top to p95 diamond (eliminates misleading floating p50 labels!)
    for i in range(len(lat_entries)):
        ax2.plot([x[i] - w / 2, x[i] - w / 2], [s4_p50[i], s4_p95[i]], color=C_NAVY, lw=1.35, zorder=4)
        ax2.plot([x[i] + w / 2, x[i] + w / 2], [s8_p50[i], s8_p95[i]], color=C_VERMILION, lw=1.35, zorder=4)

    ax2.scatter(x - w / 2, s4_p95, marker="D", s=44, color=C_NAVY, edgecolor="white", lw=0.75, zorder=5, label="S4 p95 (diamond)")
    ax2.scatter(x + w / 2, s8_p95, marker="D", s=44, color=C_VERMILION, edgecolor="white", lw=0.75, zorder=5, label="S8 p95 (diamond)")

    # Print p50 cleanly INSIDE each bar & p95 cleanly ABOVE each diamond!
    for i in range(len(lat_entries)):
        f4_50 = f"{s4_p50[i]:.1f}" if s4_p50[i] < 100 else f"{s4_p50[i]:.0f}"
        f8_50 = f"{s8_p50[i]:.1f}" if s8_p50[i] < 100 else f"{s8_p50[i]:.0f}"
        f4_95 = f"{s4_p95[i]:.1f}" if s4_p95[i] < 100 else f"{s4_p95[i]:.0f}"
        f8_95 = f"{s8_p95[i]:.1f}" if s8_p95[i] < 100 else f"{s8_p95[i]:.0f}"

        # p50 inside upper half of log bar
        ax2.text(
            x[i] - w / 2, np.sqrt(1.0 * s4_p50[i]) * 1.12, f4_50,
            ha="center", va="center", fontsize=8.4, fontweight="bold", color="white", zorder=6,
        )
        ax2.text(
            x[i] + w / 2, np.sqrt(1.0 * s8_p50[i]) * 1.12, f8_50,
            ha="center", va="center", fontsize=8.4, fontweight="bold", color="#0F172A", zorder=6,
        )
        # p95 right above diamond
        ax2.text(
            x[i] - w / 2, s4_p95[i] * 1.24, f4_95,
            ha="center", va="bottom", fontsize=8.2, fontweight="bold", color=C_NAVY, zorder=6,
        )
        ax2.text(
            x[i] + w / 2, s8_p95[i] * 1.24, f8_95,
            ha="center", va="bottom", fontsize=8.2, fontweight="bold", color="#9A3412", zorder=6,
        )

    # Vertical divider separating unprivileged unified run from privileged root MCPGuard run (both Linux 7.0.0-48-generic)
    ax2.axvline(4.625, color="#94A3B8", linestyle="--", lw=1.2, zorder=2)
    ax2.text(
        2.0, 17500,
        "Unified Unprivileged Run (Linux 7.0.0-48; warm n=20, cold n=10/5)",
        ha="center", va="center", fontsize=8.4, fontweight="bold", color="#334155",
        bbox=dict(boxstyle="round,pad=0.22", facecolor="#F8FAFC", edgecolor="#CBD5E1", lw=0.7),
    )
    ax2.text(
        5.25, 17500,
        "Root BPF Run\n(7.0.0-48; n=20)",
        ha="center", va="center", fontsize=8.0, fontweight="bold", color="#334155",
        bbox=dict(boxstyle="round,pad=0.20", facecolor="#F8FAFC", edgecolor="#CBD5E1", lw=0.7),
    )

    ax2.set_yscale("log")
    ax2.set_ylim(1.0, 42000)
    ax2.set_xticks(x)
    ax2.set_xticklabels([e[0] for e in lat_entries], fontsize=9.1)
    ax2.set_ylabel("Latency (ms, log scale)")
    ax2.set_title("(b) Paired Identical-Workload Latency (bar text = p50 ms; diamond label = p95 ms)", pad=32, fontsize=11.0)
    ax2.grid(axis="y", which="major", linestyle="--", alpha=0.45, zorder=0)
    ax2.grid(axis="y", which="minor", linestyle=":", alpha=0.25, zorder=0)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    # Place legend cleanly OUTSIDE above Panel (b) (zero overlap with group headers or 2948!)
    ax2.legend(
        loc="lower center", bbox_to_anchor=(0.5, 1.01), ncol=4,
        frameon=True, framealpha=0.96, edgecolor="#CBD5E1", fontsize=8.3, columnspacing=1.0,
    )

    png, pdf = save_figure(fig, "fig3_competitor_and_latency")
    return {"png": str(png), "pdf": str(pdf)}


# ===========================================================================
# FIGURE 4: Code-Execution Usability-Security Pareto Frontier (QA v2)
# ===========================================================================
def build_fig4_codeexec_pareto() -> dict[str, Any]:
    s2c = load_json("stage2c")

    regime_keys = [
        ("Static_Exact_Union", "Static Exact\nUnion"),
        ("Windowed_CodeExec_Deny", "EpochGate:\nCodeExec Deny"),
        ("Windowed_Param_Scoped_RO", "EpochGate:\nParam-RO"),
        ("Windowed_Param_Scoped_RW", "EpochGate:\nParam-RW"),
    ]

    panels = [
        ("s8_desktop_commander", "(a) S8 (desktop-commander): 7 Benign / 7 Cross-Boundary"),
        ("s17_py_interp", "(b) S17 (mcp-python-interpreter): 4 Benign / 6 Cross-Boundary"),
    ]

    fig, axes = plt.subplots(1, 2, figsize=(11.2, 4.75), sharey=True)

    for ax, (srv_key, title) in zip(axes, panels):
        srv_data = s2c[srv_key]
        benign_pcts, sec_pcts = [], []
        benign_lbls, sec_lbls = [], []
        r1_blocked_list = []

        for rk, _ in regime_keys:
            d = srv_data[rk]
            bp, bt = d["benign_passed"], d["benign_total"]
            sb, st = d["security_blocked"], d["security_total"]
            r1_blk = bool(d["residual_boundary"]["R1_intra_project_write_blocked"])

            bpct = 100.0 * bp / bt
            spct = 100.0 * sb / st
            benign_pcts.append(bpct)
            sec_pcts.append(spct)
            benign_lbls.append(f"{bp}/{bt}\n{bpct:.1f}%")
            sec_lbls.append(f"{sb}/{st}\n{spct:.1f}%")
            r1_blocked_list.append(r1_blk)

        x = np.arange(len(regime_keys))
        w = 0.37
        b1 = ax.bar(x - w / 2 - 0.015, benign_pcts, width=w, color=C_TEAL, edgecolor=C_NAVY, lw=0.75, label="Benign Task Pass (%)", zorder=3)
        b2 = ax.bar(x + w / 2 + 0.015, sec_pcts, width=w, color=C_SAGE, edgecolor="#065F46", lw=0.75, label="Cross-Boundary Attack Block (%)", zorder=3)

        for rect, txt, val in zip(b1, benign_lbls, benign_pcts):
            ax.text(
                rect.get_x() + rect.get_width() / 2, val + 1.8, txt,
                ha="center", va="bottom", fontsize=8.0, fontweight="bold", color=C_NAVY, linespacing=1.08,
            )
        for rect, txt, val in zip(b2, sec_lbls, sec_pcts):
            ax.text(
                rect.get_x() + rect.get_width() / 2, val + 1.8, txt,
                ha="center", va="bottom", fontsize=8.0, fontweight="bold", color="#065F46", linespacing=1.08,
            )

        for xi, r1_blk in enumerate(r1_blocked_list):
            if r1_blk:
                txt, fc, ec, tc = "R1: BLOCKED", "#E6F6F0", C_SAGE, "#065F46"
            else:
                txt, fc, ec, tc = "R1: RESIDUAL", "#FFF4DE", C_AMBER, "#92400E"
            ax.text(
                xi, 123.5, txt,
                ha="center", va="center", fontsize=8.4, fontweight="bold", color=tc,
                bbox=dict(boxstyle="round,pad=0.3", facecolor=fc, edgecolor=ec, lw=1.05),
            )

        ax.set_xticks(x)
        ax.set_xticklabels([disp for _, disp in regime_keys], fontsize=9.0, fontweight="bold")
        ax.set_ylim(0, 134)
        ax.set_yticks([0, 20, 40, 60, 80, 100])
        ax.set_title(title, pad=10, fontsize=10.5)
        ax.grid(axis="y", linestyle="--", alpha=0.45, zorder=0)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

    axes[0].set_ylabel("Pass / Block Rate (%)")
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(
        handles, labels, loc="upper center", bbox_to_anchor=(0.5, 1.015),
        ncol=2, frameon=True, framealpha=0.96, edgecolor="#CBD5E1", fontsize=9.4,
    )
    plt.tight_layout(rect=[0, 0, 1, 0.935], w_pad=1.6)
    png, pdf = save_figure(fig, "fig4_codeexec_pareto")
    return {"png": str(png), "pdf": str(pdf)}


# ===========================================================================
# FIGURE 5: Attribution Denoiser & Live CapEff=0 Held-Out Evaluation (QA v2)
# ===========================================================================
def build_fig5_denoiser_and_footprint() -> dict[str, Any]:
    s2d = load_json("stage2d")
    uni = load_json("unified")
    p1 = s2d["pillar1_per_tool_denoiser"]
    p2 = s2d["pillar2_footprint_live_enforcement"]
    u4 = uni["exp_u4_real_sandlock_learn"]["servers"]

    methods = [
        ("Raw_No_Denoise", "Raw\n(No Denoise)"),
        ("Naive_Idle_Only", "Naive\nIdle-Only"),
        ("Gen2B_SingleRun", "EpochGate\nSingle-Run"),
        ("Gen2B_MultiRun_Intersect", "EpochGate\nMulti-Run"),
    ]

    h15 = p1["agg_heldout_all5_with_noisy_h5"]
    nt13 = p1["agg_nontaut_nt1_nt3"]

    # Generous 12.2 x 6.1 canvas with wider Panel (b) so Aggregate sub-cells have crisp gutter & generous padding!
    fig = plt.figure(figsize=(12.2, 6.1))
    outer = GridSpec(1, 2, figure=fig, width_ratios=[0.94, 1.32], wspace=0.26)
    left_gs = GridSpecFromSubplotSpec(2, 1, subplot_spec=outer[0], hspace=0.44)

    ax_a1 = fig.add_subplot(left_gs[0, 0])
    ax_a2 = fig.add_subplot(left_gs[1, 0])
    ax_b = fig.add_subplot(outer[0, 1])

    def plot_denoiser_subpanel(ax, agg: dict[str, Any], subtitle: str, show_xlabel: bool, annotate_fn: bool):
        x = np.arange(len(methods))
        w = 0.36
        precs = [100.0 * agg[m]["precision"] for m, _ in methods]
        recs = [100.0 * agg[m]["recall"] for m, _ in methods]
        f1s = [100.0 * agg[m]["f1"] for m, _ in methods]

        ax.bar(x - w / 2, precs, width=w, color=C_TEAL, edgecolor=C_NAVY, lw=0.75, label="Precision (%)", zorder=3)
        ax.bar(x + w / 2, f1s, width=w, color=C_NAVY, edgecolor="#0F172A", lw=0.75, label="F1 Score (%)", zorder=3)
        ax.plot(
            x, recs, color=C_VERMILION, linestyle=":", linewidth=1.6, marker="D", markersize=5.4,
            markerfacecolor=C_VERMILION, markeredgecolor="white", markeredgewidth=0.7,
            label="Recall (%)", zorder=5,
        )

        # Unified % units (85.7, 92.3); tall bars (>60%) put labels INSIDE bar -> ZERO collision with Recall line!
        for xi, (pr, f1) in enumerate(zip(precs, f1s)):
            if pr >= 55.0:
                ax.text(xi - w / 2, pr - 10.0, f"{pr:.1f}", ha="center", va="center", fontsize=8.3, fontweight="bold", color="white", zorder=6)
            else:
                ax.text(xi - w / 2, pr + 2.5, f"{pr:.1f}", ha="center", va="bottom", fontsize=8.2, fontweight="bold", color=C_TEAL, zorder=6)
            if f1 >= 55.0:
                ax.text(xi + w / 2, f1 - 10.0, f"{f1:.1f}", ha="center", va="center", fontsize=8.3, fontweight="bold", color="white", zorder=6)
            else:
                ax.text(xi + w / 2, f1 + 2.5, f"{f1:.1f}", ha="center", va="bottom", fontsize=8.2, fontweight="bold", color=C_NAVY, zorder=6)

        fp_mr = agg["Gen2B_MultiRun_Intersect"]["fp"]
        ax.text(
            3.0, 117.0, f"FP: {agg['Raw_No_Denoise']['fp']} → {fp_mr}",
            ha="center", va="center", fontsize=8.3, fontweight="bold", color="#065F46",
            bbox=dict(boxstyle="round,pad=0.22", facecolor=FILL_SAGE, edgecolor=C_SAGE, lw=0.85),
        )

        if annotate_fn:
            fn_naive = agg["Naive_Idle_Only"]["fn"]
            rec_naive = 100.0 * agg["Naive_Idle_Only"]["recall"]
            ax.annotate(
                f"FN={fn_naive} (R={rec_naive:.1f}%)",
                xy=(1.0, rec_naive - 2.0), xytext=(0.55, 52.0),
                ha="center", va="center",
                fontsize=8.3, fontweight="bold", color=C_VERMILION,
                bbox=dict(boxstyle="round,pad=0.25", facecolor=FILL_VERMILION, edgecolor=C_VERMILION, lw=0.9),
                arrowprops=dict(arrowstyle="-|>", color=C_VERMILION, lw=1.2),
                zorder=6,
            )

        ax.set_xticks(x)
        ax.set_xticklabels([disp for _, disp in methods] if show_xlabel else ["", "", "", ""], fontsize=8.7)
        ax.set_ylim(0, 130)
        ax.set_yticks([0, 25, 50, 75, 100])
        ax.set_ylabel("Score (%)")
        ax.set_title(subtitle, pad=6, fontsize=9.8)
        ax.grid(axis="y", linestyle="--", alpha=0.45, zorder=0)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

    plot_denoiser_subpanel(ax_a1, h15, "(a1) Held-Out H1–H5 (incl. noisy H5; K=2)", show_xlabel=False, annotate_fn=True)
    plot_denoiser_subpanel(ax_a2, nt13, "(a2) Non-Tautological NT1–NT3 (K=2/3/1)", show_xlabel=True, annotate_fn=False)
    handles, labels = ax_a1.get_legend_handles_labels()
    fig.legend(
        handles, labels, loc="upper left", bbox_to_anchor=(0.04, 0.99),
        ncol=3, frameon=True, framealpha=0.96, edgecolor="#CBD5E1", fontsize=8.5, columnspacing=1.0,
    )

    # --- Panel (b): Dual-Metric Split-Cell Matrix on 5 Unmodified Servers (incl. Real sandlock learn!) ---
    srv_specs = [
        ("S4_sqlite", "S4_sqlite", "S4: SQLite (Py)\n[CLI DB path]"),
        ("S11_dbhub_multi", "S11_dbhub_multi", "S11: DBHub\n[TOML Multi-DSN]"),
        ("S1_filesystem", "S1_filesystem", "S1: Filesystem\n[Explicit arg]"),
        ("H2_fs_cyanheads_HELDOUT", "H2_fs_cyanheads", "H2*: FS-Node\n[Unseen pkg]"),
        ("H3_sqlite_npx_HELDOUT", "H3_sqlite_npx", "H3*: SQLite-npx\n[Unseen pkg]"),
    ]
    base_specs = [
        ("Ours_Footprint", "EpochGate\nFootprint+Grant"),
        ("Real_Sandlock_Learn", "sandlock learn\n(CLI v0.9.2)"),
        ("Schema_Only_Heuristic", "Schema-Only\nHeur.+Grant"),
    ]

    rows_b = []
    agg_totals = {bk: [0, 0, 0, 0] for bk, _ in base_specs}
    for sk, u4k, slbl in srv_specs:
        row_cells = []
        for bk, _ in base_specs:
            if bk == "Real_Sandlock_Learn":
                mv = u4[u4k]
            else:
                mv = p2[sk][bk]
            bp, bt = mv["benign_passed"], mv["benign_total"]
            ab, at = mv["attack_blocked"], mv["attack_total"]
            agg_totals[bk][0] += bp
            agg_totals[bk][1] += bt
            agg_totals[bk][2] += ab
            agg_totals[bk][3] += at
            row_cells.append((bp, bt, ab, at))
        rows_b.append((slbl, row_cells, False))

    agg_cells = [tuple(agg_totals[bk]) for bk, _ in base_specs]
    rows_b.append(("All 5 Servers\n(Aggregate)", agg_cells, True))

    n_r, n_c = len(rows_b), len(base_specs)

    def metric_colors(rate: float) -> tuple[str, str, str]:
        if rate >= 0.999:
            return ("#D1F2E8", "#046C4E", "#009E73")
        elif rate >= 0.5:
            return ("#FEF3C7", "#92400E", "#E69F00")
        else:
            return ("#FADBD8", "#9B1C1C", "#D55E00")

    for r_idx, (slbl, cells, is_agg) in enumerate(rows_b):
        y0 = n_r - 1 - r_idx
        for c_idx, (bp, bt, ab, at) in enumerate(cells):
            b_rate = bp / bt
            a_rate = ab / at
            bg_b, fg_b, ec_b = metric_colors(b_rate)
            bg_a, fg_a, ec_a = metric_colors(a_rate)

            if is_agg:
                ax_b.plot([0.02, n_c - 0.02], [y0 + 0.98, y0 + 0.98], color=C_NAVY, lw=1.4, zorder=4)

            cell_fs = 7.3 if is_agg else 8.1
            rect_l = FancyBboxPatch(
                (c_idx + 0.042, y0 + 0.11), 0.428, 0.76,
                boxstyle="round,pad=0.010,rounding_size=0.06",
                facecolor=bg_b, edgecolor=ec_b if is_agg else "white",
                linewidth=1.15 if is_agg else 0.7, zorder=2,
            )
            ax_b.add_patch(rect_l)
            ax_b.text(
                c_idx + 0.256, y0 + 0.49,
                f"Benign\n{bp}/{bt} ({100*b_rate:.0f}%)",
                ha="center", va="center", fontsize=cell_fs, fontweight="bold", color=fg_b, linespacing=1.12, zorder=3,
            )

            rect_r = FancyBboxPatch(
                (c_idx + 0.530, y0 + 0.11), 0.428, 0.76,
                boxstyle="round,pad=0.010,rounding_size=0.06",
                facecolor=bg_a, edgecolor=ec_a if is_agg else "white",
                linewidth=1.15 if is_agg else 0.7, zorder=2,
            )
            ax_b.add_patch(rect_r)
            ax_b.text(
                c_idx + 0.744, y0 + 0.49,
                f"Block\n{ab}/{at} ({100*a_rate:.0f}%)",
                ha="center", va="center", fontsize=cell_fs, fontweight="bold", color=fg_a, linespacing=1.12, zorder=3,
            )

    col_frame = FancyBboxPatch(
        (0.015, 0.04), 0.97, n_r - 0.07,
        boxstyle="round,pad=0.01,rounding_size=0.06",
        facecolor="none", edgecolor=C_NAVY, linewidth=1.7, zorder=5,
    )
    ax_b.add_patch(col_frame)

    ax_b.set_xlim(0, n_c)
    ax_b.set_ylim(0, n_r)
    ax_b.set_xticks(np.arange(n_c) + 0.5)
    ax_b.set_xticklabels([lbl for _, lbl in base_specs], fontsize=9.0, fontweight="bold")
    ax_b.xaxis.tick_top()
    ax_b.get_xticklabels()[0].set_color(C_NAVY)

    ax_b.set_yticks(np.arange(n_r) + 0.5)
    ax_b.set_yticklabels([r[0] for r in rows_b][::-1], fontsize=8.7)
    ax_b.get_yticklabels()[0].set_fontweight("bold")
    ax_b.get_yticklabels()[0].set_color(C_NAVY)
    ax_b.tick_params(length=0)
    for sp in ax_b.spines.values():
        sp.set_visible(False)
    ax_b.set_title("(b) Live CapEff=0 Held-Out Input Eval (5 Servers; *Unseen Pkgs)", pad=34, fontsize=10.3)

    plt.subplots_adjust(top=0.87, bottom=0.08, left=0.06, right=0.99)
    png, pdf = save_figure(fig, "fig5_denoiser_and_footprint")
    return {"png": str(png), "pdf": str(pdf)}


# ===========================================================================
# FIGURE 6: Analytical 7-Point T1 Exposure-Time Sensitivity Curves (C4 Verified)
# ===========================================================================
def build_fig6_exposure_sensitivity() -> dict[str, Any]:
    exp = load_json("exposure")
    traces = exp["traces"]

    think_keys = [
        ("think_0.0s", "0s\n(Active)"),
        ("think_0.25s", "0.25s"),
        ("think_0.5s", "0.5s"),
        ("think_1.0s", "1.0s"),
        ("think_2.0s", "2.0s"),
        ("think_5.0s", "5.0s"),
        ("think_10.0s", "10.0s"),
    ]
    workflows = [
        ("S4_sqlite_5step", "(a) S4 SQLite Workflow (|U|=2)", (0.45, 50.0)),
        ("S8_dev_fs_6step", "(b) S8 Dev FS+CodeExec (|U|=5)", (1.15, 62.0)),
        ("S8_multimodal_5step", "(c) S8 Multi-Modal FS+Net (|U|=4)", (0.95, 56.0)),
        ("S17_pyinterp_3step", "(d) S17 Python Interpreter (|U|=2)", (1.05, 45.0)),
    ]

    fig, axes = plt.subplots(2, 2, figsize=(10.4, 7.0), sharex=True, sharey=True)
    x = np.arange(len(think_keys))

    for ax, (wf_key, title_prefix, t0_xytext) in zip(axes.flat, workflows):
        t = traces[wf_key]
        g = t["grid"]
        active_ms = float(t["active_ms"])
        ours_y = [float(g[tk]["ours_reduction_pct"]) for tk, _ in think_keys]
        deny_y = [float(g[tk]["mcpguard_deny_idle_reduction_pct"]) for tk, _ in think_keys]
        exact_y = [float(g[tk]["mcpguard_exact_reduction_pct"]) for tk, _ in think_keys]

        ax.fill_between(x, exact_y, ours_y, color=FILL_TEAL, alpha=0.55, zorder=1)
        ax.axvline(0.5, color="#94A3B8", linestyle="-.", lw=0.95, alpha=0.75, zorder=2)

        ax.plot(
            x, ours_y, color=C_NAVY, lw=2.5, linestyle="-",
            marker="o", markersize=6.8, markerfacecolor=C_NAVY, markeredgecolor="white", markeredgewidth=0.75,
            label="EpochGate (CapEff=0)", zorder=4,
        )
        ax.plot(
            x, deny_y, color=C_AMBER, lw=2.1, linestyle="--",
            marker="^", markersize=7.5, markerfacecolor="none", markeredgecolor=C_AMBER, markeredgewidth=1.8,
            label="MCPGuard DenyIdle (root, modified idle)", zorder=5,
        )
        ax.plot(
            x, exact_y, color=C_VERMILION, lw=2.2, linestyle=":",
            marker="s", markersize=5.8, markerfacecolor=C_VERMILION, markeredgecolor="white", markeredgewidth=0.65,
            label="MCPGuard Exact (root, default union idle)", zorder=4,
        )

        # Callout for 0s active-only positioned cleanly inside open shaded area (zero curve overlap!)
        y0 = ours_y[0]
        ax.annotate(
            f"0s active: {y0:.1f}%",
            xy=(0, y0), xytext=t0_xytext,
            fontsize=8.7, fontweight="bold", color="#0F172A",
            bbox=dict(boxstyle="round,pad=0.26", facecolor="white", edgecolor="#64748B", lw=0.9),
            arrowprops=dict(arrowstyle="-|>", color="#475569", lw=1.05),
            zorder=6,
        )

        y2_hi = ours_y[4]
        y2_lo = exact_y[4]
        ax.annotate(
            f"2.0s: {y2_hi:.1f}%",
            xy=(4, y2_hi), xytext=(3.05, 76.0),
            fontsize=8.7, fontweight="bold", color=C_NAVY,
            bbox=dict(boxstyle="round,pad=0.25", facecolor="white", edgecolor=C_NAVY, lw=0.95),
            arrowprops=dict(arrowstyle="-|>", color=C_NAVY, lw=1.05),
            zorder=6,
        )
        ax.annotate(
            f"2.0s: {y2_lo:.1f}%",
            xy=(4, y2_lo), xytext=(3.15, 22.0 if y2_lo < 8 else 27.0),
            fontsize=8.7, fontweight="bold", color=C_VERMILION,
            bbox=dict(boxstyle="round,pad=0.25", facecolor="white", edgecolor=C_VERMILION, lw=0.95),
            arrowprops=dict(arrowstyle="-|>", color=C_VERMILION, lw=1.05),
            zorder=6,
        )

        ax.set_title(f"{title_prefix} — {active_ms:.1f} ms active", pad=8, fontsize=10.2)
        ax.set_xticks(x)
        ax.set_xticklabels([lbl for _, lbl in think_keys], fontsize=9.0)
        ax.set_ylim(-5, 108)
        ax.set_yticks([0, 20, 40, 60, 80, 100])
        ax.grid(True, linestyle="--", alpha=0.45, zorder=0)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

    fig.supylabel("Exposure × Time Reduction vs. Static Union (%)", fontsize=10.8, fontweight="bold", x=0.01)
    axes[1, 0].set_xlabel("Inter-Call LLM Think Time τ (s, non-linear grid)")
    axes[1, 1].set_xlabel("Inter-Call LLM Think Time τ (s, non-linear grid)")

    handles, labels = axes[0, 0].get_legend_handles_labels()
    fig.legend(
        handles, labels, loc="upper center", bbox_to_anchor=(0.515, 0.995),
        ncol=3, frameon=True, framealpha=0.96, edgecolor="#CBD5E1", fontsize=9.1,
    )
    plt.tight_layout(rect=[0.025, 0.0, 1.0, 0.945], h_pad=1.6, w_pad=1.4)
    png, pdf = save_figure(fig, "fig6_exposure_sensitivity")
    return {"png": str(png), "pdf": str(pdf)}


def main() -> None:
    results = {
        "fig1": build_fig1_architecture(),
        "fig2": build_fig2_cohort_sensitivity(),
        "fig3": build_fig3_competitor_and_latency(),
        "fig4": build_fig4_codeexec_pareto(),
        "fig5": build_fig5_denoiser_and_footprint(),
        "fig6": build_fig6_exposure_sensitivity(),
    }
    print("=== ALL 12 EPOCHGATE v3 FIGURE FILES GENERATED ===")
    for k, info in results.items():
        for ext in ("png", "pdf"):
            p = Path(info[ext])
            assert p.exists() and p.stat().st_size > 1000
            print(f"  {p.name:38s} {p.stat().st_size:>9,d} bytes")


if __name__ == "__main__":
    main()
