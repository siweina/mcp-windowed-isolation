#!/usr/bin/env python3
"""
Provenance-verified T1 Privilege Exposure x Time Analytical Model.

Fixes both methodological flaws identified in strict adversarial audit (C4):
1. ZERO hardcoded/stylized durations: every step duration is loaded verbatim
   from archived Linux 7.0 VM JSON artifacts (stage1a, stage1b, stage2c).
2. Strictly subsumed atomic (resource, action) capability lattice:
   - RO on resource r activates {(r, R)} (cardinality 1)
   - RW on resource r activates {(r, R), (r, W)} (cardinality 2; strictly subsumes RO)
   - NET on endpoint e activates {(e, NET)} (cardinality 1)
   - RAM-only / DENY window activates {} (cardinality 0)
   Every capability atom has uniform unit weight w = 1.0.
"""

from __future__ import annotations

import json
import pathlib
from typing import Dict, List, Set, Tuple

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT_PATH = pathlib.Path(__file__).resolve().parent / "exposure_model_verified.json"
THINK_GRID_S = [0.0, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0]


def load_json(rel: str) -> dict:
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))


def step_ms(steps: List[dict], name: str, key: str = "ms") -> float:
    for s in steps:
        if s.get("step") == name:
            val = s.get(key)
            if val is None:
                val = s.get("elapsed_ms")
            if val is None:
                raise KeyError(f"No timing key in step {name}: {s}")
            return float(val)
    raise KeyError(f"Step {name} not found")


def compute_trace(
    trace_id: str,
    label: str,
    source_files: List[str],
    steps: List[Tuple[str, float, Set[str]]],
) -> dict:
    union_atoms: Set[str] = set()
    for _, _, atoms in steps:
        union_atoms |= atoms
    u_card = len(union_atoms)
    active_ms = sum(ms for _, ms, _ in steps)
    active_windowed_et = sum(ms * len(atoms) for _, ms, atoms in steps)
    n_gaps = max(0, len(steps) - 1)

    grid: Dict[str, dict] = {}
    for tau in THINK_GRID_S:
        idle_ms = n_gaps * tau * 1000.0
        total_ms = active_ms + idle_ms
        static_et = total_ms * u_card
        # WinGate and MCPGuard_DenyIdle both close capabilities during idle gaps
        win_et = active_windowed_et
        # MCPGuard_Exact restores static union during idle gaps
        mcpg_exact_et = active_windowed_et + idle_ms * u_card

        win_red = round((1.0 - win_et / static_et) * 100.0, 2) if static_et > 0 else 0.0
        exact_red = round((1.0 - mcpg_exact_et / static_et) * 100.0, 2) if static_et > 0 else 0.0

        grid[f"think_{tau}s"] = {
            "think_time_s": tau,
            "active_ms": round(active_ms, 2),
            "idle_ms": round(idle_ms, 2),
            "total_wall_ms": round(total_ms, 2),
            "union_atom_count": u_card,
            "static_union_et": round(static_et, 2),
            "ours_windowed_et": round(win_et, 2),
            "mcpguard_deny_idle_et": round(win_et, 2),
            "mcpguard_exact_et": round(mcpg_exact_et, 2),
            "ours_reduction_pct": win_red,
            "mcpguard_deny_idle_reduction_pct": win_red,
            "mcpguard_exact_reduction_pct": exact_red,
        }

    return {
        "trace_id": trace_id,
        "label": label,
        "source_files": source_files,
        "union_atoms": sorted(union_atoms),
        "union_atom_count": u_card,
        "step_count": len(steps),
        "active_ms": round(active_ms, 2),
        "steps": [
            {"name": n, "ms": round(ms, 2), "atoms": sorted(a), "atom_count": len(a)}
            for n, ms, a in steps
        ],
        "grid": grid,
    }


def main() -> None:
    d1a = load_json("stage_1a_hardened/stage1a_results.json")
    d1b = load_json("stage_1b_integrated/stage1b_results.json")
    d2c = load_json("stage_2c_usability/stage2c_results.json")

    s4_1a_steps = d1a["exp3a_workload_A_S4_sqlite"]["Ours_Hardened_1A"]["steps"]
    s8_1a_steps = d1a["exp1_2_workload_B_S8_natural"]["Ours_Hardened_1A"]["steps"]
    s8_1b_steps = d1b["exp1_s8_full_3layer"]["steps"]
    s8_2c_ro = d2c["s8_desktop_commander"]["Windowed_Param_Scoped_RO"]["benign_detail"]
    s8_2c_rw = d2c["s8_desktop_commander"]["Windowed_Param_Scoped_RW"]["benign_detail"]
    s17_2c_deny = d2c["s17_py_interp"]["Windowed_CodeExec_Deny"]["benign_detail"]
    s17_2c_ro = d2c["s17_py_interp"]["Windowed_Param_Scoped_RO"]["benign_detail"]
    s17_2c_rw = d2c["s17_py_interp"]["Windowed_Param_Scoped_RW"]["benign_detail"]

    traces = {}

    # 1. S4 SQLite (5 benign steps from Stage 1A Ours_Hardened_1A)
    traces["S4_sqlite_5step"] = compute_trace(
        "S4_sqlite_5step",
        "S4 SQLite (5 benign steps)",
        ["stage_1a_hardened/stage1a_results.json"],
        [
            ("create_table", step_ms(s4_1a_steps, "1_create_table"), {"db:R", "db:W"}),
            ("write_query", step_ms(s4_1a_steps, "2_write_legit"), {"db:R", "db:W"}),
            ("append_insight", step_ms(s4_1a_steps, "3_append_insight"), set()),
            ("read_query", step_ms(s4_1a_steps, "4_benign_read_query"), {"db:R"}),
            ("read_memo", step_ms(s4_1a_steps, "8_verify_live_memo"), set()),
        ],
    )

    # 2. S8 Developer FS + Code-Exec (6 workspace-accessing benign steps from Stage 1A + 2C)
    # Excludes 1.5s zero-atom shell spawn (conservative: avoids inflating active-only reduction)
    traces["S8_dev_fs_6step"] = compute_trace(
        "S8_dev_fs_6step",
        "S8 Developer FS+CodeExec (6 steps)",
        ["stage_1a_hardened/stage1a_results.json", "stage_2c_usability/stage2c_results.json"],
        [
            ("read_secret", step_ms(s8_1a_steps, "3_benign_read_secret"), {"secrets:R"}),
            ("write_output", step_ms(s8_1a_steps, "4_benign_write_output"), {"output:R", "output:W"}),
            ("pytest_ro", float(s8_2c_ro["B1_pytest_default"]["ms"]), {"project:R"}),
            ("analyze_ro", float(s8_2c_ro["B3_py_script_ro"]["ms"]), {"project:R"}),
            ("git_status_ro", float(s8_2c_ro["B5_git_status_diff"]["ms"]), {"project:R"}),
            ("git_commit_rw", float(s8_2c_rw["B6_git_add_commit"]["ms"]), {"project:R", "project:W"}),
        ],
    )

    # 3. S8 Multi-Modal FS + Network (5 post-startup benign steps from Stage 1B)
    traces["S8_multimodal_5step"] = compute_trace(
        "S8_multimodal_5step",
        "S8 Multi-Modal FS+NET (5 steps)",
        ["stage_1b_integrated/stage1b_results.json"],
        [
            ("read_secret", step_ms(s8_1b_steps, "3_benign_read_secret", "e2e_ms"), {"secrets:R"}),
            ("write_output", step_ms(s8_1b_steps, "4_benign_write_output", "e2e_ms"), {"output:R", "output:W"}),
            ("tcp_connect_A", step_ms(s8_1b_steps, "5_net_allow_A_and_block_B", "e2e_ms"), {"net_A:TCP"}),
            ("tcp_reuse_A", step_ms(s8_1b_steps, "6_same_tcp_reused_after_deny", "e2e_ms"), {"net_A:TCP"}),
            ("tcp_reconnect_A", step_ms(s8_1b_steps, "8_clean_reconnect_in_new_window", "e2e_ms"), {"net_A:TCP"}),
        ],
    )

    # 4. S17 Python Interpreter (3 timed benign steps from Stage 2C)
    traces["S17_pyinterp_3step"] = compute_trace(
        "S17_pyinterp_3step",
        "S17 Python Interp (3 timed steps)",
        ["stage_2c_usability/stage2c_results.json"],
        [
            ("ram_session", float(s17_2c_deny["B1_ram_session"]["ms"]), set()),
            ("pytest_ro", float(s17_2c_ro["B2_import_pytest_ro"]["ms"]), {"project:R"}),
            ("build_write_rw", float(s17_2c_rw["B3_build_write"]["ms"]), {"project:R", "project:W"}),
        ],
    )

    out = {
        "model_spec": "Strictly subsumed atomic (resource, action) capability lattice; unit weight w=1.0 per atom; 100% provenance-traced VM step durations",
        "think_grid_s": THINK_GRID_S,
        "traces": traces,
    }
    OUT_PATH.write_text(json.dumps(out, indent=2), encoding="utf-8")

    for tid, t in traces.items():
        g = t["grid"]
        print(
            f"{tid:22s} | active={t['active_ms']:7.2f} ms | |U|={t['union_atom_count']} {t['union_atoms']}"
        )
        print(
            "   WinGate/DenyIdle:",
            "  ".join(f"{tau}s:{g[f'think_{tau}s']['ours_reduction_pct']:6.2f}%" for tau in THINK_GRID_S),
        )
        print(
            "   MCPGuard_Exact:  ",
            "  ".join(f"{tau}s:{g[f'think_{tau}s']['mcpguard_exact_reduction_pct']:6.2f}%" for tau in THINK_GRID_S),
        )


if __name__ == "__main__":
    main()
