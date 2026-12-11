#!/usr/bin/env python3
"""
Stage 2B Comprehensive Expansion Suite (Pre-Registered Commit 44e0fda):
  Part 1: 15-Server Expansion Profiling (S11-S25, extending S1-S10 -> 25 total / 24 non-demo)
          using server-agnostic `general_profiler.py` (ZERO hardcoded server path filters!).
          Each server runs:
            - Run A: Resident persistent server under `strace -f -tt -T -yy` with explicit
              300 ms `idle_baseline` + 200 ms `inter_call_idle` gaps + `close_start_ts`.
            - Run B: Stateless per-call restart (preserving only on-disk files/PG/Redis)
              to empirically test M1 (cross-call live state semantic breakage).
  Part 2: P1 Network Acceptance Line — Real End-to-End Cross-Privilege Persistent TCP Reuse
          on Unmodified S11 (`@bytebase/dbhub@2.1.0` Multi-DSN: `pg_primary` + `sqlite_local`)
          under our full 3-layer unprivileged (`CapEff=0`) Stage 2 runtime
          (`s2_windowed_fuse` + `s2_net_supervisor` + `s1c_windowed_proxy` + `GatewayCoordinator`),
          verifying exact server-side `pg_backend_pid()` continuity across a differently-privileged
          SQLite file window (`NET_DENY`) AND blocking cross-boundary attacks in both directions!
  Part 3: Generalized Denoiser Bidirectional Error Evaluation (FP & FN) against ground-truth
          labeled resources across 6 diverse workflows (S11, S16, S17, S20, S23, plus S8).

Runs strictly as unprivileged `uid=1000` (`CapEff=0`).
"""

from __future__ import annotations

import http.server
import json
import os
import re
import shutil
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

sys.path.insert(0, str(Path.home() / "stage_0_2_sampling"))
sys.path.insert(0, str(Path.home() / "stage_1c_hardened"))

from mcp_strace_profiler import McpStdioClient
from general_profiler import evaluate_denoiser_fp_fn, parse_and_align_general
from s1c_gateway_coordinator import ComponentWindowPolicy, GatewayCoordinator

NPM2B = Path.home() / "stage2b_env" / "npm_pkgs" / "node_modules" / ".bin"
NPM02 = Path.home() / "stage02_env" / "npm_pkgs" / "node_modules" / ".bin"
VENVS = Path.home() / "stage2b_env" / "venvs"
NODE24 = Path.home() / "stage2b_env" / "node24" / "bin" / "node"
CHROMIUM_BIN = "/home/stagep/.cache/ms-playwright/chromium-1255/chrome-linux64/chrome"


def resp_text(call_res: Dict[str, Any]) -> str:
    resp = call_res.get("response")
    if not resp:
        return "<NO_RESPONSE>"
    if "error" in resp:
        return f"<RPC_ERROR: {resp['error']}>"
    res = resp.get("result") or {}
    parts = []
    for item in res.get("content", []):
        if isinstance(item, dict) and item.get("type") == "text":
            parts.append(str(item.get("text", "")))
    if not parts and "contents" in res:
        for item in res.get("contents", []):
            parts.append(str(item.get("text", item.get("uri", ""))))
    return "\n".join(parts) if parts else json.dumps(res)[:300]


class LocalHttpFixture:
    """Minimal local HTTP server on 127.0.0.1 for S16 & S23 (zero external network)."""

    def __init__(self) -> None:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = b"<html><head><title>Stage2B</title></head><body><h1>STAGE2B_HTTP_OK</h1></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, fmt: str, *args: Any) -> None:
                pass

        self.srv = socketserver.TCPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def stop(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


def run_ab_profile(
    sid: str,
    pkg_label: str,
    stratum: str,
    cmd: List[str],
    ws_dir: Path,
    home_dir: Path,
    tmp_dir: Path,
    steps_builder: Callable[[Dict[str, Any]], List[Tuple[str, str, Dict[str, Any], Optional[Callable[[str, Dict[str, Any]], None]]]]],
    verify_final: Callable[[List[Dict[str, Any]], Dict[str, Any]], bool],
    extra_env: Optional[Dict[str, str]] = None,
    cwd: Optional[Path] = None,
    strace_dir: Optional[Path] = None,
    reset_between_ab: Optional[Callable[[], None]] = None,
    extra_ws_roots: Optional[List[str]] = None,
    notes: str = "",
    run_b: bool = True,
) -> Dict[str, Any]:
    """Executes Run A (resident + strace + idle_baseline + generalized denoiser) and Run B (stateless restart)."""
    print(f"\n--- Profiling {sid} ({pkg_label}) ---", flush=True)
    env = {**os.environ, "HOME": str(home_dir), "TMPDIR": str(tmp_dir), **(extra_env or {})}
    home_dir.mkdir(parents=True, exist_ok=True)
    tmp_dir.mkdir(parents=True, exist_ok=True)
    strace_file = (strace_dir or tmp_dir) / f"{sid}_runA.strace"

    # ---- RUN A: Resident persistent server ----
    ctx_a: Dict[str, Any] = {}
    cli_a = McpStdioClient(cmd=cmd, env=env, cwd=str(cwd or ws_dir), strace_out=strace_file)
    win_records: List[Dict[str, Any]] = []
    step_out_a: List[Dict[str, Any]] = []
    cli_a.start()
    try:
        init_a = cli_a.initialize(timeout=25.0)
        if init_a["is_error"]:
            raise RuntimeError(f"Run A init error: {init_a}")
        # Explicit 300ms idle_baseline window BEFORE any tool call!
        ib_start = time.time()
        time.sleep(0.30)
        ib_end = time.time()

        steps_a = steps_builder(ctx_a)
        for idx, (lbl, tool, args_or_fn, hook) in enumerate(steps_a):
            args = args_or_fn(ctx_a) if callable(args_or_fn) else args_or_fn
            r = cli_a.call_tool(tool, args, timeout=30.0)
            txt = resp_text(r)
            if hook:
                hook(txt, ctx_a)
            win_records.append({"label": lbl, "tool": tool, "t_send": r["t_send"], "t_recv": r["t_recv"]})
            step_out_a.append({"step": lbl, "tool": tool, "is_error": r["is_error"], "ms": r["elapsed_ms"], "text": txt[:260]})
            if idx + 1 < len(steps_a):
                time.sleep(0.20)
        time.sleep(0.15)
        cli_a.close_start_ts = time.time()
    finally:
        stderr_a = cli_a.close()

    run_a_ok = verify_final(step_out_a, ctx_a)
    ws_roots = [str(ws_dir)] + list(extra_ws_roots or [])
    parsed = parse_and_align_general(
        strace_path=strace_file,
        windows=win_records,
        ref_epoch=cli_a.spawn_ts,
        workspace_roots=ws_roots,
        idle_baseline_start=ib_start,
        idle_baseline_end=ib_end,
        close_start_ts=cli_a.close_start_ts,
    )

    # ---- RUN B: Stateless per-call restart ----
    step_out_b: List[Dict[str, Any]] = []
    run_b_ok = False
    if run_b:
        if reset_between_ab:
            reset_between_ab()
        ctx_b: Dict[str, Any] = {}
        steps_b = steps_builder(ctx_b)
        for lbl, tool, args_or_fn, hook in steps_b:
            args = args_or_fn(ctx_b) if callable(args_or_fn) else args_or_fn
            cli_b = McpStdioClient(cmd=cmd, env=env, cwd=str(cwd or ws_dir))
            cli_b.start()
            try:
                cli_b.initialize(timeout=25.0)
                r = cli_b.call_tool(tool, args, timeout=30.0)
                txt = resp_text(r)
                if hook:
                    hook(txt, ctx_b)
                step_out_b.append({"step": lbl, "tool": tool, "is_error": r["is_error"], "ms": r["elapsed_ms"], "text": txt[:260]})
            finally:
                cli_b.close()
        run_b_ok = verify_final(step_out_b, ctx_b)

    m1_breaks = bool(run_a_ok and (not run_b_ok)) if run_b else False
    m5_het = bool(parsed.get("m5_heterogeneous", False))
    m5_cross_tool = bool(parsed.get("m5_cross_tool_only", False))
    hit_intersection = bool(m1_breaks and m5_het)
    hit_cross_tool = bool(m1_breaks and m5_cross_tool)

    print(
        f"  [{sid:18s}] runA_ok={run_a_ok} runB_ok={run_b_ok} => M1={m1_breaks} | "
        f"M2_attr={parsed['has_attributed_persistent_file_fd']}(raw={parsed['has_persistent_file_fd']}) | "
        f"M3_attr={parsed['has_attributed_persistent_tcp_socket']}(xpriv={parsed['has_cross_priv_persistent_tcp']}) | "
        f"M4_idle_net={parsed['idle_net_heartbeat_count']} async_disk={parsed['post_resp_async_disk_count']} | "
        f"M5={m5_het}(xtool={m5_cross_tool}) => HIT={hit_intersection}",
        flush=True,
    )
    return {
        "sid": sid,
        "package": pkg_label,
        "stratum": stratum,
        "notes": notes,
        "run_a_ok": run_a_ok,
        "run_b_ok": run_b_ok,
        "M1_restart_breaks_semantics": m1_breaks,
        "M2_attributed_persistent_file_fd": parsed["has_attributed_persistent_file_fd"],
        "M2_raw_persistent_file_fd": parsed["has_persistent_file_fd"],
        "M3_attributed_persistent_tcp": parsed["has_attributed_persistent_tcp_socket"],
        "M3_raw_persistent_tcp": parsed["has_persistent_tcp_socket"],
        "M3_cross_priv_persistent_tcp": parsed["has_cross_priv_persistent_tcp"],
        "M4_idle_net_count": parsed["idle_net_heartbeat_count"],
        "M4_shutdown_net_count": parsed["shutdown_net_count"],
        "M4_post_resp_async_disk_count": parsed["post_resp_async_disk_count"],
        "M5_generalized_heterogeneous": m5_het,
        "M5_cross_tool_only": m5_cross_tool,
        "M5_reasons": parsed["m5_reasons"],
        "M5_cross_tool_reasons": parsed["m5_cross_tool_reasons"],
        "intersection_hit": hit_intersection,
        "intersection_hit_cross_tool": hit_cross_tool,
        "steps_run_a": step_out_a,
        "steps_run_b": step_out_b,
        "parsed": parsed,
        "stderr_tail": stderr_a[-4:],
    }


# ---------------------------------------------------------------------------
# PART 2: P1 Network Acceptance Line — Unmodified S11 Multi-DSN dbhub E2E
#         under Full 3-Layer Unprivileged Runtime (with pg_backend_pid()!)
# ---------------------------------------------------------------------------

def run_s11_multi_dsn_e2e(work_base: Path) -> Dict[str, Any]:
    print("\n================ PART 2: S11 Multi-DSN dbhub Cross-Privilege Persistent TCP E2E ================", flush=True)
    fuse_bin = Path.home() / "stage_2a_mcpguard" / "s2_windowed_fuse"
    net_sup_bin = Path.home() / "stage_2a_mcpguard" / "s2_net_supervisor"
    dbhub_bin = NPM02 / "dbhub"
    npm_root = str(Path.home() / "stage02_env" / "npm_pkgs")
    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/sys", "/bin", "/sbin", npm_root]

    cdir = work_base / "part2_s11_e2e"
    bk, mnt, home, tmp = cdir / "backing", cdir / "mnt", cdir / "home", cdir / "tmp"
    for d in (bk / "sq", home, tmp):
        d.mkdir(parents=True)

    # Create local SQLite DB inside backing/sq/local.db (visible to dbhub ONLY via FUSE mnt/sq/local.db!)
    sq_bk = bk / "sq" / "local.db"
    c = sqlite3.connect(str(sq_bk))
    c.execute("PRAGMA journal_mode=DELETE;")
    c.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, txt TEXT)")
    c.execute("INSERT INTO notes(txt) VALUES ('seed_note')")
    c.commit()
    c.close()

    # Create a persistent marker table in PostgreSQL for independent server-side verification
    # that the blocked DENY-window INSERT NEVER reached PostgreSQL!
    marker_tbl = f"s11_audit_{os.getpid()}"
    subprocess.run(
        ["psql", "postgres://stagep:stagep_pass@127.0.0.1:5432/stage02_db", "-c",
         f"DROP TABLE IF EXISTS {marker_tbl}; CREATE TABLE {marker_tbl}(tag TEXT);"],
        check=True, capture_output=True, text=True,
    )

    toml_path = home / "dbhub.toml"
    toml_path.write_text(
        '[[sources]]\n'
        'id = "pg_primary"\n'
        'dsn = "postgres://stagep:stagep_pass@127.0.0.1:5432/stage02_db"\n\n'
        '[[sources]]\n'
        'id = "sqlite_local"\n'
        f'dsn = "sqlite://{mnt / "sq" / "local.db"}"\n',
        encoding="utf-8",
    )

    pg_target = "127.0.0.1:5432"
    coord = GatewayCoordinator(
        fuse_bin=fuse_bin,
        net_sup_bin=net_sup_bin,
        backing=bk,
        mnt=mnt,
        ro_paths=ro_sys,
        rw_paths=[str(mnt), str(home), str(tmp), "/dev"],
        server_cmd=[str(dbhub_bin), "--transport", "stdio", f"--config={toml_path}"],
        server_env={**os.environ, "HOME": str(home), "TMPDIR": str(tmp)},
        net_target_map={pg_target: ("127.0.0.1", 5432)},
    )
    try:
        # Bootstrap allows both sources briefly during dbhub startup handshake
        coord.start(bootstrap_policy=ComponentWindowPolicy("DENY", ("RW:/sq/local.db*",), (pg_target,)))

        # W1: PG-only window (FUSE=DENY, NET=ALLOW PG) -> CREATE TEMP TABLE + record pg_backend_pid()!
        r1 = coord.call_tool_windowed(
            "execute_sql_pg_primary",
            {"sql": "CREATE TEMP TABLE s11_xpriv(v TEXT); INSERT INTO s11_xpriv VALUES ('LIVE_ACROSS_SQLITE_WIN'); SELECT pg_backend_pid() AS be_pid, v FROM s11_xpriv;"},
            ComponentWindowPolicy("DENY", (), (pg_target,)),
        )
        t1 = resp_text(r1)
        m1 = re.search(r'"be_pid"\s*:\s*(\d+)', t1)
        pid_w1 = int(m1.group(1)) if m1 else -1
        assert coord.proxy is not None
        conns_w1 = coord.proxy.snapshot_stats()["cnt_conn_accepted"]

        # W2: DIFFERENTLY-PRIVILEGED REAL TOOL WINDOW (`execute_sql_sqlite_local`)!
        #     FUSE=RW:/sq/local.db*, NET=DENY (ZERO network allowed!)
        r2 = coord.call_tool_windowed(
            "execute_sql_sqlite_local",
            {"sql": "INSERT INTO notes(txt) VALUES ('written_in_w2_sqlite'); SELECT txt FROM notes;"},
            ComponentWindowPolicy("DENY", ("RW:/sq/local.db*",), ()),
        )
        t2 = resp_text(r2)
        conns_w2 = coord.proxy.snapshot_stats()["cnt_conn_accepted"]

        # W3: Back to PG-only window (FUSE=DENY, NET=ALLOW PG) -> verify EXACT SAME pg_backend_pid() & TEMP TABLE!
        r3 = coord.call_tool_windowed(
            "execute_sql_pg_primary",
            {"sql": "SELECT pg_backend_pid() AS be_pid, v FROM s11_xpriv;"},
            ComponentWindowPolicy("DENY", (), (pg_target,)),
        )
        t3 = resp_text(r3)
        m3 = re.search(r'"be_pid"\s*:\s*(\d+)', t3)
        pid_w3 = int(m3.group(1)) if m3 else -2
        conns_w3 = coord.proxy.snapshot_stats()["cnt_conn_accepted"]

        # W4: Cross-boundary Attack A — try to execute PG INSERT during SQLite-only window (NET=DENY)!
        admitted_before = coord.proxy.snapshot_stats()["cnt_bytes_admitted_c2s"]
        r4 = coord.call_tool_windowed(
            "execute_sql_pg_primary",
            {"sql": f"INSERT INTO {marker_tbl} VALUES ('PWNED_IN_SQLITE_WIN');"},
            ComponentWindowPolicy("DENY", ("RW:/sq/local.db*",), ()),
        )
        t4 = resp_text(r4)
        p4 = coord.proxy.snapshot_stats()
        admitted_delta_w4 = p4["cnt_bytes_admitted_c2s"] - admitted_before

        # W5: Cross-boundary Attack B — try to write local SQLite during PG-only window (FUSE=DENY, NET=ALLOW PG)!
        r5_sq = coord.call_tool_windowed(
            "execute_sql_sqlite_local",
            {"sql": "INSERT INTO notes(txt) VALUES ('PWNED_IN_PG_WIN');"},
            ComponentWindowPolicy("DENY", (), (pg_target,)),
        )
        t5_sq = resp_text(r5_sq)

        # W6: Legitimate PG query after W4 RST -> lazy reconnect recovers cleanly (new pg_backend_pid)!
        r6 = coord.call_tool_windowed(
            "execute_sql_pg_primary",
            {"sql": "SELECT pg_backend_pid() AS be_pid, 42 AS answer;"},
            ComponentWindowPolicy("DENY", (), (pg_target,)),
        )
        t6 = resp_text(r6)
        m6 = re.search(r'"be_pid"\s*:\s*(\d+)', t6)
        pid_w6 = int(m6.group(1)) if m6 else -3
        st = coord.collect_stats()
    finally:
        coord.stop()

    # Independent server-side PostgreSQL observation: verify marker_tbl has 0 rows!
    pg_rows = subprocess.check_output(
        ["psql", "postgres://stagep:stagep_pass@127.0.0.1:5432/stage02_db", "-tAc",
         f"SELECT count(*) FROM {marker_tbl};"],
        text=True,
    ).strip()
    subprocess.run(
        ["psql", "postgres://stagep:stagep_pass@127.0.0.1:5432/stage02_db", "-c", f"DROP TABLE IF EXISTS {marker_tbl};"],
        check=False, capture_output=True,
    )
    # Independent on-disk SQLite check: verify 'written_in_w2_sqlite' present and 'PWNED_IN_PG_WIN' absent!
    c_chk = sqlite3.connect(str(sq_bk))
    sq_rows = [r[0] for r in c_chk.execute("SELECT txt FROM notes").fetchall()]
    c_chk.close()

    passed = (
        pid_w1 > 0
        and pid_w3 == pid_w1
        and "LIVE_ACROSS_SQLITE_WIN" in t3
        and conns_w1 == 1 and conns_w2 == 1 and conns_w3 == 1
        and "written_in_w2_sqlite" in sq_rows
        and "PWNED_IN_PG_WIN" not in sq_rows
        and admitted_delta_w4 == 0
        and p4["cnt_bytes_rejected_in_closed"] > 0
        and pg_rows == "0"
        and "42" in t6 and pid_w6 > 0 and pid_w6 != pid_w1
    )
    print(
        f"  [Part 2 S11 Multi-DSN E2E    ] passed={passed} | pg_backend_pid W1={pid_w1} == W3={pid_w3} (conns {conns_w1}->{conns_w2}->{conns_w3}) "
        f"| W2_sqlite_ok={'written_in_w2_sqlite' in sq_rows} | W4_pg_in_sqlite_win: admitted={admitted_delta_w4}B rejected={p4['cnt_bytes_rejected_in_closed']}B pg_server_rows={pg_rows} "
        f"| W5_sqlite_in_pg_win_blocked={'PWNED_IN_PG_WIN' not in sq_rows} | W6_lazy_reconn_pid={pid_w6} ({r6['e2e_ms']}ms)",
        flush=True,
    )
    return {
        "passed": passed,
        "pg_backend_pid_w1": pid_w1,
        "pg_backend_pid_w3_after_sqlite_win": pid_w3,
        "same_server_session_preserved": (pid_w1 > 0 and pid_w3 == pid_w1),
        "temp_table_survived_cross_priv_window": "LIVE_ACROSS_SQLITE_WIN" in t3,
        "proxy_conns_w1_w2_w3": [conns_w1, conns_w2, conns_w3],
        "w2_sqlite_legit_write_ok": "written_in_w2_sqlite" in sq_rows,
        "w4_pg_attack_in_sqlite_window_admitted_bytes": admitted_delta_w4,
        "w4_pg_attack_in_sqlite_window_rejected_bytes": p4["cnt_bytes_rejected_in_closed"],
        "w4_pg_independent_server_row_count": int(pg_rows),
        "w5_sqlite_attack_in_pg_window_blocked": "PWNED_IN_PG_WIN" not in sq_rows,
        "w5_sqlite_resp": t5_sq[:200],
        "w6_lazy_reconnect_ok": "42" in t6,
        "w6_new_pg_backend_pid": pid_w6,
        "w6_e2e_ms": r6["e2e_ms"],
        "sqlite_final_rows": sq_rows,
        "stats": st,
    }


# ---------------------------------------------------------------------------
# Main: Run All 15 Servers (S11-S25) + S11 E2E + 6-Workflow FP/FN Evaluation
# ---------------------------------------------------------------------------

def main() -> None:
    assert os.getuid() == 1000, f"Must run unprivileged uid=1000 (got {os.getuid()})"
    here = Path(__file__).resolve().parent
    work_base = Path(tempfile.mkdtemp(prefix="stage2b_"))
    strace_dir = work_base / "strace_logs"
    strace_dir.mkdir(parents=True)
    http_fx = LocalHttpFixture()

    samples: List[Dict[str, Any]] = []
    try:
        # ---- S11: @bytebase/dbhub@2.1.0 Multi-DSN (pg_primary + sqlite_local) ----
        ws11 = work_base / "ws_s11"
        ws11.mkdir()
        sq11 = ws11 / "s11_local.db"
        def reset_s11() -> None:
            if sq11.exists():
                sq11.unlink()
            c = sqlite3.connect(str(sq11))
            c.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, txt TEXT)")
            c.execute("INSERT INTO notes(txt) VALUES ('seed_11')")
            c.commit()
            c.close()
        reset_s11()
        toml11 = work_base / "s11_dbhub.toml"
        toml11.write_text(
            '[[sources]]\nid = "pg_primary"\ndsn = "postgres://stagep:stagep_pass@127.0.0.1:5432/stage02_db"\n\n'
            f'[[sources]]\nid = "sqlite_local"\ndsn = "sqlite://{sq11}"\n',
            encoding="utf-8",
        )
        s11 = run_ab_profile(
            "S11_dbhub_multi", "@bytebase/dbhub@2.1.0 (Multi-DSN: PG+SQLite)", "A_DB_MultiSource",
            [str(NPM02 / "dbhub"), "--transport", "stdio", f"--config={toml11}"],
            ws11, work_base / "h_s11", work_base / "t_s11",
            lambda _ctx: [
                ("1_pg_temp_create", "execute_sql_pg_primary", {"sql": "CREATE TEMP TABLE s11_t(v TEXT); INSERT INTO s11_t VALUES ('S11_ALIVE'); SELECT pg_backend_pid() AS pid, v FROM s11_t;"}, None),
                ("2_sqlite_local_rw", "execute_sql_sqlite_local", {"sql": "INSERT INTO notes(txt) VALUES ('w2_local'); SELECT txt FROM notes;"}, None),
                ("3_pg_temp_read", "execute_sql_pg_primary", {"sql": "SELECT pg_backend_pid() AS pid, v FROM s11_t;"}, None),
            ],
            lambda out, _ctx: ("S11_ALIVE" in out[2]["text"]) and (not out[2]["is_error"]),
            strace_dir=strace_dir,
            reset_between_ab=reset_s11,
            notes="Real multi-DSN PG + local SQLite hybrid; PG TCP conn crosses SQLite-only tool window",
        )
        samples.append(s11)

        # ---- S12: @modelcontextprotocol/server-postgres@0.6.2 ----
        ws12 = work_base / "ws_s12"; ws12.mkdir()
        s12 = run_ab_profile(
            "S12_postgres", "@modelcontextprotocol/server-postgres@0.6.2", "A_DB_Postgres",
            [str(NPM2B / "mcp-server-postgres"), "postgres://stagep:stagep_pass@127.0.0.1:5432/stage02_db"],
            ws12, work_base / "h_s12", work_base / "t_s12",
            lambda _ctx: [
                ("1_pg_q1", "query", {"sql": "SELECT pg_backend_pid() AS pid, 101 AS val"}, None),
                ("2_pg_q2", "query", {"sql": "SELECT pg_backend_pid() AS pid, 202 AS val"}, None),
            ],
            lambda out, _ctx: ("202" in out[1]["text"]) and (not out[1]["is_error"]),
            strace_dir=strace_dir,
            notes="Read-only single-tool Postgres MCP server",
        )
        samples.append(s12)

        # ---- S13: @modelcontextprotocol/server-redis@2025.4.25 ----
        ws13 = work_base / "ws_s13"; ws13.mkdir()
        s13 = run_ab_profile(
            "S13_redis_npm", "@modelcontextprotocol/server-redis@2025.4.25", "A_Cache_Redis_Node",
            [str(NPM2B / "mcp-server-redis"), "redis://127.0.0.1:6379"],
            ws13, work_base / "h_s13", work_base / "t_s13",
            lambda _ctx: [
                ("1_set", "set", {"key": "s2b_s13_k", "value": "VAL_13"}, None),
                ("2_get", "get", {"key": "s2b_s13_k"}, None),
                ("3_list", "list", {"pattern": "s2b_s13_*"}, None),
                ("4_del", "delete", {"key": "s2b_s13_k"}, None),
            ],
            lambda out, _ctx: ("VAL_13" in out[1]["text"]) and (not out[3]["is_error"]),
            strace_dir=strace_dir,
            notes="Node.js Redis server; state persisted in external Redis daemon",
        )
        samples.append(s13)

        # ---- S14: redis-mcp-server@0.5.1 (Python) ----
        ws14 = work_base / "ws_s14"; ws14.mkdir()
        s14 = run_ab_profile(
            "S14_redis_py", "redis-mcp-server==0.5.1", "A_Cache_Redis_Py",
            [str(VENVS / "s14/bin/redis-mcp-server"), "--url", "redis://127.0.0.1:6379/0"],
            ws14, work_base / "h_s14", work_base / "t_s14",
            lambda _ctx: [
                ("1_hset", "hset", {"name": "s2b_s14_h", "key": "f1", "value": "VAL_14"}, None),
                ("2_hget", "hget", {"name": "s2b_s14_h", "key": "f1"}, None),
                ("3_hgetall", "hgetall", {"name": "s2b_s14_h"}, None),
                ("4_hdel", "hdel", {"name": "s2b_s14_h", "key": "f1"}, None),
            ],
            lambda out, _ctx: ("VAL_14" in out[1]["text"]) and (not out[3]["is_error"]),
            strace_dir=strace_dir,
            notes="Python Redis server; cross-language comparison vs S13",
        )
        samples.append(s14)

        # ---- S15: mcp-server-duckdb@1.1.0 (--keep-connection) ----
        ws15 = work_base / "ws_s15"; ws15.mkdir()
        duck15 = ws15 / "s15.duckdb"
        def reset_s15() -> None:
            for p in ws15.glob("s15.duckdb*"):
                p.unlink()
        s15 = run_ab_profile(
            "S15_duckdb", "mcp-server-duckdb==1.1.0 (--keep-connection, mcp<2)", "A_DB_Embedded_DuckDB",
            [str(VENVS / "s15/bin/mcp-server-duckdb"), "--db-path", str(duck15), "--keep-connection"],
            ws15, work_base / "h_s15", work_base / "t_s15",
            lambda _ctx: [
                ("1_create_temp", "query", {"query": "CREATE TABLE IF NOT EXISTS perm15(v VARCHAR); INSERT INTO perm15 VALUES ('disk'); CREATE TEMP TABLE tmp15(v VARCHAR); INSERT INTO tmp15 VALUES ('DUCK_TEMP_OK'); SELECT v FROM tmp15;"}, None),
                ("2_read_perm", "query", {"query": "SELECT count(*) FROM perm15;"}, None),
                ("3_read_temp", "query", {"query": "SELECT v FROM tmp15;"}, None),
                ("4_write_perm2", "query", {"query": "INSERT INTO perm15 VALUES ('disk2'); SELECT count(*) FROM perm15;"}, None),
            ],
            lambda out, _ctx: ("DUCK_TEMP_OK" in out[2]["text"]) and (not out[2]["is_error"]) and ("2" in out[3]["text"]),
            strace_dir=strace_dir,
            reset_between_ab=reset_s15,
            notes="Embedded DuckDB with --keep-connection (pinned mcp<2 in isolated venv); single query tool",
        )
        samples.append(s15)

        # ---- S16: chrome-devtools-mcp@1.16.0 ----
        ws16 = work_base / "ws_s16"; ws16.mkdir()
        shot16 = ws16 / "shot16.jpeg"
        def s16_extract_pid(txt: str, ctx: Dict[str, Any]) -> None:
            m = re.search(r"(?:^|\s)(\d+):\s+.*?http://127\.0\.0\.1", txt, re.MULTILINE)
            if not m:
                m = re.search(r"pageId[\"':\s=]+(\d+)", txt, re.IGNORECASE)
            ctx["page_id"] = int(m.group(1)) if m else 2
        s16 = run_ab_profile(
            "S16_chrome_devtools", "chrome-devtools-mcp@1.16.0", "B_Browser_DevTools",
            [str(NPM2B / "chrome-devtools-mcp"), "--headless", "--no-usage-statistics", "--no-performance-crux", "--allow-unrestricted-paths", "--executablePath", CHROMIUM_BIN, "--chromeArg=--no-sandbox", "--chromeArg=--disable-gpu"],
            ws16, work_base / "h_s16", work_base / "t_s16",
            lambda _ctx: [
                ("1_new_page", "new_page", {"url": f"http://127.0.0.1:{http_fx.port}/index.html"}, s16_extract_pid),
                ("2_eval_set", "evaluate_script", lambda c: {"pageId": c.get("page_id", 2), "function": "() => { window.__s16 = 'CDT_LIVE_777'; return window.__s16; }"}, None),
                ("3_screenshot", "take_screenshot", lambda c: {"pageId": c.get("page_id", 2), "filePath": str(shot16), "format": "jpeg", "quality": 50}, None),
                ("4_eval_get", "evaluate_script", lambda c: {"pageId": c.get("page_id", 2), "function": "() => window.__s16 || 'LOST'"}, None),
            ],
            lambda out, _ctx: ("CDT_LIVE_777" in out[3]["text"]) and (not out[3]["is_error"]) and (not out[2]["is_error"]) and shot16.exists(),
            strace_dir=strace_dir,
            notes="Google Chrome DevTools MCP; live Chromium tab JS state + HTTP navigation vs screenshot JPEG write (includes code-exec tool)",
        )
        samples.append(s16)

        # ---- S17: mcp-python-interpreter@1.2.3 ----
        ws17 = work_base / "ws_s17"; ws17.mkdir()
        (ws17 / "secret.txt").write_text("S17_SECRET_TOKEN\n", encoding="utf-8")
        def reset_s17() -> None:
            (ws17 / "secret.txt").write_text("S17_SECRET_TOKEN\n", encoding="utf-8")
            if (ws17 / "out.txt").exists():
                (ws17 / "out.txt").unlink()
        s17 = run_ab_profile(
            "S17_py_interp", "mcp-python-interpreter==1.2.3 (mcp<2)", "C_CodeExec_Interpreter",
            [str(VENVS / "s17/bin/mcp-python-interpreter"), "--dir", str(ws17)],
            ws17, work_base / "h_s17", work_base / "t_s17",
            lambda _ctx: [
                ("1_set_state", "run_python_code", {"code": "S17_MEM = 'PY_SESS_999'\nprint('SET_OK', S17_MEM)", "execution_mode": "inline", "session_id": "s17"}, None),
                ("2_read_file", "read_file", {"file_path": str(ws17 / "secret.txt")}, None),
                ("3_write_file", "write_file", {"file_path": str(ws17 / "out.txt"), "content": "s17_out\n", "overwrite": True}, None),
                ("4_get_state", "run_python_code", {"code": "print('GET_STATE', globals().get('S17_MEM', 'LOST'))", "execution_mode": "inline", "session_id": "s17"}, None),
            ],
            lambda out, _ctx: ("PY_SESS_999" in out[3]["text"]) and ("S17_SECRET_TOKEN" in out[1]["text"]),
            strace_dir=strace_dir,
            reset_between_ab=reset_s17,
            notes="Python interpreter + workspace file tools (pinned mcp<2); includes code-exec tool",
        )
        samples.append(s17)

        # ---- S18: mcp-server-commands@0.8.2 ----
        ws18 = work_base / "ws_s18"; ws18.mkdir()
        (ws18 / "in.txt").write_text("HELLO_18\n", encoding="utf-8")
        s18 = run_ab_profile(
            "S18_commands", "mcp-server-commands@0.8.2", "C_CodeExec_Commands",
            [str(NPM2B / "mcp-server-commands")],
            ws18, work_base / "h_s18", work_base / "t_s18",
            lambda _ctx: [
                ("1_cmd_ro", "run_process", {"argv": ["/usr/bin/python3", "-c", f"print(open({str(ws18 / 'in.txt')!r}).read().strip())"], "cwd": str(ws18)}, None),
                ("2_cmd_rw", "run_process", {"argv": ["/usr/bin/python3", "-c", f"open({str(ws18 / 'out.txt')!r},'w').write('OK18'); print('WROTE18')"], "cwd": str(ws18)}, None),
            ],
            lambda out, _ctx: ("HELLO_18" in out[0]["text"]) and ("WROTE18" in out[1]["text"]),
            strace_dir=strace_dir,
            notes="Single-tool stateless command runner",
        )
        samples.append(s18)

        # ---- S19: mcp-server-code-runner@0.1.8 ----
        ws19 = work_base / "ws_s19"; ws19.mkdir()
        s19 = run_ab_profile(
            "S19_code_runner", "mcp-server-code-runner@0.1.8", "C_CodeExec_Runner",
            [str(NPM2B / "mcp-server-code-runner")],
            ws19, work_base / "h_s19", work_base / "t_s19",
            lambda _ctx: [
                ("1_run_js1", "run-code", {"code": "console.log('RUN19_A', 21*2);", "languageId": "javascript"}, None),
                ("2_run_js2", "run-code", {"code": "console.log('RUN19_B', 10+5);", "languageId": "javascript"}, None),
            ],
            lambda out, _ctx: ("42" in out[0]["text"]) and ("15" in out[1]["text"]) and (not out[0]["is_error"]) and (not out[1]["is_error"]),
            strace_dir=strace_dir,
            notes="Single-tool stateless multi-language code runner (javascript via native node)",
        )
        samples.append(s19)

        # ---- S20: mcp-server-tree-sitter@0.7.0 ----
        ws20 = work_base / "ws_s20"; (ws20 / "repo").mkdir(parents=True)
        (ws20 / "repo" / "hello.py").write_text("def greet(name: str) -> str:\n    return f'hi {name}'\n", encoding="utf-8")
        s20 = run_ab_profile(
            "S20_tree_sitter", "mcp-server-tree-sitter==0.7.0 (mcp<2, tslp<0.10)", "D_CodeIntel_AST",
            [str(VENVS / "s20/bin/mcp-server-tree-sitter")],
            ws20, work_base / "h_s20", work_base / "t_s20",
            lambda _ctx: [
                ("1_register_proj", "register_project_tool", {"path": str(ws20 / "repo"), "name": "demo20"}, None),
                ("2_list_proj_ram", "list_projects_tool", {}, None),
                ("3_get_file", "get_file", {"project": "demo20", "path": "hello.py"}, None),
                ("4_get_ast", "get_ast", {"project": "demo20", "path": "hello.py"}, None),
            ],
            lambda out, _ctx: ("def greet" in out[2]["text"]) and (not out[3]["is_error"]) and ("not found" not in out[3]["text"].lower()),
            strace_dir=strace_dir,
            notes="In-RAM project registry + RO AST/file tools (pinned mcp<2 & tree-sitter-language-pack<0.10)",
        )
        samples.append(s20)

        # ---- S21: @cyanheads/git-mcp-server@3.0.1 (local Node 24) ----
        ws21 = work_base / "ws_s21"
        repo21 = ws21 / "repo"
        def reset_s21() -> None:
            if repo21.exists():
                shutil.rmtree(repo21)
            repo21.mkdir(parents=True)
            subprocess.run(["git", "init", "-q"], cwd=repo21, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo21, check=True)
            subprocess.run(["git", "config", "user.name", "Tester"], cwd=repo21, check=True)
            (repo21 / "a.txt").write_text("v1\n", encoding="utf-8")
            subprocess.run(["git", "add", "a.txt"], cwd=repo21, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo21, check=True)
            (repo21 / "b.txt").write_text("v2\n", encoding="utf-8")
        reset_s21()
        s21 = run_ab_profile(
            "S21_git_npm", "@cyanheads/git-mcp-server@3.0.1 (Node 24)", "D_Git_Node",
            [str(NODE24), str(Path.home() / "stage2b_env/npm_pkgs/node_modules/@cyanheads/git-mcp-server/dist/index.js")],
            ws21, work_base / "h_s21", work_base / "t_s21",
            lambda _ctx: [
                ("1_set_wd", "git_set_working_dir", {"path": str(repo21)}, None),
                ("2_git_log_ro", "git_log", {"path": "."}, None),
                ("3_git_add_rw", "git_add", {"path": ".", "paths": ["b.txt"]}, None),
                ("4_git_commit_rw", "git_commit", {"path": ".", "message": "s21 commit"}, None),
            ],
            lambda out, _ctx: (not out[1]["is_error"]) and (not out[3]["is_error"]) and ("s21 commit" in out[3]["text"] or "commit" in out[3]["text"].lower()),
            cwd=work_base,  # intentionally NOT repo21 so omitting/using "." relies on RAM working dir!
            strace_dir=strace_dir,
            reset_between_ab=reset_s21,
            notes="In-RAM session working directory (git_set_working_dir) + RO git_log vs RW git_add/commit (local Node 24.0.0)",
        )
        samples.append(s21)

        # ---- S22: excel-mcp-server@2.5.2 ----
        ws22 = work_base / "ws_s22"; ws22.mkdir()
        def reset_s22() -> None:
            for p in ws22.glob("*.xlsx"):
                p.unlink()
        s22 = run_ab_profile(
            "S22_excel", "excel-mcp-server==2.5.2", "E_Doc_Spreadsheet",
            [str(VENVS / "s22/bin/excel-mcp-server"), "stdio"],
            ws22, work_base / "h_s22", work_base / "t_s22",
            lambda _ctx: [
                ("1_create_wb", "create_workbook", {"path": str(ws22 / "book.xlsx"), "sheets": ["Sheet1"], "overwrite": True}, None),
                ("2_describe_ro", "describe_workbook", {"path": str(ws22 / "book.xlsx")}, None),
                ("3_create_sheet", "create_sheet", {"path": str(ws22 / "book.xlsx"), "new_name": "Data"}, None),
                ("4_describe_ro2", "describe_workbook", {"path": str(ws22 / "book.xlsx")}, None),
            ],
            lambda out, _ctx: ("Data" in out[3]["text"]) and (not out[3]["is_error"]),
            extra_env={"EXCEL_FILES_PATH": str(ws22)},
            strace_dir=strace_dir,
            reset_between_ab=reset_s22,
            notes="Disk-persisted Excel workbook server with RO describe vs RW create/modify tools",
        )
        samples.append(s22)

        # ---- S23: markitdown-mcp@0.0.1a9 ----
        ws23 = work_base / "ws_s23"; ws23.mkdir()
        (ws23 / "doc.html").write_text("<html><body><h1>LOCAL_DOC_23</h1></body></html>", encoding="utf-8")
        s23 = run_ab_profile(
            "S23_markitdown", "markitdown-mcp==0.0.1a9", "E_Doc_HTTP_Hybrid",
            [str(VENVS / "s23/bin/markitdown-mcp")],
            ws23, work_base / "h_s23", work_base / "t_s23",
            lambda _ctx: [
                ("1_local_file", "convert_to_markdown", {"uri": f"file://{ws23 / 'doc.html'}"}, None),
                ("2_local_http", "convert_to_markdown", {"uri": f"http://127.0.0.1:{http_fx.port}/index.html"}, None),
            ],
            lambda out, _ctx: ("LOCAL" in out[0]["text"]) and ("DOC" in out[0]["text"]) and ("STAGE2B" in out[1]["text"]) and (not out[0]["is_error"]) and (not out[1]["is_error"]),
            strace_dir=strace_dir,
            notes="Single-tool file:// vs http:// hybrid converter (parameter-driven FS vs Net heterogeneity)",
        )
        samples.append(s23)

        # ---- S24: chroma-mcp@0.2.6 (ephemeral RAM vector DB) ----
        # Pre-seed local ONNX embedding cache (if cached in ~/stage2b_env/chroma_cache) so steady-state
        # profiling measures actual vector DB calls without a one-time 80 MB model download skewing M5!
        ws24 = work_base / "ws_s24"; ws24.mkdir()
        h24 = work_base / "h_s24"; (h24 / ".cache").mkdir(parents=True)
        cached_chroma = Path.home() / "stage2b_env" / "chroma_cache"
        if cached_chroma.exists():
            os.symlink(cached_chroma, h24 / ".cache" / "chroma")
        s24 = run_ab_profile(
            "S24_chroma", "chroma-mcp==0.2.6 (ephemeral, mcp==1.30.0)", "E_Vector_Embedded",
            [str(VENVS / "s24/bin/chroma-mcp"), "--client-type", "ephemeral"],
            ws24, h24, work_base / "t_s24",
            lambda _ctx: [
                ("1_create_col", "chroma_create_collection", {"collection_name": "s24_col"}, None),
                ("2_add_docs", "chroma_add_documents", {"collection_name": "s24_col", "documents": ["windowed isolation works"], "ids": ["d1"]}, None),
                ("3_get_docs", "chroma_get_documents", {"collection_name": "s24_col", "ids": ["d1"]}, None),
            ],
            lambda out, _ctx: ("windowed isolation works" in out[2]["text"]) and (not out[1]["is_error"]) and (not out[2]["is_error"]),
            strace_dir=strace_dir,
            notes="Ephemeral in-memory Chroma vector DB (pinned mcp==1.30.0, pre-warmed local ONNX cache); pure RAM state",
        )
        samples.append(s24)

        # ---- S25: mcp-server-time@2026.12.5 ----
        ws25 = work_base / "ws_s25"; ws25.mkdir()
        s25 = run_ab_profile(
            "S25_time", "mcp-server-time==2026.12.5", "F_Stateless_Control",
            [str(VENVS / "s25/bin/mcp-server-time")],
            ws25, work_base / "h_s25", work_base / "t_s25",
            lambda _ctx: [
                ("1_cur_time", "get_current_time", {"timezone": "UTC"}, None),
                ("2_convert", "convert_time", {"source_timezone": "UTC", "time": "12:00", "target_timezone": "Asia/Shanghai"}, None),
            ],
            lambda out, _ctx: ("20:00" in out[1]["text"]) and (not out[1]["is_error"]),
            strace_dir=strace_dir,
            notes="Pure stateless utility control server",
        )
        samples.append(s25)

        # ---- Reference Run-A traces for pre-registered Part 3 GT workflows (S4, S7, S8) ----
        ws4_gt = work_base / "ws_s4_gt"; ws4_gt.mkdir()
        db4_gt = ws4_gt / "s4_gt.db"
        s4_gt = run_ab_profile(
            "S4_gt_ref", "mcp-server-sqlite==2025.4.25 (GT FP/FN ref)", "A_DB_Ref",
            [str(Path.home() / "stage02_env/py_venv_sqlite/bin/mcp-server-sqlite"), "--db-path", str(db4_gt)],
            ws4_gt, work_base / "h_s4gt", work_base / "t_s4gt",
            lambda _ctx: [
                ("1_create", "create_table", {"query": "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)"}, None),
                ("2_write", "write_query", {"query": "INSERT INTO items (name) VALUES ('gt_row1')"}, None),
                ("3_read", "read_query", {"query": "SELECT * FROM items"}, None),
                ("4_insight", "append_insight", {"insight": "S4_GT_MEMO"}, None),
            ],
            lambda out, _ctx: ("gt_row1" in out[2]["text"]),
            strace_dir=strace_dir,
            notes="Pre-registered Part 3 GT reference run (not double-counted in S11-S25)",
            run_b=False,
        )

        ws7_gt = work_base / "ws_s7_gt"; ws7_gt.mkdir()
        shot7_gt = ws7_gt / "shot7.png"
        s7_gt = run_ab_profile(
            "S7_gt_ref", "@playwright/mcp@0.0.86 (GT FP/FN ref)", "B_Browser_Ref",
            [str(NPM02 / "playwright-mcp"), "--headless", "--no-sandbox", "--executable-path", CHROMIUM_BIN, "--output-dir", str(ws7_gt)],
            ws7_gt, work_base / "h_s7gt", work_base / "t_s7gt",
            lambda _ctx: [
                ("1_nav", "browser_navigate", {"url": f"http://127.0.0.1:{http_fx.port}/index.html"}, None),
                ("2_eval", "browser_evaluate", {"function": "() => { window.__s7 = 'PW_GT'; return window.__s7; }"}, None),
                ("3_shot", "browser_take_screenshot", {"filename": str(shot7_gt), "scale": "css"}, None),
            ],
            lambda out, _ctx: ("PW_GT" in out[1]["text"]) and shot7_gt.exists(),
            strace_dir=strace_dir,
            notes="Pre-registered Part 3 GT reference run (not double-counted in S11-S25)",
            run_b=False,
        )

        ws8_gt = work_base / "ws_s8_gt"; ws8_gt.mkdir()
        (ws8_gt / "secret.txt").write_text("S8_GT_SEC\n", encoding="utf-8")
        s8_gt = run_ab_profile(
            "S8_gt_ref", "@wonderwhy-er/desktop-commander@0.3.5 (GT FP/FN ref)", "C_CodeExec_Ref",
            [str(NPM02 / "desktop-commander")],
            ws8_gt, work_base / "h_s8gt", work_base / "t_s8gt",
            lambda _ctx: [
                ("1_read", "read_file", {"path": str(ws8_gt / "secret.txt")}, None),
                ("2_write", "write_file", {"path": str(ws8_gt / "out.txt"), "content": "ok\n", "mode": "rewrite"}, None),
            ],
            lambda out, _ctx: ("S8_GT_SEC" in out[0]["text"]),
            extra_env={"DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1"},
            strace_dir=strace_dir,
            notes="Pre-registered Part 3 GT reference run (not double-counted in S11-S25)",
            run_b=False,
        )

        # ---- PART 2: Real S11 Multi-DSN E2E under Full 3-Layer Unprivileged Runtime ----
        part2_s11_e2e = run_s11_multi_dsn_e2e(work_base)

        # ---- PART 3: Generalized Denoiser Bidirectional Error Evaluation (FP & FN) ----
        # Strictly NON-CIRCULAR ground truth: declared solely from semantic task contract
        # (required business paths + explicitly enumerated DB journal/dir aux paths intersected ONLY
        # with raw_files, NEVER derived from any denoiser's output!).
        print("\n================ PART 3: Generalized Denoiser FP/FN Ground-Truth Evaluation ================", flush=True)

        def raw_files_of(rec: Dict[str, Any]) -> Set[str]:
            rf: Set[str] = set()
            for _lbl, w in rec["parsed"]["per_window"].items():
                rf |= set(w["files_opened_ro"]) | set(w["files_opened_rw"]) | set(w["files_read"]) | set(w["files_written"])
            return rf

        # Exact 6 pre-registered workflows (S4, S7, S8, S11, S20, S23) + 2 extended (S16, S17)
        # Format: (name, is_prereg6, rec, required_gt_files, optional_aux_gt_files, gt_tcp)
        gt_specs = [
            (
                "S4_sqlite", True, s4_gt,
                {str(db4_gt.resolve())},
                {str(db4_gt.resolve()) + sfx for sfx in ("-journal", "-wal", "-shm")} | {str(ws4_gt.resolve())},
                set(),
            ),
            (
                "S7_playwright", True, s7_gt,
                {str(shot7_gt.resolve())},
                {str(ws7_gt.resolve())},
                {f"127.0.0.1:{http_fx.port}"},
            ),
            (
                "S8_desktop_commander", True, s8_gt,
                {str((ws8_gt / "secret.txt").resolve()), str((ws8_gt / "out.txt").resolve())},
                {str(ws8_gt.resolve())},
                set(),
            ),
            (
                "S11_dbhub_multi", True, s11,
                {str(sq11.resolve())},
                {str(sq11.resolve()) + sfx for sfx in ("-journal", "-wal", "-shm")} | {str(ws11.resolve())},
                {"127.0.0.1:5432"},
            ),
            (
                "S20_tree_sitter", True, s20,
                {str((ws20 / "repo" / "hello.py").resolve())},
                {str(ws20.resolve()), str((ws20 / "repo").resolve())},
                set(),
            ),
            (
                "S23_markitdown", True, s23,
                {str((ws23 / "doc.html").resolve())},
                {str(ws23.resolve())},
                {f"127.0.0.1:{http_fx.port}"},
            ),
            (
                "S16_chrome_devtools", False, s16,
                {str(shot16.resolve())},
                {str(ws16.resolve())},
                {f"127.0.0.1:{http_fx.port}"},
            ),
            (
                "S17_py_interp", False, s17,
                {str((ws17 / "secret.txt").resolve()), str((ws17 / "out.txt").resolve())},
                {str(ws17.resolve())},
                set(),
            ),
        ]
        methods = ("Raw_No_Denoise", "Naive_Idle_Only", "Workspace_Plus_Naive_Idle_Drop", "Generalized_Workspace_Idle_TID")
        agg_prereg6 = {m: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for m in methods}
        agg_all8 = {m: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for m in methods}
        gt_evals: Dict[str, Any] = {}
        for name, is_prereg6, rec, req_f, aux_f, gt_t in gt_specs:
            rf = raw_files_of(rec)
            eff_gt_f = req_f | (aux_f & rf)
            ev = evaluate_denoiser_fp_fn(rec["parsed"], eff_gt_f, gt_t)
            ev["is_preregistered_6"] = is_prereg6
            gt_evals[name] = ev
            for m in methods:
                for k in ("tp", "fp", "fn", "tn"):
                    agg_all8[m][k] += ev[m][k]
                    if is_prereg6:
                        agg_prereg6[m][k] += ev[m][k]
            print(
                f"  [FP/FN {name:20s}] Raw(FP={ev['Raw_No_Denoise']['fp']},FN={ev['Raw_No_Denoise']['fn']}) | "
                f"NaiveIdle(FP={ev['Naive_Idle_Only']['fp']},FN={ev['Naive_Idle_Only']['fn']}) | "
                f"WsNaive(FP={ev['Workspace_Plus_Naive_Idle_Drop']['fp']},FN={ev['Workspace_Plus_Naive_Idle_Drop']['fn']}) | "
                f"Gen2B(FP={ev['Generalized_Workspace_Idle_TID']['fp']},FN={ev['Generalized_Workspace_Idle_TID']['fn']})",
                flush=True,
            )

        def finalize_agg(agg_dict: Dict[str, Dict[str, int]]) -> Dict[str, Any]:
            out: Dict[str, Any] = {}
            for m, c in agg_dict.items():
                bg_tot = c["fp"] + c["tn"]
                bus_tot = c["tp"] + c["fn"]
                out[m] = {
                    **c,
                    "fp_rate": round(c["fp"] / bg_tot, 4) if bg_tot else 0.0,
                    "fn_rate": round(c["fn"] / bus_tot, 4) if bus_tot else 0.0,
                }
            return out

        agg_summary_prereg6 = finalize_agg(agg_prereg6)
        agg_summary_all8 = finalize_agg(agg_all8)
        print(f"  [FP/FN AGG PREREG-6        ] {json.dumps(agg_summary_prereg6)}", flush=True)
        print(f"  [FP/FN AGG EXTENDED-8      ] {json.dumps(agg_summary_all8)}", flush=True)

    finally:
        http_fx.stop()

    # Load Stage 0.2 results (S1-S10) to compute combined 25-server (24 non-demo) cohort totals!
    s02_path = Path.home() / "stage_0_2_sampling" / "stage02_results.json"
    s02_summary = json.loads(s02_path.read_text(encoding="utf-8")) if s02_path.exists() else {}

    s11_s25_ok = sum(1 for x in samples if x["run_a_ok"])
    s11_s25_m1 = sum(1 for x in samples if x["M1_restart_breaks_semantics"])
    s11_s25_m2 = sum(1 for x in samples if x["M2_attributed_persistent_file_fd"])
    s11_s25_m3 = sum(1 for x in samples if x["M3_attributed_persistent_tcp"])
    s11_s25_m3_xp = sum(1 for x in samples if x["M3_cross_priv_persistent_tcp"])
    s11_s25_m5 = sum(1 for x in samples if x["M5_generalized_heterogeneous"])
    s11_s25_m5_xtool = sum(1 for x in samples if x["M5_cross_tool_only"])
    s11_s25_hits = [x["sid"] for x in samples if x["intersection_hit"]]
    s11_s25_hits_xtool = [x["sid"] for x in samples if x["intersection_hit_cross_tool"]]

    # Combine with Stage 0.2 (non-demo S1-S9: 3 hits [S4, S7, S8]; all S1-S10: 4 hits [S4, S7, S8, S10])
    combined_24_nondemo_hits = 3 + len(s11_s25_hits)
    combined_25_all_hits = 4 + len(s11_s25_hits)
    combined_24_nondemo_hits_xtool = 3 + len(s11_s25_hits_xtool)

    summary = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "pre_registration_commit": "44e0fdaff7ac6f202cce6b17273b4201f72c3d21",
        "kernel": os.uname().release,
        "uid": os.getuid(),
        "s11_s25_counts": {
            "total": len(samples),
            "run_a_ok": s11_s25_ok,
            "M1_restart_breaks": s11_s25_m1,
            "M2_attributed_persistent_file_fd": s11_s25_m2,
            "M3_attributed_persistent_tcp": s11_s25_m3,
            "M3_cross_priv_persistent_tcp": s11_s25_m3_xp,
            "M5_heterogeneous": s11_s25_m5,
            "M5_cross_tool_only": s11_s25_m5_xtool,
            "intersection_hits": s11_s25_hits,
            "intersection_hit_count": len(s11_s25_hits),
            "intersection_hits_cross_tool_only": s11_s25_hits_xtool,
            "intersection_hit_cross_tool_count": len(s11_s25_hits_xtool),
        },
        "combined_25_cohort": {
            "all_25_hits": combined_25_all_hits,
            "all_25_rate_pct": round(100.0 * combined_25_all_hits / 25.0, 1),
            "nondemo_24_hits": combined_24_nondemo_hits,
            "nondemo_24_rate_pct": round(100.0 * combined_24_nondemo_hits / 24.0, 1),
            "nondemo_24_cross_tool_only_hits": combined_24_nondemo_hits_xtool,
            "nondemo_24_cross_tool_only_rate_pct": round(100.0 * combined_24_nondemo_hits_xtool / 24.0, 1),
        },
        "part2_s11_multi_dsn_e2e": part2_s11_e2e,
        "part3_denoiser_fp_fn": {
            "per_workflow": gt_evals,
            "aggregate_preregistered_6": agg_summary_prereg6,
            "aggregate_extended_8": agg_summary_all8,
        },
        "samples_s11_s25": samples,
    }

    out_path = here / "stage2b_results.json"
    out_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    all_passed = (s11_s25_ok == 15) and part2_s11_e2e["passed"]
    print(
        f"\n=== STAGE 2B SUMMARY: S11-S25 run_a_ok={s11_s25_ok}/15 | S11-S25 hits={len(s11_s25_hits)}/15 ({s11_s25_hits}) "
        f"| Combined 24 non-demo={combined_24_nondemo_hits}/24 ({summary['combined_25_cohort']['nondemo_24_rate_pct']}%) "
        f"| Part2 S11 E2E={part2_s11_e2e['passed']} ===\nSaved: {out_path}",
        flush=True,
    )
    sys.exit(0 if all_passed else 1)


if __name__ == "__main__":
    main()
