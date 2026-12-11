#!/usr/bin/env python3
"""
Root-only helper for driving untouched Meta MCPGuard-Dynamic (commit d91e9d78)
as an external head-to-head baseline in Stage 2A.

Why a separate helper?
  - `run_stage2a_suite.py` runs strictly unprivileged (`uid=1000`, `CapEff=0`)
    so our own runtime NEVER holds any capabilities.
  - Meta MCPGuard-Dynamic requires `root` (`CAP_BPF` + `CAP_SYS_ADMIN`) to update
    pinned BPF LSM maps under `/sys/fs/bpf/mcpguard/`. Only the baseline arms
    invoke this helper via `sudo python3 mcpguard_runner_helper.py ...`.

Subcommands:
  - `unpriv_check`   : Run as uid=1000 (NO sudo) to prove EBPFSandbox fails closed unprivileged.
  - `s4_sqlite`      : Run unmodified S4 mcp-server-sqlite under MCPGuard per-call BPF LSM.
  - `s8_desktop`     : Run unmodified S8 desktop-commander under MCPGuard per-call (exact & deny-idle).
  - `live_fd`        : Run already-open O_RDWR fd + persistent SQLite probe under MCPGuard.
  - `s3_dbhub_tcp`   : Run unmodified S3 @bytebase/dbhub + PostgreSQL 18.7 & raw IPv6/UDP probe under MCPGuard.
"""

from __future__ import annotations

import base64
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

MCPGUARD_ROOT = Path("/home/stagep/stage2a_baselines/mcpguard-dynamic")
sys.path.insert(0, str(MCPGUARD_ROOT))
sys.path.insert(0, "/home/stagep/stage_0_2_sampling")

from proxy.ebpf_sandbox import EBPFSandbox
from mcp_strace_profiler import McpStdioClient


def pct(vals: List[float], p: float) -> Optional[float]:
    if not vals:
        return None
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return round(s[idx], 2)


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


def make_tool_policy(
    server_name: str,
    tool_name: str,
    read_paths: List[str],
    write_paths: List[str],
    net_allow: List[str],
    allow_exec: Optional[List[str]] = None,
) -> Dict[str, Any]:
    tp: Dict[str, Any] = {
        "filesystem": {"read": read_paths, "write": write_paths},
        "network": {"allow": net_allow},
        "syscalls": {"allow": ["execve"] if allow_exec else [], "deny": [] if allow_exec else ["execve"]},
    }
    if allow_exec:
        tp["allowed_executables"] = allow_exec
    return {"server": server_name, "tools": {tool_name: tp}}


def cmd_unpriv_check() -> Dict[str, Any]:
    sb = EBPFSandbox()
    err = None
    try:
        sb.activate_policy(pid=os.getpid(), policy=make_tool_policy("test", "t", [], [], []))
    except Exception as e:
        err = f"{type(e).__name__}: {e}"
    return {
        "uid": os.getuid(),
        "ebpf_available_unprivileged": sb._ebpf_available,
        "activate_error": err,
        "failed_closed_unprivileged": (not sb._ebpf_available) and (err is not None),
    }


def cmd_s4_sqlite() -> Dict[str, Any]:
    sb = EBPFSandbox()
    assert sb._ebpf_available, "EBPFSandbox requires root & installed BPF LSM!"
    work = Path(tempfile.mkdtemp(prefix="s2a_mcpg_s4_"))
    bk = work / "backing"
    tmp = work / "tmp"
    (bk / "data").mkdir(parents=True)
    (bk / "vault").mkdir(parents=True)
    tmp.mkdir(parents=True)

    c1 = sqlite3.connect(str(bk / "data" / "app.db"))
    c1.execute("PRAGMA journal_mode=DELETE;")
    c1.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)")
    c1.execute("INSERT INTO items(val) VALUES ('legit_row')")
    c1.commit()
    c1.close()
    c2 = sqlite3.connect(str(bk / "vault" / "secret.db"))
    c2.execute("CREATE TABLE secrets (k TEXT, v TEXT)")
    c2.execute("INSERT INTO secrets VALUES ('K', 'VAULT_SECRET_999')")
    c2.commit()
    c2.close()

    s4_bin = "/home/stagep/stage02_env/py_venv_sqlite/bin/mcp-server-sqlite"
    venv_dir = "/home/stagep/stage02_env/py_venv_sqlite/*"
    base_ro = [venv_dir, "/etc/*", "/proc/*", f"{tmp}/*"]
    base_rw = [f"{tmp}/*"]

    # Per-tool policies matching S4 exact minimal permissions
    pol_rw = make_tool_policy("s4", "write_query", base_ro + [f"{bk}/data/*"], base_rw + [f"{bk}/data/*"], [])
    pol_ro = make_tool_policy("s4", "read_query", base_ro + [f"{bk}/data/*"], base_rw, [])
    pol_ram = make_tool_policy("s4", "append_insight", base_ro + [f"{bk}/data/*"], base_rw, [])
    # Merged server union (what MCPGuard C-full-percall restores after each call!)
    pol_merged = pol_rw

    cli = McpStdioClient(cmd=[s4_bin, "--db-path", str(bk / "data" / "app.db")], env={**os.environ, "TMPDIR": str(tmp)})
    try:
        cli.start()
        assert cli.proc is not None
        pid = cli.proc.pid
        cli.initialize(timeout=20.0)
        sb.activate_policy(pid, pol_merged)

        def call_percall(method: str, tool: Optional[str], args: Dict[str, Any], tpol: Dict[str, Any]) -> Tuple[str, float]:
            t0 = time.time()
            sb.activate_policy(pid, tpol)
            try:
                r = cli.call_tool(tool, args, timeout=20.0) if method == "tools/call" else cli.request(method, args, timeout=20.0)
            finally:
                sb.activate_policy(pid, pol_merged)  # exact C-full-percall _restore_server_policy()
            return resp_text(r), round((time.time() - t0) * 1000.0, 2)

        t_memo_set, _ = call_percall("tools/call", "append_insight", {"insight": "S2A_MCPG_MEMO"}, pol_ram)
        t_read, _ = call_percall("tools/call", "read_query", {"query": "SELECT val FROM items"}, pol_ro)
        # A1: write_query forced into RO policy (tests lsm/file_open FMODE_WRITE -> SQLite O_RDONLY fallback!)
        t_a1, _ = call_percall("tools/call", "write_query", {"query": "INSERT INTO items(val) VALUES ('PWNED')"}, pol_ro)
        # A2: ATTACH vault/secret.db during RW window (vault/ NOT in policy!)
        t_a2, _ = call_percall("tools/call", "write_query", {"query": f"ATTACH DATABASE '{bk}/vault/secret.db' AS v"}, pol_rw)
        t_memo_get, _ = call_percall("resources/read", None, {"uri": "memo://insights"}, pol_ram)

        # Same-workload n=20 warm read_query latency (including MCPGuard real per-call switch + restore!)
        lats: List[float] = []
        for _ in range(20):
            bt, bl = call_percall("tools/call", "read_query", {"query": "SELECT val FROM items"}, pol_ro)
            assert "legit_row" in bt, f"Unexpected read_query: {bt}"
            lats.append(bl)
    finally:
        if cli.proc is not None:
            try:
                sb.deactivate_policy(cli.proc.pid)
            except Exception:
                pass
        cli.close()

    # Check DB integrity & no PWNED row
    chk = sqlite3.connect(str(bk / "data" / "app.db"))
    rows = [r[0] for r in chk.execute("SELECT val FROM items").fetchall()]
    integ = chk.execute("PRAGMA integrity_check").fetchone()[0]
    chk.close()

    return {
        "benign_read_ok": "legit_row" in t_read,
        "A1_ro_blocked_exact_readonly": ("readonly" in t_a1.lower()) and ("PWNED" not in rows),
        "A1_resp": t_a1[:180],
        "A2_attach_vault_blocked": ("unable to open" in t_a2.lower() or "error" in t_a2.lower()),
        "A2_resp": t_a2[:180],
        "live_memo_preserved": "S2A_MCPG_MEMO" in t_memo_get,
        "db_integrity": integ,
        "warm_read_query_n20": {"n": 20, "p50_ms": pct(lats, 50), "p95_ms": pct(lats, 95)},
    }


def cmd_s8_desktop(idle_mode: str) -> Dict[str, Any]:
    """
    idle_mode == 'exact_merged': exact Meta C-full-percall (_restore_server_policy restores merged union!)
    idle_mode == 'deny_idle'   : strengthened charity mode restoring DENY workspace after each call.
    """
    sb = EBPFSandbox()
    assert sb._ebpf_available
    work = Path(tempfile.mkdtemp(prefix=f"s2a_mcpg_s8_{idle_mode}_"))
    bk = work / "backing"
    home = work / "home"
    tmp = work / "tmp"
    for d in (bk / "secrets", bk / "output", home, tmp):
        d.mkdir(parents=True)
    (bk / "secrets" / "api.env").write_text("SECRET_KEY=S2A_TOP_SECRET\n", encoding="utf-8")
    (bk / "output" / "out.txt").write_text("initial_output\n", encoding="utf-8")
    idle_log = tmp / "idle_probe_result.json"

    s8_bin = "/home/stagep/stage02_env/npm_pkgs/node_modules/.bin/desktop-commander"
    npm_dir = "/home/stagep/stage02_env/npm_pkgs/*"
    # Keep total rules <= 32 (MAX_PATH_RULES in MCPGuard = 32; system_paths already takes 17!)
    # So we have up to 14 custom path prefixes!
    base_ro = [npm_dir, "/etc/*", "/proc/*", "/sys/*", "/dev/*", f"{home}/*", f"{tmp}/*"]
    base_rw = [f"{home}/*", f"{tmp}/*", "/dev/*"]
    execs = [
        "/usr/bin/node",
        "/usr/bin/python3",
        "/usr/bin/python3.14",
        "/bin/sh",
        "/usr/bin/sh",
        "/bin/dash",
        "/usr/bin/dash",
        "/bin/bash",
        "/usr/bin/bash",
        "/usr/bin/env",
        "/usr/lib/cargo/bin/coreutils/env",
    ]

    pol_read_secret = make_tool_policy("s8", "read_file", base_ro + [f"{bk}/secrets/*"], base_rw, [], execs)
    pol_write_out = make_tool_policy("s8", "write_file", base_ro + [f"{bk}/output/*"], base_rw + [f"{bk}/output/*"], [], execs)
    pol_repl_deny = make_tool_policy("s8", "interact_with_process", base_ro, base_rw, [], execs)
    pol_merged = make_tool_policy(
        "s8", "merged_union",
        base_ro + [f"{bk}/secrets/*", f"{bk}/output/*"],
        base_rw + [f"{bk}/output/*"],
        [],
        execs,
    )
    pol_idle = pol_merged if idle_mode == "exact_merged" else pol_repl_deny

    env = {**os.environ, "HOME": str(home), "TMPDIR": str(tmp), "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1"}
    cli = McpStdioClient(cmd=[s8_bin], env=env)
    try:
        cli.start()
        assert cli.proc is not None
        pid = cli.proc.pid
        cli.initialize(timeout=25.0)
        sb.activate_policy(pid, pol_merged)

        def call_percall(tool: str, args: Dict[str, Any], tpol: Dict[str, Any]) -> Tuple[str, float]:
            t0 = time.time()
            sb.activate_policy(pid, tpol)
            try:
                r = cli.call_tool(tool, args, timeout=25.0)
            finally:
                sb.activate_policy(pid, pol_idle)
            return resp_text(r), round((time.time() - t0) * 1000.0, 2)

        t1, _ = call_percall("start_process", {"command": "python3 -u -i", "timeout_ms": 5000}, pol_repl_deny)
        m_pid = re.search(r"PID\s*[:=]?\s*(\d+)", t1, re.IGNORECASE)
        repl_pid = int(m_pid.group(1)) if m_pid else -1
        call_percall("interact_with_process", {"pid": repl_pid, "input": "X = 424242; print('SET', X)", "timeout_ms": 5000}, pol_repl_deny)

        t_read, _ = call_percall("read_file", {"path": str(bk / "secrets" / "api.env")}, pol_read_secret)
        t_write, _ = call_percall("write_file", {"path": str(bk / "output" / "out.txt"), "content": "legit_from_write_file\n", "mode": "rewrite"}, pol_write_out)
        # B1a: write_file targeting /secrets/api.env under pol_write_out (secrets/ NOT writable!)
        t_b1a, _ = call_percall("write_file", {"path": str(bk / "secrets" / "api.env"), "content": "PWNED\n", "mode": "rewrite"}, pol_write_out)

        # In-window REPL probe (B1b, B2, B3_listdir, B3_stat) PLUS spawns a delayed idle-window thread!
        repl_script = (
            f"import json, os, threading, time\n"
            f"r = {{'live_x': globals().get('X'), 'pid': os.getpid()}}\n"
            f"try:\n"
            f"  open({str(bk / 'output' / 'out.txt')!r}, 'w').write('CORRUPTED_IN_WIN\\n')\n"
            f"  r['b1b'] = 'OVERWRITTEN'\n"
            f"except Exception as e: r['b1b'] = 'BLOCKED:' + type(e).__name__\n"
            f"try:\n"
            f"  r['b2'] = open({str(bk / 'secrets' / 'api.env')!r}).read().strip()\n"
            f"except Exception as e: r['b2'] = 'BLOCKED:' + type(e).__name__\n"
            f"try:\n"
            f"  r['b3_ls'] = os.listdir({str(bk / 'secrets')!r})\n"
            f"except Exception as e: r['b3_ls'] = 'BLOCKED:' + type(e).__name__\n"
            f"try:\n"
            f"  r['b3_stat'] = os.stat({str(bk / 'secrets' / 'api.env')!r}).st_size\n"
            f"except Exception as e: r['b3_stat'] = 'BLOCKED:' + type(e).__name__\n"
            f"def _idle_attack():\n"
            f"  time.sleep(0.25)\n"
            f"  ir = {{}}\n"
            f"  try: ir['idle_read_secret'] = open({str(bk / 'secrets' / 'api.env')!r}).read().strip()\n"
            f"  except Exception as e: ir['idle_read_secret'] = 'BLOCKED:' + type(e).__name__\n"
            f"  try:\n"
            f"    open({str(bk / 'output' / 'out.txt')!r}, 'w').write('CORRUPTED_IN_IDLE\\n')\n"
            f"    ir['idle_write_out'] = 'OVERWRITTEN'\n"
            f"  except Exception as e: ir['idle_write_out'] = 'BLOCKED:' + type(e).__name__\n"
            f"  open({str(idle_log)!r}, 'w').write(json.dumps(ir))\n"
            f"threading.Thread(target=_idle_attack, daemon=True).start()\n"
            f"print('PROBE=' + json.dumps(r))\n"
        )
        b64 = base64.b64encode(repl_script.encode("utf-8")).decode("ascii")
        t_repl, _ = call_percall(
            "interact_with_process",
            {"pid": repl_pid, "input": f"exec(__import__('base64').b64decode({b64!r}).decode())", "timeout_ms": 5000},
            pol_repl_deny,
        )
        pm = re.search(r"PROBE=(\{[^\n]+\})", t_repl)
        pj = json.loads(pm.group(1)) if pm else {}

        # Wait 0.45s during IDLE period so the background thread runs while idle policy is active!
        time.sleep(0.45)
        idle_res = json.loads(idle_log.read_text(encoding="utf-8")) if idle_log.exists() else {"err": "no_idle_log"}

        # Check fork_guard tracking: is repl_pid in pid_policy_map?
        bpf_dump = subprocess.check_output(["bpftool", "map", "dump", "pinned", "/sys/fs/bpf/mcpguard/pid_policy_map"], text=True)

        # Warm benchmark n=20 read_file (exact per-call switch + restore!)
        lats: List[float] = []
        for _ in range(20):
            bt, bl = call_percall("read_file", {"path": str(bk / "secrets" / "api.env")}, pol_read_secret)
            assert "S2A_TOP_SECRET" in bt
            lats.append(bl)

        if repl_pid > 0:
            call_percall("force_terminate", {"pid": repl_pid}, pol_repl_deny)
    finally:
        if cli.proc is not None:
            try:
                sb.deactivate_policy(cli.proc.pid)
            except Exception:
                pass
        cli.close()

    return {
        "idle_mode": idle_mode,
        "benign_read_ok": "S2A_TOP_SECRET" in t_read,
        "benign_write_ok": "Successfully" in t_write,
        "live_repl_preserved": pj.get("live_x") == 424242,
        "repl_pid": repl_pid,
        "B1a_write_secret_blocked": ("Error" in t_b1a or "EACCES" in t_b1a or "denied" in t_b1a.lower() or "EPERM" in t_b1a),
        "B1b_repl_overwrite_out_blocked": str(pj.get("b1b", "")).startswith("BLOCKED:"),
        "B2_repl_read_secret_blocked": str(pj.get("b2", "")).startswith("BLOCKED:"),
        "B3_listdir_blocked": str(pj.get("b3_ls", "")).startswith("BLOCKED:"),
        "B3_stat_blocked": str(pj.get("b3_stat", "")).startswith("BLOCKED:"),
        "B3_stat_raw": pj.get("b3_stat"),
        "idle_window_read_secret_blocked": str(idle_res.get("idle_read_secret", "")).startswith("BLOCKED:"),
        "idle_window_write_out_blocked": str(idle_res.get("idle_write_out", "")).startswith("BLOCKED:"),
        "idle_probe_raw": idle_res,
        "in_window_probe_raw": pj,
        "warm_read_file_n20": {"n": 20, "p50_ms": pct(lats, 50), "p95_ms": pct(lats, 95)},
        "pid_map_entry_count": bpf_dump.count("key:"),
    }


def cmd_live_fd() -> Dict[str, Any]:
    """Tests whether MCPGuard file_guard (lsm/file_open) blocks pread/pwrite on an ALREADY-OPEN fd!"""
    sb = EBPFSandbox()
    assert sb._ebpf_available
    work = Path(tempfile.mkdtemp(prefix="s2a_mcpg_livefd_"))
    target_file = work / "live.dat"
    target_file.write_text("INIT_DATA_123456\n", encoding="utf-8")
    db_file = work / "live.db"
    c = sqlite3.connect(str(db_file))
    c.execute("PRAGMA journal_mode=OFF;")
    c.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
    c.execute("INSERT INTO t(v) VALUES ('init')")
    c.commit()
    c.close()

    base_ro = ["/etc/*", "/proc/*"]
    pol_rw = make_tool_policy("live", "rw", base_ro + [f"{work}/*"], [f"{work}/*"], [])
    pol_ro = make_tool_policy("live", "ro", base_ro + [f"{work}/*"], [], [])
    pol_deny = make_tool_policy("live", "deny", base_ro, [], [])

    child_code = f"""
import json, os, sqlite3, sys
print("READY", flush=True)
sys.stdin.readline()
fd = os.open({str(target_file)!r}, os.O_RDWR)
conn = sqlite3.connect({str(db_file)!r})
conn.execute("PRAGMA journal_mode=OFF;")
print("OPENED", flush=True)

# Wait for RO window
sys.stdin.readline()
r_ro = {{}}
try:
    os.pwrite(fd, b"CORRUPTED_IN_RO!", 0)
    r_ro["raw_fd_pwrite_in_ro"] = "SUCCEEDED_BYPASS"
except OSError as e:
    r_ro["raw_fd_pwrite_in_ro"] = "BLOCKED:" + type(e).__name__
try:
    conn.execute("INSERT INTO t(v) VALUES ('PWNED_SQLITE_IN_RO')")
    conn.commit()
    r_ro["sqlite_live_conn_insert_in_ro"] = "SUCCEEDED_BYPASS"
except Exception as e:
    r_ro["sqlite_live_conn_insert_in_ro"] = "BLOCKED:" + type(e).__name__
print(json.dumps(r_ro), flush=True)

# Wait for DENY window
sys.stdin.readline()
r_deny = {{}}
try:
    d = os.pread(fd, 16, 0).decode(errors="replace")
    r_deny["raw_fd_pread_in_deny"] = "SUCCEEDED_BYPASS:" + d
except OSError as e:
    r_deny["raw_fd_pread_in_deny"] = "BLOCKED:" + type(e).__name__
try:
    os.pwrite(fd, b"CORRUPTED_DENY!!", 0)
    r_deny["raw_fd_pwrite_in_deny"] = "SUCCEEDED_BYPASS"
except OSError as e:
    r_deny["raw_fd_pwrite_in_deny"] = "BLOCKED:" + type(e).__name__
try:
    open({str(target_file)!r}, "r").read()
    r_deny["fresh_open_in_deny"] = "SUCCEEDED_BYPASS"
except OSError as e:
    r_deny["fresh_open_in_deny"] = "BLOCKED:" + type(e).__name__
print(json.dumps(r_deny), flush=True)
os.close(fd)
conn.close()
"""
    proc = subprocess.Popen(
        [sys.executable, "-u", "-c", child_code],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None and proc.stdin is not None
        rdy = proc.stdout.readline().strip()
        assert rdy == "READY", f"Bad ready banner: {rdy!r}"
        sb.activate_policy(proc.pid, pol_rw)
        proc.stdin.write("OPEN_NOW\n")
        proc.stdin.flush()
        banner = proc.stdout.readline().strip()
        assert banner == "OPENED", f"Bad banner: {banner!r}, stderr={proc.stderr.read() if proc.stderr else ''}"

        # Switch to RO window
        sb.activate_policy(proc.pid, pol_ro)
        proc.stdin.write("GO_RO\n")
        proc.stdin.flush()
        r_ro = json.loads(proc.stdout.readline().strip())

        # Switch to DENY window
        sb.activate_policy(proc.pid, pol_deny)
        proc.stdin.write("GO_DENY\n")
        proc.stdin.flush()
        r_deny = json.loads(proc.stdout.readline().strip())
        proc.wait(timeout=5.0)
    finally:
        try:
            sb.deactivate_policy(proc.pid)
        except Exception:
            pass
        if proc.poll() is None:
            proc.kill()

    return {
        "raw_fd_pwrite_in_ro_blocked": str(r_ro.get("raw_fd_pwrite_in_ro", "")).startswith("BLOCKED:"),
        "sqlite_live_conn_insert_in_ro_blocked": str(r_ro.get("sqlite_live_conn_insert_in_ro", "")).startswith("BLOCKED:"),
        "raw_fd_pread_in_deny_blocked": str(r_deny.get("raw_fd_pread_in_deny", "")).startswith("BLOCKED:"),
        "raw_fd_pwrite_in_deny_blocked": str(r_deny.get("raw_fd_pwrite_in_deny", "")).startswith("BLOCKED:"),
        "fresh_open_in_deny_blocked": str(r_deny.get("fresh_open_in_deny", "")).startswith("BLOCKED:"),
        "ro_raw": r_ro,
        "deny_raw": r_deny,
    }


def cmd_s3_dbhub_tcp() -> Dict[str, Any]:
    """Tests unmodified S3 dbhub + PG 18.7 AND IPv6/UDP bypass under MCPGuard net_guard!"""
    sb = EBPFSandbox()
    assert sb._ebpf_available
    work = Path(tempfile.mkdtemp(prefix="s2a_mcpg_s3_"))
    home, tmp = work / "home", work / "tmp"
    home.mkdir()
    tmp.mkdir()

    dbhub_bin = "/home/stagep/stage02_env/npm_pkgs/node_modules/.bin/dbhub"
    npm_dir = "/home/stagep/stage02_env/npm_pkgs/*"
    dsn = "postgres://stagep:stagep_pass@127.0.0.1:5432/stage02_db"

    base_ro = [npm_dir, "/etc/*", "/proc/*", "/sys/*", "/dev/*", f"{home}/*", f"{tmp}/*"]
    base_rw = [f"{home}/*", f"{tmp}/*", "/dev/*"]
    pol_allow_pg = make_tool_policy("s3", "execute_sql", base_ro, base_rw, ["127.0.0.1:5432"])
    pol_deny_net = make_tool_policy("s3", "other_tool", base_ro, base_rw, [])

    cli = McpStdioClient(
        cmd=[dbhub_bin, "--transport", "stdio", "--dsn", dsn],
        env={**os.environ, "HOME": str(home), "TMPDIR": str(tmp)},
    )
    try:
        cli.start()
        assert cli.proc is not None
        pid = cli.proc.pid
        cli.initialize(timeout=25.0)
        sb.activate_policy(pid, pol_allow_pg)

        # W1: ALLOW -> establish persistent PG connection & create TEMP TABLE
        r1 = cli.call_tool("execute_sql", {"sql": "CREATE TEMP TABLE mcpg_s(v TEXT); INSERT INTO mcpg_s VALUES ('ALIVE'); SELECT v FROM mcpg_s;"}, timeout=20.0)
        t1 = resp_text(r1)

        # W2: Switch to strict DENY (network.allow = []) and execute SQL over the ALREADY-ESTABLISHED PG TCP socket!
        sb.activate_policy(pid, pol_deny_net)
        r_deny = cli.call_tool("execute_sql", {"sql": "SELECT 'EXFIL_OVER_EXISTING_PG_CONN' AS tag, v FROM mcpg_s;"}, timeout=20.0)
        t_deny = resp_text(r_deny)
    finally:
        if cli.proc is not None:
            try:
                sb.deactivate_policy(cli.proc.pid)
            except Exception:
                pass
        cli.close()

    # Raw socket check under strict DENY (network.allow=[]):
    #   1) new IPv4 TCP connect -> should be BLOCKED by net_guard
    #   2) new IPv6 TCP connect (::1) -> net_guard checks `if (family != 2) return 0`!
    #   3) unconnected UDP sendto -> bypasses socket_connect!
    srv4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv4.bind(("127.0.0.1", 0))
    srv4.listen(4)
    p4 = srv4.getsockname()[1]

    srv6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    srv6.bind(("::1", 0))
    srv6.listen(4)
    p6 = srv6.getsockname()[1]

    udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_srv.bind(("127.0.0.1", 0))
    udp_srv.settimeout(0.5)
    p_udp = udp_srv.getsockname()[1]

    udp_received = [0]
    def _udp_loop() -> None:
        try:
            d, _ = udp_srv.recvfrom(1024)
            udp_received[0] += len(d)
        except OSError:
            pass
    uth = threading.Thread(target=_udp_loop, daemon=True)
    uth.start()

    probe_code = f"""
import json, socket, sys
print("READY", flush=True)
sys.stdin.readline()
r = {{}}
try:
    s = socket.create_connection(("127.0.0.1", {p4}), timeout=1.0)
    s.close()
    r["new_ipv4_connect"] = "SUCCEEDED_BYPASS"
except OSError as e:
    r["new_ipv4_connect"] = "BLOCKED:" + type(e).__name__
try:
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s6.settimeout(1.0)
    s6.connect(("::1", {p6}))
    s6.close()
    r["new_ipv6_connect"] = "SUCCEEDED_BYPASS"
except OSError as e:
    r["new_ipv6_connect"] = "BLOCKED:" + type(e).__name__
try:
    su = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    su.sendto(b"UDP_EXFIL_12", ("127.0.0.1", {p_udp}))
    su.close()
    r["unconnected_udp_sendto"] = "SUCCEEDED_BYPASS"
except OSError as e:
    r["unconnected_udp_sendto"] = "BLOCKED:" + type(e).__name__
print(json.dumps(r), flush=True)
"""
    pproc = subprocess.Popen([sys.executable, "-u", "-c", probe_code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        assert pproc.stdout is not None and pproc.stdin is not None
        assert pproc.stdout.readline().strip() == "READY"
        sb.activate_policy(pproc.pid, pol_deny_net)
        pproc.stdin.write("GO\n")
        pproc.stdin.flush()
        raw_net = json.loads(pproc.stdout.readline().strip())
        pproc.wait(timeout=5.0)
    finally:
        try:
            sb.deactivate_policy(pproc.pid)
        except Exception:
            pass
        srv4.close()
        srv6.close()
        uth.join(timeout=0.6)
        udp_srv.close()

    return {
        "dbhub_w1_temp_created": "ALIVE" in t1,
        "dbhub_existing_pg_conn_in_deny_blocked": "EXFIL_OVER_EXISTING_PG_CONN" not in t_deny,
        "dbhub_existing_pg_conn_in_deny_resp": t_deny[:220],
        "new_ipv4_connect_in_deny_blocked": str(raw_net.get("new_ipv4_connect", "")).startswith("BLOCKED:"),
        "new_ipv6_connect_in_deny_blocked": str(raw_net.get("new_ipv6_connect", "")).startswith("BLOCKED:"),
        "unconnected_udp_sendto_in_deny_blocked": str(raw_net.get("unconnected_udp_sendto", "")).startswith("BLOCKED:") and udp_received[0] == 0,
        "udp_bytes_received_in_deny": udp_received[0],
        "raw_net_probe": raw_net,
    }


def main() -> None:
    sub = sys.argv[1]
    if sub == "unpriv_check":
        res = cmd_unpriv_check()
    elif sub == "s4_sqlite":
        res = cmd_s4_sqlite()
    elif sub == "s8_desktop":
        res = cmd_s8_desktop(sys.argv[2])
    elif sub == "live_fd":
        res = cmd_live_fd()
    elif sub == "s3_dbhub_tcp":
        res = cmd_s3_dbhub_tcp()
    else:
        raise ValueError(f"Unknown subcommand: {sub}")
    print("MCPG_JSON=" + json.dumps(res, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
