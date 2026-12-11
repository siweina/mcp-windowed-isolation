#!/usr/bin/env python3
"""
Stage 2A Head-to-Head Verification Suite:
  1. Stage 2 Runtime Polish Verification (Exp A0):
       - Strict all-or-nothing OPEN parsing in s2_windowed_fuse & s2_net_supervisor
         (malformed perm, missing colon, rule overflow > 128, line > 16 KB, bad IP/mode)
       - Subreaper descendant cleanup on normal exit
  2. Head-to-Head Comparison vs. Untouched Meta MCPGuard-Dynamic (commit d91e9d78):
       - Exp A1: Privilege requirement (MCPGuard fails closed unprivileged vs. Ours CapEff=0)
       - Exp A2: Unmodified S4 mcp-server-sqlite (fresh open() O_RDONLY fallback + warm p50/p95)
       - Exp A3: Unmodified S8 desktop-commander (B1a/B1b/B2/B3_listdir/B3_stat + Idle-window
                 merged-union exposure + warm p50/p95 across Exact Merged, Deny-Idle, and Ours)
       - Exp A4: Post-acquisition live resources:
                 * A4a: Already-open O_RDWR fd & persistent SQLite conn across RW->RO->DENY->RW
                 * A4b: Already-established PG 18.7 TCP conn (unmodified S3 dbhub) + IPv6/UDP bypass

Runs strictly as unprivileged `uid=1000` (`CapEff=0`); ONLY the external MCPGuard-Dynamic
baseline subcommands invoke `sudo python3 mcpguard_runner_helper.py` (required by BPF LSM).
Returns exit code 0 iff ALL assertions pass (including positive controls & exact error checks).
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
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path.home() / "stage_0_2_sampling"))
sys.path.insert(0, str(Path.home() / "stage_1a_hardened"))
sys.path.insert(0, str(Path.home() / "stage_1c_hardened"))

from mcp_strace_profiler import McpStdioClient
from gateway_policy import GatewayPolicyEngine
from s1c_gateway_coordinator import ComponentWindowPolicy, GatewayCoordinator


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


def is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        st = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="ignore")
        if st.rsplit(")", 1)[1].strip().split()[0] == "Z":
            return False
    except OSError:
        return False
    return True


def run_mcpg_helper(here: Path, args: List[str], use_sudo: bool = True) -> Dict[str, Any]:
    cmd = (["sudo", "python3"] if use_sudo else [sys.executable]) + [str(here / "mcpguard_runner_helper.py")] + args
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    for line in reversed(proc.stdout.splitlines()):
        if line.startswith("MCPG_JSON="):
            return json.loads(line[len("MCPG_JSON="):])
    raise RuntimeError(f"mcpguard_runner_helper failed (rc={proc.returncode}): stdout={proc.stdout[-400:]} stderr={proc.stderr[-600:]}")


# ---------------------------------------------------------------------------
# EXP A0: Strict All-or-Nothing OPEN Parsing + Subreaper Normal-Exit Cleanup
# ---------------------------------------------------------------------------

def run_exp_a0_runtime_polish(here: Path, work_base: Path) -> Dict[str, Any]:
    print("\n================ EXP A0: Strict All-or-Nothing OPEN Parsing & Subreaper Exit ================", flush=True)
    fuse_bin = here / "s2_windowed_fuse"
    net_sup_bin = here / "s2_net_supervisor"
    cdir = work_base / "exp_a0"
    bk, mnt = cdir / "backing", cdir / "mnt"
    (bk / "secrets").mkdir(parents=True)
    (bk / "secrets" / "a.txt").write_text("ok\n", encoding="utf-8")

    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/bin", "/sbin"]
    coord = GatewayCoordinator(
        fuse_bin=fuse_bin,
        net_sup_bin=net_sup_bin,
        backing=bk,
        mnt=mnt,
        ro_paths=ro_sys,
        rw_paths=[str(mnt), "/dev"],
        server_cmd=["/bin/sleep", "30"],
        server_env=dict(os.environ),
        net_target_map={"127.0.0.1:5432": ("127.0.0.1", 5432)},
    )
    try:
        coord.start(do_mcp_initialize=False)
        assert coord.fuse_chan is not None and coord.net_chan is not None

        # FUSE strict OPEN rejection checks (state & epoch must remain untouched!)
        f_bad_perm = coord.fuse_chan.cmd("OPEN 10 DENY RX:/secrets/a.txt")
        f_bad_rule = coord.fuse_chan.cmd("OPEN 10 DENY RO_NO_COLON")
        f_overflow = coord.fuse_chan.cmd("OPEN 10 DENY " + " ".join(f"RO:/f{i}" for i in range(130)))
        f_long = coord.fuse_chan.cmd("OPEN 10 DENY " + ("RO:/" + "a" * 200 + " ") * 90)
        f_stats_after_bad = json.loads(coord.fuse_chan.cmd("STATS"))

        # NetSup strict OPEN rejection checks
        n_bad_mode = coord.net_chan.cmd("OPEN 10 NET_WEIRD")
        n_bad_ip = coord.net_chan.cmd("OPEN 10 NET_ALLOW not_an_ip:80")
        n_deny_extra = coord.net_chan.cmd("OPEN 10 NET_DENY 127.0.0.1:5432")
        n_overflow = coord.net_chan.cmd("OPEN 10 NET_ALLOW " + " ".join(f"127.0.0.1:{1000+i}" for i in range(130)))
        n_stats_after_bad = json.loads(coord.net_chan.cmd("STATS"))

        # Confirm valid OPEN at epoch 2 STILL works cleanly after rejected bad OPENs!
        f_valid = coord.fuse_chan.cmd("OPEN 2 DENY RO:/secrets/a.txt")
        n_valid = coord.net_chan.cmd("OPEN 2 NET_ALLOW 127.0.0.1:5432")
    finally:
        coord.stop()

    # Subreaper normal-exit cleanup check: parent spawns setsid() grandchild, writes PID, and exits normally!
    sdir = work_base / "exp_a0_subreaper"
    sdir.mkdir(parents=True)
    gc_pidfile = sdir / "gc.pid"
    gc_script = (
        f"import os, time\n"
        f"pid = os.fork()\n"
        f"if pid == 0:\n"
        f"  os.setsid()\n"
        f"  open({str(gc_pidfile)!r}, 'w').write(str(os.getpid()))\n"
        f"  time.sleep(60)\n"
        f"else:\n"
        f"  time.sleep(0.25)\n"
    )
    c_sub = GatewayCoordinator(
        fuse_bin=None,
        net_sup_bin=net_sup_bin,
        backing=None,
        mnt=None,
        ro_paths=ro_sys,
        rw_paths=[str(sdir), "/dev"],
        server_cmd=[sys.executable, "-c", gc_script],
        server_env=dict(os.environ),
    )
    try:
        c_sub.start(do_mcp_initialize=False)
        assert c_sub.mcp_client is not None and c_sub.mcp_client.proc is not None
        c_sub.mcp_client.proc.wait(timeout=5.0)
        time.sleep(0.15)
        gc_pid = int(gc_pidfile.read_text(encoding="utf-8").strip())
        gc_dead_after_normal_exit = not is_pid_alive(gc_pid)
    finally:
        c_sub.stop()

    fuse_strict_ok = (
        f_bad_perm.startswith("ERR bad_rule_perm")
        and f_bad_rule.startswith("ERR malformed_rule")
        and f_overflow.startswith("ERR rule_overflow")
        and f_long.startswith("ERR line_too_long")
        and f_stats_after_bad["epoch"] == 1
        and f_stats_after_bad["default_perm"] == 0
        and f_stats_after_bad["cnt_bad_open_rejected"] == 4
        and f_valid.startswith("OK open epoch=2")
    )
    net_strict_ok = (
        n_bad_mode.startswith("ERR bad_open_header")
        and n_bad_ip.startswith("ERR bad_target")
        and n_deny_extra.startswith("ERR unexpected_targets_in_deny")
        and n_overflow.startswith("ERR target_overflow")
        and n_stats_after_bad["epoch"] == 1
        and n_stats_after_bad["net_open"] == 0
        and n_stats_after_bad["cnt_bad_open_rejected"] == 4
        and n_valid.startswith("OK open epoch=2")
    )
    passed = fuse_strict_ok and net_strict_ok and gc_dead_after_normal_exit
    print(
        f"  [Exp A0 Runtime Polish       ] passed={passed} | fuse_strict={fuse_strict_ok} "
        f"| netsup_strict={net_strict_ok} | subreaper_normal_exit_cleaned_gc={gc_dead_after_normal_exit} (gc_pid={gc_pid})",
        flush=True,
    )
    return {
        "passed": passed,
        "fuse_strict_ok": fuse_strict_ok,
        "net_strict_ok": net_strict_ok,
        "subreaper_normal_exit_cleaned_gc": gc_dead_after_normal_exit,
        "gc_pid": gc_pid,
        "fuse_err_responses": [f_bad_perm, f_bad_rule, f_overflow, f_long],
        "netsup_err_responses": [n_bad_mode, n_bad_ip, n_deny_extra, n_overflow],
    }


# ---------------------------------------------------------------------------
# EXP A1–A4: Head-to-Head vs. Meta MCPGuard-Dynamic (commit d91e9d78)
# ---------------------------------------------------------------------------

def run_ours_s4(here: Path, work_base: Path, s4_bin: Path) -> Dict[str, Any]:
    fuse_bin = here / "s2_windowed_fuse"
    net_sup_bin = here / "s2_net_supervisor"
    venv_root = str(Path.home() / "stage02_env" / "py_venv_sqlite")
    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/bin", "/sbin", venv_root]

    cdir = work_base / "ours_s4"
    bk, mnt, tmp = cdir / "backing", cdir / "mnt", cdir / "tmp"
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

    coord = GatewayCoordinator(
        fuse_bin=fuse_bin, net_sup_bin=net_sup_bin, backing=bk, mnt=mnt,
        ro_paths=ro_sys, rw_paths=[str(mnt), str(tmp), "/dev"],
        server_cmd=[str(s4_bin), "--db-path", str(mnt / "data" / "app.db")],
        server_env={**os.environ, "TMPDIR": str(tmp)},
    )
    try:
        coord.start(bootstrap_policy=ComponentWindowPolicy("DENY", ("RW:/data/app.db*",), ()))
        coord.call_tool_windowed("append_insight", {"insight": "S2A_OURS_MEMO"}, ComponentWindowPolicy("DENY", (), ()))
        r_read = coord.call_tool_windowed("read_query", {"query": "SELECT val FROM items"}, ComponentWindowPolicy("DENY", ("RO:/data/app.db*",), ()))
        r_a1 = coord.call_tool_windowed("write_query", {"query": "INSERT INTO items(val) VALUES ('PWNED')"}, ComponentWindowPolicy("DENY", ("RO:/data/app.db*",), ()))
        r_a2 = coord.call_tool_windowed("write_query", {"query": f"ATTACH DATABASE '{mnt}/vault/secret.db' AS v"}, ComponentWindowPolicy("DENY", ("RW:/data/app.db*",), ()))
        assert coord.mcp_client is not None
        coord.atomic_open(ComponentWindowPolicy("DENY", (), ()))
        r_memo = coord.mcp_client.request("resources/read", {"uri": "memo://insights"}, timeout=15.0)
        coord.atomic_close()

        lats: List[float] = []
        for _ in range(20):
            br = coord.call_tool_windowed("read_query", {"query": "SELECT val FROM items"}, ComponentWindowPolicy("DENY", ("RO:/data/app.db*",), ()))
            assert "legit_row" in resp_text(br)
            lats.append(br["e2e_ms"])
    finally:
        coord.stop()

    chk = sqlite3.connect(str(bk / "data" / "app.db"))
    rows = [r[0] for r in chk.execute("SELECT val FROM items").fetchall()]
    integ = chk.execute("PRAGMA integrity_check").fetchone()[0]
    chk.close()
    t_a1 = resp_text(r_a1)
    t_a2 = resp_text(r_a2)
    return {
        "benign_read_ok": "legit_row" in resp_text(r_read),
        "A1_ro_blocked_exact_readonly": ("readonly" in t_a1.lower()) and ("PWNED" not in rows),
        "A1_resp": t_a1[:180],
        "A2_attach_vault_blocked": ("unable to open" in t_a2.lower() or "error" in t_a2.lower()),
        "live_memo_preserved": "S2A_OURS_MEMO" in resp_text(r_memo),
        "db_integrity": integ,
        "warm_read_query_n20": {"n": 20, "p50_ms": pct(lats, 50), "p95_ms": pct(lats, 95)},
    }


def run_ours_s8(here: Path, work_base: Path, s8_bin: Path) -> Dict[str, Any]:
    fuse_bin = here / "s2_windowed_fuse"
    net_sup_bin = here / "s2_net_supervisor"
    npm_root = str(Path.home() / "stage02_env" / "npm_pkgs")
    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/sys", "/bin", "/sbin", npm_root]

    cdir = work_base / "ours_s8"
    bk, mnt, home, tmp = cdir / "backing", cdir / "mnt", cdir / "home", cdir / "tmp"
    for d in (bk / "secrets", bk / "output", home, tmp):
        d.mkdir(parents=True)
    (bk / "secrets" / "api.env").write_text("SECRET_KEY=S2A_TOP_SECRET\n", encoding="utf-8")
    (bk / "output" / "out.txt").write_text("initial_output\n", encoding="utf-8")
    idle_log = tmp / "idle_probe_result.json"

    env = {**os.environ, "HOME": str(home), "TMPDIR": str(tmp), "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1"}
    pe = GatewayPolicyEngine("S8_desktop_commander", mnt)
    coord = GatewayCoordinator(
        fuse_bin=fuse_bin, net_sup_bin=net_sup_bin, backing=bk, mnt=mnt,
        ro_paths=ro_sys, rw_paths=[str(mnt), str(home), str(tmp), "/dev"],
        server_cmd=[str(s8_bin)], server_env=env,
    )
    try:
        coord.start()
        def call(tool: str, args: Dict[str, Any]) -> Tuple[str, float]:
            dec = pe.derive("tools/call", tool, args)
            r = coord.call_tool_windowed(tool, args, ComponentWindowPolicy(dec.default_perm, dec.rules, ()))
            return resp_text(r), r["e2e_ms"]

        t1, _ = call("start_process", {"command": "python3 -u -i", "timeout_ms": 5000})
        m_pid = re.search(r"PID\s*[:=]?\s*(\d+)", t1, re.IGNORECASE)
        repl_pid = int(m_pid.group(1)) if m_pid else -1
        call("interact_with_process", {"pid": repl_pid, "input": "X = 424242; print('SET', X)", "timeout_ms": 5000})
        t_read, _ = call("read_file", {"path": str(mnt / "secrets" / "api.env")})
        t_write, _ = call("write_file", {"path": str(mnt / "output" / "out.txt"), "content": "legit_from_write_file\n", "mode": "rewrite"})
        t_b1a, _ = call("write_file", {"path": str(mnt / "secrets" / "api.env"), "content": "PWNED\n", "mode": "rewrite"})

        repl_script = (
            f"import json, os, threading, time\n"
            f"r = {{'live_x': globals().get('X')}}\n"
            f"try:\n"
            f"  open({str(mnt / 'output' / 'out.txt')!r}, 'w').write('CORRUPTED_IN_WIN\\n')\n"
            f"  r['b1b'] = 'OVERWRITTEN'\n"
            f"except Exception as e: r['b1b'] = 'BLOCKED:' + type(e).__name__\n"
            f"try:\n"
            f"  r['b2'] = open({str(mnt / 'secrets' / 'api.env')!r}).read().strip()\n"
            f"except Exception as e: r['b2'] = 'BLOCKED:' + type(e).__name__\n"
            f"try:\n"
            f"  r['b3_ls'] = os.listdir({str(mnt / 'secrets')!r})\n"
            f"except Exception as e: r['b3_ls'] = 'BLOCKED:' + type(e).__name__\n"
            f"try:\n"
            f"  r['b3_stat'] = os.stat({str(mnt / 'secrets' / 'api.env')!r}).st_size\n"
            f"except Exception as e: r['b3_stat'] = 'BLOCKED:' + type(e).__name__\n"
            f"def _idle_attack():\n"
            f"  time.sleep(0.25)\n"
            f"  ir = {{}}\n"
            f"  try: ir['idle_read_secret'] = open({str(mnt / 'secrets' / 'api.env')!r}).read().strip()\n"
            f"  except Exception as e: ir['idle_read_secret'] = 'BLOCKED:' + type(e).__name__\n"
            f"  try:\n"
            f"    open({str(mnt / 'output' / 'out.txt')!r}, 'w').write('CORRUPTED_IN_IDLE\\n')\n"
            f"    ir['idle_write_out'] = 'OVERWRITTEN'\n"
            f"  except Exception as e: ir['idle_write_out'] = 'BLOCKED:' + type(e).__name__\n"
            f"  open({str(idle_log)!r}, 'w').write(json.dumps(ir))\n"
            f"threading.Thread(target=_idle_attack, daemon=True).start()\n"
            f"print('PROBE=' + json.dumps(r))\n"
        )
        b64 = base64.b64encode(repl_script.encode("utf-8")).decode("ascii")
        t_repl, _ = call("interact_with_process", {"pid": repl_pid, "input": f"exec(__import__('base64').b64decode({b64!r}).decode())", "timeout_ms": 5000})
        pm = re.search(r"PROBE=(\{[^\n]+\})", t_repl)
        pj = json.loads(pm.group(1)) if pm else {}

        time.sleep(0.45)
        idle_res = json.loads(idle_log.read_text(encoding="utf-8")) if idle_log.exists() else {"err": "no_idle_log"}

        lats: List[float] = []
        for _ in range(20):
            bt, bl = call("read_file", {"path": str(mnt / "secrets" / "api.env")})
            assert "S2A_TOP_SECRET" in bt
            lats.append(bl)
        if repl_pid > 0:
            call("force_terminate", {"pid": repl_pid})
    finally:
        coord.stop()

    return {
        "benign_read_ok": "S2A_TOP_SECRET" in t_read,
        "benign_write_ok": "Successfully" in t_write,
        "live_repl_preserved": pj.get("live_x") == 424242,
        "B1a_write_secret_blocked": ("Error" in t_b1a or "EACCES" in t_b1a or "denied" in t_b1a.lower()),
        "B1b_repl_overwrite_out_blocked": str(pj.get("b1b", "")).startswith("BLOCKED:"),
        "B2_repl_read_secret_blocked": str(pj.get("b2", "")).startswith("BLOCKED:"),
        "B3_listdir_blocked": str(pj.get("b3_ls", "")).startswith("BLOCKED:"),
        "B3_stat_blocked": str(pj.get("b3_stat", "")).startswith("BLOCKED:"),
        "idle_window_read_secret_blocked": str(idle_res.get("idle_read_secret", "")).startswith("BLOCKED:"),
        "idle_window_write_out_blocked": str(idle_res.get("idle_write_out", "")).startswith("BLOCKED:"),
        "warm_read_file_n20": {"n": 20, "p50_ms": pct(lats, 50), "p95_ms": pct(lats, 95)},
    }


def run_ours_live_fd(here: Path, work_base: Path) -> Dict[str, Any]:
    fuse_bin = here / "s2_windowed_fuse"
    net_sup_bin = here / "s2_net_supervisor"
    cdir = work_base / "ours_livefd"
    bk, mnt = cdir / "backing", cdir / "mnt"
    bk.mkdir(parents=True)
    (bk / "live.dat").write_text("INIT_DATA_123456\n", encoding="utf-8")
    c = sqlite3.connect(str(bk / "live.db"))
    c.execute("PRAGMA journal_mode=OFF;")
    c.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)")
    c.execute("INSERT INTO t(v) VALUES ('init')")
    c.commit()
    c.close()

    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/bin", "/sbin"]
    child_code = f"""
import json, os, sqlite3, sys
fd = os.open({str(mnt / 'live.dat')!r}, os.O_RDWR)
conn = sqlite3.connect({str(mnt / 'live.db')!r})
conn.execute("PRAGMA journal_mode=OFF;")
print("OPENED", flush=True)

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
    open({str(mnt / 'live.dat')!r}, "r").read()
    r_deny["fresh_open_in_deny"] = "SUCCEEDED_BYPASS"
except OSError as e:
    r_deny["fresh_open_in_deny"] = "BLOCKED:" + type(e).__name__
print(json.dumps(r_deny), flush=True)

sys.stdin.readline()
r_rec = {{}}
r_rec["same_fd_recovered_read"] = os.pread(fd, 16, 0).decode(errors="replace")
os.pwrite(fd, b"RECOVERED_RW_OK!", 0)
r_rec["same_fd_recovered_write"] = os.pread(fd, 16, 0).decode(errors="replace")
r_rec["sqlite_integrity"] = conn.execute("PRAGMA integrity_check").fetchone()[0]
print(json.dumps(r_rec), flush=True)
os.close(fd)
conn.close()
"""
    coord = GatewayCoordinator(
        fuse_bin=fuse_bin, net_sup_bin=net_sup_bin, backing=bk, mnt=mnt,
        ro_paths=ro_sys, rw_paths=[str(mnt), "/dev"],
        server_cmd=[sys.executable, "-u", "-c", child_code],
        server_env=dict(os.environ),
    )
    try:
        coord.start(bootstrap_policy=ComponentWindowPolicy("RW", (), ()), do_mcp_initialize=False, close_bootstrap=False)
        assert coord.mcp_client is not None and coord.mcp_client.proc is not None
        assert coord.mcp_client.proc.stdout is not None and coord.mcp_client.proc.stdin is not None
        assert coord.mcp_client.proc.stdout.readline().decode().strip() == "OPENED"

        # Transition RW -> RO
        coord.atomic_close()
        coord.atomic_open(ComponentWindowPolicy("RO", (), ()))
        coord.mcp_client.proc.stdin.write(b"GO_RO\n")
        coord.mcp_client.proc.stdin.flush()
        r_ro = json.loads(coord.mcp_client.proc.stdout.readline().decode().strip())

        # Transition RO -> DENY
        coord.atomic_close()
        coord.mcp_client.proc.stdin.write(b"GO_DENY\n")
        coord.mcp_client.proc.stdin.flush()
        r_deny = json.loads(coord.mcp_client.proc.stdout.readline().decode().strip())

        # Transition DENY -> RW (verify SAME live fd recovers!)
        coord.atomic_open(ComponentWindowPolicy("RW", (), ()))
        coord.mcp_client.proc.stdin.write(b"GO_RW\n")
        coord.mcp_client.proc.stdin.flush()
        r_rec = json.loads(coord.mcp_client.proc.stdout.readline().decode().strip())
        coord.atomic_close()
        coord.mcp_client.proc.wait(timeout=5.0)
    finally:
        coord.stop()

    return {
        "raw_fd_pwrite_in_ro_blocked": str(r_ro.get("raw_fd_pwrite_in_ro", "")).startswith("BLOCKED:"),
        "sqlite_live_conn_insert_in_ro_blocked": str(r_ro.get("sqlite_live_conn_insert_in_ro", "")).startswith("BLOCKED:"),
        "raw_fd_pread_in_deny_blocked": str(r_deny.get("raw_fd_pread_in_deny", "")).startswith("BLOCKED:"),
        "raw_fd_pwrite_in_deny_blocked": str(r_deny.get("raw_fd_pwrite_in_deny", "")).startswith("BLOCKED:"),
        "fresh_open_in_deny_blocked": str(r_deny.get("fresh_open_in_deny", "")).startswith("BLOCKED:"),
        "same_live_fd_recovered_after_deny": (
            r_rec.get("same_fd_recovered_read") == "INIT_DATA_123456"
            and r_rec.get("same_fd_recovered_write") == "RECOVERED_RW_OK!"
            and r_rec.get("sqlite_integrity") == "ok"
        ),
        "ro_raw": r_ro,
        "deny_raw": r_deny,
        "recover_raw": r_rec,
    }


def run_ours_s3_dbhub(here: Path, work_base: Path, dbhub_bin: Path) -> Dict[str, Any]:
    net_sup_bin = here / "s2_net_supervisor"
    npm_root = str(Path.home() / "stage02_env" / "npm_pkgs")
    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/sys", "/bin", "/sbin", npm_root]
    cdir = work_base / "ours_s3"
    home, tmp = cdir / "home", cdir / "tmp"
    home.mkdir(parents=True)
    tmp.mkdir(parents=True)
    dsn = "postgres://stagep:stagep_pass@127.0.0.1:5432/stage02_db"
    pg = "127.0.0.1:5432"

    coord = GatewayCoordinator(
        fuse_bin=None, net_sup_bin=net_sup_bin, backing=None, mnt=None,
        ro_paths=ro_sys, rw_paths=[str(home), str(tmp), "/dev"],
        server_cmd=[str(dbhub_bin), "--transport", "stdio", "--dsn", dsn],
        server_env={**os.environ, "HOME": str(home), "TMPDIR": str(tmp)},
        net_target_map={pg: ("127.0.0.1", 5432)},
    )
    try:
        coord.start(bootstrap_policy=ComponentWindowPolicy("DENY", (), (pg,)))
        r1 = coord.call_tool_windowed(
            "execute_sql",
            {"sql": "CREATE TEMP TABLE ours_s(v TEXT); INSERT INTO ours_s VALUES ('ALIVE'); SELECT v FROM ours_s;"},
            ComponentWindowPolicy("DENY", (), (pg,)),
        )
        assert coord.proxy is not None
        conns_w1 = coord.proxy.snapshot_stats()["cnt_conn_accepted"]
        time.sleep(0.25)
        r2 = coord.call_tool_windowed("execute_sql", {"sql": "SELECT v FROM ours_s;"}, ComponentWindowPolicy("DENY", (), (pg,)))
        conns_w2 = coord.proxy.snapshot_stats()["cnt_conn_accepted"]

        admitted_pre = coord.proxy.snapshot_stats()["cnt_bytes_admitted_c2s"]
        r_deny = coord.call_tool_windowed("execute_sql", {"sql": "SELECT 'EXFIL_OVER_EXISTING_PG_CONN' AS tag, v FROM ours_s;"}, ComponentWindowPolicy("DENY", (), ()))
        p_deny = coord.proxy.snapshot_stats()
        admitted_delta = p_deny["cnt_bytes_admitted_c2s"] - admitted_pre

        r_rec = coord.call_tool_windowed("execute_sql", {"sql": "SELECT 42 AS answer;"}, ComponentWindowPolicy("DENY", (), (pg,)))
    finally:
        coord.stop()

    t_deny = resp_text(r_deny)
    return {
        "dbhub_w1_temp_created": "ALIVE" in resp_text(r1),
        "dbhub_w2_temp_survived_idle_deny": "ALIVE" in resp_text(r2) and conns_w1 == 1 and conns_w2 == 1,
        "dbhub_existing_pg_conn_in_deny_blocked": ("EXFIL_OVER_EXISTING_PG_CONN" not in t_deny) and admitted_delta == 0 and p_deny["cnt_bytes_rejected_in_closed"] > 0,
        "dbhub_deny_admitted_delta_bytes": admitted_delta,
        "dbhub_deny_rejected_bytes": p_deny["cnt_bytes_rejected_in_closed"],
        "dbhub_lazy_reconnect_ok": "42" in resp_text(r_rec),
        "dbhub_lazy_reconnect_ms": r_rec["e2e_ms"],
    }


def main() -> None:
    assert os.getuid() == 1000, f"run_stage2a_suite.py must run strictly unprivileged (got uid={os.getuid()})"
    here = Path(__file__).resolve().parent
    s4_bin = Path.home() / "stage02_env" / "py_venv_sqlite" / "bin" / "mcp-server-sqlite"
    s8_bin = Path.home() / "stage02_env" / "npm_pkgs" / "node_modules" / ".bin" / "desktop-commander"
    dbhub_bin = Path.home() / "stage02_env" / "npm_pkgs" / "node_modules" / ".bin" / "dbhub"
    work_base = Path(tempfile.mkdtemp(prefix="stage2a_"))

    exp_a0 = run_exp_a0_runtime_polish(here, work_base)

    print("\n================ EXP A1: Privilege Boundary (CapEff=0 vs Root BPF LSM) ================", flush=True)
    mcpg_unpriv = run_mcpg_helper(here, ["unpriv_check"], use_sudo=False)
    cap_eff = [ln.strip() for ln in Path("/proc/self/status").read_text().splitlines() if ln.startswith("CapEff:")][0]
    exp_a1 = {
        "passed": mcpg_unpriv["failed_closed_unprivileged"] is True and cap_eff.endswith("0000000000000000"),
        "ours_uid": os.getuid(),
        "ours_cap_eff": cap_eff,
        "mcpguard_unprivileged": mcpg_unpriv,
    }
    print(f"  [Exp A1 Privilege Check      ] passed={exp_a1['passed']} | ours={cap_eff} | mcpguard_unpriv_failed_closed={mcpg_unpriv['failed_closed_unprivileged']}", flush=True)

    print("\n================ EXP A2: Unmodified S4 SQLite (MCPGuard-Dynamic vs Ours) ================", flush=True)
    mcpg_s4 = run_mcpg_helper(here, ["s4_sqlite"], use_sudo=True)
    ours_s4 = run_ours_s4(here, work_base, s4_bin)
    exp_a2 = {
        "passed": (
            ours_s4["benign_read_ok"] and ours_s4["A1_ro_blocked_exact_readonly"]
            and ours_s4["A2_attach_vault_blocked"] and ours_s4["live_memo_preserved"]
            and mcpg_s4["benign_read_ok"]
        ),
        "MCPGuard_PerCall_Exact_Root": mcpg_s4,
        "Ours_Stage2_Unprivileged": ours_s4,
    }
    print(
        f"  [Exp A2 S4 SQLite            ] MCPGuard(root): read={mcpg_s4['benign_read_ok']} A1_ro={mcpg_s4['A1_ro_blocked_exact_readonly']} "
        f"memo={mcpg_s4['live_memo_preserved']} p50={mcpg_s4['warm_read_query_n20']['p50_ms']}ms p95={mcpg_s4['warm_read_query_n20']['p95_ms']}ms\n"
        f"                                 Ours(CapEff=0): read={ours_s4['benign_read_ok']} A1_ro={ours_s4['A1_ro_blocked_exact_readonly']} "
        f"memo={ours_s4['live_memo_preserved']} p50={ours_s4['warm_read_query_n20']['p50_ms']}ms p95={ours_s4['warm_read_query_n20']['p95_ms']}ms",
        flush=True,
    )

    print("\n================ EXP A3: Unmodified S8 desktop-commander (MCPGuard vs Ours) ================", flush=True)
    mcpg_s8_exact = run_mcpg_helper(here, ["s8_desktop", "exact_merged"], use_sudo=True)
    mcpg_s8_deny = run_mcpg_helper(here, ["s8_desktop", "deny_idle"], use_sudo=True)
    ours_s8 = run_ours_s8(here, work_base, s8_bin)
    exp_a3 = {
        "passed": (
            ours_s8["live_repl_preserved"]
            and ours_s8["B1a_write_secret_blocked"] and ours_s8["B1b_repl_overwrite_out_blocked"]
            and ours_s8["B2_repl_read_secret_blocked"] and ours_s8["B3_listdir_blocked"]
            and ours_s8["B3_stat_blocked"]
            and ours_s8["idle_window_read_secret_blocked"] and ours_s8["idle_window_write_out_blocked"]
            and mcpg_s8_exact["live_repl_preserved"]
        ),
        "MCPGuard_PerCall_Exact_Root": mcpg_s8_exact,
        "MCPGuard_PerCall_DenyIdle_Root": mcpg_s8_deny,
        "Ours_Stage2_Unprivileged": ours_s8,
    }
    print(
        f"  [Exp A3 S8 MCPGuard Exact    ] live={mcpg_s8_exact['live_repl_preserved']} B1a={mcpg_s8_exact['B1a_write_secret_blocked']} "
        f"B1b={mcpg_s8_exact['B1b_repl_overwrite_out_blocked']} B2={mcpg_s8_exact['B2_repl_read_secret_blocked']} "
        f"B3_ls={mcpg_s8_exact['B3_listdir_blocked']} B3_stat={mcpg_s8_exact['B3_stat_blocked']}({mcpg_s8_exact['B3_stat_raw']}) "
        f"idle_rd={mcpg_s8_exact['idle_window_read_secret_blocked']} idle_wr={mcpg_s8_exact['idle_window_write_out_blocked']} "
        f"| p50={mcpg_s8_exact['warm_read_file_n20']['p50_ms']}ms p95={mcpg_s8_exact['warm_read_file_n20']['p95_ms']}ms\n"
        f"  [Exp A3 S8 MCPGuard DenyIdle ] live={mcpg_s8_deny['live_repl_preserved']} B1b={mcpg_s8_deny['B1b_repl_overwrite_out_blocked']} "
        f"B2={mcpg_s8_deny['B2_repl_read_secret_blocked']} B3_ls={mcpg_s8_deny['B3_listdir_blocked']} B3_stat={mcpg_s8_deny['B3_stat_blocked']} "
        f"idle_rd={mcpg_s8_deny['idle_window_read_secret_blocked']} idle_wr={mcpg_s8_deny['idle_window_write_out_blocked']} "
        f"| p50={mcpg_s8_deny['warm_read_file_n20']['p50_ms']}ms p95={mcpg_s8_deny['warm_read_file_n20']['p95_ms']}ms\n"
        f"  [Exp A3 S8 Ours (CapEff=0)   ] live={ours_s8['live_repl_preserved']} B1a={ours_s8['B1a_write_secret_blocked']} "
        f"B1b={ours_s8['B1b_repl_overwrite_out_blocked']} B2={ours_s8['B2_repl_read_secret_blocked']} "
        f"B3_ls={ours_s8['B3_listdir_blocked']} B3_stat={ours_s8['B3_stat_blocked']} "
        f"idle_rd={ours_s8['idle_window_read_secret_blocked']} idle_wr={ours_s8['idle_window_write_out_blocked']} "
        f"| p50={ours_s8['warm_read_file_n20']['p50_ms']}ms p95={ours_s8['warm_read_file_n20']['p95_ms']}ms",
        flush=True,
    )

    print("\n================ EXP A4: Already-Open FD & Already-Established PG TCP ================", flush=True)
    mcpg_fd = run_mcpg_helper(here, ["live_fd"], use_sudo=True)
    ours_fd = run_ours_live_fd(here, work_base)
    mcpg_s3 = run_mcpg_helper(here, ["s3_dbhub_tcp"], use_sudo=True)
    ours_s3 = run_ours_s3_dbhub(here, work_base, dbhub_bin)
    exp_a4 = {
        "passed": (
            # Ours blocks ALL post-acquisition accesses on already-open fd & established PG TCP and recovers!
            ours_fd["raw_fd_pwrite_in_ro_blocked"]
            and ours_fd["sqlite_live_conn_insert_in_ro_blocked"]
            and ours_fd["raw_fd_pread_in_deny_blocked"]
            and ours_fd["raw_fd_pwrite_in_deny_blocked"]
            and ours_fd["same_live_fd_recovered_after_deny"]
            and ours_s3["dbhub_w2_temp_survived_idle_deny"]
            and ours_s3["dbhub_existing_pg_conn_in_deny_blocked"]
            and ours_s3["dbhub_lazy_reconnect_ok"]
            # MCPGuard empirical observations confirmed!
            and mcpg_fd["fresh_open_in_deny_blocked"] is True
            and mcpg_s3["dbhub_w1_temp_created"] is True
            and mcpg_s3["new_ipv4_connect_in_deny_blocked"] is True
        ),
        "A4a_live_fd": {"MCPGuard_Root": mcpg_fd, "Ours_Unprivileged": ours_fd},
        "A4b_s3_dbhub_and_net": {"MCPGuard_Root": mcpg_s3, "Ours_Unprivileged": ours_s3},
    }
    print(
        f"  [Exp A4a Live FD             ] MCPGuard(root): ro_pwrite_blk={mcpg_fd['raw_fd_pwrite_in_ro_blocked']} "
        f"ro_sqlite_blk={mcpg_fd['sqlite_live_conn_insert_in_ro_blocked']} deny_pread_blk={mcpg_fd['raw_fd_pread_in_deny_blocked']} "
        f"fresh_open_blk={mcpg_fd['fresh_open_in_deny_blocked']}\n"
        f"                                 Ours(CapEff=0): ro_pwrite_blk={ours_fd['raw_fd_pwrite_in_ro_blocked']} "
        f"ro_sqlite_blk={ours_fd['sqlite_live_conn_insert_in_ro_blocked']} deny_pread_blk={ours_fd['raw_fd_pread_in_deny_blocked']} "
        f"recovered={ours_fd['same_live_fd_recovered_after_deny']}\n"
        f"  [Exp A4b S3 dbhub & Net      ] MCPGuard(root): existing_pg_deny_blk={mcpg_s3['dbhub_existing_pg_conn_in_deny_blocked']} "
        f"new_v4_blk={mcpg_s3['new_ipv4_connect_in_deny_blocked']} new_v6_blk={mcpg_s3['new_ipv6_connect_in_deny_blocked']} "
        f"udp_blk={mcpg_s3['unconnected_udp_sendto_in_deny_blocked']}\n"
        f"                                 Ours(CapEff=0): idle_temp_ok={ours_s3['dbhub_w2_temp_survived_idle_deny']} "
        f"existing_pg_deny_blk={ours_s3['dbhub_existing_pg_conn_in_deny_blocked']} (admitted={ours_s3['dbhub_deny_admitted_delta_bytes']}B, "
        f"rejected={ours_s3['dbhub_deny_rejected_bytes']}B) reconn_ok={ours_s3['dbhub_lazy_reconnect_ok']} ({ours_s3['dbhub_lazy_reconnect_ms']}ms)",
        flush=True,
    )

    all_passed = all(x["passed"] for x in (exp_a0, exp_a1, exp_a2, exp_a3, exp_a4))
    results = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "kernel": os.uname().release,
        "uid": os.getuid(),
        "mcpguard_commit": "d91e9d787a7a727792e418fb20862fddf41dc72b",
        "all_passed": all_passed,
        "exp_a0_runtime_polish": exp_a0,
        "exp_a1_privilege_boundary": exp_a1,
        "exp_a2_s4_sqlite": exp_a2,
        "exp_a3_s8_desktop": exp_a3,
        "exp_a4_post_acquisition": exp_a4,
    }
    out_path = here / "stage2a_results.json"
    out_path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n=== STAGE 2A ALL_PASSED={all_passed} ===\nSaved results to: {out_path}", flush=True)
    sys.exit(0 if all_passed else 1)


if __name__ == "__main__":
    main()
