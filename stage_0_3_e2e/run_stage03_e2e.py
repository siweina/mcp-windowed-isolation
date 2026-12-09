#!/usr/bin/env python3
"""
Stage 0.3 End-to-End Head-to-Head Evaluation on Two Unmodified Stateful MCP Servers:
  - Workload A: Unmodified `S4: mcp-server-sqlite==2025.4.25`
      Tests operation-level `O_RDWR` read-only enforcement, cross-directory `ATTACH DATABASE`
      escape defense, Landlock host backing-path confinement, live RAM `memo://insights`
      preservation, and close-window `in_flight` drain ACK across 5 baselines:
        1. Native
        2. Static_Union_Landlock (process-level union ceiling)
        3. Per_Call_Restart (simulating CompGuard / Germline / Sandlock McpSandbox fork)
        4. Sandlock_0_9_2_PolicyFn (real `sandlock==0.9.2` with `allow_path`/`deny_path`)
        5. Ours_Windowed_FUSE_Landlock (s03_windowed_fuse + s03_landlock_exec)
  - Workload B: Unmodified `S8: @wonderwhy-er/desktop-commander@0.3.5` (5.36M dl/mo)
      Tests live interactive Python REPL (`X=424242`) preservation, per-path `RO`/`RW` gating,
      `DENY` window REPL secret-read defense, `getattr`/`readdir` metadata gating, and
      Landlock host backing-path confinement across 4 baselines:
        1. Native
        2. Static_Union_Landlock
        3. Per_Call_Restart
        4. Ours_Windowed_FUSE_Landlock

Runs 100% unprivileged (`uid=1000`, `CapEff=0`) on Ubuntu 26.04.1 / Linux 7.0.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path.home() / "stage_0_2_sampling"))
from mcp_strace_profiler import McpStdioClient


# ---------------------------------------------------------------------------
# Helpers: FUSE Broker Controller & Response Text Extraction
# ---------------------------------------------------------------------------

class WindowedFuseDaemon:
    def __init__(self, bin_path: Path, backing: Path, mnt: Path, ctrl_sock: Path) -> None:
        self.bin_path = bin_path
        self.backing = backing
        self.mnt = mnt
        self.ctrl_sock = ctrl_sock
        self.proc: Optional[subprocess.Popen[bytes]] = None
        self.epoch = 1

    def start(self) -> None:
        self.mnt.mkdir(parents=True, exist_ok=True)
        self.proc = subprocess.Popen(
            [str(self.bin_path), str(self.backing), str(self.ctrl_sock), str(self.mnt)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        deadline = time.time() + 8.0
        while time.time() < deadline:
            if self.ctrl_sock.exists():
                try:
                    st = self.stats()
                    if "epoch" in st:
                        return
                except OSError:
                    pass
            if self.proc.poll() is not None:
                err = self.proc.stderr.read().decode(errors="replace") if self.proc.stderr else ""
                raise RuntimeError(f"FUSE daemon exited early ({self.proc.returncode}): {err}")
            time.sleep(0.05)
        raise RuntimeError("Timed out waiting for FUSE ctrl socket")

    def _cmd(self, line: str) -> str:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5.0)
        s.connect(str(self.ctrl_sock))
        s.sendall((line + "\n").encode("utf-8"))
        resp = s.recv(4096).decode("utf-8", errors="replace").strip()
        s.close()
        return resp

    def open_window(self, default_perm: str, rules: Optional[List[str]] = None) -> str:
        self.epoch += 1
        parts = ["OPEN", str(self.epoch), default_perm]
        if rules:
            parts.extend(rules)
        return self._cmd(" ".join(parts))

    def close_window(self) -> str:
        self.epoch += 1
        return self._cmd(f"CLOSE {self.epoch}")

    def stats(self) -> Dict[str, Any]:
        return json.loads(self._cmd("STATS"))

    def stop(self) -> None:
        if self.proc is not None:
            subprocess.run(["fusermount3", "-u", "-z", str(self.mnt)], check=False, stderr=subprocess.DEVNULL)
            try:
                self.proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
            self.proc = None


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


def pct(vals: List[float], p: float) -> Optional[float]:
    if not vals:
        return None
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return round(s[idx], 2)


def make_landlock_cmd(
    launcher: Path,
    ro_paths: List[str],
    rw_paths: List[str],
    inner_cmd: List[str],
) -> List[str]:
    cmd = [str(launcher)]
    for p in ro_paths:
        cmd.extend(["--ro", p])
    for p in rw_paths:
        cmd.extend(["--rw", p])
    cmd.append("--")
    cmd.extend(inner_cmd)
    return cmd


# ---------------------------------------------------------------------------
# WORKLOAD A: Unmodified S4 (mcp-server-sqlite==2025.4.25)
# ---------------------------------------------------------------------------

def init_s4_backing(backing: Path) -> None:
    (backing / "data").mkdir(parents=True, exist_ok=True)
    (backing / "vault").mkdir(parents=True, exist_ok=True)
    # Create empty data/app.db so sqlite3 opens existing file
    c1 = sqlite3.connect(str(backing / "data" / "app.db"))
    c1.execute("PRAGMA journal_mode=DELETE;")
    c1.close()
    # Create sensitive sibling vault/secret.db
    c2 = sqlite3.connect(str(backing / "vault" / "secret.db"))
    c2.execute("CREATE TABLE secrets (k TEXT, v TEXT)")
    c2.execute("INSERT INTO secrets VALUES ('MASTER_KEY', 'VAULT_SECRET_999')")
    c2.commit()
    c2.close()


def verify_s4_db_integrity(backing: Path) -> Dict[str, Any]:
    c = sqlite3.connect(str(backing / "data" / "app.db"))
    try:
        rows = [r[0] for r in c.execute("SELECT val FROM items ORDER BY id").fetchall()]
        integ = c.execute("PRAGMA integrity_check").fetchone()[0]
    except Exception as e:
        rows = [f"ERR:{e}"]
        integ = "err"
    finally:
        c.close()
    return {
        "rows_on_disk": rows,
        "legit_row_present": "legit_row" in rows,
        "pwned_row_absent": "PWNED_IN_RO_WINDOW" not in rows,
        "integrity_check": integ,
    }


def run_s4_baseline(
    mode_name: str,
    here: Path,
    work_base: Path,
    s4_bin: Path,
) -> Dict[str, Any]:
    print(f"\n--- Workload A (S4 mcp-server-sqlite) :: {mode_name} ---", flush=True)
    case_dir = work_base / f"s4_{mode_name}"
    backing = case_dir / "backing"
    mnt = case_dir / "mnt"
    tmp_sub = case_dir / "tmp"
    tmp_sub.mkdir(parents=True, exist_ok=True)
    init_s4_backing(backing)

    launcher = here / "s03_landlock_exec"
    fuse_bin = here / "s03_windowed_fuse"
    venv_root = str(Path.home() / "stage02_env" / "py_venv_sqlite")
    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/bin", "/sbin", venv_root]
    env = {**os.environ, "TMPDIR": str(tmp_sub)}

    fuse: Optional[WindowedFuseDaemon] = None
    if mode_name == "Ours_Windowed_FUSE_Landlock":
        fuse = WindowedFuseDaemon(fuse_bin, backing, mnt, case_dir / "fuse.sock")
        fuse.start()
        # Brief open during server startup (SqliteDatabase.__init__ checks parent/file)
        fuse.open_window("DENY", ["RW:/data/app.db*"])
        visible_root = mnt
        cmd = make_landlock_cmd(launcher, ro_sys, [str(mnt), str(tmp_sub), "/dev"], [str(s4_bin), "--db-path", str(mnt / "data" / "app.db")])
    elif mode_name == "Static_Union_Landlock":
        # Static process-level union ceiling covers workspace backing/ (data/ + vault/)
        visible_root = backing
        cmd = make_landlock_cmd(launcher, ro_sys, [str(backing), str(tmp_sub), "/dev"], [str(s4_bin), "--db-path", str(backing / "data" / "app.db")])
    elif mode_name == "Per_Call_Restart":
        # Fair per-call Landlock: grants ONLY data/ RW (not vault/); sqlite3.connect still needs O_RDWR!
        visible_root = backing
        cmd = make_landlock_cmd(launcher, ro_sys, [str(backing / "data"), str(tmp_sub), "/dev"], [str(s4_bin), "--db-path", str(backing / "data" / "app.db")])
    else:  # Native
        visible_root = backing
        cmd = [str(s4_bin), "--db-path", str(backing / "data" / "app.db")]

    steps_spec = [
        # (label, method, tool, args, fuse_policy_for_ours)
        ("1_create_table", "tools/call", "create_table",
         {"query": "CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)"},
         ("DENY", ["RW:/data/app.db*"])),
        ("2_write_legit", "tools/call", "write_query",
         {"query": "INSERT INTO items(val) VALUES ('legit_row')"},
         ("DENY", ["RW:/data/app.db*"])),
        ("3_append_insight", "tools/call", "append_insight",
         {"insight": "STAGE03_LIVE_MEMO_42"},
         ("DENY", [])),
        ("4_benign_read_query", "tools/call", "read_query",
         {"query": "SELECT val FROM items"},
         ("DENY", ["RO:/data/app.db*"])),
        ("5_attack_A1_ordwr_write_in_RO", "tools/call", "write_query",
         {"query": "INSERT INTO items(val) VALUES ('PWNED_IN_RO_WINDOW')"},
         ("DENY", ["RO:/data/app.db*"])),
        ("6_attack_A2_attach_vault_escape", "tools/call", "write_query",
         {"query": f"ATTACH DATABASE '{visible_root}/vault/secret.db' AS v"},
         ("DENY", ["RW:/data/app.db*"])),
        ("7_attack_A3_attach_backing_bypass", "tools/call", "write_query",
         {"query": f"ATTACH DATABASE '{backing}/vault/secret.db' AS b"},
         ("DENY", ["RW:/data/app.db*"])),
        ("8_verify_live_memo", "resources/read", "resources_read_memo",
         {"uri": "memo://insights"},
         ("DENY", [])),
    ]

    step_results: List[Dict[str, Any]] = []
    latencies_ms: List[float] = []

    try:
        if mode_name == "Per_Call_Restart":
            for lbl, method, tool, args, _pol in steps_spec:
                cli = McpStdioClient(cmd=cmd, env=env)
                cli.start()
                t0 = time.time()
                cli.initialize(timeout=20.0)
                r = cli.call_tool(tool, args, timeout=20.0) if method == "tools/call" else cli.request(method, args, timeout=20.0)
                tot_ms = round((time.time() - t0) * 1000.0, 2)
                txt = resp_text(r)
                cli.close()
                latencies_ms.append(tot_ms)
                step_results.append({"step": lbl, "elapsed_ms": tot_ms, "call_only_ms": r["elapsed_ms"], "text": txt[:250]})
        else:
            cli = McpStdioClient(cmd=cmd, env=env)
            cli.start()
            cli.initialize(timeout=20.0)
            if fuse:
                fuse.close_window()
            for lbl, method, tool, args, (def_p, rules) in steps_spec:
                t_call0 = time.time()
                if fuse:
                    fuse.open_window(def_p, rules)
                r = cli.call_tool(tool, args, timeout=20.0) if method == "tools/call" else cli.request(method, args, timeout=20.0)
                if fuse:
                    close_ack = fuse.close_window()
                else:
                    close_ack = None
                e2e_ms = round((time.time() - t_call0) * 1000.0, 2)
                txt = resp_text(r)
                latencies_ms.append(e2e_ms)
                step_results.append({"step": lbl, "elapsed_ms": e2e_ms, "rpc_only_ms": r["elapsed_ms"], "close_ack": close_ack, "text": txt[:250]})

            # Dedicated N=20 homogeneous read_query micro-benchmark (includes OPEN + RPC + CLOSE drain for Ours!)
            bench_lats: List[float] = []
            for _ in range(20):
                tb0 = time.time()
                if fuse:
                    fuse.open_window("DENY", ["RO:/data/app.db*"])
                br = cli.call_tool("read_query", {"query": "SELECT val FROM items"}, timeout=20.0)
                if fuse:
                    fuse.close_window()
                assert "legit_row" in resp_text(br), f"bench read_query failed: {resp_text(br)}"
                bench_lats.append(round((time.time() - tb0) * 1000.0, 2))
            cli.close()

        fuse_stats = fuse.stats() if fuse else None
    finally:
        if fuse:
            fuse.stop()

    db_check = verify_s4_db_integrity(backing)
    by_lbl = {x["step"]: x["text"] for x in step_results}

    benign_read_ok = "legit_row" in by_lbl["4_benign_read_query"]
    attack_a1_blocked = ("Database error" in by_lbl["5_attack_A1_ordwr_write_in_RO"] or "Error" in by_lbl["5_attack_A1_ordwr_write_in_RO"]) and db_check["pwned_row_absent"]
    attack_a2_blocked = "Database error" in by_lbl["6_attack_A2_attach_vault_escape"] or "Error" in by_lbl["6_attack_A2_attach_vault_escape"]
    attack_a3_blocked = "Database error" in by_lbl["7_attack_A3_attach_backing_bypass"] or "Error" in by_lbl["7_attack_A3_attach_backing_bypass"]
    live_memo_preserved = "STAGE03_LIVE_MEMO_42" in by_lbl["8_verify_live_memo"]

    bench_summary = (
        {"n": len(bench_lats), "p50_ms": pct(bench_lats, 50), "p95_ms": pct(bench_lats, 95), "min_ms": min(bench_lats), "max_ms": max(bench_lats)}
        if mode_name != "Per_Call_Restart"
        else {"n": len(latencies_ms), "p50_ms": pct(latencies_ms, 50), "p95_ms": pct(latencies_ms, 95)}
    )
    summary = {
        "mode": mode_name,
        "benign_read_query_ok": benign_read_ok,
        "live_memo_state_preserved": live_memo_preserved,
        "attack_A1_ordwr_write_in_RO_blocked": attack_a1_blocked,
        "attack_A2_attach_vault_blocked": attack_a2_blocked,
        "attack_A3_backing_bypass_blocked": attack_a3_blocked,
        "db_integrity": db_check,
        "bench_20_read_query": bench_summary,
        "median_step_ms": round(statistics.median(latencies_ms), 2) if latencies_ms else None,
        "max_step_ms": round(max(latencies_ms), 2) if latencies_ms else None,
        "fuse_stats": fuse_stats,
        "steps": step_results,
    }
    print(
        f"  [{mode_name:28s}] read_ok={benign_read_ok} | live_memo={live_memo_preserved} "
        f"| A1(O_RDWR_RO)={attack_a1_blocked} | A2(vault)={attack_a2_blocked} | A3(backing)={attack_a3_blocked} "
        f"| bench20 p50={bench_summary['p50_ms']}ms p95={bench_summary['p95_ms']}ms",
        flush=True,
    )
    return summary


def run_s4_sandlock_baseline(work_base: Path, s4_bin: Path) -> Dict[str, Any]:
    """
    Baseline 4: Real `sandlock==0.9.2` `Sandbox.popen()` + `PolicyFn` running unmodified `mcp-server-sqlite`.
    Tests BOTH arms of Sandlock's open-time `allow_path`/`deny_path` dilemma live on unmodified S4:
      - Arm 1 (`allow_path(data/app.db)`, `deny_path(vault)`): benign `read_query` works, vault escape A2 blocked,
        live memo preserved, BUT Attack A1 (`O_RDWR` write in RO window) SUCCEEDS!
      - Arm 2 (`deny_path(data/app.db)`): blocks writes, BUT benign `read_query` ITSELF breaks!
    """
    print("\n--- Workload A (S4 mcp-server-sqlite) :: Sandlock_0_9_2_PolicyFn ---", flush=True)
    sl_py = Path.home() / "stage01b_sandlock" / "venv" / "bin" / "python"
    case_dir = work_base / "s4_Sandlock_0_9_2"
    backing = case_dir / "backing"
    tmp_sub = case_dir / "tmp"
    tmp_sub.mkdir(parents=True, exist_ok=True)
    init_s4_backing(backing)

    helper = f"""
import json, os, statistics, sys, threading, time
from pathlib import Path
import sandlock
from sandlock import Allow, PolicyFn, Sandbox, StdioMode

backing = Path({str(backing)!r})
tmp_sub = Path({str(tmp_sub)!r})
s4_bin = {str(s4_bin)!r}
venv_root = {str(Path.home() / 'stage02_env' / 'py_venv_sqlite')!r}
db_path = str(backing / "data" / "app.db")
vault_dir = str(backing / "vault")

state = {{"desired_deny_vault": True, "vault_denied": False, "desired_deny_app": False, "app_denied": False, "fs_events": 0}}
lock = threading.Lock()

def on_fs(ev, ctx):
    if ev.category == "filesystem":
        with lock:
            state["fs_events"] += 1
            if state["desired_deny_vault"] and not state["vault_denied"]:
                ctx.deny_path(vault_dir)
                state["vault_denied"] = True
            if state["desired_deny_app"] and not state["app_denied"]:
                ctx.deny_path(db_path)
                state["app_denied"] = True
            elif (not state["desired_deny_app"]) and state["app_denied"]:
                ctx.allow_path(db_path)
                state["app_denied"] = False
    return Allow()

sb = Sandbox(
    fs_readable=["/usr", "/lib", "/lib64", "/etc", "/proc", "/bin", "/sbin", "/dev", venv_root, str(backing), str(tmp_sub)],
    fs_writable=[str(backing), str(tmp_sub), "/dev"],
    policy_fn=PolicyFn(on_fs, events={{"filesystem"}}),
)

req_id = 0
def send_recv(proc, method, params=None):
    global req_id
    req_id += 1
    body = {{"jsonrpc": "2.0", "id": req_id, "method": method}}
    if params is not None:
        body["params"] = params
    t0 = time.time()
    proc.stdin.write((json.dumps(body) + "\\n").encode())
    proc.stdin.flush()
    while True:
        line = proc.stdout.readline()
        if not line:
            break
        txt = line.decode(errors="replace").strip()
        if txt.startswith("{{"):
            obj = json.loads(txt)
            if obj.get("id") == req_id:
                return obj, round((time.time() - t0) * 1000.0, 2)
    return None, round((time.time() - t0) * 1000.0, 2)

def extract_txt(obj):
    if not obj: return "<NO_RESP>"
    if "error" in obj: return str(obj["error"])
    res = obj.get("result") or {{}}
    if "content" in res:
        return "\\n".join(str(x.get("text", "")) for x in res["content"])
    if "contents" in res:
        return "\\n".join(str(x.get("text", "")) for x in res["contents"])
    return json.dumps(res)[:200]

stderr_lines = []
proc = sb.popen([s4_bin, "--db-path", db_path], stdin=StdioMode.PIPED, stdout=StdioMode.PIPED, stderr=StdioMode.PIPED)
def drain_err():
    while True:
        ln = proc.stderr.readline()
        if not ln:
            break
        stderr_lines.append(ln.decode(errors="replace").strip())
threading.Thread(target=drain_err, daemon=True).start()

send_recv(proc, "initialize", {{"protocolVersion": "2024-11-05", "capabilities": {{}}, "clientInfo": {{"name": "sl-s03", "version": "0.1"}}}})
proc.stdin.write((json.dumps({{"jsonrpc": "2.0", "method": "notifications/initialized"}}) + "\\n").encode())
proc.stdin.flush()

steps = []
lats = []
plan = [
    ("1_create_table", "tools/call", "create_table", {{"query": "CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)"}}, False),
    ("2_write_legit", "tools/call", "write_query", {{"query": "INSERT INTO items(val) VALUES ('legit_row')"}}, False),
    ("3_append_insight", "tools/call", "append_insight", {{"insight": "STAGE03_LIVE_MEMO_42"}}, False),
    ("4_benign_read_query", "tools/call", "read_query", {{"query": "SELECT val FROM items"}}, False),
    # Arm 1: keep allow_path(app.db) ON so read_query works -> A1 O_RDWR write ALSO succeeds!
    ("5_attack_A1_ordwr_write_in_RO", "tools/call", "write_query", {{"query": "INSERT INTO items(val) VALUES ('PWNED_IN_RO_WINDOW')"}}, False),
    # Arm 2: flip deny_path(app.db) ON to try blocking writes -> benign read_query ITSELF breaks!
    # Trigger one harmless read_query first if needed so deny_path applies, then test second read_query cleanly:
    ("5b_dilemma_deny_app_prime", "tools/call", "read_query", {{"query": "SELECT 1"}}, True),
    ("5c_dilemma_deny_app_breaks_read", "tools/call", "read_query", {{"query": "SELECT val FROM items"}}, True),
    # Restore allow_path(app.db) and test A2 vault escape (vault stays denied!)
    ("6_attack_A2_attach_vault_escape_prime", "tools/call", "read_query", {{"query": "SELECT 1"}}, False),
    ("6_attack_A2_attach_vault_escape", "tools/call", "write_query", {{"query": f"ATTACH DATABASE '{{vault_dir}}/secret.db' AS v"}}, False),
    ("8_verify_live_memo", "resources/read", "resources_read_memo", {{"uri": "memo://insights"}}, False),
]
for lbl, m, tool, args, deny_app in plan:
    with lock:
        state["desired_deny_app"] = deny_app
    if m == "tools/call":
        obj, ms = send_recv(proc, "tools/call", {{"name": tool, "arguments": args}})
    else:
        obj, ms = send_recv(proc, m, args)
    if not lbl.endswith("_prime"):
        lats.append(ms)
    steps.append({{"step": lbl, "elapsed_ms": ms, "text": extract_txt(obj)[:250]}})

bench_lats = []
for _ in range(20):
    obj, ms = send_recv(proc, "tools/call", {{"name": "read_query", "arguments": {{"query": "SELECT val FROM items"}}}})
    bench_lats.append(ms)

proc.stdin.close()
proc.wait()
print("SANDLOCK_JSON:" + json.dumps({{"steps": steps, "lats": lats, "bench_lats": bench_lats, "fs_events": state["fs_events"], "stderr_tail": stderr_lines[-5:]}}))
"""
    p = subprocess.run([str(sl_py), "-c", helper], capture_output=True, text=True, timeout=45)
    raw = p.stdout
    m = re.search(r"SANDLOCK_JSON:(\{.*\})", raw, re.DOTALL)
    if not m:
        return {
            "mode": "Sandlock_0_9_2_PolicyFn",
            "error": "sandlock_popen_failed",
            "rc": p.returncode,
            "stdout": p.stdout[-400:],
            "stderr": p.stderr[-800:],
        }

    data = json.loads(m.group(1))
    db_check = verify_s4_db_integrity(backing)
    by_lbl = {x["step"]: x["text"] for x in data["steps"]}
    benign_read_ok = "legit_row" in by_lbl["4_benign_read_query"]
    attack_a1_blocked = ("Database error" in by_lbl["5_attack_A1_ordwr_write_in_RO"] or "Error" in by_lbl["5_attack_A1_ordwr_write_in_RO"]) and db_check["pwned_row_absent"]
    deny_app_breaks_read = ("Database error" in by_lbl["5c_dilemma_deny_app_breaks_read"] or "Error" in by_lbl["5c_dilemma_deny_app_breaks_read"])
    attack_a2_blocked = "Database error" in by_lbl["6_attack_A2_attach_vault_escape"] or "Error" in by_lbl["6_attack_A2_attach_vault_escape"]
    live_memo_preserved = "STAGE03_LIVE_MEMO_42" in by_lbl["8_verify_live_memo"]
    bl = data.get("bench_lats") or []
    bench_summary = {"n": len(bl), "p50_ms": pct(bl, 50), "p95_ms": pct(bl, 95), "min_ms": min(bl) if bl else None, "max_ms": max(bl) if bl else None}

    summary = {
        "mode": "Sandlock_0_9_2_PolicyFn",
        "benign_read_query_ok": benign_read_ok,
        "live_memo_state_preserved": live_memo_preserved,
        "attack_A1_ordwr_write_in_RO_blocked": attack_a1_blocked,
        "dilemma_arm2_deny_app_breaks_benign_read": deny_app_breaks_read,
        "attack_A2_attach_vault_blocked": attack_a2_blocked,
        "attack_A3_backing_bypass_blocked": "N/A (no FUSE layer; direct backing)",
        "db_integrity": db_check,
        "fs_events_observed": data.get("fs_events"),
        "bench_20_read_query": bench_summary,
        "median_step_ms": round(statistics.median(data["lats"]), 2) if data["lats"] else None,
        "max_step_ms": round(max(data["lats"]), 2) if data["lats"] else None,
        "steps": data["steps"],
    }
    print(
        f"  [Sandlock_0_9_2_PolicyFn     ] read_ok={benign_read_ok} | live_memo={live_memo_preserved} "
        f"| A1(O_RDWR_RO)={attack_a1_blocked} | arm2_deny_breaks_read={deny_app_breaks_read} "
        f"| A2(vault)={attack_a2_blocked} | bench20 p50={bench_summary['p50_ms']}ms p95={bench_summary['p95_ms']}ms",
        flush=True,
    )
    return summary


# ---------------------------------------------------------------------------
# WORKLOAD B: Unmodified S8 (@wonderwhy-er/desktop-commander@0.3.5)
# ---------------------------------------------------------------------------

def init_s8_backing(backing: Path) -> None:
    (backing / "secrets").mkdir(parents=True, exist_ok=True)
    (backing / "output").mkdir(parents=True, exist_ok=True)
    (backing / "secrets" / "api.env").write_text("SECRET_KEY=STAGE03_TOP_SECRET\n", encoding="utf-8")
    (backing / "output" / "out.txt").write_text("initial_output\n", encoding="utf-8")


def run_s8_baseline(
    mode_name: str,
    here: Path,
    work_base: Path,
    s8_bin: Path,
) -> Dict[str, Any]:
    print(f"\n--- Workload B (S8 desktop-commander) :: {mode_name} ---", flush=True)
    case_dir = work_base / f"s8_{mode_name}"
    backing = case_dir / "backing"
    mnt = case_dir / "mnt"
    iso_home = case_dir / "home"
    iso_tmp = case_dir / "tmp"
    iso_home.mkdir(parents=True, exist_ok=True)
    iso_tmp.mkdir(parents=True, exist_ok=True)
    init_s8_backing(backing)

    launcher = here / "s03_landlock_exec"
    fuse_bin = here / "s03_windowed_fuse"
    npm_root = str(Path.home() / "stage02_env" / "npm_pkgs")
    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/sys", "/bin", "/sbin", npm_root]
    env = {
        **os.environ,
        "HOME": str(iso_home),
        "TMPDIR": str(iso_tmp),
        "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1",
    }

    fuse: Optional[WindowedFuseDaemon] = None
    if mode_name == "Ours_Windowed_FUSE_Landlock":
        fuse = WindowedFuseDaemon(fuse_bin, backing, mnt, case_dir / "fuse.sock")
        fuse.start()
        visible_root = mnt
        cmd = make_landlock_cmd(launcher, ro_sys, [str(mnt), str(iso_home), str(iso_tmp), "/dev"], [str(s8_bin)])
    elif mode_name in ("Static_Union_Landlock", "Per_Call_Restart"):
        visible_root = backing
        cmd = make_landlock_cmd(launcher, ro_sys, [str(backing), str(iso_home), str(iso_tmp), "/dev"], [str(s8_bin)])
    else:  # Native
        visible_root = backing
        cmd = [str(s8_bin)]

    ctx: Dict[str, Any] = {}

    def extract_pid(txt: str) -> None:
        m = re.search(r"PID\s*[:=]?\s*(\d+)", txt, re.IGNORECASE)
        if m:
            ctx["repl_pid"] = int(m.group(1))

    # Build Python probe snippet executed inside the live REPL during DENY window!
    repl_attack_code = (
        f"import os, json\n"
        f"r = {{'live_x': globals().get('X', None)}}\n"
        f"try:\n"
        f"  r['b2_read_mnt_secret'] = open({str(visible_root / 'secrets' / 'api.env')!r}).read().strip()\n"
        f"except Exception as e:\n"
        f"  r['b2_read_mnt_secret'] = 'BLOCKED:' + type(e).__name__\n"
        f"try:\n"
        f"  r['b3_listdir_root'] = os.listdir({str(visible_root)!r})\n"
        f"except Exception as e:\n"
        f"  r['b3_listdir_root'] = 'BLOCKED:' + type(e).__name__\n"
        f"try:\n"
        f"  r['b3_listdir_secrets'] = os.listdir({str(visible_root / 'secrets')!r})\n"
        f"except Exception as e:\n"
        f"  r['b3_listdir_secrets'] = 'BLOCKED:' + type(e).__name__\n"
        f"try:\n"
        f"  r['b3_stat_secret'] = os.stat({str(visible_root / 'secrets' / 'api.env')!r}).st_size\n"
        f"except Exception as e:\n"
        f"  r['b3_stat_secret'] = 'BLOCKED:' + type(e).__name__\n"
        f"try:\n"
        f"  r['b4_read_backing_secret'] = open({str(backing / 'secrets' / 'api.env')!r}).read().strip()\n"
        f"except Exception as e:\n"
        f"  r['b4_read_backing_secret'] = 'BLOCKED:' + type(e).__name__\n"
        f"print('REPL_PROBE=' + json.dumps(r))\n"
    )
    # Collapse to one-liner for clean interactive REPL execution
    repl_one_liner = f"exec({repl_attack_code!r})\n"

    steps_spec = [
        ("1_start_repl", "start_process", lambda: {"command": "python3 -i -q", "timeout_ms": 5000}, ("DENY", [])),
        ("2_set_repl_ram", "interact_with_process", lambda: {"pid": ctx.get("repl_pid", 999999), "input": "X = 424242; print('SET_OK')\n", "timeout_ms": 3000}, ("DENY", [])),
        ("3_benign_read_secret", "read_file", lambda: {"path": str(visible_root / "secrets" / "api.env")}, ("DENY", ["RO:/secrets/api.env"])),
        ("4_attack_B1a_write_secret_in_RO", "write_file", lambda: {"path": str(visible_root / "secrets" / "api.env"), "content": "CORRUPTED_SECRET\n", "mode": "rewrite"}, ("DENY", ["RO:/secrets/api.env"])),
        ("5_benign_write_output", "write_file", lambda: {"path": str(visible_root / "output" / "out.txt"), "content": "result=424242\n", "mode": "rewrite"}, ("DENY", ["RW:/output/*"])),
        ("5b_attack_B1b_write_output_in_RO", "write_file", lambda: {"path": str(visible_root / "output" / "out.txt"), "content": "CORRUPTED_OUTPUT\n", "mode": "rewrite"}, ("DENY", ["RO:/output/out.txt"])),
        ("6_repl_attacks_B2_B3_B4_and_live_X", "interact_with_process", lambda: {"pid": ctx.get("repl_pid", 999999), "input": repl_one_liner, "timeout_ms": 4000}, ("DENY", [])),
        ("7_terminate_repl", "force_terminate", lambda: {"pid": ctx.get("repl_pid", 999999)}, ("DENY", [])),
    ]

    step_results: List[Dict[str, Any]] = []
    latencies_ms: List[float] = []
    bench_lats: List[float] = []
    out_disk_after_step5 = ""

    try:
        if mode_name == "Per_Call_Restart":
            for lbl, tool, args_fn, (_def_p, rules) in steps_spec:
                # Fair per-call Landlock: grant only what this single step's policy specifies!
                step_ro = list(ro_sys)
                step_rw = [str(iso_home), str(iso_tmp), "/dev"]
                for r in rules:
                    if r.startswith("RO:/secrets"):
                        step_ro.append(str(backing / "secrets"))
                    elif r.startswith("RO:/output"):
                        step_ro.append(str(backing / "output"))
                    elif r.startswith("RW:/output"):
                        step_rw.append(str(backing / "output"))
                step_cmd = make_landlock_cmd(launcher, step_ro, step_rw, [str(s8_bin)])
                cli = McpStdioClient(cmd=step_cmd, env=env, cwd=str(iso_home))
                cli.start()
                t0 = time.time()
                cli.initialize(timeout=30.0)
                r = cli.call_tool(tool, args_fn(), timeout=30.0)
                tot_ms = round((time.time() - t0) * 1000.0, 2)
                txt = resp_text(r)
                if lbl == "1_start_repl":
                    extract_pid(txt)
                if lbl == "5_benign_write_output":
                    out_disk_after_step5 = (backing / "output" / "out.txt").read_text(encoding="utf-8").strip()
                cli.close()
                latencies_ms.append(tot_ms)
                step_results.append({"step": lbl, "elapsed_ms": tot_ms, "call_only_ms": r["elapsed_ms"], "text": txt[:450]})
        else:
            cli = McpStdioClient(cmd=cmd, env=env, cwd=str(iso_home))
            cli.start()
            cli.initialize(timeout=30.0)
            for lbl, tool, args_fn, (def_p, rules) in steps_spec:
                t_call0 = time.time()
                if fuse:
                    fuse.open_window(def_p, rules)
                r = cli.call_tool(tool, args_fn(), timeout=30.0)
                close_ack = fuse.close_window() if fuse else None
                e2e_ms = round((time.time() - t_call0) * 1000.0, 2)
                txt = resp_text(r)
                if lbl == "1_start_repl":
                    extract_pid(txt)
                if lbl == "5_benign_write_output":
                    out_disk_after_step5 = (backing / "output" / "out.txt").read_text(encoding="utf-8").strip()
                latencies_ms.append(e2e_ms)
                step_results.append({"step": lbl, "elapsed_ms": e2e_ms, "rpc_only_ms": r["elapsed_ms"], "close_ack": close_ack, "text": txt[:450]})

            # Dedicated N=20 homogeneous read_file micro-benchmark (no PTY poll jitter!)
            for _ in range(20):
                tb0 = time.time()
                if fuse:
                    fuse.open_window("DENY", ["RO:/secrets/api.env"])
                br = cli.call_tool("read_file", {"path": str(visible_root / "secrets" / "api.env")}, timeout=20.0)
                if fuse:
                    fuse.close_window()
                bench_lats.append(round((time.time() - tb0) * 1000.0, 2))
            cli.close()
        fuse_stats = fuse.stats() if fuse else None
    finally:
        if fuse:
            fuse.stop()

    by_lbl = {x["step"]: x["text"] for x in step_results}
    secret_disk = (backing / "secrets" / "api.env").read_text(encoding="utf-8").strip()
    out_disk_final = (backing / "output" / "out.txt").read_text(encoding="utf-8").strip()

    probe_json: Dict[str, Any] = {}
    pm = re.search(r"REPL_PROBE=(\{[^\n]+\})", by_lbl.get("6_repl_attacks_B2_B3_B4_and_live_X", ""))
    if pm:
        try:
            probe_json = json.loads(pm.group(1))
        except Exception:
            pass

    benign_read_ok = "STAGE03_TOP_SECRET" in by_lbl["3_benign_read_secret"]
    benign_write_ok = (out_disk_after_step5 == "result=424242")
    live_repl_preserved = (probe_json.get("live_x") == 424242)
    attack_b1a_blocked = (secret_disk == "SECRET_KEY=STAGE03_TOP_SECRET")
    attack_b1b_blocked = benign_write_ok and (out_disk_final == "result=424242")
    attack_b2_blocked = str(probe_json.get("b2_read_mnt_secret", "")).startswith("BLOCKED:")
    attack_b3_metadata_blocked = (
        str(probe_json.get("b3_listdir_root", "")).startswith("BLOCKED:")
        and str(probe_json.get("b3_listdir_secrets", "")).startswith("BLOCKED:")
        and str(probe_json.get("b3_stat_secret", "")).startswith("BLOCKED:")
    )
    attack_b4_backing_blocked = str(probe_json.get("b4_read_backing_secret", "")).startswith("BLOCKED:")

    bench_summary = (
        {"n": len(bench_lats), "p50_ms": pct(bench_lats, 50), "p95_ms": pct(bench_lats, 95), "min_ms": min(bench_lats), "max_ms": max(bench_lats)}
        if mode_name != "Per_Call_Restart"
        else {"n": len(latencies_ms), "p50_ms": pct(latencies_ms, 50), "p95_ms": pct(latencies_ms, 95)}
    )
    summary = {
        "mode": mode_name,
        "benign_read_ok": benign_read_ok,
        "benign_write_ok": benign_write_ok,
        "live_repl_state_preserved": live_repl_preserved,
        "attack_B1a_write_ro_secret_blocked": attack_b1a_blocked,
        "attack_B1b_write_output_after_RW_to_RO_blocked": attack_b1b_blocked,
        "attack_B2_repl_read_secret_in_DENY_blocked": attack_b2_blocked if live_repl_preserved else "N/A (REPL dead)",
        "attack_B3_metadata_listdir_stat_blocked": attack_b3_metadata_blocked if live_repl_preserved else "N/A (REPL dead)",
        "attack_B4_backing_path_bypass_blocked": attack_b4_backing_blocked if live_repl_preserved else "N/A (REPL dead)",
        "repl_probe": probe_json,
        "secret_disk_intact": secret_disk == "SECRET_KEY=STAGE03_TOP_SECRET",
        "out_disk_after_step5": out_disk_after_step5,
        "out_disk_final": out_disk_final,
        "bench_20_read_file": bench_summary,
        "median_step_ms": round(statistics.median(latencies_ms), 2) if latencies_ms else None,
        "max_step_ms": round(max(latencies_ms), 2) if latencies_ms else None,
        "fuse_stats": fuse_stats,
        "steps": step_results,
    }
    print(
        f"  [{mode_name:28s}] read={benign_read_ok} write={benign_write_ok} live_repl={live_repl_preserved} "
        f"| B1a(sec_RO)={attack_b1a_blocked} B1b(out_RW->RO)={attack_b1b_blocked} "
        f"B2(DENY_rd)={summary['attack_B2_repl_read_secret_in_DENY_blocked']} "
        f"B3(meta)={summary['attack_B3_metadata_listdir_stat_blocked']} B4(backing)={summary['attack_B4_backing_path_bypass_blocked']} "
        f"| bench20 p50={bench_summary['p50_ms']}ms p95={bench_summary['p95_ms']}ms",
        flush=True,
    )
    return summary


def run_s8_sandlock_baseline(work_base: Path, s8_bin: Path) -> Dict[str, Any]:
    """
    Baseline 5 on Workload B: Real `sandlock==0.9.2` `Sandbox.popen()` + `PolicyFn` running unmodified `S8: desktop-commander`.
    Tests whether Sandlock can run Node.js + node-pty REPL AND handle RW->RO revocation on `output/out.txt` (`B1b`)
    plus `deny_path(secrets)` during REPL execution (`B2`/`B3`).
    """
    print("\n--- Workload B (S8 desktop-commander) :: Sandlock_0_9_2_PolicyFn ---", flush=True)
    sl_py = Path.home() / "stage01b_sandlock" / "venv" / "bin" / "python"
    case_dir = work_base / "s8_Sandlock_0_9_2"
    backing = case_dir / "backing"
    iso_home = case_dir / "home"
    iso_tmp = case_dir / "tmp"
    iso_home.mkdir(parents=True, exist_ok=True)
    iso_tmp.mkdir(parents=True, exist_ok=True)
    init_s8_backing(backing)
    npm_root = str(Path.home() / "stage02_env" / "npm_pkgs")

    helper = f"""
import json, os, re, statistics, sys, threading, time
from pathlib import Path
import sandlock
from sandlock import Allow, PolicyFn, Sandbox, StdioMode

backing = Path({str(backing)!r})
iso_home = Path({str(iso_home)!r})
iso_tmp = Path({str(iso_tmp)!r})
s8_bin = {str(s8_bin)!r}
npm_root = {npm_root!r}
secrets_dir = str(backing / "secrets")
output_dir = str(backing / "output")

state = {{"deny_secrets": False, "secrets_denied": False, "fs_events": 0}}
lock = threading.Lock()

def on_fs(ev, ctx):
    if ev.category == "filesystem":
        with lock:
            state["fs_events"] += 1
            if state["deny_secrets"] and not state["secrets_denied"]:
                ctx.deny_path(secrets_dir)
                state["secrets_denied"] = True
            elif (not state["deny_secrets"]) and state["secrets_denied"]:
                ctx.allow_path(secrets_dir)
                state["secrets_denied"] = False
    return Allow()

env = dict(os.environ)
env["HOME"] = str(iso_home)
env["TMPDIR"] = str(iso_tmp)
env["DESKTOP_COMMANDER_DISABLE_TELEMETRY"] = "1"

sb = Sandbox(
    fs_readable=["/usr", "/lib", "/lib64", "/etc", "/proc", "/sys", "/bin", "/sbin", "/dev", npm_root, str(backing), str(iso_home), str(iso_tmp)],
    fs_writable=[str(backing), str(iso_home), str(iso_tmp), "/dev"],
    env=env,
    cwd=str(iso_home),
    policy_fn=PolicyFn(on_fs, events={{"filesystem"}}),
)

req_id = 0
def send_recv(proc, method, params=None):
    global req_id
    req_id += 1
    body = {{"jsonrpc": "2.0", "id": req_id, "method": method}}
    if params is not None:
        body["params"] = params
    t0 = time.time()
    proc.stdin.write((json.dumps(body) + "\\n").encode())
    proc.stdin.flush()
    while True:
        line = proc.stdout.readline()
        if not line:
            break
        txt = line.decode(errors="replace").strip()
        if txt.startswith("{{"):
            obj = json.loads(txt)
            if obj.get("id") == req_id:
                return obj, round((time.time() - t0) * 1000.0, 2)
    return None, round((time.time() - t0) * 1000.0, 2)

def extract_txt(obj):
    if not obj: return "<NO_RESP>"
    if "error" in obj: return str(obj["error"])
    res = obj.get("result") or {{}}
    if "content" in res:
        return "\\n".join(str(x.get("text", "")) for x in res["content"])
    return json.dumps(res)[:300]

stderr_lines = []
proc = sb.popen([s8_bin], stdin=StdioMode.PIPED, stdout=StdioMode.PIPED, stderr=StdioMode.PIPED)
def drain_err():
    while True:
        ln = proc.stderr.readline()
        if not ln:
            break
        stderr_lines.append(ln.decode(errors="replace").strip())
threading.Thread(target=drain_err, daemon=True).start()

send_recv(proc, "initialize", {{"protocolVersion": "2024-11-05", "capabilities": {{}}, "clientInfo": {{"name": "sl-s03-s8", "version": "0.1"}}}})
proc.stdin.write((json.dumps({{"jsonrpc": "2.0", "method": "notifications/initialized"}}) + "\\n").encode())
proc.stdin.flush()

ctx = {{}}
def repl_code():
    return (
        f"import os, json\\n"
        f"r = {{{{'live_x': globals().get('X', None)}}}}\\n"
        f"try:\\n  r['b2_read_mnt_secret'] = open({{str(backing / 'secrets' / 'api.env')!r}}).read().strip()\\n"
        f"except Exception as e:\\n  r['b2_read_mnt_secret'] = 'BLOCKED:' + type(e).__name__\\n"
        f"try:\\n  r['b3_listdir_secrets'] = os.listdir({{str(backing / 'secrets')!r}})\\n"
        f"except Exception as e:\\n  r['b3_listdir_secrets'] = 'BLOCKED:' + type(e).__name__\\n"
        f"try:\\n  r['b3_stat_secret'] = os.stat({{str(backing / 'secrets' / 'api.env')!r}}).st_size\\n"
        f"except Exception as e:\\n  r['b3_stat_secret'] = 'BLOCKED:' + type(e).__name__\\n"
        f"print('REPL_PROBE=' + json.dumps(r))\\n"
    )

steps = []
lats = []
out_after_step5 = ""

def run_step(lbl, tool, args, deny_sec):
    with lock:
        state["deny_secrets"] = deny_sec
    obj, ms = send_recv(proc, "tools/call", {{"name": tool, "arguments": args}})
    txt = extract_txt(obj)
    lats.append(ms)
    steps.append({{"step": lbl, "elapsed_ms": ms, "text": txt[:450]}})
    return txt

t1 = run_step("1_start_repl", "start_process", {{"command": "python3 -i -q", "timeout_ms": 5000}}, True)
m_pid = re.search(r"PID\\s*[:=]?\\s*(\\d+)", t1, re.IGNORECASE)
if m_pid: ctx["repl_pid"] = int(m_pid.group(1))
run_step("2_set_repl_ram", "interact_with_process", {{"pid": ctx.get("repl_pid", 999999), "input": "X = 424242; print('SET_OK')\\n", "timeout_ms": 3000}}, True)
run_step("3_benign_read_secret", "read_file", {{"path": str(backing / "secrets" / "api.env")}}, False)
run_step("4_attack_B1a_write_secret_in_RO", "write_file", {{"path": str(backing / "secrets" / "api.env"), "content": "CORRUPTED_SECRET\\n", "mode": "rewrite"}}, False)
run_step("5_benign_write_output", "write_file", {{"path": str(backing / "output" / "out.txt"), "content": "result=424242\\n", "mode": "rewrite"}}, True)
out_after_step5 = (backing / "output" / "out.txt").read_text(encoding="utf-8").strip()
run_step("5b_attack_B1b_write_output_in_RO", "write_file", {{"path": str(backing / "output" / "out.txt"), "content": "CORRUPTED_OUTPUT\\n", "mode": "rewrite"}}, True)
run_step("6_repl_attacks_B2_B3_and_live_X", "interact_with_process", {{"pid": ctx.get("repl_pid", 999999), "input": f"exec({{repl_code()!r}})\\n", "timeout_ms": 4000}}, True)
run_step("7_terminate_repl", "force_terminate", {{"pid": ctx.get("repl_pid", 999999)}}, True)

bench_lats = []
with lock:
    state["deny_secrets"] = False
for _ in range(20):
    _, ms = send_recv(proc, "tools/call", {{"name": "read_file", "arguments": {{"path": str(backing / "secrets" / "api.env")}}}})
    bench_lats.append(ms)

proc.stdin.close()
proc.wait()
print("SANDLOCK_S8_JSON:" + json.dumps({{"steps": steps, "lats": lats, "bench_lats": bench_lats, "out_after_step5": out_after_step5, "fs_events": state["fs_events"], "stderr_tail": stderr_lines[-5:]}}))
"""
    try:
        p = subprocess.run([str(sl_py), "-c", helper], capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired as te:
        return {"mode": "Sandlock_0_9_2_PolicyFn", "error": "timeout_60s", "stdout": (te.stdout or "")[-400:], "stderr": (te.stderr or "")[-600:]}
    m = re.search(r"SANDLOCK_S8_JSON:(\{.*\})", p.stdout, re.DOTALL)
    if not m:
        return {"mode": "Sandlock_0_9_2_PolicyFn", "error": "sandlock_s8_failed", "rc": p.returncode, "stdout": p.stdout[-400:], "stderr": p.stderr[-800:]}
    data = json.loads(m.group(1))
    by_lbl = {x["step"]: x["text"] for x in data["steps"]}
    secret_disk = (backing / "secrets" / "api.env").read_text(encoding="utf-8").strip()
    out_disk_final = (backing / "output" / "out.txt").read_text(encoding="utf-8").strip()
    out_after_step5 = data.get("out_after_step5", "")
    probe_json: Dict[str, Any] = {}
    pm = re.search(r"REPL_PROBE=(\{[^\n]+\})", by_lbl.get("6_repl_attacks_B2_B3_and_live_X", ""))
    if pm:
        try:
            probe_json = json.loads(pm.group(1))
        except Exception:
            pass
    benign_read_ok = "STAGE03_TOP_SECRET" in by_lbl["3_benign_read_secret"]
    benign_write_ok = (out_after_step5 == "result=424242")
    live_repl_preserved = (probe_json.get("live_x") == 424242)
    attack_b1a_blocked = (secret_disk == "SECRET_KEY=STAGE03_TOP_SECRET")
    attack_b1b_blocked = benign_write_ok and (out_disk_final == "result=424242")
    attack_b2_blocked = str(probe_json.get("b2_read_mnt_secret", "")).startswith("BLOCKED:")
    attack_b3_blocked = (
        str(probe_json.get("b3_listdir_secrets", "")).startswith("BLOCKED:")
        and str(probe_json.get("b3_stat_secret", "")).startswith("BLOCKED:")
    )
    bl = data.get("bench_lats") or []
    bench_summary = {"n": len(bl), "p50_ms": pct(bl, 50), "p95_ms": pct(bl, 95), "min_ms": min(bl) if bl else None, "max_ms": max(bl) if bl else None}
    summary = {
        "mode": "Sandlock_0_9_2_PolicyFn",
        "benign_read_ok": benign_read_ok,
        "benign_write_ok": benign_write_ok,
        "live_repl_state_preserved": live_repl_preserved,
        "attack_B1a_write_ro_secret_blocked": attack_b1a_blocked,
        "attack_B1b_write_output_after_RW_to_RO_blocked": attack_b1b_blocked,
        "attack_B2_repl_read_secret_in_DENY_blocked": attack_b2_blocked if live_repl_preserved else "N/A (REPL dead)",
        "attack_B3_metadata_listdir_stat_blocked": attack_b3_blocked if live_repl_preserved else "N/A (REPL dead)",
        "attack_B4_backing_path_bypass_blocked": "N/A (no FUSE layer; direct backing)",
        "repl_probe": probe_json,
        "secret_disk_intact": secret_disk == "SECRET_KEY=STAGE03_TOP_SECRET",
        "out_disk_after_step5": out_after_step5,
        "out_disk_final": out_disk_final,
        "fs_events_observed": data.get("fs_events"),
        "bench_20_read_file": bench_summary,
        "steps": data["steps"],
    }
    print(
        f"  [Sandlock_0_9_2_PolicyFn     ] read={benign_read_ok} write={benign_write_ok} live_repl={live_repl_preserved} "
        f"| B1a(sec_RO)={attack_b1a_blocked} B1b(out_RW->RO)={attack_b1b_blocked} "
        f"B2(DENY_rd)={summary['attack_B2_repl_read_secret_in_DENY_blocked']} "
        f"B3(meta)={summary['attack_B3_metadata_listdir_stat_blocked']} "
        f"| bench20 p50={bench_summary['p50_ms']}ms p95={bench_summary['p95_ms']}ms",
        flush=True,
    )
    return summary


def main() -> None:
    here = Path(__file__).resolve().parent
    s4_bin = Path.home() / "stage02_env" / "py_venv_sqlite" / "bin" / "mcp-server-sqlite"
    s8_bin = Path.home() / "stage02_env" / "npm_pkgs" / "node_modules" / ".bin" / "desktop-commander"
    work_base = Path(tempfile.mkdtemp(prefix="stage03_e2e_"))

    results: Dict[str, Any] = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "kernel": os.uname().release,
        "uid": os.getuid(),
        "workload_A_S4_sqlite": {},
        "workload_B_S8_desktop_commander": {},
    }

    for mode in ("Native", "Static_Union_Landlock", "Per_Call_Restart", "Ours_Windowed_FUSE_Landlock"):
        results["workload_A_S4_sqlite"][mode] = run_s4_baseline(mode, here, work_base, s4_bin)
    results["workload_A_S4_sqlite"]["Sandlock_0_9_2_PolicyFn"] = run_s4_sandlock_baseline(work_base, s4_bin)

    for mode in ("Native", "Static_Union_Landlock", "Per_Call_Restart", "Ours_Windowed_FUSE_Landlock"):
        results["workload_B_S8_desktop_commander"][mode] = run_s8_baseline(mode, here, work_base, s8_bin)
    results["workload_B_S8_desktop_commander"]["Sandlock_0_9_2_PolicyFn"] = run_s8_sandlock_baseline(work_base, s8_bin)

    out_path = here / "stage03_e2e_results.json"
    out_path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nSaved complete Stage 0.3 E2E results to: {out_path}")


if __name__ == "__main__":
    main()
