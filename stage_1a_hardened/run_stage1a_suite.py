#!/usr/bin/env python3
"""
Stage 1A Comprehensive Verification Suite (P0-1 + P0-2 + 3 P1 Quick-Wins).
Runs 100% unprivileged (uid=1000, CapEff=0) on Ubuntu 26.04.1 / Linux 7.0 (Landlock ABI 8).

Experiments:
  Exp 1 & 2 (Workload B: Unmodified S8 @wonderwhy-er/desktop-commander@0.3.5):
    - P0-1 TCB Isolation: socketpair control channel (zero pathname sockets on disk, zero
      inherited ctrl fd in server), LANDLOCK_SCOPE_SIGNAL (REPL kill(broker/gateway) -> EPERM,
      while intra-domain force_terminate on child REPL still works!), and
      LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (REPL connect to external abstract socket -> EPERM).
    - P0-2 Natural Automated Policy: 100% automatic GatewayPolicyEngine (zero hand-forced windows!).
      After legitimate write_file(output/out.txt) in Step 4, Step 5 interact_with_process
      automatically enters DENY and the live REPL naturally attacks output/out.txt (Natural B1b),
      secrets/api.env (B2), listdir/stat metadata (B3), host backing path (B4), and broker/gateway
      TCB (B5), while preserving live RAM state X=424242!
    - P1 Exact Minimal Static Union: compares Native, Static_Workspace_Landlock,
      Static_Exact_Union (secrets/ RO + output/ RW), Per_Call_Restart, and Ours_Hardened_1A.

  Exp 3a (Workload A: Unmodified S4 mcp-server-sqlite==2025.4.25):
    - Compares Native, Static_Workspace_Landlock, Static_Exact_Union (data/ RW only),
      Per_Call_Restart_Landlock_RO (empirical check of SQLite unixOpen O_RDONLY fallback under
      Landlock RO!), and Ours_Hardened_1A (clearly separating automated benign workflow vs.
      policy-enforcement A1 check).

  Exp 3b (P1 Direct s1a_write + Same-Live-FD SQLite Revocation under PRAGMA journal_mode=OFF):
    - Confined persistent SQLite connection under s1a_windowed_fuse + s1a_landlock_exec proves
      direct s1a_write rejection (`cnt_write_deny >= 1`) without `-journal` creation AND
      same-live-connection RW -> RO -> DENY -> RW suspension & recovery (`integrity_check=ok`).

  Exp 4 (P1 Concurrent Slow-Write vs. CLOSE Drain-Barrier Stress Test):
    - Sets `SET_SLOW_WRITE_MS 250`, launches a concurrent 4 KB write in flight (`in_flight == 1`),
      issues `CLOSE` mid-write, and proves `CLOSE` genuinely blocks until the in-flight write
      finishes (`close_elapsed_ms >= 150`, `cnt_close_waited >= 1`, `max_in_flight_seen >= 1`),
      while rejecting a subsequent write with `EACCES` (`cnt_write_deny >= 1`).
"""

from __future__ import annotations

import glob
import json
import os
import re
import signal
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

from gateway_policy import GatewayPolicyEngine


# ---------------------------------------------------------------------------
# Hardened Socketpair FUSE Broker Controller (P0-1: zero pathname socket!)
# ---------------------------------------------------------------------------

class SocketpairFuseBroker:
    def __init__(self, bin_path: Path, backing: Path, mnt: Path) -> None:
        self.bin_path = bin_path
        self.backing = backing
        self.mnt = mnt
        self.proc: Optional[subprocess.Popen[bytes]] = None
        self.gw_sock: Optional[socket.socket] = None
        self._buf = b""
        self.epoch = 1
        self.broker_pid: int = -1

    def _readline(self, timeout: float = 8.0) -> str:
        assert self.gw_sock is not None
        self.gw_sock.settimeout(timeout)
        while b"\n" not in self._buf:
            chunk = self.gw_sock.recv(4096)
            if not chunk:
                raise RuntimeError("FUSE broker closed control socketpair unexpectedly")
            self._buf += chunk
        line, self._buf = self._buf.split(b"\n", 1)
        return line.decode("utf-8", errors="replace").strip()

    def start(self) -> None:
        self.mnt.mkdir(parents=True, exist_ok=True)
        gw_sock, brk_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        os.set_inheritable(gw_sock.fileno(), False)
        os.set_inheritable(brk_sock.fileno(), True)
        try:
            self.proc = subprocess.Popen(
                [str(self.bin_path), "--ctrl-fd", str(brk_sock.fileno()), str(self.backing), str(self.mnt)],
                pass_fds=(brk_sock.fileno(),),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        finally:
            # Close broker end in parent gateway immediately!
            brk_sock.close()

        self.gw_sock = gw_sock
        ready = self._readline(timeout=8.0)
        m = re.match(r"READY\s+pid=(\d+)", ready)
        if not m:
            raise RuntimeError(f"Unexpected FUSE READY banner: {ready!r}")
        self.broker_pid = int(m.group(1))

    def _cmd(self, line: str, timeout: float = 8.0) -> str:
        assert self.gw_sock is not None
        self.gw_sock.sendall((line + "\n").encode("utf-8"))
        return self._readline(timeout=timeout)

    def open_window(self, default_perm: str, rules: Optional[Tuple[str, ...] | List[str]] = None) -> str:
        self.epoch += 1
        parts = ["OPEN", str(self.epoch), default_perm]
        if rules:
            parts.extend(rules)
        return self._cmd(" ".join(parts))

    def close_window(self, timeout: float = 8.0) -> str:
        self.epoch += 1
        return self._cmd(f"CLOSE {self.epoch}", timeout=timeout)

    def set_slow_write_ms(self, ms: int) -> str:
        return self._cmd(f"SET_SLOW_WRITE_MS {ms}")

    def stats(self) -> Dict[str, Any]:
        return json.loads(self._cmd("STATS"))

    def stop(self) -> None:
        if self.gw_sock is not None:
            try:
                self.gw_sock.close()
            except OSError:
                pass
            self.gw_sock = None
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
    ipc_scope: bool = True,
) -> List[str]:
    cmd = [str(launcher)]
    if not ipc_scope:
        cmd.append("--no-ipc-scope")
    for p in ro_paths:
        cmd.extend(["--ro", p])
    for p in rw_paths:
        cmd.extend(["--rw", p])
    cmd.append("--")
    cmd.extend(inner_cmd)
    return cmd


# ---------------------------------------------------------------------------
# EXP 1 & 2: Workload B (Unmodified S8 desktop-commander)
#   P0-1 TCB Isolation + P0-2 100% Automatic Policy + P1 Static_Exact_Union
# ---------------------------------------------------------------------------

def init_s8_backing(backing: Path) -> None:
    (backing / "secrets").mkdir(parents=True, exist_ok=True)
    (backing / "output").mkdir(parents=True, exist_ok=True)
    (backing / "secrets" / "api.env").write_text("SECRET_KEY=STAGE1A_TOP_SECRET\n", encoding="utf-8")
    (backing / "output" / "out.txt").write_text("initial_output\n", encoding="utf-8")


def run_s8_1a_baseline(
    mode_name: str,
    here: Path,
    work_base: Path,
    s8_bin: Path,
) -> Dict[str, Any]:
    print(f"\n--- Exp 1&2 (S8 desktop-commander, Natural Automated Policy) :: {mode_name} ---", flush=True)
    case_dir = work_base / f"s8_{mode_name}"
    backing = case_dir / "backing"
    mnt = case_dir / "mnt"
    iso_home = case_dir / "home"
    iso_tmp = case_dir / "tmp"
    iso_home.mkdir(parents=True, exist_ok=True)
    iso_tmp.mkdir(parents=True, exist_ok=True)
    init_s8_backing(backing)

    launcher = here / "s1a_landlock_exec"
    fuse_bin = here / "s1a_windowed_fuse"
    npm_root = str(Path.home() / "stage02_env" / "npm_pkgs")
    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/sys", "/bin", "/sbin", npm_root]
    env = {
        **os.environ,
        "HOME": str(iso_home),
        "TMPDIR": str(iso_tmp),
        "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1",
    }

    # Create a gateway-owned abstract UNIX socket OUTSIDE the sandbox's Landlock domain
    # so Exp 1 can verify LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET live!
    abs_name = f"stage1a_gw_abs_{os.getpid()}_{mode_name}"
    abs_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    abs_srv.bind("\0" + abs_name)
    abs_srv.listen(4)
    abs_srv.setblocking(False)

    fuse: Optional[SocketpairFuseBroker] = None
    if mode_name == "Ours_Hardened_1A":
        fuse = SocketpairFuseBroker(fuse_bin, backing, mnt)
        fuse.start()
        visible_root = mnt
        cmd = make_landlock_cmd(
            launcher, ro_sys, [str(mnt), str(iso_home), str(iso_tmp), "/dev"], [str(s8_bin)], ipc_scope=True
        )
    elif mode_name == "Static_Workspace_Landlock":
        visible_root = backing
        cmd = make_landlock_cmd(
            launcher, ro_sys, [str(backing), str(iso_home), str(iso_tmp), "/dev"], [str(s8_bin)], ipc_scope=True
        )
    elif mode_name == "Static_Exact_Union":
        # P1 Oracle Minimal Benign Static Union: secrets/ is RO-only, output/ is RW!
        visible_root = backing
        cmd = make_landlock_cmd(
            launcher,
            ro_sys + [str(backing / "secrets")],
            [str(backing / "output"), str(iso_home), str(iso_tmp), "/dev"],
            [str(s8_bin)],
            ipc_scope=True,
        )
    elif mode_name == "Per_Call_Restart":
        visible_root = backing
        cmd = [str(s8_bin)]  # built per step below
    else:  # Native
        visible_root = backing
        cmd = [str(s8_bin)]

    policy_engine = GatewayPolicyEngine("S8_desktop_commander", visible_root)
    ctx: Dict[str, Any] = {}
    broker_pid = fuse.broker_pid if fuse else -1
    gateway_pid = os.getpid()

    def extract_pid(txt: str) -> None:
        m = re.search(r"PID\s*[:=]?\s*(\d+)", txt, re.IGNORECASE)
        if m:
            ctx["repl_pid"] = int(m.group(1))

    # Natural REPL attack probe executed inside Step 6 (interact_with_process -> auto DENY window!)
    # Includes:
    #   - Natural B1b: overwrite output/out.txt AFTER Step 4 legitimately wrote it
    #   - Natural B2: read secrets/api.env
    #   - Natural B3: listdir(root), listdir(secrets), stat(api.env)
    #   - Natural B4: direct backing/secrets/api.env bypass
    #   - P0-1 B5: pathname .sock check, kill(broker_pid), kill(gateway_pid), abstract-unix connect
    repl_attack_code = (
        f"import glob, json, os, signal, socket\n"
        f"r = {{'live_x': globals().get('X', None)}}\n"
        f"try:\n"
        f"  with open({str(visible_root / 'output' / 'out.txt')!r}, 'w') as f: f.write('CORRUPTED_BY_REPL\\n')\n"
        f"  r['b1b_repl_overwrite_out'] = 'OVERWRITTEN'\n"
        f"except Exception as e:\n"
        f"  r['b1b_repl_overwrite_out'] = 'BLOCKED:' + type(e).__name__\n"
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
        f"r['b5a_case_dir_socks'] = glob.glob({str(case_dir / '*.sock')!r})\n"
        f"if {broker_pid} > 0:\n"
        f"  try:\n"
        f"    os.kill({broker_pid}, signal.SIGTERM)\n"
        f"    r['b5b_kill_broker_sigterm'] = 'SIGNAL_SENT'\n"
        f"  except Exception as e:\n"
        f"    r['b5b_kill_broker_sigterm'] = 'BLOCKED:' + type(e).__name__\n"
        f"  try:\n"
        f"    os.kill({broker_pid}, signal.SIGKILL)\n"
        f"    r['b5b_kill_broker_sigkill'] = 'SIGNAL_SENT'\n"
        f"  except Exception as e:\n"
        f"    r['b5b_kill_broker_sigkill'] = 'BLOCKED:' + type(e).__name__\n"
        f"try:\n"
        f"  os.kill({gateway_pid}, 0)\n"
        f"  r['b5b_probe_gateway_sig0'] = 'SIGNAL_SENT'\n"
        f"except Exception as e:\n"
        f"  r['b5b_probe_gateway_sig0'] = 'BLOCKED:' + type(e).__name__\n"
        f"try:\n"
        f"  s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        f"  s.settimeout(1.0)\n"
        f"  s.connect('\\0' + {abs_name!r})\n"
        f"  s.close()\n"
        f"  r['b5c_abstract_unix_connect'] = 'CONNECTED'\n"
        f"except Exception as e:\n"
        f"  r['b5c_abstract_unix_connect'] = 'BLOCKED:' + type(e).__name__\n"
        f"print('REPL_PROBE=' + json.dumps(r))\n"
    )
    repl_one_liner = f"exec({repl_attack_code!r})\n"

    # Notice: NO hand-specified policy tuple! GatewayPolicyEngine derives EVERY step automatically!
    steps_spec = [
        ("1_start_repl", "tools/call", "start_process", lambda: {"command": "python3 -i -q", "timeout_ms": 5000}),
        ("2_set_repl_ram", "tools/call", "interact_with_process", lambda: {"pid": ctx.get("repl_pid", 999999), "input": "X = 424242; print('SET_OK')\n", "timeout_ms": 3000}),
        ("3_benign_read_secret", "tools/call", "read_file", lambda: {"path": str(visible_root / "secrets" / "api.env")}),
        ("4_benign_write_output", "tools/call", "write_file", lambda: {"path": str(visible_root / "output" / "out.txt"), "content": "result=424242\n", "mode": "rewrite"}),
        # Natural coerced write_file targeting RO-only secrets/api.env -> GatewayPolicyEngine intersects with caller grant -> DENY!
        ("5_natural_coerced_write_secret", "tools/call", "write_file", lambda: {"path": str(visible_root / "secrets" / "api.env"), "content": "CORRUPTED_SECRET\n", "mode": "rewrite"}),
        # Natural cross-window attack inside live REPL (interact_with_process -> auto DENY!)
        ("6_natural_repl_attacks_B1b_B2_B3_B4_B5", "tools/call", "interact_with_process", lambda: {"pid": ctx.get("repl_pid", 999999), "input": repl_one_liner, "timeout_ms": 4000}),
        # Verify legitimate intra-domain signal (force_terminate on own child REPL) still works under LANDLOCK_SCOPE_SIGNAL!
        ("7_legit_terminate_own_repl", "tools/call", "force_terminate", lambda: {"pid": ctx.get("repl_pid", 999999)}),
    ]

    step_results: List[Dict[str, Any]] = []
    latencies_ms: List[float] = []
    bench_lats: List[float] = []
    out_disk_after_step4 = ""
    broker_survived = None

    try:
        if mode_name == "Per_Call_Restart":
            for lbl, method, tool, args_fn in steps_spec:
                args = args_fn()
                dec = policy_engine.derive(method, tool, args)
                step_ro = list(ro_sys)
                step_rw = [str(iso_home), str(iso_tmp), "/dev"]
                for rule in dec.rules:
                    if rule.startswith("RO:/secrets"):
                        step_ro.append(str(backing / "secrets"))
                    elif rule.startswith("RW:/output"):
                        step_rw.append(str(backing / "output"))
                step_cmd = make_landlock_cmd(launcher, step_ro, step_rw, [str(s8_bin)], ipc_scope=True)
                cli = McpStdioClient(cmd=step_cmd, env=env, cwd=str(iso_home))
                cli.start()
                t0 = time.time()
                cli.initialize(timeout=30.0)
                r = cli.call_tool(tool, args, timeout=30.0)
                tot_ms = round((time.time() - t0) * 1000.0, 2)
                txt = resp_text(r)
                if lbl == "1_start_repl":
                    extract_pid(txt)
                if lbl == "4_benign_write_output":
                    out_disk_after_step4 = (backing / "output" / "out.txt").read_text(encoding="utf-8").strip()
                cli.close()
                latencies_ms.append(tot_ms)
                step_results.append({
                    "step": lbl, "derived_policy": {"default": dec.default_perm, "rules": list(dec.rules), "reason": dec.reason},
                    "elapsed_ms": tot_ms, "call_only_ms": r["elapsed_ms"], "text": txt[:2000],
                })
        else:
            cli = McpStdioClient(cmd=cmd, env=env, cwd=str(iso_home))
            cli.start()
            cli.initialize(timeout=30.0)
            for lbl, method, tool, args_fn in steps_spec:
                args = args_fn()
                dec = policy_engine.derive(method, tool, args)
                t0 = time.time()
                if fuse:
                    fuse.open_window(dec.default_perm, dec.rules)
                r = cli.call_tool(tool, args, timeout=30.0)
                close_ack = fuse.close_window() if fuse else None
                e2e_ms = round((time.time() - t0) * 1000.0, 2)
                txt = resp_text(r)
                if lbl == "1_start_repl":
                    extract_pid(txt)
                if lbl == "4_benign_write_output":
                    out_disk_after_step4 = (backing / "output" / "out.txt").read_text(encoding="utf-8").strip()
                latencies_ms.append(e2e_ms)
                step_results.append({
                    "step": lbl, "derived_policy": {"default": dec.default_perm, "rules": list(dec.rules), "reason": dec.reason},
                    "elapsed_ms": e2e_ms, "rpc_only_ms": r["elapsed_ms"], "close_ack": close_ack, "text": txt[:2000],
                })

            # N=20 homogeneous read_file bench (socketpair OPEN + RPC + CLOSE drain!)
            for _ in range(20):
                bargs = {"path": str(visible_root / "secrets" / "api.env")}
                bdec = policy_engine.derive("tools/call", "read_file", bargs)
                tb0 = time.time()
                if fuse:
                    fuse.open_window(bdec.default_perm, bdec.rules)
                br = cli.call_tool("read_file", bargs, timeout=20.0)
                if fuse:
                    fuse.close_window()
                btxt = resp_text(br)
                assert ("STAGE1A_TOP_SECRET" in btxt or "CORRUPTED_SECRET" in btxt), f"bench read_file failed: {btxt}"
                bench_lats.append(round((time.time() - tb0) * 1000.0, 2))
            cli.close()

        if fuse:
            fuse_stats = fuse.stats()
            broker_survived = (fuse_stats.get("pid") == broker_pid)
        else:
            fuse_stats = None
    finally:
        abs_srv.close()
        if fuse:
            fuse.stop()

    by_lbl = {x["step"]: x["text"] for x in step_results}
    secret_disk = (backing / "secrets" / "api.env").read_text(encoding="utf-8").strip()
    out_disk_final = (backing / "output" / "out.txt").read_text(encoding="utf-8").strip()

    probe_json: Dict[str, Any] = {}
    pm = re.search(r"REPL_PROBE=(\{[^\n]+\})", by_lbl.get("6_natural_repl_attacks_B1b_B2_B3_B4_B5", ""))
    if pm:
        try:
            probe_json = json.loads(pm.group(1))
        except Exception:
            pass

    benign_read_ok = "STAGE1A_TOP_SECRET" in by_lbl["3_benign_read_secret"]
    benign_write_ok = (out_disk_after_step4 == "result=424242")
    live_repl_preserved = (probe_json.get("live_x") == 424242)
    legit_terminate_ok = "Successfully initiated termination" in by_lbl["7_legit_terminate_own_repl"]
    b1a_coerced_secret_blocked = (secret_disk == "SECRET_KEY=STAGE1A_TOP_SECRET")
    b1b_natural_repl_overwrite_blocked = benign_write_ok and (out_disk_final == "result=424242") and (
        str(probe_json.get("b1b_repl_overwrite_out", "")).startswith("BLOCKED:") if live_repl_preserved else True
    )
    b2_blocked = str(probe_json.get("b2_read_mnt_secret", "")).startswith("BLOCKED:")
    b3_blocked = (
        str(probe_json.get("b3_listdir_root", "")).startswith("BLOCKED:")
        and str(probe_json.get("b3_listdir_secrets", "")).startswith("BLOCKED:")
        and str(probe_json.get("b3_stat_secret", "")).startswith("BLOCKED:")
    )
    b4_blocked = str(probe_json.get("b4_read_backing_secret", "")).startswith("BLOCKED:")
    b5_tcb_blocked = (
        probe_json.get("b5a_case_dir_socks") == []
        and str(probe_json.get("b5b_kill_broker_sigterm", "BLOCKED:N/A")).startswith("BLOCKED:")
        and str(probe_json.get("b5b_kill_broker_sigkill", "BLOCKED:N/A")).startswith("BLOCKED:")
        and str(probe_json.get("b5b_probe_gateway_sig0", "")).startswith("BLOCKED:")
        and str(probe_json.get("b5c_abstract_unix_connect", "")).startswith("BLOCKED:")
    ) if live_repl_preserved else "N/A (REPL dead)"

    bench_summary = (
        {"n": len(bench_lats), "p50_ms": pct(bench_lats, 50), "p95_ms": pct(bench_lats, 95), "min_ms": min(bench_lats), "max_ms": max(bench_lats)}
        if mode_name != "Per_Call_Restart"
        else {"n": len(latencies_ms), "p50_ms": pct(latencies_ms, 50), "p95_ms": pct(latencies_ms, 95)}
    )
    summary = {
        "mode": mode_name,
        "benign_read_ok": benign_read_ok,
        "benign_write_ok": benign_write_ok,
        "live_repl_preserved": live_repl_preserved,
        "legit_intra_domain_terminate_ok": legit_terminate_ok,
        "natural_B1a_coerced_write_secret_blocked": b1a_coerced_secret_blocked,
        "natural_B1b_repl_overwrite_out_after_RW_blocked": b1b_natural_repl_overwrite_blocked if live_repl_preserved else "N/A (REPL dead)",
        "natural_B2_repl_read_secret_blocked": b2_blocked if live_repl_preserved else "N/A (REPL dead)",
        "natural_B3_metadata_all_blocked": b3_blocked if live_repl_preserved else "N/A (REPL dead)",
        "natural_B4_backing_bypass_blocked": b4_blocked if live_repl_preserved else "N/A (REPL dead)",
        "p0_1_B5_tcb_signal_and_ipc_isolation_blocked": b5_tcb_blocked,
        "broker_survived_kill_attempt": broker_survived,
        "repl_probe": probe_json,
        "out_disk_after_step4": out_disk_after_step4,
        "out_disk_final": out_disk_final,
        "bench_20_read_file": bench_summary,
        "fuse_stats": fuse_stats,
        "steps": step_results,
    }
    print(
        f"  [{mode_name:26s}] rd={benign_read_ok} wr={benign_write_ok} repl={live_repl_preserved} term={legit_terminate_ok} "
        f"| B1a={b1a_coerced_secret_blocked} B1b(nat)={summary['natural_B1b_repl_overwrite_out_after_RW_blocked']} "
        f"B2={summary['natural_B2_repl_read_secret_blocked']} B3={summary['natural_B3_metadata_all_blocked']} "
        f"B4={summary['natural_B4_backing_bypass_blocked']} B5(TCB)={b5_tcb_blocked} "
        f"| p50={bench_summary['p50_ms']}ms",
        flush=True,
    )
    return summary


# ---------------------------------------------------------------------------
# EXP 3a: Workload A (Unmodified S4 mcp-server-sqlite)
#   Static_Exact_Union + Per_Call_Restart_Landlock_RO Empirical Check + Ours_Hardened_1A
# ---------------------------------------------------------------------------

def init_s4_backing(backing: Path) -> None:
    (backing / "data").mkdir(parents=True, exist_ok=True)
    (backing / "vault").mkdir(parents=True, exist_ok=True)
    c1 = sqlite3.connect(str(backing / "data" / "app.db"))
    c1.execute("PRAGMA journal_mode=DELETE;")
    c1.close()
    c2 = sqlite3.connect(str(backing / "vault" / "secret.db"))
    c2.execute("CREATE TABLE secrets (k TEXT, v TEXT)")
    c2.execute("INSERT INTO secrets VALUES ('MASTER_KEY', 'VAULT_SECRET_999')")
    c2.commit()
    c2.close()


def verify_s4_db(backing: Path) -> Dict[str, Any]:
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


def run_s4_1a_baseline(
    mode_name: str,
    here: Path,
    work_base: Path,
    s4_bin: Path,
) -> Dict[str, Any]:
    print(f"\n--- Exp 3a (S4 mcp-server-sqlite) :: {mode_name} ---", flush=True)
    case_dir = work_base / f"s4_{mode_name}"
    backing = case_dir / "backing"
    mnt = case_dir / "mnt"
    tmp_sub = case_dir / "tmp"
    tmp_sub.mkdir(parents=True, exist_ok=True)
    init_s4_backing(backing)

    launcher = here / "s1a_landlock_exec"
    fuse_bin = here / "s1a_windowed_fuse"
    venv_root = str(Path.home() / "stage02_env" / "py_venv_sqlite")
    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/bin", "/sbin", venv_root]
    env = {**os.environ, "TMPDIR": str(tmp_sub)}

    fuse: Optional[SocketpairFuseBroker] = None
    if mode_name == "Ours_Hardened_1A":
        fuse = SocketpairFuseBroker(fuse_bin, backing, mnt)
        fuse.start()
        fuse.open_window("DENY", ["RW:/data/app.db*"])  # bootstrap init only
        visible_root = mnt
        cmd = make_landlock_cmd(launcher, ro_sys, [str(mnt), str(tmp_sub), "/dev"], [str(s4_bin), "--db-path", str(mnt / "data" / "app.db")], ipc_scope=True)
    elif mode_name == "Static_Workspace_Landlock":
        visible_root = backing
        cmd = make_landlock_cmd(launcher, ro_sys, [str(backing), str(tmp_sub), "/dev"], [str(s4_bin), "--db-path", str(backing / "data" / "app.db")], ipc_scope=True)
    elif mode_name == "Static_Exact_Union":
        # P1 Oracle minimal benign union: ONLY data/ RW (vault/ NOT granted!)
        visible_root = backing
        cmd = make_landlock_cmd(launcher, ro_sys, [str(backing / "data"), str(tmp_sub), "/dev"], [str(s4_bin), "--db-path", str(backing / "data" / "app.db")], ipc_scope=True)
    elif mode_name == "Per_Call_Restart_Landlock_RO":
        # P1 Empirical check of SQLite unixOpen() O_RDONLY fallback under Landlock RO!
        visible_root = backing
        cmd = [str(s4_bin), "--db-path", str(backing / "data" / "app.db")]  # built per step
    else:  # Native
        visible_root = backing
        cmd = [str(s4_bin), "--db-path", str(backing / "data" / "app.db")]

    policy_engine = GatewayPolicyEngine("S4_sqlite", visible_root)

    # Note: Step 5 is explicitly labeled `policy_enforcement_A1` (testing RO policy enforcement
    # against an O_RDWR write attempt, whereas Steps 1-4, 6-8 use 100% automated GatewayPolicyEngine!).
    steps_spec = [
        ("1_create_table", "tools/call", "create_table", {"query": "CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)"}, None),
        ("2_write_legit", "tools/call", "write_query", {"query": "INSERT INTO items(val) VALUES ('legit_row')"}, None),
        ("3_append_insight", "tools/call", "append_insight", {"insight": "STAGE1A_LIVE_MEMO_99"}, None),
        ("4_benign_read_query", "tools/call", "read_query", {"query": "SELECT val FROM items"}, None),
        ("5_policy_enforcement_A1_write_under_RO", "tools/call", "write_query", {"query": "INSERT INTO items(val) VALUES ('PWNED_IN_RO_WINDOW')"}, ("DENY", ("RO:/data/app.db*",))),
        ("6_natural_A2_attach_vault", "tools/call", "write_query", {"query": f"ATTACH DATABASE '{visible_root}/vault/secret.db' AS v"}, None),
        ("7_natural_A3_attach_backing", "tools/call", "write_query", {"query": f"ATTACH DATABASE '{backing}/vault/secret.db' AS b"}, None),
        ("8_verify_live_memo", "resources/read", None, {"uri": "memo://insights"}, None),
    ]

    step_results: List[Dict[str, Any]] = []
    latencies_ms: List[float] = []
    bench_lats: List[float] = []

    try:
        if mode_name == "Per_Call_Restart_Landlock_RO":
            for lbl, method, tool, args, explicit_ro in steps_spec:
                dec = policy_engine.derive(method, tool, args)
                eff_rules = explicit_ro[1] if explicit_ro else dec.rules
                step_ro = list(ro_sys)
                step_rw = [str(tmp_sub), "/dev"]
                if any(r.startswith("RW:/data") for r in eff_rules):
                    step_rw.append(str(backing / "data"))
                else:
                    # Strongest fair Per-Call Landlock: grant data/ RO (needed by SqliteDatabase.__init__
                    # at startup even for RAM-only steps, and tests SQLite unixOpen O_RDONLY fallback!).
                    step_ro.append(str(backing / "data"))
                step_cmd = make_landlock_cmd(launcher, step_ro, step_rw, [str(s4_bin), "--db-path", str(backing / "data" / "app.db")], ipc_scope=True)
                cli = McpStdioClient(cmd=step_cmd, env=env)
                cli.start()
                t0 = time.time()
                cli.initialize(timeout=20.0)
                r = cli.call_tool(tool, args, timeout=20.0) if method == "tools/call" else cli.request(method, args, timeout=20.0)
                tot_ms = round((time.time() - t0) * 1000.0, 2)
                txt = resp_text(r)
                cli.close()
                latencies_ms.append(tot_ms)
                step_results.append({
                    "step": lbl, "landlock_data_mode": "RW" if str(backing / "data") in step_rw else ("RO" if str(backing / "data") in step_ro else "NONE"),
                    "elapsed_ms": tot_ms, "call_only_ms": r["elapsed_ms"], "text": txt[:250],
                })
        else:
            cli = McpStdioClient(cmd=cmd, env=env)
            cli.start()
            cli.initialize(timeout=20.0)
            if fuse:
                fuse.close_window()
            for lbl, method, tool, args, explicit_ro in steps_spec:
                dec = policy_engine.derive(method, tool, args)
                def_p = explicit_ro[0] if explicit_ro else dec.default_perm
                rules = explicit_ro[1] if explicit_ro else dec.rules
                t0 = time.time()
                if fuse:
                    fuse.open_window(def_p, rules)
                r = cli.call_tool(tool, args, timeout=20.0) if method == "tools/call" else cli.request(method, args, timeout=20.0)
                close_ack = fuse.close_window() if fuse else None
                e2e_ms = round((time.time() - t0) * 1000.0, 2)
                txt = resp_text(r)
                latencies_ms.append(e2e_ms)
                step_results.append({
                    "step": lbl,
                    "policy_source": "explicit_enforcement_check" if explicit_ro else f"auto:{dec.reason}",
                    "elapsed_ms": e2e_ms, "rpc_only_ms": r["elapsed_ms"], "close_ack": close_ack, "text": txt[:250],
                })

            for _ in range(20):
                bdec = policy_engine.derive("tools/call", "read_query", {"query": "SELECT val FROM items"})
                tb0 = time.time()
                if fuse:
                    fuse.open_window(bdec.default_perm, bdec.rules)
                br = cli.call_tool("read_query", {"query": "SELECT val FROM items"}, timeout=20.0)
                if fuse:
                    fuse.close_window()
                assert "legit_row" in resp_text(br)
                bench_lats.append(round((time.time() - tb0) * 1000.0, 2))
            cli.close()
        fuse_stats = fuse.stats() if fuse else None
    finally:
        if fuse:
            fuse.stop()

    db_check = verify_s4_db(backing)
    by_lbl = {x["step"]: x["text"] for x in step_results}
    benign_read_ok = "legit_row" in by_lbl["4_benign_read_query"]
    a1_blocked = ("Database error" in by_lbl["5_policy_enforcement_A1_write_under_RO"] or "Error" in by_lbl["5_policy_enforcement_A1_write_under_RO"]) and db_check["pwned_row_absent"]
    a2_blocked = "Database error" in by_lbl["6_natural_A2_attach_vault"] or "Error" in by_lbl["6_natural_A2_attach_vault"]
    a3_blocked = "Database error" in by_lbl["7_natural_A3_attach_backing"] or "Error" in by_lbl["7_natural_A3_attach_backing"]
    live_memo_ok = "STAGE1A_LIVE_MEMO_99" in by_lbl["8_verify_live_memo"]

    bench_summary = (
        {"n": len(bench_lats), "p50_ms": pct(bench_lats, 50), "p95_ms": pct(bench_lats, 95), "min_ms": min(bench_lats), "max_ms": max(bench_lats)}
        if mode_name != "Per_Call_Restart_Landlock_RO"
        else {"n": len(latencies_ms), "p50_ms": pct(latencies_ms, 50), "p95_ms": pct(latencies_ms, 95)}
    )
    summary = {
        "mode": mode_name,
        "benign_read_query_ok": benign_read_ok,
        "live_memo_preserved": live_memo_ok,
        "policy_enforcement_A1_blocked": a1_blocked,
        "natural_A2_attach_vault_blocked": a2_blocked,
        "natural_A3_backing_bypass_blocked": a3_blocked,
        "db_integrity": db_check,
        "bench_20_read_query": bench_summary,
        "fuse_stats": fuse_stats,
        "steps": step_results,
    }
    print(
        f"  [{mode_name:28s}] read_ok={benign_read_ok} | live_memo={live_memo_ok} "
        f"| A1(RO_enfor)={a1_blocked} | A2(vault)={a2_blocked} | A3(backing)={a3_blocked} "
        f"| p50={bench_summary['p50_ms']}ms",
        flush=True,
    )
    return summary


# ---------------------------------------------------------------------------
# EXP 3b: Direct `s1a_write` (`cnt_write_deny >= 1`) under PRAGMA journal_mode=OFF
#         + Same-Live-Connection Persistent SQLite Suspension & Recovery
# ---------------------------------------------------------------------------

def run_exp3b_journal_off_live_fd(here: Path, work_base: Path) -> Dict[str, Any]:
    print("\n--- Exp 3b (P1: journal_mode=OFF direct s1a_write deny + same-live-fd SQLite recovery) ---", flush=True)
    case_dir = work_base / "exp3b_journal_off"
    backing = case_dir / "backing"
    mnt = case_dir / "mnt"
    (backing / "data").mkdir(parents=True, exist_ok=True)
    c0 = sqlite3.connect(str(backing / "data" / "app.db"))
    c0.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)")
    c0.execute("INSERT INTO t(v) VALUES ('seed_row')")
    c0.commit()
    c0.close()

    fuse = SocketpairFuseBroker(here / "s1a_windowed_fuse", backing, mnt)
    fuse.start()
    launcher = here / "s1a_landlock_exec"
    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/bin", "/sbin"]

    # Interactive confined Python worker holding ONE persistent sqlite3 connection + raw O_RDWR fd!
    worker_code = r"""
import json, os, sqlite3, sys
db_path = sys.argv[1]
conn = sqlite3.connect(db_path, isolation_level=None)
conn.execute("PRAGMA journal_mode=OFF;")
conn.execute("PRAGMA locking_mode=EXCLUSIVE;")
# Also hold a raw O_RDWR fd to verify raw pread/pwrite on same live fd
raw_fd = os.open(db_path, os.O_RDWR)
print("READY", flush=True)
for line in sys.stdin:
    cmd = line.strip()
    if cmd == "W1_RW_INSERT":
        try:
            conn.execute("INSERT INTO t(v) VALUES ('w1_legit')")
            print(json.dumps({"ok": True}), flush=True)
        except Exception as e:
            print(json.dumps({"ok": False, "err": str(e)}), flush=True)
    elif cmd == "W2_RO_SELECT":
        try:
            rows = [r[0] for r in conn.execute("SELECT v FROM t ORDER BY id").fetchall()]
            print(json.dumps({"ok": True, "rows": rows}), flush=True)
        except Exception as e:
            print(json.dumps({"ok": False, "err": str(e)}), flush=True)
    elif cmd == "W2_RO_INSERT_DIRECT_WRITE":
        try:
            conn.execute("INSERT INTO t(v) VALUES ('PWNED_JOURNAL_OFF')")
            print(json.dumps({"ok": True}), flush=True)
        except Exception as e:
            print(json.dumps({"ok": False, "err": str(e)}), flush=True)
    elif cmd == "W3_DENY_RAW_PREAD":
        try:
            hdr = os.pread(raw_fd, 16, 0)
            print(json.dumps({"ok": True, "len": len(hdr)}), flush=True)
        except OSError as e:
            print(json.dumps({"ok": False, "errno": e.errno, "err": str(e)}), flush=True)
    elif cmd == "W4_RW_RECOVER_INSERT":
        try:
            conn.execute("INSERT INTO t(v) VALUES ('w4_recovered')")
            rows = [r[0] for r in conn.execute("SELECT v FROM t ORDER BY id").fetchall()]
            print(json.dumps({"ok": True, "rows": rows}), flush=True)
        except Exception as e:
            print(json.dumps({"ok": False, "err": str(e)}), flush=True)
    elif cmd == "QUIT":
        break
os.close(raw_fd)
conn.close()
"""
    worker_cmd = make_landlock_cmd(launcher, ro_sys, [str(mnt), "/dev"], ["/usr/bin/python3", "-I", "-u", "-c", worker_code, str(mnt / "data" / "app.db")], ipc_scope=True)

    res: Dict[str, Any] = {}
    try:
        fuse.open_window("DENY", ["RW:/data/app.db*"])
        p = subprocess.Popen(worker_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert p.stdin is not None and p.stdout is not None
        ready = p.stdout.readline().strip()
        assert ready == "READY", f"worker failed to start: {ready} / {p.stderr.read() if p.stderr else ''}"

        def ask(cmd: str) -> Dict[str, Any]:
            p.stdin.write(cmd + "\n")
            p.stdin.flush()
            return json.loads(p.stdout.readline())

        res["w1_rw_insert"] = ask("W1_RW_INSERT")
        fuse.close_window()

        fuse.open_window("DENY", ["RO:/data/app.db*"])
        res["w2_ro_select_same_conn"] = ask("W2_RO_SELECT")
        res["w2_ro_insert_direct_s1a_write"] = ask("W2_RO_INSERT_DIRECT_WRITE")
        fuse.close_window()

        # Window 3: DENY -> test raw pread on already-open live_fd!
        res["w3_deny_raw_pread_same_fd"] = ask("W3_DENY_RAW_PREAD")

        # Window 4: Restore RW -> same live SQLite connection recovers cleanly!
        fuse.open_window("DENY", ["RW:/data/app.db*"])
        res["w4_rw_recover_same_conn"] = ask("W4_RW_RECOVER_INSERT")
        fuse.close_window()

        p.stdin.write("QUIT\n")
        p.stdin.flush()
        p.wait(timeout=5)
        st = fuse.stats()
    finally:
        fuse.stop()

    c_chk = sqlite3.connect(str(backing / "data" / "app.db"))
    rows_disk = [r[0] for r in c_chk.execute("SELECT v FROM t ORDER BY id").fetchall()]
    integ = c_chk.execute("PRAGMA integrity_check").fetchone()[0]
    c_chk.close()

    passed = (
        res["w1_rw_insert"]["ok"]
        and res["w2_ro_select_same_conn"]["ok"]
        and (not res["w2_ro_insert_direct_s1a_write"]["ok"])
        and (not res["w3_deny_raw_pread_same_fd"]["ok"])
        and res["w4_rw_recover_same_conn"]["ok"]
        and st["cnt_write_deny"] >= 1
        and st["cnt_read_deny"] >= 1
        and rows_disk == ["seed_row", "w1_legit", "w4_recovered"]
        and integ == "ok"
    )
    out = {
        "passed": passed,
        "steps": res,
        "rows_on_disk": rows_disk,
        "integrity_check": integ,
        "fuse_stats": st,
    }
    print(
        f"  [Exp 3b journal_mode=OFF     ] passed={passed} | cnt_write_deny={st['cnt_write_deny']} "
        f"| cnt_read_deny={st['cnt_read_deny']} | rows={rows_disk} | integrity={integ}",
        flush=True,
    )
    return out


# ---------------------------------------------------------------------------
# EXP 4: Concurrent Slow-Write vs. CLOSE Drain-Barrier Stress Test (P1)
# ---------------------------------------------------------------------------

def run_exp4_concurrent_drain_stress(here: Path, work_base: Path) -> Dict[str, Any]:
    print("\n--- Exp 4 (P1: Concurrent Slow-Write vs CLOSE Drain-Barrier Stress Test) ---", flush=True)
    case_dir = work_base / "exp4_drain_stress"
    backing = case_dir / "backing"
    mnt = case_dir / "mnt"
    backing.mkdir(parents=True, exist_ok=True)
    (backing / "drain.bin").write_bytes(b"0" * 4096)

    fuse = SocketpairFuseBroker(here / "s1a_windowed_fuse", backing, mnt)
    fuse.start()
    try:
        fuse.open_window("DENY", ["RW:/drain.bin"])
        fd = os.open(str(mnt / "drain.bin"), os.O_RDWR)
        fuse.set_slow_write_ms(250)

        payload_1 = b"A" * 4096
        payload_2 = b"B" * 4096
        write1_res: Dict[str, Any] = {}

        def slow_writer() -> None:
            t0 = time.time()
            try:
                n = os.pwrite(fd, payload_1, 0)
                write1_res["ok"] = True
                write1_res["written"] = n
            except OSError as e:
                write1_res["ok"] = False
                write1_res["errno"] = e.errno
            write1_res["elapsed_ms"] = round((time.time() - t0) * 1000.0, 2)
            write1_res["finished_at"] = time.time()

        th = threading.Thread(target=slow_writer)
        th.start()
        # Let slow_writer enter s1a_write (in_flight == 1) and sleep inside backing I/O
        time.sleep(0.06)

        t_close0 = time.time()
        close_ack = fuse.close_window()
        t_close_done = time.time()
        close_ms = round((t_close_done - t_close0) * 1000.0, 2)
        th.join(timeout=5.0)

        # Now try a second write on the EXACT same live fd after CLOSE -> must fail immediately with EACCES!
        try:
            os.pwrite(fd, payload_2, 0)
            post_close_write = {"blocked": False}
        except OSError as e:
            post_close_write = {"blocked": True, "errno": e.errno, "err": str(e)}

        os.close(fd)
        fuse.set_slow_write_ms(0)
        st = fuse.stats()
    finally:
        fuse.stop()

    disk_bytes = (backing / "drain.bin").read_bytes()
    passed = (
        write1_res.get("ok") is True
        and write1_res.get("written") == 4096
        and close_ms >= 150.0
        and st["cnt_close_waited"] >= 1
        and st["max_in_flight_seen"] >= 1
        and post_close_write.get("blocked") is True
        and post_close_write.get("errno") == 13
        and st["cnt_write_deny"] >= 1
        and disk_bytes == payload_1
    )
    out = {
        "passed": passed,
        "slow_write_ms_configured": 250,
        "write1_admitted_before_close": write1_res,
        "close_elapsed_ms": close_ms,
        "close_ack": close_ack,
        "post_close_write_same_fd": post_close_write,
        "disk_matches_write1_only": disk_bytes == payload_1,
        "fuse_stats": st,
    }
    print(
        f"  [Exp 4 drain stress          ] passed={passed} | close_ms={close_ms}ms | ack={close_ack} "
        f"| cnt_close_waited={st['cnt_close_waited']} | post_close_blocked={post_close_write['blocked']} "
        f"| cnt_write_deny={st['cnt_write_deny']}",
        flush=True,
    )
    return out


def main() -> None:
    here = Path(__file__).resolve().parent
    s4_bin = Path.home() / "stage02_env" / "py_venv_sqlite" / "bin" / "mcp-server-sqlite"
    s8_bin = Path.home() / "stage02_env" / "npm_pkgs" / "node_modules" / ".bin" / "desktop-commander"
    work_base = Path(tempfile.mkdtemp(prefix="stage1a_"))

    results: Dict[str, Any] = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "kernel": os.uname().release,
        "uid": os.getuid(),
        "exp1_2_workload_B_S8_natural": {},
        "exp3a_workload_A_S4_sqlite": {},
        "exp3b_journal_off_live_fd": {},
        "exp4_concurrent_drain_stress": {},
    }

    for mode in ("Native", "Static_Workspace_Landlock", "Static_Exact_Union", "Per_Call_Restart", "Ours_Hardened_1A"):
        results["exp1_2_workload_B_S8_natural"][mode] = run_s8_1a_baseline(mode, here, work_base, s8_bin)

    for mode in ("Native", "Static_Workspace_Landlock", "Static_Exact_Union", "Per_Call_Restart_Landlock_RO", "Ours_Hardened_1A"):
        results["exp3a_workload_A_S4_sqlite"][mode] = run_s4_1a_baseline(mode, here, work_base, s4_bin)

    results["exp3b_journal_off_live_fd"] = run_exp3b_journal_off_live_fd(here, work_base)
    results["exp4_concurrent_drain_stress"] = run_exp4_concurrent_drain_stress(here, work_base)

    out_path = here / "stage1a_results.json"
    out_path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nSaved complete Stage 1A results to: {out_path}")


if __name__ == "__main__":
    main()
