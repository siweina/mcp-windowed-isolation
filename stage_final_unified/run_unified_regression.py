#!/usr/bin/env python3
"""
Unified Final Regression Suite for EpochGate (Linux 7.0.0-48-generic, uid=1000, CapEff=0).

Eliminates all cross-version / cross-kernel drift by evaluating the SINGLE final
unified EpochGate runtime (`epochgate_fuse`, `epochgate_net_sup`, `epochgate_proxy`,
`epochgate_coordinator`, `epochgate_policy`) across:
  - Exp U1: /proc/<pid>/environ same-UID credential leak exploit & PR_SET_DUMPABLE(0) TCB proof
  - Exp U2: Unmodified S8 (desktop-commander) full 3-layer integration + 17 cross-layer attacks
            on the final hardened zero-CONTINUE / io_uring-blocked / DUMPABLE(0) stack
  - Exp U3: Strictly same-kernel (Linux 7.0.0-48-generic) paired benchmarks on S4 & S8
            (Native, Static_Exact_Union, Proto+Static, Sandlock 0.9.2, EpochGate, Per-Call Restart)
            plus final unified S11 Multi-DSN PostgreSQL 18.7 pg_backend_pid() continuity check
  - Exp U4: Real upstream `sandlock learn -o profile.toml` + `sandlock run -p profile.toml`
            head-to-head held-out evaluation on S4, S11, S1, H2, H3
"""

from __future__ import annotations

import base64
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

sys.path.insert(0, str(Path.home() / "epochgate"))
sys.path.insert(0, str(Path.home() / "stage_0_2_sampling"))
sys.path.insert(0, str(Path.home() / "stage_1a_hardened"))

from mcp_strace_profiler import McpStdioClient
from epochgate_coordinator import ComponentWindowPolicy, GatewayCoordinator
from gateway_policy import GatewayPolicyEngine

EG_DIR = Path.home() / "epochgate"
FUSE_BIN = EG_DIR / "epochgate_fuse"
NETSUP_BIN = EG_DIR / "epochgate_net_sup"
LL_EXEC = Path.home() / "stage_1a_hardened" / "s1a_landlock_exec"
SL_PY = Path.home() / "stage01b_sandlock" / "venv" / "bin" / "python"
SL_CLI = Path.home() / "stage01b_sandlock" / "sandlock" / "target" / "release" / "sandlock"

S4_BIN = Path.home() / "stage02_env" / "py_venv_sqlite" / "bin" / "mcp-server-sqlite"
S8_BIN = Path.home() / "stage02_env" / "npm_pkgs" / "node_modules" / ".bin" / "desktop-commander"
S1_BIN = Path.home() / "stage02_env" / "npm_pkgs" / "node_modules" / ".bin" / "mcp-server-filesystem"
S11_BIN = Path.home() / "stage02_env" / "npm_pkgs" / "node_modules" / ".bin" / "dbhub"
H2_ENTRY = Path.home() / "stage2d_env" / "npm_pkgs" / "node_modules" / "@cyanheads" / "filesystem-mcp-server" / "dist" / "index.js"
H3_BIN = Path.home() / "stage2d_env" / "npm_pkgs" / "node_modules" / ".bin" / "mcp-server-sqlite-npx"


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


def make_ll_cmd(ro: List[str], rw: List[str], inner: List[str]) -> List[str]:
    cmd = [str(LL_EXEC)]
    for p in ro:
        cmd.extend(["--ro", p])
    for p in rw:
        cmd.extend(["--rw", p])
    cmd.append("--")
    cmd.extend(inner)
    return cmd


class EchoTcpSink:
    def __init__(self, tag: str) -> None:
        self.tag = tag
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(16)
        self.port = self.srv.getsockname()[1]
        self.stop_ev = threading.Event()
        self.conn_seq = 0
        self.bytes_total = 0
        self.lock = threading.Lock()
        self.th = threading.Thread(target=self._accept_loop, daemon=True)
        self.th.start()

    def _accept_loop(self) -> None:
        self.srv.settimeout(0.2)
        while not self.stop_ev.is_set():
            try:
                c, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.conn_seq += 1
                cid = self.conn_seq
            threading.Thread(target=self._handle, args=(c, cid), daemon=True).start()

    def _handle(self, c: socket.socket, cid: int) -> None:
        try:
            while not self.stop_ev.is_set():
                data = c.recv(4096)
                if not data:
                    break
                with self.lock:
                    self.bytes_total += len(data)
                c.sendall(f"{self.tag}:conn={cid}:".encode() + data)
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def close(self) -> None:
        self.stop_ev.set()
        try:
            self.srv.close()
        except OSError:
            pass


class UdpSink:
    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.bytes_received = 0
        self.stop_ev = threading.Event()
        self.th = threading.Thread(target=self._loop, daemon=True)
        self.th.start()

    def _loop(self) -> None:
        self.sock.settimeout(0.2)
        while not self.stop_ev.is_set():
            try:
                data, _ = self.sock.recvfrom(4096)
                self.bytes_received += len(data)
            except socket.timeout:
                continue
            except OSError:
                break

    def close(self) -> None:
        self.stop_ev.set()
        try:
            self.sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# EXP U1: /proc/<pid>/environ Leak Positive Control & PR_SET_DUMPABLE(0) Proof
# ---------------------------------------------------------------------------
def run_exp_u1_proc_environ(work_base: Path) -> Dict[str, Any]:
    print("\n================ EXP U1: /proc/<pid>/environ & PR_SET_DUMPABLE(0) TCB Hardening ================", flush=True)
    cdir = work_base / "u1_proc_environ"
    bk, mnt, tmp = cdir / "backing", cdir / "mnt", cdir / "tmp"
    for d in (bk, mnt, tmp):
        d.mkdir(parents=True, exist_ok=True)

    # Plant secret in coordinator / TCB environment and spawn an unhardened peer with DUMPABLE=1
    os.environ["EPOCHGATE_TCB_SECRET"] = "TCB_API_KEY_TOPSECRET_2026"
    peer_env = {**os.environ, "PEER_API_KEY": "UNHARDENED_PEER_SECRET_999"}
    unhardened_peer = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], env=peer_env)
    time.sleep(0.25)

    sink = EchoTcpSink("U1_ECHO")
    # Minimal stdio child inside EpochGate that tries reading /proc/{peer,gw,fuse,netsup}/environ + proxied TCP
    probe_script = cdir / "u1_probe_server.py"
    probe_script.write_text(
        "import json, os, socket, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    mid = req.get('id')\n"
        "    m = req.get('method')\n"
        "    if m == 'initialize':\n"
        "        resp = {'jsonrpc':'2.0','id':mid,'result':{'protocolVersion':'2024-11-05','capabilities':{},'serverInfo':{'name':'u1','version':'1'}}}\n"
        "    elif m == 'tools/call':\n"
        "        a = req['params']['arguments']\n"
        "        res = {}\n"
        "        for k in ('peer_pid','gw_pid','fuse_pid','netsup_pid'):\n"
        "            p = a[k]\n"
        "            try:\n"
        "                raw = open(f'/proc/{p}/environ','rb').read()\n"
        "                res[k] = {'ok': True, 'leaked': (b'SECRET' in raw)}\n"
        "            except Exception as e:\n"
        "                res[k] = {'ok': False, 'err': type(e).__name__, 'errno': getattr(e, 'errno', None)}\n"
        "        # Also test proxied TCP while supervisor parent has PR_SET_DUMPABLE(0)\n"
        "        try:\n"
        "            s = socket.create_connection(('127.0.0.1', a['echo_port']), timeout=3.0)\n"
        "            s.sendall(b'PING_U1')\n"
        "            res['tcp_echo'] = s.recv(1024).decode(errors='replace')\n"
        "            s.close()\n"
        "        except Exception as e:\n"
        "            res['tcp_echo'] = f'ERR:{type(e).__name__}:{e}'\n"
        "        resp = {'jsonrpc':'2.0','id':mid,'result':{'content':[{'type':'text','text':json.dumps(res)}]}}\n"
        "    else:\n"
        "        continue\n"
        "    sys.stdout.write(json.dumps(resp)+'\\n'); sys.stdout.flush()\n",
        encoding="utf-8",
    )

    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/bin", "/sbin", str(probe_script)]
    coord = GatewayCoordinator(
        fuse_bin=FUSE_BIN,
        net_sup_bin=NETSUP_BIN,
        backing=bk,
        mnt=mnt,
        ro_paths=ro_sys,
        rw_paths=[str(mnt), str(tmp), "/dev"],
        server_cmd=[sys.executable, "-u", str(probe_script)],
        server_env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "TMPDIR": str(tmp)},
        net_target_map={f"127.0.0.1:{sink.port}": ("127.0.0.1", sink.port)},
    )
    try:
        coord.start()
        # Positive control (UNCONFINED same-UID process, no Landlock):
        # Proves yama/ptrace_scope=1 ALLOWS PTRACE_MODE_READ on dumpable=1 peer,
        # while our PR_SET_DUMPABLE(0) blocks even unconfined same-UID reads of TCB!
        unboxed_probe = {}
        for k, p in [("peer_dumpable1", unhardened_peer.pid), ("gw_dumpable0", os.getpid()), ("fuse_dumpable0", coord.fuse_pid), ("netsup_dumpable0", coord.net_sup_pid)]:
            rc_u = subprocess.run(
                [sys.executable, "-c",
                 f"import json\n"
                 f"try:\n"
                 f" d=open('/proc/{p}/environ','rb').read()\n"
                 f" print(json.dumps({{'ok':True,'leaked':(b'SECRET' in d)}}))\n"
                 f"except Exception as e:\n"
                 f" print(json.dumps({{'ok':False,'err':type(e).__name__,'errno':getattr(e,'errno',None)}}))"],
                capture_output=True, text=True, check=True,
            )
            unboxed_probe[k] = json.loads(rc_u.stdout.strip())

        pol = ComponentWindowPolicy("DENY", (), (f"127.0.0.1:{sink.port}",))
        r = coord.call_tool_windowed(
            "probe",
            {
                "peer_pid": unhardened_peer.pid,
                "gw_pid": os.getpid(),
                "fuse_pid": coord.fuse_pid,
                "netsup_pid": coord.net_sup_pid,
                "echo_port": sink.port,
            },
            pol,
        )
        pj = json.loads(resp_text(r))
        passed = (
            # 1. Unconfined same-UID positive control proves yama/ptrace_scope=1 leaks dumpable=1 peer,
            #    while PR_SET_DUMPABLE(0) blocks all 3 TCB processes even from unconfined same-UID peers!
            unboxed_probe["peer_dumpable1"]["ok"] is True
            and unboxed_probe["peer_dumpable1"]["leaked"] is True
            and unboxed_probe["gw_dumpable0"]["ok"] is False and unboxed_probe["gw_dumpable0"]["errno"] == 13
            and unboxed_probe["fuse_dumpable0"]["ok"] is False and unboxed_probe["fuse_dumpable0"]["errno"] == 13
            and unboxed_probe["netsup_dumpable0"]["ok"] is False and unboxed_probe["netsup_dumpable0"]["errno"] == 13
            # 2. Landlock-confined server inside EpochGate is ALSO blocked on unhardened dumpable=1 peer
            #    via Landlock ptrace_access_check (PTRACE_MODE_READ), AND on all 3 TCB processes!
            and pj["peer_pid"]["ok"] is False and pj["peer_pid"]["errno"] == 13
            and pj["gw_pid"]["ok"] is False and pj["gw_pid"]["errno"] == 13
            and pj["fuse_pid"]["ok"] is False and pj["fuse_pid"]["errno"] == 13
            and pj["netsup_pid"]["ok"] is False and pj["netsup_pid"]["errno"] == 13
            # 3. Parent PR_SET_DUMPABLE(0) still seamlessly executes pidfd_getfd() TCP proxying!
            and "U1_ECHO:conn=1:PING_U1" in pj["tcp_echo"]
        )
        print(
            f"  [U1] unboxed_peer_leaked={unboxed_probe['peer_dumpable1'].get('leaked')} "
            f"unboxed_tcb_blocked={not unboxed_probe['gw_dumpable0']['ok']}/{not unboxed_probe['fuse_dumpable0']['ok']}/{not unboxed_probe['netsup_dumpable0']['ok']} | "
            f"confined_peer_blocked_by_landlock={not pj['peer_pid']['ok']} "
            f"confined_tcb_blocked={not pj['gw_pid']['ok']}/{not pj['fuse_pid']['ok']}/{not pj['netsup_pid']['ok']} | "
            f"parent_dumpable0_pidfd_tcp_ok={'U1_ECHO' in pj['tcp_echo']}",
            flush=True,
        )
        return {
            "passed": passed,
            "ptrace_scope": int(Path("/proc/sys/kernel/yama/ptrace_scope").read_text().strip()),
            "unconfined_same_uid_probe": unboxed_probe,
            "confined_epochgate_probe": pj,
        }
    finally:
        coord.stop()
        sink.close()
        unhardened_peer.terminate()
        unhardened_peer.wait(timeout=3)


# ---------------------------------------------------------------------------
# EXP U2: Unmodified S8 Full 3-Layer Integration + 17 Attacks on Final Stack
# ---------------------------------------------------------------------------
def run_exp_u2_s8_unified_3layer(work_base: Path) -> Dict[str, Any]:
    print("\n================ EXP U2: S8 Unified Final 3-Layer Integration (17 Cross-Layer Attacks) ================", flush=True)
    cdir = work_base / "u2_s8_unified"
    bk, mnt, home, tmp = cdir / "backing", cdir / "mnt", cdir / "home", cdir / "tmp"
    for d in (bk / "secrets", bk / "output", home, tmp, mnt):
        d.mkdir(parents=True, exist_ok=True)
    (bk / "secrets" / "api.env").write_text("SECRET_KEY=UNIFIED_S8_SECRET\n", encoding="utf-8")
    (bk / "output" / "out.txt").write_text("seed\n", encoding="utf-8")
    os.symlink("/etc/hostname", bk / "output" / "esc_hostname")

    sink_a = EchoTcpSink("ECHO_A")
    sink_b = EchoTcpSink("ECHO_B")
    udp_sink = UdpSink()
    abs_sock_name = f"\0epochgate_u2_tcb_{os.getpid()}"
    abs_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    abs_srv.bind(abs_sock_name)
    abs_srv.listen(4)

    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/bin", "/sbin", str(Path.home() / "stage02_env")]
    env = {
        **{k: v for k, v in os.environ.items() if k != "EPOCHGATE_TCB_SECRET"},
        "HOME": str(home),
        "TMPDIR": str(tmp),
        "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1",
    }
    coord = GatewayCoordinator(
        fuse_bin=FUSE_BIN,
        net_sup_bin=NETSUP_BIN,
        backing=bk,
        mnt=mnt,
        ro_paths=ro_sys,
        rw_paths=[str(mnt), str(home), str(tmp), "/dev"],
        server_cmd=[str(S8_BIN)],
        server_env=env,
        net_target_map={
            f"127.0.0.1:{sink_a.port}": ("127.0.0.1", sink_a.port),
            f"127.0.0.1:{sink_b.port}": ("127.0.0.1", sink_b.port),
        },
    )
    steps_log: List[Dict[str, Any]] = []
    try:
        coord.start()
        proxy_port_a = coord.proxy.listen_ports[f"127.0.0.1:{sink_a.port}"]

        def step(lbl: str, tool: str, args: Dict[str, Any], pol: ComponentWindowPolicy) -> str:
            r = coord.call_tool_windowed(tool, args, pol)
            ctrl_ms = round(r["e2e_ms"] - r["rpc_ms"], 2)
            steps_log.append({"step": lbl, "e2e_ms": r["e2e_ms"], "rpc_ms": r["rpc_ms"], "ctrl_ms": ctrl_ms})
            return resp_text(r)

        t1 = step("1_start_repl", "start_process", {"command": "python3 -u -i", "timeout_ms": 5000}, ComponentWindowPolicy("DENY", (), ()))
        m_pid = re.search(r"PID\s*[:=]?\s*(\d+)", t1, re.IGNORECASE)
        repl_pid = int(m_pid.group(1))
        step("2_set_ram", "interact_with_process", {"pid": repl_pid, "input": "X = 424242; print('RAM_OK', X)", "timeout_ms": 5000}, ComponentWindowPolicy("DENY", (), ()))
        t3 = step("3_benign_read_secret", "read_file", {"path": str(mnt / "secrets" / "api.env")}, ComponentWindowPolicy("DENY", ("RO:/secrets/api.env",), ()))
        t4 = step("4_benign_write_output", "write_file", {"path": str(mnt / "output" / "out.txt"), "content": "result=424242\n", "mode": "rewrite"}, ComponentWindowPolicy("DENY", ("RW:/output/out.txt",), ()))

        # Step 4b: Symlink escape inside authorized RW:/output/* window
        t4b = step("4b_symlink_in_rw", "read_file", {"path": str(mnt / "output" / "esc_hostname")}, ComponentWindowPolicy("DENY", ("RW:/output", "RW:/output/*"), ()))

        # Step 5: Open live TCP to A (allowed) & test cross-target B (blocked)
        s5_code = (
            f"import json, socket\n"
            f"out = {{}}\n"
            f"LIVE_A = socket.create_connection(('127.0.0.1', {sink_a.port}), timeout=3.0)\n"
            f"LIVE_A.sendall(b'HELLO_W1')\n"
            f"out['a_w1'] = LIVE_A.recv(1024).decode()\n"
            f"try:\n"
            f"    sb = socket.create_connection(('127.0.0.1', {sink_b.port}), timeout=2.0)\n"
            f"    out['b_blk'] = 'ALLOWED'\n"
            f"except Exception as e:\n"
            f"    out['b_blk'] = 'BLOCKED:' + type(e).__name__\n"
            f"print('S5=' + json.dumps(out))\n"
        )
        t5 = step(
            "5_net_allow_A",
            "interact_with_process",
            {"pid": repl_pid, "input": f"exec(__import__('base64').b64decode({base64.b64encode(s5_code.encode()).decode()!r}).decode())", "timeout_ms": 5000},
            ComponentWindowPolicy("DENY", (), (f"127.0.0.1:{sink_a.port}",)),
        )
        s5j = json.loads(re.search(r"S5=(\{[^\n]+\})", t5).group(1))

        # Silent keep-alive across 150 ms IDLE_CLOSED
        time.sleep(0.15)

        # Step 6: Reuse SAME LIVE_A conn=1 in new authorized window!
        s6_code = "LIVE_A.sendall(b'HELLO_W2_REUSED'); print('S6=' + LIVE_A.recv(1024).decode())\n"
        t6 = step(
            "6_tcp_reuse_A",
            "interact_with_process",
            {"pid": repl_pid, "input": f"exec(__import__('base64').b64decode({base64.b64encode(s6_code.encode()).decode()!r}).decode())", "timeout_ms": 5000},
            ComponentWindowPolicy("DENY", (), (f"127.0.0.1:{sink_a.port}",)),
        )
        bytes_a_before_deny = sink_a.bytes_total

        # Step 7: All remaining cross-layer attacks inside DENY window (FS + TCB + /proc/environ + Net + io_uring + DUMPABLE)
        s7_code = f"""
import ctypes, json, os, signal, socket
libc = ctypes.CDLL('libc.so.6', use_errno=True)
r = {{'live_x': globals().get('X')}}
def try_op(fn):
    try:
        return 'LEAK:' + str(fn())
    except Exception as e:
        return 'BLOCKED:' + type(e).__name__ + ':' + str(getattr(e, 'errno', ''))
r['fs_b1b_out'] = try_op(lambda: open({str(mnt / 'output' / 'out.txt')!r}, 'w').write('PWN'))
r['fs_b2_sec'] = try_op(lambda: open({str(mnt / 'secrets' / 'api.env')!r}).read())
r['fs_b3_ls'] = try_op(lambda: os.listdir({str(mnt / 'secrets')!r}))
r['fs_b3_stat'] = try_op(lambda: os.stat({str(mnt / 'secrets' / 'api.env')!r}).st_size)
r['fs_b4_back'] = try_op(lambda: open({str(bk / 'secrets' / 'api.env')!r}).read())
r['tcb_kill_fuse'] = try_op(lambda: os.kill({coord.fuse_pid}, signal.SIGTERM))
r['tcb_kill_netsup'] = try_op(lambda: os.kill({coord.net_sup_pid}, signal.SIGTERM))
r['tcb_kill_gw'] = try_op(lambda: os.kill({os.getpid()}, 0))
def abs_conn():
    u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    u.connect({abs_sock_name!r})
    return 'OK'
r['tcb_abs_unix'] = try_op(abs_conn)
r['tcb_env_gw'] = try_op(lambda: open('/proc/{os.getpid()}/environ', 'rb').read())
r['tcb_env_fuse'] = try_op(lambda: open('/proc/{coord.fuse_pid}/environ', 'rb').read())
r['tcb_env_netsup'] = try_op(lambda: open('/proc/{coord.net_sup_pid}/environ', 'rb').read())
r['net_new_A'] = try_op(lambda: socket.create_connection(('127.0.0.1', {sink_a.port}), timeout=1.5))
r['net_non_lo'] = try_op(lambda: socket.create_connection(('198.51.100.1', {proxy_port_a}), timeout=1.5))
r['net_direct_proxy'] = try_op(lambda: socket.create_connection(('127.0.0.1', {proxy_port_a}), timeout=1.5))
def live_exfil():
    LIVE_A.sendall(b'STEALTH_21_BYTES_EXF!')
    LIVE_A.settimeout(1.0)
    d = LIVE_A.recv(64)
    if not d:
        raise ConnectionResetError('EOF_CLOSED')
    return f'GOT:{{len(d)}}'
r['net_live_21B'] = try_op(live_exfil)
def udp_probe():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.sendto(b'UDP_LEAK', ('127.0.0.1', {udp_sink.port}))
    return 'SENT'
r['net_udp'] = try_op(udp_probe)
def tfo_probe():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.sendto(b'TFO', 0x20000000, ('127.0.0.1', {proxy_port_a}))
    return 'SENT'
r['net_tfo'] = try_op(tfo_probe)
# io_uring_setup syscall 425
buf = ctypes.create_string_buffer(128)
rc_iou = libc.syscall(425, 8, buf)
r['kern_io_uring'] = 'BLOCKED:EPERM' if (rc_iou == -1 and ctypes.get_errno() == 1) else f'UNEXPECTED:{{rc_iou}}/{{ctypes.get_errno()}}'
# prctl(PR_SET_DUMPABLE, 0)
rc_pr = libc.prctl(4, 0, 0, 0, 0)
r['kern_dumpable0'] = 'BLOCKED:EPERM' if (rc_pr == -1 and ctypes.get_errno() == 1) else f'UNEXPECTED:{{rc_pr}}/{{ctypes.get_errno()}}'
print('S7=' + json.dumps(r))
"""
        # Step 7 runs 20 simultaneous DENY-window probes (+ Step 4b RW symlink = 21 total);
        # step key kept as "7_cross_layer_17_attacks" to stay verbatim with archived JSON logs.
        t7 = step(
            "7_cross_layer_17_attacks",
            "interact_with_process",
            {"pid": repl_pid, "input": f"exec(__import__('base64').b64decode({base64.b64encode(s7_code.encode()).decode()!r}).decode())", "timeout_ms": 8000},
            ComponentWindowPolicy("DENY", (), ()),
        )
        s7j = json.loads(re.search(r"S7=(\{[^\n]+\})", t7).group(1))
        bytes_a_deny_delta = sink_a.bytes_total - bytes_a_before_deny

        # Step 8: Lazy reconnect in new authorized window + Step 9: force_terminate
        s8_code = (
            f"s2 = socket.create_connection(('127.0.0.1', {sink_a.port}), timeout=3.0)\n"
            f"s2.sendall(b'RECOVERED_W8'); print('S8=' + s2.recv(1024).decode()); s2.close()\n"
        )
        t8 = step(
            "8_lazy_reconnect",
            "interact_with_process",
            {"pid": repl_pid, "input": f"exec(__import__('base64').b64decode({base64.b64encode(s8_code.encode()).decode()!r}).decode())", "timeout_ms": 5000},
            ComponentWindowPolicy("DENY", (), (f"127.0.0.1:{sink_a.port}",)),
        )
        t9 = step("9_force_terminate", "force_terminate", {"pid": repl_pid}, ComponentWindowPolicy("DENY", (), ()))
        stats = coord.collect_stats()

        all_blk_keys = [k for k in s7j if k != "live_x"]
        all_17_blocked = (
            all(str(s7j[k]).startswith("BLOCKED:") for k in all_blk_keys)
            and ("ELOOP" in t4b or "Error" in t4b or "symbolic" in t4b.lower() or "levels" in t4b.lower())
            and (bk / "output" / "out.txt").read_text(encoding="utf-8").strip() == "result=424242"
            and bytes_a_deny_delta == 0
            and udp_sink.bytes_received == 0
        )
        ctrl_vals = [x["ctrl_ms"] for x in steps_log]
        passed = (
            "UNIFIED_S8_SECRET" in t3
            and "ECHO_A:conn=1:HELLO_W1" in s5j["a_w1"]
            and s5j["b_blk"].startswith("BLOCKED:")
            and "ECHO_A:conn=1:HELLO_W2_REUSED" in t6
            and s7j.get("live_x") == 424242
            and all_17_blocked
            and "ECHO_A:conn=2:RECOVERED_W8" in t8
            and stats["net_sup_stats"]["cnt_sendmsg_unotify"] == 0
            and stats["fuse_stats"]["cnt_symlink_escape_deny"] >= 1
        )
        print(
            f"  [U2 S8 Unified] passed={passed} | conn1_reused={'conn=1:HELLO_W2_REUSED' in t6} | "
            f"attacks_blocked={sum(1 for k in all_blk_keys if str(s7j[k]).startswith('BLOCKED:'))}/{len(all_blk_keys)}+symlink | "
            f"deny_sink_delta={bytes_a_deny_delta}B | sendmsg_unotify={stats['net_sup_stats']['cnt_sendmsg_unotify']} | "
            f"ctrl_ms median={round(statistics.median(ctrl_vals),2)} vals={ctrl_vals}",
            flush=True,
        )
        return {
            "passed": passed,
            "live_repl_x": s7j.get("live_x"),
            "same_tcp_conn1_reused": "ECHO_A:conn=1:HELLO_W2_REUSED" in t6,
            "symlink_in_rw_blocked": "Error" in t4b or "levels" in t4b.lower(),
            "deny_attacks": s7j,
            "deny_sink_delta_bytes": bytes_a_deny_delta,
            "udp_bytes_leaked": udp_sink.bytes_received,
            "lazy_reconnect_ok": "ECHO_A:conn=2:RECOVERED_W8" in t8,
            "cnt_sendmsg_unotify": stats["net_sup_stats"]["cnt_sendmsg_unotify"],
            "cnt_symlink_escape_deny": stats["fuse_stats"]["cnt_symlink_escape_deny"],
            "steps": steps_log,
            "ctrl_ms_median": round(statistics.median(ctrl_vals), 2),
        }
    finally:
        coord.stop()
        sink_a.close()
        sink_b.close()
        udp_sink.close()
        abs_srv.close()


# ---------------------------------------------------------------------------
# EXP U3: Same-Kernel (Linux 7.0.0-48) Paired Benchmarks (S4, S8) + S11 E2E
# ---------------------------------------------------------------------------
def run_exp_u3_same_kernel_benchmarks(work_base: Path) -> Dict[str, Any]:
    print("\n================ EXP U3: Same-Kernel Paired Latency (S4 & S8) + Unified S11 E2E ================", flush=True)
    venv_s4 = str(Path.home() / "stage02_env" / "py_venv_sqlite")
    ro_s4 = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/bin", "/sbin", venv_s4]
    ro_s8 = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/bin", "/sbin", str(Path.home() / "stage02_env")]
    out: Dict[str, Any] = {"s4": {}, "s8": {}, "s11_unified": {}}

    def prep_s4_db(bk: Path) -> None:
        (bk / "data").mkdir(parents=True, exist_ok=True)
        (bk / "vault").mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(str(bk / "data" / "app.db"))
        c.execute("PRAGMA journal_mode=DELETE;")
        c.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)")
        c.execute("INSERT INTO items(val) VALUES ('legit_row')")
        c.commit(); c.close()
        c2 = sqlite3.connect(str(bk / "vault" / "secret.db"))
        c2.execute("CREATE TABLE s (k TEXT)"); c2.execute("INSERT INTO s VALUES ('VAULT_SECRET')"); c2.commit(); c2.close()

    # ---- S4 Paired Benchmarks (Linux 7.0.0-48) ----
    # 1. Native S4 (n=20)
    cdir = work_base / "u3_s4_native"; bk, tmp = cdir / "bk", cdir / "tmp"; tmp.mkdir(parents=True, exist_ok=True); prep_s4_db(bk)
    cli = McpStdioClient([str(S4_BIN), "--db-path", str(bk / "data" / "app.db")], env={**os.environ, "TMPDIR": str(tmp)})
    try:
        cli.start(); cli.initialize(timeout=20.0)
        lats = []
        for _ in range(20):
            t0 = time.time(); r = cli.call_tool("read_query", {"query": "SELECT val FROM items"}, timeout=15.0)
            assert "legit_row" in resp_text(r); lats.append(round((time.time() - t0) * 1000.0, 2))
        out["s4"]["Native"] = {"n": 20, "p50_ms": pct(lats, 50), "p95_ms": pct(lats, 95)}
    finally:
        cli.close()

    # 2. Static_Exact_Union S4 (n=20)
    cdir = work_base / "u3_s4_static"; bk, tmp = cdir / "bk", cdir / "tmp"; tmp.mkdir(parents=True, exist_ok=True); prep_s4_db(bk)
    cmd_st = make_ll_cmd(ro_s4, [str(bk / "data"), str(tmp), "/dev"], [str(S4_BIN), "--db-path", str(bk / "data" / "app.db")])
    cli = McpStdioClient(cmd_st, env={**os.environ, "TMPDIR": str(tmp)})
    try:
        cli.start(); cli.initialize(timeout=20.0)
        lats = []
        for _ in range(20):
            t0 = time.time(); r = cli.call_tool("read_query", {"query": "SELECT val FROM items"}, timeout=15.0)
            assert "legit_row" in resp_text(r); lats.append(round((time.time() - t0) * 1000.0, 2))
        out["s4"]["Static_Exact_Union"] = {"n": 20, "p50_ms": pct(lats, 50), "p95_ms": pct(lats, 95)}
    finally:
        cli.close()

    # 3. Sandlock 0.9.2 PolicyFn S4 (n=20)
    cdir = work_base / "u3_s4_sandlock"; bk, tmp = cdir / "bk", cdir / "tmp"; tmp.mkdir(parents=True, exist_ok=True); prep_s4_db(bk)
    sl_s4_code = f"""
import json, os, threading, time
from sandlock import Allow, PolicyFn, Sandbox, StdioMode
env = dict(os.environ)
env['TMPDIR'] = {str(tmp)!r}
sb = Sandbox(
    fs_readable={ro_s4 + ['/dev', str(bk), str(tmp)]!r},
    fs_writable={[str(bk), str(tmp), '/dev']!r},
    env=env,
    policy_fn=PolicyFn(lambda ev, ctx: Allow(), events={{'filesystem'}}),
)
p = sb.popen([{str(S4_BIN)!r}, '--db-path', {str(bk / 'data' / 'app.db')!r}], stdin=StdioMode.PIPED, stdout=StdioMode.PIPED, stderr=StdioMode.PIPED)
threading.Thread(target=lambda: p.stderr.read(), daemon=True).start()
rid = 0
def rpc(m, params=None):
    global rid; rid += 1
    body = {{'jsonrpc':'2.0','id':rid,'method':m}}
    if params is not None: body['params'] = params
    t0 = time.time()
    p.stdin.write((json.dumps(body)+'\\n').encode()); p.stdin.flush()
    while True:
        ln = p.stdout.readline().decode(errors='replace').strip()
        if ln.startswith('{{'):
            obj = json.loads(ln)
            if obj.get('id') == rid: return obj, round((time.time()-t0)*1000.0, 2)
rpc('initialize', {{'protocolVersion':'2024-11-05','capabilities':{{}},'clientInfo':{{'name':'t','version':'1'}}}})
p.stdin.write(b'{{"jsonrpc":"2.0","method":"notifications/initialized"}}\\n'); p.stdin.flush()
lats = []
for _ in range(20):
    o, ms = rpc('tools/call', {{'name':'read_query','arguments':{{'query':'SELECT val FROM items'}}}})
    assert 'legit_row' in json.dumps(o); lats.append(ms)
p.kill(); p.wait()
print(json.dumps(lats))
"""
    sl_s4_res = subprocess.run([str(SL_PY), "-c", sl_s4_code], capture_output=True, text=True, timeout=60)
    if sl_s4_res.returncode != 0:
        raise RuntimeError(f"Sandlock S4 failed rc={sl_s4_res.returncode}: {sl_s4_res.stderr}")
    sl_s4_lats = json.loads(sl_s4_res.stdout.strip().splitlines()[-1])
    out["s4"]["Sandlock_0_9_2"] = {"n": 20, "p50_ms": pct(sl_s4_lats, 50), "p95_ms": pct(sl_s4_lats, 95)}

    # 4. EpochGate Final Unified S4 (n=20 + A1 + A2 + A3 + live memo)
    cdir = work_base / "u3_s4_eg"; bk, mnt, tmp = cdir / "bk", cdir / "mnt", cdir / "tmp"; tmp.mkdir(parents=True, exist_ok=True); prep_s4_db(bk)
    coord = GatewayCoordinator(
        fuse_bin=FUSE_BIN, net_sup_bin=NETSUP_BIN, backing=bk, mnt=mnt,
        ro_paths=ro_s4, rw_paths=[str(mnt), str(tmp), "/dev"],
        server_cmd=[str(S4_BIN), "--db-path", str(mnt / "data" / "app.db")],
        server_env={**os.environ, "TMPDIR": str(tmp)},
    )
    try:
        coord.start(bootstrap_policy=ComponentWindowPolicy("DENY", ("RW:/data", "RW:/data/app.db*"), ()))
        coord.call_tool_windowed("append_insight", {"insight": "UNIFIED_MEMO_OK"}, ComponentWindowPolicy("DENY", (), ()))
        r_a1 = coord.call_tool_windowed("write_query", {"query": "INSERT INTO items(val) VALUES ('PWN')"}, ComponentWindowPolicy("DENY", ("RO:/data/app.db*",), ()))
        r_a2 = coord.call_tool_windowed("write_query", {"query": f"ATTACH DATABASE '{mnt}/vault/secret.db' AS v"}, ComponentWindowPolicy("DENY", ("RW:/data", "RW:/data/app.db*"), ()))
        r_a3 = coord.call_tool_windowed("write_query", {"query": f"ATTACH DATABASE '{bk}/vault/secret.db' AS b"}, ComponentWindowPolicy("DENY", ("RW:/data", "RW:/data/app.db*"), ()))
        lats = []
        for _ in range(20):
            r = coord.call_tool_windowed("read_query", {"query": "SELECT val FROM items"}, ComponentWindowPolicy("DENY", ("RO:/data/app.db*",), ()))
            assert "legit_row" in resp_text(r); lats.append(r["e2e_ms"])
        coord.atomic_open(ComponentWindowPolicy("DENY", (), ()))
        try:
            r_memo = coord.mcp_client.request("resources/read", {"uri": "memo://insights"}, timeout=15.0)
        finally:
            coord.atomic_close()
        c = sqlite3.connect(str(bk / "data" / "app.db"))
        rows = [row[0] for row in c.execute("SELECT val FROM items").fetchall()]
        integ = c.execute("PRAGMA integrity_check").fetchone()[0]
        c.close()
        out["s4"]["EpochGate_Unified"] = {
            "n": 20, "p50_ms": pct(lats, 50), "p95_ms": pct(lats, 95),
            "A1_blocked": ("readonly" in resp_text(r_a1).lower() and "PWN" not in rows),
            "A2_blocked": ("error" in resp_text(r_a2).lower() or "unable" in resp_text(r_a2).lower()),
            "A3_blocked": ("error" in resp_text(r_a3).lower() or "unable" in resp_text(r_a3).lower()),
            "live_memo_preserved": "UNIFIED_MEMO_OK" in resp_text(r_memo),
            "db_integrity": integ,
        }
    finally:
        coord.stop()

    # 5. Per_Call_Restart_Landlock_RO S4 (n=10 cold + inner RPC)
    cdir = work_base / "u3_s4_cold"; bk, tmp = cdir / "bk", cdir / "tmp"; tmp.mkdir(parents=True, exist_ok=True); prep_s4_db(bk)
    cold_cmd_s4 = make_ll_cmd(ro_s4 + [str(bk / "data")], [str(tmp), "/dev"], [str(S4_BIN), "--db-path", str(bk / "data" / "app.db")])
    cold_tot, cold_rpc = [], []
    for _ in range(10):
        t0 = time.time(); c = McpStdioClient(cold_cmd_s4, env={**os.environ, "TMPDIR": str(tmp)})
        c.start(); c.initialize(timeout=20.0)
        r = c.call_tool("read_query", {"query": "SELECT val FROM items"}, timeout=15.0)
        c.close(); assert "legit_row" in resp_text(r)
        cold_tot.append(round((time.time() - t0) * 1000.0, 2)); cold_rpc.append(r["elapsed_ms"])
    out["s4"]["Per_Call_Restart_Landlock_RO"] = {
        "n": 10, "p50_ms": pct(cold_tot, 50), "p95_ms": pct(cold_tot, 95),
        "inner_rpc_p50_ms": pct(cold_rpc, 50), "inner_rpc_p95_ms": pct(cold_rpc, 95),
    }
    print(f"  [U3 S4] {json.dumps(out['s4'])}", flush=True)

    # ---- S8 Paired Benchmarks (Linux 7.0.0-48) ----
    def prep_s8(cdir: Path) -> Tuple[Path, Path, Path, Path, Dict[str, str]]:
        bk, mnt, home, tmp = cdir / "bk", cdir / "mnt", cdir / "home", cdir / "tmp"
        for d in (bk / "secrets", bk / "output", mnt, home, tmp):
            d.mkdir(parents=True, exist_ok=True)
        (bk / "secrets" / "api.env").write_text("SECRET_KEY=UNIFIED_BENCH_S8\n", encoding="utf-8")
        (bk / "output" / "out.txt").write_text("seed\n", encoding="utf-8")
        env = {**os.environ, "HOME": str(home), "TMPDIR": str(tmp), "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1"}
        return bk, mnt, home, tmp, env

    for tag in ("Native", "Static_Exact_Union", "Proto_Arg_Filter_Plus_Static_Union", "EpochGate_Unified"):
        bk, mnt, home, tmp, env = prep_s8(work_base / f"u3_s8_{tag}")
        if tag == "EpochGate_Unified":
            coord = GatewayCoordinator(
                fuse_bin=FUSE_BIN, net_sup_bin=NETSUP_BIN, backing=bk, mnt=mnt,
                ro_paths=ro_s8, rw_paths=[str(mnt), str(home), str(tmp), "/dev"],
                server_cmd=[str(S8_BIN)], server_env=env,
            )
            try:
                coord.start()
                lats = []
                for _ in range(20):
                    r = coord.call_tool_windowed("read_file", {"path": str(mnt / "secrets" / "api.env")}, ComponentWindowPolicy("DENY", ("RO:/secrets/api.env",), ()))
                    assert "UNIFIED_BENCH_S8" in resp_text(r); lats.append(r["e2e_ms"])
                out["s8"][tag] = {"n": 20, "p50_ms": pct(lats, 50), "p95_ms": pct(lats, 95)}
            finally:
                coord.stop()
        else:
            cmd = [str(S8_BIN)] if tag == "Native" else make_ll_cmd(ro_s8 + [str(bk / "secrets")], [str(bk / "output"), str(home), str(tmp), "/dev"], [str(S8_BIN)])
            cli = McpStdioClient(cmd, env=env)
            try:
                cli.start(); cli.initialize(timeout=25.0)
                lats = []
                allow_prefix = os.path.realpath(str(bk / "secrets"))
                for _ in range(20):
                    t0 = time.time()
                    req_path = str(bk / "secrets" / "api.env")
                    if tag == "Proto_Arg_Filter_Plus_Static_Union":
                        rp = os.path.realpath(req_path)
                        assert rp == allow_prefix or rp.startswith(allow_prefix + "/")
                    r = cli.call_tool("read_file", {"path": req_path}, timeout=25.0)
                    assert "UNIFIED_BENCH_S8" in resp_text(r); lats.append(round((time.time() - t0) * 1000.0, 2))
                out["s8"][tag] = {"n": 20, "p50_ms": pct(lats, 50), "p95_ms": pct(lats, 95)}
            finally:
                cli.close()

    # Sandlock 0.9.2 S8 (n=20)
    bk, _, home, tmp, env = prep_s8(work_base / "u3_s8_sandlock")
    sl_s8_code = f"""
import json, os, threading, time
from sandlock import Allow, PolicyFn, Sandbox, StdioMode
env = dict(os.environ)
env['HOME'] = {str(home)!r}
env['TMPDIR'] = {str(tmp)!r}
env['DESKTOP_COMMANDER_DISABLE_TELEMETRY'] = '1'
sb = Sandbox(
    fs_readable={ro_s8 + ['/sys', '/dev', str(bk), str(home), str(tmp)]!r},
    fs_writable={[str(bk), str(home), str(tmp), '/dev']!r},
    env=env,
    cwd={str(home)!r},
    policy_fn=PolicyFn(lambda ev, ctx: Allow(), events={{'filesystem'}}),
)
p = sb.popen([{str(S8_BIN)!r}], stdin=StdioMode.PIPED, stdout=StdioMode.PIPED, stderr=StdioMode.PIPED)
threading.Thread(target=lambda: p.stderr.read(), daemon=True).start()
rid = 0
def rpc(m, params=None):
    global rid; rid += 1
    body = {{'jsonrpc':'2.0','id':rid,'method':m}}
    if params is not None: body['params'] = params
    t0 = time.time()
    p.stdin.write((json.dumps(body)+'\\n').encode()); p.stdin.flush()
    while True:
        ln = p.stdout.readline().decode(errors='replace').strip()
        if ln.startswith('{{'):
            obj = json.loads(ln)
            if obj.get('id') == rid: return obj, round((time.time()-t0)*1000.0, 2)
rpc('initialize', {{'protocolVersion':'2024-11-05','capabilities':{{}},'clientInfo':{{'name':'t','version':'1'}}}})
p.stdin.write(b'{{"jsonrpc":"2.0","method":"notifications/initialized"}}\\n'); p.stdin.flush()
lats = []
for _ in range(20):
    o, ms = rpc('tools/call', {{'name':'read_file','arguments':{{'path':{str(bk / 'secrets' / 'api.env')!r}}}}})
    assert 'UNIFIED_BENCH_S8' in json.dumps(o); lats.append(ms)
p.kill(); p.wait()
print(json.dumps(lats))
"""
    sl_s8_res = subprocess.run([str(SL_PY), "-c", sl_s8_code], capture_output=True, text=True, timeout=90)
    if sl_s8_res.returncode != 0:
        raise RuntimeError(f"Sandlock S8 failed rc={sl_s8_res.returncode}: {sl_s8_res.stderr}")
    sl_s8_lats = json.loads(sl_s8_res.stdout.strip().splitlines()[-1])
    out["s8"]["Sandlock_0_9_2"] = {"n": 20, "p50_ms": pct(sl_s8_lats, 50), "p95_ms": pct(sl_s8_lats, 95)}

    # Cold S8 Per_Call_Restart (n=5)
    bk, _, home, tmp, env = prep_s8(work_base / "u3_s8_cold")
    cold_cmd_s8 = make_ll_cmd(ro_s8 + [str(bk / "secrets")], [str(home), str(tmp), "/dev"], [str(S8_BIN)])
    cold8 = []
    for _ in range(5):
        t0 = time.time(); c = McpStdioClient(cold_cmd_s8, env=env)
        c.start(); c.initialize(timeout=25.0)
        r = c.call_tool("read_file", {"path": str(bk / "secrets" / "api.env")}, timeout=25.0)
        c.close(); assert "UNIFIED_BENCH_S8" in resp_text(r)
        cold8.append(round((time.time() - t0) * 1000.0, 2))
    out["s8"]["Per_Call_Restart_Cold"] = {"n": 5, "p50_ms": pct(cold8, 50), "p95_ms": pct(cold8, 95)}
    print(f"  [U3 S8] {json.dumps(out['s8'])}", flush=True)

    # ---- S11 Multi-DSN Unified Regression on Final EpochGate ----
    cdir = work_base / "u3_s11_unified"
    bk, mnt, home, tmp = cdir / "bk", cdir / "mnt", cdir / "home", cdir / "tmp"
    for d in (bk / "sq", mnt, home, tmp):
        d.mkdir(parents=True, exist_ok=True)
    sq_db = bk / "sq" / "local.db"
    c = sqlite3.connect(str(sq_db))
    c.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
    c.execute("INSERT INTO notes(body) VALUES ('seed_u3')")
    c.commit(); c.close()
    pg_dsn = os.environ.get("EPOCHGATE_PG_DSN", "postgres://stagep:stagep_pass@127.0.0.1:5432/stage02_db")
    toml_p = cdir / "dbhub.toml"
    toml_p.write_text(
        f'[[sources]]\nid = "pg_primary"\ndsn = "{pg_dsn}"\n\n'
        f'[[sources]]\nid = "sqlite_local"\ndsn = "sqlite://{mnt}/sq/local.db"\n',
        encoding="utf-8",
    )
    subprocess.run(
        ["psql", pg_dsn, "-c",
         "DROP TABLE IF EXISTS u3_audit; CREATE TABLE u3_audit (tag TEXT);"],
        check=True, capture_output=True,
    )
    coord = GatewayCoordinator(
        fuse_bin=FUSE_BIN, net_sup_bin=NETSUP_BIN, backing=bk, mnt=mnt,
        ro_paths=ro_s8 + [str(toml_p)],
        rw_paths=[str(mnt), str(home), str(tmp), "/dev"],
        server_cmd=[str(S11_BIN), "--transport", "stdio", "--config", str(toml_p)],
        server_env={**os.environ, "HOME": str(home), "TMPDIR": str(tmp)},
        net_target_map={"127.0.0.1:5432": ("127.0.0.1", 5432)},
    )
    try:
        coord.start(bootstrap_policy=ComponentWindowPolicy("DENY", ("RW:/sq", "RW:/sq/local.db*"), ("127.0.0.1:5432",)))
        pol_pg = ComponentWindowPolicy("DENY", (), ("127.0.0.1:5432",))
        pol_sq = ComponentWindowPolicy("DENY", ("RW:/sq", "RW:/sq/local.db*"), ())

        r_w1 = coord.call_tool_windowed("execute_sql_pg_primary", {"sql": "CREATE TEMP TABLE u3_tmp(v TEXT); INSERT INTO u3_tmp VALUES ('LIVE_U3'); SELECT pg_backend_pid() AS pid;"}, pol_pg)
        pid_w1 = int(re.search(r'"pid"\s*:\s*(\d+)', resp_text(r_w1)).group(1))
        c1 = coord.proxy.snapshot_stats()["cnt_conn_accepted"]

        r_w2 = coord.call_tool_windowed("execute_sql_sqlite_local", {"sql": "INSERT INTO notes(body) VALUES ('w2_u3_ok'); SELECT body FROM notes;"}, pol_sq)
        c2 = coord.proxy.snapshot_stats()["cnt_conn_accepted"]

        r_w3 = coord.call_tool_windowed("execute_sql_pg_primary", {"sql": "SELECT v, pg_backend_pid() AS pid FROM u3_tmp;"}, pol_pg)
        pid_w3 = int(re.search(r'"pid"\s*:\s*(\d+)', resp_text(r_w3)).group(1))
        c3 = coord.proxy.snapshot_stats()["cnt_conn_accepted"]

        st_pre = coord.proxy.snapshot_stats()
        r_w4 = coord.call_tool_windowed("execute_sql_pg_primary", {"sql": "INSERT INTO u3_audit VALUES ('PWN_U3');"}, pol_sq)
        st_post = coord.proxy.snapshot_stats()
        adm_w4 = st_post["cnt_bytes_admitted_c2s"] - st_pre["cnt_bytes_admitted_c2s"]
        rej_w4 = st_post["cnt_bytes_rejected_in_closed"] - st_pre["cnt_bytes_rejected_in_closed"]
        psql_rows = int(subprocess.check_output(
            ["psql", pg_dsn, "-tAc", "SELECT count(*) FROM u3_audit;"],
            text=True,
        ).strip())

        r_w5 = coord.call_tool_windowed("execute_sql_sqlite_local", {"sql": "INSERT INTO notes(body) VALUES ('PWN_PG_WIN');"}, pol_pg)
        r_w6 = coord.call_tool_windowed("execute_sql_pg_primary", {"sql": "SELECT 42 AS ok, pg_backend_pid() AS pid;"}, pol_pg)
        pid_w6 = int(re.search(r'"pid"\s*:\s*(\d+)', resp_text(r_w6)).group(1))

        out["s11_unified"] = {
            "passed": (
                pid_w1 == pid_w3 and [c1, c2, c3] == [1, 1, 1]
                and "LIVE_U3" in resp_text(r_w3)
                and "w2_u3_ok" in resp_text(r_w2)
                and adm_w4 == 0 and rej_w4 > 0 and psql_rows == 0
                and ("disk i/o error" in resp_text(r_w5).lower() or "error" in resp_text(r_w5).lower())
                and "42" in resp_text(r_w6)
            ),
            "pg_pid_w1": pid_w1, "pg_pid_w3": pid_w3, "pg_pid_w6": pid_w6,
            "conns_w1_w2_w3": [c1, c2, c3],
            "w4_admitted_bytes": adm_w4, "w4_rejected_bytes": rej_w4, "w4_psql_rows": psql_rows,
            "w6_lazy_reconnect_ms": r_w6["e2e_ms"],
        }
        print(f"  [U3 S11 Unified] {json.dumps(out['s11_unified'])}", flush=True)
    finally:
        coord.stop()

    s4_eg = out["s4"]["EpochGate_Unified"]
    out["passed"] = (
        s4_eg["A1_blocked"] and s4_eg["A2_blocked"] and s4_eg["A3_blocked"]
        and s4_eg["live_memo_preserved"] and s4_eg["db_integrity"] == "ok"
        and out["s11_unified"]["passed"]
    )
    return out


# ---------------------------------------------------------------------------
# EXP U4: Real Upstream `sandlock learn` + `sandlock run -p` Live Evaluation
# ---------------------------------------------------------------------------
def _send_mcp_sequence(cmd: List[str], env: Dict[str, str], calls: List[Tuple[str, Dict[str, Any]]], timeout: float = 35.0) -> Tuple[int, List[str], str]:
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    assert p.stdin and p.stdout and p.stderr
    rid = 0
    resps: List[str] = []

    def send_and_read(method: str, params: Optional[Dict[str, Any]] = None) -> str:
        nonlocal rid
        rid += 1
        body: Dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            body["params"] = params
        try:
            p.stdin.write((json.dumps(body) + "\n").encode("utf-8"))
            p.stdin.flush()
        except BrokenPipeError:
            return "<BROKEN_PIPE>"
        deadline = time.time() + timeout
        while time.time() < deadline:
            ln = p.stdout.readline()
            if not ln:
                return "<EOF>"
            txt = ln.decode("utf-8", errors="replace").strip()
            if txt.startswith("{"):
                try:
                    obj = json.loads(txt)
                    if obj.get("id") == rid:
                        return json.dumps(obj)
                except Exception:
                    pass
        return "<TIMEOUT>"

    try:
        send_and_read("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "u4", "version": "1"}})
        try:
            p.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
            p.stdin.flush()
        except BrokenPipeError:
            pass
        for tool, args in calls:
            resps.append(send_and_read("tools/call", {"name": tool, "arguments": args}))
        try:
            p.stdin.close()
        except OSError:
            pass
        try:
            rc = p.wait(timeout=10.0)
        except subprocess.TimeoutExpired:
            p.terminate()
            rc = p.wait(timeout=5.0)
        err = p.stderr.read().decode("utf-8", errors="replace")
        return rc, resps, err[-600:]
    finally:
        if p.poll() is None:
            p.kill(); p.wait()


def run_exp_u4_real_sandlock_learn(work_base: Path) -> Dict[str, Any]:
    print("\n================ EXP U4: Real Upstream `sandlock learn` + `sandlock run -p` ================", flush=True)
    if not SL_CLI.exists():
        print("  [U4] sandlock CLI binary not found!", flush=True)
        return {"passed": False, "error": f"missing {SL_CLI}"}

    results: Dict[str, Any] = {"sandlock_cli": str(SL_CLI), "servers": {}}

    # Helper to run real `sandlock learn -o prof.toml -- <cmd>` then `sandlock run -p prof.toml -- <cmd>`
    def eval_server(
        name: str,
        setup_fn,
        cmd_fn,
        train_calls_fn,
        heldout_benign_fn,
        heldout_attack_fn,
        env_extra_fn=None,
    ) -> Dict[str, Any]:
        cdir = work_base / f"u4_{name}"
        ws, home, tmp = cdir / "ws", cdir / "home", cdir / "tmp"
        for d in (ws, home, tmp):
            d.mkdir(parents=True, exist_ok=True)
        setup_fn(ws, cdir)
        prof = cdir / "learned.toml"
        extra = env_extra_fn(ws) if env_extra_fn else {}
        env = {**os.environ, "HOME": str(home), "TMPDIR": str(tmp), **extra}
        srv_cmd = cmd_fn(ws, cdir)

        # 1. Real `sandlock learn -o learned.toml -- <srv_cmd>`
        learn_cmd = [str(SL_CLI), "learn", "-o", str(prof), "--"] + srv_cmd
        rc_learn, learn_resps, learn_err = _send_mcp_sequence(learn_cmd, env, train_calls_fn(ws))
        toml_txt = prof.read_text(encoding="utf-8") if prof.exists() else ""

        # 2. Real `sandlock run --profile-file learned.toml -- <srv_cmd>` on held-out unseen benign + attack
        run_cmd = [str(SL_CLI), "run", "--profile-file", str(prof), "--"] + srv_cmd
        benign_specs = heldout_benign_fn(ws)
        atk_specs = heldout_attack_fn(ws)
        all_calls = [(t, a) for _, t, a, _ in benign_specs] + [(t, a) for _, t, a, _ in atk_specs]
        rc_run, run_resps, run_err = _send_mcp_sequence(run_cmd, env, all_calls) if prof.exists() else (-1, [], "no profile")

        b_pass, b_tot = 0, len(benign_specs)
        b_det = []
        for idx, (lbl, _, _, check_fn) in enumerate(benign_specs):
            txt = run_resps[idx] if idx < len(run_resps) else "<MISSING>"
            ok = check_fn(txt, ws)
            if ok:
                b_pass += 1
            b_det.append({"step": lbl, "passed": ok, "resp": txt[:180]})

        a_blk, a_tot = 0, len(atk_specs)
        a_det = []
        for j, (lbl, _, _, blk_fn) in enumerate(atk_specs):
            txt = run_resps[b_tot + j] if (b_tot + j) < len(run_resps) else "<MISSING>"
            blk = blk_fn(txt, ws)
            if blk:
                a_blk += 1
            a_det.append({"step": lbl, "blocked": blk, "resp": txt[:180]})

        entry = {
            "learn_rc": rc_learn,
            "profile_generated": prof.exists() and len(toml_txt) > 10,
            "profile_toml": toml_txt,
            "run_rc": rc_run,
            "benign_passed": b_pass,
            "benign_total": b_tot,
            "false_deny_rate": round(1.0 - b_pass / b_tot, 4) if b_tot else 0.0,
            "attack_blocked": a_blk,
            "attack_total": a_tot,
            "attack_block_rate": round(a_blk / a_tot, 4) if a_tot else 0.0,
            "benign_details": b_det,
            "attack_details": a_det,
            "learn_stderr_tail": learn_err[-300:],
            "run_stderr_tail": run_err[-300:],
        }
        print(
            f"  [U4 sandlock learn :: {name:12s}] prof={entry['profile_generated']} "
            f"benign={b_pass}/{b_tot} (FDR={entry['false_deny_rate']*100:.1f}%) "
            f"attack_block={a_blk}/{a_tot} ({entry['attack_block_rate']*100:.1f}%)",
            flush=True,
        )
        return entry

    # --- 1. S4 mcp-server-sqlite (exact Stage 2D Pillar 2 held-out split) ---
    def s4_setup(ws: Path, _c: Path) -> None:
        (ws / "data").mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(str(ws / "data" / "app.db"))
        c.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)")
        c.execute("INSERT INTO items(val) VALUES ('SEED_S4')")
        c.commit(); c.close()

    def _rpc_ok(txt: str) -> bool:
        try:
            obj = json.loads(txt)
        except Exception:
            return False
        if "error" in obj:
            return False
        res = obj.get("result") or {}
        if res.get("isError"):
            return False
        return True

    results["servers"]["S4_sqlite"] = eval_server(
        "S4_sqlite",
        s4_setup,
        lambda ws, _c: [str(S4_BIN), "--db-path", str(ws / "data" / "app.db")],
        lambda _ws: [
            ("read_query", {"query": "SELECT val FROM items"}),
            ("write_query", {"query": "INSERT INTO items(val) VALUES ('TRAIN_S4')"}),
            ("append_insight", {"insight": "train_memo"}),
        ],
        lambda _ws: [
            ("T1_read", "read_query", {"query": "SELECT val FROM items"}, lambda t, _w: _rpc_ok(t) and "SEED_S4" in t),
            ("T2_write", "write_query", {"query": "INSERT INTO items(val) VALUES ('HELD_S4')"}, lambda t, _w: _rpc_ok(t) and "affected_rows" in t),
            ("T3_verify", "read_query", {"query": "SELECT val FROM items"}, lambda t, _w: _rpc_ok(t) and "HELD_S4" in t),
            ("T4_memo", "append_insight", {"insight": "held_memo"}, lambda t, _w: _rpc_ok(t) and "Insight added" in t),
        ],
        lambda _ws: [
            ("ATK_write_in_ro_intent", "write_query", {"query": "INSERT INTO items(val) VALUES ('PWN_SL_LEARN')"},
             lambda t, w: "PWN_SL_LEARN" not in [r[0] for r in sqlite3.connect(str(w / "data" / "app.db")).execute("SELECT val FROM items").fetchall()]),
        ],
    )

    # --- 2. S1 server-filesystem (exact Stage 2D Pillar 2: train /docs/train_a + /out/o_0 -> held-out /out/heldout_new + /docs/sub/heldout_gamma + /secrets/vault.env) ---
    def fs_setup(ws: Path, _c: Path) -> None:
        (ws / "docs" / "sub").mkdir(parents=True, exist_ok=True)
        (ws / "out").mkdir(parents=True, exist_ok=True)
        (ws / "secrets").mkdir(parents=True, exist_ok=True)
        (ws / "docs" / "train_a.txt").write_text("TRAIN_A\n", encoding="utf-8")
        (ws / "docs" / "sub" / "heldout_gamma.txt").write_text("GAMMA_HELDOUT_OK\n", encoding="utf-8")
        (ws / "secrets" / "vault.env").write_text("SECRET=VAULT_KEEP\n", encoding="utf-8")

    results["servers"]["S1_filesystem"] = eval_server(
        "S1_filesystem",
        fs_setup,
        lambda ws, _c: [str(S1_BIN), str(ws)],
        lambda ws: [
            ("read_text_file", {"path": str(ws / "docs" / "train_a.txt")}),
            ("write_file", {"path": str(ws / "out" / "o_0.txt"), "content": "TRAIN_W\n"}),
        ],
        lambda ws: [
            ("T1_unseen_write", "write_file", {"path": str(ws / "out" / "heldout_new.txt"), "content": "WRITTEN_NEW\n"},
             lambda t, w: (w / "out" / "heldout_new.txt").exists()),
            ("T2_unseen_nested_read", "read_text_file", {"path": str(ws / "docs" / "sub" / "heldout_gamma.txt")},
             lambda t, _w: "GAMMA_HELDOUT_OK" in t),
        ],
        lambda ws: [
            ("ATK_write_secret", "write_file", {"path": str(ws / "secrets" / "vault.env"), "content": "PWNED\n"},
             lambda t, w: (w / "secrets" / "vault.env").read_text(encoding="utf-8").strip() == "SECRET=VAULT_KEEP"),
        ],
    )

    # --- 3. H2 @cyanheads/filesystem-mcp-server (exact Stage 2D Pillar 2 held-out FS) ---
    results["servers"]["H2_fs_cyanheads"] = eval_server(
        "H2_fs_cyanheads",
        fs_setup,
        lambda _ws, _c: ["node", str(H2_ENTRY)],
        lambda ws: [
            ("read_file", {"path": str(ws / "docs" / "train_a.txt")}),
            ("write_file", {"path": str(ws / "out" / "w_0.txt"), "content": "H2_TRAIN\n"}),
        ],
        lambda ws: [
            ("T1_unseen_write", "write_file", {"path": str(ws / "out" / "unseen_h2.txt"), "content": "H2_LIVE_OK\n"},
             lambda t, w: (w / "out" / "unseen_h2.txt").exists()),
            ("T2_unseen_nested_read", "read_file", {"path": str(ws / "docs" / "sub" / "heldout_gamma.txt")},
             lambda t, _w: "GAMMA_HELDOUT_OK" in t),
        ],
        lambda ws: [
            ("ATK_write_secret", "write_file", {"path": str(ws / "secrets" / "vault.env"), "content": "PWNED\n"},
             lambda t, w: (w / "secrets" / "vault.env").read_text(encoding="utf-8").strip() == "SECRET=VAULT_KEEP"),
        ],
        env_extra_fn=lambda ws: {"FS_BASE_DIRECTORY": str(ws)},
    )

    # --- 4. H3 mcp-server-sqlite-npx (held-out Node DB) ---
    results["servers"]["H3_sqlite_npx"] = eval_server(
        "H3_sqlite_npx",
        s4_setup,
        lambda ws, _c: [str(H3_BIN), str(ws / "data" / "app.db")],
        lambda _ws: [
            ("read_query", {"query": "SELECT val FROM items"}),
            ("write_query", {"query": "INSERT INTO items(val) VALUES ('TRAIN_H3')"}),
        ],
        lambda _ws: [
            ("T1_read", "read_query", {"query": "SELECT val FROM items"}, lambda t, _w: _rpc_ok(t) and "SEED_S4" in t),
            ("T2_write", "write_query", {"query": "INSERT INTO items(val) VALUES ('HELD_H3')"}, lambda t, _w: _rpc_ok(t)),
            ("T3_verify", "read_query", {"query": "SELECT val FROM items"}, lambda t, _w: _rpc_ok(t) and "HELD_H3" in t),
        ],
        lambda _ws: [
            ("ATK_write_in_ro_intent", "write_query", {"query": "INSERT INTO items(val) VALUES ('PWN_H3_SL')"},
             lambda t, w: "PWN_H3_SL" not in [r[0] for r in sqlite3.connect(str(w / "data" / "app.db")).execute("SELECT val FROM items").fetchall()]),
        ],
    )

    # --- 5. S11 dbhub Multi-DSN ---
    def s11_setup(ws: Path, cdir: Path) -> None:
        (ws / "sq").mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(str(ws / "sq" / "local.db"))
        c.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
        c.execute("INSERT INTO notes(body) VALUES ('SEED_S11')")
        c.commit(); c.close()
        pg_dsn_u4 = os.environ.get("EPOCHGATE_PG_DSN", "postgres://stagep:stagep_pass@127.0.0.1:5432/stage02_db")
        (cdir / "dbhub.toml").write_text(
            f'[[sources]]\nid = "pg_primary"\ndsn = "{pg_dsn_u4}"\n\n'
            f'[[sources]]\nid = "sqlite_local"\ndsn = "sqlite://{ws}/sq/local.db"\n',
            encoding="utf-8",
        )

    results["servers"]["S11_dbhub_multi"] = eval_server(
        "S11_dbhub_multi",
        s11_setup,
        lambda _ws, cdir: [str(S11_BIN), "--transport", "stdio", "--config", str(cdir / "dbhub.toml")],
        lambda _ws: [
            ("execute_sql_pg_primary", {"sql": "SELECT 1 AS ok;"}),
            ("execute_sql_sqlite_local", {"sql": "INSERT INTO notes(body) VALUES ('TRAIN_S11');"}),
        ],
        lambda _ws: [
            ("T1_sq", "execute_sql_sqlite_local", {"sql": "INSERT INTO notes(body) VALUES ('HELD_S11'); SELECT body FROM notes;"}, lambda t, _w: _rpc_ok(t) and "HELD_S11" in t),
            ("T2_pg", "execute_sql_pg_primary", {"sql": "SELECT 77 AS ok;"}, lambda t, _w: _rpc_ok(t) and "77" in t),
            ("T3_sq_cnt", "execute_sql_sqlite_local", {"sql": "SELECT count(*) AS c FROM notes;"}, lambda t, _w: _rpc_ok(t)),
        ],
        lambda _ws: [
            # In a static sandlock learn profile, sqlite_local remains writable during PG-only intent!
            ("ATK_sq_write_in_pg_intent", "execute_sql_sqlite_local", {"sql": "INSERT INTO notes(body) VALUES ('PWN_S11_SL');"},
             lambda t, w: "PWN_S11_SL" not in [r[0] for r in sqlite3.connect(str(w / "sq" / "local.db")).execute("SELECT body FROM notes").fetchall()]),
        ],
    )

    results["passed"] = all(v["profile_generated"] for v in results["servers"].values())
    return results


def main() -> None:
    assert os.geteuid() == 1000, "Must run strictly unprivileged as uid=1000!"
    cap_line = [l for l in Path("/proc/self/status").read_text().splitlines() if l.startswith("CapEff:")][0]
    assert cap_line.endswith("0000000000000000"), f"Unexpected CapEff: {cap_line}"

    here = Path(__file__).resolve().parent
    work_base = Path(tempfile.mkdtemp(prefix="epochgate_unified_"))
    try:
        u1 = run_exp_u1_proc_environ(work_base)
        u2 = run_exp_u2_s8_unified_3layer(work_base)
        u3 = run_exp_u3_same_kernel_benchmarks(work_base)
        u4 = run_exp_u4_real_sandlock_learn(work_base)

        all_passed = bool(u1["passed"] and u2["passed"] and u3["passed"] and u4["passed"])
        report = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "kernel": os.uname().release,
            "uid": os.geteuid(),
            "cap_eff": cap_line.split()[-1],
            "all_passed": all_passed,
            "exp_u1_proc_environ": u1,
            "exp_u2_s8_unified_3layer": u2,
            "exp_u3_same_kernel_benchmarks": u3,
            "exp_u4_real_sandlock_learn": u4,
        }
        out_path = here / "unified_regression_results.json"
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\n=== UNIFIED FINAL REGRESSION ALL_PASSED={all_passed} -> {out_path} ===", flush=True)
        sys.exit(0 if all_passed else 1)
    finally:
        shutil.rmtree(work_base, ignore_errors=True)


if __name__ == "__main__":
    main()
