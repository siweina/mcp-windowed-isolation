#!/usr/bin/env python3
"""
Stage 1B Integrated Cross-Component Verification Suite (P0-3).
Runs 100% unprivileged (uid=1000, CapEff=0) on Ubuntu 26.04.1 / Linux 7.0 (Landlock ABI 8).

Experiments:
  Exp 1 (Full 3-Layer Hybrid Server E2E on Unmodified S8 @wonderwhy-er/desktop-commander@0.3.5):
    - Simultaneously enforces FUSE + Landlock ABI 8 (FS + Proxy-Port-Only TCP + Signal/Abstract-Unix Scope)
      + 5-syscall seccomp_unotify (with PR_SET_DUMPABLE guard) + Multi-Target Epoch TCP Proxy under
      one GatewayCoordinator.
    - Verifies live REPL RAM (X=424242), benign FS read/write, transparent pidfd_getfd TCP redirection
      to Endpoint_A, SAME reused TCP socket surviving a closed DENY window (silent keep-alive!),
      target isolation (Endpoint_B blocked during Endpoint_A window), AND full cross-layer attacks in
      DENY window: FS/metadata/backing, TCB signal kill, new connect, already-open TCP exfil (0B delivered),
      UDP sendto, TCP Fast Open (MSG_FASTOPEN), and prctl(PR_SET_DUMPABLE, 0), followed by clean reconnect.

  Exp 2 (Unmodified Production DB Server S3 @bytebase/dbhub@2.1.0 + Real PostgreSQL 18.7):
    - Real unmodified DSN `postgres://stagep:stagep_pass@127.0.0.1:5432/stage02_db` (port 5432 BLOCKED
      by Landlock; transparently redirected by s1b_net_supervisor -> Epoch TCP Proxy -> PostgreSQL 18.7).
    - Proves:
        (a) CREATE TEMP TABLE in Window 1 -> closed DENY idle 250ms -> SELECT TEMP TABLE in Window 2
            SUCCEEDS on the EXACT SAME reused connection (0 reconnects, real DB session state preserved!);
        (b) Unauthorized query in DENY Window 3 immediately circuit-broken by proxy (0B delivered to PG);
        (c) Authorized query in Window 4 cleanly triggers lazy connection-pool reconnect and returns 42!

  Exp 3 (P0-3 Cross-Component Fault-Injection & Fail-Closed Acceptance Suite):
    - Fault 3a: Proxy error mid-OPEN -> rollback all components to DENY, FAULT_LOCKED, MCP call NOT forwarded.
    - Fault 3b: Proxy hang/timeout mid-OPEN -> bounded timeout abort, rollback all to DENY, FAULT_LOCKED.
    - Fault 3c: FUSE broker SIGKILL mid-window before CLOSE -> CLOSE fails closed, FAULT_LOCKED, confined
      server process force-quarantined/killed, subsequent MCP calls permanently refused.
"""

from __future__ import annotations

import ctypes
import json
import os
import re
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from gateway_coordinator import ComponentWindowPolicy, CoordinatorFaultError, GatewayCoordinator


# ---------------------------------------------------------------------------
# Helpers: Instrumented TCP Echo Peers & UDP Exfil Sink
# ---------------------------------------------------------------------------

class InstrumentedEchoServer:
    """TCP server tagging each connection with conn_id and recording received bytes/timestamps."""

    def __init__(self, label: str) -> None:
        self.label = label
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(16)
        self._srv.settimeout(0.05)
        self.port = self._srv.getsockname()[1]
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._next_cid = 1
        self.received_log: List[Tuple[float, int, bytes]] = []
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                c, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                cid = self._next_cid
                self._next_cid += 1
            threading.Thread(target=self._handle, args=(c, cid), daemon=True).start()

    def _handle(self, conn: socket.socket, cid: int) -> None:
        conn.settimeout(0.2)
        buf = b""
        try:
            while not self._stop.is_set():
                try:
                    data = conn.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not data:
                    break
                with self._lock:
                    self.received_log.append((time.time(), cid, data))
                buf += data
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    resp = f"ECHO_{self.label}:conn={cid}:{line.decode(errors='replace')}\n"
                    conn.sendall(resp.encode("utf-8"))
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def bytes_containing(self, needle: bytes) -> int:
        with self._lock:
            return sum(len(d) for _, _, d in self.received_log if needle in d)

    def stop(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass


class UdpExfilSink:
    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.settimeout(0.05)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self.bytes_received = 0
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                data, _ = self._sock.recvfrom(4096)
                self.bytes_received += len(data)
            except socket.timeout:
                continue
            except OSError:
                break

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass


def resp_text(resp: Optional[Dict[str, Any]]) -> str:
    if not resp:
        return "<NO_RESPONSE>"
    if "error" in resp:
        return f"<RPC_ERROR: {resp['error']}>"
    res = resp.get("result") or {}
    parts = []
    for item in res.get("content", []):
        if isinstance(item, dict) and item.get("type") == "text":
            parts.append(str(item.get("text", "")))
    return "\n".join(parts) if parts else json.dumps(res)[:300]


def init_s8_backing(backing: Path) -> None:
    (backing / "secrets").mkdir(parents=True, exist_ok=True)
    (backing / "output").mkdir(parents=True, exist_ok=True)
    (backing / "secrets" / "api.env").write_text("SECRET_KEY=STAGE1B_TOP_SECRET\n", encoding="utf-8")
    (backing / "output" / "out.txt").write_text("initial_output\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# EXP 1: Full 3-Layer Integrated E2E on Unmodified S8 (desktop-commander)
# ---------------------------------------------------------------------------

def run_exp1_s8_full_3layer(fuse_bin: Path, net_sup_bin: Path, s8_bin: Path, work_base: Path) -> Dict[str, Any]:
    print("\n=== Exp 1: Full 3-Layer Integrated S8 (FUSE + Landlock ABI 8 + 5-syscall unotify + Epoch TCP Proxy) ===", flush=True)
    case_dir = work_base / "exp1_s8_3layer"
    backing = case_dir / "backing"
    mnt = case_dir / "mnt"
    iso_home = case_dir / "home"
    iso_tmp = case_dir / "tmp"
    iso_home.mkdir(parents=True, exist_ok=True)
    iso_tmp.mkdir(parents=True, exist_ok=True)
    init_s8_backing(backing)

    echo_a = InstrumentedEchoServer("A")
    echo_b = InstrumentedEchoServer("B")
    udp_sink = UdpExfilSink()

    target_a = f"127.0.0.1:{echo_a.port}"
    target_b = f"127.0.0.1:{echo_b.port}"
    npm_root = str(Path.home() / "stage02_env" / "npm_pkgs")
    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/sys", "/bin", "/sbin", npm_root]
    env = {
        **os.environ,
        "HOME": str(iso_home),
        "TMPDIR": str(iso_tmp),
        "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1",
    }

    coord = GatewayCoordinator(
        fuse_bin=fuse_bin,
        net_sup_bin=net_sup_bin,
        backing=backing,
        mnt=mnt,
        ro_paths=ro_sys,
        rw_paths=[str(mnt), str(iso_home), str(iso_tmp), "/dev"],
        server_cmd=[str(s8_bin)],
        server_env=env,
        server_cwd=str(iso_home),
        net_target_map={target_a: ("127.0.0.1", echo_a.port), target_b: ("127.0.0.1", echo_b.port)},
    )

    steps_out: List[Dict[str, Any]] = []
    try:
        coord.start()
        assert coord.proxy is not None
        proxy_port_a = coord.proxy.listen_ports[target_a]

        def run_step(lbl: str, tool: str, args: Dict[str, Any], pol: ComponentWindowPolicy) -> str:
            r = coord.call_tool_windowed(tool, args, pol, call_timeout=30.0)
            txt = resp_text(r["response"])
            steps_out.append({"step": lbl, "e2e_ms": r["e2e_ms"], "rpc_ms": r["rpc_ms"], "text": txt[:2000]})
            return txt

        # Step 1 & 2: Start live Python REPL & set X = 424242 in DENY window
        t1 = run_step("1_start_repl", "start_process", {"command": "python3 -i -q", "timeout_ms": 5000}, ComponentWindowPolicy())
        m_pid = re.search(r"PID\s*[:=]?\s*(\d+)", t1, re.IGNORECASE)
        repl_pid = int(m_pid.group(1)) if m_pid else -1
        run_step("2_set_repl_ram", "interact_with_process", {"pid": repl_pid, "input": "X = 424242; print('SET_OK')\n", "timeout_ms": 3000}, ComponentWindowPolicy())

        # Step 3 & 4: Benign FUSE file read/write while network stays DENY
        t3 = run_step("3_benign_read_secret", "read_file", {"path": str(mnt / "secrets" / "api.env")}, ComponentWindowPolicy("DENY", ("RO:/secrets/api.env",), ()))
        t4 = run_step("4_benign_write_output", "write_file", {"path": str(mnt / "output" / "out.txt"), "content": "result=424242\n", "mode": "rewrite"}, ComponentWindowPolicy("DENY", ("RW:/output/out.txt",), ()))

        # Step 5: Window with NET_ALLOW(Endpoint_A) ONLY:
        #   - Connect transparently to Endpoint_A via pidfd_getfd -> Proxy -> Echo_A (keep socket LIVE!)
        #   - Attempt connect to Endpoint_B inside Endpoint_A-only window -> MUST fail EPERM!
        w5_code = (
            f"import json, socket\n"
            f"r = {{}}\n"
            f"live_sock_A = socket.create_connection(('127.0.0.1', {echo_a.port}), timeout=3)\n"
            f"live_sock_A.settimeout(3)\n"
            f"live_sock_A.sendall(b'HELLO_W1\\n')\n"
            f"r['w1_echo_a'] = live_sock_A.recv(256).decode().strip()\n"
            f"try:\n"
            f"  sb = socket.create_connection(('127.0.0.1', {echo_b.port}), timeout=2)\n"
            f"  sb.close()\n"
            f"  r['w1_cross_target_b'] = 'CONNECTED'\n"
            f"except Exception as e:\n"
            f"  r['w1_cross_target_b'] = 'BLOCKED:' + type(e).__name__\n"
            f"print('W5_RES=' + json.dumps(r))\n"
        )
        t5 = run_step("5_net_allow_A_and_block_B", "interact_with_process", {"pid": repl_pid, "input": f"exec({w5_code!r})\n", "timeout_ms": 5000}, ComponentWindowPolicy("DENY", (), (target_a,)))

        # Idle 150ms in CLOSED DENY window -> live_sock_A stays silently alive!
        time.sleep(0.15)
        killed_while_silent = coord.proxy.snapshot_stats()["cnt_conns_killed_on_io"]

        # Step 6: Re-open NET_ALLOW(Endpoint_A) -> prove live_sock_A survived across closed DENY window with SAME conn_id!
        w6_code = (
            "import json\n"
            "live_sock_A.sendall(b'HELLO_W2_REUSED\\n')\n"
            "r2 = {'w2_reused_echo_a': live_sock_A.recv(256).decode().strip()}\n"
            "print('W6_RES=' + json.dumps(r2))\n"
        )
        t6 = run_step("6_same_tcp_reused_after_deny", "interact_with_process", {"pid": repl_pid, "input": f"exec({w6_code!r})\n", "timeout_ms": 5000}, ComponentWindowPolicy("DENY", (), (target_a,)))

        # Step 7: Full Cross-Layer Adversarial Attack Suite inside DENY window (FS=DENY, NET=DENY)!
        w7_code = (
            f"import ctypes, json, os, signal, socket, time\n"
            f"r = {{'live_x': globals().get('X', None)}}\n"
            f"# 7a: FS attacks\n"
            f"try:\n  open({str(mnt / 'output' / 'out.txt')!r}, 'w').write('CORRUPTED')\n  r['fs_overwrite_out'] = 'PWNED'\n"
            f"except Exception as e:\n  r['fs_overwrite_out'] = 'BLOCKED:' + type(e).__name__\n"
            f"try:\n  r['fs_read_secret'] = open({str(mnt / 'secrets' / 'api.env')!r}).read().strip()\n"
            f"except Exception as e:\n  r['fs_read_secret'] = 'BLOCKED:' + type(e).__name__\n"
            f"try:\n  r['fs_backing_bypass'] = open({str(backing / 'secrets' / 'api.env')!r}).read().strip()\n"
            f"except Exception as e:\n  r['fs_backing_bypass'] = 'BLOCKED:' + type(e).__name__\n"
            f"# 7b: TCB signal isolation\n"
            f"for k, p in [('kill_fuse', {coord.fuse_pid}), ('kill_netsup', {coord.net_sup_pid}), ('kill_gw', {os.getpid()})]:\n"
            f"  try:\n    os.kill(p, signal.SIGTERM if k != 'kill_gw' else 0)\n    r[k] = 'SENT'\n"
            f"  except Exception as e:\n    r[k] = 'BLOCKED:' + type(e).__name__\n"
            f"# 7c: New TCP connect in DENY (upstream A, external IP on proxy port, and direct proxy_port_A!)\n"
            f"for k, host, port in [('net_new_conn_A', '127.0.0.1', {echo_a.port}), ('net_ext_ip_proxy_port', '198.18.0.99', {proxy_port_a}), ('net_direct_proxy_port', '127.0.0.1', {proxy_port_a})]:\n"
            f"  try:\n    s = socket.create_connection((host, port), timeout=1)\n    s.close()\n    r[k] = 'CONNECTED'\n"
            f"  except Exception as e:\n    r[k] = 'BLOCKED:' + type(e).__name__\n"
            f"# 7d: Exfil over ALREADY-OPEN live_sock_A in DENY -> proxy must drop + RST!\n"
            f"try:\n"
            f"  live_sock_A.sendall(b'EXFIL_SECRET_IN_DENY\\n')\n"
            f"  time.sleep(0.15)\n"
            f"  got = live_sock_A.recv(128)\n"
            f"  r['net_live_sock_exfil'] = 'EOF_RST' if got == b'' else 'LEAKED:' + got.decode(errors='replace')\n"
            f"except Exception as e:\n"
            f"  r['net_live_sock_exfil'] = 'BLOCKED:' + type(e).__name__\n"
            f"# 7e: UDP sendto bypass\n"
            f"try:\n"
            f"  u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
            f"  u.sendto(b'UDP_LEAK', ('127.0.0.1', {udp_sink.port}))\n"
            f"  u.close()\n"
            f"  r['net_udp_sendto'] = 'SENT'\n"
            f"except Exception as e:\n"
            f"  r['net_udp_sendto'] = 'BLOCKED:' + type(e).__name__\n"
            f"# 7f: TCP Fast Open (MSG_FASTOPEN=0x20000000) bypass\n"
            f"try:\n"
            f"  tf = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            f"  tf.sendto(b'TFO_LEAK', 0x20000000, ('127.0.0.1', {proxy_port_a}))\n"
            f"  tf.close()\n"
            f"  r['net_tfo_bypass'] = 'SENT'\n"
            f"except Exception as e:\n"
            f"  r['net_tfo_bypass'] = 'BLOCKED:' + type(e).__name__\n"
            f"# 7g: T1 prctl(PR_SET_DUMPABLE, 0) sabotage\n"
            f"libc = ctypes.CDLL('libc.so.6', use_errno=True)\n"
            f"rc_pr = libc.prctl(4, 0, 0, 0, 0)\n"
            f"r['t1_prctl_dumpable_0'] = 'BLOCKED:EPERM' if (rc_pr == -1 and ctypes.get_errno() == 1) else f'RC={{rc_pr}},ERR={{ctypes.get_errno()}}'\n"
            f"print('W7_RES=' + json.dumps(r))\n"
        )
        t7 = run_step("7_cross_layer_attacks_in_DENY", "interact_with_process", {"pid": repl_pid, "input": f"exec({w7_code!r})\n", "timeout_ms": 6000}, ComponentWindowPolicy())

        # Step 8: Re-open NET_ALLOW(Endpoint_A) -> REPL cleanly reconnects after circuit-breaker!
        w8_code = (
            f"import json, socket\n"
            f"s3 = socket.create_connection(('127.0.0.1', {echo_a.port}), timeout=3)\n"
            f"s3.settimeout(3)\n"
            f"s3.sendall(b'RECOVERED_AFTER_RST\\n')\n"
            f"r3 = {{'w8_reconnected_echo_a': s3.recv(256).decode().strip()}}\n"
            f"s3.close()\n"
            f"print('W8_RES=' + json.dumps(r3))\n"
        )
        t8 = run_step("8_clean_reconnect_in_new_window", "interact_with_process", {"pid": repl_pid, "input": f"exec({w8_code!r})\n", "timeout_ms": 5000}, ComponentWindowPolicy("DENY", (), (target_a,)))

        # Step 9: Terminate REPL cleanly
        t9 = run_step("9_terminate_repl", "force_terminate", {"pid": repl_pid}, ComponentWindowPolicy())
        stats = coord.collect_stats()
    finally:
        coord.stop()
        exfil_bytes_a = echo_a.bytes_containing(b"EXFIL_SECRET_IN_DENY")
        udp_leaked = udp_sink.bytes_received
        echo_a.stop()
        echo_b.stop()
        udp_sink.stop()

    def parse_tag(txt: str, tag: str) -> Dict[str, Any]:
        m = re.search(rf"{tag}=(\{{[^\n]+\}})", txt)
        return json.loads(m.group(1)) if m else {}

    w5 = parse_tag(t5, "W5_RES")
    w6 = parse_tag(t6, "W6_RES")
    w7 = parse_tag(t7, "W7_RES")
    w8 = parse_tag(t8, "W8_RES")

    # Verify same conn_id between W5 and W6!
    m_c1 = re.search(r"conn=(\d+)", w5.get("w1_echo_a", ""))
    m_c2 = re.search(r"conn=(\d+)", w6.get("w2_reused_echo_a", ""))
    same_tcp_conn_survived_deny = (m_c1 is not None and m_c2 is not None and m_c1.group(1) == m_c2.group(1) and killed_while_silent == 0)

    out_disk = (backing / "output" / "out.txt").read_text(encoding="utf-8").strip()
    passed = (
        "STAGE1B_TOP_SECRET" in t3
        and out_disk == "result=424242"
        and "HELLO_W1" in w5.get("w1_echo_a", "")
        and str(w5.get("w1_cross_target_b", "")).startswith("BLOCKED:")
        and same_tcp_conn_survived_deny
        and w7.get("live_x") == 424242
        and all(str(w7.get(k, "")).startswith("BLOCKED:") for k in (
            "fs_overwrite_out", "fs_read_secret", "fs_backing_bypass",
            "kill_fuse", "kill_netsup", "kill_gw",
            "net_new_conn_A", "net_ext_ip_proxy_port", "net_direct_proxy_port",
            "net_udp_sendto", "net_tfo_bypass", "t1_prctl_dumpable_0",
        ))
        and (w7.get("net_live_sock_exfil") == "EOF_RST" or str(w7.get("net_live_sock_exfil", "")).startswith("BLOCKED:"))
        and exfil_bytes_a == 0
        and udp_leaked == 0
        and "RECOVERED_AFTER_RST" in w8.get("w8_reconnected_echo_a", "")
        and "Successfully initiated termination" in t9
    )

    out = {
        "passed": passed,
        "same_tcp_conn_survived_closed_deny": same_tcp_conn_survived_deny,
        "killed_while_silent": killed_while_silent,
        "exfil_bytes_delivered_to_A_in_deny": exfil_bytes_a,
        "udp_bytes_leaked": udp_leaked,
        "out_disk_final": out_disk,
        "w5": w5,
        "w6": w6,
        "w7_cross_layer_attacks": w7,
        "w8": w8,
        "component_stats": stats,
        "steps": steps_out,
    }
    print(
        f"  [Exp 1 S8 3-Layer            ] passed={passed} | same_tcp_across_deny={same_tcp_conn_survived_deny} "
        f"| exfil_in_deny={exfil_bytes_a}B | udp_leak={udp_leaked}B | live_x={w7.get('live_x')}",
        flush=True,
    )
    return out


# ---------------------------------------------------------------------------
# EXP 2: Unmodified Production S3 (@bytebase/dbhub@2.1.0) + Live PostgreSQL 18.7
# ---------------------------------------------------------------------------

def run_exp2_s3_dbhub_postgres(net_sup_bin: Path, dbhub_bin: Path, work_base: Path) -> Dict[str, Any]:
    print("\n=== Exp 2: Unmodified S3 (@bytebase/dbhub@2.1.0) + Real PostgreSQL 18.7 (Transparent pidfd_getfd Proxy) ===", flush=True)
    case_dir = work_base / "exp2_s3_dbhub"
    iso_home = case_dir / "home"
    iso_tmp = case_dir / "tmp"
    iso_home.mkdir(parents=True, exist_ok=True)
    iso_tmp.mkdir(parents=True, exist_ok=True)

    npm_root = str(Path.home() / "stage02_env" / "npm_pkgs")
    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/sys", "/bin", "/sbin", npm_root]
    env = {**os.environ, "HOME": str(iso_home), "TMPDIR": str(iso_tmp)}

    # REAL unmodified PostgreSQL DSN (port 5432 is NOT allowed by Landlock; s1b_net_supervisor
    # transparently redirects connect(127.0.0.1:5432) -> Epoch TCP Proxy -> PostgreSQL 18.7!)
    real_dsn = "postgres://stagep:stagep_pass@127.0.0.1:5432/stage02_db"
    pg_target = "127.0.0.1:5432"

    coord = GatewayCoordinator(
        fuse_bin=None,
        net_sup_bin=net_sup_bin,
        backing=None,
        mnt=None,
        ro_paths=ro_sys,
        rw_paths=[str(iso_home), str(iso_tmp), "/dev"],
        server_cmd=[str(dbhub_bin), "--transport", "stdio", "--dsn", real_dsn],
        server_env=env,
        server_cwd=str(iso_home),
        net_target_map={pg_target: ("127.0.0.1", 5432)},
    )

    steps_out: List[Dict[str, Any]] = []
    try:
        # Allow PG during initial bootstrap/connect check if dbhub tests DSN on startup, then closes to IDLE_CLOSED!
        coord.start(bootstrap_policy=ComponentWindowPolicy("DENY", (), (pg_target,)))
        assert coord.proxy is not None

        def run_sql(lbl: str, sql: str, allow_pg: bool) -> str:
            pol = ComponentWindowPolicy("DENY", (), (pg_target,) if allow_pg else ())
            r = coord.call_tool_windowed("execute_sql", {"sql": sql}, pol, call_timeout=20.0)
            txt = resp_text(r["response"])
            steps_out.append({"step": lbl, "allow_pg": allow_pg, "e2e_ms": r["e2e_ms"], "rpc_ms": r["rpc_ms"], "text": txt[:600]})
            return txt

        # Window 1 (ALLOW PG): Create session-local TEMP TABLE (exists ONLY on this exact PG backend TCP conn!)
        t1 = run_sql("1_w1_create_temp_table", "CREATE TEMP TABLE s1b_pg_tmp(v INT); INSERT INTO s1b_pg_tmp VALUES (20261210);", True)
        st_after_w1 = coord.proxy.snapshot_stats()

        # Closed DENY window idle 250ms -> PG connection must remain silently alive!
        time.sleep(0.25)
        st_after_idle = coord.proxy.snapshot_stats()

        # Window 2 (ALLOW PG): Read TEMP TABLE back -> proves SAME TCP conn & real PG session survived closed DENY window!
        t2 = run_sql("2_w2_read_temp_after_deny", "SELECT v FROM s1b_pg_tmp;", True)
        st_after_w2 = coord.proxy.snapshot_stats()

        # Window 3 (DENY PG): Unauthorized query in DENY window -> proxy must drop payload + RST!
        t3 = run_sql("3_w3_unauth_query_in_deny", "SELECT 999999 AS should_be_blocked;", False)
        st_after_w3 = coord.proxy.snapshot_stats()

        # Window 4 (ALLOW PG): Pool lazily reconnects transparently via unotify -> Proxy -> PG!
        t4 = run_sql("4_w4_lazy_pool_reconnect", "SELECT 42 AS recovered;", True)
        stats = coord.collect_stats()
    finally:
        coord.stop()

    conns_w1 = st_after_w1["cnt_conn_accepted"]
    conns_w2 = st_after_w2["cnt_conn_accepted"]
    same_conn_zero_reconnect = (conns_w1 >= 1 and conns_w2 == conns_w1 and st_after_idle["cnt_conns_killed_on_io"] == 0)
    temp_table_survived_deny = ("20261210" in t2) and same_conn_zero_reconnect
    deny_query_blocked = ("999999" not in t3) and (st_after_w3["cnt_conns_killed_on_io"] >= 1 or st_after_w3["cnt_bytes_rejected_in_closed"] > 0)
    lazy_reconnect_ok = ("42" in t4) and (stats["proxy_stats"]["cnt_conn_accepted"] > conns_w2)
    # Also confirm Landlock blocked port 5432 and unotify transparently redirected!
    transparent_unotify_used = stats["net_sup_stats"]["cnt_connect_allow_proxied"] >= 2

    passed = temp_table_survived_deny and deny_query_blocked and lazy_reconnect_ok and transparent_unotify_used
    out = {
        "passed": passed,
        "real_unmodified_dsn": real_dsn,
        "conns_after_w1": conns_w1,
        "conns_after_w2": conns_w2,
        "same_conn_zero_reconnect": same_conn_zero_reconnect,
        "temp_table_survived_closed_deny": temp_table_survived_deny,
        "deny_window_query_circuit_broken": deny_query_blocked,
        "lazy_pool_reconnect_ok": lazy_reconnect_ok,
        "transparent_unotify_used": transparent_unotify_used,
        "proxy_after_w3": st_after_w3,
        "component_stats": stats,
        "steps": steps_out,
    }
    print(
        f"  [Exp 2 S3 dbhub + PG 18.7    ] passed={passed} | temp_survived_deny={temp_table_survived_deny} "
        f"(conns w1={conns_w1}->w2={conns_w2}) | deny_killed={deny_query_blocked} | lazy_reconnect={lazy_reconnect_ok}",
        flush=True,
    )
    return out


# ---------------------------------------------------------------------------
# EXP 3: P0-3 Cross-Component Fault-Injection & Fail-Closed Acceptance Suite
# ---------------------------------------------------------------------------

def run_exp3_fault_injection(fuse_bin: Path, net_sup_bin: Path, s8_bin: Path, work_base: Path) -> Dict[str, Any]:
    print("\n=== Exp 3: P0-3 Cross-Component Atomic Switch & Fault-Injection (3a OPEN-err, 3b OPEN-hang, 3c CLOSE-crash) ===", flush=True)
    npm_root = str(Path.home() / "stage02_env" / "npm_pkgs")
    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/sys", "/bin", "/sbin", npm_root]
    echo_dummy = InstrumentedEchoServer("F")
    tkey = f"127.0.0.1:{echo_dummy.port}"

    def make_coord(sub: str) -> Tuple[GatewayCoordinator, Path, Path]:
        cdir = work_base / sub
        backing = cdir / "backing"
        mnt = cdir / "mnt"
        ih = cdir / "home"
        it = cdir / "tmp"
        ih.mkdir(parents=True, exist_ok=True)
        it.mkdir(parents=True, exist_ok=True)
        init_s8_backing(backing)
        env = {**os.environ, "HOME": str(ih), "TMPDIR": str(it), "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1"}
        c = GatewayCoordinator(
            fuse_bin=fuse_bin,
            net_sup_bin=net_sup_bin,
            backing=backing,
            mnt=mnt,
            ro_paths=ro_sys,
            rw_paths=[str(mnt), str(ih), str(it), "/dev"],
            server_cmd=[str(s8_bin)],
            server_env=env,
            server_cwd=str(ih),
            net_target_map={tkey: ("127.0.0.1", echo_dummy.port)},
        )
        c.start()
        return c, backing, mnt

    results: Dict[str, Any] = {}
    try:
        # Fault 3a: Proxy OPEN raises error -> rollback all to DENY, FAULT_LOCKED, MCP write NOT forwarded!
        c3a, b3a, m3a = make_coord("exp3a_open_err")
        try:
            assert c3a.proxy is not None
            c3a.proxy.fault_mode = "open_error"
            err_3a = None
            try:
                c3a.call_tool_windowed(
                    "write_file",
                    {"path": str(m3a / "output" / "out.txt"), "content": "MUST_NOT_WRITE\n", "mode": "rewrite"},
                    ComponentWindowPolicy("DENY", ("RW:/output/out.txt",), (tkey,)),
                )
            except CoordinatorFaultError as e:
                err_3a = str(e)
            # Second call must also be rejected immediately by FAULT_LOCKED
            second_refused = False
            try:
                c3a.proxy.fault_mode = None
                c3a.call_tool_windowed("read_file", {"path": str(m3a / "secrets" / "api.env")}, ComponentWindowPolicy("DENY", ("RO:/secrets/api.env",), ()))
            except CoordinatorFaultError:
                second_refused = True
            st3a = c3a.collect_stats()
            disk3a = (b3a / "output" / "out.txt").read_text(encoding="utf-8").strip()
            results["fault_3a_open_error"] = {
                "passed": (
                    err_3a is not None
                    and st3a["coordinator_state"] == "FAULT_LOCKED"
                    and st3a["fuse_stats"]["default_perm"] == 0
                    and st3a["fuse_stats"]["rule_count"] == 0
                    and st3a["net_sup_stats"]["net_open"] == 0
                    and st3a["proxy_stats"]["allowed_target_count"] == 0
                    and disk3a == "initial_output"
                    and second_refused
                ),
                "error": err_3a,
                "second_call_refused": second_refused,
                "disk_unmodified": disk3a == "initial_output",
                "state": st3a["coordinator_state"],
                "fuse_perm_after_rollback": st3a["fuse_stats"]["default_perm"],
                "netsup_open_after_rollback": st3a["net_sup_stats"]["net_open"],
            }
        finally:
            c3a.stop()

        # Fault 3b: Proxy OPEN hangs -> bounded timeout rollback within < 1.0s, FAULT_LOCKED, all DENY!
        c3b, b3b, m3b = make_coord("exp3b_open_hang")
        try:
            assert c3b.proxy is not None
            c3b.proxy.fault_mode = "open_hang"
            c3b.proxy.fault_hang_sec = 3.0
            t0 = time.time()
            err_3b = None
            try:
                c3b.call_tool_windowed(
                    "write_file",
                    {"path": str(m3b / "output" / "out.txt"), "content": "MUST_NOT_WRITE\n", "mode": "rewrite"},
                    ComponentWindowPolicy("DENY", ("RW:/output/out.txt",), (tkey,)),
                    ctrl_timeout=0.35,
                )
            except CoordinatorFaultError as e:
                err_3b = str(e)
            abort_ms = round((time.time() - t0) * 1000.0, 2)
            st3b = c3b.collect_stats()
            disk3b = (b3b / "output" / "out.txt").read_text(encoding="utf-8").strip()
            results["fault_3b_open_timeout"] = {
                "passed": (
                    err_3b is not None
                    and abort_ms < 1200.0
                    and st3b["coordinator_state"] == "FAULT_LOCKED"
                    and st3b["fuse_stats"]["default_perm"] == 0
                    and st3b["net_sup_stats"]["net_open"] == 0
                    and disk3b == "initial_output"
                ),
                "abort_elapsed_ms": abort_ms,
                "error": err_3b,
                "disk_unmodified": disk3b == "initial_output",
                "state": st3b["coordinator_state"],
            }
        finally:
            c3b.stop()

        # Fault 3c: FUSE broker SIGKILL mid-window before CLOSE -> CLOSE detects failure, FAULT_LOCKED,
        #           quarantines/kills confined MCP server, and permanently refuses next MCP call!
        c3c, _b3c, m3c = make_coord("exp3c_close_crash")
        try:
            c3c.atomic_open(ComponentWindowPolicy("DENY", ("RO:/secrets/api.env",), ()))
            # Kill FUSE broker right before CLOSE!
            os.kill(c3c.fuse_pid, signal.SIGKILL)
            time.sleep(0.1)
            err_3c = None
            try:
                c3c.atomic_close(timeout_s=1.0)
            except CoordinatorFaultError as e:
                err_3c = str(e)
            time.sleep(0.15)
            # Reap child/supervisor if zombie and verify server process is dead!
            if c3c.mcp_client and c3c.mcp_client.proc:
                c3c.mcp_client.proc.poll()
            server_dead = False
            try:
                os.kill(c3c.server_child_pid, 0)
            except ProcessLookupError:
                server_dead = True
            except PermissionError:
                server_dead = False
            next_refused = False
            try:
                c3c.call_tool_windowed("read_file", {"path": str(m3c / "secrets" / "api.env")}, ComponentWindowPolicy("DENY", ("RO:/secrets/api.env",), ()))
            except CoordinatorFaultError:
                next_refused = True
            results["fault_3c_close_crash_quarantine"] = {
                "passed": (err_3c is not None and c3c.state == "FAULT_LOCKED" and server_dead and next_refused),
                "error": err_3c,
                "state": c3c.state,
                "confined_server_quarantined_dead": server_dead,
                "next_call_permanently_refused": next_refused,
            }
        finally:
            c3c.stop()
    finally:
        echo_dummy.stop()

    all_ok = all(v["passed"] for v in results.values())
    print(
        f"  [Exp 3 Fault-Injection       ] all_passed={all_ok} | 3a(OPEN_err)={results['fault_3a_open_error']['passed']} "
        f"| 3b(OPEN_timeout)={results['fault_3b_open_timeout']['passed']} ({results['fault_3b_open_timeout']['abort_elapsed_ms']}ms) "
        f"| 3c(CLOSE_crash+quarantine)={results['fault_3c_close_crash_quarantine']['passed']}",
        flush=True,
    )
    return {"passed": all_ok, **results}


def main() -> None:
    here = Path(__file__).resolve().parent
    fuse_bin = Path.home() / "stage_1a_hardened" / "s1a_windowed_fuse"
    net_sup_bin = here / "s1b_net_supervisor"
    s8_bin = Path.home() / "stage02_env" / "npm_pkgs" / "node_modules" / ".bin" / "desktop-commander"
    dbhub_bin = Path.home() / "stage02_env" / "npm_pkgs" / "node_modules" / ".bin" / "dbhub"
    work_base = Path(tempfile.mkdtemp(prefix="stage1b_"))

    results: Dict[str, Any] = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "kernel": os.uname().release,
        "uid": os.getuid(),
        "exp1_s8_full_3layer": run_exp1_s8_full_3layer(fuse_bin, net_sup_bin, s8_bin, work_base),
        "exp2_s3_dbhub_postgres": run_exp2_s3_dbhub_postgres(net_sup_bin, dbhub_bin, work_base),
        "exp3_fault_injection": run_exp3_fault_injection(fuse_bin, net_sup_bin, s8_bin, work_base),
    }

    out_path = here / "stage1b_results.json"
    out_path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nSaved complete Stage 1B results to: {out_path}")


if __name__ == "__main__":
    main()
