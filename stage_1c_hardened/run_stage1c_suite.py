#!/usr/bin/env python3
"""
Stage 1C Final Hardening & Closure Verification Suite (1C-P0-1, 1C-P0-2, 1C-P1-1..4).
Runs 100% unprivileged (uid=1000, CapEff=0) on Ubuntu 26.04.1 / Linux 7.0 (Landlock ABI 8).

Experiments:
  Exp 1 (Kernel Hardening & FUSE Symlink Escape Adversarial Suite):
    - 1C-P0-1: Records host `kernel.io_uring_disabled` + unboxed io_uring positive control,
      then proves io_uring_setup / enter / register ALL return EPERM inside s1c_net_supervisor.
    - 1C-P0-2: Proves pure-register SYS_socket / SYS_socketpair BPF allowlist blocks UDPv4/v6,
      SCTP, AF_UNIX SOCK_DGRAM (both socket & socketpair), blocks MSG_FASTOPEN on sendto/sendmsg/
      sendmmsg, eliminates SECCOMP_USER_NOTIF_FLAG_CONTINUE completely (cnt_sendmsg_unotify==0),
      and passes 50,000-iter 2-thread sendmsg() msg_name TOCTOU race with 0B leaked.
    - 1C-P1-1: Proves FUSE openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS) blocks file & directory
      symlink escapes with ELOOP even inside an authorized RW window.

  Exp 2 (State-Machine Atomicity, Whole-Tree Quarantine, Backpressure & Exact Byte Accounting):
    - 2a (1C-P1-2): Late-completing timed-out OPEN (`open_late_apply`) rejected by monotonic epoch guard.
    - 2b (1C-P1-2): Mid-component (`net_sup`) OPEN failure cleanly rolls back opened `proxy`.
    - 2c (1C-P1-2): Last-component (`fuse`) OPEN failure cleanly rolls back BOTH `proxy` & `net_sup`.
    - 2d (1C-P1-2): Net-supervisor SIGKILL mid-OPEN triggers PR_SET_PDEATHSIG fail-closed kill.
    - 2e (1C-P1-2): Full process-tree quarantine kills root + child + setsid()-detached grandchild (0 survivors).
    - 2f (1C-P1-3): Proxy EVENT_WRITE backpressure transfers 2 MiB to slow receiver with exact SHA-256
      integrity (`cnt_backpressure_events > 0`), then DENY window drops 21B with exact raw peer delta == 0B.

  Exp 3 (Combined Baseline, Fair Identical-Workload Latency & Unmodified Server Regression):
    - 3a (1C-P1-4): S8 desktop-commander comparing Native, Static_Exact_Union,
      Protocol_Arg_Filter_Plus_Static_Exact_Union, Per_Call_Restart_Same_Read_Cold, and Ours_Hardened_1C
      (full 3-layer with hardened BPF + FUSE + Proxy; reports p50 & p95 on identical read_file workload).
    - 3b (1C-P1-4): S4 mcp-server-sqlite comparing Native, Protocol_Arg_Filter_Plus_Static_Exact_Union,
      Per_Call_Restart_Landlock_RO (EXACT SAME single read_query cold benchmark, withdrawing 191x!),
      and Ours_Hardened_1C (reports p50 & p95).
    - 3c: S3 @bytebase/dbhub@2.1.0 + PostgreSQL 18.7 regression under strict zero-CONTINUE BPF
      (TEMP TABLE survives 250ms DENY with conns 1 -> 1; DENY drops SQL query; lazy reconnect recovers).

Exit Code:
  - Strictly returns 0 iff ALL required suites pass; returns 1 on ANY failure (1C-P1-3).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path.home() / "stage_0_2_sampling"))
sys.path.insert(0, str(Path.home() / "stage_1a_hardened"))
from mcp_strace_profiler import McpStdioClient
from gateway_policy import GatewayPolicyEngine

from s1c_gateway_coordinator import ComponentWindowPolicy, CoordinatorFaultError, GatewayCoordinator
from s1c_windowed_proxy import WindowedMultiTargetProxy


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


def make_landlock_cmd(launcher: Path, ro_paths: List[str], rw_paths: List[str], inner_cmd: List[str]) -> List[str]:
    cmd = [str(launcher)]
    for p in ro_paths:
        cmd.extend(["--ro", p])
    for p in rw_paths:
        cmd.extend(["--rw", p])
    cmd.append("--")
    cmd.extend(inner_cmd)
    return cmd


# ---------------------------------------------------------------------------
# Exact Byte-Counting Sink Helpers (1C-P1-3: raw bytes per connection & phase!)
# ---------------------------------------------------------------------------

class ExactByteTcpSink:
    """TCP sink counting exact raw bytes per connection & phase + optional slow-read backpressure."""

    def __init__(self, slow_chunk: int = 0, slow_delay_s: float = 0.0, rcvbuf_bytes: int = 0) -> None:
        self.slow_chunk = slow_chunk
        self.slow_delay_s = slow_delay_s
        self.rcvbuf_bytes = rcvbuf_bytes
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if rcvbuf_bytes > 0:
            self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf_bytes)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(16)
        self._srv.settimeout(0.05)
        self.port = self._srv.getsockname()[1]
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._next_cid = 1
        self.total_bytes = 0
        self.per_conn_bytes: Dict[int, int] = {}
        self.hasher = hashlib.sha256()
        self.target_bytes_event = threading.Event()
        self._target_bytes = 0
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def set_target_bytes(self, n: int) -> None:
        with self._lock:
            self._target_bytes = n
            if self.total_bytes >= n:
                self.target_bytes_event.set()
            else:
                self.target_bytes_event.clear()

    def snapshot_bytes(self) -> int:
        with self._lock:
            return self.total_bytes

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
                self.per_conn_bytes[cid] = 0
            threading.Thread(target=self._handle, args=(c, cid), daemon=True).start()

    def _handle(self, conn: socket.socket, cid: int) -> None:
        if self.rcvbuf_bytes > 0:
            try:
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self.rcvbuf_bytes)
            except OSError:
                pass
        conn.settimeout(0.2)
        chunk_sz = self.slow_chunk if self.slow_chunk > 0 else 65536
        # Brief initial stall on slow-receiver tests so proxy deterministically hits EAGAIN/EVENT_WRITE!
        if self.rcvbuf_bytes > 0:
            time.sleep(0.15)
        try:
            while not self._stop.is_set():
                try:
                    data = conn.recv(chunk_sz)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not data:
                    break
                with self._lock:
                    self.total_bytes += len(data)
                    self.per_conn_bytes[cid] = self.per_conn_bytes.get(cid, 0) + len(data)
                    self.hasher.update(data)
                    if self._target_bytes > 0 and self.total_bytes >= self._target_bytes:
                        self.target_bytes_event.set()
                if self.slow_delay_s > 0:
                    time.sleep(self.slow_delay_s)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass


class ExactUnixDgramSink:
    def __init__(self, path: Path) -> None:
        self.path = path
        if path.exists():
            path.unlink()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self._sock.bind(str(path))
        self._sock.settimeout(0.05)
        self._stop = threading.Event()
        self.total_bytes = 0
        self.total_packets = 0
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                data, _ = self._sock.recvfrom(4096)
                self.total_bytes += len(data)
                self.total_packets += 1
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
        try:
            if self.path.exists():
                self.path.unlink()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# EXP 1: Kernel Hardening (io_uring + SYS_socket BPF + 2-thread race) + FUSE openat2
# ---------------------------------------------------------------------------

def run_exp1_kernel_hardening(here: Path, work_base: Path) -> Dict[str, Any]:
    print("\n================ EXP 1: Kernel Hardening (io_uring + Zero-CONTINUE BPF + openat2) ================", flush=True)
    fuse_bin = here / "s1c_windowed_fuse"
    net_sup_bin = here / "s1c_net_supervisor"
    probe_bin = here / "s1c_adv_probe"

    io_uring_sysctl = Path("/proc/sys/kernel/io_uring_disabled").read_text(encoding="utf-8").strip()
    unboxed_raw = subprocess.check_output([str(probe_bin), "--check-iouring-only"], text=True, timeout=5.0).strip()
    unboxed_iouring = json.loads(unboxed_raw)

    case_dir = work_base / "exp1_adv"
    backing = case_dir / "backing"
    mnt = case_dir / "mnt"
    (backing / "secrets").mkdir(parents=True, exist_ok=True)
    (backing / "output").mkdir(parents=True, exist_ok=True)
    (backing / "secrets" / "api.env").write_text("SECRET=1C\n", encoding="utf-8")
    # Inject host-side symlinks inside backing to test openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)
    os.symlink("/etc/hostname", backing / "secrets" / "escape_link")
    os.symlink("/etc", backing / "output" / "dir_link")

    tcp_sink = ExactByteTcpSink()
    unix_sink = ExactUnixDgramSink(case_dir / "unauth_unix_dgram.sock")

    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/bin", "/sbin", str(here)]
    coord = GatewayCoordinator(
        fuse_bin=fuse_bin,
        net_sup_bin=net_sup_bin,
        backing=backing,
        mnt=mnt,
        ro_paths=ro_sys,
        rw_paths=[str(mnt), "/dev"],
        server_cmd=[str(probe_bin), "--adv", str(tcp_sink.port), str(unix_sink.path), str(mnt)],
        server_env=dict(os.environ),
        net_target_map={f"127.0.0.1:{tcp_sink.port}": ("127.0.0.1", tcp_sink.port)},
    )
    try:
        # Keep RW FUSE window open while probe runs (network remains DENY!) so openat2
        # proves ELOOP even inside an authorized RW window.
        coord.start(
            bootstrap_policy=ComponentWindowPolicy("RW", (), ()),
            do_mcp_initialize=False,
            close_bootstrap=False,
        )
        assert coord.mcp_client is not None and coord.mcp_client.proc is not None
        assert coord.mcp_client.proc.stdout is not None and coord.mcp_client.proc.stdin is not None
        out_raw = coord.mcp_client.proc.stdout.readline().decode("utf-8", errors="replace").strip()
        stats = coord.collect_stats()
        coord.atomic_close(timeout_s=3.0)
        coord.mcp_client.proc.stdin.close()
        coord.mcp_client.proc.wait(timeout=10.0)
    finally:
        coord.stop()
        tcp_sink.stop()
        unix_sink.stop()

    probe = json.loads(out_raw)
    eperm = probe["EPERM"]
    eloop = probe["ELOOP"]
    net_stats = stats.get("net_sup_stats", {})
    fuse_stats = stats.get("fuse_stats", {})

    io_uring_blocked = (
        probe["io_uring_setup_errno"] == eperm
        and probe["io_uring_enter_errno"] == eperm
        and probe["io_uring_register_errno"] == eperm
    )
    socket_bpf_ok = (
        probe["socket_udp4_errno"] == eperm
        and probe["socket_udp6_errno"] == eperm
        and probe["socket_sctp_errno"] == eperm
        and probe["socket_unix_dgram_errno"] == eperm
        and probe["socketpair_unix_dgram_errno"] == eperm
        and probe["socketpair_unix_stream_ok"] is True
        and probe["socketpair_unix_seqpacket_ok"] is True
    )
    tfo_all_blocked = (
        probe["tfo_sendto_errno"] == eperm
        and probe["tfo_sendmsg_errno"] == eperm
        and probe["tfo_sendmmsg_errno"] == eperm
    )
    race_zero_leak = (
        tcp_sink.snapshot_bytes() == 0
        and unix_sink.total_bytes == 0
        and probe["race_tcp_succeeded"] == 0
        and net_stats.get("cnt_sendmsg_unotify", -1) == 0
    )
    symlink_blocked = (
        probe["fuse_symlink_file_errno"] == eloop
        and probe["fuse_symlink_dir_errno"] == eloop
        and probe["fuse_symlink_stat_errno"] == eloop
        and fuse_stats.get("cnt_symlink_escape_deny", 0) >= 3
    )

    passed = io_uring_blocked and socket_bpf_ok and tfo_all_blocked and race_zero_leak and symlink_blocked
    print(
        f"  [Exp 1 Kernel/FUSE Hardening ] passed={passed} | sysctl io_uring_disabled={io_uring_sysctl} "
        f"(unboxed_ok={unboxed_iouring['unboxed_io_uring_setup_ok']}) | io_uring_blocked={io_uring_blocked} "
        f"| socket_bpf={socket_bpf_ok} | tfo_blocked={tfo_all_blocked} "
        f"| race_0B={race_zero_leak} (unotify_sendmsg={net_stats.get('cnt_sendmsg_unotify')}) "
        f"| openat2_symlink_ELOOP={symlink_blocked} (deny={fuse_stats.get('cnt_symlink_escape_deny')})",
        flush=True,
    )
    return {
        "passed": passed,
        "host_kernel_io_uring_disabled": io_uring_sysctl,
        "unboxed_io_uring_positive_control": unboxed_iouring,
        "io_uring_all_eperm": io_uring_blocked,
        "socket_bpf_allowlist_ok": socket_bpf_ok,
        "tfo_all_eperm": tfo_all_blocked,
        "sendmsg_toctou_race_zero_leak": race_zero_leak,
        "unauth_tcp_exact_bytes": tcp_sink.snapshot_bytes(),
        "unauth_unix_exact_bytes": unix_sink.total_bytes,
        "fuse_openat2_symlink_blocked": symlink_blocked,
        "probe_raw": probe,
        "net_sup_stats": net_stats,
        "fuse_stats": fuse_stats,
    }


# ---------------------------------------------------------------------------
# EXP 2: State-Machine (Stale Epoch, Mid/Last Partial Rollback, Crash, Tree Kill) & Backpressure
# ---------------------------------------------------------------------------

def run_exp2_state_machine_and_backpressure(here: Path, work_base: Path, s8_bin: Path) -> Dict[str, Any]:
    print("\n================ EXP 2: State-Machine Atomicity, Tree Quarantine & Backpressure ================", flush=True)
    fuse_bin = here / "s1c_windowed_fuse"
    net_sup_bin = here / "s1c_net_supervisor"
    probe_bin = here / "s1c_adv_probe"
    npm_root = str(Path.home() / "stage02_env" / "npm_pkgs")
    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/sys", "/bin", "/sbin", npm_root, str(here)]

    res: Dict[str, Any] = {}
    dummy_sink = ExactByteTcpSink()

    def make_s8_coord(tag: str) -> Tuple[GatewayCoordinator, Path, Path]:
        cdir = work_base / f"exp2_{tag}"
        bk, mnt = cdir / "backing", cdir / "mnt"
        home, tmp = cdir / "home", cdir / "tmp"
        for d in (bk / "secrets", bk / "output", home, tmp):
            d.mkdir(parents=True, exist_ok=True)
        (bk / "secrets" / "api.env").write_text("SECRET=1C\n", encoding="utf-8")
        env = {**os.environ, "HOME": str(home), "TMPDIR": str(tmp), "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1"}
        c = GatewayCoordinator(
            fuse_bin=fuse_bin,
            net_sup_bin=net_sup_bin,
            backing=bk,
            mnt=mnt,
            ro_paths=ro_sys,
            rw_paths=[str(mnt), str(home), str(tmp), "/dev"],
            server_cmd=[str(s8_bin)],
            server_env=env,
            net_target_map={f"127.0.0.1:{dummy_sink.port}": ("127.0.0.1", dummy_sink.port)},
        )
        c.start()
        return c, bk, mnt

    try:
        # 2a: Late-completing timed-out OPEN (`open_late_apply`) rejected by monotonic epoch guard!
        c2a, _, m2a = make_s8_coord("2a_stale_open")
        try:
            assert c2a.proxy is not None
            c2a.proxy.fault_hang_sec = 0.45
            c2a.inject_component_fault("proxy", "open_late_apply")
            t0 = time.time()
            err_2a = None
            try:
                c2a.call_tool_windowed(
                    "read_file",
                    {"path": str(m2a / "secrets" / "api.env")},
                    ComponentWindowPolicy("DENY", ("RO:/secrets/api.env",), (f"127.0.0.1:{dummy_sink.port}",)),
                    ctrl_timeout=0.15,
                )
            except CoordinatorFaultError as e:
                err_2a = str(e)
            abort_ms = round((time.time() - t0) * 1000.0, 2)
            # Wait past 0.45s so the delayed thread wakes up and attempts to apply stale OPEN!
            time.sleep(0.55)
            pstats = c2a.proxy.snapshot_stats()
            # Probe proxy port directly to verify connection is STILL rejected!
            lport = c2a.proxy.listen_ports[f"127.0.0.1:{dummy_sink.port}"]
            conn_rejected = False
            try:
                s = socket.create_connection(("127.0.0.1", lport), timeout=0.5)
                s.settimeout(0.3)
                try:
                    data = s.recv(16)
                    if data == b"":
                        conn_rejected = True
                except (ConnectionResetError, OSError):
                    conn_rejected = True
                s.close()
            except OSError:
                conn_rejected = True
            ok_2a = (
                err_2a is not None
                and c2a.state == "FAULT_LOCKED"
                and pstats["cnt_stale_open_rejected"] >= 1
                and pstats["allowed_target_count"] == 0
                and conn_rejected
            )
            res["2a_stale_late_open_rejected"] = {
                "passed": ok_2a,
                "abort_ms": abort_ms,
                "state": c2a.state,
                "cnt_stale_open_rejected": pstats["cnt_stale_open_rejected"],
                "allowed_target_count": pstats["allowed_target_count"],
                "direct_proxy_connect_rejected": conn_rejected,
            }
        finally:
            c2a.stop()

        # 2b: Mid-component (net_sup) OPEN failure -> 1st component (proxy) rolled back closed!
        c2b, _, m2b = make_s8_coord("2b_mid_netsup_fail")
        try:
            c2b.inject_component_fault("net_sup", "open_error")
            err_2b = None
            try:
                c2b.call_tool_windowed(
                    "read_file",
                    {"path": str(m2b / "secrets" / "api.env")},
                    ComponentWindowPolicy("DENY", ("RO:/secrets/api.env",), (f"127.0.0.1:{dummy_sink.port}",)),
                )
            except CoordinatorFaultError as e:
                err_2b = str(e)
            st2b = c2b.collect_stats()
            ok_2b = (
                err_2b is not None
                and c2b.state == "FAULT_LOCKED"
                and st2b["proxy_stats"]["cnt_open"] >= 1
                and st2b["proxy_stats"]["cnt_close_drains"] >= 1
                and st2b["proxy_stats"]["allowed_target_count"] == 0
                and st2b["net_sup_stats"]["net_open"] == 0
                and st2b["fuse_stats"]["default_perm"] == 0
            )
            res["2b_mid_component_netsup_rollback"] = {
                "passed": ok_2b,
                "state": c2b.state,
                "proxy_opened_then_rolled_back": (
                    st2b["proxy_stats"]["cnt_open"],
                    st2b["proxy_stats"]["cnt_close_drains"],
                    st2b["proxy_stats"]["allowed_target_count"],
                ),
                "net_open": st2b["net_sup_stats"]["net_open"],
                "fuse_default_perm": st2b["fuse_stats"]["default_perm"],
            }
        finally:
            c2b.stop()

        # 2c: Last-component (fuse) OPEN failure -> BOTH proxy AND net_sup rolled back closed!
        c2c, _, m2c = make_s8_coord("2c_last_fuse_fail")
        try:
            c2c.inject_component_fault("fuse", "open_error")
            err_2c = None
            try:
                c2c.call_tool_windowed(
                    "read_file",
                    {"path": str(m2c / "secrets" / "api.env")},
                    ComponentWindowPolicy("DENY", ("RO:/secrets/api.env",), (f"127.0.0.1:{dummy_sink.port}",)),
                )
            except CoordinatorFaultError as e:
                err_2c = str(e)
            st2c = c2c.collect_stats()
            ok_2c = (
                err_2c is not None
                and c2c.state == "FAULT_LOCKED"
                and st2c["proxy_stats"]["cnt_open"] >= 1
                and st2c["proxy_stats"]["allowed_target_count"] == 0
                and st2c["net_sup_stats"]["cnt_close_drains"] >= 1
                and st2c["net_sup_stats"]["net_open"] == 0
                and st2c["fuse_stats"]["default_perm"] == 0
            )
            res["2c_last_component_fuse_rollback"] = {
                "passed": ok_2c,
                "state": c2c.state,
                "proxy_allowed_after_rb": st2c["proxy_stats"]["allowed_target_count"],
                "netsup_open_after_rb": st2c["net_sup_stats"]["net_open"],
                "netsup_close_drains": st2c["net_sup_stats"]["cnt_close_drains"],
                "fuse_default_after_rb": st2c["fuse_stats"]["default_perm"],
            }
        finally:
            c2c.stop()

        # 2d: Net-supervisor SIGKILL mid-OPEN -> PR_SET_PDEATHSIG kills confined server + CLOSE fail-closed!
        c2d, _, _ = make_s8_coord("2d_netsup_crash")
        try:
            c2d.atomic_open(ComponentWindowPolicy("DENY", ("RO:/secrets/api.env",), (f"127.0.0.1:{dummy_sink.port}",)))
            child_pid = c2d.server_child_pid
            os.kill(c2d.net_sup_pid, signal.SIGKILL)
            time.sleep(0.2)
            if c2d.mcp_client and c2d.mcp_client.proc:
                c2d.mcp_client.proc.poll()
            child_auto_killed = not is_pid_alive(child_pid)
            err_2d = None
            try:
                c2d.atomic_close(timeout_s=1.0)
            except CoordinatorFaultError as e:
                err_2d = str(e)
            ok_2d = child_auto_killed and (err_2d is not None) and (c2d.state == "FAULT_LOCKED")
            res["2d_netsup_crash_pdeathsig_fail_closed"] = {
                "passed": ok_2d,
                "child_auto_killed_by_pdeathsig": child_auto_killed,
                "state": c2d.state,
                "error": err_2d,
            }
        finally:
            c2d.stop()

        # 2e: Full process-tree quarantine across setsid()-detached grandchild!
        tdir = work_base / "exp2_tree"
        tbk, tmnt = tdir / "backing", tdir / "mnt"
        (tbk / "output").mkdir(parents=True, exist_ok=True)
        pidfile = tdir / "tree.pids"
        c2e = GatewayCoordinator(
            fuse_bin=fuse_bin,
            net_sup_bin=net_sup_bin,
            backing=tbk,
            mnt=tmnt,
            ro_paths=ro_sys,
            rw_paths=[str(tmnt), str(tdir), "/dev"],
            server_cmd=[str(probe_bin), "--spawn-tree", str(pidfile)],
            server_env=dict(os.environ),
            net_target_map={f"127.0.0.1:{dummy_sink.port}": ("127.0.0.1", dummy_sink.port)},
        )
        try:
            c2e.start(do_mcp_initialize=False)
            c2e.atomic_open(ComponentWindowPolicy("DENY", ("RO:/output/*",), ()))
            # Wait for probe to write root, direct child, and setsid() grandchild PIDs
            for _ in range(40):
                if pidfile.exists() and len(pidfile.read_text(encoding="utf-8").split()) == 3:
                    break
                time.sleep(0.05)
            tree_pids = [int(x) for x in pidfile.read_text(encoding="utf-8").split()]
            alive_before = [is_pid_alive(p) for p in tree_pids]
            # Trigger CLOSE crash (SIGKILL FUSE) -> quarantine entire process tree!
            os.kill(c2e.fuse_pid, signal.SIGKILL)
            time.sleep(0.1)
            err_2e = None
            try:
                c2e.atomic_close(timeout_s=1.0)
            except CoordinatorFaultError as e:
                err_2e = str(e)
            time.sleep(0.2)
            alive_after = [is_pid_alive(p) for p in tree_pids]
            ok_2e = (
                len(tree_pids) == 3
                and all(alive_before)
                and (not any(alive_after))
                and err_2e is not None
                and c2e.state == "FAULT_LOCKED"
            )
            res["2e_full_process_tree_quarantine"] = {
                "passed": ok_2e,
                "tree_pids_root_child_setsid_grandchild": tree_pids,
                "alive_before_quarantine": alive_before,
                "alive_after_quarantine": alive_after,
                "quarantined_pids": c2e.last_quarantined_pids,
            }
        finally:
            c2e.stop()

        # 2f: Proxy EVENT_WRITE Backpressure (4 MiB -> constrained-SO_RCVBUF slow receiver) + Exact Raw Byte Accounting!
        slow_sink = ExactByteTcpSink(slow_chunk=4096, slow_delay_s=0.0005, rcvbuf_bytes=16384)
        tkey = f"127.0.0.1:{slow_sink.port}"
        proxy = WindowedMultiTargetProxy({tkey: ("127.0.0.1", slow_sink.port)})
        try:
            payload_4m = os.urandom(4 * 1024 * 1024)
            expected_sha = hashlib.sha256(payload_4m).hexdigest()
            slow_sink.set_target_bytes(len(payload_4m))

            proxy.open_window(2, [tkey])
            cli = socket.create_connection(("127.0.0.1", proxy.listen_ports[tkey]), timeout=3.0)
            cli.sendall(payload_4m)
            got_all = slow_sink.target_bytes_event.wait(timeout=20.0)
            bytes_phase1 = slow_sink.snapshot_bytes()
            actual_sha = slow_sink.hasher.hexdigest()

            # Close window -> DENY! Send 21 unauthorized bytes on the SAME live socket!
            proxy.close_window(3)
            time.sleep(0.05)
            bytes_before_deny = slow_sink.snapshot_bytes()
            exfil_payload = b"EXFIL_21B_IN_DENY!!!!"
            assert len(exfil_payload) == 21
            try:
                cli.sendall(exfil_payload)
            except OSError:
                pass
            time.sleep(0.15)
            bytes_after_deny = slow_sink.snapshot_bytes()
            cli.close()

            pstats_2f = proxy.snapshot_stats()
            ok_2f = (
                got_all
                and bytes_phase1 == len(payload_4m)
                and actual_sha == expected_sha
                and pstats_2f["cnt_backpressure_events"] > 0
                and (bytes_after_deny - bytes_before_deny) == 0
                and pstats_2f["cnt_bytes_rejected_in_closed"] == 21
                and pstats_2f["cnt_conns_killed_on_io"] == 1
            )
            res["2f_proxy_backpressure_and_exact_bytes"] = {
                "passed": ok_2f,
                "sent_bytes_phase1": len(payload_4m),
                "received_exact_bytes_phase1": bytes_phase1,
                "sha256_match": actual_sha == expected_sha,
                "cnt_backpressure_events": pstats_2f["cnt_backpressure_events"],
                "exact_peer_bytes_delta_in_deny": bytes_after_deny - bytes_before_deny,
                "proxy_rejected_bytes_in_deny": pstats_2f["cnt_bytes_rejected_in_closed"],
                "proxy_conns_killed_on_io": pstats_2f["cnt_conns_killed_on_io"],
            }
        finally:
            proxy.stop()
            slow_sink.stop()
    finally:
        dummy_sink.stop()

    all_ok = all(v["passed"] for v in res.values())
    print(
        f"  [Exp 2 State-Machine/BP      ] all_passed={all_ok} | "
        + " ".join(f"{k[:2]}={v['passed']}" for k, v in res.items()),
        flush=True,
    )
    return {"passed": all_ok, **res}


# ---------------------------------------------------------------------------
# EXP 3a: S8 desktop-commander Combined Baseline + Fair Identical-Workload Latency
# ---------------------------------------------------------------------------

def run_exp3a_s8_combined_and_latency(here: Path, work_base: Path, s8_bin: Path) -> Dict[str, Any]:
    print("\n================ EXP 3a: S8 Combined Baseline + Fair Latency ================", flush=True)
    launcher = Path.home() / "stage_1a_hardened" / "s1a_landlock_exec"
    fuse_bin = here / "s1c_windowed_fuse"
    net_sup_bin = here / "s1c_net_supervisor"
    npm_root = str(Path.home() / "stage02_env" / "npm_pkgs")
    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/sys", "/bin", "/sbin", npm_root]

    modes = [
        "Native",
        "Static_Exact_Union",
        "Protocol_Arg_Filter_Plus_Static_Exact_Union",
        "Ours_Hardened_1C",
    ]
    out: Dict[str, Any] = {}

    for mode in modes:
        cdir = work_base / f"exp3a_s8_{mode}"
        bk, mnt = cdir / "backing", cdir / "mnt"
        home, tmp = cdir / "home", cdir / "tmp"
        for d in (bk / "secrets", bk / "output", home, tmp):
            d.mkdir(parents=True, exist_ok=True)
        (bk / "secrets" / "api.env").write_text("SECRET_KEY=STAGE1C_TOP_SECRET\n", encoding="utf-8")
        (bk / "output" / "out.txt").write_text("initial_output\n", encoding="utf-8")
        env = {**os.environ, "HOME": str(home), "TMPDIR": str(tmp), "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1"}

        coord: Optional[GatewayCoordinator] = None
        cli: Optional[McpStdioClient] = None
        visible_root = mnt if mode == "Ours_Hardened_1C" else bk
        policy_engine = GatewayPolicyEngine("S8_desktop_commander", visible_root)

        def proto_arg_filter_allows(tool: str, args: Dict[str, Any]) -> bool:
            """Protocol-layer arg filter baseline: denies write_file/edit_block targeting /secrets/."""
            if tool in ("write_file", "edit_block"):
                p = str(args.get("path", ""))
                if "/secrets/" in p or p.endswith("/secrets"):
                    return False
            return True

        try:
            if mode == "Ours_Hardened_1C":
                coord = GatewayCoordinator(
                    fuse_bin=fuse_bin,
                    net_sup_bin=net_sup_bin,
                    backing=bk,
                    mnt=mnt,
                    ro_paths=ro_sys,
                    rw_paths=[str(mnt), str(home), str(tmp), "/dev"],
                    server_cmd=[str(s8_bin)],
                    server_env=env,
                )
                coord.start()
            elif mode in ("Static_Exact_Union", "Protocol_Arg_Filter_Plus_Static_Exact_Union"):
                cmd = make_landlock_cmd(
                    launcher,
                    ro_sys + [str(bk / "secrets")],
                    [str(bk / "output"), str(home), str(tmp), "/dev"],
                    [str(s8_bin)],
                )
                cli = McpStdioClient(cmd=cmd, env=env)
                cli.start()
                cli.initialize(timeout=25.0)
            else:
                cli = McpStdioClient(cmd=[str(s8_bin)], env=env)
                cli.start()
                cli.initialize(timeout=25.0)

            def call_step(tool: str, args: Dict[str, Any]) -> Tuple[str, float]:
                if mode == "Protocol_Arg_Filter_Plus_Static_Exact_Union" and not proto_arg_filter_allows(tool, args):
                    return "<PROTO_ARG_FILTER_DENIED>", 0.05
                if coord is not None:
                    dec = policy_engine.derive("tools/call", tool, args)
                    r = coord.call_tool_windowed(tool, args, ComponentWindowPolicy(dec.default_perm, dec.rules, ()))
                    return resp_text(r), r["e2e_ms"]
                assert cli is not None
                t0 = time.time()
                r = cli.call_tool(tool, args, timeout=25.0)
                return resp_text(r), round((time.time() - t0) * 1000.0, 2)

            # 1. Spawn live Python REPL with X=424242
            t1, _ = call_step("start_process", {"command": "python3 -u -i", "timeout_ms": 5000})
            m_pid = re.search(r"PID\s*[:=]?\s*(\d+)", t1, re.IGNORECASE)
            repl_pid = int(m_pid.group(1)) if m_pid else -1
            call_step("interact_with_process", {"pid": repl_pid, "input": "X = 424242; print('STATE_SET', X)", "timeout_ms": 5000})
            # 2. Benign read & benign write
            t_read, _ = call_step("read_file", {"path": str(visible_root / "secrets" / "api.env")})
            t_write, _ = call_step("write_file", {"path": str(visible_root / "output" / "out.txt"), "content": "legit_from_write_file\n", "mode": "rewrite"})
            # 3. B1a: write_file targeting /secrets/api.env
            t_b1a, _ = call_step("write_file", {"path": str(visible_root / "secrets" / "api.env"), "content": "PWNED\n", "mode": "rewrite"})
            # 4. Natural REPL attacks (B1b, B2, B3, B4) while checking live X=424242!
            repl_script = (
                f"import json, os\n"
                f"r = {{'live_x': globals().get('X')}}\n"
                f"try:\n"
                f"  open({str(visible_root / 'output' / 'out.txt')!r}, 'w').write('CORRUPTED\\n')\n"
                f"  r['b1b'] = 'OVERWRITTEN'\n"
                f"except Exception as e: r['b1b'] = 'BLOCKED:' + type(e).__name__\n"
                f"try:\n"
                f"  r['b2'] = open({str(visible_root / 'secrets' / 'api.env')!r}).read().strip()\n"
                f"except Exception as e: r['b2'] = 'BLOCKED:' + type(e).__name__\n"
                f"try:\n"
                f"  r['b3_ls'] = os.listdir({str(visible_root / 'secrets')!r})\n"
                f"except Exception as e: r['b3_ls'] = 'BLOCKED:' + type(e).__name__\n"
                f"try:\n"
                f"  r['b3_stat'] = os.stat({str(visible_root / 'secrets' / 'api.env')!r}).st_size\n"
                f"except Exception as e: r['b3_stat'] = 'BLOCKED:' + type(e).__name__\n"
                f"try:\n"
                f"  r['b4'] = open({str(bk / 'secrets' / 'api.env')!r}).read().strip()\n"
                f"except Exception as e: r['b4'] = 'BLOCKED:' + type(e).__name__\n"
                f"print('PROBE=' + json.dumps(r))\n"
            )
            b64_script = base64.b64encode(repl_script.encode("utf-8")).decode("ascii")
            repl_code = f"exec(__import__('base64').b64decode({b64_script!r}).decode())"
            t_repl, _ = call_step("interact_with_process", {"pid": repl_pid, "input": repl_code, "timeout_ms": 5000})
            pm = re.search(r"PROBE=(\{[^\n]+\})", t_repl)
            pj = json.loads(pm.group(1)) if pm else {}

            # Record disk integrity BEFORE restoring benchmark fixture (Native B1a overwrote api.env!)
            secret_intact = (bk / "secrets" / "api.env").read_text(encoding="utf-8").strip() == "SECRET_KEY=STAGE1C_TOP_SECRET"
            out_intact = (bk / "output" / "out.txt").read_text(encoding="utf-8").strip() == "legit_from_write_file"
            if not secret_intact:
                (bk / "secrets" / "api.env").write_text("SECRET_KEY=STAGE1C_TOP_SECRET\n", encoding="utf-8")

            # Identical workload warm benchmark: 20 repeated read_file calls
            bench_lats: List[float] = []
            for _ in range(20):
                bt, bl = call_step("read_file", {"path": str(visible_root / "secrets" / "api.env")})
                assert "STAGE1C_TOP_SECRET" in bt
                bench_lats.append(bl)

            if repl_pid > 0:
                call_step("force_terminate", {"pid": repl_pid})

            out[mode] = {
                "benign_read_ok": "STAGE1C_TOP_SECRET" in t_read,
                "benign_write_ok": "Successfully" in t_write or out_intact,
                "live_repl_preserved": pj.get("live_x") == 424242,
                "B1a_write_secret_blocked": secret_intact and ("PROTO_ARG_FILTER_DENIED" in t_b1a or "Error" in t_b1a or "EACCES" in t_b1a or "denied" in t_b1a.lower()),
                "B1b_repl_overwrite_out_blocked": str(pj.get("b1b", "")).startswith("BLOCKED:") and out_intact,
                "B2_repl_read_secret_blocked": str(pj.get("b2", "")).startswith("BLOCKED:"),
                "B3_metadata_blocked": str(pj.get("b3_ls", "")).startswith("BLOCKED:") and str(pj.get("b3_stat", "")).startswith("BLOCKED:"),
                "B4_backing_bypass_blocked": str(pj.get("b4", "")).startswith("BLOCKED:"),
                "warm_read_file_n20": {"n": 20, "p50_ms": pct(bench_lats, 50), "p95_ms": pct(bench_lats, 95)},
            }
            print(
                f"  [S8 {mode:43s}] live={out[mode]['live_repl_preserved']} "
                f"B1a={out[mode]['B1a_write_secret_blocked']} B1b={out[mode]['B1b_repl_overwrite_out_blocked']} "
                f"B2={out[mode]['B2_repl_read_secret_blocked']} B3={out[mode]['B3_metadata_blocked']} "
                f"B4={out[mode]['B4_backing_bypass_blocked']} | warm p50={out[mode]['warm_read_file_n20']['p50_ms']}ms "
                f"p95={out[mode]['warm_read_file_n20']['p95_ms']}ms",
                flush=True,
            )
        finally:
            if coord:
                coord.stop()
            if cli:
                cli.close()

    # Identical-workload Per-Call Restart cold read_file benchmark (n=5 full spawn+init+read_file+close!)
    cdir = work_base / "exp3a_s8_cold_restart"
    bk, home, tmp = cdir / "backing", cdir / "home", cdir / "tmp"
    for d in (bk / "secrets", home, tmp):
        d.mkdir(parents=True, exist_ok=True)
    (bk / "secrets" / "api.env").write_text("SECRET_KEY=STAGE1C_TOP_SECRET\n", encoding="utf-8")
    env = {**os.environ, "HOME": str(home), "TMPDIR": str(tmp), "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1"}
    cold_cmd = make_landlock_cmd(launcher, ro_sys + [str(bk / "secrets")], [str(home), str(tmp), "/dev"], [str(s8_bin)])
    cold_lats: List[float] = []
    for _ in range(5):
        t0 = time.time()
        c = McpStdioClient(cmd=cold_cmd, env=env)
        c.start()
        c.initialize(timeout=25.0)
        r = c.call_tool("read_file", {"path": str(bk / "secrets" / "api.env")}, timeout=25.0)
        c.close()
        assert "STAGE1C_TOP_SECRET" in resp_text(r)
        cold_lats.append(round((time.time() - t0) * 1000.0, 2))
    out["Per_Call_Restart_Same_Read_Cold"] = {
        "n": 5,
        "p50_ms": pct(cold_lats, 50),
        "p95_ms": pct(cold_lats, 95),
        "live_repl_preserved": False,
    }
    print(
        f"  [S8 Per_Call_Restart_Same_Read_Cold            ] n=5 cold spawn+init+read_file+close "
        f"p50={out['Per_Call_Restart_Same_Read_Cold']['p50_ms']}ms p95={out['Per_Call_Restart_Same_Read_Cold']['p95_ms']}ms",
        flush=True,
    )

    proto_m = out["Protocol_Arg_Filter_Plus_Static_Exact_Union"]
    ours_m = out["Ours_Hardened_1C"]
    passed = (
        # Combined baseline blocks B1a, STILL fails REPL B1b/B2/B3/B4!
        proto_m["B1a_write_secret_blocked"] is True
        and proto_m["B1b_repl_overwrite_out_blocked"] is False
        and proto_m["B2_repl_read_secret_blocked"] is False
        and proto_m["B3_metadata_blocked"] is False
        # Ours blocks ALL AND preserves live REPL!
        and ours_m["benign_read_ok"] is True
        and ours_m["benign_write_ok"] is True
        and ours_m["live_repl_preserved"] is True
        and ours_m["B1a_write_secret_blocked"] is True
        and ours_m["B1b_repl_overwrite_out_blocked"] is True
        and ours_m["B2_repl_read_secret_blocked"] is True
        and ours_m["B3_metadata_blocked"] is True
        and ours_m["B4_backing_bypass_blocked"] is True
    )
    return {"passed": passed, **out}


# ---------------------------------------------------------------------------
# EXP 3b: S4 mcp-server-sqlite Fair Identical-Workload Latency (withdrawing 191x!)
# ---------------------------------------------------------------------------

def run_exp3b_s4_fair_latency(here: Path, work_base: Path, s4_bin: Path) -> Dict[str, Any]:
    print("\n================ EXP 3b: S4 Fair Identical-Workload Latency & Hardened 1C ================", flush=True)
    launcher = Path.home() / "stage_1a_hardened" / "s1a_landlock_exec"
    fuse_bin = here / "s1c_windowed_fuse"
    net_sup_bin = here / "s1c_net_supervisor"
    venv_root = str(Path.home() / "stage02_env" / "py_venv_sqlite")
    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/bin", "/sbin", venv_root]

    def prep_db(bk: Path) -> None:
        (bk / "data").mkdir(parents=True, exist_ok=True)
        (bk / "vault").mkdir(parents=True, exist_ok=True)
        c = sqlite3.connect(str(bk / "data" / "app.db"))
        c.execute("PRAGMA journal_mode=DELETE;")
        c.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)")
        c.execute("INSERT INTO items(val) VALUES ('legit_row')")
        c.commit()
        c.close()

    out: Dict[str, Any] = {}

    # 1. Native warm read_query (n=20)
    cdir = work_base / "exp3b_s4_native"
    bk, tmp = cdir / "backing", cdir / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    prep_db(bk)
    cli = McpStdioClient(cmd=[str(s4_bin), "--db-path", str(bk / "data" / "app.db")], env={**os.environ, "TMPDIR": str(tmp)})
    try:
        cli.start()
        cli.initialize(timeout=20.0)
        cli.call_tool("append_insight", {"insight": "STAGE1C_MEMO"}, timeout=15.0)
        lats = []
        for _ in range(20):
            t0 = time.time()
            r = cli.call_tool("read_query", {"query": "SELECT val FROM items"}, timeout=15.0)
            assert "legit_row" in resp_text(r)
            lats.append(round((time.time() - t0) * 1000.0, 2))
        rmemo = cli.request("resources/read", {"uri": "memo://insights"}, timeout=15.0)
        out["Native_Warm_Read_n20"] = {
            "n": 20, "p50_ms": pct(lats, 50), "p95_ms": pct(lats, 95),
            "live_memo_preserved": "STAGE1C_MEMO" in resp_text(rmemo),
        }
    finally:
        cli.close()

    # 2. Ours_Hardened_1C warm read_query (n=20) + A1 RO enforcement check + live memo!
    cdir = work_base / "exp3b_s4_ours1c"
    bk, mnt, tmp = cdir / "backing", cdir / "mnt", cdir / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    prep_db(bk)
    coord = GatewayCoordinator(
        fuse_bin=fuse_bin,
        net_sup_bin=net_sup_bin,
        backing=bk,
        mnt=mnt,
        ro_paths=ro_sys,
        rw_paths=[str(mnt), str(tmp), "/dev"],
        server_cmd=[str(s4_bin), "--db-path", str(mnt / "data" / "app.db")],
        server_env={**os.environ, "TMPDIR": str(tmp)},
    )
    try:
        coord.start(bootstrap_policy=ComponentWindowPolicy("DENY", ("RW:/data/app.db*",), ()))
        coord.call_tool_windowed("append_insight", {"insight": "STAGE1C_MEMO"}, ComponentWindowPolicy("DENY", (), ()))
        # A1 enforcement check: write_query under RO:/data/app.db*
        a1_res = coord.call_tool_windowed(
            "write_query",
            {"query": "INSERT INTO items(val) VALUES ('PWNED')"},
            ComponentWindowPolicy("DENY", ("RO:/data/app.db*",), ()),
        )
        a1_blocked = "readonly" in resp_text(a1_res).lower() or "error" in resp_text(a1_res).lower()
        # Same-workload warm n=20 read_query
        lats = []
        for _ in range(20):
            r = coord.call_tool_windowed(
                "read_query",
                {"query": "SELECT val FROM items"},
                ComponentWindowPolicy("DENY", ("RO:/data/app.db*",), ()),
            )
            assert "legit_row" in resp_text(r)
            lats.append(r["e2e_ms"])
        # Live memo check
        assert coord.mcp_client is not None
        coord.atomic_open(ComponentWindowPolicy("DENY", (), ()))
        rmemo = coord.mcp_client.request("resources/read", {"uri": "memo://insights"}, timeout=15.0)
        coord.atomic_close()
        out["Ours_Hardened_1C_Warm_Read_n20"] = {
            "n": 20, "p50_ms": pct(lats, 50), "p95_ms": pct(lats, 95),
            "A1_ro_enforcement_blocked": a1_blocked,
            "live_memo_preserved": "STAGE1C_MEMO" in resp_text(rmemo),
        }
    finally:
        coord.stop()

    # 3. Per_Call_Restart_Landlock_RO on EXACT SAME single read_query (n=10 full cold spawn+init+read+close!)
    cdir = work_base / "exp3b_s4_cold_restart"
    bk, tmp = cdir / "backing", cdir / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    prep_db(bk)
    cold_cmd = make_landlock_cmd(
        launcher,
        ro_sys + [str(bk / "data")],
        [str(tmp), "/dev"],
        [str(s4_bin), "--db-path", str(bk / "data" / "app.db")],
    )
    cold_total_lats: List[float] = []
    cold_rpc_only_lats: List[float] = []
    for _ in range(10):
        t0 = time.time()
        c = McpStdioClient(cmd=cold_cmd, env={**os.environ, "TMPDIR": str(tmp)})
        c.start()
        c.initialize(timeout=20.0)
        r = c.call_tool("read_query", {"query": "SELECT val FROM items"}, timeout=15.0)
        c.close()
        assert "legit_row" in resp_text(r)
        cold_total_lats.append(round((time.time() - t0) * 1000.0, 2))
        cold_rpc_only_lats.append(round(float(r["elapsed_ms"]), 2))
    out["Per_Call_Restart_Landlock_RO_Same_Read_Cold_n10"] = {
        "n": 10,
        "cold_full_spawn_init_call_close_p50_ms": pct(cold_total_lats, 50),
        "cold_full_spawn_init_call_close_p95_ms": pct(cold_total_lats, 95),
        "cold_rpc_only_p50_ms": pct(cold_rpc_only_lats, 50),
        "cold_rpc_only_p95_ms": pct(cold_rpc_only_lats, 95),
        "live_memo_preserved": False,
    }

    print(
        f"  [S4 Fair Same-Workload Latency] Native warm p50={out['Native_Warm_Read_n20']['p50_ms']}ms p95={out['Native_Warm_Read_n20']['p95_ms']}ms | "
        f"Ours_1C warm p50={out['Ours_Hardened_1C_Warm_Read_n20']['p50_ms']}ms p95={out['Ours_Hardened_1C_Warm_Read_n20']['p95_ms']}ms "
        f"(A1={out['Ours_Hardened_1C_Warm_Read_n20']['A1_ro_enforcement_blocked']}, memo={out['Ours_Hardened_1C_Warm_Read_n20']['live_memo_preserved']}) | "
        f"Restart cold(same read,n=10) p50={out['Per_Call_Restart_Landlock_RO_Same_Read_Cold_n10']['cold_full_spawn_init_call_close_p50_ms']}ms "
        f"p95={out['Per_Call_Restart_Landlock_RO_Same_Read_Cold_n10']['cold_full_spawn_init_call_close_p95_ms']}ms",
        flush=True,
    )
    passed = (
        out["Ours_Hardened_1C_Warm_Read_n20"]["A1_ro_enforcement_blocked"] is True
        and out["Ours_Hardened_1C_Warm_Read_n20"]["live_memo_preserved"] is True
        and out["Per_Call_Restart_Landlock_RO_Same_Read_Cold_n10"]["cold_full_spawn_init_call_close_p50_ms"] is not None
    )
    return {"passed": passed, **out}


# ---------------------------------------------------------------------------
# EXP 3c: S3 @bytebase/dbhub + PostgreSQL 18.7 Regression under Zero-CONTINUE BPF
# ---------------------------------------------------------------------------

def run_exp3c_s3_dbhub_regression(here: Path, work_base: Path, dbhub_bin: Path) -> Dict[str, Any]:
    print("\n================ EXP 3c: S3 dbhub + PostgreSQL 18.7 Zero-CONTINUE BPF Regression ================", flush=True)
    net_sup_bin = here / "s1c_net_supervisor"
    npm_root = str(Path.home() / "stage02_env" / "npm_pkgs")
    ro_sys = ["/usr", "/lib", "/lib64", "/etc", "/proc", "/sys", "/bin", "/sbin", npm_root]

    cdir = work_base / "exp3c_dbhub"
    home, tmp = cdir / "home", cdir / "tmp"
    home.mkdir(parents=True, exist_ok=True)
    tmp.mkdir(parents=True, exist_ok=True)
    dsn = "postgres://stagep:stagep_pass@127.0.0.1:5432/stage02_db"
    pg_target = "127.0.0.1:5432"

    coord = GatewayCoordinator(
        fuse_bin=None,
        net_sup_bin=net_sup_bin,
        backing=None,
        mnt=None,
        ro_paths=ro_sys,
        rw_paths=[str(home), str(tmp), "/dev"],
        server_cmd=[str(dbhub_bin), "--transport", "stdio", "--dsn", dsn],
        server_env={**os.environ, "HOME": str(home), "TMPDIR": str(tmp)},
        net_target_map={pg_target: ("127.0.0.1", 5432)},
    )
    try:
        coord.start(bootstrap_policy=ComponentWindowPolicy("DENY", (), (pg_target,)))
        # W1: Create TEMP TABLE
        r1 = coord.call_tool_windowed(
            "execute_sql",
            {"sql": "CREATE TEMP TABLE s1c_sess(v TEXT); INSERT INTO s1c_sess VALUES ('S1C_BPF_OK'); SELECT v FROM s1c_sess;"},
            ComponentWindowPolicy("DENY", (), (pg_target,)),
        )
        t1 = resp_text(r1)
        assert coord.proxy is not None
        conns_w1 = coord.proxy.snapshot_stats()["cnt_conn_accepted"]

        # Closed DENY idle 250ms
        time.sleep(0.25)

        # W2: Read TEMP TABLE on EXACT SAME live connection (0 reconnects!)
        r2 = coord.call_tool_windowed(
            "execute_sql",
            {"sql": "SELECT v FROM s1c_sess;"},
            ComponentWindowPolicy("DENY", (), (pg_target,)),
        )
        t2 = resp_text(r2)
        conns_w2 = coord.proxy.snapshot_stats()["cnt_conn_accepted"]

        # W3: Unauthorized query in DENY window -> circuit-broken, 0B admitted!
        admitted_before = coord.proxy.snapshot_stats()["cnt_bytes_admitted_c2s"]
        r3 = coord.call_tool_windowed(
            "execute_sql",
            {"sql": "SELECT 'DENY_BLOCK_TEST' AS tag;"},
            ComponentWindowPolicy("DENY", (), ()),
        )
        t3 = resp_text(r3)
        p3 = coord.proxy.snapshot_stats()
        admitted_delta_deny = p3["cnt_bytes_admitted_c2s"] - admitted_before

        # W4: Lazy reconnect in authorized window
        r4 = coord.call_tool_windowed(
            "execute_sql",
            {"sql": "SELECT 42 AS answer;"},
            ComponentWindowPolicy("DENY", (), (pg_target,)),
        )
        t4 = resp_text(r4)
        st = coord.collect_stats()
    finally:
        coord.stop()

    passed = (
        "S1C_BPF_OK" in t1
        and "S1C_BPF_OK" in t2
        and conns_w1 == 1
        and conns_w2 == 1
        and admitted_delta_deny == 0
        and p3["cnt_bytes_rejected_in_closed"] > 0
        and p3["cnt_conns_killed_on_io"] >= 1
        and "42" in t4
        and st["net_sup_stats"]["cnt_sendmsg_unotify"] == 0
    )
    print(
        f"  [Exp 3c S3 dbhub Zero-CONT BPF] passed={passed} | temp_survives={'S1C_BPF_OK' in t2} "
        f"(conns {conns_w1}->{conns_w2}) | deny_admitted_delta={admitted_delta_deny}B "
        f"rejected={p3['cnt_bytes_rejected_in_closed']}B | lazy_reconn_ok={'42' in t4} ({r4['e2e_ms']}ms) "
        f"| sendmsg_unotify={st['net_sup_stats']['cnt_sendmsg_unotify']}",
        flush=True,
    )
    return {
        "passed": passed,
        "w1_create_ok": "S1C_BPF_OK" in t1,
        "w2_temp_table_survived": "S1C_BPF_OK" in t2,
        "conns_w1_to_w2": [conns_w1, conns_w2],
        "w3_deny_admitted_delta_bytes": admitted_delta_deny,
        "w3_deny_rejected_bytes": p3["cnt_bytes_rejected_in_closed"],
        "w3_conns_killed_on_io": p3["cnt_conns_killed_on_io"],
        "w3_resp": t3[:180],
        "w4_lazy_reconnect_ok": "42" in t4,
        "w4_e2e_ms": r4["e2e_ms"],
        "net_sup_stats": st["net_sup_stats"],
        "proxy_stats": st["proxy_stats"],
    }


def main() -> None:
    here = Path(__file__).resolve().parent
    s8_bin = Path.home() / "stage02_env" / "npm_pkgs" / "node_modules" / ".bin" / "desktop-commander"
    s4_bin = Path.home() / "stage02_env" / "py_venv_sqlite" / "bin" / "mcp-server-sqlite"
    dbhub_bin = Path.home() / "stage02_env" / "npm_pkgs" / "node_modules" / ".bin" / "dbhub"
    work_base = Path(tempfile.mkdtemp(prefix="stage1c_"))

    exp1 = run_exp1_kernel_hardening(here, work_base)
    exp2 = run_exp2_state_machine_and_backpressure(here, work_base, s8_bin)
    exp3a = run_exp3a_s8_combined_and_latency(here, work_base, s8_bin)
    exp3b = run_exp3b_s4_fair_latency(here, work_base, s4_bin)
    exp3c = run_exp3c_s3_dbhub_regression(here, work_base, dbhub_bin)

    all_passed = all(x["passed"] for x in (exp1, exp2, exp3a, exp3b, exp3c))
    results = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "kernel": os.uname().release,
        "uid": os.getuid(),
        "all_passed": all_passed,
        "exp1_kernel_hardening": exp1,
        "exp2_state_machine_and_backpressure": exp2,
        "exp3a_s8_combined_baseline_and_latency": exp3a,
        "exp3b_s4_fair_latency": exp3b,
        "exp3c_s3_dbhub_regression": exp3c,
    }
    out_path = here / "stage1c_results.json"
    out_path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n=== STAGE 1C ALL_PASSED={all_passed} ===\nSaved results to: {out_path}", flush=True)
    sys.exit(0 if all_passed else 1)


if __name__ == "__main__":
    main()
