#!/usr/bin/env python3
"""
Stage 0.2 Automated MCP stdio + strace Timestamp-Correlation Profiler.

Measures all 6 independent metrics + Gate #1 3-condition intersection for any
unmodified local stdio MCP server:
  Run A (resident): Single persistent server across multi-tool workflow with
                    explicit idle gaps, wrapped in `strace -f -tt -T -yy`.
  Run B (stateless restart): Fresh process spawned per tool call (preserving
                    only on-disk files/DB) to empirically determine whether
                    stateless per-call teardown BREAKS workflow semantics vs.
                    merely adds startup/reconnect latency.
  Optional Run C (idle-RST proxy): For TCP-backed DB/API servers, routes through
                    a local passthrough proxy that injects an idle-window TCP RST
                    between calls to measure automatic connection-pool recovery.

All outputs are structured JSON + raw strace logs for full auditability.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# Minimal TCP Passthrough Proxy with Programmable Idle-Window RST Injection
# ---------------------------------------------------------------------------

class IdleRstProxy:
    """Forwards 127.0.0.1:listen_port -> target_host:target_port and lets the
    harness inject a TCP RST on all active sockets during an idle gap."""

    def __init__(self, target_host: str, target_port: int) -> None:
        self.target_host = target_host
        self.target_port = target_port
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.listen_port = self.srv.getsockname()[1]
        self.srv.listen(16)
        self.srv.setblocking(False)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._pairs: List[Tuple[socket.socket, socket.socket]] = []
        self.total_conns = 0
        self.rst_injected_conns = 0
        self.bytes_c2s_by_phase: Dict[str, int] = {}
        self.current_phase = "startup"
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def set_phase(self, phase: str) -> None:
        with self._lock:
            self.current_phase = phase

    def inject_rst_all(self) -> int:
        killed = 0
        with self._lock:
            pairs = list(self._pairs)
            self._pairs.clear()
        for c, u in pairs:
            for s in (c, u):
                try:
                    # SO_LINGER(1, 0) forces immediate TCP RST on close()
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
                except OSError:
                    pass
                try:
                    s.close()
                except OSError:
                    pass
            killed += 1
        self.rst_injected_conns += killed
        return killed

    def stop(self) -> None:
        self._stop.set()
        self.inject_rst_all()
        try:
            self.srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def _run(self) -> None:
        while not self._stop.is_set():
            with self._lock:
                rlist = [self.srv]
                sock_map: Dict[socket.socket, Tuple[socket.socket, bool]] = {}
                for c, u in self._pairs:
                    rlist.extend([c, u])
                    sock_map[c] = (u, True)
                    sock_map[u] = (c, False)
            try:
                ready, _, _ = select.select(rlist, [], [], 0.05)
            except (OSError, ValueError):
                continue
            for s in ready:
                if s is self.srv:
                    try:
                        c, _ = self.srv.accept()
                        u = socket.create_connection((self.target_host, self.target_port), timeout=5.0)
                        c.setblocking(False)
                        u.setblocking(False)
                        with self._lock:
                            self._pairs.append((c, u))
                            self.total_conns += 1
                    except OSError:
                        pass
                elif s in sock_map:
                    peer, is_c2s = sock_map[s]
                    try:
                        data = s.recv(65536)
                        if not data:
                            self._drop_pair(s, peer)
                            continue
                        if is_c2s:
                            with self._lock:
                                ph = self.current_phase
                                self.bytes_c2s_by_phase[ph] = self.bytes_c2s_by_phase.get(ph, 0) + len(data)
                        peer.sendall(data)
                    except OSError:
                        self._drop_pair(s, peer)

    def _drop_pair(self, a: socket.socket, b: socket.socket) -> None:
        with self._lock:
            self._pairs = [(c, u) for (c, u) in self._pairs if c is not a and u is not a]
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# MCP JSON-RPC stdio Client
# ---------------------------------------------------------------------------

class McpStdioClient:
    """Drives a local stdio MCP server with newline-delimited JSON-RPC 2.0."""

    def __init__(
        self,
        cmd: List[str],
        env: Optional[Dict[str, str]] = None,
        cwd: Optional[str] = None,
        strace_out: Optional[Path] = None,
    ) -> None:
        self.raw_cmd = list(cmd)
        self.env = env if env is not None else os.environ.copy()
        self.cwd = cwd
        self.strace_out = strace_out
        self.proc: Optional[subprocess.Popen[bytes]] = None
        self._req_id = 0
        self._stderr_lines: List[str] = []
        self._stderr_thread: Optional[threading.Thread] = None
        self.spawn_ts: float = 0.0
        self.close_start_ts: Optional[float] = None

    def start(self) -> None:
        launch_cmd = list(self.raw_cmd)
        if self.strace_out is not None:
            strace = shutil.which("strace")
            if not strace:
                raise RuntimeError("strace is not installed")
            trace_set = (
                "openat,openat2,open,close,dup,dup2,dup3,"
                "read,write,pread64,pwrite64,fsync,fdatasync,mmap,fcntl,flock,"
                "socket,socketpair,connect,bind,sendto,sendmsg,sendmmsg,recvfrom,recvmsg,"
                "execve,clone,clone3,fork,vfork,shutdown"
            )
            launch_cmd = [
                strace, "-f", "-tt", "-T", "-yy", "-s", "128",
                "-e", f"trace={trace_set}",
                "-o", str(self.strace_out),
                "--",
                *self.raw_cmd,
            ]
        self.spawn_ts = time.time()
        self.proc = subprocess.Popen(
            launch_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self.env,
            cwd=self.cwd,
        )
        self._stderr_thread = threading.Thread(target=self._drain_stderr, daemon=True)
        self._stderr_thread.start()

    def _drain_stderr(self) -> None:
        assert self.proc and self.proc.stderr
        for raw in self.proc.stderr:
            try:
                self._stderr_lines.append(raw.decode("utf-8", errors="replace").rstrip())
            except Exception:
                pass

    def _send(self, obj: Dict[str, Any]) -> float:
        assert self.proc and self.proc.stdin
        payload = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
        ts = time.time()
        self.proc.stdin.write(payload)
        self.proc.stdin.flush()
        return ts

    def _recv_id(self, target_id: int, timeout: float = 30.0) -> Tuple[Optional[Dict[str, Any]], float]:
        assert self.proc and self.proc.stdout
        fd = self.proc.stdout.fileno()
        deadline = time.time() + timeout
        buf = b""
        while time.time() < deadline:
            rem = max(0.05, deadline - time.time())
            r, _, _ = select.select([fd], [], [], min(0.25, rem))
            if not r:
                if self.proc.poll() is not None:
                    break
                continue
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                text = line.decode("utf-8", errors="replace").strip()
                if not text or not text.startswith("{"):
                    continue
                try:
                    msg = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if msg.get("id") == target_id:
                    return msg, time.time()
        return None, time.time()

    def request(self, method: str, params: Optional[Dict[str, Any]] = None, timeout: float = 30.0) -> Dict[str, Any]:
        self._req_id += 1
        rid = self._req_id
        body: Dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            body["params"] = params
        t_send = self._send(body)
        resp, t_recv = self._recv_id(rid, timeout=timeout)
        return {
            "id": rid,
            "method": method,
            "t_send": t_send,
            "t_recv": t_recv,
            "elapsed_ms": round((t_recv - t_send) * 1000.0, 2),
            "response": resp,
            "is_error": (
                resp is None
                or "error" in resp
                or bool((resp.get("result") or {}).get("isError", False))
            ),
        }

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None) -> float:
        body: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            body["params"] = params
        return self._send(body)

    def initialize(self, timeout: float = 30.0) -> Dict[str, Any]:
        r = self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "stage02-profiler", "version": "0.1.0"},
            },
            timeout=timeout,
        )
        self.notify("notifications/initialized")
        return r

    def list_tools(self, timeout: float = 20.0) -> Dict[str, Any]:
        return self.request("tools/list", {}, timeout=timeout)

    def call_tool(self, name: str, arguments: Dict[str, Any], timeout: float = 30.0) -> Dict[str, Any]:
        return self.request("tools/call", {"name": name, "arguments": arguments}, timeout=timeout)

    def close(self) -> List[str]:
        if self.close_start_ts is None:
            self.close_start_ts = time.time()
        if self.proc is not None:
            try:
                if self.proc.stdin:
                    self.proc.stdin.close()
            except OSError:
                pass
            try:
                self.proc.wait(timeout=4.0)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=2.0)
        if self._stderr_thread:
            self._stderr_thread.join(timeout=1.0)
        return list(self._stderr_lines)


# ---------------------------------------------------------------------------
# Strace Log Parser & Window Alignment Engine
# ---------------------------------------------------------------------------

STRACE_LINE_RE = re.compile(
    r"^(?P<pid>\d+)\s+(?P<hms>\d{2}:\d{2}:\d{2}\.\d{6})\s+(?P<call>[a-zA-Z0-9_]+)\((?P<args>.*)\)\s+=\s+(?P<ret>-?\d+(?:<[^>]+>)?|\?)(?:.*<(?P<dur>[\d.]+)>)?$"
)
STRACE_RESUMED_RE = re.compile(
    r"^(?P<pid>\d+)\s+(?P<hms>\d{2}:\d{2}:\d{2}\.\d{6})\s+<\.\.\.\s+(?P<call>[a-zA-Z0-9_]+)\s+resumed>(?P<args>.*)\)\s+=\s+(?P<ret>-?\d+(?:<[^>]+>)?|\?)(?:.*<(?P<dur>[\d.]+)>)?$"
)
FD_TAG_RE = re.compile(
    r"^(?P<fd>\d+)<(?P<desc>(?:TCPv6|TCP|UDPv6|UDP|UNIX-STREAM|UNIX|socket|pipe|anon_inode):\[[^\]]+\]|[^>]+)>"
)
QUOTED_PATH_RE = re.compile(r'"([^"]+)"')
EXECVE_RE = re.compile(r'^"([^"]+)"')
SOCKADDR_INET_RE = re.compile(r'sin_port=htons\((\d+)\).*?sin_addr=inet_addr\("([^"]+)"\)')
SOCKADDR_INET6_RE = re.compile(r'sin6_port=htons\((\d+)\).*?inet_pton\(AF_INET6,\s*"([^"]+)"')
SOCKADDR_UNIX_RE = re.compile(r'sun_path="([^"]+)"')
UNNAMED_UNIX_RE = re.compile(r"^\d+(?:->\d+)?$")

RUNTIME_IGNORE_PREFIXES = (
    "/usr/", "/lib/", "/lib64/", "/etc/", "/proc/", "/sys/", "/dev/",
    "/var/lib/dpkg", "/var/cache/", "/run/systemd/",
)


def _hms_to_epoch(hms: str, ref_epoch: float) -> float:
    """Convert strace HH:MM:SS.uuuuuu (local time) to Unix epoch aligned to ref_epoch."""
    ref_dt = datetime.datetime.fromtimestamp(ref_epoch)
    hh, mm, ss_us = hms.split(":")
    ss, us = ss_us.split(".")
    cand = ref_dt.replace(hour=int(hh), minute=int(mm), second=int(ss), microsecond=int(us))
    ts = cand.timestamp()
    # Handle midnight rollover
    if ts - ref_epoch < -43200:
        ts += 86400
    elif ts - ref_epoch > 43200:
        ts -= 86400
    return ts


def is_app_data_path(path: str, workspace_roots: List[str]) -> bool:
    """Return True if path is a workspace/data/state file rather than OS/runtime boilerplate."""
    if not path or path.startswith(("pipe:", "anon_inode:", "socket:", "TCP:", "UDP:", "UNIX:", "TCPv6:", "UDPv6:")):
        return False
    for wr in workspace_roots:
        if path.startswith(wr):
            return True
    if any(path.startswith(p) for p in RUNTIME_IGNORE_PREFIXES):
        return False
    if "/node_modules/" in path or "/site-packages/" in path or "/.npm/" in path or "/.cache/" in path or "/__pycache__/" in path:
        return False
    return path.startswith(("/tmp/", "/home/"))


def classify_socket_desc(desc: str, args: str = "") -> Tuple[str, str]:
    """Classify strace -yy descriptor (and sockaddr args if unconnected) into (kind, normalized_endpoint)."""
    if desc.startswith(("TCP:[", "TCPv6:[")):
        inner = desc[desc.find("[") + 1 : desc.rfind("]")]
        if "->" in inner:
            dst = inner.split("->", 1)[1]
            return "tcp", dst
        if args:
            m4 = SOCKADDR_INET_RE.search(args)
            if m4:
                return "tcp", f"{m4.group(2)}:{m4.group(1)}"
            m6 = SOCKADDR_INET6_RE.search(args)
            if m6:
                return "tcp", f"[{m6.group(2)}]:{m6.group(1)}"
        return "tcp_unconnected", inner
    if desc.startswith(("UDP:[", "UDPv6:[")):
        inner = desc[desc.find("[") + 1 : desc.rfind("]")]
        if "->" in inner:
            dst = inner.split("->", 1)[1]
            # Ignore port-0 glibc getaddrinfo route-check connects (no packet sent)
            if dst.endswith(":0"):
                return "udp_route_probe", dst
            return "udp", dst
        if args:
            m4 = SOCKADDR_INET_RE.search(args)
            if m4:
                if m4.group(1) == "0":
                    return "udp_route_probe", f"{m4.group(2)}:0"
                return "udp", f"{m4.group(2)}:{m4.group(1)}"
            m6 = SOCKADDR_INET6_RE.search(args)
            if m6:
                if m6.group(1) == "0":
                    return "udp_route_probe", f"[{m6.group(2)}]:0"
                return "udp", f"[{m6.group(2)}]:{m6.group(1)}"
        return "udp_unconnected", inner
    if desc.startswith(("UNIX:[", "UNIX-STREAM:[")):
        inner = desc[desc.find("[") + 1 : desc.rfind("]")]
        if UNNAMED_UNIX_RE.match(inner):
            return "unix_unnamed", inner
        qm = QUOTED_PATH_RE.search(inner)
        return "unix", qm.group(1) if qm else inner
    if args:
        m4 = SOCKADDR_INET_RE.search(args)
        if m4:
            return "tcp", f"{m4.group(2)}:{m4.group(1)}"
        m6 = SOCKADDR_INET6_RE.search(args)
        if m6:
            return "tcp", f"[{m6.group(2)}]:{m6.group(1)}"
        mu = SOCKADDR_UNIX_RE.search(args)
        if mu:
            return "unix", mu.group(1)
    return "other", desc


SERVER_INTERNAL_PATH_MARKERS = (
    "/.claude-server-commander/",
    "/.fontconfig/",
    "/.config/google-chrome",
    "/.config/chromium",
    "/.config/vulkan",
    "/.local/share/vulkan",
    "/.cache/",
    "/.config/git/",
    "/.gitconfig",
    "/.bash_",
    "/.profile",
    "/.inputrc",
    "/.python_history",
    "/.org.chromium.",
    "/tmp/.org.chromium.",
)


def is_server_internal_path(path: str) -> bool:
    """Return True if path is server self-config/cache/telemetry/runtime noise rather than user workspace target."""
    if any(m in path for m in SERVER_INTERNAL_PATH_MARKERS):
        return True
    base = os.path.basename(path)
    if base.startswith((".org.chromium.", "mcp-git-config-", "mcp-git-objects-")):
        return True
    return False


def parse_and_align_strace(
    strace_path: Path,
    windows: List[Dict[str, Any]],
    ref_epoch: float,
    workspace_roots: List[str],
    close_start_ts: Optional[float] = None,
    primary_backend_endpoints: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """
    Two-pass alignment of every syscall in strace_path against explicit MCP call windows,
    separating:
      - `attributed`: workspace/business targets NOT exhibiting autonomous background activity
      - `unattributed_background`: resources active during startup/idle autonomous threads
        (e.g. telemetry/auto-downloaders) or server-internal config/cache paths
      - `shutdown`: syscalls issued after close_start_ts (e.g. graceful DB Terminate packet)
    """
    primary_eps = set(primary_backend_endpoints or set())
    sorted_wins = sorted(windows, key=lambda x: x["t_send"])
    first_win_start = sorted_wins[0]["t_send"] if sorted_wins else ref_epoch

    def locate_phase(ts: float) -> Tuple[str, Optional[str]]:
        if close_start_ts is not None and ts >= close_start_ts - 0.002:
            return "shutdown", "shutdown"
        if ts < first_win_start:
            return "startup", None
        for idx, w in enumerate(sorted_wins):
            if w["t_send"] <= ts <= w["t_recv"] + 0.005:
                return "window", w["label"]
            if ts > w["t_recv"] + 0.005:
                nxt_start = sorted_wins[idx + 1]["t_send"] if idx + 1 < len(sorted_wins) else float("inf")
                if ts < nxt_start - 0.005:
                    return "idle", f"after:{w['label']}"
        return "idle", "trailing"

    per_window: Dict[str, Dict[str, Any]] = {}
    for w in windows:
        per_window[w["label"]] = {
            "tool": w["tool"],
            "t_send": w["t_send"],
            "t_recv": w["t_recv"],
            # Raw (unfiltered) sets for full auditability
            "files_opened_ro": set(),
            "files_opened_rw": set(),
            "files_read": set(),
            "files_written": set(),
            "tcp_endpoints": set(),
            "udp_endpoints": set(),
            "unix_sockets": set(),
            "execve_bins": set(),
            "mmap_files": set(),
            "fcntl_files": set(),
            # Strictly attributed (noise-filtered) sets populated after pass 1
            "attributed_files_ro": set(),
            "attributed_files_rw": set(),
            "attributed_tcp": set(),
            "attributed_unix": set(),
            "unattributed_background_files": set(),
            "unattributed_background_tcp": set(),
            "syscalls_total": 0,
        }

    idle_net_events: List[Dict[str, Any]] = []
    shutdown_net_events: List[Dict[str, Any]] = []
    post_resp_async_disk_events: List[Dict[str, Any]] = []
    startup_net_endpoints: Set[str] = set()
    idle_active_tcp_endpoints: Set[str] = set()
    idle_active_file_paths: Set[str] = set()
    startup_execs: Set[str] = set()
    all_unix_sockets: Set[str] = set()
    all_tcp_endpoints: Set[str] = set()

    tid_to_tgid: Dict[str, str] = {}
    live_file_fds: Dict[Tuple[str, int], Dict[str, Any]] = {}
    live_sock_fds: Dict[Tuple[str, int], Dict[str, Any]] = {}
    persistent_file_reuses: List[Dict[str, Any]] = []
    persistent_sock_reuses: List[Dict[str, Any]] = []

    if not strace_path.exists():
        return {"error": f"strace file missing: {strace_path}"}

    with strace_path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\r\n")
            m = STRACE_LINE_RE.match(line) or STRACE_RESUMED_RE.match(line)
            if not m:
                continue
            pid = m.group("pid")
            tgid = tid_to_tgid.setdefault(pid, pid)
            ts = _hms_to_epoch(m.group("hms"), ref_epoch)
            call = m.group("call")
            args = m.group("args")
            ret = m.group("ret")
            phase, label = locate_phase(ts)

            if phase == "window" and label:
                per_window[label]["syscalls_total"] += 1

            if call in ("clone", "clone3", "fork", "vfork"):
                if ret.isdigit():
                    child = ret
                    tid_to_tgid[child] = tgid if "CLONE_THREAD" in args else child
                continue

            if call == "execve":
                em = EXECVE_RE.match(args)
                if em:
                    bpath = em.group(1)
                    if phase == "startup":
                        startup_execs.add(bpath)
                    elif phase == "window" and label:
                        per_window[label]["execve_bins"].add(bpath)
                continue

            if call in ("openat", "openat2", "open"):
                qm = QUOTED_PATH_RE.search(args)
                if not qm:
                    continue
                path = qm.group(1)
                ret_fd = None
                ret_m = FD_TAG_RE.match(ret)
                if ret_m:
                    ret_fd = int(ret_m.group("fd"))
                    path = ret_m.group("desc")
                elif ret.isdigit():
                    ret_fd = int(ret)
                if not is_app_data_path(path, workspace_roots):
                    continue
                is_rw = any(fl in args for fl in ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"))
                if phase == "window" and label:
                    if is_rw:
                        per_window[label]["files_opened_rw"].add(path)
                    else:
                        per_window[label]["files_opened_ro"].add(path)
                elif phase == "idle":
                    idle_active_file_paths.add(path)
                if ret_fd is not None:
                    live_file_fds[(tgid, ret_fd)] = {
                        "path": path,
                        "opened_phase": f"{phase}:{label}",
                        "windows_used": {label} if (phase == "window" and label) else set(),
                    }
                continue

            if call == "close":
                fm = FD_TAG_RE.match(args)
                if fm:
                    cfd = int(fm.group("fd"))
                    live_file_fds.pop((tgid, cfd), None)
                    live_sock_fds.pop((tgid, cfd), None)
                continue

            fm = FD_TAG_RE.match(args)
            if not fm:
                continue
            fd_num = int(fm.group("fd"))
            desc = fm.group("desc")
            if fd_num in (0, 1, 2):
                continue

            if desc.startswith(("TCP:[", "TCPv6:[", "UDP:[", "UDPv6:[", "UNIX:[", "UNIX-STREAM:[", "socket:[")):
                kind, ep = classify_socket_desc(desc, args if call in ("connect", "sendto", "sendmsg") else "")
                if kind in ("unix_unnamed", "other", "tcp_unconnected", "udp_unconnected", "udp_route_probe"):
                    continue
                is_dns = ep.endswith(":53")
                has_peer = kind in ("tcp", "udp")
                if kind == "tcp" and has_peer:
                    all_tcp_endpoints.add(ep)
                elif kind == "unix":
                    all_unix_sockets.add(ep)

                if phase == "startup" and kind in ("tcp", "udp") and has_peer and not is_dns:
                    startup_net_endpoints.add(f"{kind}:{ep}")

                if phase == "window" and label:
                    if kind == "tcp" and has_peer and not is_dns:
                        per_window[label]["tcp_endpoints"].add(ep)
                    elif kind == "udp" and has_peer and not is_dns:
                        per_window[label]["udp_endpoints"].add(ep)
                    elif kind == "unix":
                        per_window[label]["unix_sockets"].add(ep)

                    if call in ("read", "write", "sendto", "sendmsg", "recvfrom", "recvmsg", "connect") and not is_dns:
                        key = (tgid, fd_num)
                        entry = live_sock_fds.get(key)
                        if entry is None or entry["ep"] != ep:
                            entry = {"kind": kind, "ep": ep, "opened_phase": f"{phase}:{label}", "windows_used": set()}
                            live_sock_fds[key] = entry
                        if label not in entry["windows_used"] and len(entry["windows_used"]) >= 1:
                            persistent_sock_reuses.append({
                                "tgid": tgid,
                                "pid": pid,
                                "fd": fd_num,
                                "kind": kind,
                                "endpoint": ep,
                                "prev_windows": sorted(entry["windows_used"]),
                                "reused_in": label,
                                "syscall": call,
                            })
                        entry["windows_used"].add(label)
                elif phase == "idle" and call in ("write", "sendto", "sendmsg", "connect") and kind in ("tcp", "udp") and not is_dns:
                    if has_peer:
                        idle_active_tcp_endpoints.add(ep)
                        idle_net_events.append({
                            "phase": label,
                            "tgid": tgid,
                            "pid": pid,
                            "fd": fd_num,
                            "kind": kind,
                            "endpoint": ep,
                            "syscall": call,
                            "ret": ret,
                        })
                elif phase == "shutdown" and call in ("write", "sendto", "sendmsg") and kind in ("tcp", "udp") and not is_dns:
                    if has_peer:
                        shutdown_net_events.append({
                            "phase": "shutdown",
                            "tgid": tgid,
                            "fd": fd_num,
                            "kind": kind,
                            "endpoint": ep,
                            "syscall": call,
                            "ret": ret,
                        })
                continue

            if is_app_data_path(desc, workspace_roots):
                is_write_op = call in ("write", "pwrite64", "fsync", "fdatasync")
                is_read_op = call in ("read", "pread64")
                if phase == "window" and label:
                    if is_write_op:
                        per_window[label]["files_written"].add(desc)
                    elif is_read_op:
                        per_window[label]["files_read"].add(desc)
                    elif call == "mmap":
                        per_window[label]["mmap_files"].add(desc)
                    elif call in ("fcntl", "flock"):
                        per_window[label]["fcntl_files"].add(desc)

                    if is_read_op or is_write_op or call in ("fcntl", "flock"):
                        key = (tgid, fd_num)
                        entry = live_file_fds.get(key)
                        if entry is None or entry["path"] != desc:
                            entry = {"path": desc, "opened_phase": "pre-existing", "windows_used": set()}
                            live_file_fds[key] = entry
                        if label not in entry["windows_used"] and len(entry["windows_used"]) >= 1:
                            persistent_file_reuses.append({
                                "tgid": tgid,
                                "pid": pid,
                                "fd": fd_num,
                                "path": desc,
                                "prev_windows": sorted(entry["windows_used"]),
                                "reused_in": label,
                                "syscall": call,
                            })
                        entry["windows_used"].add(label)
                elif phase == "idle" and is_write_op:
                    idle_active_file_paths.add(desc)
                    post_resp_async_disk_events.append({
                        "phase": label,
                        "tgid": tgid,
                        "pid": pid,
                        "fd": fd_num,
                        "path": desc,
                        "syscall": call,
                        "ret": ret,
                    })

    # Pass 2: Automated `attributed` vs `unattributed_background` classification per window!
    startup_tcp_only = {e.split(":", 1)[1] for e in startup_net_endpoints if e.startswith("tcp:")}
    bg_tcp_endpoints = (startup_tcp_only | idle_active_tcp_endpoints) - primary_eps

    def in_workspace(p: str) -> bool:
        return any(p.startswith(wr) for wr in workspace_roots)

    for _lbl, w in per_window.items():
        for p in (w["files_opened_ro"] | w["files_read"]):
            if is_server_internal_path(p) or (p in idle_active_file_paths) or (not in_workspace(p)):
                w["unattributed_background_files"].add(p)
            else:
                w["attributed_files_ro"].add(p)
        for p in (w["files_opened_rw"] | w["files_written"]):
            if is_server_internal_path(p) or (p in idle_active_file_paths) or (not in_workspace(p)):
                w["unattributed_background_files"].add(p)
            else:
                w["attributed_files_rw"].add(p)
        for ep in w["tcp_endpoints"]:
            if ep in bg_tcp_endpoints:
                w["unattributed_background_tcp"].add(ep)
            else:
                w["attributed_tcp"].add(ep)
        for ux in w["unix_sockets"]:
            w["attributed_unix"].add(ux)

    # Also tag persistent reuses as attributed vs background
    attributed_file_reuses = [
        x for x in persistent_file_reuses
        if not is_server_internal_path(x["path"]) and x["path"] not in idle_active_file_paths and in_workspace(x["path"])
    ]
    attributed_sock_reuses = [
        x for x in persistent_sock_reuses
        if x["endpoint"] not in bg_tcp_endpoints
    ]

    per_win_json: Dict[str, Any] = {}
    for k, v in per_window.items():
        per_win_json[k] = {
            kk: (sorted(vv) if isinstance(vv, set) else vv)
            for kk, vv in v.items()
        }

    return {
        "per_window": per_win_json,
        "persistent_file_fd_reuses": persistent_file_reuses,
        "attributed_file_fd_reuses": attributed_file_reuses,
        "persistent_sock_fd_reuses": persistent_sock_reuses,
        "attributed_sock_fd_reuses": attributed_sock_reuses,
        "has_persistent_file_fd": len(persistent_file_reuses) > 0,
        "has_attributed_persistent_file_fd": len(attributed_file_reuses) > 0,
        "has_persistent_tcp_socket": any(x["kind"] == "tcp" for x in persistent_sock_reuses),
        "has_attributed_persistent_tcp_socket": any(x["kind"] == "tcp" for x in attributed_sock_reuses),
        "has_persistent_unix_socket": any(x["kind"] == "unix" for x in persistent_sock_reuses),
        "background_tcp_endpoints_filtered": sorted(bg_tcp_endpoints),
        "idle_active_file_paths_filtered": sorted(idle_active_file_paths),
        "idle_net_heartbeat_events": idle_net_events[:30],
        "idle_net_heartbeat_count": len(idle_net_events),
        "shutdown_net_events": shutdown_net_events[:10],
        "shutdown_net_count": len(shutdown_net_events),
        "post_resp_async_disk_events": post_resp_async_disk_events[:30],
        "post_resp_async_disk_count": len(post_resp_async_disk_events),
        "startup_net_endpoints": sorted(startup_net_endpoints),
        "startup_execs": sorted(startup_execs),
        "all_tcp_endpoints": sorted(all_tcp_endpoints),
        "all_unix_sockets": sorted(all_unix_sockets),
    }
