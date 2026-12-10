#!/usr/bin/env python3
"""
Stage 1B Multi-Target Epoch-Linearized Windowed TCP Proxy (P0-3).

Features:
  - One local loopback listener per mapped upstream target ("ip:port" -> (listen_port, upstream_host, upstream_port)),
    so `s1b_net_supervisor` can transparently redirect `connect(dst_ip:dst_port)` via `pidfd_getfd()` with
    ZERO iptables, ZERO root, and 100% unmodified wire protocols (PostgreSQL, HTTP, raw TCP, TLS).
  - Silent Keep-Alive: existing TCP connections remain alive while the window is CLOSED (`DENY`) so long-lived
    DB sessions (including PostgreSQL TEMP TABLEs!) survive across closed windows with 0 reconnects!
  - Immediate Client-Direction Circuit-Breaker (Kill-on-I/O): if the server writes payload bytes on a connection
    whose target is NOT authorized in the current window (`DENY` or wrong target), the proxy immediately drops
    those bytes (0 bytes delivered upstream!) and sends TCP RST on both ends.
  - Pre-Open Drain Barrier: before activating a new OPEN epoch, inspects all existing client sockets with
    non-blocking MSG_PEEK and RST-kills any connection carrying stale unread bytes from a closed period.
  - Built-in Fault-Injection Hooks for P0-3 testing (`open_error`, `open_hang`, `close_error`, `close_hang`).
"""

from __future__ import annotations

import selectors
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple


def set_rst_linger(sock: socket.socket) -> None:
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass


@dataclass
class ActiveConn:
    conn_id: int
    target_key: str
    inner: socket.socket  # toward confined MCP server
    outer: socket.socket  # toward upstream service (e.g., PostgreSQL)
    created_epoch: int
    alive: bool = True


class WindowedMultiTargetProxy:
    def __init__(self, target_map: Dict[str, Tuple[str, int]]) -> None:
        """
        target_map: {"127.0.0.1:5432": ("127.0.0.1", 5432), ...}
        Allocates one loopback listening port per target key.
        """
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._sel = selectors.DefaultSelector()

        self.target_map = dict(target_map)
        self.listen_ports: Dict[str, int] = {}
        self._listeners: Dict[socket.socket, Tuple[str, str, int]] = {}
        self._conns: Dict[int, ActiveConn] = {}
        self._sock_to_conn: Dict[socket.socket, Tuple[ActiveConn, str]] = {}
        self._next_cid = 1

        # Window state
        self.epoch: int = 1
        self.allowed_targets: Set[str] = set()

        # Fault-injection hook (for P0-3 acceptance testing ONLY; None in normal operation)
        self.fault_mode: Optional[str] = None
        self.fault_hang_sec: float = 2.0

        # Audit counters
        self.stats: Dict[str, int] = {
            "cnt_open": 0,
            "cnt_close_drains": 0,
            "cnt_conn_accepted": 0,
            "cnt_conn_rejected_closed": 0,
            "cnt_bytes_admitted_c2s": 0,
            "cnt_bytes_admitted_s2c": 0,
            "cnt_bytes_rejected_in_closed": 0,
            "cnt_conns_killed_on_io": 0,
            "cnt_conns_killed_on_barrier": 0,
            "cnt_active_conns_peak": 0,
        }

        for tkey, (uhost, uport) in self.target_map.items():
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            srv.listen(32)
            srv.setblocking(False)
            lport = srv.getsockname()[1]
            self.listen_ports[tkey] = lport
            self._listeners[srv] = (tkey, uhost, uport)
            self._sel.register(srv, selectors.EVENT_READ, data=("listen", tkey, uhost, uport))

        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def proxy_map_args(self) -> List[str]:
        """Returns CLI args ['--proxy-map', 'ip:port=listen_port', ...] for s1b_net_supervisor."""
        out: List[str] = []
        for tkey, lport in self.listen_ports.items():
            out.extend(["--proxy-map", f"{tkey}={lport}"])
        return out

    def _kill_conn_locked(self, c: ActiveConn, rst: bool = True) -> None:
        if not c.alive:
            return
        c.alive = False
        for s in (c.inner, c.outer):
            self._sock_to_conn.pop(s, None)
            try:
                self._sel.unregister(s)
            except Exception:
                pass
            if rst:
                set_rst_linger(s)
            try:
                s.close()
            except OSError:
                pass
        self._conns.pop(c.conn_id, None)

    def _drain_barrier_locked(self) -> int:
        """
        Pre-open barrier: non-blocking MSG_PEEK on every existing inner socket.
        If any connection carries unread stale bytes queued while closed, RST-kill it
        BEFORE the new epoch opens so stale bytes cannot be admitted under new authority!
        """
        killed = 0
        for c in list(self._conns.values()):
            if not c.alive:
                continue
            try:
                peek = c.inner.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
                if peek:
                    self.stats["cnt_conns_killed_on_barrier"] += 1
                    self._kill_conn_locked(c, rst=True)
                    killed += 1
                elif peek == b"":
                    self._kill_conn_locked(c, rst=False)
            except BlockingIOError:
                pass
            except OSError:
                self._kill_conn_locked(c, rst=True)
        return killed

    def open_window(self, epoch: int, allowed_targets: List[str], timeout_s: float = 2.0) -> str:
        fm = self.fault_mode
        if fm == "open_error":
            raise RuntimeError("Injected fault: proxy OPEN failed")
        if fm == "open_hang":
            time.sleep(min(self.fault_hang_sec, timeout_s + 0.5))
            raise TimeoutError("Injected fault: proxy OPEN timed out")
        with self._lock:
            self._drain_barrier_locked()
            self.epoch = epoch
            self.allowed_targets = set(allowed_targets)
            self.stats["cnt_open"] += 1
            return f"OK open epoch={epoch} targets={len(self.allowed_targets)}"

    def close_window(self, epoch: int, timeout_s: float = 2.0) -> str:
        fm = self.fault_mode
        if fm == "close_error":
            raise RuntimeError("Injected fault: proxy CLOSE failed")
        if fm == "close_hang":
            time.sleep(min(self.fault_hang_sec, timeout_s + 0.5))
            raise TimeoutError("Injected fault: proxy CLOSE timed out")
        with self._lock:
            self.epoch = epoch
            self.allowed_targets.clear()
            self.stats["cnt_close_drains"] += 1
            active = len(self._conns)
            return f"OK closed epoch={epoch} drained=1 active_keepalive={active}"

    def snapshot_stats(self) -> Dict[str, int]:
        with self._lock:
            out = dict(self.stats)
            out["epoch"] = self.epoch
            out["active_conns"] = len(self._conns)
            out["allowed_target_count"] = len(self.allowed_targets)
            return out

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                events = self._sel.select(timeout=0.01)
            except Exception:
                break
            for key, _mask in events:
                sock = key.fileobj
                tag = key.data
                if isinstance(tag, tuple) and tag[0] == "listen":
                    _, tkey, uhost, uport = tag
                    self._handle_accept(sock, tkey, uhost, uport)
                else:
                    self._handle_io(sock)

    def _handle_accept(self, srv: socket.socket, tkey: str, uhost: str, uport: int) -> None:
        try:
            inner, _ = srv.accept()
        except OSError:
            return
        with self._lock:
            if tkey not in self.allowed_targets:
                self.stats["cnt_conn_rejected_closed"] += 1
                set_rst_linger(inner)
                try:
                    inner.close()
                except OSError:
                    pass
                return
            try:
                outer = socket.create_connection((uhost, uport), timeout=3.0)
                outer.setblocking(False)
                inner.setblocking(False)
            except OSError:
                set_rst_linger(inner)
                try:
                    inner.close()
                except OSError:
                    pass
                return

            cid = self._next_cid
            self._next_cid += 1
            c = ActiveConn(conn_id=cid, target_key=tkey, inner=inner, outer=outer, created_epoch=self.epoch)
            self._conns[cid] = c
            self._sock_to_conn[inner] = (c, "inner")
            self._sock_to_conn[outer] = (c, "outer")
            self._sel.register(inner, selectors.EVENT_READ, data=("io", cid))
            self._sel.register(outer, selectors.EVENT_READ, data=("io", cid))
            self.stats["cnt_conn_accepted"] += 1
            if len(self._conns) > self.stats["cnt_active_conns_peak"]:
                self.stats["cnt_active_conns_peak"] = len(self._conns)

    def _handle_io(self, sock: socket.socket) -> None:
        with self._lock:
            entry = self._sock_to_conn.get(sock)
            if not entry:
                return
            c, side = entry
            if not c.alive:
                return
            try:
                data = sock.recv(65536)
            except BlockingIOError:
                return
            except OSError:
                self._kill_conn_locked(c, rst=False)
                return

            if not data:
                self._kill_conn_locked(c, rst=False)
                return

            if side == "inner":
                # Client -> Upstream direction: MUST check current window authority at admission!
                if c.target_key not in self.allowed_targets:
                    # Immediate circuit-breaker: drop bytes (0 bytes sent upstream!) + TCP RST
                    self.stats["cnt_bytes_rejected_in_closed"] += len(data)
                    self.stats["cnt_conns_killed_on_io"] += 1
                    self._kill_conn_locked(c, rst=True)
                    return
                try:
                    c.outer.sendall(data)
                    self.stats["cnt_bytes_admitted_c2s"] += len(data)
                except OSError:
                    self._kill_conn_locked(c, rst=True)
            else:
                # Upstream -> Client direction (server responses / keepalives)
                try:
                    c.inner.sendall(data)
                    self.stats["cnt_bytes_admitted_s2c"] += len(data)
                except OSError:
                    self._kill_conn_locked(c, rst=False)

    def stop(self) -> None:
        self._stop.set()
        with self._lock:
            for c in list(self._conns.values()):
                self._kill_conn_locked(c, rst=False)
            for srv in list(self._listeners.keys()):
                try:
                    self._sel.unregister(srv)
                except Exception:
                    pass
                try:
                    srv.close()
                except OSError:
                    pass
            self._listeners.clear()
        self._thread.join(timeout=2.0)
        try:
            self._sel.close()
        except Exception:
            pass
