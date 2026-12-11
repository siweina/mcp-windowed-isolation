#!/usr/bin/env python3
"""
Stage 1C Hardened Multi-Target Epoch-Linearized Windowed TCP Proxy.

Upgrades over Stage 1B (closing 1C-P1-2 & 1C-P1-3):
  1. Strict monotonic epoch guard on open_window():
       if epoch <= self.epoch -> reject with `ERR stale_epoch ...`, increment
       `cnt_stale_open_rejected`, leave allowed_targets untouched!
     close_window() always advances self.epoch = max(self.epoch, epoch) and
     clears allowed_targets so any delayed older OPEN can NEVER take effect.
  2. Real non-blocking EVENT_WRITE backpressure buffers (`out_buf`, `in_buf`)
     driven by selectors.EVENT_WRITE so large payloads or slow receivers NEVER
     trigger spurious disconnects on BlockingIOError.
  3. Built-in `open_late_apply` fault hook (sleeps then attempts open_window
     without raising) to verify stale-epoch rejection after coordinator timeout.
"""

from __future__ import annotations

import errno
import selectors
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple


MAX_CONN_BUF = 16 * 1024 * 1024  # 16 MiB per-direction backpressure cap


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
    outer: socket.socket  # toward upstream service
    created_epoch: int
    alive: bool = True
    out_buf: bytearray = field(default_factory=bytearray)  # c2s pending write to outer
    in_buf: bytearray = field(default_factory=bytearray)   # s2c pending write to inner
    inner_events: int = selectors.EVENT_READ
    outer_events: int = selectors.EVENT_READ


class WindowedMultiTargetProxy:
    def __init__(self, target_map: Dict[str, Tuple[str, int]]) -> None:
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

        # Fault-injection hook (for acceptance testing ONLY; None in normal operation)
        self.fault_mode: Optional[str] = None
        self.fault_hang_sec: float = 0.5

        # Audit counters
        self.stats: Dict[str, int] = {
            "cnt_open": 0,
            "cnt_close_drains": 0,
            "cnt_stale_open_rejected": 0,
            "cnt_conn_accepted": 0,
            "cnt_conn_rejected_closed": 0,
            "cnt_bytes_admitted_c2s": 0,
            "cnt_bytes_admitted_s2c": 0,
            "cnt_bytes_rejected_in_closed": 0,
            "cnt_conns_killed_on_io": 0,
            "cnt_conns_killed_on_barrier": 0,
            "cnt_backpressure_events": 0,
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
        out: List[str] = []
        for tkey, lport in self.listen_ports.items():
            out.extend(["--proxy-map", f"{tkey}={lport}"])
        return out

    def _update_interest_locked(self, c: ActiveConn) -> None:
        if not c.alive:
            return
        want_outer = selectors.EVENT_READ | (selectors.EVENT_WRITE if c.out_buf else 0)
        if want_outer != c.outer_events:
            try:
                self._sel.modify(c.outer, want_outer, data=("io", c.conn_id))
                c.outer_events = want_outer
            except Exception:
                self._kill_conn_locked(c, rst=True)
                return

        want_inner = selectors.EVENT_READ | (selectors.EVENT_WRITE if c.in_buf else 0)
        if want_inner != c.inner_events:
            try:
                self._sel.modify(c.inner, want_inner, data=("io", c.conn_id))
                c.inner_events = want_inner
            except Exception:
                self._kill_conn_locked(c, rst=False)
                return

    def _flush_write_locked(self, c: ActiveConn, side: str) -> None:
        """Attempts non-blocking send of queued bytes; registers EVENT_WRITE on backpressure."""
        if not c.alive:
            return
        sock = c.outer if side == "outer" else c.inner
        buf = c.out_buf if side == "outer" else c.in_buf
        while buf:
            try:
                sent = sock.send(buf)
                if sent == 0:
                    self._kill_conn_locked(c, rst=(side == "outer"))
                    return
                del buf[:sent]
            except BlockingIOError:
                self.stats["cnt_backpressure_events"] += 1
                break
            except OSError as e:
                if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    self.stats["cnt_backpressure_events"] += 1
                    break
                self._kill_conn_locked(c, rst=(side == "outer"))
                return
        if c.alive:
            self._update_interest_locked(c)

    def _kill_conn_locked(self, c: ActiveConn, rst: bool = True) -> None:
        if not c.alive:
            return
        c.alive = False
        c.out_buf.clear()
        c.in_buf.clear()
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
        if fm == "open_late_apply":
            # Simulates a slow OPEN that finishes AFTER coordinator timed out and rolled back!
            time.sleep(self.fault_hang_sec)
        with self._lock:
            if epoch <= self.epoch:
                self.stats["cnt_stale_open_rejected"] += 1
                return f"ERR stale_epoch req={epoch} cur={self.epoch}"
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
            if epoch > self.epoch:
                self.epoch = epoch
            self.allowed_targets.clear()
            self.stats["cnt_close_drains"] += 1
            active = len(self._conns)
            return f"OK closed epoch={self.epoch} drained=1 active_keepalive={active}"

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
            for key, mask in events:
                sock = key.fileobj
                tag = key.data
                if isinstance(tag, tuple) and tag[0] == "listen":
                    _, tkey, uhost, uport = tag
                    self._handle_accept(sock, tkey, uhost, uport)
                else:
                    self._handle_io(sock, mask)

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

    def _handle_io(self, sock: socket.socket, mask: int) -> None:
        with self._lock:
            entry = self._sock_to_conn.get(sock)
            if not entry:
                return
            c, side = entry
            if not c.alive:
                return

            if mask & selectors.EVENT_WRITE:
                self._flush_write_locked(c, side)
                if not c.alive:
                    return

            if not (mask & selectors.EVENT_READ):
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
                if c.target_key not in self.allowed_targets:
                    self.stats["cnt_bytes_rejected_in_closed"] += len(data)
                    self.stats["cnt_conns_killed_on_io"] += 1
                    self._kill_conn_locked(c, rst=True)
                    return
                if len(c.out_buf) + len(data) > MAX_CONN_BUF:
                    self._kill_conn_locked(c, rst=True)
                    return
                c.out_buf.extend(data)
                self.stats["cnt_bytes_admitted_c2s"] += len(data)
                self._flush_write_locked(c, "outer")
            else:
                if len(c.in_buf) + len(data) > MAX_CONN_BUF:
                    self._kill_conn_locked(c, rst=False)
                    return
                c.in_buf.extend(data)
                self.stats["cnt_bytes_admitted_s2c"] += len(data)
                self._flush_write_locked(c, "inner")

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
        self._thread.join(timeout=1.0)
        try:
            self._sel.close()
        except Exception:
            pass
