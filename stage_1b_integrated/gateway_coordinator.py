#!/usr/bin/env python3
"""
Stage 1B Unified Atomic Cross-Component GatewayCoordinator (P0-3).

Coordinates ALL THREE enforcers under a single monotonic `epoch` counter:
  1. FUSE Broker (`s1a_windowed_fuse`) over anonymous `socketpair` (--ctrl-fd)
  2. Net Supervisor (`s1b_net_supervisor`: Landlock ABI 8 FS+NET+IPC + 5-syscall `unotify`)
     over anonymous `socketpair` (--ctrl-fd)
  3. Multi-Target Epoch TCP Proxy (`s1b_windowed_proxy`)

Explicit Cross-Component Atomicity & Fail-Closed Contract (P0-3):
  - State machine: IDLE_CLOSED -> OPENING -> OPEN(epoch) -> CLOSING -> IDLE_CLOSED | FAULT_LOCKED
  - `atomic_open()`:
      * Precondition: state MUST be IDLE_CLOSED (previous epoch fully drained across ALL components).
      * Sends OPEN <epoch> to Proxy -> Net Supervisor -> FUSE Broker with strict bounded timeout.
      * ONLY transitions to OPEN and forwards MCP call if ALL active components ACK `OK open epoch=<epoch>`.
      * On ANY single-component failure or timeout: immediately rolls back ALL other components to CLOSE,
        transitions Coordinator to FAULT_LOCKED, NEVER forwards the MCP call, and raises CoordinatorFaultError!
  - `atomic_close()`:
      * Sends CLOSE <epoch> to ALL active components, requiring `drained=1` ACK from every component
        before unlocking the gateway back to IDLE_CLOSED for the next call.
      * On ANY single-component failure or timeout during CLOSE: transitions to FAULT_LOCKED,
        immediately force-kills/quarantines the confined MCP server (`SIGKILL` to supervisor & child),
        and permanently refuses any subsequent MCP call!
"""

from __future__ import annotations

import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

sys.path.insert(0, str(Path.home() / "stage_0_2_sampling"))
from mcp_strace_profiler import McpStdioClient

from s1b_windowed_proxy import WindowedMultiTargetProxy


class CoordinatorFaultError(RuntimeError):
    """Raised when a cross-component window transition fails and Coordinator enters FAULT_LOCKED."""


class _SocketpairChannel:
    """Thin persistent line-oriented anonymous socketpair client."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self._buf = b""

    def readline(self, timeout: float = 3.0) -> str:
        self.sock.settimeout(timeout)
        while b"\n" not in self._buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("peer closed socketpair unexpectedly")
            self._buf += chunk
        line, self._buf = self._buf.split(b"\n", 1)
        return line.decode("utf-8", errors="replace").strip()

    def cmd(self, line: str, timeout: float = 3.0) -> str:
        self.sock.settimeout(timeout)
        self.sock.sendall((line + "\n").encode("utf-8"))
        return self.readline(timeout=timeout)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


@dataclass
class ComponentWindowPolicy:
    fs_default: str = "DENY"
    fs_rules: Tuple[str, ...] = ()
    net_targets: Tuple[str, ...] = ()  # e.g. ("127.0.0.1:5432",)


class GatewayCoordinator:
    def __init__(
        self,
        fuse_bin: Optional[Path],
        net_sup_bin: Path,
        backing: Optional[Path],
        mnt: Optional[Path],
        ro_paths: List[str],
        rw_paths: List[str],
        server_cmd: List[str],
        server_env: Dict[str, str],
        server_cwd: Optional[str] = None,
        net_target_map: Optional[Dict[str, Tuple[str, int]]] = None,
    ) -> None:
        self.fuse_bin = fuse_bin
        self.net_sup_bin = net_sup_bin
        self.backing = backing
        self.mnt = mnt
        self.ro_paths = list(ro_paths)
        self.rw_paths = list(rw_paths)
        self.server_cmd = list(server_cmd)
        self.server_env = dict(server_env)
        self.server_cwd = server_cwd
        self.net_target_map = dict(net_target_map or {})

        self.state: str = "UNINITIALIZED"
        self.epoch: int = 1
        self.fault_reason: Optional[str] = None

        self.proxy: Optional[WindowedMultiTargetProxy] = None
        self.fuse_proc: Optional[subprocess.Popen[bytes]] = None
        self.fuse_chan: Optional[_SocketpairChannel] = None
        self.fuse_pid: int = -1

        self.net_chan: Optional[_SocketpairChannel] = None
        self.net_sup_pid: int = -1
        self.server_child_pid: int = -1
        self.mcp_client: Optional[McpStdioClient] = None

        self.audit_log: List[Dict[str, Any]] = []

    def start(self, bootstrap_policy: Optional[ComponentWindowPolicy] = None) -> None:
        # 1. Start multi-target Epoch TCP Proxy (if network targets configured)
        if self.net_target_map:
            self.proxy = WindowedMultiTargetProxy(self.net_target_map)

        # 2. Start hardened FUSE broker over anonymous socketpair (if workspace FUSE enabled)
        if self.fuse_bin is not None and self.backing is not None and self.mnt is not None:
            self.mnt.mkdir(parents=True, exist_ok=True)
            gw_f, brk_f = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            os.set_inheritable(gw_f.fileno(), False)
            os.set_inheritable(brk_f.fileno(), True)
            try:
                self.fuse_proc = subprocess.Popen(
                    [str(self.fuse_bin), "--ctrl-fd", str(brk_f.fileno()), str(self.backing), str(self.mnt)],
                    pass_fds=(brk_f.fileno(),),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
            finally:
                brk_f.close()
            self.fuse_chan = _SocketpairChannel(gw_f)
            ready = self.fuse_chan.readline(timeout=8.0)
            m = re.match(r"READY\s+pid=(\d+)", ready)
            if not m:
                raise RuntimeError(f"Bad FUSE READY banner: {ready!r}")
            self.fuse_pid = int(m.group(1))

        # 3. Start unified Landlock ABI 8 + 5-syscall unotify supervisor wrapping the unmodified MCP server!
        gw_n, sup_n = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        os.set_inheritable(gw_n.fileno(), False)
        os.set_inheritable(sup_n.fileno(), True)

        sup_cmd = [str(self.net_sup_bin), "--ctrl-fd", str(sup_n.fileno())]
        for p in self.ro_paths:
            sup_cmd.extend(["--ro", p])
        for p in self.rw_paths:
            sup_cmd.extend(["--rw", p])
        if self.proxy is not None:
            sup_cmd.extend(self.proxy.proxy_map_args())
        sup_cmd.append("--")
        sup_cmd.extend(self.server_cmd)

        # Open brief bootstrap policy if server needs initial FS/net before initialize
        if bootstrap_policy is not None:
            self._apply_raw_open_unchecked(2, bootstrap_policy)
            self.epoch = 2

        try:
            # Start McpStdioClient with pass_fds=(sup_n.fileno(),) so ONLY s1b_net_supervisor inherits sup_n!
            self.mcp_client = McpStdioClient(cmd=sup_cmd, env=self.server_env, cwd=self.server_cwd)
            self.mcp_client.proc = subprocess.Popen(
                sup_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=self.server_env,
                cwd=self.server_cwd,
                pass_fds=(sup_n.fileno(),),
            )
            import threading
            self.mcp_client.spawn_ts = time.time()
            self.mcp_client._stderr_thread = threading.Thread(target=self.mcp_client._drain_stderr, daemon=True)
            self.mcp_client._stderr_thread.start()
        finally:
            sup_n.close()

        self.net_chan = _SocketpairChannel(gw_n)
        ready_n = self.net_chan.readline(timeout=8.0)
        mn = re.match(r"READY\s+pid=(\d+)\s+child_pid=(\d+)", ready_n)
        if not mn:
            raise RuntimeError(f"Bad NetSupervisor READY banner: {ready_n!r}")
        self.net_sup_pid = int(mn.group(1))
        self.server_child_pid = int(mn.group(2))

        # Apply bootstrap net window too if requested (e.g., S3 dbhub init)
        if bootstrap_policy is not None and bootstrap_policy.net_targets:
            tstr = " ".join(bootstrap_policy.net_targets)
            self.net_chan.cmd(f"OPEN {self.epoch} NET_ALLOW {tstr}", timeout=3.0)

        self.mcp_client.initialize(timeout=25.0)
        self.state = "OPEN" if bootstrap_policy is not None else "IDLE_CLOSED"
        if bootstrap_policy is not None:
            self.atomic_close(timeout_s=3.0)

    def _apply_raw_open_unchecked(self, ep: int, pol: ComponentWindowPolicy) -> None:
        if self.proxy is not None:
            self.proxy.open_window(ep, list(pol.net_targets))
        if self.fuse_chan is not None:
            parts = ["OPEN", str(ep), pol.fs_default] + list(pol.fs_rules)
            self.fuse_chan.cmd(" ".join(parts), timeout=3.0)

    def _rollback_all_to_closed(self, reason: str, quarantine_server: bool = False) -> Dict[str, str]:
        self.epoch += 1
        rb_ep = self.epoch
        rb_results: Dict[str, str] = {}

        if self.proxy is not None:
            try:
                old_fault = self.proxy.fault_mode
                self.proxy.fault_mode = None  # rollback always forces closed locally
                rb_results["proxy"] = self.proxy.close_window(rb_ep, timeout_s=1.0)
                self.proxy.fault_mode = old_fault
            except Exception as e:
                rb_results["proxy"] = f"ERR:{e}"

        if self.net_chan is not None:
            try:
                rb_results["net_sup"] = self.net_chan.cmd(f"CLOSE {rb_ep}", timeout=1.5)
            except Exception as e:
                rb_results["net_sup"] = f"ERR:{e}"

        if self.fuse_chan is not None:
            try:
                rb_results["fuse"] = self.fuse_chan.cmd(f"CLOSE {rb_ep}", timeout=1.5)
            except Exception as e:
                rb_results["fuse"] = f"ERR:{e}"

        self.state = "FAULT_LOCKED"
        self.fault_reason = reason

        if quarantine_server:
            self._quarantine_server()
            rb_results["server_quarantined"] = "SIGKILL_SENT"

        self.audit_log.append({
            "event": "ROLLBACK_FAULT_LOCKED",
            "epoch": rb_ep,
            "reason": reason,
            "quarantine_server": quarantine_server,
            "rollback_acks": rb_results,
        })
        return rb_results

    def _quarantine_server(self) -> None:
        for pid in (self.server_child_pid, self.net_sup_pid):
            if pid > 0:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass

    def _run_with_timeout(self, fn: Any, timeout_s: float) -> Any:
        ex = ThreadPoolExecutor(max_workers=1)
        fut = ex.submit(fn)
        try:
            return fut.result(timeout=timeout_s)
        except FutureTimeout:
            raise TimeoutError(f"component timed out after {timeout_s}s")
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

    def atomic_open(self, policy: ComponentWindowPolicy, timeout_s: float = 2.0) -> Dict[str, str]:
        if self.state != "IDLE_CLOSED":
            raise CoordinatorFaultError(f"Refused OPEN: coordinator state is {self.state} (reason={self.fault_reason})")
        self.state = "OPENING"
        self.epoch += 1
        ep = self.epoch
        acks: Dict[str, str] = {}

        try:
            if self.proxy is not None:
                acks["proxy"] = self._run_with_timeout(
                    lambda: self.proxy.open_window(ep, list(policy.net_targets), timeout_s=timeout_s),
                    timeout_s=timeout_s,
                )
                if not acks["proxy"].startswith(f"OK open epoch={ep}"):
                    raise RuntimeError(f"Bad proxy OPEN ack: {acks['proxy']}")

            if self.net_chan is not None:
                if policy.net_targets:
                    cmd_n = f"OPEN {ep} NET_ALLOW " + " ".join(policy.net_targets)
                else:
                    cmd_n = f"OPEN {ep} NET_DENY"
                acks["net_sup"] = self.net_chan.cmd(cmd_n, timeout=timeout_s)
                if not acks["net_sup"].startswith(f"OK open epoch={ep}"):
                    raise RuntimeError(f"Bad net_sup OPEN ack: {acks['net_sup']}")

            if self.fuse_chan is not None:
                parts = ["OPEN", str(ep), policy.fs_default] + list(policy.fs_rules)
                acks["fuse"] = self.fuse_chan.cmd(" ".join(parts), timeout=timeout_s)
                if not acks["fuse"].startswith(f"OK open epoch={ep}"):
                    raise RuntimeError(f"Bad fuse OPEN ack: {acks['fuse']}")

        except Exception as e:
            rb = self._rollback_all_to_closed(f"OPEN failed at epoch={ep}: {e}", quarantine_server=False)
            raise CoordinatorFaultError(f"Atomic OPEN rolled back -> FAULT_LOCKED ({e}); rollback={rb}") from e

        self.state = "OPEN"
        self.audit_log.append({"event": "OPEN_OK", "epoch": ep, "acks": acks})
        return acks

    def atomic_close(self, timeout_s: float = 3.0) -> Dict[str, str]:
        if self.state != "OPEN":
            raise CoordinatorFaultError(f"Refused CLOSE: coordinator state is {self.state}")
        self.state = "CLOSING"
        self.epoch += 1
        ep = self.epoch
        acks: Dict[str, str] = {}
        errors: List[str] = []

        # Attempt CLOSE on ALL components even if one fails (fail-closed!)
        if self.proxy is not None:
            try:
                acks["proxy"] = self._run_with_timeout(
                    lambda: self.proxy.close_window(ep, timeout_s=timeout_s),
                    timeout_s=timeout_s,
                )
                if "drained=1" not in acks["proxy"]:
                    errors.append(f"proxy bad ack: {acks['proxy']}")
            except Exception as e:
                errors.append(f"proxy close err: {e}")

        if self.net_chan is not None:
            try:
                acks["net_sup"] = self.net_chan.cmd(f"CLOSE {ep}", timeout=timeout_s)
                if "drained=1" not in acks["net_sup"]:
                    errors.append(f"net_sup bad ack: {acks['net_sup']}")
            except Exception as e:
                errors.append(f"net_sup close err: {e}")

        if self.fuse_chan is not None:
            try:
                acks["fuse"] = self.fuse_chan.cmd(f"CLOSE {ep}", timeout=timeout_s)
                if "drained=1" not in acks["fuse"]:
                    errors.append(f"fuse bad ack: {acks['fuse']}")
            except Exception as e:
                errors.append(f"fuse close err: {e}")

        if errors:
            # Fail-closed on incomplete CLOSE: quarantine/kill server so no un-drained authority survives!
            self._rollback_all_to_closed("; ".join(errors), quarantine_server=True)
            raise CoordinatorFaultError(f"Atomic CLOSE failed -> FAULT_LOCKED + server quarantined ({'; '.join(errors)})")

        self.state = "IDLE_CLOSED"
        self.audit_log.append({"event": "CLOSE_OK", "epoch": ep, "acks": acks})
        return acks

    def call_tool_windowed(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        policy: ComponentWindowPolicy,
        call_timeout: float = 25.0,
        ctrl_timeout: float = 2.0,
    ) -> Dict[str, Any]:
        """Executes ONE MCP tool call strictly inside atomic_open -> RPC -> atomic_close."""
        assert self.mcp_client is not None
        t0 = time.time()
        open_acks = self.atomic_open(policy, timeout_s=ctrl_timeout)
        try:
            rpc_res = self.mcp_client.call_tool(tool_name, arguments, timeout=call_timeout)
        finally:
            if self.state == "OPEN":
                close_acks = self.atomic_close(timeout_s=max(ctrl_timeout, 3.0))
            else:
                close_acks = {"skipped": f"state={self.state}"}
        e2e_ms = round((time.time() - t0) * 1000.0, 2)
        return {
            "e2e_ms": e2e_ms,
            "rpc_ms": rpc_res.get("elapsed_ms"),
            "response": rpc_res.get("response"),
            "open_acks": open_acks,
            "close_acks": close_acks,
        }

    def collect_stats(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "coordinator_state": self.state,
            "coordinator_epoch": self.epoch,
            "fault_reason": self.fault_reason,
            "fuse_pid": self.fuse_pid,
            "net_sup_pid": self.net_sup_pid,
            "server_child_pid": self.server_child_pid,
        }
        if self.proxy is not None:
            out["proxy_stats"] = self.proxy.snapshot_stats()
        if self.net_chan is not None:
            try:
                out["net_sup_stats"] = json.loads(self.net_chan.cmd("STATS", timeout=1.5))
            except Exception as e:
                out["net_sup_stats"] = {"err": str(e)}
        if self.fuse_chan is not None:
            try:
                out["fuse_stats"] = json.loads(self.fuse_chan.cmd("STATS", timeout=1.5))
            except Exception as e:
                out["fuse_stats"] = {"err": str(e)}
        return out

    def stop(self) -> None:
        if self.mcp_client is not None:
            try:
                self.mcp_client.close()
            except Exception:
                pass
            self.mcp_client = None
        if self.net_chan is not None:
            self.net_chan.close()
            self.net_chan = None
        if self.fuse_chan is not None:
            self.fuse_chan.close()
            self.fuse_chan = None
        if self.fuse_proc is not None and self.mnt is not None:
            subprocess.run(["fusermount3", "-u", "-z", str(self.mnt)], check=False, stderr=subprocess.DEVNULL)
            try:
                self.fuse_proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self.fuse_proc.kill()
            self.fuse_proc = None
        if self.proxy is not None:
            self.proxy.stop()
            self.proxy = None
