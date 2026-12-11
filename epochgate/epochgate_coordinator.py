#!/usr/bin/env python3
"""
Stage 1C Hardened Unified Atomic Cross-Component GatewayCoordinator.

Upgrades over Stage 1B (closing 1C-P1-2):
  1. Monotonic Epoch enforcement across ALL 3 components (Proxy, NetSup, FUSE).
  2. Partial-OPEN rollback checks EVERY rollback ACK; if ANY component fails to
     confirm rollback closed, automatically escalates to full process-tree
     quarantine!
  3. Full Process-Tree Quarantine (`_quarantine_server()`):
       - Spawns `s1c_net_supervisor` with `start_new_session=True` (own pgid)
       - Collects ALL descendants recursively via `/proc/<pid>/task/*/children`
         (catches even `setsid()`-detached grandchildren!)
       - Sends `os.killpg(net_sup_pid, SIGKILL)` + `SIGKILL` to every descendant
       - Re-scans briefly until zero survivors remain in the tree.
  4. Test helper `inject_component_fault(component, mode)` for mid/last component
     OPEN failure verification on real binaries.
"""

from __future__ import annotations

import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

sys.path.insert(0, str(Path.home() / "stage_0_2_sampling"))
from mcp_strace_profiler import McpStdioClient

import ctypes
from epochgate_proxy import WindowedMultiTargetProxy


class CoordinatorFaultError(RuntimeError):
    """Raised when a cross-component window transition fails and Coordinator enters FAULT_LOCKED."""


def collect_descendant_pids(roots: List[int]) -> List[int]:
    """Recursively collects all descendant PIDs via /proc/<pid>/task/*/children (unprivileged)."""
    seen: Set[int] = set()
    queue: List[int] = [p for p in roots if p > 0]
    while queue:
        cur = queue.pop(0)
        if cur in seen:
            continue
        seen.add(cur)
        task_dir = Path(f"/proc/{cur}/task")
        if not task_dir.is_dir():
            continue
        try:
            for tid_entry in task_dir.iterdir():
                cfile = tid_entry / "children"
                try:
                    raw = cfile.read_text(encoding="utf-8", errors="ignore").strip()
                except OSError:
                    continue
                if not raw:
                    continue
                for tok in raw.split():
                    if tok.isdigit():
                        cpid = int(tok)
                        if cpid not in seen:
                            queue.append(cpid)
        except OSError:
            pass
    return sorted(seen)


class _SocketpairChannel:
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
    net_targets: Tuple[str, ...] = ()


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
        self.last_quarantined_pids: List[int] = []

        self.audit_log: List[Dict[str, Any]] = []

    @staticmethod
    def harden_tcb_dumpable() -> int:
        """Set PR_SET_DUMPABLE=0 on the coordinator process to block same-UID /proc/<pid>/environ reads."""
        PR_SET_DUMPABLE = 4
        return int(ctypes.CDLL("libc.so.6").prctl(PR_SET_DUMPABLE, 0, 0, 0, 0))

    def start(
        self,
        bootstrap_policy: Optional[ComponentWindowPolicy] = None,
        do_mcp_initialize: bool = True,
        close_bootstrap: bool = True,
    ) -> None:
        self.harden_tcb_dumpable()
        if self.net_target_map:
            self.proxy = WindowedMultiTargetProxy(self.net_target_map)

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

        if bootstrap_policy is not None:
            self._apply_raw_open_unchecked(2, bootstrap_policy)
            self.epoch = 2

        try:
            self.mcp_client = McpStdioClient(cmd=sup_cmd, env=self.server_env, cwd=self.server_cwd)
            self.mcp_client.proc = subprocess.Popen(
                sup_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=self.server_env,
                cwd=self.server_cwd,
                pass_fds=(sup_n.fileno(),),
                start_new_session=True,  # Dedicated process group for whole-tree quarantine!
            )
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

        if bootstrap_policy is not None and bootstrap_policy.net_targets:
            tstr = " ".join(bootstrap_policy.net_targets)
            ack = self.net_chan.cmd(f"OPEN {self.epoch} NET_ALLOW {tstr}", timeout=3.0)
            if not ack.startswith(f"OK open epoch={self.epoch}"):
                raise RuntimeError(f"Bootstrap net OPEN failed: {ack}")

        if do_mcp_initialize:
            self.mcp_client.initialize(timeout=25.0)
        self.state = "OPEN" if bootstrap_policy is not None else "IDLE_CLOSED"
        if bootstrap_policy is not None and close_bootstrap:
            self.atomic_close(timeout_s=3.0)

    def _apply_raw_open_unchecked(self, ep: int, pol: ComponentWindowPolicy) -> None:
        if self.proxy is not None:
            self.proxy.open_window(ep, list(pol.net_targets))
        if self.fuse_chan is not None:
            parts = ["OPEN", str(ep), pol.fs_default] + list(pol.fs_rules)
            self.fuse_chan.cmd(" ".join(parts), timeout=3.0)

    def inject_component_fault(self, component: str, mode: str) -> str:
        """Test-only helper to inject OPEN faults into proxy, net_sup, or fuse."""
        if component == "proxy" and self.proxy is not None:
            self.proxy.fault_mode = None if mode == "none" else mode
            return f"OK proxy fault={self.proxy.fault_mode}"
        if component == "net_sup" and self.net_chan is not None:
            return self.net_chan.cmd(f"SET_FAULT {mode}", timeout=2.0)
        if component == "fuse" and self.fuse_chan is not None:
            return self.fuse_chan.cmd(f"SET_FAULT {mode}", timeout=2.0)
        raise ValueError(f"Unknown or inactive component: {component}")

    def _quarantine_server(self) -> List[int]:
        """Force-kills the ENTIRE confined process tree (process group + /proc descendants)."""
        killed_all: Set[int] = set()
        for _round in range(3):
            pids = collect_descendant_pids([self.net_sup_pid, self.server_child_pid])
            # Also kill process group of net_sup_pid
            if self.net_sup_pid > 0:
                try:
                    os.killpg(self.net_sup_pid, signal.SIGKILL)
                except OSError:
                    pass
            # Kill children/grandchildren deepest-first (reverse pid heuristic) + roots
            for pid in reversed(pids):
                if pid <= 1 or pid == os.getpid():
                    continue
                try:
                    os.kill(pid, signal.SIGKILL)
                    killed_all.add(pid)
                except ProcessLookupError:
                    killed_all.add(pid)
                except OSError:
                    pass
            time.sleep(0.03)
            # Check if any descendant is still alive (ignoring zombies)
            still_alive = []
            for pid in collect_descendant_pids([self.net_sup_pid, self.server_child_pid]):
                if pid <= 1 or pid == os.getpid():
                    continue
                try:
                    stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="ignore")
                    state_ch = stat_txt.rsplit(")", 1)[1].strip().split()[0]
                    if state_ch != "Z":
                        still_alive.append(pid)
                except OSError:
                    pass
            if not still_alive:
                break
        if self.mcp_client and self.mcp_client.proc:
            try:
                self.mcp_client.proc.poll()
            except Exception:
                pass
        self.last_quarantined_pids = sorted(killed_all)
        return self.last_quarantined_pids

    def _rollback_all_to_closed(self, reason: str, quarantine_server: bool = False) -> Dict[str, Any]:
        self.epoch += 1
        rb_ep = self.epoch
        rb_results: Dict[str, Any] = {}
        rb_failed = False

        if self.proxy is not None:
            try:
                old_fault = self.proxy.fault_mode
                self.proxy.fault_mode = None
                ack = self.proxy.close_window(rb_ep, timeout_s=1.0)
                self.proxy.fault_mode = old_fault
                rb_results["proxy"] = ack
                if "drained=1" not in ack:
                    rb_failed = True
            except Exception as e:
                rb_results["proxy"] = f"ERR:{e}"
                rb_failed = True

        if self.net_chan is not None:
            try:
                ack = self.net_chan.cmd(f"CLOSE {rb_ep}", timeout=1.5)
                rb_results["net_sup"] = ack
                if "drained=1" not in ack:
                    rb_failed = True
            except Exception as e:
                rb_results["net_sup"] = f"ERR:{e}"
                rb_failed = True

        if self.fuse_chan is not None:
            try:
                ack = self.fuse_chan.cmd(f"CLOSE {rb_ep}", timeout=1.5)
                rb_results["fuse"] = ack
                if "drained=1" not in ack:
                    rb_failed = True
            except Exception as e:
                rb_results["fuse"] = f"ERR:{e}"
                rb_failed = True

        self.state = "FAULT_LOCKED"
        self.fault_reason = reason

        # Fail-closed: if caller requested quarantine OR ANY component failed rollback confirmation -> kill tree!
        if quarantine_server or rb_failed:
            kpids = self._quarantine_server()
            rb_results["server_quarantined"] = True
            rb_results["quarantined_pids"] = kpids
        else:
            rb_results["server_quarantined"] = False

        self.audit_log.append({
            "event": "ROLLBACK_FAULT_LOCKED",
            "epoch": rb_ep,
            "reason": reason,
            "rollback_confirmed_all": not rb_failed,
            "rollback_acks": rb_results,
        })
        return rb_results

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
            self._rollback_all_to_closed("; ".join(errors), quarantine_server=True)
            raise CoordinatorFaultError(
                f"Atomic CLOSE failed -> FAULT_LOCKED + process-tree quarantined ({'; '.join(errors)})"
            )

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
            "last_quarantined_pids": self.last_quarantined_pids,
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
        if self.net_sup_pid > 0 or self.server_child_pid > 0:
            self._quarantine_server()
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
